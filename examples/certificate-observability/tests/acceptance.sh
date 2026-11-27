#!/usr/bin/env bash
# acceptance.sh [7.9.11|8.4.1] : live tests of the observation-only examples on the demonstration platform.
#
# 1. the same connection matrix under native Kafka and under both examples: outcomes must be identical
# 2. what the inventory receives for each case (accepted, rejected, ACL-denied, stolen, duplicate name, rotation)
# 3. TLS 1.2 / 1.3, session resumption, concurrency, failure storm, long-lived connections, KRaft forwarding
# 4. inventory, PostgreSQL and CRL server outages, dynamic truststore reconfiguration, rolling restart
# 5. each example alone (principal builder only, SSL engine factory only)
# Results: results/acceptance-<cp>.md (and .tsv). The platform is left running with both examples.
source "$(dirname "$0")/lib.sh"
cp="${1:-7.9.11}"
use_cp "$cp"
mkdir -p "$RESULTS_DIR"
RESULTS_FILE="$RESULTS_DIR/acceptance-$cp.tsv"; : > "$RESULTS_FILE"
T_START=$(date -u +%FT%TZ)
now() { python3 -c 'import datetime; print(datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z")'; }
since() { echo "observed_at > '$1'"; }
ip_of() { host_ip "$1"; }

# ---- preconditions: an expired certificate and a stolen broker keystore exist in the demo PKI ----
if [[ ! -f "$PKI_STATE/certs/payment-app-short/payment-app-short.json" ]]; then
  "$DEMO/bin/ca" issue payment-app-short --cn payment-app --minutes 1 >/dev/null
fi
expiry=$(meta payment-app-short .notAfter)
until python3 -c "import datetime,sys; sys.exit(datetime.datetime.now(datetime.timezone.utc) <= datetime.datetime.fromisoformat('${expiry/Z/+00:00}'))"; do
  note "  waiting for payment-app-short to expire ($expiry)"; sleep 10
done
[[ -f "$STATE/secrets/rogue-host/broker01.p12" ]] || "$DEMO/bin/steal" broker01 rogue-host >/dev/null

# name | keystore | from host | listener | topic to produce to (- = none)
MATRIX=(
  "valid application certificate|finance-app-v1|finance-app|CLIENT|finance.transactions"
  "valid certificate, topic not allowed by ACLs|hr-app|hr-app|CLIENT|finance.transactions"
  "application certificate on the ADMIN listener|finance-app-v1|finance-app|ADMIN|-"
  "Application CA certificate claiming a broker name on INTERNAL|app-claims-broker01|rogue-host|INTERNAL|-"
  "expired certificate|payment-app-short|payment-app|CLIENT|-"
  "stolen broker certificate used from another host|broker01|rogue-host|INTERNAL|-"
  "second certificate with the same CN, other team|finance-app-rogue|rogue-host|CLIENT|finance.transactions"
  "platform team on the ADMIN listener|platform-admin|platform-admin|ADMIN|-"
)
matrix() {
  local row name id from listener topic hs pr
  for row in "${MATRIX[@]}"; do
    IFS='|' read -r name id from listener topic <<<"$row"
    hs=$(probe "$id" "$from" "$listener" | jq -r '.handshake // "ERROR"')
    pr="-"; [[ "$topic" != - ]] && pr=$(produce1 "$id" "$from" "$topic")
    printf '%s|%s|%s\n' "$name" "$hs" "$pr"
  done
}

# ======================================================================================================
section "1. Native Kafka and observing Kafka give the same outcomes (CP $cp)"
"$OBS/tests/profile.sh" native "$cp" --fresh | sed 's/^/  /'
T_NATIVE=$(now)
matrix > "$RESULTS_DIR/matrix-native-$cp.txt"
resumption() { local p; for p in TLSv1.2 TLSv1.3; do bench finance-app-v1 finance-app CLIENT 6 1 --protocol "$p" --resume --keep-open --api-versions | jq -r '"\(.protocol) \(.resumed)/\(.ok)"'; done | paste -sd' ' -; }
RES_NATIVE=$(resumption)
check N0 "native Kafka produced no observation event" "[[ \$(pg \"SELECT count(*) FROM certificate_observations WHERE event_type IN ('CERTIFICATE_VALIDATION_SUCCEEDED','CERTIFICATE_VALIDATION_FAILED','PRINCIPAL_RESOLVED')\") == 0 ]] && echo 0 events"

"$OBS/tests/profile.sh" both "$cp" | sed 's/^/  /'
T_BOTH=$(now)
matrix > "$RESULTS_DIR/matrix-both-$cp.txt"
check N1 "same handshake and produce outcome for the ${#MATRIX[@]} cases" "diff '$RESULTS_DIR/matrix-native-$cp.txt' '$RESULTS_DIR/matrix-both-$cp.txt' && echo identical"
while IFS='|' read -r name hs pr; do record "N1.case" INFO "  $name" "handshake $hs, produce $pr"; done < "$RESULTS_DIR/matrix-both-$cp.txt"
sleep 3

# ======================================================================================================
section "2. What the inventory receives"
q() { pg "$1"; }
check A1 "accepted connection: PRINCIPAL_RESOLVED with the validation's connection id and source port" "
  r=\$(pg \"SELECT p.connection_id, p.source_port FROM certificate_observations p JOIN certificate_observations v ON v.connection_id = p.connection_id AND v.event_type='CERTIFICATE_VALIDATION_SUCCEEDED'
          WHERE p.event_type='PRINCIPAL_RESOLVED' AND p.principal='User:finance-app' AND p.listener='CLIENT' AND host(p.source_ip)='$(ip_of finance-app)' AND p.source_port IS NOT NULL AND v.count=0 AND p.$(since "$T_BOTH") LIMIT 1\")
  [[ -n \$r ]] && echo \"\$r\""
check A2 "every connection is counted exactly once (validation 0 + principal 1)" "
  n=\$(pg \"SELECT count(*) FROM (SELECT connection_id, sum(count) s FROM certificate_observations WHERE event_type IN ('CERTIFICATE_VALIDATION_SUCCEEDED','PRINCIPAL_RESOLVED') AND $(since "$T_BOTH") GROUP BY 1) x WHERE s <> 1\")
  t=\$(pg \"SELECT count(DISTINCT connection_id) FROM certificate_observations WHERE event_type='PRINCIPAL_RESOLVED' AND $(since "$T_BOTH")\")
  [[ \$n == 0 && \$t -gt 0 ]] && echo \"\$t connections, 0 counted twice or not at all\""
check A3 "expired certificate: CERTIFICATE_VALIDATION_FAILED, no principal, claimed User:payment-app, native reason" "
  r=\$(pg \"SELECT reason FROM certificate_observations WHERE event_type='CERTIFICATE_VALIDATION_FAILED' AND principal IS NULL AND claimed_principal='User:payment-app' AND host(source_ip)='$(ip_of payment-app)' AND $(since "$T_BOTH") LIMIT 1\")
  [[ \$r == *validity* || \$r == *NotAfter* ]] && echo \"\${r:0:150}\""
check A4 "untrusted issuer on INTERNAL: rejected by Kafka's trust manager, claimed identity broker01 kept apart" "
  r=\$(pg \"SELECT reason FROM certificate_observations WHERE event_type='CERTIFICATE_VALIDATION_FAILED' AND listener='INTERNAL' AND principal IS NULL AND claimed_principal='User:broker01.example.test' AND host(source_ip)='$(ip_of rogue-host)' AND $(since "$T_BOTH") LIMIT 1\")
  [[ \$r == *'certification path'* || \$r == *'path building'* ]] && echo \"\${r:0:150}\""
check A5 "application certificate on ADMIN: rejected, reported with listener ADMIN" "
  [[ \$(pg \"SELECT count(*) FROM certificate_observations WHERE event_type='CERTIFICATE_VALIDATION_FAILED' AND listener='ADMIN' AND claimed_principal='User:finance-app' AND $(since "$T_BOTH")\") -ge 1 ]] && echo reported"
check A6 "ACL denial is not reported as an authentication failure" "
  ok=\$(pg \"SELECT count(*) FROM certificate_observations WHERE event_type='PRINCIPAL_RESOLVED' AND principal='User:hr-app' AND $(since "$T_BOTH")\")
  ko=\$(pg \"SELECT count(*) FROM certificate_observations WHERE event_type='CERTIFICATE_VALIDATION_FAILED' AND claimed_principal='User:hr-app' AND $(since "$T_BOTH")\")
  [[ \$ok -ge 1 && \$ko == 0 ]] && echo \"authenticated \$ok time(s), 0 validation failure\""
check A7 "stolen broker certificate: accepted by Kafka, inventory raises PRIVILEGED_CERT_UNEXPECTED_IP" --wait 60 "
  [[ \$(pg \"SELECT count(*) FROM security_alerts WHERE alert_type='PRIVILEGED_CERT_UNEXPECTED_IP' AND status='OPEN' AND host(source_ip)='$(ip_of rogue-host)'\") -ge 1 ]] && echo alert open"
check A8 "same CN from another team: inventory raises DUPLICATE_CN_UNREGISTERED" --wait 90 "
  [[ \$(pg \"SELECT count(*) FROM security_alerts WHERE alert_type='DUPLICATE_CN_UNREGISTERED' AND status='OPEN' AND principal='User:finance-app'\") -ge 1 ]] && echo alert open"
check A9 "inter-broker and controller connections are observed" "
  i=\$(pg \"SELECT count(*) FROM certificate_observations WHERE event_type='PRINCIPAL_RESOLVED' AND listener='INTERNAL' AND principal LIKE 'User:broker0%'\")
  c=\$(pg \"SELECT count(*) FROM certificate_observations WHERE event_type='PRINCIPAL_RESOLVED' AND listener='CONTROLLER' AND node_fqdn='controller.example.test'\")
  [[ \$i -ge 1 && \$c -ge 1 ]] && echo \"INTERNAL \$i, CONTROLLER \$c principal events\""

T_ROT=$(now)
produce1 finance-app-v2 finance-app finance.transactions >/dev/null
V1=$(fp finance-app-v1); V2=$(fp finance-app-v2)
check A10 "rotation with an unchanged CN: old and new finance-app certificates both inventoried, new one current" --wait 60 "
  r=\$(pg \"SELECT string_agg(left(fingerprint_sha256,8) || '=' || rotation_status, ', ' ORDER BY not_before) FROM v_certificate_inventory WHERE fingerprint_sha256 IN ('$V1','$V2')\")
  [[ \$(pg \"SELECT count(*) FROM v_certificate_inventory WHERE fingerprint_sha256 IN ('$V1','$V2')\") == 2 && \$(pg \"SELECT rotation_status FROM v_certificate_inventory WHERE fingerprint_sha256='$V2'\") == CURRENT ]] && echo \"\$r\""

# ======================================================================================================
section "3. Protocols, resumption, concurrency, storms, long-lived connections, KRaft forwarding"
for proto in TLSv1.2 TLSv1.3; do
  T_P=$(now)
  r=$(bench finance-app-v1 finance-app CLIENT 5 1 --protocol "$proto" --api-versions)
  check "P.$proto" "$proto: 5 connections accepted and reported with protocol $proto" --wait 20 "
    [[ \$(jq -r .ok <<<'$r') == 5 && \$(pg \"SELECT count(*) FROM certificate_observations WHERE event_type='PRINCIPAL_RESOLVED' AND tls_protocol='$proto' AND host(source_ip)='$(ip_of finance-app)' AND $(since "$T_P")\") -ge 5 ]] && echo ok"
done
T_R=$(now)
RES_BOTH=$(resumption)
check R1 "TLS session resumption: same behaviour as native Kafka (resumed/connections per protocol)" "[[ '$RES_NATIVE' == '$RES_BOTH' ]] && echo 'native: $RES_NATIVE; observing: $RES_BOTH'"
if [[ "$RES_BOTH" == *" 0/"*" 0/"* || "$RES_BOTH" == "TLSv1.2 0/6 TLSv1.3 0/6" ]]; then
  record R2 NOT_EXERCISED "resumed sessions reported once, without validation or stale port" "the brokers answered every resumption attempt with a full handshake, natively too: covered by unit tests only"
else
  check R2 "resumed TLS sessions: reported once each, without validation and without a stale port" --wait 20 "
    [[ \$(pg \"SELECT count(*) FROM certificate_observations WHERE event_type='PRINCIPAL_RESOLVED' AND handshake_observed=false AND source_port IS NULL AND host(source_ip)='$(ip_of finance-app)' AND $(since "$T_R")\") -ge 1 ]] && echo reported"
fi

sleep 2; T_C=$(now)
r=$(bench finance-app-v1 finance-app CLIENT 400 16 --api-versions)
T_C2=$(now); sleep 2
check C1 "400 concurrent connections (16 threads): all accepted, 400 principal events, none lost" --wait 30 "
  n=\$(pg \"SELECT count(*) FROM certificate_observations WHERE event_type='PRINCIPAL_RESOLVED' AND host(source_ip)='$(ip_of finance-app)' AND observed_at > '$T_C' AND observed_at <= timestamptz '$T_C2' + interval '1 second'\")
  echo \"client accepted \$(jq -r .ok <<<'$r')/400, inventory has \$n principal events; client p50 \$(jq -r .p50Ms <<<'$r') ms\"
  [[ \$(jq -r .ok <<<'$r') == 400 && \$n == 400 ]]"

b0=$(health_of broker01); sleep 11
T_S=$(now)
storm=$(bench app-claims-broker01 rogue-host INTERNAL 3000 16 --force-client-cert --api-versions)   # with TLS 1.3 the client sees the rejection on its first read
produce_during=$(produce1 finance-app-v1 finance-app finance.transactions)
sleep 25      # health period (10 s) + aggregation window (10 s)
b1=$(health_of broker01)
check S1 "failure storm (3000 rejected handshakes): every rejection counted on the broker" "
  d=\$(( \$(jq -r .tlsRejections <<<'$b1') - \$(jq -r .tlsRejections <<<'$b0') ))
  [[ \$(jq -r .failed <<<'$storm') == 3000 && \$d -ge 3000 ]] && echo \"broker counted \$d rejections\""
check S2 "storm admission control: events capped, merged events keep exact totals, queue never overflowed" "
  limited=\$(( \$(jq -r .failuresRateLimited <<<'$b1') - \$(jq -r .failuresRateLimited <<<'$b0') ))
  rej=\$(( \$(jq -r .tlsRejections <<<'$b1') - \$(jq -r .tlsRejections <<<'$b0') ))
  rows=\$(pg \"SELECT count(*) FROM certificate_observations WHERE event_type='CERTIFICATE_VALIDATION_FAILED' AND node_fqdn='broker01.example.test' AND host(source_ip)='$(ip_of rogue-host)' AND $(since "$T_S")\")
  total=\$(pg \"SELECT COALESCE(sum(count),0) FROM certificate_observations WHERE event_type='CERTIFICATE_VALIDATION_FAILED' AND node_fqdn='broker01.example.test' AND host(source_ip)='$(ip_of rogue-host)' AND $(since "$T_S")\")
  dropped=\$(( \$(jq -r .dropped <<<'$b1') - \$(jq -r .dropped <<<'$b0') ))
  [[ \$limited -gt 0 && \$total == \$(( rej - limited )) && \$dropped == 0 ]] && echo \"\$rej rejections: \$limited only counted, \$total reported in \$rows events, 0 dropped\""
check S3 "the cluster keeps serving during the storm" "[[ '$produce_during' == OK ]] && echo 'produce OK during the storm'"
record S4 MEASURED "storm client view" "$(jq -c '{failed,seconds,connectionsPerSecond}' <<<"$storm")"

check L1 "long-lived connections: one principal build per connection (Confluent Platform caches the principal)" "
  h=\$(health_of broker01); b=\$(jq -r .buildCalls <<<\"\$h\"); p=\$(jq -r .principalEvents <<<\"\$h\"); d=\$(jq -r .dedupHits <<<\"\$h\")
  [[ \$d == 0 && \$b -ge \$p ]] && echo \"buildCalls \$b, principal events \$p, repeated builds \$d\""

T_K=$(now)
check K1 "KRaft forwarding: topic and ACL created through a broker (principal serialised to the controller)" "
  admin_cli kafka-topics --create --topic obs.forwarding.$RANDOM --partitions 1 --replication-factor 2 >/dev/null 2>&1 &&
  admin_cli kafka-acls --add --allow-principal User:hr-app --operation Read --topic hr.records >/dev/null 2>&1 && echo created"

# ======================================================================================================
section "4. Outages, reconfiguration, restarts"
HO0=$(health_of broker01)
T_O=$(now)
docker stop "$(ctr inventory)" >/dev/null
r1=$(produce1 finance-app-v1 finance-app finance.transactions); r2=$(probe hr-app hr-app CLIENT | jq -r .handshake)
T_O2=$(now)
check O1 "inventory service down: Kafka authentication and produce unaffected" "[[ $r1 == OK && $r2 == OK ]] && echo 'produce OK, handshake OK'"
check O2 "inventory service down: export failures logged at most once a minute on the broker" --wait 30 "
  n=\$(docker logs --since '$T_O' $(ctr broker01) 2>&1 | grep -c 'observation export to .* failed')
  [[ \$n -ge 1 && \$n -le 2 ]] && echo \"\$n log line(s) in the outage\""
sleep 10
docker start "$(ctr inventory)" >/dev/null
check O3 "inventory back after ~30 s: the observations made during the outage are delivered, none lost" --wait 120 "
  [[ \$(pg \"SELECT count(*) FROM certificate_observations WHERE event_type='PRINCIPAL_RESOLVED' AND principal='User:hr-app' AND observed_at BETWEEN '$T_O' AND timestamptz '$T_O2' + interval '3 seconds'\") -ge 1 ]] && echo delivered"
check O4 "broker counters: export failures counted, no batch dropped (the retry budget covered the outage)" --wait 60 "
  h=\$(health_of broker01)
  f=\$(( \$(jq -r .sendFailures <<<\"\$h\") - \$(jq -r .sendFailures <<<'$HO0') ))
  d=\$(( \$(jq -r .exportDropped <<<\"\$h\") - \$(jq -r .exportDropped <<<'$HO0') ))
  q=\$(( \$(jq -r .dropped <<<\"\$h\") - \$(jq -r .dropped <<<'$HO0') ))
  [[ \$f -gt 0 && \$d == 0 && \$q == 0 ]] && echo \"\$f failed attempts, 0 batches dropped, 0 queue drops\""

T_DB=$(now)
docker stop "$(ctr postgres)" >/dev/null
r1=$(produce1 finance-app-v1 finance-app finance.transactions); r2=$(probe hr-app hr-app CLIENT | jq -r .handshake)
T_DB2=$(now)
sleep 8
docker start "$(ctr postgres)" >/dev/null
check D1 "PostgreSQL down: Kafka authentication and produce unaffected" "[[ $r1 == OK && $r2 == OK ]] && echo 'produce OK, handshake OK'"
check D2 "PostgreSQL back: events of the outage stored afterwards (inventory retries)" --wait 120 "
  [[ \$(pg \"SELECT count(*) FROM certificate_observations WHERE event_type='PRINCIPAL_RESOLVED' AND principal='User:hr-app' AND observed_at BETWEEN '$T_DB' AND timestamptz '$T_DB2' + interval '3 seconds'\") -ge 1 ]] && echo stored"

T_CRL=$(now)
docker stop "$(ctr crl)" >/dev/null
r1=$(produce1 finance-app-v1 finance-app finance.transactions)
check X1 "CRL server down: Kafka authentication unaffected (no CRL on the authentication path)" "[[ $r1 == OK ]] && echo 'produce OK'"
check X2 "CRL server down: the inventory records the failed CRL downloads" --wait 150 "
  [[ \$(pg \"SELECT count(*) FROM crl_fetches WHERE outcome <> 'OK' AND started_at > '$T_CRL'\") -ge 1 ]] && pg \"SELECT outcome || ' ' || left(COALESCE(error,''),60) FROM crl_fetches WHERE outcome <> 'OK' AND started_at > '$T_CRL' LIMIT 1\""
docker start "$(ctr crl)" >/dev/null

T_RC=$(now)
docker exec "$(ctr broker01)" cp /etc/kafka/secrets/truststore-app-ca.p12 /tmp/truststore-app-ca-copy.p12
check RC1 "dynamic truststore reconfiguration of the CLIENT listener is accepted" "
  admin_cli kafka-configs --entity-type brokers --entity-name 11 --alter --add-config listener.name.client.ssl.truststore.location=/tmp/truststore-app-ca-copy.p12 2>&1 | tail -1"
check RC2 "after reconfiguration: observation re-installed on CLIENT and connections still reported" --wait 30 "
  n=\$(docker logs --since '$T_RC' $(ctr broker01) 2>&1 | grep -c 'certificate observation active on listener CLIENT')
  probe finance-app-v1 finance-app CLIENT >/dev/null
  m=\$(pg \"SELECT count(*) FROM certificate_observations WHERE event_type='PRINCIPAL_RESOLVED' AND node_fqdn='broker01.example.test' AND listener='CLIENT' AND source_port IS NOT NULL AND $(since "$T_RC")\")
  [[ \$n -ge 1 && \$m -ge 1 ]] && echo \"re-installed \$n time(s), \$m connection(s) reported\""
admin_cli kafka-configs --entity-type brokers --entity-name 11 --alter --delete-config listener.name.client.ssl.truststore.location >/dev/null 2>&1

T_RR=$(now)
for n in broker01 broker02; do
  docker restart "$(ctr "$n")" >/dev/null
  wait_until 120 bash -c "[[ \$(docker inspect -f '{{.State.Health.Status}}' $(ctr "$n")) == healthy ]]" >/dev/null
  "$DEMO/bin/wait-ready" 180 >/dev/null
done
check RR1 "rolling restart of both brokers: produce OK, both brokers report again" --wait 60 "
  r=\$(produce1 finance-app-v1 finance-app finance.transactions)
  k=\$(pg \"SELECT count(DISTINCT node_fqdn) FROM certificate_observations WHERE event_type='PRINCIPAL_RESOLVED' AND node_fqdn LIKE 'broker0%' AND $(since "$T_RR")\")
  [[ \$r == OK && \$k == 2 ]] && echo 'produce OK, 2 brokers reporting'"

# ======================================================================================================
section "5. Each example on its own"
"$OBS/tests/profile.sh" principal-builder "$cp" | sed 's/^/  /'
T_PB=$(now)
probe finance-app-v1 finance-app CLIENT >/dev/null; probe payment-app-short payment-app CLIENT >/dev/null
sleep 3
check E1 "principal builder only: PRINCIPAL_RESOLVED without port or handshake information, no validation event" "
  p=\$(pg \"SELECT count(*) FROM certificate_observations WHERE event_type='PRINCIPAL_RESOLVED' AND principal='User:finance-app' AND source_port IS NULL AND handshake_observed IS NULL AND $(since "$T_PB")\")
  v=\$(pg \"SELECT count(*) FROM certificate_observations WHERE event_type LIKE 'CERTIFICATE_VALIDATION%' AND $(since "$T_PB")\")
  [[ \$p -ge 1 && \$v == 0 ]] && echo \"\$p principal event(s); rejected handshakes are not visible in this profile\""

"$OBS/tests/profile.sh" ssl-engine-factory "$cp" | sed 's/^/  /'
T_SEF=$(now)
probe hr-app hr-app CLIENT >/dev/null; probe payment-app-short payment-app CLIENT >/dev/null
sleep 3
check E2 "SSL engine factory only: validations counted once, rejections reported, no principal event" "
  v=\$(pg \"SELECT count(*) FROM certificate_observations WHERE event_type='CERTIFICATE_VALIDATION_SUCCEEDED' AND claimed_principal='User:hr-app' AND count=1 AND $(since "$T_SEF")\")
  f=\$(pg \"SELECT count(*) FROM certificate_observations WHERE event_type='CERTIFICATE_VALIDATION_FAILED' AND claimed_principal='User:payment-app' AND $(since "$T_SEF")\")
  p=\$(pg \"SELECT count(*) FROM certificate_observations WHERE event_type='PRINCIPAL_RESOLVED' AND $(since "$T_SEF")\")
  [[ \$v -ge 1 && \$f -ge 1 && \$p == 0 ]] && echo \"\$v validation(s) counting 1, \$f rejection(s), 0 principal events\""

"$OBS/tests/profile.sh" both "$cp" | sed 's/^/  /'

# ======================================================================================================
jvm=$(docker exec "$(ctr broker01)" java -version 2>&1 | head -1)
{
  echo "# Acceptance results: observation-only examples on Confluent Platform $cp"
  echo
  echo "Run from $T_START to $(date -u +%FT%TZ) on the demonstration platform (\`make obs-test CP=$cp\`)."
  echo "Broker image \`confluentinc/cp-server:$cp\`, broker JVM: \`$jvm\`."
  echo
  echo "| Check | Result | What was verified | Evidence |"
  echo "|---|---|---|---|"
  while IFS=$'\t' read -r id st desc det; do printf '| %s | %s | %s | %s |\n' "$id" "$st" "$desc" "$(sed 's/|/\\|/g' <<<"$det")"; done < "$RESULTS_FILE"
} > "$RESULTS_DIR/acceptance-$cp.md"
section "Result: $PASSED passed, $FAILED failed  (results/acceptance-$cp.md)"
[[ $FAILED -eq 0 ]]
