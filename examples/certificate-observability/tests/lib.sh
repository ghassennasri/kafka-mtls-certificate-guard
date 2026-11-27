#!/usr/bin/env bash
# Helpers for the observation-only tests. Sourced. Builds on the demonstration's own helpers (demo/bin/lib.sh).
OBS="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$OBS/../../demo/bin/lib.sh"
RESULTS_DIR="$OBS/results"
PB_OBS=io.confluent.csta.certguard.observability.CertificateObservabilityPrincipalBuilder
SEF_OBS=io.confluent.csta.certguard.observability.CertificateObservabilitySslEngineFactory
PB_KAFKA=org.apache.kafka.common.security.authenticator.DefaultKafkaPrincipalBuilder
SEF_KAFKA=org.apache.kafka.common.security.ssl.DefaultSslEngineFactory

# use_cp 7.9.11|8.4.1 : compose files and image version of the observation-only platform
use_cp() {
  export CP_VERSION="$1"
  export CERTGUARD_COMPOSE_EXTRA="$OBS/configuration/docker-compose.observability.yml"
  [[ "$1" == 8.* ]] && CERTGUARD_COMPOSE_EXTRA+=":$OBS/configuration/docker-compose.cp8.yml"
  [[ -f "$STATE/secrets/demo.env" ]] && { set -a; source "$STATE/secrets/demo.env"; set +a; }
  return 0
}

# use_profile both|principal-builder|ssl-engine-factory|native : which classes the Kafka nodes load
use_profile() {
  case "$1" in
    both)               export OBS_PRINCIPAL_BUILDER_CLASS=$PB_OBS   OBS_SSL_ENGINE_FACTORY_CLASS=$SEF_OBS;;
    principal-builder)  export OBS_PRINCIPAL_BUILDER_CLASS=$PB_OBS   OBS_SSL_ENGINE_FACTORY_CLASS=$SEF_KAFKA;;
    ssl-engine-factory) export OBS_PRINCIPAL_BUILDER_CLASS=$PB_KAFKA OBS_SSL_ENGINE_FACTORY_CLASS=$SEF_OBS;;
    native)             export OBS_PRINCIPAL_BUILDER_CLASS=$PB_KAFKA OBS_SSL_ENGINE_FACTORY_CLASS=$SEF_KAFKA;;
    *) die "unknown profile '$1' (both, principal-builder, ssl-engine-factory, native)";;
  esac
}

# SQL on the inventory database, tab-separated, no header
pg() { docker exec -e PGPASSWORD="$DEMO_PASSWORD" "$(ctr postgres)" psql -U inventory -d inventory -At -F $'\t' -c "$1" 2>/dev/null; }

# probe <keystore> <from-host> <listener> [broker] : one mTLS connection + ApiVersions; prints the demo client's JSON
probe() {
  local id="$1" from="$2" listener="$3" broker="${4:-broker01}"
  demo_client "$from" tls-probe --host "$broker.example.test" --port "$(port_of "$listener")" --keystore "/certguard/secrets/$id.p12" \
    --truststore /certguard/secrets/truststore-shared.p12 --password-file /certguard/secrets/password.txt --force-client-cert --api-versions
}

# produce1 <keystore> <from-host> <topic> : one record through a real Kafka producer; prints OK or the error class
produce1() {
  local r
  r=$(demo_client "$2" produce --props "/certguard/secrets/$1.properties" --bootstrap broker01.example.test:9093 --topic "$3" --count 1 --max-block-ms 10000)
  jq -r 'if .outcome == "OK" then "OK" else ((.error.class // .fatal // "FAILED") | split(".") | last) end' <<<"$r" 2>/dev/null || echo FAILED
}

# bench <keystore> <from-host> <listener> <count> <threads> [extra tls-bench args] : JSON statistics
bench() {
  local id="$1" from="$2" listener="$3" count="$4" threads="$5"; shift 5
  docker exec "$(ctr "$from")" java -Xmx384m -jar /certguard/tools/demo-client.jar tls-bench --host broker01.example.test --port "$(port_of "$listener")" \
    --keystore "/certguard/secrets/$id.p12" --truststore /certguard/secrets/truststore-shared.p12 --password-file /certguard/secrets/password.txt \
    --count "$count" --threads "$threads" "$@" 2>/dev/null
}

# latest health metrics a node reported (JSON), from the inventory
health_of() { pg "SELECT metrics FROM certificate_observations WHERE event_type='EXTENSION_HEALTH' AND node_fqdn='$1.example.test' ORDER BY observed_at DESC LIMIT 1"; }

# wait_until <seconds> <command...> : polls every second
wait_until() { local t="$1"; shift; local end=$((SECONDS + t)); while (( SECONDS < end )); do "$@" && return 0; sleep 1; done; "$@"; }

# ---- results ----
RESULTS_FILE="${RESULTS_FILE:-}"
PASSED=0; FAILED=0
# check <id> <description> [--wait <seconds>] '<shell code>' : evaluates the code (in a subshell that sees these helpers),
# retrying until it succeeds or the wait expires; prints and records PASS/FAIL with the code's last output line
check() {
  local id="$1" desc="$2" wait=0 code out rc end
  if [[ "$3" == --wait ]]; then wait="$4"; code="$5"; else code="$3"; fi
  end=$((SECONDS + wait))
  while true; do
    out=$( eval "$code" 2>&1 ); rc=$?
    [[ $rc -eq 0 || $SECONDS -ge $end ]] && break
    sleep 2
  done
  local detail; detail=$(printf '%s' "$out" | tail -1 | tr '\t' ' ' | cut -c1-220)
  if [[ $rc -eq 0 ]]; then PASSED=$((PASSED + 1)); printf '  %s✔%s %s %s%s%s\n' "$GRN" "$OFF" "$desc" "$DIM" "${detail:+($detail)}" "$OFF"
  else FAILED=$((FAILED + 1)); printf '  %s✘ %s%s %s\n' "$RED" "$desc" "$OFF" "${detail:+($detail)}"; fi
  [[ -n "$RESULTS_FILE" ]] && printf '%s\t%s\t%s\t%s\n' "$id" "$([[ $rc -eq 0 ]] && echo PASS || echo FAIL)" "$desc" "$detail" >> "$RESULTS_FILE"
  return 0
}

# record <id> <status> <description> <detail> : a result that is not a pass/fail check (measurement, not verified)
record() {
  printf '  %s•%s %s %s(%s)%s\n' "$CYN" "$OFF" "$3" "$DIM" "$4" "$OFF"
  [[ -n "$RESULTS_FILE" ]] && printf '%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4" >> "$RESULTS_FILE"
  return 0
}

section() { printf '\n%s%s%s\n' "$B" "$*" "$OFF"; }
