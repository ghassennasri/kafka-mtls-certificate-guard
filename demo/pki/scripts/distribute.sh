#!/usr/bin/env bash
# Copies to each machine of the demo only what that machine legitimately holds (state/secrets/<host>/):
#   Kafka nodes : their own keystore(s), truststores, credential files expected by the Confluent image
#   app hosts   : their own application keystores + a client properties file per identity
#   rogue-host  : the certificates an attacker was issued (finance-app-rogue, app-claims-broker01); stolen ones are
#                 added live with bin/steal
# Re-run after issuing a new identity (bin/ca issue does it automatically).
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
S="$(dirname "$GEN")/secrets"; mkdir -p "$S"
pw=$(password)
printf 'DEMO_PASSWORD=%s\n' "$pw" > "$S/demo.env"; chmod 600 "$S/demo.env"

node() { # node <host> <keystore-identity> [extra identities...]
  local h="$1" ks="$2"; shift 2; local d="$S/$h"; mkdir -p "$d"
  cp "$CERTS_DIR/$ks/$ks.p12" "$d/keystore.p12"
  for x in "$@"; do cp "$CERTS_DIR/$x/$x.p12" "$d/$x.p12"; done
  for f in keystore key truststore; do printf '%s' "$pw" > "$d/$f.creds"; done
  cp "$TRUST_DIR"/truststore-*.p12 "$d/"; chmod 600 "$d"/*.creds
}
props() { # props <host> <identity>
  local h="$1" id="$2" d="$S/$1"
  cat > "$d/$id.properties" <<EOF
security.protocol=SSL
ssl.keystore.type=PKCS12
ssl.keystore.location=/certguard/secrets/$id.p12
ssl.keystore.password=$pw
ssl.key.password=$pw
ssl.truststore.type=PKCS12
ssl.truststore.location=/certguard/secrets/truststore-shared.p12
ssl.truststore.password=$pw
ssl.endpoint.identification.algorithm=https
# fail fast in a live demo instead of retrying for minutes
request.timeout.ms=5000
delivery.timeout.ms=6000
max.block.ms=6000
linger.ms=0
EOF
}
host() { # host <host> <identities...>
  local h="$1"; shift; local d="$S/$h"; mkdir -p "$d"
  cp "$TRUST_DIR/truststore-shared.p12" "$d/"; printf '%s' "$pw" > "$d/password.txt"; chmod 600 "$d/password.txt"
  for id in "$@"; do [[ -f "$CERTS_DIR/$id/$id.p12" ]] || continue; cp "$CERTS_DIR/$id/$id.p12" "$d/"; props "$h" "$id"; done
}

node broker01   broker01 broker01-v2
node broker02   broker02
node controller controller
host broker01          # the broker host can also act as a client (used to show a renewed broker certificate)
host platform-admin    platform-admin
host control-center    control-center
host finance-app       finance-app-v1 finance-app-v2 finance-app-v3
host hr-app            hr-app
host payment-app       payment-app
host rogue-host        finance-app-rogue app-claims-broker01
# extra identities issued live with bin/ca issue land on the host given by their name prefix
for dir in "$CERTS_DIR"/*/; do
  id=$(basename "$dir")
  case "$id" in
    finance-app-v[4-9]*|finance-app-live*) host finance-app "$id";;
    hr-app-*) host hr-app "$id";;
    payment-app-*) host payment-app "$id";;
    shortlived-*|expiring-*) host payment-app "$id";;
  esac
done
log "secrets distributed under $S ($(ls "$S" | tr '\n' ' '))"
