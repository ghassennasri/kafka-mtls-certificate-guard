#!/usr/bin/env bash
# Shared helpers for the demo commands in bin/. Sourced, not executed.
set -uo pipefail
DEMO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STATE="$DEMO/state"
PKI_STATE="$STATE/pki"
POLICY_DIR="$STATE/policy"
COLLECTOR=http://127.0.0.1:8080/api/v1
OPENSSL=/opt/homebrew/opt/openssl@3/bin/openssl; [[ -x $OPENSSL ]] || OPENSSL=openssl

if [[ -t 1 || "${CERTGUARD_COLOR:-}" == 1 ]]; then B=$'\e[1m'; DIM=$'\e[2m'; RED=$'\e[31m'; GRN=$'\e[32m'; YEL=$'\e[33m'; CYN=$'\e[36m'; OFF=$'\e[0m'
else B=; DIM=; RED=; GRN=; YEL=; CYN=; OFF=; fi

say()  { printf '%s\n' "$*"; }
note() { printf '%s%s%s\n' "$DIM" "$*" "$OFF"; }
die()  { printf '%serror:%s %s\n' "$RED" "$OFF" "$*" >&2; exit 2; }

# docker compose with the demo password exported for interpolation
dc() {
  if [[ -f "$STATE/secrets/demo.env" ]]; then
    set -a; source "$STATE/secrets/demo.env"; set +a
  elif [[ "${1:-}" == down ]]; then
    export DEMO_PASSWORD=unused          # stopping the platform needs no secret, even when state/ is gone
  else
    die "no demo secrets yet: run 'make setup' first"
  fi
  # CERTGUARD_COMPOSE_EXTRA: extra compose files (colon-separated), e.g. the observation-only profile of examples/
  local extra=() f
  for f in ${CERTGUARD_COMPOSE_EXTRA:+${CERTGUARD_COMPOSE_EXTRA//:/ }}; do extra+=(-f "$f"); done
  docker compose --project-directory "$DEMO" --env-file "$DEMO/.env" -f "$DEMO/docker-compose.yml" ${extra[@]+"${extra[@]}"} "$@"
}

ctr() { echo "certguard-$1"; }                                   # service -> container name
host_ip() { case "$1" in
  broker01) echo 172.28.0.11;; broker02) echo 172.28.0.12;; controller) echo 172.28.0.21;; control-center) echo 172.28.0.40;;
  platform-admin) echo 172.28.0.50;; finance-app) echo 172.28.0.101;; hr-app) echo 172.28.0.102;; payment-app) echo 172.28.0.103;;
  rogue-host) echo 172.28.0.199;; *) echo "?";; esac; }

# identity metadata produced by the PKI scripts (public information only)
meta() { local f="$PKI_STATE/certs/$1/$1.json"; [[ -f $f ]] || die "unknown certificate '$1' (see state/pki/certs)"; jq -r "$2" "$f"; }
fp()   { meta "$1" .fingerprintSha256; }

# default host that legitimately holds an identity
home_of() { case "$1" in
  finance-app-rogue|app-claims-broker01) echo rogue-host;;
  finance-app*) echo finance-app;; hr-app*) echo hr-app;; payment-app*|shortlived-*|expiring-*) echo payment-app;;
  platform-admin) echo platform-admin;; control-center) echo control-center;;
  broker01*) echo broker01;; *) echo "";; esac; }

# listener an identity normally uses, and its port
default_listener() { case "$(meta "$1" .ca)" in infra-ca) echo INTERNAL;; admin-ca) echo ADMIN;; *) echo CLIENT;; esac; }
port_of() { case "$1" in CLIENT) echo 9093;; INTERNAL) echo 9094;; ADMIN) echo 9095;; CONTROLLER) echo 9096;; *) die "unknown listener $1";; esac; }

now_iso() { date -u +%Y-%m-%dT%H:%M:%S; }                    # no trailing Z: compares correctly with event timestamps
audit()   { cat "$STATE"/logs/broker0*/certificate-audit.jsonl 2>/dev/null; }

# run the demo client inside a container (JSON result on stdout)
demo_client() { local h="$1"; shift; docker exec "$(ctr "$h")" java -Xmx256m -jar /certguard/tools/demo-client.jar "$@" 2>/dev/null; }

# Kafka CLI as the platform team (ADMIN listener, CN=platform-admin)
admin_cli() {
  local tool="$1"; shift
  if [[ $tool == kafka-metadata-quorum ]]; then
    docker exec "$(ctr platform-admin)" kafka-metadata-quorum --bootstrap-server broker01.example.test:9095 --command-config /certguard/secrets/platform-admin.properties "$@"
  else
    docker exec "$(ctr platform-admin)" "$tool" --bootstrap-server broker01.example.test:9095 --command-config /certguard/secrets/platform-admin.properties "$@"
  fi
}

# current effective mode as reported by broker01's last health event
current_mode() { audit | jq -r 'select(.eventType=="EXTENSION_HEALTH" and .node.fqdn=="broker01.example.test") | .metrics.mode' 2>/dev/null | tail -1; }
