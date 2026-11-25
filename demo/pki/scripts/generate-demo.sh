#!/usr/bin/env bash
# Creates the simulated corporate PKI and every identity used in the demo, then lays out what each machine holds.
# The Kafka platform team never receives a CA private key: only keystores of its own machines, public CA
# certificates and CRLs. Each application host receives only its own keystores.
# Usage: generate-demo.sh [--force]
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
FORCE=${1:-}
if [[ "$FORCE" == "--force" ]]; then rm -rf "${GEN:?}"; fi
"$PKI_ROOT/scripts/init-ca.sh" ${FORCE:+--force}
issue() { local id="$1"; shift; [[ -f "$CERTS_DIR/$id/$id.json" ]] || "$PKI_ROOT/scripts/issue.sh" "$id" "$@"; }
D=example.test

# --- Kafka machines (Infrastructure CA): CN = FQDN, used as client AND server certificate ---
issue broker01     --cn broker01.$D   --ca infra-ca --profile machine --ou "Kafka Brokers"     --san "DNS:broker01.$D"
issue broker01-v2  --cn broker01.$D   --ca infra-ca --profile machine --ou "Kafka Brokers"     --san "DNS:broker01.$D"
issue broker02     --cn broker02.$D   --ca infra-ca --profile machine --ou "Kafka Brokers"     --san "DNS:broker02.$D"
issue controller   --cn controller.$D --ca infra-ca --profile machine --ou "Kafka Controllers" --san "DNS:controller.$D"

# --- Applications (Application CA): CN = application identity ---
issue finance-app-v1    --cn finance-app --ou Finance  --san "DNS:finance-app.$D"
issue finance-app-v2    --cn finance-app --ou Finance  --san "DNS:finance-app.$D"
issue finance-app-v3    --cn finance-app --ou Finance  --san "DNS:finance-app.$D"
issue hr-app            --cn hr-app      --ou HR       --san "DNS:hr-app.$D"
issue payment-app       --cn payment-app --ou Payments --san "DNS:payment-app.$D" --days 5      # expires soon (Q4)
# issued by the same corporate CA to someone who is not the finance team (Q3)
issue finance-app-rogue --cn finance-app --ou Finance  --san "DNS:finance-app.$D"
# an application certificate that carries a broker's name (Q3: reserved identity)
issue app-claims-broker01 --cn broker01.$D --ou Applications --san "DNS:broker01.$D"

# --- Administration (Administration CA) ---
issue platform-admin --cn platform-admin --ca admin-ca --ou Platform --san "DNS:platform-admin.$D"
issue control-center --cn control-center --ca admin-ca --ou Platform --san "DNS:control-center.$D"

"$PKI_ROOT/scripts/truststores.sh"
"$PKI_ROOT/scripts/distribute.sh"
