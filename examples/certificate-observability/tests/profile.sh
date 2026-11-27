#!/usr/bin/env bash
# profile.sh <both|principal-builder|ssl-engine-factory|native> [7.9.11|8.4.1] [--fresh]
#
# Starts (or switches) the demonstration platform in the observation-only profile: the Kafka nodes load the selected
# classes and no Certificate Guard code. --fresh also deletes the Kafka and inventory data (Docker volumes) first; the
# demo PKI in demo/state is kept (create it once with 'make setup').
source "$(dirname "$0")/lib.sh"
profile="${1:?usage: profile.sh <both|principal-builder|ssl-engine-factory|native> [cp-version] [--fresh]}"
cp="${2:-7.9.11}"
[[ "$cp" == --fresh ]] && cp=7.9.11
fresh=false; for a in "$@"; do [[ "$a" == --fresh ]] && fresh=true; done
use_cp "$cp"
use_profile "$profile"
[[ -f "$STATE/secrets/demo.env" ]] || die "no demo PKI yet: run 'make setup' first"
ls "$DEMO"/ext-observability/certguard-observability-*.jar >/dev/null 2>&1 || die "observability jar missing: run 'make build'"

say "${B}observation-only profile '$profile' on Confluent Platform $cp${OFF}"
note "  principal.builder.class  = $OBS_PRINCIPAL_BUILDER_CLASS"
note "  ssl.engine.factory.class = $OBS_SSL_ENGINE_FACTORY_CLASS"
if $fresh; then
  note "  deleting the platform's data (Kafka logs, inventory database)"
  dc down -v --remove-orphans >/dev/null 2>&1 || true
fi
mkdir -p "$STATE"/logs/{broker01,broker02,controller}
dc up -d --quiet-pull >"$STATE/up.log" 2>&1 || { cat "$STATE/up.log"; exit 1; }
"$DEMO/bin/wait-ready" 300 || exit 1
for t in finance hr; do "$DEMO/bin/onboard" "$DEMO/config/tenants/$t.yaml" >/dev/null || die "onboarding $t failed"; done
note "  tenants onboarded (topics, ACLs, registered certificates); inventory: http://localhost:3000"
for n in controller broker01 broker02; do
  line=$(docker logs "$(ctr "$n")" 2>&1 | grep -E "certificate observability started|certificate observation active" | tail -1)
  note "  $n: ${line:-no observation component loaded (native Kafka)}" | cut -c1-200
done
