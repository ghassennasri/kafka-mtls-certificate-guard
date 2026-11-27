#!/usr/bin/env bash
# benchmark.sh [7.9.11|8.4.1] [rounds] : overhead of the observation-only examples, measured, native Kafka vs both examples.
#
# For each round and each profile (native, then both), on broker01's CLIENT listener, from the finance-app host:
#   - handshake latency: 500 sequential full TLS handshakes (+ ApiVersions, so the broker resolves the principal)
#   - connection rate: 2000 connections over 16 threads; broker01 CPU time consumed during that run (cgroup cpu.stat)
#   - broker01 heap after a full GC
#   - produce and consume throughput (kafka-producer-perf-test / kafka-consumer-perf-test, 200 000 x 1 KiB records)
#   - with the examples: events lost under load (connections accepted vs PRINCIPAL_RESOLVED stored by the inventory)
# The demonstration platform runs on one laptop: absolute numbers say little, the native/observing difference is the
# result, and differences within the round-to-round spread are noise. Results: results/benchmark-<cp>.md
source "$(dirname "$0")/lib.sh"
cp="${1:-7.9.11}"; rounds="${2:-2}"
use_cp "$cp"
mkdir -p "$RESULTS_DIR"
OUT="$RESULTS_DIR/benchmark-$cp.tsv"; : > "$OUT"
T_START=$(date -u +%FT%TZ)
now() { python3 -c 'import datetime; print(datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z")'; }

cpu_usec() { docker exec "$(ctr broker01)" cat /sys/fs/cgroup/cpu.stat 2>/dev/null | awk '/^usage_usec/ {print $2}'; }
# live heap of broker01 over JMX after a full GC (the 8.x image has no jcmd); JMX is enabled by the observation profile
heap_mb() {
  docker exec "$(ctr finance-app)" java -Xmx128m -jar /certguard/tools/demo-client.jar jmx --host broker01.example.test --port 9999 --gc 2>/dev/null \
    | jq -r '.heapUsedBytes / 1048576 * 10 | round / 10'
}
perf_produce() {
  docker exec "$(ctr finance-app)" kafka-producer-perf-test --topic finance.transactions --num-records 200000 --record-size 1024 --throughput -1 \
    --producer.config /certguard/secrets/finance-app-v1.properties --producer-props bootstrap.servers=broker01.example.test:9093 acks=all linger.ms=5 2>/dev/null | tail -1
}
perf_consume() {
  docker exec "$(ctr finance-app)" kafka-consumer-perf-test --bootstrap-server broker01.example.test:9093 --topic finance.transactions --messages 200000 \
    --consumer.config /certguard/secrets/finance-app-v1.properties --group "finance-perf-$RANDOM" --timeout 60000 2>/dev/null | tail -1
}
rate() { awk '{gsub(/[()]/, "", $2); printf "%.0f (%.1f)", $1, $2}'; }   # "47247.8 (46.14)" -> "47248 (46.1)"
put() { printf '%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4" >> "$OUT"; printf '  %-12s round %s  %-44s %s\n' "$2" "$1" "$3" "$4"; }

for round in $(seq 1 "$rounds"); do
  for profile in native both; do
    section "round $round: $profile (CP $cp)"
    fresh=""; [[ $round == 1 && $profile == native ]] && fresh=--fresh     # data volumes of one CP version only
    "$OBS/tests/profile.sh" "$profile" "$cp" $fresh >/dev/null || die "profile $profile did not start"
    bench finance-app-v1 finance-app CLIENT 100 4 --api-versions >/dev/null           # warm-up (JIT, caches)
    r=$(bench finance-app-v1 finance-app CLIENT 500 1 --api-versions)
    put "$round" "$profile" "handshake p50 / p95 / p99 (ms), sequential" "$(jq -r '"\(.p50Ms) / \(.p95Ms) / \(.p99Ms)"' <<<"$r")"
    put "$round" "$profile" "handshake mean (ms), sequential" "$(jq -r .meanMs <<<"$r")"
    sleep 2; h0=$(health_of broker01); c0=$(cpu_usec); t0=$(now)
    r=$(bench finance-app-v1 finance-app CLIENT 2000 16 --api-versions)
    c1=$(cpu_usec); t1=$(now)
    ok=$(jq -r .ok <<<"$r")
    put "$round" "$profile" "connections per second, 16 threads" "$(jq -r .connectionsPerSecond <<<"$r")"
    put "$round" "$profile" "connection p95 (ms), 16 threads" "$(jq -r .p95Ms <<<"$r")"
    put "$round" "$profile" "broker01 CPU ms per connection" "$(awk -v a="$c0" -v b="$c1" -v n="$ok" 'BEGIN {printf "%.3f", (b - a) / 1000 / n}')"
    if [[ "$profile" == both ]]; then
      sleep 12
      stored=$(pg "SELECT count(*) FROM certificate_observations WHERE event_type='PRINCIPAL_RESOLVED' AND node_fqdn='broker01.example.test' AND host(source_ip)='$(host_ip finance-app)' AND observed_at > '$t0' AND observed_at <= timestamptz '$t1' + interval '1 second'")
      h1=$(health_of broker01)
      put "$round" "$profile" "events lost under load (accepted vs stored)" "$((ok - stored)) of $ok (queue drops $(( $(jq -r .dropped <<<"$h1") - $(jq -r .dropped <<<"$h0") )), export drops $(( $(jq -r .exportDropped <<<"$h1") - $(jq -r .exportDropped <<<"$h0") )))"
    fi
    put "$round" "$profile" "broker01 heap after full GC (MiB)" "$(heap_mb)"
    p=$(perf_produce)
    put "$round" "$profile" "produce records/s (MB/s), acks=all" "$(sed -E 's/.* ([0-9.]+) records\/sec \(([0-9.]+) MB\/sec\).*/\1 (\2)/' <<<"$p" | rate)"
    c=$(perf_consume)
    put "$round" "$profile" "consume records/s (MB/s)" "$(awk -F', *' '{printf "%s (%s)", $6, $4}' <<<"$c" | rate)"
  done
done

"$OBS/tests/profile.sh" both "$cp" >/dev/null
jvm=$(docker exec "$(ctr broker01)" java -version 2>&1 | head -1)
host="$(sysctl -n machdep.cpu.brand_string 2>/dev/null || uname -m), Docker $(docker info --format '{{.NCPU}} CPUs, {{.MemTotal}}' 2>/dev/null | awk '{printf "%s %s %.0f GiB", $1, $2, $3/1073741824}')"
{
  echo "# Overhead measurements: observation-only examples on Confluent Platform $cp"
  echo
  echo "Measured from $T_START to $(date -u +%FT%TZ) with \`make obs-bench CP=$cp\` ($rounds rounds, native then both examples in each)."
  echo "Platform: the demonstration cluster on one machine ($host); broker JVM \`$jvm\`, heap -Xmx768m."
  echo "Client: the finance-app container, broker01 CLIENT listener, full TLS handshakes (client session invalidated after each connection)."
  echo
  echo "| Metric | Round | Native Kafka | Both examples |"
  echo "|---|---|---|---|"
  for round in $(seq 1 "$rounds"); do
    awk -F'\t' -v r="$round" '$1 == r {print $3}' "$OUT" | awk '!seen[$0]++' | while read -r metric; do
      n=$(awk -F'\t' -v r="$round" -v m="$metric" '$1 == r && $2 == "native" && $3 == m {print $4}' "$OUT")
      b=$(awk -F'\t' -v r="$round" -v m="$metric" '$1 == r && $2 == "both" && $3 == m {print $4}' "$OUT")
      echo "| $metric | $round | ${n:--} | ${b:--} |"
    done
  done
} > "$RESULTS_DIR/benchmark-$cp.md"
section "results/benchmark-$cp.md written"
