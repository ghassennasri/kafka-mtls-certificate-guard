# Overhead measurements: observation-only examples on Confluent Platform 7.9.11

Measured from 2026-11-26T13:52:58Z to 2026-11-26T13:59:35Z with `make obs-bench CP=7.9.11` (2 rounds, native then both examples in each).
Platform: the demonstration cluster on one machine (Apple M5 Max, Docker 18 CPUs, 16 GiB); broker JVM `openjdk version "17.0.21.1" 2026-11-17`, heap -Xmx768m.
Client: the finance-app container, broker01 CLIENT listener, full TLS handshakes (client session invalidated after each connection).

| Metric | Round | Native Kafka | Both examples |
|---|---|---|---|
| handshake p50 / p95 / p99 (ms), sequential | 1 | 46.656 / 52.372 / 55.381 | 47.005 / 53.073 / 55.42 |
| handshake mean (ms), sequential | 1 | 47.54 | 47.77 |
| connections per second, 16 threads | 1 | 329.5 | 330.7 |
| connection p95 (ms), 16 threads | 1 | 52.762 | 54.018 |
| broker01 CPU ms per connection | 1 | 3.437 | 4.195 |
| broker01 heap after full GC (MiB) | 1 | 247.8 | 253.3 |
| produce records/s (MB/s), acks=all | 1 | 47248 (46.1) | 56022 (54.7) |
| consume records/s (MB/s) | 1 | 195503 (190.9) | 177744 (173.6) |
| events lost under load (accepted vs stored) | 1 | - | 0 of 2000 (queue drops 0, export drops 0) |
| handshake p50 / p95 / p99 (ms), sequential | 2 | 47.117 / 53.496 / 57.577 | 47.088 / 52.793 / 55.572 |
| handshake mean (ms), sequential | 2 | 47.93 | 47.82 |
| connections per second, 16 threads | 2 | 332.9 | 329.1 |
| connection p95 (ms), 16 threads | 2 | 51.024 | 53.151 |
| broker01 CPU ms per connection | 2 | 3.264 | 3.795 |
| broker01 heap after full GC (MiB) | 2 | 248.7 | 246.4 |
| produce records/s (MB/s), acks=all | 2 | 56980 (55.6) | 56085 (54.8) |
| consume records/s (MB/s) | 2 | 181608 (177.4) | 184788 (180.5) |
| events lost under load (accepted vs stored) | 2 | - | 0 of 2000 (queue drops 0, export drops 0) |
