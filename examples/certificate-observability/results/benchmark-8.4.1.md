# Overhead measurements: observation-only examples on Confluent Platform 8.4.1

Measured from 2026-11-26T14:06:39Z to 2026-11-26T14:13:51Z with `make obs-bench CP=8.4.1` (2 rounds, native then both examples in each).
Platform: the demonstration cluster on one machine (Apple M5 Max, Docker 18 CPUs, 16 GiB); broker JVM `openjdk version "25.0.5.1" 2026-11-17 LTS`, heap -Xmx768m.
Client: the finance-app container, broker01 CLIENT listener, full TLS handshakes (client session invalidated after each connection).

| Metric | Round | Native Kafka | Both examples |
|---|---|---|---|
| handshake p50 / p95 / p99 (ms), sequential | 1 | 48.51 / 54.574 / 56.867 | 48.193 / 53.506 / 54.9 |
| handshake mean (ms), sequential | 1 | 49.25 | 48.82 |
| connections per second, 16 threads | 1 | 326.1 | 302.7 |
| connection p95 (ms), 16 threads | 1 | 51.406 | 64.506 |
| broker01 CPU ms per connection | 1 | 3.887 | 5.912 |
| broker01 heap after full GC (MiB) | 1 | 241 | 251 |
| produce records/s (MB/s), acks=all | 1 | 32600 (31.8) | 33767 (33.0) |
| consume records/s (MB/s) | 1 | 143885 (140.5) | 135925 (132.7) |
| events lost under load (accepted vs stored) | 1 | - | 0 of 2000 (queue drops 0, export drops 0) |
| handshake p50 / p95 / p99 (ms), sequential | 2 | 48.3 / 53.474 / 57.585 | 48.297 / 53.714 / 56.678 |
| handshake mean (ms), sequential | 2 | 49.12 | 48.96 |
| connections per second, 16 threads | 2 | 327.6 | 321.5 |
| connection p95 (ms), 16 threads | 2 | 52.536 | 56.652 |
| broker01 CPU ms per connection | 2 | 4.127 | 4.847 |
| broker01 heap after full GC (MiB) | 2 | 242.5 | 246.4 |
| produce records/s (MB/s), acks=all | 2 | 27064 (26.4) | 43085 (42.1) |
| consume records/s (MB/s) | 2 | 145388 (142.0) | 177268 (173.1) |
| events lost under load (accepted vs stored) | 2 | - | 0 of 2000 (queue drops 0, export drops 0) |
