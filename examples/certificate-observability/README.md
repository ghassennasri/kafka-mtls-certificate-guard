# Certificate observability examples (Q4)

This is a lighter, independent example for Q4: two Kafka extensions that only report which client certificates the
brokers validate, reject and authenticate. Kafka keeps making every authentication and authorisation decision. The
analysis runs outside Kafka, in the [inventory service](../../docs/inventory-service.md) and its Grafana dashboards:
inventory, expiry, rotation, duplicate names, unexpected addresses, revocation through CRLs and alerts. Like everything
in this repository, it is example code
([limitations and supportability](../../README.md#limitations-and-supportability)).

| Class | Extension point | Reports |
|---|---|---|
| [`CertificateObservabilityPrincipalBuilder`](src/main/java/io/confluent/csta/certguard/observability/CertificateObservabilityPrincipalBuilder.java) | `principal.builder.class` | `PRINCIPAL_RESOLVED`: a connection completed its handshake and Kafka resolved its principal |
| [`CertificateObservabilitySslEngineFactory`](src/main/java/io/confluent/csta/certguard/observability/CertificateObservabilitySslEngineFactory.java) | `ssl.engine.factory.class` | `CERTIFICATE_VALIDATION_SUCCEEDED` / `_FAILED`: what Kafka's own trust manager decided, with the JDK's reason for a rejection |

Each class works on its own, and running both gives the most detail. They are packaged in one jar,
`certguard-observability-<version>.jar`. The jar does not contain, load or reference any code of the enforcement
examples ([test](src/test/java/io/confluent/csta/certguard/observability/StructureTest.java)).

## Compared with the enforcement examples

| | Enforcement examples ([architecture](../../docs/architecture.md)) | Observation-only examples |
|---|---|---|
| Authentication decisions | Kafka's, plus an optional policy and broker-side CRL checks | Kafka's only: no reject, accept, downgrade or disconnect |
| Code in the broker | About 2,000 lines: policy, CRLs, session registry, SSLEngine wrapper, audit file | About 1,300 lines: capture on the network thread, parsing and export on one background thread |
| Revocation, established connections | Checked in the broker; open connections re-evaluated and terminated | Checked by the inventory only, after the fact; connections never touched |

The observation-only examples detect and alert; they do not prevent anything.

## How it plugs into Kafka authentication

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant E as SSLEngine (JDK, created by Kafka's DefaultSslEngineFactory)
    participant T as Kafka's trust manager (PKIX)
    participant O as Observing decorator
    participant P as Kafka principal builder (DefaultKafkaPrincipalBuilder)
    participant B as Observing principal builder
    participant Q as Bounded queue

    C->>E: ClientHello ... Certificate
    E->>O: checkClientTrusted(chain, engine)
    O->>T: checkClientTrusted(chain, engine)
    alt chain rejected
        T-->>O: CertificateException
        O->>Q: offer(CERTIFICATE_VALIDATION_FAILED, native reason)
        O-->>E: same exception, unchanged
        E-->>C: TLS alert, handshake fails
    else chain accepted
        T-->>O: returns
        O->>Q: offer(CERTIFICATE_VALIDATION_SUCCEEDED)
        O-->>E: returns
        E-->>C: handshake continues (it can still fail, e.g. CertificateVerify)
        C->>B: first request: Kafka asks for the connection's principal
        B->>P: build(SslAuthenticationContext)
        P-->>B: User:finance-app
        B->>Q: offer(PRINCIPAL_RESOLVED), once per connection
        B-->>C: User:finance-app, unchanged (ACLs apply as usual)
    end
```

* **SSL engine factory.** It extends Kafka's `DefaultSslEngineFactory` and changes one thing: the trust manager
  algorithm it requests becomes `CertGuardObserving-<ssl.trustmanager.algorithm>`. A small JCA provider resolves that
  name to the native trust manager factory plus a decorator. Everything else stays Kafka's: keystores, truststores,
  protocols, cipher suites, `ssl.client.auth`, SSLEngine creation and dynamic reconfiguration. The SSLEngine is not
  wrapped. The approach follows Kafka's `CommonNameLoggingSslEngineFactory`
  ([KAFKA-15273](https://issues.apache.org/jira/browse/KAFKA-15273)) but uses public APIs only, because Kafka's own
  hook (`getTrustManagers(SecurityStore, String)`) takes a package-private type.
* **Principal builder.** It builds the principal with Kafka's `DefaultKafkaPrincipalBuilder` and the broker's
  mapping rules, returns it unchanged, and delegates principal serialisation (KRaft forwarding). Kafka creates one
  instance per connection, so a flag on the instance gives one event per connection. That holds whether `build()` runs
  once (Confluent Platform) or on every request (Apache Kafka).
* **Correlation.** When both run on a node, the trust manager hands the connection identifier and source port to the
  principal builder. It uses a weak, size-capped map keyed by the TLS session. A connection is counted once: the
  validation event counts 0 and the principal event 1. A validation whose handshake later fails counts 0.

## From the broker to the inventory

```mermaid
flowchart LR
    subgraph broker["Broker or controller JVM"]
        tm["Observing trust manager<br/>(network thread)"] -- "offer(): never blocks<br/>full queue = dropped + counted" --> q[("Bounded queue<br/>10 000 observations")]
        pb["Observing principal builder<br/>(network thread)"] -- "offer()" --> q
        lim["Failure admission<br/>100 rejections/s"] -.-> tm
        q --> ex["Exporter thread<br/>parse certificates, JSON,<br/>merge identical rejections"]
        ex -- "batch, timeout 3 s, retries with<br/>backoff (about 90 s), then dropped + counted" --> http(["HTTP sink"])
        ex -- "optional" --> log(["Log sink: one JSON line per event"])
    end
    http --> inv["Inventory service<br/>POST /api/v1/events"]
    log -.-> pipe["Log pipeline"] -.-> inv
    inv --> pg[("PostgreSQL")]
    crl["CA CRL endpoints"] --> inv
    pg --> graf["Grafana: 5 dashboards"]
```

The network thread only stores references (the certificate chain and a few strings) and returns. Certificate
parsing, fingerprints and JSON happen on the exporter thread.

Event types, `count`, correlation fields and claimed identities are described in the
[event format](../../docs/event-schema.md#fields-specific-to-the-observation-only-examples). Unknown values are
absent, never guessed. Events from different nodes are not correlated.

## Configuration

Laboratory configurations, with the jar on the broker classpath:

```properties
# both examples
principal.builder.class=io.confluent.csta.certguard.observability.CertificateObservabilityPrincipalBuilder
ssl.engine.factory.class=io.confluent.csta.certguard.observability.CertificateObservabilitySslEngineFactory
# principal builder only: accepted connections only, no rejected handshakes, no source port
# SSL engine factory only: validations and rejections; a validation counts as the connection
# native Kafka: neither property
```

Pipeline settings use the prefix `certguard.observability.`. They are read once per JVM, and the first configured
instance wins
([`ObservabilityConfig`](src/main/java/io/confluent/csta/certguard/observability/common/ObservabilityConfig.java)).

| Setting | Default | Meaning |
|---|---|---|
| `collector.url` / `exporter` | none / `http` if a URL is set, else `log` | Inventory endpoint; `http`, `log` or `http,log` |
| `queue.capacity` | 10000 | Observations in memory; beyond that, dropped and counted |
| `batch.size` / `batch.linger.ms` / `export.timeout.ms` | 500 / 500 / 3000 | Batching and HTTP timeout |
| `export.max.retries` / `export.retry.backoff.ms` | 8 / 500 | Retries of a failed batch, backoff doubling up to 30 s (about 90 s in all), then dropped and counted |
| `failures.max.per.second` | 100 | Rejected handshakes captured per second per JVM; the rest are only counted |
| `failures.aggregation.window.ms` | 60000 (laboratory: 10000) | Identical rejections merged into one event per window |
| `health.interval.ms` / `shutdown.timeout.ms` | 30000 / 5000 | Health event period; time to send queued events at shutdown |
| `include.pem` / `node.fqdn` | true / host name | Include the public certificate; node name |

The SSL engine factory needs one hint per listener:
`listener.name.<listener>.certguard.observability.listener.name=<LISTENER>`. When the listener cannot be determined
unambiguously, events carry no listener. The log sink writes through the logger
`io.confluent.csta.certguard.observability.events` at INFO.

## Running it

The demonstration platform has an observation-only profile,
[`docker-compose.observability.yml`](configuration/docker-compose.observability.yml). The controller and the brokers
get a complete environment of their own, with no enforcement setting and only this jar on their classpath. The
inventory service, PostgreSQL, the CRL server and Grafana are unchanged.

```bash
make setup                                  # once: build, demo PKI
make obs-up PROFILE=both CP=7.9.11          # or principal-builder, ssl-engine-factory, native; CP=8.4.1
make obs-test CP=7.9.11                     # laboratory scenario tests (about 10 minutes)
make obs-bench CP=7.9.11                    # overhead measurements (about 10 minutes)
```

`CP=8.4.1` adds [`docker-compose.cp8.yml`](configuration/docker-compose.cp8.yml), which covers the differences of
the 8.x images:

* credential files required by the configure script;
* no Confluent Metrics Reporter;
* no legacy Control Center.

The jar is the same. The test scripts are in [`tests/`](tests).

## Failure isolation

| Situation | What happens |
|---|---|
| Kafka rejects a certificate or the native principal builder throws | The same exception reaches Kafka unchanged |
| The observation code fails | Caught, counted (`observationErrors`), logged at most once a minute; the native result is returned |
| Invalid settings | Observation disabled for the JVM; both classes behave like Kafka's defaults |
| The decorator cannot be installed on a listener | That listener is configured natively, with an error log |
| Inventory unreachable | The current batch is retried for about 90 s while new observations queue, then dropped and counted. A full queue drops new observations. Network threads never wait |
| Authentication failure storm | At most `failures.max.per.second` rejections enter the queue; identical ones are merged with exact counts |
| PostgreSQL or a CRL endpoint down | No effect on Kafka: the broker never talks to them |

Counters (`EXTENSION_HEALTH` events and JMX `io.confluent.csta.certguard.observability:type=CertificateObservability`)
include `dropped`, `exportDropped`, `failuresRateLimited`, `buildCalls`, `observationErrors` and `selfChecksIgnored`
(Kafka's in-memory keystore checks, which are not connections).

## Version compatibility

| | Confluent Platform 7.9.11 | Confluent Platform 8.4.1 |
|---|---|---|
| Compiled against | `kafka-clients 7.9.11-ccs`, Java release 17 | same jar |
| Broker JVM in the image | Temurin 17 | Temurin 25 |
| Principal resolved once per connection | yes (`buildCalls` = principal events, measured) | yes |
| Trust manager obtained through `ssl.trustmanager.algorithm` | yes (Kafka classes inspected) | yes |
| TLS session resumption by the laboratory brokers | none observed, natively or with the examples | same |

The Apache Kafka authenticator (also in `kafka-clients -ccs`) calls `build()` on every request; the per-connection
flag covers it (unit-tested). Unit tests run on JDK 17 and JDK 27. No other version was tested.

## Dashboards

The five inventory dashboards are reused. Expiry, CRL revocation, rotation, duplicate names, unexpected addresses and
alerts work unchanged, because the inventory computes them from certificate data. These panels changed:

| Dashboard | Panel | With the observation-only examples |
|---|---|---|
| Certificate Security Center | Rejected auth attempts (24h) | Adapted: also counts `CERTIFICATE_VALIDATION_FAILED` |
| Certificate Security Center | Certificate inventory | `last_policy_decision` column empty |
| Certificate detail | Certificate Guard decision | Adapted: shows `none (observation only)` |
| Certificate detail | Broker / listener history | Adapted: `authenticated` counts `PRINCIPAL_RESOLVED`, `rejected` sums `CERTIFICATE_VALIDATION_FAILED`; `heartbeats` stays 0 |
| Certificate detail | Recent observations | Adapted: `claimed_principal` column (a claim, not an authenticated identity); policy columns empty |
| Security alerts | Rejected authentication events over time | Adapted: also sums `CERTIFICATE_VALIDATION_FAILED` |
| Infrastructure health | Latest extension health per node | Adapted: mode `OBSERVATION_ONLY`; policy version and CRL snapshot empty |

Some information exists only with the enforcement examples:

* policy decisions;
* broker-side revocation and CRL snapshot;
* termination, close events and heartbeats.

Rejections that happen before the trust manager runs are invisible to both. A last-seen time is the last report, not
an open connection. A "revoked certificate used" or "unexpected address" alert means that Kafka accepted the
connection; only `CERTIFICATE_VALIDATION_FAILED` is a rejection made by Kafka.

## Tests and results

Testing ran at two levels:

* **Unit tests:** 39 in this module and 5 in the inventory service. They use real TLS 1.2 and 1.3 handshakes in
  memory, without a broker.
* **Laboratory scenario tests** (`make obs-test`): 34 live checks on the demonstration cluster (one KRaft controller,
  two brokers, mTLS on every listener). Each check compares against, or relies on, what Kafka itself decided.

| Area | Unit tests | Live checks (both CP versions) |
|---|---|---|
| Principal identical to Kafka's; same handshake and produce outcome as native Kafka in 8 cases | yes | A1, N1 |
| Expired certificate, untrusted CA | yes | A3, A4, A5 |
| Invalid chain; validation passed but handshake failed | yes | not run live |
| Rotation, duplicate CN, unexpected source IP, ACL denial not counted as authentication failure | | A6, A7, A8, A10 |
| Inventory, PostgreSQL or CRL endpoint unavailable | inventory only | O1–O4, D1–D2, X1–X2 |
| Queue saturation, concurrency, failure storm (3,000 rejected handshakes) | yes | C1, S1–S3 |
| Long-lived connections, TLS 1.2 and 1.3, TLS session resumption | yes | L1, P, R1 |
| KRaft forwarding, rolling restart, truststore reconfiguration, inter-broker and controller listeners | partly | K1, RR1, RC1–RC2, A9 |
| Each example alone; no dependency on the enforcement examples | structure test | E1, E2, separate profile |

Each check's evidence is in [results/acceptance-7.9.11.md](results/acceptance-7.9.11.md) and
[results/acceptance-8.4.1.md](results/acceptance-8.4.1.md).

**Observed results.** All 34 live checks passed on CP 7.9.11 and on CP 8.4.1, with the same jar:

* **Native comparison and counting.** Outcomes matched native Kafka, and each connection was counted once.
* **Rejections.** They carried the JDK's reason and only a claimed identity.
* **Failure storm.** The broker counted all 3,000 rejected handshakes. Only 300 (7.9.11) and 600 (8.4.1) entered the
  queue, reported as 2 events with exact counts, and the cluster kept serving.
* **Inventory outage.** An outage of about 30 s lost no event.
* **Other outages.** PostgreSQL and CRL outages had no observed effect on Kafka.
* **Reconfiguration and restarts.** Observation came back after a truststore reconfiguration and after a rolling
  restart.

**Not verified:**

* invalid chains and failed handshakes after validation, on a live broker;
* TLS session resumption on a live broker: the laboratory brokers never resumed a session, natively or with the
  examples;
* the log exporter with a real log pipeline;
* soak tests, multi-host clusters and FIPS provider configurations;
* other CP versions.

## Measured overhead

The overhead was measured with `make obs-bench`. There were two rounds per version, each running native Kafka and
then both examples, with all containers on one laptop (Apple M5 Max, Docker with 18 CPUs). Full results:
[results/benchmark-7.9.11.md](results/benchmark-7.9.11.md), [results/benchmark-8.4.1.md](results/benchmark-8.4.1.md).

| Metric (broker01, CLIENT listener), round 1 / round 2 | CP 7.9.11 native | CP 7.9.11 both examples | CP 8.4.1 native | CP 8.4.1 both examples |
|---|---|---|---|---|
| Full TLS handshake + ApiVersions, sequential, mean | 47.5 / 47.9 ms | 47.8 / 47.8 ms | 49.3 / 49.1 ms | 48.8 / 49.0 ms |
| Connections per second, 16 client threads | 330 / 333 | 331 / 329 | 326 / 328 | 303 / 322 |
| Connection p95, 16 client threads | 52.8 / 51.0 ms | 54.0 / 53.2 ms | 51.4 / 52.5 ms | 64.5 / 56.7 ms |
| Broker CPU time per connection | 3.44 / 3.26 ms | 4.20 / 3.80 ms | 3.89 / 4.13 ms | 5.91 / 4.85 ms |
| Broker live heap after a full GC | 248 / 249 MiB | 253 / 246 MiB | 241 / 243 MiB | 251 / 246 MiB |
| Events lost, 2,000 connections in 6 s | | 0 / 0 | | 0 / 0 |

What these laptop measurements show:

* **Latency.** Sequential handshake latency showed no measurable difference.
* **CPU.** Broker CPU per new connection rose by about 0.5–0.8 ms on 7.9.11 and 0.7–2.0 ms on 8.4.1. It is paid per
  connection, not per request.
* **Concurrency.** Under 16 concurrent connection attempts on 8.4.1, connection rate dropped by 7 % (round 1) and 2 %
  (round 2), with a higher p95. On 7.9.11 the difference stayed within the spread between rounds.
* **Heap and throughput.** Heap stayed within a few MiB. Produce and consume throughput showed no consistent
  difference.

Not measured: separate hosts, sustained connection churn, large chains, GC pauses, a full queue under load.

## Limitations and residual risks

* **Detection, not prevention.** A revoked, stolen or duplicate-name certificate that Kafka accepts is only reported
  afterwards; the connection proceeds.
* **Not risk-free.** The code makes no security decision, but it runs in the broker JVM and on Kafka's network threads.
  Its bugs, memory and CPU use affect the broker. Resources are bounded (fixed queue, one thread, capped handshake map)
  and were measured on a laptop only.
* **Invisible rejections.** Rejections before the trust manager runs are invisible: no client certificate, protocol or
  cipher mismatch. A standard Java client does not send a certificate whose issuer the listener does not list.
* **Event loss.** Events are lost when the inventory stays unreachable beyond the retry budget or the queue fills.
  Nothing is kept on disk. Losses are counted.
* **Last seen.** It records the last connection opened with the certificate, not whether a connection is still open.
  A resumed TLS session produces no validation event (`tls.handshakeObserved=false`).
* **Dependencies.** Listener detection relies on per-listener hints and on how Kafka 7.9 and 8.4 pass listener settings.
  The JCA provider (`CertGuardObserving-*`) needs validation under restricted provider lists such as FIPS.
  `DefaultKafkaPrincipalBuilder`, `SslPrincipalMapper` and `DefaultSslEngineFactory` are not part of Kafka's
  documented API, so each upgrade needs the tests run again.

## Source references

| What | Where |
|---|---|
| Kafka's own builder and mapping rules, shared pipeline | [`CertificateObservabilityPrincipalBuilder.configure`](src/main/java/io/confluent/csta/certguard/observability/CertificateObservabilityPrincipalBuilder.java#L61) |
| Native principal returned unchanged; observation isolated after it | [`build`](src/main/java/io/confluent/csta/certguard/observability/CertificateObservabilityPrincipalBuilder.java#L75) |
| One `PRINCIPAL_RESOLVED` per connection, hand-over from the trust manager | [`observe`](src/main/java/io/confluent/csta/certguard/observability/CertificateObservabilityPrincipalBuilder.java#L87) |
| Kafka's principal serde (KRaft forwarding) | [`serialize` / `deserialize`](src/main/java/io/confluent/csta/certguard/observability/CertificateObservabilityPrincipalBuilder.java#L135) |
| `DefaultSslEngineFactory` with the observing trust manager algorithm, native fallback | [`CertificateObservabilitySslEngineFactory.configure`](src/main/java/io/confluent/csta/certguard/observability/CertificateObservabilitySslEngineFactory.java#L47) |
| Same rebuild decisions as the native factory | [`shouldBeRebuilt`](src/main/java/io/confluent/csta/certguard/observability/CertificateObservabilitySslEngineFactory.java#L74) |
| Native decision first, exception rethrown unchanged | [`ObservingTrustManager.checkClientTrusted`](src/main/java/io/confluent/csta/certguard/observability/ssl/ObservingTrustManager.java#L48) |
| What is captured on the network thread | [`ObservingTrustManager.observe`](src/main/java/io/confluent/csta/certguard/observability/ssl/ObservingTrustManager.java#L88) |
| Native trust managers, decorated; provider answering only `CertGuardObserving-*` | [`engineGetTrustManagers`](src/main/java/io/confluent/csta/certguard/observability/ssl/ObservingTrustManagerFactory.java#L84), [`ObservingProvider.getService`](src/main/java/io/confluent/csta/certguard/observability/ssl/ObservingTrustManagerFactory.java#L104) |
| The only call made on network threads | [`ObservationExporter.offer`](src/main/java/io/confluent/csta/certguard/observability/common/ObservationExporter.java#L80) |
| Merging of identical rejections; bounded retries, drops counted | [`convert`](src/main/java/io/confluent/csta/certguard/observability/common/ObservationExporter.java#L142), [`export`](src/main/java/io/confluent/csta/certguard/observability/common/ObservationExporter.java#L192) |
| One pipeline per JVM, disabled on bad settings; admission control during storms | [`ObservationRuntime.get`](src/main/java/io/confluent/csta/certguard/observability/common/ObservationRuntime.java#L48), [`admitFailure`](src/main/java/io/confluent/csta/certguard/observability/common/ObservationRuntime.java#L92) |
| Weak, capped hand-over between the two extensions | [`HandshakeRegistry`](src/main/java/io/confluent/csta/certguard/observability/common/HandshakeRegistry.java) |
| The event format | [`Observation.toEvent`](src/main/java/io/confluent/csta/certguard/observability/common/Observation.java#L58) |
