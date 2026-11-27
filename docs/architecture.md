# Architecture

The repository contains two independent kinds of broker-side examples. Both plug into the same two public Kafka
extension points, `ssl.engine.factory.class` and `principal.builder.class`, so a broker runs one kind or the other.
Both send certificate events to the same external inventory service.

* **A. Certificate security enforcement examples** ([`java/certguard-broker`](../java/certguard-broker)) add a
  certificate policy and broker-side CRL checks to Kafka's authentication. They illustrate Q1–Q3 and also report
  events for Q4.
* **B. Lightweight certificate observability examples**
  ([`examples/certificate-observability`](../examples/certificate-observability/README.md)) only report what Kafka
  decided, with no policy. They illustrate Q4 only.

```mermaid
flowchart LR
    client["Client certificate"] --> tls["TLS handshake<br/>listener truststore (native JSSE)"]
    tls --> pb["Principal resolution<br/>ssl.principal.mapping.rules (native)"]
    pb --> acl["Authorizer and ACLs (native, unchanged)"]
    subgraph A["A. Enforcement examples (one jar)"]
        a1["CertGuardSslEngineFactory<br/>trust manager + SSLEngine wrapper"]
        a2["CertGuardPrincipalBuilder<br/>policy decision"]
        a3["Policy file, CRL snapshot,<br/>open-connection registry"]
    end
    subgraph B["B. Observation-only examples (separate jar)"]
        b1["CertificateObservabilitySslEngineFactory<br/>trust manager decorator"]
        b2["CertificateObservabilityPrincipalBuilder"]
    end
    tls -. "A or B" .- a1 & b1
    pb -. "A or B" .- a2 & b2
    A -- "events (async)" --> inv["Inventory service<br/>(outside Kafka)"]
    B -- "events (async)" --> inv
    inv --> pg[("PostgreSQL")] --> graf["Grafana"]
```

## 1. Where each example acts

| Stage | Native Kafka | A. Enforcement examples | B. Observation-only examples |
|---|---|---|---|
| Certificate validation (TLS handshake) | JSSE PKIX validation against the listener's truststore | Trust manager wrapped: reports refused chains and, optionally, refuses certificates revoked in the local CRL snapshot | Trust manager decorated: reports success or failure, rethrows Kafka's exception unchanged |
| TLS engine | Created by `DefaultSslEngineFactory` | SSL context creation reimplemented. The SSLEngine is wrapped to see handshake completion, resumption and close, and to terminate connections | `DefaultSslEngineFactory` extended. The SSLEngine is not wrapped |
| Principal resolution | `DefaultKafkaPrincipalBuilder` with `ssl.principal.mapping.rules` | Same principal, then a policy decision. In enforce mode, a refusal throws an authentication exception | Same principal, returned unchanged, reported once per connection |
| Authorisation | Authorizer and ACLs | Unchanged | Unchanged |

## 2. A. Certificate security enforcement examples

```
 Kafka broker or controller (one JVM)
 ┌───────────────────────────────────────────────────────────────────────────────┐
 │ TLS handshake ─────────▶ CertGuardSslEngineFactory                             │
 │                            ├ ObservingTrustManager  (refused chains, optional CRL check)
 │                            └ ObservingSslEngine     (handshake end, close, termination)
 │ principal resolution ──▶ CertGuardPrincipalBuilder (certificate, source IP, listener → decision)
 │                                      │                                         │
 │ shared runtime (one per JVM)         ▼                                         │
 │   PolicyStore ─────────────────▶ PolicyEngine ◀───── RevocationSnapshotManager │
 │   (policy file, versioned,       (pure decision)     (CRLs downloaded and      │
 │    optional signature)                                verified in background) │
 │   SessionRegistry (open connections and their last decision)                  │
 │   AuditSink (bounded queue, background thread) ─────────────────────────────────┼──▶ inventory service
 │        └──▶ local audit file (JSON lines)                                     │
 └───────────────────────────────────────────────────────────────────────────────┘
```

| Mechanism | Source |
|---|---|
| Principal resolution and policy evaluation | [`CertGuardPrincipalBuilder.build`](../java/certguard-broker/src/main/java/io/confluent/csta/certguard/CertGuardPrincipalBuilder.java#L78), [`observeAndEnforce`](../java/certguard-broker/src/main/java/io/confluent/csta/certguard/CertGuardPrincipalBuilder.java#L90) |
| TLS engine creation and per-listener configuration | [`CertGuardSslEngineFactory.configure`](../java/certguard-broker/src/main/java/io/confluent/csta/certguard/ssl/CertGuardSslEngineFactory.java#L61) |
| Refused chains, CRL check during the handshake | [`ObservingTrustManager.checkClientTrusted`](../java/certguard-broker/src/main/java/io/confluent/csta/certguard/ssl/ObservingTrustManager.java#L37) |
| Handshake completion, close, termination at next I/O | [`ObservingSslEngine`](../java/certguard-broker/src/main/java/io/confluent/csta/certguard/ssl/ObservingSslEngine.java) |
| Fingerprint denylist and allowlist, IP and listener binding (decision order) | [`PolicyEngine.evaluate`](../java/certguard-broker/src/main/java/io/confluent/csta/certguard/common/policy/PolicyEngine.java#L69), [`LocalPolicy`](../java/certguard-broker/src/main/java/io/confluent/csta/certguard/common/policy/LocalPolicy.java) |
| Policy file reload, version and signature checks | [`PolicyStore.reload`](../java/certguard-broker/src/main/java/io/confluent/csta/certguard/common/policy/PolicyStore.java#L61) |
| Local CRL snapshot | [`RevocationSnapshotManager`](../java/certguard-broker/src/main/java/io/confluent/csta/certguard/common/revocation/RevocationSnapshotManager.java), [`CrlFetcher`](../java/certguard-broker/src/main/java/io/confluent/csta/certguard/common/revocation/CrlFetcher.java), [`CrlValidator`](../java/certguard-broker/src/main/java/io/confluent/csta/certguard/common/revocation/CrlValidator.java) |
| Re-evaluation of established connections | [`ObserverRuntime.reevaluateSessions`](../java/certguard-broker/src/main/java/io/confluent/csta/certguard/common/runtime/ObserverRuntime.java#L123), [`SessionRegistry`](../java/certguard-broker/src/main/java/io/confluent/csta/certguard/common/runtime/SessionRegistry.java) |
| Certificate metadata extraction | [`CertificateMetadataExtractor`](../java/certguard-broker/src/main/java/io/confluent/csta/certguard/common/cert/CertificateMetadataExtractor.java) |
| Asynchronous event export | [`AuditSink`](../java/certguard-broker/src/main/java/io/confluent/csta/certguard/common/audit/AuditSink.java) |

**A new connection.**

1. The listener's truststore validates the chain, as standard Kafka does. `ObservingTrustManager` reports a refused
   chain as `REJECTED`. With `certguard.revocation.tls.enforce=true`, it also refuses certificates listed in the local
   CRL snapshot.
2. After the handshake, `CertGuardPrincipalBuilder` builds the principal as Kafka's default builder would.
3. It evaluates the policy with the certificate, source address and listener
   ([decision order](configuration.md#decision-order)) and reports `AUTHENTICATED`.
4. In `OBSERVE_ONLY` mode the principal is returned whatever the decision. In `ENFORCE_POLICY` mode a refusal throws an
   authentication exception, and Kafka closes the connection before any request. The ACLs then apply unchanged.

**Established connections.** Confluent Platform resolves the principal once per connection, so an open connection
would never be checked again. The example therefore keeps a registry of open connections and re-evaluates them
whenever the policy or a CRL snapshot changes:

* every changed decision is reported as `POLICY_DECISION`;
* in enforce mode, with `certguard.revocation.terminate.connections=true`, the SSLEngine wrapper closes a refused
  connection at its **next network activity**. No Kafka API lets a plug-in close a connection directly, so an idle
  connection stays open until it sends or receives data.

**CRLs.** CRLs are downloaded on a background thread, verified against the issuing CA certificate and checked for
freshness. They are swapped atomically into an in-memory snapshot, so no network call happens on Kafka network threads.
When the CRL is out of date or unavailable, `certguard.revocation.stale.action` and `unavailable.action` decide:
accept with a warning (default) or refuse.

The JVM's own revocation checking (`com.sun.net.ssl.checkRevocation`, `com.sun.security.enableCRLDP`) behaved
differently in a separate laboratory test on CP 8.4.1, which this repository does not automate. It downloaded the CRL
synchronously during the handshake and left established connections untouched. While the CRL server was unreachable,
it blocked new connections, and a broker restarted during the outage did not start.

**Behaviour on failure.**

| Failure | Behaviour |
|---|---|
| Inventory service down | Kafka keeps working. A failed batch is counted (`sendFailures`) and not resent, so those events exist only in the local audit file. |
| Event queue full | New events are dropped and counted (`dropped`). They reach neither the local file nor the inventory. |
| CRL server unreachable | The last verified CRL stays in use until it expires, then the stale action applies. |
| Invalid, unsigned, older or deleted policy file | The last valid policy stays in force; the status is reported. |
| No valid policy ever loaded | In enforce mode, privileged identities are refused (`certguard.policy.fail.closed`). |
| `certguard.security.mode=OFF` | Pass-through: the principal builder behaves like Kafka's. |

## 3. B. Lightweight certificate observability examples

[`CertificateObservabilitySslEngineFactory`](../examples/certificate-observability/src/main/java/io/confluent/csta/certguard/observability/CertificateObservabilitySslEngineFactory.java)
and [`CertificateObservabilityPrincipalBuilder`](../examples/certificate-observability/src/main/java/io/confluent/csta/certguard/observability/CertificateObservabilityPrincipalBuilder.java)
are a separate code base in their own jar, not the enforcement examples running in `OBSERVE_ONLY` mode. A
[test](../examples/certificate-observability/src/test/java/io/confluent/csta/certguard/observability/StructureTest.java)
checks that the jar references none of the enforcement classes. They observe at two points:

* **Certificate validation.** The SSL engine factory extends `DefaultSslEngineFactory` and decorates the trust manager
  Kafka obtains. It reports `CERTIFICATE_VALIDATION_SUCCEEDED` or `_FAILED` with the JDK's reason. A successful
  validation is not a completed TLS handshake: the handshake can still fail afterwards.
* **Principal resolution.** The principal builder delegates to `DefaultKafkaPrincipalBuilder` and reports
  `PRINCIPAL_RESOLVED` once per connection, after a successful handshake.

They add no security decision of their own:

* no policy;
* no allowlist or denylist;
* no CRL handling in the broker;
* no connection termination, no SSLEngine wrapper and no session registry.

Revocation, duplicate names and unexpected addresses are detected afterwards by the inventory. The examples still run
on Kafka's network threads and in the broker JVM, so they are not risk-free. Their design, tests, measured overhead
and limitations are in [their README](../examples/certificate-observability/README.md).

## 4. Inventory service and dashboards

The [inventory service](inventory-service.md) runs outside Kafka and receives the events of both kinds of examples
([event format](event-schema.md)). It downloads and verifies CRLs itself, and computes expiry, rotation status and
anomalies. Kafka never depends on it. PostgreSQL, Grafana and a small Java service are illustrative choices for the
laboratory. The same processing could rely on an organisation's existing logging, monitoring or security tooling.

## 5. Dependencies and tested versions

Both kinds of examples rely on the following Kafka classes and behaviours:

| Dependency | Used by | Note |
|---|---|---|
| `DefaultKafkaPrincipalBuilder`, `SslPrincipalMapper` | both principal builders | Public classes, not part of Kafka's documented API |
| `DefaultSslEngineFactory` | observation-only SSL engine factory | Public class, not part of the documented API |
| Kafka passing custom `certguard.*` properties to the plug-ins, per listener | both | Observed behaviour, not a contract |
| Kafka closing a connection when the TLS engine reports an error | termination of established connections (A) | Observed, undocumented |
| Principal resolved once per connection (Confluent Platform) or on every request (Apache Kafka authenticator) | re-evaluation (A), one event per connection (B) | Both cases are handled and unit-tested |

| | A. Enforcement examples | B. Observation-only examples |
|---|---|---|
| Compiled against | `kafka-clients 7.9.11-ccs`, Java release 17 | same |
| Unit tests | `make unit-test` | `make unit-test`; also run on JDK 27 |
| Cluster-level scenarios | CP 7.9.11 (`make test`) | CP 7.9.11 and CP 8.4.1 (`make obs-test`), same jar |
| Not tested | other CP versions, PEM keystores (A supports file-based JKS/PKCS12 stores only) | other CP versions, FIPS or restricted JCA provider lists |

## Considerations for a production implementation

These examples were built for a single-machine laboratory. Any implementation derived from them would need
independent engineering and validation, including:

* security review of the code that runs inside the brokers and controllers;
* correctness of authentication and authorisation, including every listener and KRaft controller path;
* performance and resource consumption testing under realistic connection rates and certificate chains;
* failure isolation and availability assessment, including CRL distribution, policy distribution and collector outages;
* compatibility with the Kafka, Confluent Platform and JDK versions in use, including the internal dependencies above;
* maintenance ownership and upgrade testing at every Confluent Platform release;
* authentication and access control for every external service;
* confirmation of the applicable Confluent support boundaries for custom extensions.

The laboratory also takes shortcuts that are not acceptable production defaults:

* The inventory collector API (`/api/v1/*`) is unauthenticated.
* Grafana runs with anonymous administrator access.
* The observation-only profile enables JMX on the brokers without authentication.
* Passwords are generated into a local file under `demo/state/`.

Some limitations remain even with every mechanism enabled:

* A stolen key used from the legitimate host, or from behind the same NAT address, cannot be told apart from its
  owner. IP binding is a network control, not machine authentication.
* Revocation depends on CRL freshness. Accepting stale CRLs leaves a window; refusing them turns a PKI outage into a
  Kafka outage for new connections.
* An idle established connection is closed at its next activity, not immediately.
* Resumed TLS sessions are not validated again.
* A client that sends no certificate, or fails before certificate validation, is visible at most as a refused
  handshake or in the broker logs.
* Events can be lost when a queue fills up or the collector stays unreachable. Losses are counted, not prevented.
