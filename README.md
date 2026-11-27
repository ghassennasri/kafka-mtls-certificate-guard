# Kafka mTLS Certificate Security and Observability — Implementation Examples

This repository accompanies technical discussions about four mTLS certificate security and observability
requirements on Confluent Platform. It contains example implementations and laboratory scenarios
showing how native capabilities and Kafka extension points could address each requirement. The separate technical
assessment discusses the requirements and recommendations. This repository shows how the examples work and what was
observed in the laboratory.

## Limitations and supportability

The custom implementations in this repository are illustrative examples for technical discussion and laboratory
experimentation. They are not Confluent product features, officially supported implementations or production-ready
solutions. Any implementation derived from them would need independent engineering, security, performance,
compatibility and operational validation.

Per-listener truststores, principal mapping rules, ACLs and super users are documented Confluent Platform
configuration. `principal.builder.class` and `ssl.engine.factory.class` are public Kafka extension points, but support
for custom code plugged into them needs confirmation from Confluent. Everything in `java/` and `examples/` is example
code. Known limitations are listed under
[considerations for a production implementation](docs/architecture.md#considerations-for-a-production-implementation).

## The four questions

The laboratory cluster uses mTLS on every listener. `ssl.principal.mapping.rules` turns the certificate CN into the
Kafka principal, and ACLs and `super.users` name principals. Kafka therefore authorises the principal, not the
certificate. The four questions start from there.

**Q1 — After a certificate rotation, how can the cluster accept only the new certificate?**
Natively, a rotated certificate that is still valid keeps its principal and ACLs until it expires. The example adds:

* a certificate fingerprint denylist;
* CRLs that the broker downloads and verifies in the background, then checks during the TLS handshake;
* re-evaluation of established connections, each closed at its next network activity.

Code: [`PolicyEngine`](java/certguard-broker/src/main/java/io/confluent/csta/certguard/common/policy/PolicyEngine.java),
[`RevocationSnapshotManager`](java/certguard-broker/src/main/java/io/confluent/csta/certguard/common/revocation/RevocationSnapshotManager.java),
[`ObservingSslEngine`](java/certguard-broker/src/main/java/io/confluent/csta/certguard/ssl/ObservingSslEngine.java).
Scenario: [Q1](docs/demo-guide.md#q1--certificate-rotation-and-rejection-of-previously-issued-certificates).

**Q2 — How can a broker or controller certificate be made unusable from another machine?**

* **Native controls:**
  * one issuing CA per certificate family and one truststore per listener, which reject a broker certificate on the
    client listener during the TLS handshake;
  * network segmentation of the internal listeners.
* **Example:** binds each machine identity to its source addresses and listeners. This is a network control, not
  cryptographic proof of which machine holds the key.

Code: [`CertGuardPrincipalBuilder`](java/certguard-broker/src/main/java/io/confluent/csta/certguard/CertGuardPrincipalBuilder.java),
[`LocalPolicy`](java/certguard-broker/src/main/java/io/confluent/csta/certguard/common/policy/LocalPolicy.java),
[listener truststores](demo/docker-compose.yml).
Scenario: [Q2](docs/demo-guide.md#q2--listener-isolation-and-certificate-to-address-binding).

**Q3 — How can an unauthorised certificate with an existing CN be stopped from inheriting that identity?**
Kafka cannot tell apart two valid certificates with the same CN, so the main control is issuance governance. The
example shows two layers:

* an onboarding step that refuses reserved names and names that another team owns;
* for sensitive principals, a per-principal allowlist of registered certificate fingerprints.

Code: [`demo/bin/onboard`](demo/bin/onboard), [tenant descriptors](demo/config/tenants),
[`PolicyEngine`](java/certguard-broker/src/main/java/io/confluent/csta/certguard/common/policy/PolicyEngine.java).
Scenario: [Q3](docs/demo-guide.md#q3--identity-ownership-and-duplicate-certificate-identities).

**Q4 — How does the platform team inventory certificates, anticipate expiry and detect old certificates still in use?**
Two independent broker-side examples report the certificates the brokers observe to an external inventory service:

* the enforcement extension above, which also reports its policy decisions and connection lifecycle;
* two lightweight [observation-only extensions](examples/certificate-observability/README.md) with no policy logic.

The inventory service computes expiry, revocation from the CAs' CRLs, rotation status and anomalies. Grafana shows
the results. Code: [`certguard-inventory`](java/certguard-inventory),
[`CertificateObservabilityPrincipalBuilder`](examples/certificate-observability/src/main/java/io/confluent/csta/certguard/observability/CertificateObservabilityPrincipalBuilder.java),
[`CertificateObservabilitySslEngineFactory`](examples/certificate-observability/src/main/java/io/confluent/csta/certguard/observability/CertificateObservabilitySslEngineFactory.java),
[dashboards](demo/observability/grafana/dashboards).
Scenario: [Q4](docs/demo-guide.md#q4--certificate-inventory-and-observability).

## Running the laboratory demonstration

Requirements: Docker with Compose v2 (8 GB of memory for Docker), `jq`, `python3`, OpenSSL 3 and JDK 17 or later.
Maven is optional: without it, the build runs in a Maven container. The platform runs Confluent Platform 7.9.11 in
KRaft mode, with a simulated PKI, on one machine. All names, addresses and certificates are fictitious and generated
locally in `demo/state/`, which is not versioned.

```bash
make setup     # build the jars, create the demo PKI and policy
make up        # start the platform (about 2 minutes)
make q1        # then q2, q3, q4: one scenario at a time, step by step
make test      # unit tests, then Q1–Q4 on a fresh platform with every step checked (about 10 minutes)
make obs-test CP=7.9.11   # observation-only examples (also CP=8.4.1)
```

Control Center: http://localhost:9021 · Grafana: http://localhost:3000

## Dashboards

The screenshots below were taken after Q1–Q3 had run. All five dashboards are described in the
[inventory service](docs/inventory-service.md#grafana-dashboards) document.

![Certificate Security Center](docs/images/dashboard-security-center.png)

| | |
|---|---|
| **Certificate detail**: the finance-app certificate revoked in Q1. ![Certificate detail](docs/images/dashboard-certificate-detail.png) | **Certificate rotation**: old and new certificates per principal. ![Certificate rotation](docs/images/dashboard-rotation.png) |

## Documentation

| Document | Content |
|---|---|
| [Architecture](docs/architecture.md) | The two kinds of broker extensions, Kafka integration points, failure behaviour, production considerations |
| [Laboratory demonstration](docs/demo-guide.md) | Q1–Q4 scenarios: commands, expected observations, limitations |
| [Configuration](docs/configuration.md) | Broker properties and policy file used by the enforcement examples |
| [Inventory service](docs/inventory-service.md) | Collection, storage, expiry, revocation, rotation, alerts, API, dashboards |
| [Event format](docs/event-schema.md) | Certificate events sent by both kinds of examples |
| [Observation-only examples](examples/certificate-observability/README.md) | The lightweight Q4 examples: design, tests, measured overhead |

```
java/certguard-broker/             enforcement examples (principal builder, SSL engine factory, policy, CRLs, events)
java/certguard-inventory/          inventory service
java/demo-client/                  TLS probe, benchmark and producer used by the scripts
examples/certificate-observability/  observation-only examples, their demo profile, tests and results
demo/                              Docker Compose platform, q1–q4 scripts, bin/ commands, simulated PKI, dashboards
```

## License

[Apache License, Version 2.0](LICENSE).
