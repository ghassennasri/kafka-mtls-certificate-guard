# Certificate Guard for Kafka mTLS

On a Confluent Platform cluster that uses mutual TLS, the client certificate is the identity: its CN becomes the
Kafka principal, and ACLs and super users name principals. That leaves four questions open:

| | Question | Short answer |
|---|---|---|
| **Q1** | After a rotation, can the cluster accept only the new certificate? | Yes: block the old certificate by fingerprint, or enforce the CA's signed CRL, including on clients already connected. |
| **Q2** | Can a broker certificate be used only from its own machine? | One trust domain per listener (native) stops it on client listeners. Binding each machine identity to its addresses stops it on internal listeners. |
| **Q3** | Can a second certificate with the same name borrow an identity? | Protect names at issuance (onboarding pipeline). For sensitive principals, accept only the registered certificates. |
| **Q4** | Can the platform team see every certificate, its owner, where it is used and when it expires? | Yes: brokers report every certificate they see to an inventory service with expiry, revocation and rotation tracking, alerts and dashboards. |

This repository contains the answers, a reference implementation and a demonstration that runs on a laptop in
about 15 minutes, once the Docker images are downloaded:

* **Certificate Guard**: one jar for brokers and controllers, plugged into two public Kafka extension points
  (`principal.builder.class`, `ssl.engine.factory.class`). It adds a certificate policy (denylist, allowlist, address
  binding), CRL enforcement and certificate reporting. Principals, ACLs and client configurations do not change.
* **Inventory service**: stores what the brokers report, checks revocation with the CAs' CRLs, tracks expiry and
  rotation, raises alerts. Grafana dashboards included.
* **Demonstration**: Confluent Platform 7.9.11 (KRaft, mTLS everywhere, Control Center), a simulated corporate PKI,
  and one script per question. Every step checks its own result.

> **Support status.** Certificate Guard is a reference implementation, not a Confluent product feature. The native
> controls it builds on are standard Confluent Platform configuration. Read the
> [production guide](docs/production-guide.md#support-status) before any production use.

## Quick start

Requirements: Docker with Compose v2 (8 GB of memory for Docker), `jq`, `python3`, OpenSSL 3 and a JDK 17 or later.
Maven is optional: without it, the build runs in a Maven container.

```bash
make setup     # build the jars, create the demo PKI and policy
make up        # start the platform (about 2 minutes)
make q1        # then q2, q3, q4: one question at a time, step by step
```

Control Center: http://localhost:9021 · Certificate inventory (Grafana): http://localhost:3000

```bash
make test      # unit tests, then the whole demonstration on a fresh platform with every result checked
```

## Documentation

| Document | For |
|---|---|
| [Solution guide](docs/solution-guide.md) | The four questions: native capabilities, operational controls, extension, support boundaries |
| [Demonstration and acceptance guide](docs/demo-guide.md) | Running the demonstration, step by step, with the expected results |
| [Architecture](docs/architecture.md) | How Certificate Guard works inside the broker, and on failure |
| [Configuration reference](docs/configuration.md) | Installation, broker properties, policy file, monitoring |
| [Inventory service](docs/inventory-service.md) | Inventory service, alerts, API, dashboards |
| [Event format](docs/event-schema.md) | The certificate events brokers report |
| [Production guide](docs/production-guide.md) | Rollout, operations, support status, residual risks |

## Repository layout

```
java/
  certguard-broker/      the broker extension: principal builder, SSL engine factory, policy, CRLs, reporting
  certguard-inventory/   the inventory service
  demo-client/           TLS probe and producer used by the demonstration scripts
demo/
  q1-...sh .. q4-...sh   one script per question
  bin/                   demonstration commands (bin/try, bin/policy, bin/ca, bin/inventory, ...)
  pki/                   the simulated corporate PKI (OpenSSL)
  config/                tenant descriptors, inventory service configuration
  observability/         Grafana dashboards, CRL server configuration
  docker-compose.yml     the platform
tools/sign-policy.sh     sign the policy file (production helper)
docs/                    documentation
Makefile                 build, demonstration and tests
```

Everything the demonstration generates (certificates, keys, passwords, data) goes to `demo/state/`, which is not
versioned. All names, addresses and certificates are fictitious.

## Tests

* **Unit tests** (`make unit-test`): policy decisions, policy file integrity (signature, rollback), established
  connection re-evaluation, listener detection, CRL download and validation, expiry and alert rules.
* **Acceptance** (`make test`): a fresh platform, then the four questions without pauses. Each step checks the
  results announced in the [acceptance guide](docs/demo-guide.md); the run ends with one line per question and fails
  if any step does not match.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
