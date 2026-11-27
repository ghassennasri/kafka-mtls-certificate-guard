# Inventory service

The inventory service ([`java/certguard-inventory`](../java/certguard-inventory)) is the external part of Q4. It is a
small Java 17 service, built on the JDK HTTP server, plain JDBC and Jackson. It receives the certificate events of
both kinds of broker examples ([event format](event-schema.md)) and stores them in PostgreSQL. It checks revocation
against the CAs' CRLs itself, computes expiry, rotation and anomalies, and serves a JSON API. Grafana reads the same
database.

PostgreSQL, Grafana and this collector are illustrative choices for the laboratory, not required components. The
same processing could rely on an organisation's existing log platform, monitoring or security tooling. Kafka does not
depend on the service in either case.

```
brokers / controllers ──POST /api/v1/events──▶ HTTP API ──▶ bounded queue ──▶ writer thread (batches, one transaction each)
                                                                                │  certificates, observations, sources,
                                                                                │  per-event alerts
        CRL monitor (allowlisted CRL URLs) ──▶  PostgreSQL  ◀── expiry monitor, anomaly rules, health
                                                   ├──▶ v_certificate_inventory ──▶ GET /api/v1/certificates(.csv), Grafana
                                                   └──▶ security_alerts ─────────▶ GET /api/v1/alerts, Grafana
```

## Collection and storage

[`POST /api/v1/events`](../java/certguard-inventory/src/main/java/io/confluent/csta/certguard/inventory/api/HttpApi.java)
accepts a JSON array of events. It validates each one, queues it in memory and answers `202` at once. One writer
thread ([`EventWriter`](../java/certguard-inventory/src/main/java/io/confluent/csta/certguard/inventory/EventWriter.java))
stores the queue in batches, one transaction per batch:

1. creates the certificate row for a new fingerprint;
2. stores the observation, ignoring an `eventId` it already has;
3. updates last-seen time, outcome, decision and source addresses;
4. raises per-event alerts.

If PostgreSQL is down, the batch is retried until it succeeds. The queue is in memory and bounded
(`INGEST_QUEUE_CAPACITY`, 50 000): overflow is dropped and counted, and a restart loses what it holds. A batch rejected
for its content is stored event by event. Schema:
[`001_schema.sql`](../java/certguard-inventory/src/main/resources/sql/001_schema.sql).

## What it computes

| Field | Meaning |
|---|---|
| `remaining_days`, `expiry_bucket` | Computed at query time: `EXPIRED`, 1, 7, 15, 30, 60, 90 days, over 90 days |
| `revocation_status` | `REVOKED` or `NOT_REVOKED_AS_OF_LAST_CHECK` only after a CRL from the configured issuer was downloaded, its signature verified and found fresh. Otherwise `UNKNOWN`, `CRL_UNAVAILABLE`, `CRL_STALE` or `CRL_NOT_CONFIGURED` |
| `rotation_status` | Per principal: `CURRENT` (newest), `SUPERSEDED`, `OVERLAP` (registered overlap period), `RETIRED`, `SINGLE`. A certificate the principal did not register is `UNREGISTERED`; a machine certificate from an unexpected CA is `UNEXPECTED_ISSUER` |
| `last_policy_decision` | The last decision reported by the enforcement examples (empty with the observation-only examples) |
| `active_recently` | Reported within `RECENT_WINDOW_SECONDS` (120). Not proof that a connection is open |

**Revocation.** The [CRL monitor](../java/certguard-inventory/src/main/java/io/confluent/csta/certguard/inventory/crl/RevocationMonitor.java)
downloads only the CRL URLs listed in `CRL_ENDPOINTS_FILE` and verifies each signature and its freshness. Other CRL
distribution points raise `CRLDP_NOT_ALLOWLISTED` and are never fetched. A `REVOKED` status is never downgraded by a
later failure, and an older CRL served again is refused. This status is what the inventory knows, independent of
whether Kafka refused the certificate.

**Expiry, rotation and anomalies.** Expiry alerts are raised by
[`ExpiryMonitor`](../java/certguard-inventory/src/main/java/io/confluent/csta/certguard/inventory/rules/ExpiryMonitor.java).
Rotation status is computed by the inventory view (`v_certificate_inventory` in the schema). Cross-certificate
anomalies such as duplicate names, old certificate reuse and public-key reuse are computed by
[`AnomalyRules`](../java/certguard-inventory/src/main/java/io/confluent/csta/certguard/inventory/rules/AnomalyRules.java).
Both use the identity registry, which the onboarding step feeds through `POST /api/v1/identities`.

## Alerts

| Type | Severity | Raised when |
|---|---|---|
| `PRIVILEGED_CERT_UNEXPECTED_IP` | CRITICAL | A machine or administration certificate is reported from an address its identity does not declare |
| `REVOKED_CERT_USED` | CRITICAL | A certificate is reported in use after its revocation date |
| `RESERVED_IDENTITY_MISUSE` | CRITICAL | A reserved name is carried by a certificate from an unexpected CA |
| `OLD_CERT_REUSE` | HIGH | A retired certificate is used, or a superseded one after the overlap period |
| `DUPLICATE_CN_UNREGISTERED` | HIGH | Several active certificates share a principal and at least one is not registered |
| `CERT_EXPIRED` / `CERT_EXPIRING` | HIGH / HIGH (1 day), WARNING (7), INFO (15, 30, 60) | The certificate expired, or reached an expiry window |
| `CRL_UNAVAILABLE` / `CRL_STALE` | HIGH (WARNING while the last CRL is valid) | A CA's CRL cannot be downloaded or is out of date |
| `UNKNOWN_IDENTITY` | WARNING | A certificate's principal is not in the identity registry |
| `REJECTED_AUTHENTICATION` | WARNING | A broker reported a refused certificate (`REJECTED` or `CERTIFICATE_VALIDATION_FAILED`) |
| `PUBLIC_KEY_REUSE` | INFO | Several certificates share a public key |
| `CRLDP_NOT_ALLOWLISTED` | INFO | A certificate points to a CRL URL outside the list |

The inventory detects most of these conditions after the fact. Only `REJECTED_AUTHENTICATION` reflects a rejection
that a broker actually made. A `REVOKED_CERT_USED` or `PRIVILEGED_CERT_UNEXPECTED_IP` alert means that the broker
accepted the connection, unless an enforcement policy refused it. Conditional alerts are resolved automatically when
the condition disappears; the others with `POST /api/v1/alerts/{id}/resolve`.

## Grafana dashboards

The dashboards are in [`demo/observability/grafana/dashboards`](../demo/observability/grafana/dashboards). They read
PostgreSQL directly (datasource uid `inventory-pg`). The screenshots were taken after Q1–Q3 of the
[laboratory demonstration](demo-guide.md). All data is fictitious.

| Dashboard | Content |
|---|---|
| Certificate Security Center | Counters, expiry distribution, inventory table; a fingerprint opens its detail |
| Certificate detail | One certificate: metadata, revocation history, addresses and brokers, timeline, related certificates |
| Security alerts | Open alerts by severity and type, recently resolved |
| Certificate rotation | Versions per principal, old certificates still presented |
| Infrastructure health | Inventory health, ingestion, CRL downloads per CA, broker extension health per node |

![Certificate Security Center](images/dashboard-security-center.png)

| | |
|---|---|
| **Certificate detail** ![Certificate detail](images/dashboard-certificate-detail.png) | **Security alerts** ![Security alerts](images/dashboard-security-alerts.png) |
| **Certificate rotation** ![Certificate rotation](images/dashboard-rotation.png) | **Infrastructure health** ![Infrastructure health](images/dashboard-infrastructure-health.png) |

The observation-only examples reuse these dashboards. Some panels depend on information that only the enforcement
examples provide ([panel status](../examples/certificate-observability/README.md#dashboards)).

## API and configuration

The API is **unauthenticated**; in the laboratory it is published on `127.0.0.1:8080` only. All routes are in
[`HttpApi`](../java/certguard-inventory/src/main/java/io/confluent/csta/certguard/inventory/api/HttpApi.java).

| Method and path | Description |
|---|---|
| `POST /api/v1/events` | Event ingestion |
| `GET /api/v1/certificates[.csv]`, `GET /api/v1/certificates/{fingerprint}` | Inventory (filters such as `principal`, `issuer`, `source_ip`, `revocation_status`, `expiring_within_days`) and one certificate |
| `POST /api/v1/certificates/{fingerprint}/retire` | Mark a certificate retired in the inventory (Kafka is not affected) |
| `GET /api/v1/alerts`, `POST /api/v1/alerts/{id}/resolve` | Alerts |
| `/api/v1/identities…` | Identity registry used by the onboarding example |
| `GET /api/v1/revocation`, `POST /api/v1/revocation/refresh` | CRL state per CA, download now |
| `GET /healthz`, `GET /metrics` | Health; Prometheus metrics (events received, stored, dropped, certificates by status, open alerts, CRL age) |

Configuration comes from environment variables
([`Config`](../java/certguard-inventory/src/main/java/io/confluent/csta/certguard/inventory/Config.java); laboratory
values in [`demo/docker-compose.yml`](../demo/docker-compose.yml)). The most relevant ones are listed below.

* `CRL_ENDPOINTS_FILE` lists `{issuerDn, url, issuerCertFile}`. When it is unset, every certificate stays
  `CRL_NOT_CONFIGURED`.
* `IDENTITY_SEED_FILE` holds the identities applied at start.
* `RECENT_WINDOW_SECONDS` sets the "recent" window.
* `OBSERVATION_RETENTION_DAYS` sets retention; `0` keeps everything.

## Limitations

* The inventory contains the certificates observed through the instrumented authentication paths. A certificate that
  never connects, or a client that fails before certificate validation, does not appear.
* First-seen and last-seen times are report times, not proof of an open connection.
* The service trusts the certificate data sent by the brokers and does not re-parse the PEM.
* Events can be lost upstream (broker queue full, failed sends) or in the service (queue full, restart). Drops are
  counted.
* The rules load the whole inventory in memory at each cycle. This is fine for thousands of certificates, not for
  millions.
* CRLs are fetched over HTTP or HTTPS only. LDAP, delta CRLs and OCSP are not supported.
