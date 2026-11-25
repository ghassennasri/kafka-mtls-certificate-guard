# Certificate inventory service

A small Java 17 service ([`java/certguard-inventory`](../java/certguard-inventory)) that receives the certificate
events reported by brokers and controllers ([event format](event-schema.md)), stores them in PostgreSQL, checks
revocation against the CAs' CRLs by itself, tracks expiry and rotation, raises security alerts and serves a JSON API.
The Grafana dashboards read the same database. No framework: the JDK HTTP server, plain JDBC and Jackson.

```
brokers / controllers ──POST /api/v1/events──▶ HTTP API ──▶ bounded queue ──▶ writer thread (batches, one transaction each)
                                                                                │  certificates, observations, sources
                                                                                │  per-event alerts
                                                                                ▼
        CRL monitor (allowlisted CRL URLs) ──▶  PostgreSQL  ◀── expiry monitor, anomaly rules, health
                                                   │
                                                   ├──▶ v_certificate_inventory ──▶ GET /api/v1/certificates(.csv), Grafana
                                                   └──▶ security_alerts ─────────▶ GET /api/v1/alerts, Grafana
```

Kafka does not depend on this service. If it is down, brokers keep working and keep every event in their local file.

## Running

* Build: `make build` (or `mvn -f java/pom.xml -pl certguard-inventory package`). The result is one runnable jar,
  `java/certguard-inventory/target/certguard-inventory.jar`.
* Run: `java -jar certguard-inventory.jar` with the environment variables below. In the demonstration it runs in the
  `inventory` container of [`demo/docker-compose.yml`](../demo/docker-compose.yml).
* The database schema is embedded in the jar and applied at every start; every statement can be re-run. The service
  waits for PostgreSQL if it is not ready yet.

### Environment variables

| Variable | Default | Meaning |
|---|---|---|
| `DB_PASSWORD` | *(required)* | PostgreSQL password |
| `DB_URL` / `DB_USER` / `DB_POOL_SIZE` | `jdbc:postgresql://postgres:5432/inventory` / `inventory` / `8` | PostgreSQL connection |
| `HTTP_BIND` / `HTTP_PORT` / `HTTP_THREADS` | `0.0.0.0` / `8080` / `16` | HTTP listener |
| `MAX_BODY_BYTES` | `8388608` | Largest accepted request body (HTTP 413 above) |
| `INGEST_QUEUE_CAPACITY` / `INGEST_BATCH_SIZE` | `50000` / `500` | In-memory queue; events beyond its capacity are dropped and counted |
| `CRL_ENDPOINTS_FILE` | unset | JSON list of the CRLs to download (below). Unset: every certificate stays `CRL_NOT_CONFIGURED` |
| `CRL_REFRESH_SECONDS` / `CRL_TIMEOUT_MS` / `CRL_MAX_BYTES` / `CRL_STALE_GRACE_SECONDS` | `30` / `3000` / `1572864` / `0` | CRL download period, timeout, size limit, grace period before `CRL_STALE` |
| `IDENTITY_SEED_FILE` | unset | JSON array of identities (same format as `POST /api/v1/identities`), applied at start and when the file changes |
| `EXPIRY_CHECK_SECONDS` / `ANOMALY_INTERVAL_SECONDS` / `HEALTH_INTERVAL_SECONDS` | `15` / `15` / `10` | Periods of the background tasks |
| `RECENT_WINDOW_SECONDS` | `120` | "Recently observed" window, also used by the SQL view |
| `OBSERVATION_RETENTION_DAYS` | `0` (keep all) | When above 0, older observations are deleted regularly |
| `LOG_LEVEL` | `INFO` | `DEBUG` logs every batch and HTTP request |

Logs are JSON lines on stdout. `GET /api/v1/config` returns the effective configuration (passwords masked).

### CRL list (`CRL_ENDPOINTS_FILE`)

```json
[{"issuerDn": "CN=Example Application CA,O=Example Corp,C=EU", "url": "http://crl.example.test/app-ca.crl", "issuerCertFile": "/pki/ca/app-ca.crt"}]
```

Only these URLs are downloaded. A CRL distribution point found in a certificate but not in this list raises an
informational `CRLDP_NOT_ALLOWLISTED` alert and is never downloaded.

## Ingestion

`POST /api/v1/events` accepts a JSON array (or one object). Each event is checked (`eventId`, `eventType`,
`timestamp` required), queued, and acknowledged at once with `202 {"accepted", "invalid", "dropped", "queueSize"}`.
The service answers `503` if its writer has stopped.

One writer thread stores the queue in batches, one transaction per batch:

1. a certificate row is created for a new fingerprint (with its initial revocation status);
2. the observation is stored; an `eventId` already stored is ignored, so a batch can be sent twice;
3. the certificate's last-seen time, last outcome and last policy decision are updated, with its source addresses;
4. per-event alerts are raised: unexpected source of a machine certificate, retired or revoked certificate used,
   unknown identity, refused authentication.

When the database is unavailable, the batch is retried until it succeeds: nothing is lost during an outage. When the
database refuses a batch because of its content, its events are stored one by one and the ones it refuses are
dropped and counted, so one malformed event cannot block the others.

## What the inventory computes

| Field | Meaning |
|---|---|
| `remaining_days`, `expiry_bucket` | Computed at query time: `EXPIRED`, 1, 7, 15, 30, 60, 90 days, over 90 days |
| `revocation_status` | `REVOKED` or `NOT_REVOKED_AS_OF_LAST_CHECK` only after a CRL from the configured issuer was downloaded, its signature verified and found fresh. Otherwise `UNKNOWN`, `CRL_UNAVAILABLE`, `CRL_STALE` or `CRL_NOT_CONFIGURED` |
| `rotation_status` | Per principal, among its legitimate certificates: `CURRENT` (newest), `SUPERSEDED`, `OVERLAP` (registered overlap period), `RETIRED`, `SINGLE`. A certificate the principal did not register is `UNREGISTERED`; a machine certificate from an unexpected CA is `UNEXPECTED_ISSUER` |
| `last_policy_decision` | The last Certificate Guard decision a broker reported for the certificate (also in observe mode) |
| `active_recently` | Seen within `RECENT_WINDOW_SECONDS`. Closing a connection is not visible to the broker extension points, so the inventory never claims a certificate is *connected* |

A `REVOKED` status from a verified CRL is never downgraded by a later download failure. The last accepted CRL is kept
in the database, so the protection against an older CRL being served again survives restarts.

## Alerts

Alerts are rows of `security_alerts`, one per alert key. A new occurrence of the same alert increments its counter.

| Type | Severity | Raised when |
|---|---|---|
| `PRIVILEGED_CERT_UNEXPECTED_IP` | CRITICAL | A broker, controller or administration certificate is seen from an address the identity does not declare |
| `REVOKED_CERT_USED` | CRITICAL | A revoked certificate is used after its revocation date |
| `RESERVED_IDENTITY_MISUSE` | CRITICAL | A reserved name is carried by a certificate from an unexpected CA |
| `OLD_CERT_REUSE` | HIGH | A retired certificate is used, or a superseded one after the overlap period |
| `DUPLICATE_CN_UNREGISTERED` | HIGH | Several active certificates share a principal and at least one is not registered |
| `CERT_EXPIRED` | HIGH | The certificate expired |
| `CERT_EXPIRING` | HIGH (1 day), WARNING (7 days), INFO (15, 30, 60 days) | One alert per window reached |
| `CRL_UNAVAILABLE` / `CRL_STALE` | HIGH (WARNING while the last CRL is still valid) | A CA's CRL cannot be downloaded or is out of date |
| `UNKNOWN_IDENTITY` | WARNING | A certificate's principal is not in the identity registry |
| `REJECTED_AUTHENTICATION` | WARNING | A broker refused a certificate |
| `PUBLIC_KEY_REUSE` | INFO | Several certificates share the same public key |
| `CRLDP_NOT_ALLOWLISTED` | INFO | A certificate points to a CRL URL that is not in the list |

Alerts that depend on a condition are resolved automatically when the condition disappears. Others are resolved with
`POST /api/v1/alerts/{id}/resolve`.

## API

The API has **no authentication**. In the demonstration it is published on `127.0.0.1` only. In production, put it
behind an authenticating reverse proxy or a network policy, and allow `POST /api/v1/events` from the Kafka nodes only.

| Method and path | Description |
|---|---|
| `GET /healthz` | 200 when the database answers and the writer runs, otherwise 503 |
| `GET /metrics` | Prometheus metrics: events received, stored, dropped, queue size, certificates by status, open alerts, CRL age |
| `GET /api/v1/health`, `GET /api/v1/config` | Health detail, effective configuration |
| `POST /api/v1/events` | Event ingestion (from the brokers) |
| `GET /api/v1/certificates` | Inventory. Filters: `principal`, `cn`, `tenant`, `issuer`, `node`, `listener`, `source_ip`, `revocation_status`, `expiry_bucket`, `lifecycle_status`, `certificate_type`, `expiring_within_days`, `limit` (default 10000) |
| `GET /api/v1/certificates.csv` | The same, as CSV |
| `GET /api/v1/certificates/{fingerprint}` | Everything known about one certificate |
| `POST /api/v1/certificates/{fingerprint}/retire` | Mark a certificate as retired |
| `GET /api/v1/alerts?status=OPEN\|RESOLVED\|ALL&type=&fingerprint=&limit=` | Alerts |
| `POST /api/v1/alerts/{id}/resolve` | Resolve an alert by hand |
| `GET /api/v1/identities`, `GET /api/v1/identities/{principal}` | Identity registry |
| `POST /api/v1/identities` | Create or update an identity: `{principal, cn, tenant, owner, identityType, expectedIps[], reserved, expectedIssuerDn, certificates: [{fingerprint, status, overlapUntil}]}` |
| `POST /api/v1/identities/{principal}/certificates` | Register a certificate: `{fingerprint, status?, overlapUntil?}` |
| `DELETE /api/v1/identities/{principal}` | Offboard an identity (history kept) |
| `GET /api/v1/revocation`, `POST /api/v1/revocation/refresh` | CRL state per CA, download now |
| `GET /api/v1/observations?fingerprint=&principal=&event_type=&limit=` | Raw observations |

## Grafana dashboards

The datasource (uid `inventory-pg`) reads its connection settings from the `INVENTORY_PG_*` environment variables.
The dashboards are in [`demo/observability/grafana/dashboards`](../demo/observability/grafana/dashboards), folder
*Certificate Guard*:

| Dashboard | Content |
|---|---|
| Certificate Security Center | Counters, expiry distribution, full inventory table; a click on a fingerprint opens its detail |
| Certificate detail | One certificate: metadata, revocation and its history, addresses and brokers, timeline, related certificates |
| Security alerts | Open alerts by severity and type, recently resolved |
| Certificate rotation | Versions per principal, old certificates still presented |
| Infrastructure health | Inventory service health, ingestion, CRL downloads per CA, extension health per node |

## Limits

* The inventory shows certificates **seen** at authentication. A certificate that never connects is not listed.
* The service trusts the certificate data sent by the brokers; it does not re-parse the PEM.
* The rules load the whole inventory in memory at each cycle: fine for thousands of certificates, not for millions.
* CRLs over HTTP or HTTPS only. No LDAP, no delta CRLs, no OCSP.
