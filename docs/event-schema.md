# Event format

Both kinds of broker examples send JSON events in batches (`POST /api/v1/events`, a JSON array) to the
[inventory service](inventory-service.md). The enforcement examples also write each event as a JSON line to a local
file (`certguard.observer.audit.file`). The observation-only examples can write them through a logger instead.

Events contain public certificate data, addresses, listeners and outcomes. They never contain private keys,
passwords, TLS secrets or message payloads. The PEM form of the certificate is included unless disabled (`include.pem`).

## Event types

| What happened | Enforcement examples | Observation-only examples | Notes |
|---|---|---|---|
| Kafka's TLS validation refused the client certificate chain | `REJECTED` | `CERTIFICATE_VALIDATION_FAILED` | `reason` is the JDK's message. The handshake fails. `principal` is empty; the claimed identity is kept apart (below) |
| Kafka's TLS validation accepted the chain | none | `CERTIFICATE_VALIDATION_SUCCEEDED` | The handshake can still fail afterwards. This event alone does not prove a completed TLS handshake |
| Handshake completed and Kafka resolved the principal | `AUTHENTICATED` (first time per connection) | `PRINCIPAL_RESOLVED` (once per connection) | `principal` is the authenticated Kafka principal |
| Custom policy decision | carried by `AUTHENTICATED`; `POLICY_DECISION` when re-evaluation changes it | none | Also `REJECTED` when `certguard.revocation.tls.enforce` refuses a certificate from the local CRL snapshot (`reason` says so) |
| Connection lifecycle | `HEARTBEAT` (connection still in use), `CONNECTION_CLOSED` | none | Only the enforcement examples wrap the SSLEngine |
| Health of the broker extension | `EXTENSION_HEALTH` | `EXTENSION_HEALTH` | Carries `metrics` instead of `certificate` |

Anomalies such as an unexpected source address, a duplicate name or a revoked certificate in use are not events. The
inventory service detects them afterwards and records them as [alerts](inventory-service.md#alerts). They are not
authentication failures unless a broker actually rejected the certificate.

## Example

```json
{
  "eventId": "1f3a9c2e-…",                        // UUID; the inventory ignores duplicates
  "eventType": "AUTHENTICATED",
  "timestamp": "2026-11-25T10:00:00.123Z",
  "node": {"id": "11", "fqdn": "broker01.example.test", "role": "broker"},
  "listener": "CLIENT",
  "principal": "User:finance-app",                 // authenticated principal; null for a refused or merely validated certificate
  "source": {"ip": "172.28.0.101", "port": 51234}, // TCP peer; port absent when not observable
  "tls": {"protocol": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384", "sessionId": "ab12…", "resumed": false, "handshakeObserved": true},
  "connectionId": null,
  "outcome": "ACCEPTED",
  "reason": "no local rule for this principal; standard ACLs apply",
  "policy": {"version": "3", "mode": "OBSERVE_ONLY", "decision": "ALLOW_UNLISTED_APPLICATION", "rule": null, "expectedIps": null},
  "certificate": { "…": "see below" },
  "chain": [ {"subjectDn": "…", "issuerDn": "…", "serialNumber": "…", "fingerprintSha256": "…"} ],
  "count": 1
}
```

`outcome` takes the following values:

* Enforcement examples:
  * `ACCEPTED`;
  * `REJECTED`: refused during the handshake;
  * `DENIED_POLICY`: authenticated, then refused by the policy in enforce mode;
  * `ALLOWED_POLICY`: accepted. With a `DENY_…` decision it means observe mode, where enforce mode would have refused;
  * `CLOSED`.
* Observation-only examples:
  * `VALIDATED` and `REJECTED`, on validation events;
  * `ACCEPTED`, on `PRINCIPAL_RESOLVED`.

Their `policy.mode` is `OBSERVATION_ONLY` and they carry no other `policy` field.

## Certificate object

```json
{
  "fingerprintSha256": "e3b0…",            // lower-case hex, the inventory key
  "publicKeyFingerprintSha256": "9f86…",   // SHA-256 of the SubjectPublicKeyInfo
  "publicKeyAlgorithm": "RSA", "publicKeySize": 2048,
  "serialNumber": "1001", "serialNumberHex": "03e9",
  "subjectDn": "CN=finance-app,OU=Finance,O=Example Corp,C=EU", "cn": "finance-app",
  "sans": ["DNS:finance-app.example.test"],
  "issuerDn": "CN=Example Application CA,O=Example Corp,C=EU",
  "notBefore": "2026-11-25T00:00:00Z", "notAfter": "2027-11-25T00:00:00Z",
  "keyUsage": ["digitalSignature", "keyEncipherment"], "extendedKeyUsage": ["clientAuth"],
  "crlDistributionPoints": ["http://crl.example.test/app-ca.crl"], "ocspUrls": [], "caIssuersUrls": [],
  "signatureAlgorithm": "SHA256withRSA", "version": 3,
  "pem": "-----BEGIN CERTIFICATE-----\n…"
}
```

## Fields specific to the observation-only examples

* `count`. A connection is counted once:
  * when both examples run on the node, the validation event counts `0` and `PRINCIPAL_RESOLVED` counts `1`;
  * with the SSL engine factory alone, the validation event counts `1`;
  * for `CERTIFICATE_VALIDATION_FAILED`, `count` is the number of identical rejections merged into the event.
* `connectionId` links the validation and principal events of one full handshake on one node.
* `tls.handshakeObserved` (on `PRINCIPAL_RESOLVED`) takes three values:
  * `true`: the validation was observed on this node;
  * `false`: the SSL engine factory runs but saw no validation, for example a resumed session;
  * absent: the SSL engine factory does not run.

  `source.port` is present only when the validation was observed.
* `observation.component` names the sender: `ssl-engine-factory` or `principal-builder`.
  `observation.principalEventExpected` says whether a `PRINCIPAL_RESOLVED` event will report the connection.
* `observation.claimedSubject` and `observation.claimedPrincipal` give the subject of the presented certificate and the
  principal that the broker's mapping rules give for it. This is a **claim**, not an authenticated identity.

How the inventory reads these events:

* `PRINCIPAL_RESOLVED`, and a validation event with `count` 1, count as uses of the certificate.
* A certificate seen only through a validation event is attributed to its claimed principal.
* A rejected certificate is never attributed to a principal; it raises `REJECTED_AUTHENTICATION`.

## Health event

```json
{"eventType": "EXTENSION_HEALTH", "timestamp": "…", "node": {"…": "…"},
 "metrics": {"mode": "OBSERVE_ONLY", "policyVersion": "3", "policyStatus": "LOADED", "queueSize": 0, "queueCapacity": 10000,
             "emitted": 1234, "dropped": 0, "sendFailures": 0, "denials": 4, "enforcedRejections": 0, "tlsRejections": 1,
             "revocationSnapshot": {"version": 2, "issuers": {"CN=Example Application CA,…": {"status": "FRESH", "crlNumber": "2", "revokedCount": 1}}}}}
```

The observation-only examples report `mode: OBSERVATION_ONLY` and their own counters
([list](../examples/certificate-observability/README.md#failure-isolation)).

## Delivery

Events are queued in memory (bounded) and sent by a background thread; Kafka network threads never wait, and a full
queue drops and counts new events. The enforcement examples send each batch once, after writing it to the local file.
The observation-only examples retry a failed batch for about 90 s before dropping it. The inventory ignores an
`eventId` it already stored.
