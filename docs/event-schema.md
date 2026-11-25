# Certificate event format

Brokers and controllers running Certificate Guard report what they see as JSON events. They send them in batches
(`POST /api/v1/events`, JSON array) to the [inventory service](inventory-service.md), and also write them as JSON
lines to a local file (`certguard.observer.audit.file`, default `/var/log/certguard/certificate-audit.jsonl`).

Events never contain private keys, passwords, TLS secrets or message payloads. The certificate itself is public; its
PEM form is included unless `certguard.observer.include.pem=false`.

## Event types

| `eventType` | When |
|---|---|
| `AUTHENTICATED` | The first time a principal is resolved on a TLS connection. Carries the policy decision. |
| `REJECTED` | A certificate was refused during the TLS handshake (untrusted issuer, revoked, expired). |
| `POLICY_DECISION` | The decision for an open connection changed because the policy or a CRL changed. |
| `HEARTBEAT` | A connection seen recently is still in use (every `certguard.observer.heartbeat.seconds`). |
| `CONNECTION_CLOSED` | A connection observed by the SSL engine wrapper was closed. |
| `EXTENSION_HEALTH` | Periodic health of the extension on one node (every `certguard.observer.health.seconds`). |

## Example

```json
{
  "eventId": "1f3a9c2e-…",                        // UUID, used to ignore duplicates
  "eventType": "AUTHENTICATED",
  "timestamp": "2026-11-25T10:00:00.123Z",
  "node": {"id": "11", "fqdn": "broker01.example.test", "role": "broker"},
  "listener": "CLIENT",
  "principal": "User:finance-app",                 // resolved Kafka principal; null when refused during TLS
  "source": {"ip": "172.28.0.101", "port": 51234}, // TCP peer; port null when not observable
  "tls": {"protocol": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384", "sessionId": "ab12…", "resumed": false, "handshakeObserved": true},
  "connectionId": null,
  "outcome": "ACCEPTED",                           // ACCEPTED | REJECTED | DENIED_POLICY | ALLOWED_POLICY | CLOSED
  "reason": "no local rule for this principal; standard ACLs apply",
  "policy": {"version": "3", "mode": "OBSERVE_ONLY", "decision": "ALLOW_UNLISTED_APPLICATION", "rule": null, "expectedIps": null},
  "certificate": { "…": "see below" },
  "chain": [ {"subjectDn": "…", "issuerDn": "…", "serialNumber": "…", "fingerprintSha256": "…"} ],
  "count": 1
}
```

`outcome = ALLOWED_POLICY` with a `DENY_...` decision means: observe mode, the connection was accepted, enforce mode
would have refused it.

## Certificate object

```json
{
  "fingerprintSha256": "e3b0…",            // lower-case hex, the inventory key
  "publicKeyFingerprintSha256": "9f86…",   // SHA-256 of the SubjectPublicKeyInfo
  "publicKeyAlgorithm": "RSA", "publicKeySize": 2048,
  "serialNumber": "1001", "serialNumberHex": "03e9",
  "subjectDn": "CN=finance-app,OU=Finance,O=Example Corp,C=EU",
  "cn": "finance-app",
  "sans": ["DNS:finance-app.example.test"],
  "issuerDn": "CN=Example Application CA,O=Example Corp,C=EU",
  "notBefore": "2026-11-25T00:00:00Z", "notAfter": "2027-11-25T00:00:00Z",
  "keyUsage": ["digitalSignature", "keyEncipherment"],
  "extendedKeyUsage": ["clientAuth"],
  "crlDistributionPoints": ["http://crl.example.test/app-ca.crl"],
  "ocspUrls": [], "caIssuersUrls": [],
  "signatureAlgorithm": "SHA256withRSA", "version": 3,
  "pem": "-----BEGIN CERTIFICATE-----\n…"
}
```

## Health event

`EXTENSION_HEALTH` events carry `metrics` instead of `certificate`:

```json
{"eventType": "EXTENSION_HEALTH", "timestamp": "…", "node": {"…": "…"},
 "metrics": {"mode": "OBSERVE_ONLY", "policyVersion": "3", "policyStatus": "LOADED", "queueSize": 0, "queueCapacity": 10000,
             "emitted": 1234, "dropped": 0, "sendFailures": 0, "denials": 4, "enforcedRejections": 0, "tlsRejections": 1,
             "revocationSnapshot": {"version": 2, "issuers": {"CN=Example Application CA,…": {"status": "FRESH", "crlNumber": "2", "revokedCount": 1}}}}}
```

## Delivery

* Events are queued in memory (bounded, `certguard.observer.queue.capacity`) and sent by a background thread. Kafka
  network threads never wait for the inventory service.
* When the queue is full, events are dropped and counted (`dropped`); they are still in the local file.
* The inventory service ignores an `eventId` it already stored, so a batch can be sent twice safely.
