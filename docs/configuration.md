# Configuration reference

## 1. Installation on a broker or controller

1. Build the jar: `make build`. The broker jar is `java/certguard-broker/target/certguard-broker-<version>.jar`. It
   contains only Certificate Guard: Kafka, Jackson and SLF4J are already on the Confluent Platform classpath.
2. Copy it to every broker and controller, in a directory on the Kafka classpath (for example
   `/usr/share/java/kafka`, or a directory added through the `CLASSPATH` environment variable).
3. Add the properties below to `server.properties` (or `KAFKA_...` environment variables with the Confluent Docker
   images: `certguard.security.mode` becomes `KAFKA_CERTGUARD_SECURITY_MODE`).
4. Install the policy file and, for CRL enforcement, the issuing CA certificates.
5. Restart the node. Afterwards, policy changes need no restart.

Minimal configuration, observe mode:

```properties
principal.builder.class=io.confluent.csta.certguard.CertGuardPrincipalBuilder
ssl.engine.factory.class=io.confluent.csta.certguard.ssl.CertGuardSslEngineFactory
certguard.security.mode=OBSERVE_ONLY
certguard.policy.file=/etc/certguard/policy/policy.yaml
certguard.observer.collector.url=https://certguard-inventory.example.internal:8080/api/v1/events

# tells the SSL engine factory which listener it serves (one line per SSL listener)
listener.name.client.certguard.listener.name=CLIENT
listener.name.internal.certguard.listener.name=INTERNAL
listener.name.controller.certguard.listener.name=CONTROLLER
```

`ssl.principal.mapping.rules`, `super.users`, the authorizer and the keystores keep their current values. The
principal Certificate Guard returns is exactly the one Kafka builds without it.

The [demonstration compose file](../demo/docker-compose.yml) contains a complete working configuration.

## 2. Broker properties

### Mode and node

| Property | Default | Meaning |
|---|---|---|
| `certguard.security.mode` | `OFF` | `OFF` (pure pass-through), `OBSERVE_ONLY` (report, never refuse) or `ENFORCE_POLICY`. The `mode:` key of the policy file overrides it at runtime |
| `certguard.node.fqdn` | canonical host name | Node name in the events |
| `certguard.node.role` | from `process.roles` | `broker`, `controller` or `combined` |
| `listener.name.<listener>.certguard.listener.name` | none | Listener name used in events and listener rules (see the example above) |

### Policy

| Property | Default | Meaning |
|---|---|---|
| `certguard.policy.file` | none | Policy file (section 3) |
| `certguard.policy.reload.seconds` | `5` | How often the file is checked for changes |
| `certguard.policy.signature.public.key` | none | Ed25519 public key (PEM). When set, the policy is loaded only with a valid `<file>.sig` (section 4) |
| `certguard.policy.reject.strategy` | `EXCEPTION` | `EXCEPTION`: the broker closes the connection. `ANONYMOUS`: the principal becomes `User:ANONYMOUS` and the ACLs refuse it |
| `certguard.policy.machine.binding` | `true` | Apply the address and listener binding of privileged identities |
| `certguard.policy.binding.listeners` | all | Comma-separated listeners where the binding applies, to roll it out listener by listener |
| `certguard.policy.fail.closed` | `true` | As long as no valid policy file has been loaded, refuse privileged identities in enforce mode. Once one is loaded, a later bad file never replaces it |

### Revocation (CRLs)

| Property | Default | Meaning |
|---|---|---|
| `certguard.revocation.crl.sources` | none | `<issuer-ca-certificate-file>=<crl-url>;...` One entry per issuing CA. The CRL signature is verified with that certificate |
| `certguard.revocation.refresh.seconds` | `10` | Download period |
| `certguard.revocation.timeout.ms` | `3000` | Connection and read timeout |
| `certguard.revocation.max.bytes` | `1572864` | Largest accepted CRL |
| `certguard.revocation.clock.skew.seconds` | `60` | Tolerance on the CRL validity dates |
| `certguard.revocation.stale.action` | `ALLOW_WARN` | When the last CRL is out of date: `ALLOW_WARN` (accept, report `WARN_CRL_STALE`) or `DENY` |
| `certguard.revocation.unavailable.action` | `ALLOW_WARN` | When no CRL was ever downloaded: `ALLOW_WARN` or `DENY` |
| `certguard.policy.revocation.checks` | `true` | Use the CRLs in policy decisions |
| `certguard.revocation.tls.enforce` | `false` | Also refuse revoked certificates during the TLS handshake (enforce mode) |
| `certguard.revocation.terminate.connections` | `false` | Close established connections whose decision becomes a refusal (enforce mode) |

### Reporting

| Property | Default | Meaning |
|---|---|---|
| `certguard.observer.collector.url` | none | Inventory service endpoint (`.../api/v1/events`). Empty: no sending |
| `certguard.observer.audit.file` | `/var/log/certguard/certificate-audit.jsonl` | Local copy of every event. Empty: disabled |
| `certguard.observer.queue.capacity` | `10000` | In-memory event queue; beyond it, events are dropped and counted |
| `certguard.observer.flush.ms` | `1000` | Batching delay |
| `certguard.observer.http.timeout.ms` | `2000` | Timeout when sending to the inventory service |
| `certguard.observer.heartbeat.seconds` | `60` | Heartbeat of connections still in use. `0`: disabled |
| `certguard.observer.health.seconds` | `15` | Health event period. `0`: disabled |
| `certguard.observer.include.pem` | `true` | Include the (public) certificate in PEM form in the events |

### TLS

| Property | Default | Meaning |
|---|---|---|
| `certguard.tls.disable.session.cache` | `false` | Limit TLS session resumption on the broker, so that every connection goes through full certificate validation |

## 3. Policy file

The policy file belongs to the platform team. Every node checks it every `certguard.policy.reload.seconds` and
switches to a new version atomically: connections being handled never wait.

```yaml
version: 7                      # must increase at every change; a lower version is refused
mode: ENFORCE_POLICY            # optional: OBSERVE_ONLY or ENFORCE_POLICY, overrides certguard.security.mode

# Machine and administration identities (super users): allowed addresses and listeners.
privileged-identities:
  broker01.example.test:
    allowed-ips: [172.28.0.11]
    allowed-listeners: [INTERNAL, CONTROLLER]
  platform-admin:
    allowed-ips: [172.28.0.50]
    allowed-listeners: [ADMIN]
    approved-certificates: [<sha256>]   # optional: only these certificates for this identity

# Allowlist: for these principals, only the registered certificates are accepted.
application-identities:
  finance-app:
    approved-certificates:
      - 3f1c…   # finance-app-v3
      - 9ab0…   # finance-app-v2, until the end of the rotation overlap

# Denylist: refused whatever the CA says.
denylist:
  certificate-fingerprints: [10704c46…]
  public-key-fingerprints: []
  issuer-serials: [{issuer: "CN=Example Application CA,O=Example Corp,C=EU", serial: "1001"}]
```

* Fingerprints are SHA-256 in hexadecimal (colons are accepted). Serial numbers are decimal.
* The file may also be JSON.
* A deleted, invalid, unsigned (when a key is configured) or older file never replaces the policy in force. The
  status is visible in the health events and in JMX (`PolicyStatus`). A typo in the policy file therefore cannot
  cut the cluster's own connections.
* In observe mode, every decision is still computed and reported. This is how the dashboards show what enforcement
  would refuse, before it is switched on.

### Decision order

For each new connection, the first rule that refuses wins:

1. the certificate's validity dates (`DENY_EXPIRED`, `DENY_NOT_YET_VALID`);
2. the denylist (`DENY_DENYLIST_FINGERPRINT`, `DENY_DENYLIST_PUBLIC_KEY`, `DENY_DENYLIST_ISSUER_SERIAL`);
3. the CRLs (`DENY_REVOKED_CRL`; `DENY_CRL_STALE` / `DENY_CRL_UNAVAILABLE` or the matching `WARN_...`);
4. privileged identities, meaning super users and identities listed under `privileged-identities`
   (`DENY_POLICY_UNAVAILABLE`, `DENY_PRIVILEGED_UNBOUND`, `DENY_UNEXPECTED_IP`, `DENY_UNEXPECTED_LISTENER`,
   `DENY_CERT_NOT_APPROVED`);
5. the application allowlist (`DENY_CERT_NOT_APPROVED`).

Otherwise the decision is `ALLOW` (a rule matched) or `ALLOW_UNLISTED_APPLICATION` (no rule for this principal:
the standard ACLs apply).

## 4. Signed policy (optional)

Protects the policy file against an unauthorised change on a node.

```bash
tools/sign-policy.sh keygen /secure/place          # once: policy-signing.key (secret) and policy-signing.pub
tools/sign-policy.sh sign policy.yaml /secure/place/policy-signing.key   # after every change: policy.yaml.sig
```

Distribute `policy-signing.pub` to every node and set `certguard.policy.signature.public.key`. Write `policy.yaml`,
then `policy.yaml.sig`: a node keeps the current policy until both match.

## 5. Monitoring

* **JMX**: `io.confluent.csta.certguard:type=CertificateObserver` exposes `Mode`, `PolicyVersion`, `PolicyStatus`,
  `Emitted`, `Dropped`, `SendFailures`, `QueueSize`, `Denials`, `EnforcedRejections`, `TlsRejections`,
  `RevocationSnapshotVersion`, `RevocationSummary`, and the operations `reloadPolicy` and `refreshCrl`.
* **Health events**: every `certguard.observer.health.seconds`, in the local file and in the inventory service
  (Grafana dashboard *Infrastructure health*).
* **Broker log**: every refusal and every would-be refusal in observe mode is logged at `WARN` by the logger
  `io.confluent.csta.certguard`.
