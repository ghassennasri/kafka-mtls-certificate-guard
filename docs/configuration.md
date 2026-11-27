# Configuration

This page covers the configuration of the enforcement examples, as used in the laboratory. The values are laboratory
examples, not recommended defaults. The observation-only examples have their own settings
([configuration](../examples/certificate-observability/README.md#configuration)).

## 1. How Kafka loads the examples

The enforcement examples are one jar, `java/certguard-broker/target/certguard-broker-<version>.jar` (`make build`).
It contains only the example code, because Kafka, Jackson and SLF4J are already on the Confluent Platform classpath.
In the laboratory the jar is mounted into each broker and the controller and added through `CLASSPATH`
([`demo/docker-compose.yml`](../demo/docker-compose.yml)). Kafka then instantiates the classes named by two broker
properties:

```properties
# laboratory example
principal.builder.class=io.confluent.csta.certguard.CertGuardPrincipalBuilder
ssl.engine.factory.class=io.confluent.csta.certguard.ssl.CertGuardSslEngineFactory
certguard.security.mode=OBSERVE_ONLY
certguard.policy.file=/etc/certguard/policy/policy.yaml
certguard.observer.collector.url=http://inventory:8080/api/v1/events

# tells each SSL engine factory instance which listener it serves (one line per SSL listener)
listener.name.client.certguard.listener.name=CLIENT
listener.name.internal.certguard.listener.name=INTERNAL
listener.name.controller.certguard.listener.name=CONTROLLER
```

With the Confluent Docker images, each property becomes a `KAFKA_…` environment variable. For example,
`certguard.security.mode` becomes `KAFKA_CERTGUARD_SECURITY_MODE`. Kafka creates one principal builder per
connection and one SSL engine factory per listener. It passes the `certguard.*` properties through to them; this is
observed behaviour, not a documented contract. `ssl.principal.mapping.rules`, `super.users`, the authorizer and the
keystores keep their values. The principal builder returns the principal that Kafka's default builder produces.

## 2. Broker properties

All properties are read in
[`ExtensionConfig`](../java/certguard-broker/src/main/java/io/confluent/csta/certguard/common/runtime/ExtensionConfig.java).

| Property | Default | Meaning |
|---|---|---|
| `certguard.security.mode` | `OFF` | `OFF` (pass-through), `OBSERVE_ONLY` (report, never refuse) or `ENFORCE_POLICY`. The policy file's `mode:` key overrides it at runtime |
| `listener.name.<listener>.certguard.listener.name` | none | Listener name used in events and listener rules |
| `certguard.node.fqdn` / `certguard.node.role` | host name / from `process.roles` | Node identity in events |
| `certguard.policy.file` | none | Policy file (section 3) |
| `certguard.policy.reload.seconds` | `5` (laboratory: `2`) | How often the file is checked for changes |
| `certguard.policy.signature.public.key` | none | Ed25519 public key (PEM); the policy then loads only with a valid `<file>.sig` (section 4) |
| `certguard.policy.reject.strategy` | `EXCEPTION` | `EXCEPTION` closes the connection; `ANONYMOUS` maps the principal to `User:ANONYMOUS` so that the ACLs refuse it |
| `certguard.policy.machine.binding` / `binding.listeners` | `true` / all | Apply the IP and listener binding of privileged identities, and on which listeners |
| `certguard.policy.fail.closed` | `true` | Until a valid policy is loaded, refuse privileged identities in enforce mode |
| `certguard.revocation.crl.sources` | none | `<issuer-ca-certificate-file>=<crl-url>;…`, one entry per issuing CA; the CRL signature is verified with that certificate |
| `certguard.revocation.refresh.seconds` | `10` (laboratory: `5`) | Download period (also `timeout.ms`, `max.bytes`, `clock.skew.seconds`) |
| `certguard.revocation.stale.action` / `unavailable.action` | `ALLOW_WARN` | Out-of-date CRL / no CRL ever downloaded: `ALLOW_WARN` (accept, report `WARN_…`) or `DENY` |
| `certguard.policy.revocation.checks` | `true` | Use the CRLs in policy decisions |
| `certguard.revocation.tls.enforce` | `false` (laboratory: `true`) | Also refuse revoked certificates during the TLS handshake (enforce mode) |
| `certguard.revocation.terminate.connections` | `false` (laboratory: `true`) | Close established connections whose decision becomes a refusal, at their next network activity (enforce mode) |
| `certguard.observer.collector.url` | none | Inventory endpoint; empty sends nothing |
| `certguard.observer.audit.file` | `/var/log/certguard/certificate-audit.jsonl` | Local copy of each event that leaves the queue |
| `certguard.observer.queue.capacity` / `flush.ms` | `10000` / `1000` | Bounded queue (overflow dropped and counted), batching delay |
| `certguard.observer.http.timeout.ms` | `2000` | Connect timeout (request timeout 5 s); a failed batch is not resent |
| `certguard.observer.heartbeat.seconds` / `health.seconds` / `include.pem` | `60` / `15` / `true` | Heartbeats of open connections, health events, PEM in events |
| `certguard.tls.disable.session.cache` | `false` | Shrinks the server-side TLS 1.2 session cache; stateless TLS 1.3 tickets are not affected |

The SSL engine factory reads file-based JKS or PKCS12 keystores and truststores. PEM values in the broker
configuration are not supported.

## 3. Policy file

The policy file in the laboratory is generated by `make setup` and changed by `bin/policy` and `bin/mode`. Every node
checks it every `certguard.policy.reload.seconds` and switches to a new version atomically.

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

* Fingerprints are SHA-256 in hexadecimal (colons accepted). Serial numbers are decimal. The file may also be JSON.
* A deleted, invalid, unsigned (when a key is configured) or older file never replaces the policy in force. Its
  status is reported in health events and JMX (`PolicyStatus`).
* In observe mode every decision is still computed and reported.

### Decision order

For each new connection, the first rule that refuses wins
([`PolicyEngine.evaluate`](../java/certguard-broker/src/main/java/io/confluent/csta/certguard/common/policy/PolicyEngine.java#L69)):

1. validity dates (`DENY_EXPIRED`, `DENY_NOT_YET_VALID`);
2. denylist (`DENY_DENYLIST_FINGERPRINT`, `DENY_DENYLIST_PUBLIC_KEY`, `DENY_DENYLIST_ISSUER_SERIAL`);
3. CRLs (`DENY_REVOKED_CRL`; `DENY_CRL_STALE` / `DENY_CRL_UNAVAILABLE` or the matching `WARN_…`);
4. privileged identities, meaning super users and identities under `privileged-identities`. The codes are
   `DENY_POLICY_UNAVAILABLE`, `DENY_PRIVILEGED_UNBOUND`, `DENY_UNEXPECTED_IP`, `DENY_UNEXPECTED_LISTENER` and
   `DENY_CERT_NOT_APPROVED`;
5. application allowlist (`DENY_CERT_NOT_APPROVED`).

Otherwise the decision is `ALLOW` (a rule matched) or `ALLOW_UNLISTED_APPLICATION` (no rule for this principal: the
standard ACLs apply).

## 4. Signed policy (optional)

The policy loader can require a detached Ed25519 signature. The laboratory does not enable it.

```bash
tools/sign-policy.sh keygen <dir>                       # policy-signing.key (secret) and policy-signing.pub
tools/sign-policy.sh sign policy.yaml <dir>/policy-signing.key   # writes policy.yaml.sig
```

With `certguard.policy.signature.public.key` set, a node keeps the current policy until `policy.yaml` and
`policy.yaml.sig` match.

## 5. Monitoring

* **JMX.** `io.confluent.csta.certguard:type=CertificateObserver` exposes the mode, the policy version and status, and
  the event and refusal counters. Its operations are `reloadPolicy` and `refreshCrl`.
* **Health events.** They are sent every `certguard.observer.health.seconds` (Grafana: *Infrastructure health*).
* **Broker log.** The logger `io.confluent.csta.certguard` writes every refusal and every would-be refusal at `WARN`.

