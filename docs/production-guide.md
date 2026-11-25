# Production guide

This guide covers what changes between the demonstration and a production platform: how to roll out, how to
operate, what is supported and what risks remain.

## Comparison of the mechanisms

| Mechanism | What it stops | Effect on established connections | Availability risk | Operations | Support |
|---|---|---|---|---|---|
| One trust domain per listener | Machine certificates on the client listener, application certificates on internal listeners, at the TLS handshake | Not applicable | None once the truststores are right | Low: cp-ansible variables | Native configuration |
| Network segmentation | Internal listeners reachable from application networks | Not applicable | A wrong rule is an outage | Low | Infrastructure |
| Identity governance at issuance | Duplicate and reserved names, at the source | Not applicable | None | Medium: onboarding pipeline | Process |
| JVM CRL properties | Revoked certificates at each new full handshake | **Not affected** | **High**: a CRL server outage blocks new connections and broker restarts | Medium | JVM mechanism, not recommended |
| Certificate Guard: denylist | A specific certificate, public key or serial, without the CA | Closed at next activity (enforce) | Low: a bad policy file never replaces the valid one | Low | Custom extension |
| Certificate Guard: signed CRLs | Revoked certificates, at the TLS handshake and at authentication | Closed at next activity (enforce) | Configurable: out-of-date CRL accepts with a warning or refuses | Medium: CRL endpoints | Custom extension |
| Certificate Guard: allowlist | Duplicate-name certificates for registered principals | Closed at next activity (enforce) | A certificate deployed before registration is refused | Medium: register before deploying | Custom extension |
| Certificate Guard: address binding | Machine certificates used from another host | Closed at next activity (enforce) | A wrong address list fences a node | Medium: address list from the inventory | Custom extension |
| Certificate inventory (observe mode) | Nothing: visibility only | None | None for Kafka | Low: one service and PostgreSQL | Custom extension and tooling |
| Hardware-protected keys (HSM, TPM) | A key copied to another host | Not applicable | HSM availability | High | Java PKCS#11 (not covered here) |

## Rollout

1. **Native controls first.** One issuing CA per family (applications, machines, administrators), one truststore
   per listener, network segmentation. Configuration only.
2. **Inventory in observe mode.** Deploy the broker jar with `certguard.security.mode=OBSERVE_ONLY` and the inventory
   service. Nothing changes for Kafka traffic. Let it run for some weeks.
3. **Clean up.** Use the dashboards to complete the address list of every machine and administration identity, and
   the registration of sensitive principals, until no legitimate traffic shows a `DENY_...` decision.
4. **Enforce step by step.** Switch to `ENFORCE_POLICY` (the `mode:` key of the policy file, no restart). Start the
   address binding on the inter-broker and administration listeners (`certguard.policy.binding.listeners`), the
   controller listener last. Keep `certguard.policy.reject.strategy=EXCEPTION` and
   `certguard.revocation.stale.action=ALLOW_WARN`.
5. **Integrate with the processes.** Certificate registration and retirement in the onboarding pipeline; denylist
   updates in the rotation and incident runbooks.

At each step, `bin/mode observe` in the demo, or `mode: OBSERVE_ONLY` in production, returns to observation in
seconds without a restart.

## Operations

### Policy file

* Generate it from your sources of truth rather than editing it by hand: the cp-ansible inventory (addresses of the
  brokers, controllers and administration hosts), the onboarding pipeline (registered certificates), the incident
  process (denylist).
* Increase `version` at every change. Sign it ([signed policy](configuration.md#4-signed-policy-optional)) and
  distribute it to every node with your configuration management tool.
* Check the result on each node: health events, JMX `PolicyVersion` and `PolicyStatus`, or the broker log line
  `policy loaded`.

### Certificate rotation

1. Issue the new certificate (same CN).
2. For an allowlisted principal: register the new fingerprint **before** deploying it. Both certificates now work.
3. Deploy the new certificate to the application.
4. Check in the inventory that the old certificate is no longer seen (rotation dashboard).
5. Retire the old certificate from the allowlist, or add it to the denylist, or have the CA revoke it.

### CRLs

* Point `certguard.revocation.crl.sources` at the CA's published CRLs over HTTP or HTTPS, one entry per issuing CA.
* Choose the behaviour when a CRL is out of date or unavailable: `ALLOW_WARN` (availability first, with the
  `WARN_CRL_STALE` decision and a `CRL_STALE` alert in the inventory) or `DENY` (security first: a PKI outage then
  becomes a Kafka outage for new connections).
* The refresh period sets the revocation delay: a revoked certificate is refused at most one refresh period plus the
  CA's publication delay after revocation.

### Inventory service

* Run it next to the cluster, with its own PostgreSQL database. Size the database for the observations you keep
  (`OBSERVATION_RETENTION_DAYS`).
* Its API has no authentication. Put it behind an authenticating reverse proxy or a network policy; only the Kafka
  nodes need to reach `POST /api/v1/events`.
* Monitor it with `GET /healthz` and `GET /metrics` (Prometheus). Feed the expiry and security alerts into your
  alerting system.
* Grafana in the demonstration runs with anonymous administrator access. Use your own Grafana and authentication.

### Monitoring the extension

* JMX `io.confluent.csta.certguard:type=CertificateObserver`: `Dropped` and `SendFailures` should stay at 0;
  `PolicyStatus` should be `LOADED`.
* Broker log, logger `io.confluent.csta.certguard`, level `WARN`: every refusal and every would-be refusal.

## Support status

| Mechanism | Status |
|---|---|
| Per-listener truststores (`listener.name.<listener>.ssl.*`), `ssl.client.auth=required`, `ssl.principal.mapping.rules`, `super.users`, ACLs, Control Center | Standard Confluent Platform configuration. Supported. |
| Network segmentation | Infrastructure. Outside Confluent's scope. |
| Identity governance (reserved names, ownership) | Your onboarding pipeline. No Kafka change. |
| `principal.builder.class` and `ssl.engine.factory.class` | Public Kafka extension points. The extension points are supported; the code plugged into them is yours. |
| Certificate Guard (denylist, allowlist, address binding, CRL enforcement, certificate reporting) | Reference implementation. **Not a Confluent product feature.** Needs validation by Confluent before production use. |
| Inventory service and dashboards | Your tooling. No risk for brokers in observe mode. |
| JVM CRL properties (`com.sun.net.ssl.checkRevocation`, `com.sun.security.enableCRLDP`) | JDK mechanism, not a Confluent feature. Not recommended. |
| `SANURIRULE:` principal mapping | Observed in Confluent Platform 8.4.1. Confirm documentation and support with Confluent before use. |

### Internal dependencies

| Dependency | Used by | Risk |
|---|---|---|
| `org.apache.kafka.common.security.authenticator.DefaultKafkaPrincipalBuilder` | `CertGuardPrincipalBuilder` (principal mapping and serialisation delegated to Kafka) | Public class, not documented API |
| `org.apache.kafka.common.security.ssl.SslPrincipalMapper` | `CertGuardPrincipalBuilder` | Public class, not documented API |
| Kafka passing unknown `certguard.*` broker properties to the plug-ins | Configuration | Observed behaviour, not a contract |
| Kafka closing a connection when the TLS engine reports an error | Closing revoked connections | Stable but undocumented behaviour |
| Principal resolved once per connection (Confluent Platform) or per request (Apache Kafka) | Re-evaluation of open connections | Both behaviours are handled |

### At every Confluent Platform upgrade

1. Build the broker jar against the new version (override `kafka.version` and `jackson.version` in
   [`java/pom.xml`](../java/pom.xml) with the versions of the new broker classpath).
2. Run `make test` on a demonstration platform with the new images (`CP_VERSION` in `demo/.env`).
3. Check the internal dependencies above.
4. Roll the new jar out in observe mode first.

### Questions for Confluent

1. Is running custom `ssl.engine.factory.class` and `principal.builder.class` implementations on brokers and KRaft
   controllers within support boundaries for the Confluent Platform version in use?
2. Is a native certificate revocation feature (CRL or OCSP) planned for Confluent Platform?
3. Is `SANURIRULE` a supported, documented capability, and from which release?

## Residual risks

Even with every mechanism enabled:

* A stolen key used **from the legitimate host** (same address, same listener) cannot be told apart from its owner.
  The address binding is a network control, not proof of machine identity: NAT and proxies hide the real source.
  Only keys that cannot leave the host (HSM, TPM) close this gap.
* An idle established connection is closed at its next activity, not instantly.
* Revocation depends on CRL freshness: with `ALLOW_WARN`, a revoked certificate can be accepted while the CRL is out
  of date; with `DENY`, a PKI outage blocks new connections.
* A client that sends no certificate, or fails before certificate validation, is visible only as a refused handshake.
* Certificate Guard runs on the broker critical path. It is your code and must be validated at every upgrade.
