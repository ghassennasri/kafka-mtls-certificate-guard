# Securing mTLS identities on Confluent Platform – solution guide

This guide answers four questions about client certificates on a Confluent Platform cluster that uses mutual TLS,
where the certificate CN is the Kafka principal. Each answer has three layers:

1. **Native capabilities**: what Confluent Platform and Kafka provide today, supported by Confluent.
2. **Operational controls**: PKI, network and onboarding measures. No Kafka change.
3. **Extension**: how Kafka's public extension points can close the remaining gap. Certificate Guard, in this
   repository, is a reference implementation.

Each answer points to the demonstration steps that show it ([demo guide](demo-guide.md)). Certificate Guard is not a
Confluent product feature. See [section 7](#7-support-boundaries) before any production use.

## 1. The identity model

* Every client, broker, controller and administration tool authenticates with a certificate.
* `ssl.principal.mapping.rules` turns the certificate CN into the Kafka principal (`CN=finance-app` → `User:finance-app`).
* ACLs name principals. Machine and administration identities are listed in `super.users`.

Kafka authorises the **principal**, not the certificate. Every valid certificate that maps to a principal gets that
principal's rights. The four questions follow from this.

## 2. Q1 – Accept only the new certificate after a rotation

### Native capabilities and limits

Confluent Platform reloads keystores and truststores dynamically. Rotating a certificate does **not** invalidate the
previous one. As long as the old certificate is valid and chains to a trusted CA, it maps to the same principal and
keeps the same ACLs. Changing a keystore password does not invalidate a copy of the keystore.

The JVM offers CRL checking through two system properties:

```properties
-Dcom.sun.net.ssl.checkRevocation=true
-Dcom.sun.security.enableCRLDP=true
```

What we observed with these properties on brokers (lab tests on Confluent Platform 8.4.1):

* A revoked client certificate is rejected at its next full TLS handshake.
* Connections already established are not affected.
* The CRL is downloaded synchronously during the handshake, on Kafka network threads.
* When the CRL server is unreachable, new connections fail, and a broker restarted during the outage does not start.

This is a JDK mechanism, not a documented Confluent Platform feature. We do not recommend it.

### Extension

Two Kafka extension points, `principal.builder.class` and `ssl.engine.factory.class`, make revocation possible per
certificate, without changing principals or ACLs:

* **Denylist** maintained by the platform team: certificate fingerprints, public-key fingerprints or issuer and serial
  number. No CA key is needed. Brokers reload the policy file within seconds, without restart.
* **Signed CRLs**: each broker downloads the CA's CRLs in the background, checks the signature and the validity dates,
  and keeps them in memory. A revoked certificate is refused during the TLS handshake. No network call happens on
  Kafka network threads.
* **Established connections**: when the policy or a CRL changes, open connections are re-evaluated and a revoked one
  is closed at its next network activity.
* **Choice when the CRL is out of date or unavailable**: keep accepting with a warning (availability first) or refuse
  (security first).

| Component | Role |
|---|---|
| [`CertGuardPrincipalBuilder`](../java/certguard-broker/src/main/java/io/confluent/csta/certguard/CertGuardPrincipalBuilder.java) | Evaluates the policy for each new connection |
| [`CertGuardSslEngineFactory`](../java/certguard-broker/src/main/java/io/confluent/csta/certguard/ssl/CertGuardSslEngineFactory.java) | Refuses revoked certificates during the TLS handshake, closes revoked connections |
| [`RevocationSnapshotManager`](../java/certguard-broker/src/main/java/io/confluent/csta/certguard/common/revocation/RevocationSnapshotManager.java) | Downloads, verifies and caches the CRLs in the background |
| [`PolicyEngine`](../java/certguard-broker/src/main/java/io/confluent/csta/certguard/common/policy/PolicyEngine.java) | Denylist, allowlist and revocation decisions |

**Demonstration:** [Q1](demo-guide.md#q1--accept-only-the-new-certificate-after-a-rotation). The old certificate is
blocked by fingerprint (step 4). After the CA revokes it, a producer that is already connected is cut within seconds,
and a new connection is refused during the TLS handshake (step 5). The ACLs never change (step 6).

## 3. Q2 – A broker certificate is usable only from its own machine

### Native capabilities and recommendations

The first control is to give each listener its own trust domain and to isolate the network paths.

| Listener | Trusted issuing CA |
|---|---|
| CLIENT | Application CA |
| INTERNAL | Infrastructure CA |
| CONTROLLER | Infrastructure CA |
| ADMIN | Administration CA |

Each listener has its own truststore:

```properties
listener.name.<listener>.ssl.truststore.location=...
```

A broker certificate is then refused on the CLIENT listener, and an application certificate on the INTERNAL and
CONTROLLER listeners, during the TLS handshake. This needs one issuing CA per family (applications, machines,
administrators); a common root alone is not enough. Combine it with interface binding, firewall rules and network
segmentation, so that infrastructure listeners are reachable only from infrastructure hosts.

Kafka ACLs can restrict a principal to given source hosts. This does not apply to principals in `super.users`, which
bypass authorisation.

### Residual limit

A broker certificate copied to another host that can reach the INTERNAL listener is still accepted. TLS proves
possession of the private key, not the identity of the machine.

### Extension

The principal builder runs after TLS validation and sees, for each connection, the certificate, the resolved
principal, the TCP source address and the listener. The policy file lists, for each machine and administration
identity, the addresses and listeners it may use. An unexpected combination is reported (observe mode) or refused
(enforce mode).

This is a network control, not cryptographic proof of machine identity. The address list must follow the
infrastructure inventory; cp-ansible's inventory already holds it.

| Component | Role |
|---|---|
| [`CertGuardPrincipalBuilder`](../java/certguard-broker/src/main/java/io/confluent/csta/certguard/CertGuardPrincipalBuilder.java) | Binds each machine identity to its addresses and listeners |
| [`LocalPolicy`](../java/certguard-broker/src/main/java/io/confluent/csta/certguard/common/policy/LocalPolicy.java) | The `privileged-identities` section of the policy file |

**Demonstration:** [Q2](demo-guide.md#q2--a-broker-certificate-is-usable-only-from-its-own-machine). A stolen broker
keystore is refused on the CLIENT listener by trust separation alone (step 3). On the INTERNAL listener it works and
writes into a finance topic (step 4) until the address binding is enforced (step 5). The real cluster is not affected
(steps 6 and 7), including a legitimate broker certificate renewal (step 8).

## 4. Q3 – A second certificate with the same name cannot borrow the identity

### Operational recommendations

With CN-based mapping, any valid certificate carrying the same CN gets the same Kafka identity and ACLs. The broker
cannot tell two such certificates apart. The main control therefore belongs at certificate issuance, in the PKI and
the onboarding pipeline:

* Keep a central registry of Kafka identities and their owners.
* Allow one owner per identity across tenants.
* Reserve machine and administration identities, so that no tenant can request them.
* Issue and renew a certificate only for the registered owner of the identity.
* Retire certificates and identities when an application is decommissioned.

The strongest form is upstream: the CA signs only the requests the pipeline approved.

Recent Confluent Platform versions (observed in 8.4.1) also accept a `SANURIRULE` principal mapping rule (SAN URI,
for example `spiffe://` identities). It changes where the principal comes from, but it does not prevent two
certificates from carrying the same identity. Confirm its documentation and support status with Confluent.

### Extension

For sensitive principals, an allowlist adds a runtime check: brokers accept only the certificate fingerprints
registered for that principal. During a rotation, the old and the new certificate are both registered for an overlap
period, then the old one is retired. ACLs do not change. The same check refuses a machine name carried by a
certificate from the wrong CA.

| Component | Role |
|---|---|
| [`demo/bin/onboard`](../demo/bin/onboard) | Example onboarding step: refuses reserved names and names owned by another tenant |
| [`CertGuardPrincipalBuilder`](../java/certguard-broker/src/main/java/io/confluent/csta/certguard/CertGuardPrincipalBuilder.java) | Enforces the allowlist (`application-identities` in the policy file) |

**Demonstration:** [Q3](demo-guide.md#q3--a-second-certificate-with-the-same-name-cannot-borrow-the-identity). A
duplicate certificate gets the finance rights (step 2) until the finance certificate is registered and the policy is
enforced (steps 3 and 4). A rotation with an overlap period works without ACL changes (step 5). A certificate that
carries a broker's name is refused (step 6), and the onboarding step refuses reserved and already-owned names (step 7).

## 5. Q4 – Know every certificate, its owner, where it is used and when it expires

### Native capabilities and external monitoring

Without changing the brokers, certificate lifecycle monitoring can already use:

* the PKI's certificate inventory and CRLs;
* deployment inventories (CI/CD, onboarding pipeline);
* inspection of keystores and truststores on the hosts;
* Kafka authentication metrics and Confluent audit logs;
* expiry alerts in the existing monitoring stack.

Kafka also ships an SSL engine factory that logs the CN of an expired client certificate when the handshake fails:

```properties
ssl.engine.factory.class=org.apache.kafka.common.security.ssl.CommonNameLoggingSslEngineFactory
```

See [KAFKA-15273](https://issues.apache.org/jira/browse/KAFKA-15273). It helps with expired certificates, but it does
not list the valid certificates in use.

### Extension and inventory service

The broker extension reports every certificate presented to a broker or controller, accepted or refused, with the
source address and the listener. It never reports private keys or passwords. Events go into a bounded in-memory queue
and are sent in the background: no network call on Kafka network threads. The extension does this in observe mode,
without any enforcement.

The inventory service stores the events and provides:

* fingerprint, serial number, issuer, subject and validity dates of each certificate;
* the Kafka principal, owner, source addresses and listeners;
* first-seen and last-seen times;
* expiry alerts at 60, 30, 15, 7 and 1 days, and when a certificate expires;
* revocation status, from the CA's CRLs, downloaded and verified by the service itself;
* rotation status: current, superseded, retired, unregistered;
* alerts for duplicate names, retired certificates still in use, machine certificates used from unexpected addresses
  and reserved names misused;
* Grafana dashboards, a JSON API and a CSV export.

Limits: the inventory shows certificates **seen** at authentication. "Seen recently" is not "connected now". A client
that sends no certificate is visible only as a refused handshake.

| Component | Role |
|---|---|
| [`CertificateMetadataExtractor`](../java/certguard-broker/src/main/java/io/confluent/csta/certguard/common/cert/CertificateMetadataExtractor.java) | Reads the public certificate data |
| [`AuditSink`](../java/certguard-broker/src/main/java/io/confluent/csta/certguard/common/audit/AuditSink.java) | Bounded queue, local file and background export |
| [`certguard-inventory`](../java/certguard-inventory) | Inventory service: storage, CRL checks, expiry, rotation, alerts |
| [Grafana dashboards](../demo/observability/grafana/dashboards) | Certificate Security Center, rotation, alerts, detail, health |

**Demonstration:** [Q4](demo-guide.md#q4--know-every-certificate-its-owner-where-it-is-used-and-when-it-expires).
A tenant is onboarded from a descriptor (step 1), every certificate seen is listed with its owner, addresses, expiry,
revocation and rotation status (steps 3 to 6), and expiry is detected without any new connection (steps 7 and 8).

## 6. Capability summary

| Capability | How it is delivered |
|---|---|
| Dynamic certificate rotation | Native Confluent Platform configuration |
| One trust domain per listener | Native Confluent Platform configuration |
| Network segmentation | Standard infrastructure controls |
| Duplicate identity prevention at issuance | PKI and onboarding governance |
| Expired-certificate diagnostics | Native Kafka capability |
| CRL check during the TLS handshake (JVM properties) | JVM mechanism, not recommended |
| Background CRL download and enforcement | Certificate Guard |
| Certificate denylist and allowlist | Certificate Guard |
| Closing revoked established connections | Certificate Guard |
| Certificate-to-address binding for machine identities | Certificate Guard |
| Runtime certificate inventory, expiry and rotation tracking | Certificate Guard (observe mode) and inventory service |

## 7. Support boundaries

Certificate Guard uses two public Kafka extension points:

| Extension point | Purpose |
|---|---|
| `principal.builder.class` | Principal resolution with access to the authentication context |
| `ssl.engine.factory.class` | TLS engine creation, used to observe and refuse handshakes |

It also depends on two Kafka classes that are public but not part of the documented API
(`DefaultKafkaPrincipalBuilder`, `SslPrincipalMapper`). See the [production guide](production-guide.md#support-status).

**Certificate Guard is a reference implementation. It is not a supported Confluent product feature.**
A production version needs customer-owned development and maintenance, security review, performance testing,
failure testing, compatibility checks at every Confluent Platform upgrade, and confirmation of the applicable
Confluent support boundaries.

## 8. Recommended next steps

1. Deploy one trust domain per listener and network segmentation first. They are native and supported.
2. Enforce identity ownership at certificate issuance, in the PKI and the onboarding pipeline.
3. Set up certificate lifecycle monitoring from the existing inventories and metrics.
4. Evaluate the certificate inventory (Certificate Guard in observe mode and the inventory service) on its own,
   separately from any enforcement.
5. Confirm with Confluent the support status of JVM CRL checking and of `SANURIRULE`.
6. Consider enforcement only where native and operational controls cannot meet the requirement, and roll it out as
   described in the [production guide](production-guide.md#rollout).
