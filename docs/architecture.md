# Architecture

## 1. Components

```
 Kafka broker or controller (one JVM)                                     outside Kafka
 ┌──────────────────────────────────────────────────────────────────┐
 │ Kafka network thread                                              │
 │  TLS handshake ─────────────▶ CertGuardSslEngineFactory           │
 │                                 ├ ObservingSslEngine   (handshake end, close, forced close)
 │                                 └ ObservingTrustManager (refused certificates, optional CRL check)
 │  principal resolution ──────▶ CertGuardPrincipalBuilder          │
 │                                 (certificate, source address, listener, principal → policy decision)
 │                                          │                        │
 │  shared runtime (one per JVM)            ▼                        │
 │   PolicyStore ──────────────▶ PolicyEngine ◀──── RevocationSnapshotManager
 │   (policy file, versioned,      (pure decision)   (CRLs downloaded and verified in the background)
 │    optional signature)                                            │
 │   SessionRegistry (open connections and their last decision)      │
 │   AuditSink (bounded queue, background thread) ──────────────────┼──▶ inventory service ──▶ PostgreSQL ──▶ Grafana
 │        └──▶ local audit file (JSON lines)                         │      (HTTP, batches)
 └──────────────────────────────────────────────────────────────────┘
```

Everything that runs inside Kafka is in one jar, [`certguard-broker`](../java/certguard-broker). It plugs into two
public Kafka extension points:

* `ssl.engine.factory.class` → [`CertGuardSslEngineFactory`](../java/certguard-broker/src/main/java/io/confluent/csta/certguard/ssl/CertGuardSslEngineFactory.java):
  creates the TLS engines with the listener's own keystore and truststore, as Kafka's default factory does, and
  wraps them to observe the handshake, refuse revoked certificates and close connections.
* `principal.builder.class` → [`CertGuardPrincipalBuilder`](../java/certguard-broker/src/main/java/io/confluent/csta/certguard/CertGuardPrincipalBuilder.java):
  builds the principal with Kafka's own default builder and mapping rules, then evaluates the policy.

The [inventory service](inventory-service.md) runs outside Kafka. Kafka never depends on it.

## 2. Where each control acts

| Layer | Component | Sees and does | Does not see |
|---|---|---|---|
| TLS handshake | JSSE validation + `ObservingTrustManager` | Full certificate chain, refusal reason, TCP peer. Refuses certificates revoked by a CRL (`certguard.revocation.tls.enforce`) | Resumed TLS sessions (no new validation) |
| Connection | `ObservingSslEngine` | End of handshake, full or resumed, close. Closes a connection whose decision became a refusal | Kafka requests |
| Authentication | `CertGuardPrincipalBuilder` | Validated certificate and chain, resolved principal, real source address, listener. Applies denylist, allowlist, CRLs, address binding | Connection close |
| Authorisation | Kafka authorizer (unchanged) | Principal, operation, resource, host | Certificate |

## 3. A new connection, step by step

1. The client connects to a listener. The listener's truststore decides whether the issuer is trusted (standard
   Kafka). `ObservingTrustManager` reports a refused certificate as a `REJECTED` event and, when enabled, refuses a
   certificate listed in the CA's CRL.
2. The handshake completes. Kafka asks the principal builder for the principal.
3. `CertGuardPrincipalBuilder` builds the principal exactly as Kafka would, reads the certificate and the source
   address, and asks the policy engine for a decision ([decision order](configuration.md#decision-order)).
4. It reports an `AUTHENTICATED` event with the decision, through the bounded queue.
5. In observe mode, the principal is returned whatever the decision. In enforce mode, a refusal throws an
   authentication exception: Kafka closes the connection before processing any request.
6. The Kafka authorizer then applies the ACLs, unchanged.

## 4. Established connections

Confluent Platform resolves the principal once per connection. A connection that is already open would therefore
never be checked again. Certificate Guard keeps a registry of open connections. When the policy or a CRL changes,
it re-evaluates every open connection:

* a changed decision is reported as a `POLICY_DECISION` event;
* in enforce mode, with `certguard.revocation.terminate.connections=true`, a connection whose decision became a
  refusal is closed by the TLS engine wrapper at its next network activity.

An idle connection is therefore closed at its next request, not instantly: no Kafka API lets a plug-in close a
connection itself.

## 5. Design rules

* **No blocking work on Kafka network threads.** Decisions use in-memory lookups only. The policy file and the CRLs
  are loaded by background threads and swapped atomically. Events are sent by a background thread.
* **Never weaker than Kafka.** Certificate Guard never relaxes TLS validation. It only adds refusals.
* **Observe before enforce.** In observe mode every decision is computed and reported, and nothing changes for Kafka
  traffic.
* **Bounded resources.** The event queue is bounded; when it is full, events are dropped and counted, never queued
  without limit.
* **No secrets in events.** Only public certificate data, addresses and decisions.

## 6. Behaviour on failure

| Failure | Behaviour |
|---|---|
| Inventory service down | Kafka keeps working. Events stay in the local audit file; the send failures and drops are counted. |
| CRL server unreachable | The last verified CRL stays in use until it expires. Then `certguard.revocation.stale.action` applies: accept with a warning (default) or refuse. |
| Invalid, unsigned or older policy file, or file deleted | The last valid policy stays in force; the status is reported. |
| No valid policy ever loaded | In enforce mode, privileged identities are refused (`certguard.policy.fail.closed`). Applications follow the standard ACLs. |
| Certificate Guard disabled (`certguard.security.mode=OFF`) | Pure pass-through: Kafka's own principal builder behaviour. |

## 7. The demonstration platform

The [demonstration](demo-guide.md) runs this architecture on Docker: one KRaft controller, two brokers, Control
Center, a simulated corporate PKI with three issuing CAs and a CRL server, the inventory service with PostgreSQL and
Grafana, and client hosts including an attacker host. The demo's own scripts are in [`demo/bin`](../demo/bin); they
are tools for the demonstration, not part of the solution.
