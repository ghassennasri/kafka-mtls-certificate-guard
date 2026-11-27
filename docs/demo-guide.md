# Laboratory Demonstration

Four scenarios, one per question, run on a small Confluent Platform 7.9.11 cluster: KRaft, mTLS on every listener,
Control Center. Each step lists its commands and the expected observation, and checks that observation
automatically. A successful run shows the behaviour under these laboratory conditions only. It does not show that the
mechanism is ready for production ([limitations and supportability](../README.md#limitations-and-supportability)).

The identity model stays the same throughout: the certificate CN is the Kafka principal, ACLs name principals, and no
client changes its configuration. The scenarios use the enforcement examples ([architecture](architecture.md#2-a-certificate-security-enforcement-examples)).
The observation-only examples have their own scenarios ([`make obs-test`](../examples/certificate-observability/README.md#tests-and-results)).

## Platform

```
                                         CA (simulated corporate PKI)  -> signed CRLs on http://crl.example.test
 finance-app 172.28.0.101 ─┐
 hr-app      172.28.0.102 ─┤  CLIENT   :9093  trusts the Application CA only
 payment-app 172.28.0.103 ─┤                                         ┌─ controller.example.test 172.28.0.21 (KRaft)
 rogue-host  172.28.0.199 ─┼─────────────► broker01.example.test .11 ┤  CONTROLLER :9096 trusts the Infrastructure CA
                           │               broker02.example.test .12 │
 platform-admin .50 ───────┤  ADMIN    :9095  trusts the Administration CA
 control-center .40 ───────┘  INTERNAL :9094  trusts the Infrastructure CA (broker to broker)

 Control Center  http://localhost:9021        Grafana  http://localhost:3000
```

* **Certificate authorities.** Three issuing CAs (Application, Infrastructure, Administration) sit under one root.
* **Machine identities.** Machine certificates carry the FQDN as CN. Machines, the platform team and Control Center
  are super users.
* **Attacker host.** `rogue-host` plays an attacker; stolen keystores can be copied onto it.
* **Policy file.** Every node reloads `demo/state/policy/policy.yaml` within about 2 seconds. The platform starts in
  observe mode: decisions are reported, nothing is refused.
* **Generated material.** `make setup` generates all keys and passwords locally, outside version control.

## Running

Requirements: Docker with Compose v2 (8 GB of memory for Docker), `jq`, `python3`, OpenSSL 3, JDK 17 or later.

```bash
make setup         # build the jars, create the PKI, keystores and policy
make up            # start the platform, onboard the finance and hr tenants (about 2 minutes)
make q1            # one scenario, step by step: Enter runs each step
make q2 STEP=4     # only step 4 (STEP=4- runs from step 4 to the end)
AUTO=1 make q3     # without pauses
make test          # unit tests, then a fresh platform and Q1–Q4 without pauses (about 10 minutes)
```

Run `make` from the repository root and the [`bin/`](../demo/bin) commands of the step tables from `demo/`. Run the
scenarios in order: Q4 shows the history that Q1–Q3 created. `make reset` replays everything from a fresh platform.

After each step the script prints `✔ as expected` or `✘ not as expected`, with the first result that did not match.
`make test` ends with one line per scenario, for example `Q2  7/7 steps as expected, 1 to check by eye`. It fails if
any step does not match. The logs are saved in `demo/state/acceptance/`.

**Last recorded run** (CP 7.9.11, 2026-11-26): all 27 automated steps matched. Three steps are visual checks in
Control Center or Grafana (Q2 step 7, Q4 steps 4 and 6).

**Reading a connection test.** `bin/try` prints one line per layer that answered:

| Result | Meaning |
|---|---|
| `✅ ACCEPTED as User:finance-app` | TLS and the policy accepted the certificate |
| `✅ PRODUCED 1 message to …` | The ACLs allowed the write |
| `⚠️ ACCEPTED …, but the Certificate Guard policy would deny it` | Observe mode: accepted, decision reported |
| `⛔ REJECTED during the TLS handshake` | Untrusted issuer, or revoked in the broker's CRL snapshot |
| `⛔ REJECTED by the Certificate Guard policy` | TLS succeeded, then the broker closed the connection before any request (`DENY_…` code) |
| `⛔ DENIED by Kafka ACLs` | Authenticated, but not authorised |

`bin/mode observe` and `bin/mode enforce` switch every node in about 2 seconds, without restart.

---

## Q1 — Certificate rotation and rejection of previously issued certificates

**Behaviour explored.** After a rotation, the old certificate keeps its CN, principal and ACLs until it expires.

**Mechanism illustrated.** The example uses two approaches:

* **A. Fingerprint denylist.** The platform team blocks the old certificate's fingerprint in the policy file, with no
  CA key and no ACL change.
* **B. CA revocation.** Brokers download and verify the CA's signed CRL in the background (every 5 s here). They refuse
  the revoked certificate during the TLS handshake and close an open connection at its next network activity.

| # | Commands | Expected observation |
|---|---|---|
| 1 | `bin/cert finance-app-v1 finance-app-v2` | Same CN `finance-app`, serials 1001 and 1002, different fingerprints |
| 2 | `bin/try finance-app-v1 --produce finance.transactions`<br>`bin/try finance-app-v2 --produce finance.transactions`<br>`bin/admin kafka-acls --list --topic finance.transactions` | Both ACCEPTED as `User:finance-app` and PRODUCED. The ACLs name `User:finance-app` only |
| 3 | `bin/mode enforce` | `policy v2: mode = ENFORCE_POLICY`, loaded by broker01, broker02 and controller, no restart |
| 4 | `bin/policy block finance-app-v1`<br>`bin/try finance-app-v1 --produce finance.transactions`<br>`bin/try finance-app-v2 --produce finance.transactions` | v1 REJECTED by the policy, `DENY_DENYLIST_FINGERPRINT`. v2 ACCEPTED and PRODUCED |
| 5 | `bin/policy unblock finance-app-v1`<br>`bin/live-producer finance-app-v1 finance.transactions 20 &`<br>`bin/ca revoke finance-app-v1 keyCompromise`<br>`bin/try finance-app-v1` | The producer delivers one message per second, then fails a few seconds after the revocation. A new v1 connection is REJECTED during the TLS handshake |
| 6 | `bin/try finance-app-v2 --produce finance.transactions`<br>`bin/admin kafka-acls --list --topic finance.transactions`<br>`bin/inventory finance-app` | v2 still works. The ACLs are unchanged. The inventory shows v1 `REVOKED` |

**Code.** The relevant classes are
[`PolicyEngine`](../java/certguard-broker/src/main/java/io/confluent/csta/certguard/common/policy/PolicyEngine.java),
[`RevocationSnapshotManager`](../java/certguard-broker/src/main/java/io/confluent/csta/certguard/common/revocation/RevocationSnapshotManager.java),
[`ObservingTrustManager`](../java/certguard-broker/src/main/java/io/confluent/csta/certguard/ssl/ObservingTrustManager.java),
[`ObserverRuntime.reevaluateSessions`](../java/certguard-broker/src/main/java/io/confluent/csta/certguard/common/runtime/ObserverRuntime.java#L123)
and [`ObservingSslEngine`](../java/certguard-broker/src/main/java/io/confluent/csta/certguard/ssl/ObservingSslEngine.java).
The demo scripts behind the steps are [`bin/policy`](../demo/bin/policy) and [`bin/ca`](../demo/bin/ca).

**Limitations.**

* The live producer was cut because it kept sending; an idle connection is closed only at its next network activity.
* Revocation delay is the CRL refresh period plus the CA's publication delay. Out-of-date or unavailable CRLs mean a
  choice between accepting with a warning and refusing.
* The JVM's own CRL checking behaves differently
  ([architecture](architecture.md#2-a-certificate-security-enforcement-examples)).

---

## Q2 — Listener isolation and certificate-to-address binding

**Behaviour explored.** A broker certificate is a super user and bypasses every ACL, including host-based ACLs. A
copied broker keystore works from any machine that reaches a listener trusting its issuer.

**Mechanism illustrated.** The scenario combines a native control and an example mechanism:

* **Native: one truststore per listener.** Each listener has its own truststore
  (`listener.name.<listener>.ssl.truststore.location`) and each certificate family its own issuing CA. The CLIENT
  listener then refuses a broker certificate during the TLS handshake. A common root alone is not enough.
* **Example: IP and listener binding.** The policy lists the allowed addresses and listeners of each machine and
  administration identity. The broker refuses other combinations after TLS, before any request.

| # | Commands | Expected observation |
|---|---|---|
| 1 | `docker exec certguard-broker01 grep '^super.users' /etc/kafka/kafka.properties`<br>`bin/cert broker01` | `User:broker01.example.test` is a super user; the certificate comes from the Infrastructure CA |
| 2 | `bin/steal broker01 rogue-host` | rogue-host (172.28.0.199) holds broker01's private key and keystore password |
| 3 | `bin/try broker01 --from rogue-host --listener CLIENT` | REJECTED during the TLS handshake: the listener does not trust the issuer |
| 4 | `bin/mode observe`<br>`bin/try broker01 --from rogue-host --listener INTERNAL --produce finance.transactions`<br>`bin/inventory alerts` | ⚠️ ACCEPTED as `User:broker01.example.test` with `DENY_UNEXPECTED_IP`; it writes into a finance topic. Alert `PRIVILEGED_CERT_UNEXPECTED_IP` |
| 5 | `bin/policy show`<br>`bin/mode enforce`<br>`bin/try broker01 --from rogue-host --listener INTERNAL --produce finance.transactions` | The policy lists 172.28.0.11 for broker01. The stolen certificate is REJECTED, `DENY_UNEXPECTED_IP` |
| 6 | `bin/admin kafka-metadata-quorum describe --status`<br>`bin/admin kafka-topics --describe --topic finance.transactions`<br>`bin/try finance-app-v2 --produce finance.transactions` | The quorum has a leader, both partitions show `Isr: 11,12` or `12,11`, applications still produce |
| 7 | Control Center, Brokers and Topics pages (visual check) | 2 brokers, metadata quorum connected, topics healthy |
| 8 | `bin/rotate-broker01`<br>`bin/inventory broker01.example.test`<br>`bin/try broker01 --from rogue-host --listener INTERNAL` | broker01 restarts with its renewed certificate (serial 3002), seen from 172.28.0.11 as `current`. The stolen old certificate is still refused from rogue-host |

**Code.** The relevant classes are
[`CertGuardPrincipalBuilder`](../java/certguard-broker/src/main/java/io/confluent/csta/certguard/CertGuardPrincipalBuilder.java)
and [`PolicyEngine`](../java/certguard-broker/src/main/java/io/confluent/csta/certguard/common/policy/PolicyEngine.java)
(`privileged-identities` in [`LocalPolicy`](../java/certguard-broker/src/main/java/io/confluent/csta/certguard/common/policy/LocalPolicy.java)).
The listener truststores are configured in [`docker-compose.yml`](../demo/docker-compose.yml).

**Limitations.**

* An IP address is a network property, not proof of which machine holds the key. A stolen key used from the real
  machine, or behind the same NAT address, is not detected.
* The address list must follow the infrastructure inventory. A wrong list fences off a legitimate node.

---

## Q3 — Identity ownership and duplicate certificate identities

**Behaviour explored.** Any certificate the CA issues with `CN=finance-app` gets finance-app's rights. An
application certificate issued with a broker's name is a super user on the client listener.

**Mechanism illustrated.** The main control sits at issuance: the CA signs only names the requester owns. The
scenario shows two layers:

* **Onboarding step.** A process control outside Kafka. It refuses reserved names and names that another tenant owns,
  and records the owner and certificate fingerprints.
* **Per-principal allowlist.** Brokers accept only the registered fingerprints of a sensitive principal. During a
  rotation, both certificates are registered for an overlap period.

| # | Commands | Expected observation |
|---|---|---|
| 1 | `bin/cert finance-app-v2 finance-app-rogue` | Same CN, same issuing CA, different serial and key |
| 2 | `bin/mode observe`<br>`bin/try finance-app-rogue --produce finance.transactions`<br>`bin/inventory alerts` | The duplicate is ACCEPTED as `User:finance-app` and PRODUCED. Alert `DUPLICATE_CN_UNREGISTERED` |
| 3 | `bin/policy register finance-app finance-app-v2`<br>`bin/try finance-app-rogue` | Registration reloaded in about 2 seconds; ⚠️ the duplicate is flagged `DENY_CERT_NOT_APPROVED` |
| 4 | `bin/mode enforce`<br>`bin/try finance-app-rogue --produce finance.transactions`<br>`bin/try finance-app-v2 --produce finance.transactions` | The duplicate is REJECTED, `DENY_CERT_NOT_APPROVED`. The registered certificate is ACCEPTED and PRODUCED |
| 5 | `bin/try finance-app-v3`<br>`bin/policy register finance-app finance-app-v3`<br>`bin/try finance-app-v3 --produce finance.transactions`<br>`bin/policy retire finance-app finance-app-v2`<br>`bin/try finance-app-v2` | v3 is REJECTED until registered, then ACCEPTED and PRODUCED. After retirement, v2 is REJECTED. The ACLs never change |
| 6 | `bin/cert app-claims-broker01`<br>`bin/mode observe`<br>`bin/try app-claims-broker01 --produce finance.transactions`<br>`bin/mode enforce`<br>`bin/try app-claims-broker01 --produce finance.transactions` | An Application CA certificate with `CN=broker01.example.test`. Observe: ⚠️ accepted as a super user, writes into a finance topic. Enforce: REJECTED, `DENY_UNEXPECTED_IP` |
| 7 | `bin/onboard config/tenants/claim-broker-name.yaml`<br>`bin/onboard config/tenants/claim-finance.yaml` | Both refused: reserved machine or administrator identity, and name already owned by tenant `finance`. Nothing is created |

**Code.** The scenario uses [`demo/bin/onboard`](../demo/bin/onboard) with the
[tenant descriptors](../demo/config/tenants), and `application-identities` in
[`LocalPolicy`](../java/certguard-broker/src/main/java/io/confluent/csta/certguard/common/policy/LocalPolicy.java),
evaluated by [`PolicyEngine`](../java/certguard-broker/src/main/java/io/confluent/csta/certguard/common/policy/PolicyEngine.java).

**Limitations.**

* The allowlist protects only the principals that are registered.
* A certificate must be registered before it is deployed; otherwise the application is refused.
* The onboarding step is a script example. It does not control what the CA signs.

---

## Q4 — Certificate inventory and observability

**Behaviour explored.** Which certificates are used, by whom, from where, when they expire, and whether old or revoked
certificates are still presented.

**Mechanism illustrated.** Brokers and the controller report each certificate they observe, accepted or refused, to
the [inventory service](inventory-service.md). Kafka does not depend on the service. The service:

* verifies the CAs' CRLs itself;
* computes expiry, rotation and anomalies;
* feeds Grafana.

Here the events come from the enforcement examples. The
[observation-only examples](../examples/certificate-observability/README.md) feed the same inventory.

| # | Commands | Expected observation |
|---|---|---|
| 1 | `cat config/tenants/payments.yaml`<br>`bin/onboard config/tenants/payments.yaml` | Topic `payments.orders`, ACLs for `User:payment-app`, certificate registered with owner `payments-team` |
| 2 | `bin/try payment-app --produce payments.orders`<br>`bin/try hr-app --produce payments.orders` | payment-app PRODUCED; hr-app DENIED by Kafka ACLs |
| 3 | `bin/inventory` | Each certificate observed: brokers, controller, Control Center, platform team, applications, with owner, source address, days to expiry, revocation and rotation |
| 4 | Grafana, Certificate Security Center (visual check) | Counters, expiry distribution, inventory table; a fingerprint opens its detail |
| 5 | `bin/inventory finance-app` | v3 `current`, v2 `retired`, v1 `REVOKED`, the duplicate `unregistered`, each with the address it was seen from |
| 6 | Grafana, Certificate rotation (visual check) | Old and new versions per principal; principals still presenting a superseded or retired certificate |
| 7 | `bin/inventory alerts`<br>`bin/ca issue payment-app-short --cn payment-app --ou Payments --minutes 2 --san DNS:payment-app.example.test`<br>`bin/try payment-app-short --produce payments.orders`<br>`bin/inventory payment-app` | payment-app expires in 4 days: `CERT_EXPIRING` alerts. The 2-minute certificate shows `0 days` |
| 8 | `bin/inventory wait-expired payment-app-short`<br>`bin/inventory payment-app`<br>`bin/inventory alerts` | After about 2 minutes, with no new connection, it shows `EXPIRED` and a `CERT_EXPIRED` alert is open |
| 9 | `bin/inventory alerts`<br>`bin/inventory csv` | Unexpected source of a broker certificate, duplicate names, reserved name misused, old certificates still presented. CSV in `demo/state/certificate-inventory.csv` |

```
PRINCIPAL                     SERIAL ISSUER CA       OWNER                SEEN FROM                   EXPIRES  REVOCATION   ROTATION
User:broker01.example.test    1007   Application     kafka-platform-team  172.28.0.199                364 days not revoked  unexpected_issuer
User:broker01.example.test    3001   Infrastructure  kafka-platform-team  172.28.0.11, 172.28.0.199   364 days not revoked  superseded
User:broker01.example.test    3002   Infrastructure  kafka-platform-team  172.28.0.11                 364 days not revoked  current
User:finance-app              1001   Application     finance-team         172.28.0.101                364 days REVOKED      superseded
User:finance-app              1002   Application     finance-team         172.28.0.101                364 days not revoked  retired
User:finance-app              1003   Application     finance-team         172.28.0.101                364 days not revoked  current
User:finance-app              1006   Application     finance-team         172.28.0.199                364 days not revoked  unregistered
User:payment-app              1005   Application     payments-team        172.28.0.103                4 days   not revoked  single
```

"not revoked" means not listed in the last CRL that the inventory downloaded and verified. Without a usable CRL, the
inventory says `CRL missing` or `CRL stale`. It never infers validity from Kafka having accepted a certificate.

**Code.** The relevant components are
[`CertificateMetadataExtractor`](../java/certguard-broker/src/main/java/io/confluent/csta/certguard/common/cert/CertificateMetadataExtractor.java),
[`AuditSink`](../java/certguard-broker/src/main/java/io/confluent/csta/certguard/common/audit/AuditSink.java),
the inventory service ([`certguard-inventory`](../java/certguard-inventory)) and the
[dashboards](../demo/observability/grafana/dashboards).

**Limitations.**

* The inventory lists certificates **observed** at authentication. A certificate that never connects is not listed.
* "Last seen" is the last report, not proof of an open connection.
* A client that sends no certificate is visible at most as a refused handshake.
* Retiring a certificate in the inventory does not make Kafka refuse it. Only a policy or a CRL check does.
* Event loss is possible (see [architecture](architecture.md#2-a-certificate-security-enforcement-examples)).

---

## Troubleshooting

* `make down` stops the platform and keeps its data; `make up` starts it again. `make reset` starts from scratch.
* A step fails right after `make up`: Control Center and the inventory need about one more minute. Run `make status`.
* `bin/try` says a host "does not hold the keystore": run `bin/steal <cert> <host>` first. This is intended.
* Ports on localhost: 9021 (Control Center), 3000 (Grafana), 8080 (inventory API). Docker network `172.28.0.0/24`.
* Broker logs: `docker logs certguard-broker01`. Policy decisions: `bin/broker-log`.
