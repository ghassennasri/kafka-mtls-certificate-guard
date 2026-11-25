# Demonstration and acceptance guide

Confluent Platform 7.9.11, KRaft, mutual TLS everywhere, Control Center.

This guide shows, on a small laboratory platform, how to answer four questions about client certificates. Each
answer is a set of commands you run live and a list of results you can check, one by one. Every step also checks its
own result automatically, and `make test` runs the whole guide without pauses.

The identity model does not change. The certificate CN is still the Kafka principal. ACLs still name the principal.
No application changes its configuration.

## What you will see

| Question | Solution shown | Type |
|---|---|---|
| **Q1** Can the cluster accept only the new certificate after a rotation? | A. The platform team blocks the old certificate itself. B. The CA revokes it and the brokers enforce the signed CRL, including on clients already connected. | Certificate Guard |
| **Q2** Can a broker certificate be used only from its own machine? | 1. Each listener trusts only the CA of the peers that should use it. 2. Each machine identity is bound to its own IP addresses and listeners. | 1. Standard Kafka configuration. 2. Certificate Guard |
| **Q3** Can a second certificate with the same name borrow an identity? | 1. The onboarding pipeline refuses reserved names and names owned by another team. 2. For a sensitive principal, brokers accept only the certificates its owner registered. | 1. Process. 2. Certificate Guard |
| **Q4** Can the platform team see every certificate, its owner, where it is used and when it expires? | Brokers report every certificate presented to them. The inventory service adds owners, expiry, revocation status from the CA, and rotation. Tenants are onboarded from a descriptor. | Certificate Guard and inventory service, standard ACLs |

Certificate Guard is a plug-in loaded by the brokers and the controller through two public Kafka extension points:
`principal.builder.class` and `ssl.engine.factory.class`. It is not a Confluent product feature (see
[support status](production-guide.md#support-status)).

## The demonstration platform

```
                                         CA (simulated corporate PKI)  -> signed CRLs on http://crl.example.test
 finance-app 172.28.0.101 ─┐
 hr-app      172.28.0.102 ─┤  CLIENT   :9093  trusts the Application CA only
 payment-app 172.28.0.103 ─┤                                         ┌─ controller.example.test 172.28.0.21 (KRaft)
 rogue-host  172.28.0.199 ─┼─────────────► broker01.example.test .11 ┤  CONTROLLER :9096 trusts the Infrastructure CA
                           │               broker02.example.test .12 │
 platform-admin .50 ───────┤  ADMIN    :9095  trusts the Administration CA
 control-center .40 ───────┘  INTERNAL :9094  trusts the Infrastructure CA (broker to broker)

 Control Center  http://localhost:9021        Certificate inventory (Grafana)  http://localhost:3000
```

* Three certificate authorities sit under one corporate root: Application CA, Infrastructure CA (brokers and
  controller), Administration CA (platform team, Control Center).
* Machine certificates carry the machine FQDN as CN, for example `CN=broker01.example.test`. Machines, the platform
  team and Control Center are Kafka super users.
* Each host holds only its own keystores. `rogue-host` plays an attacker: it holds certificates it was issued, and
  you can copy stolen keystores onto it.
* The policy file `demo/state/policy/policy.yaml` belongs to the platform team. Every Kafka node reloads it within
  2 seconds, without a restart.
* All certificates, keys and passwords are generated locally by `make setup`. None is stored in the repository.

## Install and start

You need Docker with Compose v2 (8 GB of memory for Docker), `jq`, `python3`, OpenSSL 3 and a JDK 17 or later
(`keytool`). Maven is optional: without it, the build runs in a Maven container.

```bash
make setup     # build the jars, create the PKI, the keystores and the policy
make up        # start the platform and onboard the finance and hr tenants (about 2 minutes)
make status    # containers, policy version and mode, CRL status, URLs
```

The platform starts in **observe mode**: Certificate Guard reports what it would refuse, but refuses nothing.

Run `make` targets from the repository root. Type the `bin/...` commands from the `demo` folder (`cd demo`).

## How to read the results

Every connection test (`bin/try`) prints one line per layer that answered.

| Result | Meaning |
|---|---|
| `✅ ACCEPTED as User:finance-app` | TLS and the Certificate Guard policy accepted the certificate. The principal is shown. |
| `✅ PRODUCED 1 message to finance.transactions` | Kafka ACLs allowed the write. |
| `⚠️ ACCEPTED ..., but the Certificate Guard policy would deny it` | Observe mode. The connection works, the decision is logged and sent to the inventory. |
| `⛔ REJECTED during the TLS handshake` | The listener does not trust the issuer, or the CA revoked the certificate. Nothing reaches Kafka. |
| `⛔ REJECTED by the Certificate Guard policy` | TLS worked, then the broker closed the connection before any request. The reason code follows (`DENY_...`). |
| `⛔ DENIED by Kafka ACLs` | Authenticated, but the principal may not write to this topic. |

Observe and enforce modes are switched with `bin/mode observe` and `bin/mode enforce`. This is a policy change,
applied by the controller and both brokers in about 2 seconds, without restart.

## Running the demonstration

```bash
make q1          # one question, step by step: each step shows its commands and expected result, Enter runs it
make q2 STEP=4   # only step 4 of Q2 (STEP=4- runs from step 4 to the end)
AUTO=1 make q3   # without pauses
```

Step numbers are the ones in the acceptance tables below. Steps that only ask you to look at Control Center or
Grafana are numbered too. Run the questions in order, Q1 to Q4: Q4 shows the history created by Q1 to Q3. To replay
everything from a fresh platform (new keys, new data), run `make reset`. You can also type every command yourself.

After each step, the script checks the expected result and prints `✔ as expected` or `✘ not as expected`, with the
first result that did not match.

### Automatic acceptance

```bash
make test        # unit tests, then a fresh platform and Q1 to Q4 without pauses, every expected result checked
```

It takes about 10 minutes and ends with one line per question, for example `Q2  8/8 steps as expected`. The full
output is saved in `demo/state/acceptance/`. The command fails if any step does not match.

---

## Q1 – Accept only the new certificate after a rotation

**The problem.** Kafka authorises the principal, not the certificate. After a rotation, the old certificate keeps
the same CN, so it keeps the same rights until it expires. Changing a keystore password does not invalidate a copy.

**Solution A – the platform team blocks the old certificate.** The policy file holds a denylist of certificate
fingerprints. Adding one is enough. No CA key is needed and the ACLs do not change.

**Solution B – the CA revokes the certificate.** Each broker downloads the CA's signed CRL in the background (every
5 seconds in this demo), checks its signature and freshness, and keeps it in memory. A revoked certificate is refused
at the TLS handshake. A client already connected with that certificate is disconnected at its next request.
No network call happens during a connection.

### Acceptance steps – `make q1`

| # | Command | Expected result | ✓ |
|---|---|---|---|
| 1 | `bin/cert finance-app-v1 finance-app-v2` | Same CN `finance-app`, serials 1001 and 1002, different fingerprints. | ☐ |
| 2 | `bin/try finance-app-v1 --produce finance.transactions`<br>`bin/try finance-app-v2 --produce finance.transactions`<br>`bin/admin kafka-acls --list --topic finance.transactions` | Both ACCEPTED as `User:finance-app` and PRODUCED. The ACLs name `User:finance-app` only. | ☐ |
| 3 | `bin/mode enforce` | `policy v2: mode = ENFORCE_POLICY`, loaded by broker01, broker02 and controller, no restart. | ☐ |
| 4 | `bin/policy block finance-app-v1`<br>`bin/try finance-app-v1 --produce finance.transactions`<br>`bin/try finance-app-v2 --produce finance.transactions` | v1 REJECTED by the Certificate Guard policy, `DENY_DENYLIST_FINGERPRINT`. v2 ACCEPTED and PRODUCED. | ☐ |
| 5 | `bin/policy unblock finance-app-v1`<br>`bin/live-producer finance-app-v1 finance.transactions 20 &`<br>`bin/ca revoke finance-app-v1 keyCompromise`<br>`bin/try finance-app-v1` | The producer delivers one message per second. A few seconds after the revocation it fails. A new connection with v1 is REJECTED during the TLS handshake: "revoked by the CA". | ☐ |
| 6 | `bin/try finance-app-v2 --produce finance.transactions`<br>`bin/admin kafka-acls --list --topic finance.transactions`<br>`bin/inventory finance-app` | v2 still works. The ACL list is unchanged. The inventory shows v1 `REVOKED`. | ☐ |

Example output of step 5:

```
  [finance-app-v1] 14:29:19 ✓ message 8 delivered (partition 1, offset 10)
CA revoked finance-app-v1 (serial 1001, reason keyCompromise) at 14:29:19
  [finance-app-v1] 14:29:23 ✓ message 12 delivered (partition 1, offset 14)
  [finance-app-v1] 14:29:24 ✗ send failed: NetworkException Disconnected from node 12
→ finance-app-v1  CN=finance-app serial 1001  from finance-app (172.28.0.101)  to broker01 CLIENT listener
  ⛔ REJECTED  during the TLS handshake: the certificate is revoked by the CA (signed CRL held by the broker)
```

**In production.** Solution A works today, whatever the PKI offers. Solution B needs the corporate PKI to publish
signed CRLs over HTTP. Choose what brokers do when the CRL cannot be downloaded or is out of date: keep accepting
(availability first, with an alert) or refuse (security first).

**Limits.** An idle connection is cut at its next request, not instantly. Do not use the JVM options
`com.sun.net.ssl.checkRevocation` and `com.sun.security.enableCRLDP` instead: in our lab tests (Confluent Platform
8.4.1), a CRL server outage blocked new connections, and a broker restarted during the outage did not come back.

---

## Q2 – A broker certificate is usable only from its own machine

**The problem.** A broker certificate is a super user. Super users bypass every ACL, including host-based ACLs. A
copy of a broker keystore works from any machine that can reach a listener trusting that certificate.

**Solution 1 – each listener trusts only the CA of its expected peers.** This is standard Kafka configuration
(`listener.name.<listener>.ssl.truststore.location`). The application listener trusts only the Application CA, so a
broker certificate is refused there during the TLS handshake. It requires one issuing CA per family: applications,
machines, administrators. A common root alone is not enough.

**Solution 2 – each machine identity is bound to its addresses and listeners.** The policy file lists, for every
super user, the IP addresses and listeners it may use. A valid broker certificate used from another address is
refused after TLS, before any request is processed.

### Acceptance steps – `make q2`

| # | Command | Expected result | ✓ |
|---|---|---|---|
| 1 | `docker exec certguard-broker01 grep '^super.users' /etc/kafka/kafka.properties`<br>`bin/cert broker01` | `User:broker01.example.test` is a super user. The certificate comes from the Infrastructure CA. | ☐ |
| 2 | `bin/steal broker01 rogue-host` | rogue-host (172.28.0.199) holds broker01's private key and keystore password. | ☐ |
| 3 | `bin/try broker01 --from rogue-host --listener CLIENT` | REJECTED during the TLS handshake: "this listener does not trust the certificate's issuer". | ☐ |
| 4 | `bin/mode observe`<br>`bin/try broker01 --from rogue-host --listener INTERNAL --produce finance.transactions`<br>`bin/inventory alerts` | ⚠️ ACCEPTED as `User:broker01.example.test`, with `DENY_UNEXPECTED_IP`. It writes into a finance topic. Alert `PRIVILEGED_CERT_UNEXPECTED_IP` from 172.28.0.199. | ☐ |
| 5 | `bin/policy show`<br>`bin/mode enforce`<br>`bin/try broker01 --from rogue-host --listener INTERNAL --produce finance.transactions` | The policy lists 172.28.0.11 for broker01. The stolen certificate is REJECTED by the Certificate Guard policy, `DENY_UNEXPECTED_IP`. | ☐ |
| 6 | `bin/admin kafka-metadata-quorum describe --status`<br>`bin/admin kafka-topics --describe --topic finance.transactions`<br>`bin/try finance-app-v2 --produce finance.transactions` | The quorum has a leader. Both partitions show `Isr: 11,12` or `12,11`. Applications still produce. | ☐ |
| 7 | Control Center http://localhost:9021, Brokers and Topics pages | 2 brokers, KRaft metadata quorum connected, tenant topics healthy. | ☐ |
| 8 | `bin/rotate-broker01`<br>`bin/inventory broker01.example.test`<br>`bin/try broker01 --from rogue-host --listener INTERNAL` | broker01 restarts with its renewed certificate (serial 3002), seen from 172.28.0.11 as `current`. The stolen old certificate is still refused from rogue-host. | ☐ |

**In production.** Solution 1 is configuration only and can be rolled out with cp-ansible. Solution 2 needs the
list of addresses of every broker, controller and administration host; cp-ansible's inventory already holds it.
Start in observe mode and enforce once the dashboard shows no unexpected source for legitimate traffic. Start with
the inter-broker listener, then the controller listener.

**Limits.** An IP address is a network property, not a proof of identity. A stolen key used from the real machine,
or behind the same NAT address, is not detected. Only a key that cannot leave the machine (HSM or TPM) closes that
gap. Network segmentation (listeners reachable only from the internal network) remains a useful complement.

---

## Q3 – A second certificate with the same name cannot borrow the identity

**The problem.** Kafka turns the certificate CN into the principal. Any certificate the corporate CA issues with
`CN=finance-app` gets finance-app's rights. Worse, an application certificate issued with a broker's name
(`CN=broker01.example.test`) is a super user on the application listener.

**Solution 1 – the onboarding pipeline protects names.** It refuses broker, controller and administrator names, and
names already owned by another tenant. It records the owner and the certificate fingerprints.

**Solution 2 – registered certificates only, for sensitive principals.** The policy file can hold, per principal,
the fingerprints its owner registered. Brokers then refuse any other certificate with that name. A renewal is a new
registration, with an overlap period during which both certificates work.

### Acceptance steps – `make q3`

| # | Command | Expected result | ✓ |
|---|---|---|---|
| 1 | `bin/cert finance-app-v2 finance-app-rogue` | Same CN, same issuing CA, different serial number and key. | ☐ |
| 2 | `bin/mode observe`<br>`bin/try finance-app-rogue --produce finance.transactions`<br>`bin/inventory alerts` | The duplicate is ACCEPTED as `User:finance-app` and PRODUCED. Alert `DUPLICATE_CN_UNREGISTERED`. | ☐ |
| 3 | `bin/policy register finance-app finance-app-v2`<br>`bin/try finance-app-rogue` | Registration reloaded in about 2 seconds. ⚠️ the duplicate is flagged `DENY_CERT_NOT_APPROVED`. | ☐ |
| 4 | `bin/mode enforce`<br>`bin/try finance-app-rogue --produce finance.transactions`<br>`bin/try finance-app-v2 --produce finance.transactions` | The duplicate is REJECTED, `DENY_CERT_NOT_APPROVED`. The registered certificate is ACCEPTED and PRODUCED. | ☐ |
| 5 | `bin/try finance-app-v3`<br>`bin/policy register finance-app finance-app-v3`<br>`bin/try finance-app-v3 --produce finance.transactions`<br>`bin/policy retire finance-app finance-app-v2`<br>`bin/try finance-app-v2` | v3 is REJECTED until registered, then ACCEPTED and PRODUCED. After retirement, v2 is REJECTED. The ACLs never change. | ☐ |
| 6 | `bin/cert app-claims-broker01`<br>`bin/mode observe`<br>`bin/try app-claims-broker01 --produce finance.transactions`<br>`bin/mode enforce`<br>`bin/try app-claims-broker01 --produce finance.transactions` | An Application CA certificate with `CN=broker01.example.test`. Observe: ⚠️ accepted as a super user and it writes into a finance topic. Enforce: REJECTED, `DENY_UNEXPECTED_IP`. | ☐ |
| 7 | `bin/onboard config/tenants/claim-broker-name.yaml`<br>`bin/onboard config/tenants/claim-finance.yaml` | Both REFUSED: "reserved Kafka machine or administrator identity" and "already belongs to tenant 'finance'". Nothing is created. | ☐ |

**In production.** Solution 1 belongs in the onboarding pipeline (for example kafka-gitops or an internal portal),
before the certificate request reaches the CA. The strongest form is upstream: the corporate CA signs only requests
the pipeline approved. Solution 2 is optional per principal. Use it first for principals with sensitive data or broad
rights.

**Limits.** Registration must happen before an application deploys its new certificate, otherwise the application
is refused. Solution 2 protects the principals you register, not the others.

---

## Q4 – Know every certificate, its owner, where it is used and when it expires

**The problem.** Without a dedicated tool, nobody has a full list of the certificates used against the cluster, who
owns them, from which machines, and when they expire. Application teams manage their certificates themselves.

**Solution.** The brokers and the controller report every certificate presented to them, accepted or refused, with
the source address and the listener. They never report private keys or passwords. The inventory service stores
this, downloads the CA's CRLs itself, and computes expiry, revocation status and rotation. It works even when Kafka
enforces nothing. Grafana shows it. Tenants are onboarded from a descriptor: topics, CN-based ACLs and certificate
registration.

### Acceptance steps – `make q4`

| # | Command | Expected result | ✓ |
|---|---|---|---|
| 1 | `cat config/tenants/payments.yaml`<br>`bin/onboard config/tenants/payments.yaml` | Topic `payments.orders`, ACLs for `User:payment-app`, certificate registered with owner `payments-team`. | ☐ |
| 2 | `bin/try payment-app --produce payments.orders`<br>`bin/try hr-app --produce payments.orders` | payment-app PRODUCED. hr-app DENIED by Kafka ACLs. | ☐ |
| 3 | `bin/inventory` | Every certificate seen: brokers, controller, Control Center, platform team, applications. Owner, source address, days to expiry, revocation, rotation. Nothing was pre-registered by the applications. | ☐ |
| 4 | Grafana http://localhost:3000, Certificate Security Center | Overview counters, expiry distribution, inventory table. A click on a fingerprint opens its detail. | ☐ |
| 5 | `bin/inventory finance-app` | v3 `current`, v2 `retired`, v1 `REVOKED`, the duplicate `unregistered`, each with the address it was seen from. | ☐ |
| 6 | Grafana, Certificate rotation dashboard | Old and new versions per principal. Principals still presenting a superseded or retired certificate. | ☐ |
| 7 | `bin/inventory alerts`<br>`bin/ca issue payment-app-short --cn payment-app --ou Payments --minutes 2 --san DNS:payment-app.example.test`<br>`bin/try payment-app-short --produce payments.orders`<br>`bin/inventory payment-app` | payment-app expires in 4 days: `CERT_EXPIRING` alerts (7, 15, 30, 60 days). The 2-minute certificate shows `0 days`. | ☐ |
| 8 | `bin/inventory wait-expired payment-app-short`<br>`bin/inventory payment-app`<br>`bin/inventory alerts` | After about 2 minutes, with no new connection, the 2-minute certificate shows `EXPIRED` and a `CERT_EXPIRED` alert is open. | ☐ |
| 9 | `bin/inventory alerts`<br>`bin/inventory csv` | Unexpected source of a broker certificate, duplicate names, reserved name misused, old certificates still presented. CSV in `demo/state/certificate-inventory.csv`. | ☐ |

Example inventory after Q1 to Q3:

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

"not revoked" means: not listed in the last CRL downloaded from the CA. When no CRL is available, the inventory
says so (`CRL missing`, `CRL stale`). It never assumes a certificate is valid because Kafka accepted it.

**In production.** Run Certificate Guard in observe mode with the inventory service: it changes nothing for Kafka
traffic. If the inventory service is down, Kafka keeps working and each broker keeps the events in a local file.
Expiry alerts can feed the existing alerting. The CSV export and the JSON events suit a log platform such as
OpenSearch.

**Limits.** "Seen recently" is not "connected now". A client that sends no certificate is only visible as a refused
handshake. Certificate details and IP addresses are not used as metric labels.

---

## Command reference

Run from the `demo` folder.

| Command | What it does |
|---|---|
| `bin/try <cert> [--from host] [--listener L] [--produce topic]` | One connection test, with the verdict of each layer |
| `bin/live-producer <cert> [topic] [seconds]` | One long-lived producer, one message per second |
| `bin/cert <cert>...` | Public facts of certificates, side by side |
| `bin/mode [observe\|enforce]` | Show or switch the Certificate Guard mode on every node |
| `bin/policy show\|block\|unblock\|register\|retire` | Platform team policy: denylist, allowlist |
| `bin/ca revoke\|crl\|issue` | Corporate PKI team actions: revoke, show the CRL, issue |
| `bin/steal <cert> [host]` | Copy a keystore and its password to another host (attack simulation) |
| `bin/onboard <tenant.yaml>` | Onboarding step: checks, topics, ACLs, registration |
| `bin/inventory [principal\|alerts\|csv\|wait-expired <cert>]` | Certificate inventory, alerts, export |
| `bin/admin <kafka-tool> [args]` | Any Confluent CLI tool as the platform team (ADMIN listener) |
| `bin/rotate-broker01` | Deploy broker01's renewed certificate and restart broker01 |
| `bin/broker-log [minutes]` | Security decisions written by the brokers |
| `bin/status` | Containers, policy, CRL, URLs |

## Reset and troubleshooting

* `make reset` deletes keys, data and policy, then starts a fresh platform. Use it to replay the demonstration.
* `make down` stops the platform and keeps its data. `make up` starts it again.
* A step fails right after `make up`: Control Center and the inventory need about one more minute. Run `make status`.
* `bin/try` says a host "does not hold the keystore": run `bin/steal <cert> <host>` first. This is on purpose.
* Ports used on localhost: 9021 (Control Center), 3000 (Grafana), 8080 (inventory API). The platform uses the Docker
  network `172.28.0.0/24`.
* Broker logs: `docker logs certguard-broker01`. Certificate Guard decisions: `bin/broker-log`.

## What remains true

* A key used from the legitimate machine cannot be told apart from its owner. Hardware-protected keys close this gap.
* An idle connection is cut at its next request.
* With CRLs, you choose between availability and strictness when the CA's CRL is unavailable.
* Certificate Guard runs on the broker critical path. It must be re-validated at every Confluent Platform upgrade.

See the [production guide](production-guide.md) for the rollout, the operations and the support status.
