# Acceptance results: observation-only examples on Confluent Platform 7.9.11

Run from 2026-11-26T13:45:55Z to 2026-11-26T13:52:56Z on the demonstration platform (`make obs-test CP=7.9.11`).
Broker image `confluentinc/cp-server:7.9.11`, broker JVM: `openjdk version "17.0.21.1" 2026-11-17`.

| Check | Result | What was verified | Evidence |
|---|---|---|---|
| N0 | PASS | native Kafka produced no observation event | 0 events |
| N1 | PASS | same handshake and produce outcome for the 8 cases | identical |
| N1.case | INFO |   valid application certificate | handshake OK, produce OK |
| N1.case | INFO |   valid certificate, topic not allowed by ACLs | handshake OK, produce TopicAuthorizationException |
| N1.case | INFO |   application certificate on the ADMIN listener | handshake REJECTED_AFTER_HANDSHAKE, produce - |
| N1.case | INFO |   Application CA certificate claiming a broker name on INTERNAL | handshake REJECTED_AFTER_HANDSHAKE, produce - |
| N1.case | INFO |   expired certificate | handshake REJECTED_AFTER_HANDSHAKE, produce - |
| N1.case | INFO |   stolen broker certificate used from another host | handshake OK, produce - |
| N1.case | INFO |   second certificate with the same CN, other team | handshake OK, produce OK |
| N1.case | INFO |   platform team on the ADMIN listener | handshake OK, produce - |
| A1 | PASS | accepted connection: PRINCIPAL_RESOLVED with the validation's connection id and source port | 5722e4a5-faeb-81 59382 |
| A2 | PASS | every connection is counted exactly once (validation 0 + principal 1) | 11 connections, 0 counted twice or not at all |
| A3 | PASS | expired certificate: CERTIFICATE_VALIDATION_FAILED, no principal, claimed User:payment-app, native reason | ValidatorException: PKIX path validation failed: java.security.cert.CertPathValidatorException: validity check failed (cause CertificateExpiredExcepti |
| A4 | PASS | untrusted issuer on INTERNAL: rejected by Kafka's trust manager, claimed identity broker01 kept apart | ValidatorException: PKIX path building failed: sun.security.provider.certpath.SunCertPathBuilderException: unable to find valid certification path to  |
| A5 | PASS | application certificate on ADMIN: rejected, reported with listener ADMIN | reported |
| A6 | PASS | ACL denial is not reported as an authentication failure | authenticated 2 time(s), 0 validation failure |
| A7 | PASS | stolen broker certificate: accepted by Kafka, inventory raises PRIVILEGED_CERT_UNEXPECTED_IP | alert open |
| A8 | PASS | same CN from another team: inventory raises DUPLICATE_CN_UNREGISTERED | alert open |
| A9 | PASS | inter-broker and controller connections are observed | INTERNAL 43, CONTROLLER 8 principal events |
| A10 | PASS | rotation with an unchanged CN: old and new finance-app certificates both inventoried, new one current | 4724c678=SUPERSEDED, 919dd07c=CURRENT |
| P.TLSv1.2 | PASS | TLSv1.2: 5 connections accepted and reported with protocol TLSv1.2 | ok |
| P.TLSv1.3 | PASS | TLSv1.3: 5 connections accepted and reported with protocol TLSv1.3 | ok |
| R1 | PASS | TLS session resumption: same behaviour as native Kafka (resumed/connections per protocol) | native: TLSv1.2 0/6 TLSv1.3 0/6; observing: TLSv1.2 0/6 TLSv1.3 0/6 |
| R2 | NOT_EXERCISED | resumed sessions reported once, without validation or stale port | the brokers answered every resumption attempt with a full handshake, natively too: covered by unit tests only |
| C1 | PASS | 400 concurrent connections (16 threads): all accepted, 400 principal events, none lost | client accepted 400/400, inventory has 400 principal events; client p50 101.405 ms |
| S1 | PASS | failure storm (3000 rejected handshakes): every rejection counted on the broker | broker counted 3000 rejections |
| S2 | PASS | storm admission control: events capped, merged events keep exact totals, queue never overflowed | 3000 rejections: 2700 only counted, 300 reported in 2 events, 0 dropped |
| S3 | PASS | the cluster keeps serving during the storm | produce OK during the storm |
| S4 | MEASURED | storm client view | {"failed":3000,"seconds":2.999,"connectionsPerSecond":1000.2} |
| L1 | PASS | long-lived connections: one principal build per connection (Confluent Platform caches the principal) | buildCalls 1144, principal events 1144, repeated builds 0 |
| K1 | PASS | KRaft forwarding: topic and ACL created through a broker (principal serialised to the controller) | created |
| O1 | PASS | inventory service down: Kafka authentication and produce unaffected | produce OK, handshake OK |
| O2 | PASS | inventory service down: export failures logged at most once a minute on the broker | 1 log line(s) in the outage |
| O3 | PASS | inventory back after ~30 s: the observations made during the outage are delivered, none lost | delivered |
| O4 | PASS | broker counters: export failures counted, no batch dropped (the retry budget covered the outage) | 4 failed attempts, 0 batches dropped, 0 queue drops |
| D1 | PASS | PostgreSQL down: Kafka authentication and produce unaffected | produce OK, handshake OK |
| D2 | PASS | PostgreSQL back: events of the outage stored afterwards (inventory retries) | stored |
| X1 | PASS | CRL server down: Kafka authentication unaffected (no CRL on the authentication path) | produce OK |
| X2 | PASS | CRL server down: the inventory records the failed CRL downloads | TIMEOUT timeout after 3000 ms |
| RC1 | PASS | dynamic truststore reconfiguration of the CLIENT listener is accepted | Completed updating config for broker 11. |
| RC2 | PASS | after reconfiguration: observation re-installed on CLIENT and connections still reported | re-installed 9 time(s), 1 connection(s) reported |
| RR1 | PASS | rolling restart of both brokers: produce OK, both brokers report again | produce OK, 2 brokers reporting |
| E1 | PASS | principal builder only: PRINCIPAL_RESOLVED without port or handshake information, no validation event | 1 principal event(s); rejected handshakes are not visible in this profile |
| E2 | PASS | SSL engine factory only: validations counted once, rejections reported, no principal event | 1 validation(s) counting 1, 1 rejection(s), 0 principal events |
