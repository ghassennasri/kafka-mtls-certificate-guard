#!/usr/bin/env bash
# Q2 - Can a broker certificate be used only from its own machine?
source "$(dirname "$0")/bin/steps.sh" "${1:-}"
title "Q2 - A broker certificate is usable only from its own machine" \
"Brokers and controllers are super users identified by their certificate. Two controls. 1: each listener trusts only
the CA of the peers that should use it (standard Kafka configuration). 2: Certificate Guard binds each machine identity
to its own addresses and listeners."

step "Broker certificates are super users" \
     "CN=broker01.example.test is a super user: it bypasses every ACL" \
  "docker exec certguard-broker01 grep '^super.users' /etc/kafka/kafka.properties | tr ';' '\n'" \
  "bin/cert broker01"
expect "super.users=User:broker01.example.test" "^broker01 +broker01.example.test +3001 +Example Infrastructure CA"

step "An attacker copies broker01's keystore to another machine" \
     "rogue-host (172.28.0.199) now holds the private key and the keystore password" \
  "bin/steal broker01 rogue-host"
expect "rogue-host now holds a copy of broker01" "rogue-host address: 172.28.0.199"

step "Standard control: the application listener does not trust broker certificates" \
     "REJECTED during the TLS handshake: the CLIENT listener trusts only the Application CA" \
  "bin/try broker01 --from rogue-host --listener CLIENT"
expect "broker01 +CN=broker01.example.test serial 3001 +from rogue-host" \
       "REJECTED +during the TLS handshake: this listener does not trust the certificate's issuer"

step "The internal listener must trust broker certificates: the risk, seen in observe mode" \
     "ACCEPTED as User:broker01.example.test with the warning DENY_UNEXPECTED_IP; it writes into a finance topic (super users bypass ACLs)" \
  "bin/mode observe" \
  "bin/try broker01 --from rogue-host --listener INTERNAL --produce finance.transactions" \
  "sleep 10; bin/inventory alerts | grep -E 'ALERT|PRIVILEGED'"
expect "mode = OBSERVE_ONLY" "loaded by: broker01 broker02 controller" \
       "ACCEPTED +as User:broker01.example.test, but the Certificate Guard policy would deny it" \
       "DENY_UNEXPECTED_IP" "PRODUCED +1 message to finance.transactions" \
       "^PRIVILEGED_CERT_UNEXPECTED_IP +User:broker01.example.test +3001 +172.28.0.199"

step "Enforce certificate-to-IP binding" \
     "the policy lists broker01's address and listeners; the stolen certificate is REJECTED (DENY_UNEXPECTED_IP)" \
  "bin/policy show | sed -n '/^privileged-identities/,/^\$/p'" \
  "bin/mode enforce" \
  "bin/try broker01 --from rogue-host --listener INTERNAL --produce finance.transactions"
expect "^  broker01.example.test:" "allowed-ips: \[172.28.0.11\]" \
       "mode = ENFORCE_POLICY" "loaded by: broker01 broker02 controller" \
       "REJECTED +by the Certificate Guard policy" "DENY_UNEXPECTED_IP" "!PRODUCED"

step "The real cluster keeps working" \
     "the quorum has a leader, both partitions have 2 in-sync replicas, applications still produce" \
  "bin/admin kafka-metadata-quorum describe --status | grep -E 'LeaderId|CurrentVoters|CurrentObservers'" \
  "bin/admin kafka-topics --describe --topic finance.transactions" \
  "bin/try finance-app-v2 --produce finance.transactions"
expect "LeaderId: +[0-9]+" "Partition: 0.*Isr: (11,12|12,11)" "Partition: 1.*Isr: (11,12|12,11)" \
       "ACCEPTED +as User:finance-app" "PRODUCED +1 message to finance.transactions"

check "Control Center sees a healthy cluster" \
      "Control Center http://localhost:9021 -> Brokers: 2 brokers, KRaft metadata quorum connected. Topics: finance.transactions, hr.records healthy."

step "Legitimate renewal: same name, new key, same machine" \
     "broker01 restarts with broker01-v2 (serial 3002) and is accepted from 172.28.0.11; the stolen v1 is still rejected from rogue-host" \
  "bin/rotate-broker01" \
  "sleep 8; bin/inventory broker01.example.test" \
  "bin/try broker01 --from rogue-host --listener INTERNAL"
expect "broker01 is back with serial 3002" \
       "^User:broker01.example.test +3001 .* superseded " "^User:broker01.example.test +3002 .* 172.28.0.11 .* current " \
       "REJECTED +by the Certificate Guard policy" "DENY_UNEXPECTED_IP"
