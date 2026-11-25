#!/usr/bin/env bash
# Q3 - Can a second certificate with the same name borrow an identity?
source "$(dirname "$0")/bin/steps.sh" "${1:-}"
title "Q3 - A second certificate with the same name cannot borrow the identity" \
"Kafka maps the certificate CN to the principal, so any certificate the corporate CA issues with CN=finance-app gets
finance-app's rights. Two controls. 1: the onboarding pipeline refuses names that are reserved or owned by another team.
2: for a sensitive principal, brokers accept only the certificates its owner registered (allowlist)."

step "Two certificates named finance-app, one not from the finance team" \
     "same CN, same issuing CA, different serial number and key" \
  "bin/cert finance-app-v2 finance-app-rogue"
expect "^finance-app-v2 +finance-app +1002 +Example Application CA" "^finance-app-rogue +finance-app +[0-9]+ +Example Application CA"

step "Standard behaviour: the duplicate inherits finance-app's rights" \
     "ACCEPTED as User:finance-app and PRODUCED; the inventory raises a duplicate-name alert" \
  "bin/mode observe" \
  "bin/try finance-app-rogue --produce finance.transactions" \
  "sleep 10; bin/inventory alerts | grep -E 'ALERT|DUPLICATE'"
expect "mode = OBSERVE_ONLY" "loaded by: broker01 broker02 controller" \
       "finance-app-rogue +CN=finance-app" "ACCEPTED +as User:finance-app" "PRODUCED +1 message to finance.transactions" \
       "^DUPLICATE_CN_UNREGISTERED +User:finance-app"

step "The finance team's certificate is registered (allowlist)" \
     "a policy change, reloaded in about 2 seconds; in observe mode the duplicate is flagged DENY_CERT_NOT_APPROVED" \
  "bin/policy register finance-app finance-app-v2" \
  "bin/try finance-app-rogue"
expect "register finance-app-v2" "loaded by: broker01 broker02 controller" \
       "ACCEPTED +as User:finance-app, but the Certificate Guard policy would deny it" "DENY_CERT_NOT_APPROVED"

step "Enforce" \
     "the duplicate is REJECTED (DENY_CERT_NOT_APPROVED); the registered certificate is ACCEPTED and PRODUCED" \
  "bin/mode enforce" \
  "bin/try finance-app-rogue --produce finance.transactions" \
  "bin/try finance-app-v2 --produce finance.transactions"
expect "mode = ENFORCE_POLICY" "loaded by: broker01 broker02 controller" \
       "finance-app-rogue +CN=finance-app" "REJECTED +by the Certificate Guard policy" "DENY_CERT_NOT_APPROVED" \
       "finance-app-v2 +CN=finance-app" "ACCEPTED +as User:finance-app" "PRODUCED +1 message to finance.transactions"

step "Legitimate renewal, with an overlap" \
     "v3 is rejected until registered, then accepted; at the end of the overlap v2 is retired and rejected; ACLs never change" \
  "bin/try finance-app-v3" \
  "bin/policy register finance-app finance-app-v3" \
  "bin/try finance-app-v3 --produce finance.transactions" \
  "bin/policy retire finance-app finance-app-v2" \
  "bin/try finance-app-v2"
expect "finance-app-v3 +CN=finance-app" "REJECTED +by the Certificate Guard policy" "DENY_CERT_NOT_APPROVED" \
       "register finance-app-v3" "loaded by: broker01 broker02 controller" \
       "finance-app-v3 +CN=finance-app" "ACCEPTED +as User:finance-app" "PRODUCED +1 message to finance.transactions" \
       "retire finance-app-v2" "loaded by: broker01 broker02 controller" \
       "finance-app-v2 +CN=finance-app" "REJECTED +by the Certificate Guard policy" "DENY_CERT_NOT_APPROVED"

step "A certificate that carries a broker's name" \
     "issued by the Application CA with CN=broker01.example.test. Observe: accepted on the application listener as a super user. Enforce: REJECTED" \
  "bin/cert app-claims-broker01" \
  "bin/mode observe" \
  "bin/try app-claims-broker01 --produce finance.transactions" \
  "bin/mode enforce" \
  "bin/try app-claims-broker01 --produce finance.transactions"
expect "^app-claims-broker01 +broker01.example.test +[0-9]+ +Example Application CA" \
       "mode = OBSERVE_ONLY" "ACCEPTED +as User:broker01.example.test, but the Certificate Guard policy would deny it" \
       "DENY_UNEXPECTED_IP" "PRODUCED +1 message to finance.transactions" \
       "mode = ENFORCE_POLICY" "REJECTED +by the Certificate Guard policy" "DENY_UNEXPECTED_IP"

step "The onboarding pipeline refuses reserved and already-owned names" \
     "both requests are REFUSED before anything is created" \
  "bin/onboard config/tenants/claim-broker-name.yaml" \
  "bin/onboard config/tenants/claim-finance.yaml"
expect "REFUSED principal 'broker01.example.test' is a reserved Kafka machine or administrator identity" \
       "REFUSED principal 'finance-app' already belongs to tenant 'finance'"
