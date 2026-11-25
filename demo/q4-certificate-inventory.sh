#!/usr/bin/env bash
# Q4 - Can the platform team see every certificate, its owner, where it is used and when it expires?
source "$(dirname "$0")/bin/steps.sh" "${1:-}"
title "Q4 - Know every certificate, its owner, where it is used and when it expires" \
"Brokers report every certificate presented to them, accepted or rejected, to the inventory service. The platform team
sees owners, source addresses, expiry, revocation status from the CA's CRL and rotation, without asking application
teams. Tenants are onboarded from a descriptor that creates topics, CN-based ACLs and the certificate registration."

step "Onboard a new tenant from a descriptor" \
     "topic payments.orders, ACLs for User:payment-app, certificate registered with its owner" \
  "cat config/tenants/payments.yaml" \
  "bin/onboard config/tenants/payments.yaml"
expect "^tenant: payments" "payment-app .owner payments-team.: topics payments.orders, ACLs created, certificates registered: payment-app"

step "Tenants are isolated by ACLs" \
     "payment-app PRODUCED to its topic; hr-app DENIED by ACLs on payments.orders" \
  "bin/try payment-app --produce payments.orders" \
  "bin/try hr-app --produce payments.orders"
expect "payment-app +CN=payment-app" "PRODUCED +1 message to payments.orders" \
       "hr-app +CN=hr-app" "DENIED +by Kafka ACLs .*User:hr-app may not write to payments.orders"

step "Every certificate the brokers saw, without asking anyone" \
     "machines, admin tools and applications, with owner, source address, expiry, revocation and rotation status" \
  "bin/inventory"
expect "^User:broker01.example.test " "^User:broker02.example.test " "^User:control-center " "^User:controller.example.test " \
       "^User:finance-app " "^User:hr-app " "^User:payment-app " "^User:platform-admin "

check "The inventory in Grafana" \
      "Grafana http://localhost:3000 -> Certificate Security Center: overview, expiry distribution, inventory table (click a fingerprint for details)."

step "Who still uses an old certificate?" \
     "after Q1 and Q3: v3 current, v2 retired, v1 revoked, the duplicate unregistered, each with the address it was seen from" \
  "bin/inventory finance-app"
expect "^User:finance-app +1001 .* REVOKED +superseded " "^User:finance-app +1002 .* retired " \
       "^User:finance-app +1003 .* current " "^User:finance-app +[0-9]+ .* 172.28.0.199 .* unregistered "

check "Rotation in Grafana" \
      "Grafana -> Certificate rotation dashboard: old and new versions of each principal side by side, principals still presenting a superseded or retired certificate."

step "Expiry is anticipated, without waiting for a connection" \
     "payment-app expires in 4 days and raises expiry alerts; a certificate issued for 2 minutes shows 0 days" \
  "sleep 10; bin/inventory alerts | grep -E 'ALERT|EXPIR'" \
  "bin/ca issue payment-app-short --cn payment-app --ou Payments --minutes 2 --san DNS:payment-app.example.test" \
  "bin/try payment-app-short --produce payments.orders" \
  "bin/inventory payment-app"
expect "^CERT_EXPIRING +User:payment-app" "CA issued payment-app-short" \
       "ACCEPTED +as User:payment-app" "PRODUCED +1 message to payments.orders" \
       "^User:payment-app +1005 .* [0-9] days " "^User:payment-app +[0-9]+ .* 0 days "

step "The short certificate expires by itself" \
     "after about 2 minutes, with no new connection: the 2-minute certificate shows EXPIRED and a CERT_EXPIRED alert is open" \
  "bin/inventory wait-expired payment-app-short" \
  "bin/inventory payment-app" \
  "bin/inventory alerts | grep -E 'ALERT|EXPIRED'"
expect "payment-app-short is EXPIRED in the inventory and alerted" "^User:payment-app +[0-9]+ .* EXPIRED " \
       "^CERT_EXPIRED +User:payment-app"

step "Security alerts and export" \
     "unexpected source for a broker certificate, duplicate names, reserved-name misuse, revoked or old certificates still presented; CSV export" \
  "bin/inventory alerts" \
  "bin/inventory csv"
expect "^DUPLICATE_CN_UNREGISTERED " "^OLD_CERT_REUSE " "^PRIVILEGED_CERT_UNEXPECTED_IP " "^RESERVED_IDENTITY_MISUSE " \
       "written: state/certificate-inventory.csv"
