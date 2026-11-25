#!/usr/bin/env bash
# Q1 - Can the cluster accept only the new certificate after a rotation?
source "$(dirname "$0")/bin/steps.sh" "${1:-}"
if [[ -f "$PKI_STATE/certs/finance-app-v1/finance-app-v1.revoked.json" && -z "${1:-}" ]]; then
  die "Q1 was already played (finance-app-v1 is revoked). Run 'make reset' to replay it from a fresh platform."
fi
title "Q1 - Accept only the new certificate after a rotation" \
"Two answers. A: the platform team blocks the old certificate itself, without the CA key. B: the CA revokes it and
the brokers enforce the signed CRL. In both cases the CN, the Kafka principal and the ACLs stay the same."

step "Two certificates, one identity" \
     "same CN finance-app, different serial numbers, certificate and key fingerprints" \
  "bin/cert finance-app-v1 finance-app-v2"
expect "^finance-app-v1 +finance-app +1001 " "^finance-app-v2 +finance-app +1002 "

step "Today both are accepted, with the same rights" \
     "both ACCEPTED as User:finance-app and PRODUCED; the ACLs name the principal, not a certificate" \
  "bin/try finance-app-v1 --produce finance.transactions" \
  "bin/try finance-app-v2 --produce finance.transactions" \
  "bin/admin kafka-acls --list --topic finance.transactions"
expect "finance-app-v1 +CN=finance-app" "ACCEPTED +as User:finance-app" "PRODUCED +1 message to finance.transactions" \
       "finance-app-v2 +CN=finance-app" "ACCEPTED +as User:finance-app" "PRODUCED +1 message to finance.transactions" \
       "principal=User:finance-app, host=\*, operation=WRITE" "!REJECTED|DENIED|FAILED"

step "Switch the platform to enforcement" \
     "the policy is reloaded by the controller and both brokers in about 2 seconds, without restart" \
  "bin/mode enforce"
expect "policy v[0-9]+: mode = ENFORCE_POLICY" "loaded by: broker01 broker02 controller"

step "Option A - the platform team blocks the old certificate" \
     "v1 REJECTED by the Certificate Guard policy (DENY_DENYLIST_FINGERPRINT); v2 still ACCEPTED and PRODUCED" \
  "bin/policy block finance-app-v1" \
  "bin/try finance-app-v1 --produce finance.transactions" \
  "bin/try finance-app-v2 --produce finance.transactions"
expect "block finance-app-v1" "loaded by: broker01 broker02 controller" \
       "finance-app-v1 +CN=finance-app" "REJECTED +by the Certificate Guard policy" "DENY_DENYLIST_FINGERPRINT" \
       "finance-app-v2 +CN=finance-app" "ACCEPTED +as User:finance-app" "PRODUCED +1 message to finance.transactions"

step "Option B - the CA revokes the old certificate, even a connected client is cut" \
     "messages are delivered, the CA revokes v1, the producer fails within seconds; a new connection with v1 is REJECTED during TLS" \
  "bin/policy unblock finance-app-v1" \
  "bin/live-producer finance-app-v1 finance.transactions 20 & sleep 7" \
  "bin/ca revoke finance-app-v1 keyCompromise" \
  "wait" \
  "bin/try finance-app-v1"
expect "unblock finance-app-v1" "loaded by: broker01 broker02 controller" "message 1 delivered" \
       "CA revoked finance-app-v1" "send failed" \
       "finance-app-v1 +CN=finance-app" "REJECTED +during the TLS handshake: the certificate is revoked by the CA"

step "Nothing else changed" \
     "v2 still works; the ACL list is identical; the inventory shows v1 REVOKED" \
  "bin/try finance-app-v2 --produce finance.transactions" \
  "bin/admin kafka-acls --list --topic finance.transactions" \
  "bin/inventory finance-app"
expect "finance-app-v2 +CN=finance-app" "ACCEPTED +as User:finance-app" "PRODUCED +1 message to finance.transactions" \
       "principal=User:finance-app, host=\*, operation=WRITE" \
       "^User:finance-app +1001 .* REVOKED " "^User:finance-app +1002 .* not revoked +current "

pause "Optional: Grafana http://localhost:3000 -> Certificate Security Center. finance-app has two certificates and v1 is REVOKED."
