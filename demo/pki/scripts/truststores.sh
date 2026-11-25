#!/usr/bin/env bash
# Builds the PKCS12 truststores used by the demonstration platform.
#   truststore-shared.p12    : root CA only  -> clients (they trust every corporate certificate presented by a broker)
#   truststore-app-ca.p12    : app-ca only   -> CLIENT listener
#   truststore-infra-ca.p12  : infra-ca only -> INTERNAL and CONTROLLER listeners
#   truststore-admin-ca.p12  : admin-ca only -> ADMIN listener
# Anchoring a truststore on an intermediate CA (not the root) is what prevents cross-trust between
# domains that merely share the same corporate root.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
mkdir -p "$TRUST_DIR"; pw=$(password)
mk() { local name="$1"; shift; local f="$TRUST_DIR/$name.p12"; rm -f "${f:?}"
  for alias_crt in "$@"; do alias="${alias_crt%%=*}"; crt="${alias_crt#*=}"
    "$KEYTOOL" -importcert -noprompt -alias "$alias" -file "$crt" -keystore "$f" -storetype PKCS12 -storepass "$pw" >/dev/null 2>&1
  done; log "truststore $name: $("$KEYTOOL" -list -keystore "$f" -storepass "$pw" -storetype PKCS12 2>/dev/null | grep -c trustedCertEntry) anchors"; }
mk truststore-shared   root-ca="$CA_ROOT_DIR/root-ca.crt"
mk truststore-app-ca   app-ca="$CA_ROOT_DIR/app-ca.crt"
mk truststore-infra-ca infra-ca="$CA_ROOT_DIR/infra-ca.crt"
mk truststore-admin-ca admin-ca="$CA_ROOT_DIR/admin-ca.crt"
