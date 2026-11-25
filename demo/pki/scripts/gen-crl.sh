#!/usr/bin/env bash
# gen-crl.sh <ca> [--hours N | --seconds N] [--last-update YYYYMMDDHHMMSSZ] [--next-update YYYYMMDDHHMMSSZ] [--out-name NAME]
# Generates a signed CRL (PEM + DER) for the given CA and "publishes" it into state/pki/crl/,
# the directory served by the crl-server container at http://crl.example.test/<ca>.crl
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
ca="$1"; shift || true
validity=(-crlhours 24); out_name="$ca"
while [[ $# -gt 0 ]]; do case "$1" in
  --hours) validity=(-crlhours "$2"); shift 2;;
  --seconds) validity=(-crlsec "$2"); shift 2;;
  --last-update) validity+=(-crl_lastupdate "$2"); shift 2;;
  --next-update) validity+=(-crl_nextupdate "$2"); shift 2;;
  --out-name) out_name="$2"; shift 2;;
  *) echo "unknown option $1" >&2; exit 1;; esac; done
ca_env "$ca"; mkdir -p "$CRL_DIR"
"$OPENSSL" ca -config "$CNF" -gencrl "${validity[@]}" -out "$CRL_DIR/$out_name.crl.pem" 2>/dev/null
"$OPENSSL" crl -in "$CRL_DIR/$out_name.crl.pem" -outform DER -out "$CRL_DIR/$out_name.crl"
num=$("$OPENSSL" crl -in "$CRL_DIR/$out_name.crl.pem" -noout -crlnumber | sed 's/crlNumber=//')
nxt=$("$OPENSSL" crl -in "$CRL_DIR/$out_name.crl.pem" -noout -nextupdate | sed 's/nextUpdate=//')
revoked=$("$OPENSSL" crl -in "$CRL_DIR/$out_name.crl.pem" -noout -text | grep -c 'Serial Number:' || true)
log "CRL published: $CRL_DIR/$out_name.crl (crlNumber=$num revoked=$revoked nextUpdate=$nxt)"
echo "{\"ca\":\"$ca\",\"file\":\"$out_name.crl\",\"crlNumber\":\"$num\",\"revokedCount\":$revoked,\"nextUpdate\":\"$nxt\",\"publishedAt\":\"$(date -u +%Y-%m-%dT%H:%M:%SZ)\"}" > "$CRL_DIR/$out_name.crl.json"
