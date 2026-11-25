#!/usr/bin/env bash
# Shared helpers for the simulated corporate PKI. Sourced by the other scripts.
set -euo pipefail
PKI_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROJECT_ROOT="$(cd "$PKI_ROOT/.." && pwd)"
GEN="${DEMO_STATE:-$(cd "$PKI_ROOT/.." && pwd)/state}/pki"
CA_ROOT_DIR="$GEN/ca"
CERTS_DIR="$GEN/certs"
CRL_DIR="$GEN/crl"
SECRETS_DIR="$GEN/secrets"
TRUST_DIR="$GEN/truststores"
CNF="$PKI_ROOT/openssl/ca.cnf"
CRL_BASE_URL="${CRL_BASE_URL:-http://crl.example.test}"
ORG="Example Corp"
COUNTRY="EU"

# OpenSSL 3 is required (LibreSSL on macOS lacks several options).
if [[ -x /opt/homebrew/opt/openssl@3/bin/openssl ]]; then
  OPENSSL=/opt/homebrew/opt/openssl@3/bin/openssl
elif openssl version 2>/dev/null | grep -q '^OpenSSL 3'; then
  OPENSSL=openssl
else
  echo "OpenSSL 3.x is required (brew install openssl@3)" >&2; exit 1
fi
KEYTOOL="${KEYTOOL:-$(command -v keytool || true)}"
[[ -n "$KEYTOOL" ]] || { echo "keytool not found (install a JDK)" >&2; exit 1; }

log() { printf '[pki] %s\n' "$*" >&2; }

password() {
  mkdir -p "$SECRETS_DIR"
  if [[ ! -f "$SECRETS_DIR/password.txt" ]]; then
    LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 24 > "$SECRETS_DIR/password.txt"
    chmod 600 "$SECRETS_DIR/password.txt"
  fi
  cat "$SECRETS_DIR/password.txt"
}

# ca_env <ca-name> : exports the variables ca.cnf expects
ca_env() {
  local ca="$1"
  export CA_DIR="$CA_ROOT_DIR/$ca" CA_NAME="$ca"
  export CRL_URL="$CRL_BASE_URL/$ca.crl" AIA_URL="$CRL_BASE_URL/$ca.crt"
  export CA_DEFAULT_DAYS="${CA_DEFAULT_DAYS:-365}"
  export SAN="${SAN:-}"
}

fingerprint_sha256() { "$OPENSSL" x509 -in "$1" -noout -fingerprint -sha256 | sed 's/.*=//; s/://g' | tr 'A-F' 'a-f'; }
pubkey_fingerprint_sha256() { "$OPENSSL" x509 -in "$1" -noout -pubkey | "$OPENSSL" pkey -pubin -outform DER | "$OPENSSL" dgst -sha256 | sed 's/.*= *//'; }
serial_hex() { "$OPENSSL" x509 -in "$1" -noout -serial | sed 's/serial=//' | tr 'A-F' 'a-f'; }
serial_dec() { python3 -c "print(int('$(serial_hex "$1")',16))"; }
subject_rfc2253() { "$OPENSSL" x509 -in "$1" -noout -subject -nameopt RFC2253 | sed 's/^subject=//'; }
issuer_rfc2253() { "$OPENSSL" x509 -in "$1" -noout -issuer -nameopt RFC2253 | sed 's/^issuer=//'; }
not_before() { "$OPENSSL" x509 -in "$1" -noout -startdate | sed 's/notBefore=//'; }
not_after() { "$OPENSSL" x509 -in "$1" -noout -enddate | sed 's/notAfter=//'; }
to_iso() { date -ju -f '%b %e %T %Y %Z' "$1" '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || date -u -d "$1" '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || echo "$1"; }   # BSD or GNU date

# cert_metadata_json <crt> <identity> <ca> : prints JSON metadata (no secrets)
cert_metadata_json() {
  local crt="$1" id="$2" ca="$3"
  cat <<JSON
{
  "identity": "$id",
  "ca": "$ca",
  "subject": "$(subject_rfc2253 "$crt")",
  "issuer": "$(issuer_rfc2253 "$crt")",
  "cn": "$("$OPENSSL" x509 -in "$crt" -noout -subject -nameopt RFC2253 | sed -n 's/.*CN=\([^,]*\).*/\1/p')",
  "serialHex": "$(serial_hex "$crt")",
  "serial": "$(serial_dec "$crt")",
  "fingerprintSha256": "$(fingerprint_sha256 "$crt")",
  "publicKeyFingerprintSha256": "$(pubkey_fingerprint_sha256 "$crt")",
  "notBefore": "$(to_iso "$(not_before "$crt")")",
  "notAfter": "$(to_iso "$(not_after "$crt")")",
  "sans": "$("$OPENSSL" x509 -in "$crt" -noout -ext subjectAltName 2>/dev/null | tail -n +2 | tr -d ' \n')",
  "crlDistributionPoints": "$("$OPENSSL" x509 -in "$crt" -noout -ext crlDistributionPoints 2>/dev/null | grep -o 'URI:[^ ]*' | tr '\n' ' ' | sed 's/ $//')"
}
JSON
}
