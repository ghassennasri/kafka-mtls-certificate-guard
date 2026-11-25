#!/usr/bin/env bash
# Initialise the simulated corporate PKI:
#   root-ca  -> app-ca (application identities)
#            -> infra-ca (brokers + controllers)
#            -> admin-ca (platform administrators)
# The CA private keys live under state/pki/ca/*/private and are never mounted into Kafka containers:
# the simulated platform team only receives public CA certificates, CRLs and issued keystores.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
FORCE=${1:-}
if [[ -d "$CA_ROOT_DIR/root-ca" && "$FORCE" != "--force" ]]; then log "CA already initialised (use --force to recreate)"; exit 0; fi
rm -rf "${CA_ROOT_DIR:?}"; mkdir -p "$CA_ROOT_DIR" "$CRL_DIR"

mk_ca_dirs() { local d="$CA_ROOT_DIR/$1"; mkdir -p "$d"/{certs,newcerts,private}; chmod 700 "$d/private"; : > "$d/index.txt"; echo "$2" > "$d/serial"; echo 01 > "$d/crlnumber"; }

# ---- Root CA ----
mk_ca_dirs root-ca 0100
ca_env root-ca
"$OPENSSL" genrsa -out "$CA_DIR/private/ca.key" 4096 2>/dev/null
"$OPENSSL" req -config "$CNF" -key "$CA_DIR/private/ca.key" -new -x509 -days 3650 -sha256 -extensions v3_root_ca \
  -subj "/C=$COUNTRY/O=$ORG/CN=Example Corporate Root CA" -out "$CA_DIR/ca.crt"
cp "$CA_DIR/ca.crt" "$CA_ROOT_DIR/root-ca.crt"
log "root-ca created: $(subject_rfc2253 "$CA_DIR/ca.crt")"

# ---- Intermediates (serial ranges make identities easy to read: app 1001+, infra 3001+, admin 5001+) ----
mk_intermediate() {
  local name="$1" cn="$2" serial_start="$3"
  mk_ca_dirs "$name" "$serial_start"
  ca_env "$name"
  "$OPENSSL" genrsa -out "$CA_DIR/private/ca.key" 3072 2>/dev/null
  "$OPENSSL" req -config "$CNF" -new -key "$CA_DIR/private/ca.key" -subj "/C=$COUNTRY/O=$ORG/CN=$cn" -out "$CA_DIR/ca.csr"
  # sign with root
  ( ca_env root-ca; export CRL_URL="$CRL_BASE_URL/root-ca.crl" AIA_URL="$CRL_BASE_URL/root-ca.crt"
    "$OPENSSL" ca -config "$CNF" -batch -extensions v3_intermediate_ca -days 1825 -notext -md sha256 \
      -in "$CA_ROOT_DIR/$name/ca.csr" -out "$CA_ROOT_DIR/$name/ca.crt" 2>/dev/null )
  cp "$CA_DIR/ca.crt" "$CA_ROOT_DIR/$name.crt"
  cat "$CA_DIR/ca.crt" "$CA_ROOT_DIR/root-ca.crt" > "$CA_ROOT_DIR/$name-chain.crt"
  log "$name created: $(subject_rfc2253 "$CA_DIR/ca.crt") serial=$(serial_hex "$CA_DIR/ca.crt")"
}
mk_intermediate app-ca   "Example Application CA"    03E9   # 1001
mk_intermediate infra-ca "Example Infrastructure CA" 0BB9   # 3001
mk_intermediate admin-ca "Example Administration CA" 1389   # 5001

# initial (empty) CRLs for every CA
for c in root-ca app-ca infra-ca admin-ca; do "$PKI_ROOT/scripts/gen-crl.sh" "$c"; done
# publish public CA certificates next to the CRLs (AIA caIssuers)
cp "$CA_ROOT_DIR"/{root-ca,app-ca,infra-ca,admin-ca}.crt "$CRL_DIR/"
log "PKI initialised under $CA_ROOT_DIR"
