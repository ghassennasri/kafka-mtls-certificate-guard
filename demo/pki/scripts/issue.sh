#!/usr/bin/env bash
# issue.sh <identity> --cn <CN> [--ca app-ca|infra-ca|admin-ca] [--profile client|server|machine]
#          [--ou <OU>] [--san "DNS:a,DNS:b"] [--days N | --minutes N | --start YYYYMMDDHHMMSSZ --end YYYYMMDDHHMMSSZ] [--key-bits 2048]
# Produces state/pki/certs/<identity>/{<identity>.key,.crt,.chain.crt,.p12,.json}.
# Every call generates a new private key and a new serial number.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
id="${1:?identity required}"; shift
cn=""; ca="app-ca"; profile="client"; ou="Applications"; san=""; days=365; minutes=""; start=""; end=""; bits=2048
while [[ $# -gt 0 ]]; do case "$1" in
  --cn) cn="$2"; shift 2;; --ca) ca="$2"; shift 2;; --profile) profile="$2"; shift 2;; --ou) ou="$2"; shift 2;;
  --san) san="$2"; shift 2;; --days) days="$2"; shift 2;; --minutes) minutes="$2"; shift 2;;
  --start) start="$2"; shift 2;; --end) end="$2"; shift 2;; --key-bits) bits="$2"; shift 2;;
  *) echo "unknown option $1" >&2; exit 1;; esac; done
[[ -n "$cn" ]] || { echo "--cn required" >&2; exit 1; }
out="$CERTS_DIR/$id"; mkdir -p "$out"
case "$profile" in
  client) ext=client_cert;; server) ext=server_cert;; machine) ext=machine_cert;;
  *) echo "bad profile" >&2; exit 1;; esac
[[ -n "$san" ]] || san="DNS:$cn"
ca_env "$ca"; export SAN="$san"

"$OPENSSL" genrsa -out "$out/$id.key" "$bits" 2>/dev/null
chmod 600 "$out/$id.key"
"$OPENSSL" req -config "$CNF" -new -key "$out/$id.key" -subj "/C=$COUNTRY/O=$ORG/OU=$ou/CN=$cn" -out "$out/$id.csr"

dates=()
if [[ -n "$minutes" ]]; then
  s=$(date -u +%Y%m%d%H%M%SZ); e=$(date -u -v+"${minutes}"M +%Y%m%d%H%M%SZ 2>/dev/null || date -u -d "+${minutes} minutes" +%Y%m%d%H%M%SZ)
  dates=(-startdate "$s" -enddate "$e")
elif [[ -n "$start" ]]; then dates=(-startdate "$start" -enddate "$end")
else dates=(-days "$days"); fi

"$OPENSSL" ca -config "$CNF" -batch -extensions "$ext" -notext -md sha256 "${dates[@]}" -in "$out/$id.csr" -out "$out/$id.crt" 2>"$out/issue.log" || { cat "$out/issue.log" >&2; exit 1; }
rm -f "${out:?}/${id:?}.csr"
cat "$out/$id.crt" "$CA_ROOT_DIR/$ca.crt" > "$out/$id.chain.crt"
if [[ -f "$CA_ROOT_DIR/root-ca.crt" && "$ca" != rogue* ]]; then cat "$CA_ROOT_DIR/root-ca.crt" >> "$out/$id.chain.crt"; fi

# PKCS12 keystore with the chain (leaf + issuing CA), alias = identity
pw=$(password)
"$OPENSSL" pkcs12 -export -name "$id" -inkey "$out/$id.key" -in "$out/$id.crt" -certfile "$CA_ROOT_DIR/$ca.crt" \
  -passout "pass:$pw" -out "$out/$id.p12"
cert_metadata_json "$out/$id.crt" "$id" "$ca" > "$out/$id.json"
log "issued $id: CN=$cn ca=$ca serial=$(serial_hex "$out/$id.crt") fp=$(fingerprint_sha256 "$out/$id.crt" | cut -c1-16)... notAfter=$(not_after "$out/$id.crt")"
