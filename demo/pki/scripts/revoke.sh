#!/usr/bin/env bash
# revoke.sh <identity> [--reason keyCompromise|superseded|cessationOfOperation|...] [--no-publish]
# Revokes an issued certificate at its issuing CA and republishes that CA's CRL.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
id="$1"; shift || true
reason="superseded"; publish=1
while [[ $# -gt 0 ]]; do case "$1" in
  --reason) reason="$2"; shift 2;;
  --no-publish) publish=0; shift;;
  *) echo "unknown option $1" >&2; exit 1;; esac; done
meta="$CERTS_DIR/$id/$id.json"; [[ -f "$meta" ]] || { echo "unknown identity $id" >&2; exit 1; }
ca=$(jq -r .ca "$meta")
ca_env "$ca"
"$OPENSSL" ca -config "$CNF" -revoke "$CERTS_DIR/$id/$id.crt" -crl_reason "$reason" 2>/dev/null
log "revoked $id (serial $(jq -r .serialHex "$meta")) at $ca reason=$reason"
echo "{\"identity\":\"$id\",\"ca\":\"$ca\",\"serialHex\":\"$(jq -r .serialHex "$meta")\",\"reason\":\"$reason\",\"revokedAt\":\"$(date -u +%Y-%m-%dT%H:%M:%SZ)\"}" > "$CERTS_DIR/$id/$id.revoked.json"
[[ $publish == 1 ]] && "$PKI_ROOT/scripts/gen-crl.sh" "$ca"
exit 0
