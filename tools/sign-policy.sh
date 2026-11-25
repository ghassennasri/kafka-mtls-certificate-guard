#!/usr/bin/env bash
# Signs the Certificate Guard policy file, so that brokers refuse any policy the platform team did not sign.
#
#   tools/sign-policy.sh keygen <directory>               create an Ed25519 key pair: policy-signing.key (keep it
#                                                         secret) and policy-signing.pub (give it to every node)
#   tools/sign-policy.sh sign <policy.yaml> <private-key> write <policy.yaml>.sig next to the policy file
#
# Brokers verify the signature when certguard.policy.signature.public.key points to policy-signing.pub. Write the
# policy file first, then its signature: a node keeps its current policy until both match.
set -euo pipefail
OPENSSL=${OPENSSL:-$(command -v /opt/homebrew/opt/openssl@3/bin/openssl || command -v openssl)}
"$OPENSSL" version | grep -q "^OpenSSL 3" || { echo "OpenSSL 3 is required" >&2; exit 1; }

case "${1:-}" in
  keygen)
    dir="${2:?usage: sign-policy.sh keygen <directory>}"
    mkdir -p "$dir"
    [[ -e "$dir/policy-signing.key" ]] && { echo "$dir/policy-signing.key already exists" >&2; exit 1; }
    (umask 077; "$OPENSSL" genpkey -algorithm Ed25519 -out "$dir/policy-signing.key")
    "$OPENSSL" pkey -in "$dir/policy-signing.key" -pubout -out "$dir/policy-signing.pub"
    echo "private key: $dir/policy-signing.key (keep it with the platform team)"
    echo "public key : $dir/policy-signing.pub (certguard.policy.signature.public.key on every node)";;
  sign)
    policy="${2:?usage: sign-policy.sh sign <policy.yaml> <private-key>}"; key="${3:?usage: sign-policy.sh sign <policy.yaml> <private-key>}"
    "$OPENSSL" pkeyutl -sign -inkey "$key" -rawin -in "$policy" | base64 > "$policy.sig.tmp"
    mv "$policy.sig.tmp" "$policy.sig"
    echo "signed: $policy.sig";;
  *)
    sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//'; exit 2;;
esac
