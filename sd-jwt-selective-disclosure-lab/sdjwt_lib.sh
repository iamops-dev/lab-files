# sdjwt_lib.sh: the four helpers the SD-JWT lab uses. Source it: source sdjwt_lib.sh
# Needs openssl 3 (Ed25519 with pkeyutl -rawin), jq and python3 for the verifier.
# OSSL points at the Homebrew build; LibreSSL (the macOS default) has no -rawin option.
OSSL=${OSSL:-/opt/homebrew/bin/openssl}

# base64url encode stdin, no padding
b64u() { $OSSL base64 -A | tr '+/' '-_' | tr -d '='; }

# base64url decode stdin
b64d() {
  s=$(cat)
  pad=$(( (4 - ${#s} % 4) % 4 ))
  s="$s$(printf '%*s' "$pad" '' | tr ' ' '=')"
  printf '%s' "$s" | tr '_-' '/+' | $OSSL base64 -d -A
}

# sign_jws HEADER_JSON PAYLOAD_JSON PRIVATE_KEY_PEM -> compact JWS with alg EdDSA
# Writes two scratch files into $SEC/tmp (set SEC before calling).
sign_jws() {
  H=$(printf '%s' "$1" | b64u)
  P=$(printf '%s' "$2" | b64u)
  printf '%s.%s' "$H" "$P" > "$SEC/tmp/signing-input"
  $OSSL pkeyutl -sign -inkey "$3" -rawin -in "$SEC/tmp/signing-input" -out "$SEC/tmp/sig.bin"
  printf '%s.%s.%s' "$H" "$P" "$(b64u < "$SEC/tmp/sig.bin")"
}

# key_bound PARTS -> PARTS plus a key binding JWT signed with the holder key.
# PARTS is the issuer JWT and the chosen disclosures, each followed by ~ (ends with ~).
# Needs SEC (holder.pem inside it), AUD and NONCE.
key_bound() {
  SDH=$(printf '%s' "$1" | $OSSL dgst -sha256 -binary | b64u)
  KBP=$(jq -c -n --argjson iat "$(date +%s)" --arg aud "$AUD" --arg nonce "$NONCE" --arg sdh "$SDH" \
    '{iat:$iat, aud:$aud, nonce:$nonce, sd_hash:$sdh}')
  KB=$(sign_jws '{"alg":"EdDSA","typ":"kb+jwt"}' "$KBP" "$SEC/holder.pem")
  printf '%s%s' "$1" "$KB"
}
