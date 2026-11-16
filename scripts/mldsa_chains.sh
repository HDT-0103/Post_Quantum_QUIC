#!/usr/bin/env bash
# Build real root -> intermediate -> leaf chains with OpenSSL >= 3.5 and report the
# bytes a TLS 1.3 server would send for authentication (Certificate +
# CertificateVerify). These are the reference markers drawn on the sweep plots.
#
# usage: scripts/mldsa_chains.sh [outdir]   (default: results/real_chains)
set -euo pipefail

OUT=${1:-results/real_chains}
OPENSSL=${OPENSSL:-openssl}
mkdir -p "$OUT"

ver=$($OPENSSL version | awk '{print $2}')
major=${ver%%.*}; rest=${ver#*.}; minor=${rest%%.*}
if (( major < 3 || (major == 3 && minor < 5) )); then
  echo "need OpenSSL >= 3.5 for ML-DSA, found $ver" >&2; exit 1
fi

# alg label | genpkey args
ALGS=(
  "ECDSA-P256|-algorithm EC -pkeyopt ec_paramgen_curve:P-256"
  "ML-DSA-44|-algorithm ML-DSA-44"
  "ML-DSA-65|-algorithm ML-DSA-65"
  "ML-DSA-87|-algorithm ML-DSA-87"
)

csv="$OUT/real_chain_sizes.csv"
echo "alg,openssl,root_der,intermediate_der,leaf_der,certificate_msg,signature,cert_verify_msg,auth_bytes" > "$csv"

for entry in "${ALGS[@]}"; do
  alg=${entry%%|*}; args=${entry#*|}
  d="$OUT/$alg"; mkdir -p "$d"
  for who in root inter leaf; do
    # shellcheck disable=SC2086
    $OPENSSL genpkey $args -out "$d/$who.key" 2>/dev/null
  done
  $OPENSSL req -x509 -new -key "$d/root.key" -subj "/CN=PQQUIC $alg Root" -days 365 \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -out "$d/root.pem" 2>/dev/null
  $OPENSSL req -new -key "$d/inter.key" -subj "/CN=PQQUIC $alg Intermediate" -out "$d/inter.csr" 2>/dev/null
  $OPENSSL x509 -req -in "$d/inter.csr" -CA "$d/root.pem" -CAkey "$d/root.key" -days 365 \
    -extfile <(printf "basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n") \
    -out "$d/inter.pem" 2>/dev/null
  $OPENSSL req -new -key "$d/leaf.key" -subj "/CN=server.pqquic.test" -out "$d/leaf.csr" 2>/dev/null
  $OPENSSL x509 -req -in "$d/leaf.csr" -CA "$d/inter.pem" -CAkey "$d/inter.key" -days 365 \
    -extfile <(printf "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:server.pqquic.test,DNS:localhost,IP:10.10.0.2\n") \
    -out "$d/leaf.pem" 2>/dev/null
  $OPENSSL verify -CAfile "$d/root.pem" -untrusted "$d/inter.pem" "$d/leaf.pem" >/dev/null

  for who in root inter leaf; do
    $OPENSSL x509 -in "$d/$who.pem" -outform DER -out "$d/$who.der"
  done
  r=$(wc -c < "$d/root.der" | tr -d ' ')
  i=$(wc -c < "$d/inter.der" | tr -d ' ')
  l=$(wc -c < "$d/leaf.der" | tr -d ' ')
  # TLS 1.3 Certificate message: 4 hdr + 1 ctx + 3 list + per entry (3 + der + 2)
  cm=$(( 4 + 1 + 3 + (3 + l + 2) + (3 + i + 2) ))
  # Signature size measured by actually signing (ECDSA DER varies by a byte or two).
  head -c 130 /dev/urandom > "$d/msg.bin"
  if [[ $alg == ECDSA* ]]; then
    $OPENSSL dgst -sha256 -sign "$d/leaf.key" -out "$d/msg.sig" "$d/msg.bin"
  else
    $OPENSSL pkeyutl -sign -inkey "$d/leaf.key" -rawin -in "$d/msg.bin" -out "$d/msg.sig"
  fi
  sig=$(wc -c < "$d/msg.sig" | tr -d ' ')
  cv=$(( 4 + 2 + 2 + sig ))  # hdr + SignatureScheme + length + signature
  rm -f "$d"/*.csr "$d"/*.srl "$d/msg.bin" "$d/msg.sig"
  echo "$alg,$ver,$r,$i,$l,$cm,$sig,$cv,$(( cm + cv ))" >> "$csv"
done

column -s, -t < "$csv"
echo "-> $csv"
