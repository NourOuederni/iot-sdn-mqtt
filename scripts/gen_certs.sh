#!/usr/bin/env bash
# Generate the lab TLS certificates in certs/ :
#   ca.crt / ca.key         certificate authority (the clients trust ca.crt)
#   broker.crt / broker.key certificate of the Mosquitto broker
# Usage: bash scripts/gen_certs.sh [--force]
# Lab values only: never reuse these keys outside the emulated network.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/certs"
BROKER_IP="$(python3 -c "import json;print(json.load(open('$ROOT/config/policy.json'))['broker_ip'])")"

if [ -f "$OUT/broker.crt" ] && [ "${1:-}" != "--force" ]; then
  echo "certificates already exist in $OUT (use --force to regenerate)"
  exit 0
fi

mkdir -p "$OUT"
cd "$OUT"
rm -f ca.* broker.* *.srl *.csr *.ext

# 1. Certificate authority (valid 10 years)
openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
  -keyout ca.key -out ca.crt -subj "/CN=iot-sdn-lab-CA" 2>/dev/null

# 2. Broker key and signing request
openssl req -newkey rsa:2048 -nodes \
  -keyout broker.key -out broker.csr -subj "/CN=$BROKER_IP" 2>/dev/null

# 3. The broker certificate must name the address the clients connect to
printf "subjectAltName=IP:%s,DNS:broker\n" "$BROKER_IP" > broker.ext
openssl x509 -req -in broker.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -out broker.crt -days 825 -extfile broker.ext 2>/dev/null

rm -f broker.csr broker.ext ca.srl
chmod 600 ca.key broker.key
chmod 644 ca.crt broker.crt

echo "certificates written to $OUT (broker address: $BROKER_IP)"
openssl x509 -in broker.crt -noout -subject -issuer -dates -ext subjectAltName
openssl verify -CAfile ca.crt broker.crt
