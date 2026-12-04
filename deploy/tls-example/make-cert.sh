#!/usr/bin/env bash
# Self-signed origin cert for the WSS test listener (Cloudflare Full mode). Usage: ./make-cert.sh <hostname>
set -eu
cd "$(dirname "$0")"
mkdir -p certs
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=${1:-orbit-test}" \
  -keyout certs/key.pem -out certs/cert.pem 2>/dev/null
chmod 644 certs/cert.pem certs/key.pem   # the broker runs as its own user and must read the key
echo "certs/cert.pem, certs/key.pem (30 days, CN=${1:-orbit-test})"
