#!/usr/bin/env bash
# Выпускает клиентский сертификат для Windows-агента из того же CA, что и сертификат оператора.
# Usage: bash gen-agent-cert.sh [agent_id] [cert_dir]
set -euo pipefail
AGENT_ID="${1:-pc}"
CERT_DIR="${2:-/opt/mc-web/certs}"
PASS="${MCWEB_AGENT_PASS:-$(openssl rand -base64 18 | tr -dc 'A-Za-z0-9' | head -c 16)}"
CN="mc-web-agent-${AGENT_ID}"

cd "$CERT_DIR"
openssl genrsa -out "agent-${AGENT_ID}.key" 2048
openssl req -new -key "agent-${AGENT_ID}.key" -subj "/CN=${CN}/O=mc-web" -out "agent-${AGENT_ID}.csr"
openssl x509 -req -in "agent-${AGENT_ID}.csr" -CA ca.crt -CAkey ca.key -CAcreateserial \
  -out "agent-${AGENT_ID}.crt" -days 825 -sha256
openssl pkcs12 -export -out "agent-${AGENT_ID}.win.p12" \
  -inkey "agent-${AGENT_ID}.key" -in "agent-${AGENT_ID}.crt" -certfile ca.crt \
  -certpbe PBE-SHA1-3DES -keypbe PBE-SHA1-3DES -macalg sha1 -passout "pass:$PASS"
chmod 600 "agent-${AGENT_ID}.key" "agent-${AGENT_ID}.win.p12"
echo "AGENT_ID=$AGENT_ID"
echo "PFX=$CERT_DIR/agent-${AGENT_ID}.win.p12"
echo "PASS=$PASS"
