#!/usr/bin/env bash
# Создаёт собственный CA и клиентский сертификат для mTLS.
set -euo pipefail
CERT_DIR="${1:-/opt/mc-web/certs}"
if [ -n "${MCWEB_CERT_PASS:-}" ]; then
  PASS="$MCWEB_CERT_PASS"
else
  PASS="$(openssl rand -base64 18 | tr -dc 'A-Za-z0-9' | head -c 16)"
fi
install -d -m 700 "$CERT_DIR"
cd "$CERT_DIR"

if [ ! -f ca.key ]; then
  openssl genrsa -out ca.key 4096
  openssl req -x509 -new -nodes -key ca.key -sha256 -days 3650 -out ca.crt -subj "/CN=mc-web-ca/O=mc-web"
fi
if [ ! -f client.key ]; then
  openssl genrsa -out client.key 2048
  openssl req -new -key client.key -out client.csr -subj "/CN=mc-web-operator/O=mc-web"
  openssl x509 -req -in client.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out client.crt -days 825 -sha256
fi
# Совместимый с Windows/macOS формат PKCS#12 (PBE-SHA1-3DES)
openssl pkcs12 -export -out client-win.p12 \
  -inkey client.key -in client.crt -certfile ca.crt \
  -certpbe PBE-SHA1-3DES -keypbe PBE-SHA1-3DES -macalg sha1 \
  -passout "pass:$PASS"
chmod 600 ca.key client.key client-win.p12
echo "Готово: $CERT_DIR/client-win.p12 (пароль: $PASS)"
