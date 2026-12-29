#!/usr/bin/env bash
# Создаёт собственный CA и клиентский сертификат для mTLS.
set -euo pipefail
CERT_DIR="${1:-/opt/mc-web/certs}"
CA_DIR="${MCWEB_CA_DIR:-/opt/mc-web/ca}"
DAYS="${MCWEB_CERT_DAYS:-90}"
if [ -n "${MCWEB_CERT_PASS:-}" ]; then
  PASS="$MCWEB_CERT_PASS"
else
  PASS="$(openssl rand -base64 18 | tr -dc 'A-Za-z0-9' | head -c 16)"
fi
install -d -m 700 "$CERT_DIR"
cd "$CERT_DIR"

# CA-ключ хранится отдельно от выдаваемых сертификатов (защита при утечке certs/).
if [ -f "$CA_DIR/ca.key" ]; then
  CA_KEY="$CA_DIR/ca.key"
elif [ -f ca.key ]; then
  CA_KEY="ca.key"
else
  install -d -m 700 "$CA_DIR"
  CA_KEY="$CA_DIR/ca.key"
  openssl genrsa -out "$CA_KEY" 4096
  openssl req -x509 -new -nodes -key "$CA_KEY" -sha256 -days 3650 -out ca.crt -subj "/CN=mc-web-ca/O=mc-web"
fi
if [ ! -f client.key ]; then
  openssl genrsa -out client.key 2048
  openssl req -new -key client.key -out client.csr -subj "/CN=mc-web-operator/O=mc-web"
  openssl x509 -req -in client.csr -CA ca.crt -CAkey "$CA_KEY" -CAcreateserial -out client.crt -days "$DAYS" -sha256
fi
# Совместимый с Windows/macOS формат PKCS#12 (PBE-SHA1-3DES)
openssl pkcs12 -export -out client-win.p12 \
  -inkey client.key -in client.crt -certfile ca.crt \
  -certpbe PBE-SHA1-3DES -keypbe PBE-SHA1-3DES -macalg sha1 \
  -passout "pass:$PASS"
chmod 600 "$CA_KEY" client.key client-win.p12
echo "Готово: $CERT_DIR/client-win.p12 (пароль: $PASS)"
