#!/usr/bin/env bash
# CA / CRL operations for mc-web mTLS.
#
# Usage:
#   bash ca-ops.sh init                     # move ca.key into protected CA dir, create CRL state
#   bash ca-ops.sh issue NAME [DAYS]        # issue operator/agent cert (default 90 days)
#   bash ca-ops.sh revoke FILE.crt [REASON] # revoke cert, regenerate CRL, reload nginx
#   bash ca-ops.sh crl                      # regenerate CRL only
#   bash ca-ops.sh status                   # show CA, CRL, index
#   bash ca-ops.sh reissue-ca               # PLAN B: retire CA, create fresh CA (old clients stop working)
set -euo pipefail

CERT_DIR="${MCWEB_CERT_DIR:-/opt/mc-web/certs}"
CA_DIR="${MCWEB_CA_DIR:-/opt/mc-web/ca}"
DB="${MCWEB_DB:-/opt/mc-web/data/mcweb.db}"
CA_KEY="$CA_DIR/ca.key"
CA_CRT="$CERT_DIR/ca.crt"
CRL="$CERT_DIR/ca.crl"
CNF="$CA_DIR/openssl.cnf"

log_audit() {
  local action="$1" detail="$2" cert_key="${3:-}"
  [ -f "$DB" ] || return 0
  python3 - "$DB" "$action" "$detail" "$cert_key" <<'PY' 2>/dev/null || true
import sqlite3, sys, time
conn = sqlite3.connect(sys.argv[1])
conn.execute("INSERT INTO audit (ts,server_id,server_name,action,detail,cert_key) VALUES (?,0,'ca',?,?,?)",
             (int(time.time()), sys.argv[2], sys.argv[3], sys.argv[4]))
conn.commit(); conn.close()
PY
}

write_conf() {
  cat > "$CNF" <<EOF
[ ca ]
default_ca = CA_default

[ CA_default ]
dir               = $CA_DIR
database          = \$dir/index.txt
new_certs_dir     = \$dir/newcerts
certificate       = $CA_CRT
private_key       = \$dir/ca.key
serial            = \$dir/serial
crlnumber         = \$dir/crlnumber
default_md        = sha256
default_crl_days  = 30
unique_subject    = no
policy            = policy_anything
copy_extensions   = none

[ policy_anything ]
commonName        = supplied
organizationName  = optional
countryName       = optional

[ crl_ext ]
authorityKeyIdentifier = keyid:always
EOF
}

sync_index() {
  # Register certs issued before openssl-ca indexing so they can be revoked.
  touch "$CA_DIR/index.txt"
  for crt in "$CERT_DIR"/*.crt; do
    [ -f "$crt" ] || continue
    [ "$(basename "$crt")" = "ca.crt" ] && continue  # CA самоподписан, не выдаётся CA
    local serial subj end str
    serial="$(openssl x509 -in "$crt" -noout -serial | cut -d= -f2 | tr 'a-f' 'A-F')"
    grep -qiE "[[:space:]]${serial}[[:space:]]" "$CA_DIR/index.txt" && continue
    subj="$(openssl x509 -in "$crt" -noout -subject | sed 's/^subject=//')"
    end="$(openssl x509 -in "$crt" -noout -enddate | cut -d= -f2)"
    str="$(date -u -d "$end" +%y%m%d%H%M%SZ 2>/dev/null || echo 300101000000Z)"
    printf 'V\t%s\t\t%s\tunknown\t%s\n' "$str" "$serial" "$subj" >> "$CA_DIR/index.txt"
  done
}

crl_regen() {
  openssl ca -gencrl -config "$CNF" -out "$CRL.tmp"
  mv "$CRL.tmp" "$CRL"
  chmod 644 "$CRL"
  echo "CRL обновлён: $CRL"
  openssl crl -in "$CRL" -noout -nextupdate -issuer
}

nginx_reload() {
  if command -v nginx >/dev/null 2>&1 && [ -d /etc/nginx/sites-enabled ]; then
    nginx -t && systemctl reload nginx
  fi
}

case "${1:-status}" in
  init)
    install -d -m 700 "$CA_DIR" "$CA_DIR/newcerts"
    if [ -f "$CERT_DIR/ca.key" ] && [ ! -f "$CA_KEY" ]; then
      mv "$CERT_DIR/ca.key" "$CA_KEY"
      chmod 600 "$CA_KEY"
      echo "ca.key перемещён из $CERT_DIR в $CA_KEY"
    fi
    [ -f "$CA_KEY" ] || { echo "Нет ca.key"; exit 1; }
    [ -f "$CA_CRT" ] || { echo "Нет ca.crt"; exit 1; }
    if [ ! -f "$CA_DIR/serial" ]; then
      # Начинаем с чистого-range, чтобы не пересечься с серийным номером самоподписанного CA.
      echo 1000 > "$CA_DIR/serial"
    fi
    [ -f "$CA_DIR/crlnumber" ] || echo 1000 > "$CA_DIR/crlnumber"
    write_conf
    sync_index
    crl_regen
    nginx_reload
    log_audit "ca:init" "CA.key защищён в $CA_KEY, создан CRL"
    ;;

  issue)
    NAME="${2:?usage: issue NAME [DAYS]}"
    DAYS="${3:-90}"
    [ -f "$CA_KEY" ] || { echo "Сначала выполните init"; exit 1; }
    write_conf
    key="$CERT_DIR/${NAME}.key"; csr="$CERT_DIR/${NAME}.csr" crt="$CERT_DIR/${NAME}.crt"; p12="$CERT_DIR/${NAME}.p12"
    openssl genrsa -out "$key" 2048
    openssl req -new -key "$key" -subj "/CN=mc-web-${NAME}/O=mc-web" -out "$csr"
    openssl ca -batch -config "$CNF" -in "$csr" -out "$crt" -days "$DAYS" -notext
    PASS="${MCWEB_CERT_PASS:-$(openssl rand -base64 18 | tr -dc 'A-Za-z0-9' | head -c 16)}"
    openssl pkcs12 -export -out "$p12" -inkey "$key" -in "$crt" -certfile "$CA_CRT" \
      -certpbe PBE-SHA1-3DES -keypbe PBE-SHA1-3DES -macalg sha1 -passout "pass:$PASS"
    chmod 600 "$key" "$p12"
    SERIAL="$(openssl x509 -in "$crt" -noout -serial | cut -d= -f2)"
    echo "СЕРТИФИКАТ: $crt (${DAYS} дн.)"
    echo "PKCS#12: $p12"
    echo "PASS: $PASS"
    echo "SERIAL: $SERIAL"
    log_audit "ca:issue" "выпущен $NAME на ${DAYS} дн." "$SERIAL"
    ;;

  revoke)
    FILE="${2:?usage: revoke FILE.crt [REASON]}"
    REASON="${3:-keyCompromise}"
    case "$REASON" in
      unspecified|keyCompromise|cACompromise|affiliationChanged|superseded|cessationOfOperation|certificateHold) ;;
      *) REASON="keyCompromise" ;;
    esac
    [ -f "$FILE" ] || { echo "Нет файла $FILE"; exit 1; }
    write_conf
    sync_index
    SERIAL="$(openssl x509 -in "$FILE" -noout -serial | cut -d= -f2)"
    openssl ca -config "$CNF" -revoke "$FILE" -crl_reason "$REASON"
    crl_regen
    nginx_reload
    log_audit "ca:revoke" "отозван $(basename "$FILE") ($REASON)" "$SERIAL"
    ;;

  crl)
    write_conf
    sync_index
    crl_regen
    nginx_reload
    ;;

  status)
    echo "=== CA ==="
    openssl x509 -in "$CA_CRT" -noout -subject -dates -serial 2>/dev/null || true
    echo "=== CRL ==="
    openssl crl -in "$CRL" -noout -issuer -lastupdate -nextupdate 2>/dev/null || echo "CRL отсутствует"
    echo "=== INDEX ==="
    cat "$CA_DIR/index.txt" 2>/dev/null || true
    ;;

  reissue-ca)
    # PLAN B: compromised CA key -> retire old CA and create a fresh one.
    STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
    RETIRED="/root/mc-web-ca-retired-${STAMP}"
    install -d -m 700 "$RETIRED"
    cp -a "$CA_DIR" "$RETIRED/"
    cp -a "$CA_CRT" "$CRL" "$RETIRED/" 2>/dev/null || true
    echo "Старый CA сохранён в $RETIRED"
    install -d -m 700 "$CA_DIR" "$CA_DIR/newcerts"
    : > "$CA_DIR/index.txt"
    echo 1000 > "$CA_DIR/crlnumber"
    openssl genrsa -out "$CA_KEY" 4096
    chmod 600 "$CA_KEY"
    openssl req -x509 -new -nodes -key "$CA_KEY" -sha256 -days 3650 \
      -out "$CA_CRT" -subj "/CN=mc-web-ca/O=mc-web"
    openssl x509 -in "$CA_CRT" -noout -serial | cut -d= -f2 > "$CA_DIR/serial"
    write_conf
    crl_regen
    echo "Новый CA создан. Перевыпустите клиентские сертификаты (issue) и обновите p12 на всех устройствах."
    nginx_reload
    log_audit "ca:reissue" "PLAN B: новый CA, архив $RETIRED"
    ;;

  *)
    echo "Usage: bash ca-ops.sh {init|issue NAME [DAYS]|revoke FILE.crt [REASON]|crl|status|reissue-ca}"
    exit 1
    ;;
esac
