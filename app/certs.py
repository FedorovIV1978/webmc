"""Client certificate lifecycle for mc-web (mTLS operator/guest certs).

Wraps openssl CA operations and keeps a DB record so certs can be listed,
reissued, revoked, and expired sessions can be closed.
"""
import os
import time
import json
import shlex
import sqlite3
import hashlib
import subprocess
import threading
from datetime import datetime, timedelta, timezone

import db

CERT_DIR = os.environ.get("MCWEB_CERT_DIR", "/opt/mc-web/certs")
CA_DIR = os.environ.get("MCWEB_CA_DIR", "/opt/mc-web/ca")
CA_KEY = os.path.join(CA_DIR, "ca.key")
CA_CRT = os.path.join(CERT_DIR, "ca.crt")
CRL = os.path.join(CERT_DIR, "ca.crl")
CNF = os.path.join(CA_DIR, "openssl.cnf")


def init_tables():
    conn = db.get_conn()
    conn.execute("""
    CREATE TABLE IF NOT EXISTS certs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL DEFAULT '',
        cn TEXT NOT NULL DEFAULT '',
        kind TEXT NOT NULL DEFAULT 'guest',   -- trusted|guest|rescue
        serial TEXT NOT NULL DEFAULT '',
        cert_key TEXT NOT NULL DEFAULT '',
        not_before INTEGER,
        not_after INTEGER,
        status TEXT NOT NULL DEFAULT 'active', -- active|revoked|expired
        p12_path TEXT NOT NULL DEFAULT '',
        crt_path TEXT NOT NULL DEFAULT '',
        issued_by TEXT NOT NULL DEFAULT '',
        created_at INTEGER,
        revoked_at INTEGER,
        revoke_reason TEXT NOT NULL DEFAULT '',
        replaced_by INTEGER
    )""")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_certs_status ON certs(status)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_certs_serial ON certs(serial)")
    conn.commit()
    conn.close()


def _run(*args, input_text=None, check=True):
    p = subprocess.run(list(args), input=input_text, capture_output=True, text=True)
    if check and p.returncode != 0:
        raise RuntimeError((p.stderr or p.stdout or "command failed").strip()[-2000:])
    return p


def _ca_ready():
    return os.path.exists(CA_KEY) and os.path.exists(CA_CRT) and os.path.exists(CNF)


def _ensure_ca():
    if not _ca_ready():
        # try init
        script = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "deploy", "ca-ops.sh")
        if os.path.exists(script):
            _run("bash", script, "init", check=True)
    if not _ca_ready():
        raise RuntimeError("CA не инициализирована (нет ca.key/openssl.cnf). Выполните deploy/ca-ops.sh init")


def _parse_cert_meta(crt_path):
    out = _run("openssl", "x509", "-in", crt_path, "-noout", "-serial", "-subject", "-issuer", "-enddate", "-startdate").stdout
    meta = {}
    for line in out.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            meta[k.strip().lower()] = v.strip()
    serial = meta.get("serial", "").upper()
    # parse enddate like 'Jan  1 00:00:00 2027 GMT'
    def parse_dt(s):
        s = (s or "").strip()
        for fmt in ("%b %d %H:%M:%S %Y %Z", "%b  %d %H:%M:%S %Y %Z"):
            try:
                return int(datetime.strptime(s, fmt).replace(tzinfo=timezone.utc).timestamp())
            except Exception:
                pass
        # fallback via date -d
        try:
            r = _run("date", "-u", "-d", s, "+%s", check=False)
            if r.returncode == 0:
                return int(r.stdout.strip())
        except Exception:
            pass
        return 0
    return {
        "serial": serial,
        "subject": meta.get("subject", ""),
        "issuer": meta.get("issuer", ""),
        "not_before": parse_dt(meta.get("notbefore", "")),
        "not_after": parse_dt(meta.get("notafter", "")),
    }


def _cert_key_for(serial, issuer_dn):
    # nginx $ssl_client_i_dn uses reversed, comma-separated RDNs without spaces
    # (e.g. "O=mc-web,CN=mc-web-ca"), while openssl -issuer prints
    # "CN=mc-web-ca, O=mc-web". Normalize to nginx form so cert_key == cert_identity().
    parts = [p.strip() for p in (issuer_dn or "").split(",") if p.strip()]
    norm = ",".join(reversed(parts)) if parts else ""
    raw = norm + "|" + (serial or "")
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def list_certs(status=None):
    conn = db.get_conn()
    q = "SELECT * FROM certs"
    args = []
    if status:
        q += " WHERE status=?"
        args.append(status)
    q += " ORDER BY id DESC LIMIT 500"
    rows = [dict(r) for r in conn.execute(q, args)]
    conn.close()
    now = int(time.time())
    for r in rows:
        if r["status"] == "active" and r.get("not_after") and r["not_after"] < now:
            r["status"] = "expired"
    return rows


def get_cert(cert_id):
    conn = db.get_conn()
    row = conn.execute("SELECT * FROM certs WHERE id=?", (int(cert_id),)).fetchone()
    conn.close()
    return dict(row) if row else None


def mark_expired():
    now = int(time.time())
    conn = db.get_conn()
    cur = conn.execute("UPDATE certs SET status='expired' WHERE status='active' AND not_after > 0 AND not_after < ?",
                       (now,))
    conn.commit()
    n = cur.rowcount
    conn.close()
    return n


def _enddate_arg(ttl_seconds):
    dt = datetime.now(timezone.utc) + timedelta(seconds=int(ttl_seconds))
    return dt.strftime("%y%m%d%H%M%SZ"), int(dt.timestamp())


def issue_cert(name, kind="guest", ttl_seconds=3600, issued_by="", revoke_old_id=None):
    _ensure_ca()
    kind = kind if kind in ("trusted", "guest", "rescue") else "guest"
    ttl_seconds = max(60, min(int(ttl_seconds), 366 * 24 * 3600))
    # safety bounds by kind
    if kind == "guest":
        ttl_seconds = max(60, min(ttl_seconds, 24 * 3600))
    elif kind == "trusted":
        ttl_seconds = max(3600, min(ttl_seconds, 180 * 24 * 3600))
    elif kind == "rescue":
        ttl_seconds = max(24 * 3600, min(ttl_seconds, 366 * 24 * 3600))

    safe = "".join(c for c in (name or "cert") if c.isalnum() or c in "-_")[:32] or "cert"
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    base = f"{safe}-{kind}-{stamp}"
    key = os.path.join(CERT_DIR, base + ".key")
    csr = os.path.join(CERT_DIR, base + ".csr")
    crt = os.path.join(CERT_DIR, base + ".crt")
    p12 = os.path.join(CERT_DIR, base + ".p12")

    enddate, not_after = _enddate_arg(ttl_seconds)
    cn = f"mc-web-{safe}-{kind}"

    _run("openssl", "genrsa", "-out", key, "2048")
    _run("openssl", "req", "-new", "-key", key, "-subj", f"/CN={cn}/O=mc-web", "-out", csr)
    # use openssl ca so index/crl stay consistent
    with _CA_LOCK:
        _run("openssl", "ca", "-batch", "-config", CNF, "-in", csr, "-out", crt,
             "-enddate", enddate, "-notext")
    passwd = _run("openssl", "rand", "-base64", "18").stdout.strip()
    # make password URL/file friendly
    passwd = "".join(c for c in passwd if c.isalnum())[:16] or "change-me-now"
    _run("openssl", "pkcs12", "-export", "-out", p12,
         "-inkey", key, "-in", crt, "-certfile", CA_CRT,
         "-certpbe", "PBE-SHA1-3DES", "-keypbe", "PBE-SHA1-3DES", "-macalg", "sha1",
         "-passout", f"pass:{passwd}")
    os.chmod(key, 0o600)
    os.chmod(p12, 0o600)

    meta = _parse_cert_meta(crt)
    cert_key = _cert_key_for(meta.get("serial"), meta.get("issuer"))

    conn = db.get_conn()
    cur = conn.execute("""
        INSERT INTO certs (name,cn,kind,serial,cert_key,not_before,not_after,status,p12_path,crt_path,issued_by,created_at)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
    """, (name, cn, kind, meta.get("serial", ""), cert_key,
          meta.get("not_before", int(time.time())), meta.get("not_after", not_after),
          "active", p12, crt, issued_by or "", int(time.time())))
    cert_id = cur.lastrowid
    conn.commit()
    conn.close()

    revoked_old = None
    if revoke_old_id:
        try:
            revoked_old = revoke_cert(int(revoke_old_id), reason="superseded", issued_by=issued_by, replaced_by=cert_id)
        except Exception as e:
            revoked_old = {"error": str(e)}

    db.audit(0, "ca", "ca:issued", f"{kind} {name} serial={meta.get('serial','')} ttl={ttl_seconds}s", issued_by or "")
    return {
        "id": cert_id, "name": name, "kind": kind, "serial": meta.get("serial", ""),
        "cert_key": cert_key, "not_before": meta.get("not_before"), "not_after": meta.get("not_after"),
        "status": "active", "p12_path": p12, "crt_path": crt, "p12_password": passwd,
        "revoked_old": revoked_old,
    }


# OpenSSL 3.5 `ca -crl_reason` accepts this subset; anything else maps to keyCompromise.
CRL_REASONS = {
    "unspecified", "keyCompromise", "cACompromise", "affiliationChanged",
    "superseded", "cessationOfOperation", "certificateHold",
}
_CA_LOCK = threading.Lock()


def revoke_cert(cert_id, reason="keyCompromise", issued_by="", replaced_by=None):
    row = get_cert(cert_id)
    if not row:
        raise KeyError("сертификат не найден")
    if row["status"] == "revoked":
        return row
    crl_reason = reason if reason in CRL_REASONS else "keyCompromise"
    crt = row.get("crt_path") or ""
    if not crt or not os.path.exists(crt):
        conn = db.get_conn()
        conn.execute("UPDATE certs SET status='revoked', revoked_at=?, revoke_reason=?, replaced_by=? WHERE id=?",
                     (int(time.time()), reason, replaced_by, int(cert_id)))
        conn.commit(); conn.close()
        return get_cert(cert_id)

    with _CA_LOCK:
        _ensure_ca()
        # sync index then revoke + regen CRL + reload nginx
        script = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "deploy", "ca-ops.sh")
        # call ca-ops.sh revoke (it does sync_index + revoke + crl + nginx reload + audit)
        r = _run("bash", script, "revoke", crt, crl_reason, check=False)
        if r.returncode != 0:
            # fallback: try direct openssl
            _run("openssl", "ca", "-config", CNF, "-revoke", crt, "-crl_reason", crl_reason, check=False)
            _run("openssl", "ca", "-gencrl", "-config", CNF, "-out", CRL + ".tmp", check=True)
            os.replace(CRL + ".tmp", CRL)
            os.chmod(CRL, 0o644)
            _run("nginx", "-t", check=False)
            _run("systemctl", "reload", "nginx", check=False)

        conn = db.get_conn()
        conn.execute("UPDATE certs SET status='revoked', revoked_at=?, revoke_reason=?, replaced_by=? WHERE id=?",
                     (int(time.time()), reason, replaced_by, int(cert_id)))
        conn.commit(); conn.close()
    db.audit(0, "ca", "ca:revoked", f"{row.get('name','')} serial={row.get('serial','')} reason={reason}", issued_by or "")
    return get_cert(cert_id)


def reissue_cert(cert_id, issued_by=""):
    row = get_cert(cert_id)
    if not row:
        raise KeyError("сертификат не найден")
    # preserve kind and remaining/standard ttl
    kind = row.get("kind") or "guest"
    name = row.get("name") or "cert"
    if kind == "trusted":
        ttl = 90 * 24 * 3600
    elif kind == "rescue":
        ttl = 365 * 24 * 3600
    else:
        # guest: keep original duration if possible, else 1h
        nb = int(row.get("not_before") or 0)
        na = int(row.get("not_after") or 0)
        ttl = max(60, min(24 * 3600, (na - nb) if na > nb else 3600))
    return issue_cert(name=name, kind=kind, ttl_seconds=ttl, issued_by=issued_by, revoke_old_id=int(cert_id))
