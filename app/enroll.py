"""Corrected Day 3: trusted-phone binding, fresh session links, 3-minute access pages.

Flow (no permanent public pages, strict mTLS for the whole console):
  1. Primary/operator cert in the console creates a short-lived QR link /b/<token>
     (3 min). p12 password is shown on the console (typed by hand on the phone).
  2. Phone scans QR, installs the special phone .p12 + PWA, reloads /b/<token>
     with that cert -> server recognizes the phone by cert fingerprint/serial.
  3. Phone confirms with Face ID / fingerprint (WebAuthn platform authenticator);
     server activates trusted device and issues a fresh one-time web-app link.
  4. Each web-app launch / access request generates a NEW link bound to the
     phone's live cert_key+serial+rotating nonce (session fingerprint unforgeable).
  5. Web app requests an access page -> code like DrY-3Gu-... and a 3-minute
     /a/<token> page. If nobody enters within 3 minutes, server kills the page.
  6. After code entry, phone approves with WebAuthn + cert status choice
     (trusted <=90d / guest 15m..24h); p12 password shown only on trusted phone
     / console, target downloads .p12 once from /a/<token>/p12.
"""
import os
import time
import json
import secrets
import hashlib
import threading

import db
import certs
import webauthn_mc

BIND_TTL = max(60, min(int(os.environ.get("MCWEB_BIND_TTL", "180")), 900))
ACCESS_TTL = max(60, min(int(os.environ.get("MCWEB_ACCESS_TTL", "180")), 900))
PHONE_LINK_TTL = max(120, min(int(os.environ.get("MCWEB_PHONE_LINK_TTL", "600")), 3600))
CHALLENGE_TTL = 180

# Mixed-case unambiguous alphabet (no 0/O/1/l/I); codes look like DrY-3Gu-Pq9-Mn2
CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
_LOCK = threading.Lock()


def _now():
    return int(time.time())


def _token():
    return secrets.token_urlsafe(32)


def _hash_code(code):
    norm = "".join(ch for ch in (code or "") if ch.isalnum())
    return hashlib.sha256(("mcweb-access:" + norm).encode("utf-8")).hexdigest()


def _gen_code():
    raw = "".join(secrets.choice(CODE_ALPHABET) for _ in range(12))
    return "-".join(raw[i:i + 3] for i in range(0, 12, 3))


def _safe_name(s, fallback="device"):
    name = "".join(c for c in (s or "") if c.isalnum() or c in "-_")[:48]
    return name or fallback


def init_tables():
    conn = db.get_conn()
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS bootstrap_admins (
        cert_key TEXT PRIMARY KEY,
        label TEXT NOT NULL DEFAULT '',
        created_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS bind_sessions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        token TEXT NOT NULL UNIQUE,
        status TEXT NOT NULL DEFAULT 'pending', -- pending|cert_seen|consumed|denied|expired
        name TEXT NOT NULL DEFAULT '',
        created_by TEXT NOT NULL DEFAULT '',
        phone_cert_id INTEGER,
        phone_cert_serial TEXT NOT NULL DEFAULT '',
        phone_cert_key TEXT NOT NULL DEFAULT '',
        p12_path TEXT NOT NULL DEFAULT '',
        p12_password TEXT NOT NULL DEFAULT '',
        webauthn_challenge TEXT NOT NULL DEFAULT '',
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        delivered_at INTEGER,
        confirmed_at INTEGER
    );
    CREATE INDEX IF NOT EXISTS idx_bind_token ON bind_sessions(token);
    CREATE TABLE IF NOT EXISTS trusted_devices (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL DEFAULT '',
        cert_id INTEGER,
        cert_key TEXT NOT NULL DEFAULT '',
        serial TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL DEFAULT 'active', -- active|revoked
        cred_id TEXT NOT NULL DEFAULT '',
        pubkey_pem TEXT NOT NULL DEFAULT '',
        sign_count INTEGER NOT NULL DEFAULT 0,
        session_nonce TEXT NOT NULL DEFAULT '',
        created_by TEXT NOT NULL DEFAULT '',
        created_at INTEGER NOT NULL,
        last_seen_at INTEGER,
        revoked_at INTEGER
    );
    CREATE INDEX IF NOT EXISTS idx_device_cert ON trusted_devices(cert_key, serial);
    CREATE TABLE IF NOT EXISTS phone_links (
        token TEXT PRIMARY KEY,
        device_id INTEGER NOT NULL,
        cert_key TEXT NOT NULL DEFAULT '',
        serial TEXT NOT NULL DEFAULT '',
        nonce TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL DEFAULT 'active', -- active|used|expired|revoked
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        used_at INTEGER
    );
    CREATE TABLE IF NOT EXISTS access_sessions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        token TEXT NOT NULL UNIQUE,
        code TEXT NOT NULL DEFAULT '',
        code_hash TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL DEFAULT 'pending', -- pending|entered|approved|consumed|killed|denied
        phone_device_id INTEGER NOT NULL DEFAULT 0,
        phone_cert_key TEXT NOT NULL DEFAULT '',
        phone_nonce TEXT NOT NULL DEFAULT '',
        challenge TEXT NOT NULL DEFAULT '',
        cert_name TEXT NOT NULL DEFAULT '',
        cert_kind TEXT NOT NULL DEFAULT '',
        ttl_seconds INTEGER NOT NULL DEFAULT 0,
        cert_id INTEGER,
        p12_path TEXT NOT NULL DEFAULT '',
        p12_password TEXT NOT NULL DEFAULT '',
        client_ip TEXT NOT NULL DEFAULT '',
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        entered_at INTEGER,
        approved_at INTEGER,
        consumed_at INTEGER
    );
    CREATE INDEX IF NOT EXISTS idx_access_token ON access_sessions(token);
    CREATE INDEX IF NOT EXISTS idx_access_device ON access_sessions(phone_device_id, status);
    """)
    conn.commit()
    conn.close()


def _env_admin_keys():
    raw = os.environ.get("MCWEB_BOOTSTRAP_CERT_KEYS", "")
    return {k.strip().lower() for k in raw.split(",") if k.strip()}


def is_bootstrap_admin(cert_key):
    key = (cert_key or "").lower()
    if not key or key == "local":
        return False
    if key in _env_admin_keys():
        return True
    conn = db.get_conn()
    row = conn.execute("SELECT 1 FROM bootstrap_admins WHERE cert_key=?", (key,)).fetchone()
    n = conn.execute("SELECT count(*) FROM trusted_devices").fetchone()[0]
    conn.close()
    if row:
        return True
    # First binding ever: current primary operator cert becomes bootstrap admin.
    if n == 0:
        conn = db.get_conn()
        conn.execute("INSERT OR IGNORE INTO bootstrap_admins(cert_key,label,created_at) VALUES (?,'primary',?)",
                     (key, _now()))
        conn.commit()
        conn.close()
        db.audit(0, "enroll", "enroll:admin-seeded", f"cert_key={key}", key)
        return True
    return False


def list_admins():
    conn = db.get_conn()
    rows = [dict(r) for r in conn.execute("SELECT * FROM bootstrap_admins ORDER BY created_at")]
    conn.close()
    return rows


def _row(table, where, arg):
    conn = db.get_conn()
    row = conn.execute(f"SELECT * FROM {table} WHERE {where}", (arg,)).fetchone()
    conn.close()
    return dict(row) if row else None


# --- Step 1: primary-cert QR bootstrap ---

def create_bind(name, created_by):
    if not is_bootstrap_admin(created_by):
        raise PermissionError("первичную привязку может делать только основной оператор (старый сертификат)")
    safe = _safe_name(name, "phone")
    now = _now()
    token = _token()
    # special phone certificate: trusted, 90 days
    try:
        cert = certs.issue_cert(safe, "trusted", 90 * 86400, created_by)
    except Exception:
        conn = db.get_conn()
        conn.execute("UPDATE bind_sessions SET status='expired' WHERE status='pending' AND expires_at < ?", (now,))
        conn.commit(); conn.close()
        raise
    conn = db.get_conn()
    conn.execute("UPDATE bind_sessions SET status='expired' WHERE status IN ('pending','cert_seen') AND expires_at < ?", (now,))
    cur = conn.execute("""
        INSERT INTO bind_sessions
        (token,status,name,created_by,phone_cert_id,phone_cert_serial,p12_path,p12_password,created_at,expires_at)
        VALUES (?,'pending',?,?,?,?,?,?,?,?)
    """, (token, safe, created_by, cert["id"], cert["serial"], cert["p12_path"], cert["p12_password"], now, now + BIND_TTL))
    bid = cur.lastrowid
    conn.commit(); conn.close()
    db.audit(0, "enroll", "enroll:bind-created", f"id={bid} name={safe} cert_id={cert['id']} serial={cert['serial']} ttl={BIND_TTL}s", created_by)
    return {
        "id": bid, "token": token, "name": safe, "status": "pending",
        "expires_at": now + BIND_TTL, "phone_cert_id": cert["id"],
        "phone_serial": cert["serial"], "p12_password": cert["p12_password"],
    }


def get_bind(token):
    return _row("bind_sessions", "token=?", token)


def list_binds(limit=30):
    conn = db.get_conn()
    conn.execute("UPDATE bind_sessions SET status='expired' WHERE status IN ('pending','cert_seen') AND expires_at < ?", (_now(),))
    rows = [dict(r) for r in conn.execute(
        "SELECT id,token,status,name,created_by,phone_cert_id,phone_cert_serial,phone_cert_key,created_at,expires_at,delivered_at,confirmed_at FROM bind_sessions ORDER BY id DESC LIMIT ?",
        (int(limit),))]
    conn.commit(); conn.close()
    for r in rows:
        r.pop("p12_password", None)
    return rows


def mark_bind_p12_downloaded(token):
    conn = db.get_conn()
    row = conn.execute("SELECT * FROM bind_sessions WHERE token=?", (token,)).fetchone()
    if not row:
        conn.close(); return None
    if row["status"] != "pending" or row["expires_at"] < _now():
        conn.close(); return dict(row)
    conn.execute("UPDATE bind_sessions SET delivered_at=? WHERE id=?", (_now(), row["id"]))
    conn.commit()
    row = conn.execute("SELECT * FROM bind_sessions WHERE id=?", (row["id"],)).fetchone()
    conn.close()
    return dict(row) if row else None


def bind_webauthn_options(token):
    row = get_bind(token)
    if not row or row["status"] != "cert_seen" or row["expires_at"] < _now():
        return None
    challenge = webauthn_mc.b64u_encode(secrets.token_bytes(32))
    conn = db.get_conn()
    conn.execute("UPDATE bind_sessions SET webauthn_challenge=? WHERE id=?", (challenge, row["id"]))
    conn.commit(); conn.close()
    return {"challenge": challenge, "user_handle": webauthn_mc.b64u_encode(f"mcweb-phone-{row['id']}".encode())}


def bind_seen_cert(token, cert_key, serial):
    """Phone presented its newly installed cert on the bootstrap link."""
    with _LOCK:
        conn = db.get_conn()
        row = conn.execute("SELECT * FROM bind_sessions WHERE token=?", (token,)).fetchone()
        if not row:
            conn.close(); return None, "not found"
        row = dict(row)
        if row["status"] not in ("pending", "cert_seen") or row["expires_at"] < _now():
            conn.close(); return None, "expired"
        if (serial or "").upper() != (row["phone_cert_serial"] or "").upper():
            conn.close(); return None, "cert mismatch"
        dev = conn.execute("SELECT * FROM trusted_devices WHERE cert_id=?", (row["phone_cert_id"],)).fetchone()
        if not dev:
            conn.execute("""
                INSERT INTO trusted_devices (name,cert_id,cert_key,serial,status,created_by,created_at,last_seen_at)
                VALUES (?,?,?,?,'pending',?,?,?)
            """, (row["name"], row["phone_cert_id"], cert_key, serial.upper(), row["created_by"], _now(), _now()))
        else:
            conn.execute("UPDATE trusted_devices SET cert_key=?,serial=?,last_seen_at=? WHERE id=?",
                         (cert_key, serial.upper(), _now(), dev["id"]))
        conn.execute("UPDATE bind_sessions SET status='cert_seen',phone_cert_key=? WHERE id=?", (cert_key, row["id"]))
        conn.commit()
        row = conn.execute("SELECT * FROM bind_sessions WHERE id=?", (row["id"],)).fetchone()
        conn.close()
    db.audit(0, "enroll", "enroll:phone-cert-seen", f"id={row['id']} cert_key={cert_key} serial={serial}", cert_key)
    return dict(row), None


def confirm_bind_webauthn(token, response_body, rp_id, origin):
    """Biometric confirmation on the phone -> activate trusted device + fresh web-app link."""
    row = get_bind(token)
    if not row or row["status"] != "cert_seen" or row["expires_at"] < _now():
        return None, "bootstrap not ready or expired"
    challenge = row["webauthn_challenge"]
    if not challenge:
        return None, "no challenge"
    try:
        cred_id, pubkey_pem, sign_count = webauthn_mc.verify_registration(response_body, challenge, rp_id, origin)
    except webauthn_mc.WebAuthnError as e:
        return None, str(e)
    with _LOCK:
        conn = db.get_conn()
        dev = conn.execute("SELECT * FROM trusted_devices WHERE cert_id=? AND status='pending'",
                           (row["phone_cert_id"],)).fetchone()
        if not dev:
            conn.close(); return None, "device not ready"
        dev_id = dev["id"]
        conn.execute("""
            UPDATE trusted_devices
            SET status='active',cred_id=?,pubkey_pem=?,sign_count=?,session_nonce=?,last_seen_at=?
            WHERE id=?
        """, (cred_id, pubkey_pem, sign_count, _token(), _now(), dev_id))
        conn.execute("UPDATE bind_sessions SET status='consumed',confirmed_at=?,webauthn_challenge='',p12_password='' WHERE id=?",
                     (_now(), row["id"]))
        conn.commit()
        dev = conn.execute("SELECT * FROM trusted_devices WHERE id=?", (dev_id,)).fetchone()
        conn.close()
    link = new_phone_link(dict(dev))
    db.audit(0, "enroll", "enroll:device-trusted", f"device={dev_id} name={row['name']} cert_key={dev['cert_key']}", dev["cert_key"])
    return {"device_id": dev_id, "phone_link": "/phone/s/" + link["token"], "expires_at": link["expires_at"]}, None


def deny_bind(token, by=""):
    conn = db.get_conn()
    row = conn.execute("SELECT * FROM bind_sessions WHERE token=?", (token,)).fetchone()
    if not row:
        conn.close(); return None
    conn.execute("UPDATE bind_sessions SET status='denied' WHERE id=? AND status IN ('pending','cert_seen')", (row["id"],))
    conn.commit(); conn.close()
    db.audit(0, "enroll", "enroll:bind-denied", f"id={row['id']} name={row['name']}", by)
    return {"id": row["id"], "status": "denied"}


# --- Step 2: trusted phone & fresh links ---

def trusted_device_for(cert_key, serial):
    if not cert_key or cert_key == "local" or not serial:
        return None
    conn = db.get_conn()
    row = conn.execute(
        "SELECT * FROM trusted_devices WHERE status='active' AND cert_key=? AND serial=?",
        (cert_key, serial.upper())).fetchone()
    conn.close()
    return dict(row) if row else None


def list_devices():
    conn = db.get_conn()
    rows = [dict(r) for r in conn.execute(
        "SELECT id,name,cert_id,cert_key,serial,status,created_by,created_at,last_seen_at,revoked_at FROM trusted_devices ORDER BY id DESC LIMIT 100")]
    conn.close()
    return rows


def new_phone_link(device):
    """Rotate device nonce and issue a fresh one-time link bound to live cert fingerprint."""
    nonce = _token()
    token = _token()
    now = _now()
    conn = db.get_conn()
    conn.execute("UPDATE trusted_devices SET session_nonce=?,last_seen_at=? WHERE id=?",
                 (nonce, now, device["id"]))
    conn.execute("UPDATE phone_links SET status='expired' WHERE device_id=? AND status='active'", (device["id"],))
    conn.execute("""
        INSERT INTO phone_links (token,device_id,cert_key,serial,nonce,status,created_at,expires_at)
        VALUES (?,?,?,?,?,'active',?,?)
    """, (token, device["id"], device["cert_key"], device["serial"], nonce, now, now + PHONE_LINK_TTL))
    conn.commit(); conn.close()
    return {"token": token, "nonce": nonce, "expires_at": now + PHONE_LINK_TTL}


def verify_phone_link(token, cert_key, serial):
    """Consume a fresh phone link; reject replay, nonce rotation or fingerprint mismatch."""
    with _LOCK:
        conn = db.get_conn()
        row = conn.execute("SELECT * FROM phone_links WHERE token=?", (token or "",)).fetchone()
        if not row:
            conn.close(); return None, "not found"
        row = dict(row)
        if (row["status"] != "active" or row["expires_at"] < _now()
                or row["cert_key"] != cert_key or row["serial"].upper() != (serial or "").upper()):
            conn.close(); return None, "invalid link"
        dev = conn.execute("SELECT * FROM trusted_devices WHERE id=? AND status='active'", (row["device_id"],)).fetchone()
        if not dev or dev["session_nonce"] != row["nonce"]:
            conn.close(); return None, "stale session nonce"
        conn.execute("UPDATE phone_links SET status='used',used_at=? WHERE token=?", (_now(), token))
        conn.commit(); conn.close()
    return dict(dev), None


def phone_assertion_options(device):
    challenge = webauthn_mc.b64u_encode(secrets.token_bytes(32))
    # challenges live in memory keyed by device id + cert_key (short TTL, single use)
    with _CHALLENGES_LOCK:
        _CHALLENGES[(device["id"], device["cert_key"])] = (challenge, _now() + CHALLENGE_TTL)
    return {"challenge": challenge, "allow_credentials": [{"type": "public-key", "id": device["cred_id"]}]}


_CHALLENGES = {}
_CHALLENGES_LOCK = threading.Lock()


def _pop_challenge(device):
    k = (device["id"], device["cert_key"])
    with _CHALLENGES_LOCK:
        item = _CHALLENGES.pop(k, None)
    if not item or item[1] < _now():
        return None
    return item[0]


def verify_phone_assertion(device, response_body, rp_id, origin):
    challenge = _pop_challenge(device)
    if not challenge:
        return False, "challenge missing or expired"
    try:
        sc = webauthn_mc.verify_assertion(
            response_body, challenge, rp_id, origin,
            device["cred_id"], device["pubkey_pem"], device["sign_count"])
    except webauthn_mc.WebAuthnError as e:
        return False, str(e)
    conn = db.get_conn()
    conn.execute("UPDATE trusted_devices SET sign_count=?,last_seen_at=? WHERE id=?", (sc, _now(), device["id"]))
    conn.commit(); conn.close()
    return True, None


# --- Step 3: 3-minute access page + code DrY-3Gu-... ---

def create_access_request(device):
    now = _now()
    code = _gen_code()
    token = _token()
    conn = db.get_conn()
    conn.execute("UPDATE access_sessions SET status='killed' WHERE phone_device_id=? AND status IN ('pending','entered','approved') AND expires_at < ?",
                 (device["id"], now))
    cur = conn.execute("""
        INSERT INTO access_sessions
        (token,code,code_hash,status,phone_device_id,phone_cert_key,phone_nonce,created_at,expires_at)
        VALUES (?,?,?,'pending',?,?,?,?,?)
    """, (token, code, _hash_code(code), device["id"], device["cert_key"], device["session_nonce"], now, now + ACCESS_TTL))
    aid = cur.lastrowid
    conn.commit(); conn.close()
    db.audit(0, "enroll", "enroll:access-created", f"id={aid} device={device['id']} ttl={ACCESS_TTL}s", device["cert_key"])
    return {"id": aid, "code": code, "token": token, "url": "/a/" + token, "expires_at": now + ACCESS_TTL}


def get_access(token):
    return _row("access_sessions", "token=?", token)


def get_access_by_id(aid):
    return _row("access_sessions", "id=?", int(aid))


def list_access_for_device(device_id, limit=30):
    conn = db.get_conn()
    rows = [dict(r) for r in conn.execute(
        "SELECT id,token,code,status,cert_name,cert_kind,ttl_seconds,cert_id,client_ip,created_at,expires_at,entered_at,approved_at,consumed_at FROM access_sessions WHERE phone_device_id=? ORDER BY id DESC LIMIT ?",
        (int(device_id), int(limit)))]
    conn.commit(); conn.close()
    for r in rows:
        r.pop("p12_password", None)
    return rows


def enter_access_code(token, code, ip=""):
    with _LOCK:
        conn = db.get_conn()
        row = conn.execute("SELECT * FROM access_sessions WHERE token=?", (token,)).fetchone()
        if not row:
            conn.close(); return None, "not found"
        row = dict(row)
        if row["status"] != "pending":
            conn.close(); return None, f"status={row['status']}"
        if row["expires_at"] < _now():
            conn.execute("UPDATE access_sessions SET status='killed' WHERE id=?", (row["id"],))
            conn.commit(); conn.close()
            return None, "expired"
        if _hash_code(code) != row["code_hash"]:
            conn.close(); return None, "wrong code"
        conn.execute("UPDATE access_sessions SET status='entered',entered_at=?,client_ip=? WHERE id=?", (_now(), ip or "", row["id"]))
        conn.commit()
        row = conn.execute("SELECT * FROM access_sessions WHERE id=?", (row["id"],)).fetchone()
        conn.close()
    db.audit(0, "enroll", "enroll:access-entered", f"id={row['id']} ip={ip or ''}", row["phone_cert_key"])
    return dict(row), None


def approve_access(token, kind, ttl_value, ttl_unit, device, rp_id, origin):
    """After code entry: biometric approve on phone + cert status choice -> issue cert."""
    row = get_access(token)
    if not row:
        return None, "not found"
    if row["phone_device_id"] != device["id"] or row["phone_cert_key"] != device["cert_key"]:
        return None, "device mismatch"
    if row["status"] != "entered":
        return None, f"status={row['status']}"
    if row["expires_at"] < _now():
        kill_access(token, "timeout")
        return None, "expired"

    kind = (kind or "").strip().lower()
    try:
        val = int(ttl_value)
    except Exception:
        return None, "bad ttl"
    unit = (ttl_unit or "").strip().lower()
    if kind == "trusted":
        # trusted <= 90 days
        mult = {"minutes": 60, "hours": 3600, "days": 86400}.get(unit)
        if not mult or val <= 0:
            return None, "bad ttl unit"
        ttl = val * mult
        if ttl > 90 * 86400 or ttl < 15 * 60:
            return None, "trusted: 15 минут .. 90 дней"
    elif kind == "guest":
        # guest 15 min .. 24 h
        mult = {"minutes": 60, "hours": 3600}.get(unit)
        if not mult or val <= 0:
            return None, "guest: минуты или часы"
        ttl = val * mult
        if ttl < 15 * 60 or ttl > 24 * 3600:
            return None, "guest: 15 минут .. 24 часа"
    else:
        return None, "kind: trusted|guest"

    # WebAuthn assertion must be verified by caller (verify_phone_assertion) before this call.
    name = _safe_name(row["code"], "access")
    try:
        cert = certs.issue_cert(name, kind, ttl, device["cert_key"])
    except Exception:
        return None, "cert issuance failed"

    conn = db.get_conn()
    cur = conn.execute("""
        UPDATE access_sessions
        SET status='approved',cert_id=?,cert_name=?,cert_kind=?,ttl_seconds=?,p12_path=?,p12_password=?,approved_at=?
        WHERE id=? AND status='entered'
    """, (cert["id"], name, kind, ttl, cert["p12_path"], cert["p12_password"], _now(), row["id"]))
    conn.commit()
    ok = cur.rowcount == 1
    conn.close()
    if not ok:
        return None, "race: access session changed"
    db.audit(0, "enroll", "enroll:access-approved", f"id={row['id']} cert_id={cert['id']} kind={kind} ttl={ttl}s", device["cert_key"])
    return {
        "id": row["id"], "status": "approved", "cert_id": cert["id"], "serial": cert["serial"],
        "cert_key": cert["cert_key"], "not_after": cert["not_after"],
        "p12_password": cert["p12_password"],  # shown on trusted phone / console only
    }, None


def access_public_status(token):
    row = get_access(token)
    if not row:
        return None
    if row["status"] in ("pending", "entered", "approved") and row["expires_at"] < _now():
        kill_access(token, "timeout")
        row = get_access(token)
    return {
        "status": row["status"], "expires_at": row["expires_at"],
        "cert_name": row["cert_name"], "cert_kind": row["cert_kind"],
        "approved": row["status"] == "approved",
        "consumed": row["status"] == "consumed",
        "killed": row["status"] in ("killed", "expired"),
    }


def download_access_p12(token):
    with _LOCK:
        conn = db.get_conn()
        row = conn.execute("SELECT * FROM access_sessions WHERE token=?", (token,)).fetchone()
        if not row:
            conn.close(); return None, "not found"
        row = dict(row)
        if row["status"] != "approved" or row["expires_at"] < _now():
            if row["expires_at"] < _now():
                conn.execute("UPDATE access_sessions SET status='killed' WHERE id=?", (row["id"],))
                conn.commit()
            conn.close(); return None, f"status={row['status']}"
        p12 = row["p12_path"]
        if not p12 or not os.path.exists(p12):
            conn.close(); return None, "p12 missing"
        conn.execute("UPDATE access_sessions SET status='consumed',consumed_at=?,p12_password='' WHERE id=?",
                     (_now(), row["id"]))
        conn.commit(); conn.close()
    db.audit(0, "enroll", "enroll:access-consumed", f"id={row['id']} cert_id={row['cert_id']}", row["phone_cert_key"])
    return {"p12_path": p12, "cert_name": row["cert_name"] or "cert"}, None


def kill_access(token, reason="killed"):
    conn = db.get_conn()
    row = conn.execute("SELECT * FROM access_sessions WHERE token=?", (token,)).fetchone()
    if not row:
        conn.close(); return None
    if row["status"] in ("pending", "entered", "approved"):
        conn.execute("UPDATE access_sessions SET status=?,p12_password='' WHERE id=?", (reason, row["id"]))
        conn.commit()
        db.audit(0, "enroll", "enroll:access-killed", f"id={row['id']} reason={reason}", row["phone_cert_key"])
    conn.close()
    return {"id": row["id"], "status": reason}


def kill_access_by_id(aid, by=""):
    row = get_access_by_id(aid)
    if not row:
        return None
    return kill_access(row["token"], "denied")


def expire_stale():
    """Watcher: kill pages that were not entered/used within their 3-minute life."""
    now = _now()
    conn = db.get_conn()
    rows = conn.execute(
        "SELECT id,token,phone_cert_key,status FROM access_sessions WHERE status IN ('pending','entered','approved') AND expires_at < ?",
        (now,)).fetchall()
    conn.execute("UPDATE access_sessions SET status='killed',p12_password='' WHERE status IN ('pending','entered','approved') AND expires_at < ?", (now,))
    conn.execute("UPDATE bind_sessions SET status='expired',p12_password='' WHERE status IN ('pending','cert_seen') AND expires_at < ?", (now,))
    conn.execute("UPDATE phone_links SET status='expired' WHERE status='active' AND expires_at < ?", (now,))
    conn.commit(); conn.close()
    for r in rows:
        db.audit(0, "enroll", "enroll:access-killed", f"id={r['id']} reason=timeout status={r['status']}", r["phone_cert_key"])
    with _CHALLENGES_LOCK:
        for k in [k for k, v in _CHALLENGES.items() if v[1] < now]:
            _CHALLENGES.pop(k, None)
    return len(rows)


# --- Fast revoke: phone + every cert it issued ---

def revoke_device(device_id, by=""):
    """Revoke trusted phone cert AND all certs issued through its access pages."""
    conn = db.get_conn()
    dev = conn.execute("SELECT * FROM trusted_devices WHERE id=?", (int(device_id),)).fetchone()
    if not dev:
        conn.close(); return None
    dev = dict(dev)
    cert_ids = []
    rows = conn.execute(
        "SELECT DISTINCT cert_id FROM access_sessions WHERE phone_device_id=? AND cert_id IS NOT NULL",
        (dev["id"],)).fetchall()
    cert_ids = [r["cert_id"] for r in rows]
    if dev.get("cert_id"):
        cert_ids.append(dev["cert_id"])
    conn.execute("UPDATE trusted_devices SET status='revoked',revoked_at=?,session_nonce='' WHERE id=?",
                 (_now(), dev["id"]))
    conn.execute("UPDATE phone_links SET status='revoked' WHERE device_id=? AND status='active'", (dev["id"],))
    conn.execute("UPDATE access_sessions SET status='killed',p12_password='' WHERE phone_device_id=? AND status IN ('pending','entered','approved')",
                 (dev["id"],))
    conn.commit(); conn.close()

    revoked = []
    for cid in sorted(set(cert_ids)):
        try:
            row = certs.revoke_cert(cid, reason="trustedDeviceRevoked", issued_by=by)
            revoked.append({"id": row["id"], "serial": row["serial"], "cert_key": row["cert_key"], "status": row["status"]})
        except Exception:
            pass
    db.audit(0, "enroll", "enroll:device-revoked",
             f"device={dev['id']} name={dev['name']} cert_key={dev['cert_key']} revoked_certs={len(revoked)}", by)
    return {
        "device_id": dev["id"], "name": dev["name"],
        "phone_cert_key": dev["cert_key"], "phone_serial": dev["serial"],
        "revoked_certs": revoked,
    }


def state_summary():
    """Console view: admins, bootstrap QR sessions, trusted devices, access pages."""
    return {
        "admins": list_admins(),
        "binds": list_binds(),
        "devices": list_devices(),
        "bind_ttl": BIND_TTL,
        "access_ttl": ACCESS_TTL,
    }
