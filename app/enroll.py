"""Enrollment (Day 3): phone issues one-time code, PC claims it at /e, phone approves.

No QR required. Public endpoints are narrowly scoped; password is shown only to the
authenticated approver (phone) and never to the claiming PC.
"""
import os
import time
import json
import secrets
import hashlib
import threading

import db
import certs

# 10 minutes default; short-lived by design.
ENROLL_TTL = max(120, min(int(os.environ.get("MCWEB_ENROLL_TTL", "600")), 1800))
CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"  # no 0/O/1/I/L
_LOCK = threading.Lock()


def init_tables():
    conn = db.get_conn()
    conn.execute("""
    CREATE TABLE IF NOT EXISTS enrollments (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        code_hash TEXT NOT NULL,
        token TEXT NOT NULL UNIQUE,
        status TEXT NOT NULL DEFAULT 'pending', -- pending|approved|denied|expired|consumed
        cert_name TEXT NOT NULL DEFAULT '',
        cert_kind TEXT NOT NULL DEFAULT 'trusted',
        ttl_seconds INTEGER NOT NULL DEFAULT 7776000,
        requested_by TEXT NOT NULL DEFAULT '',
        approved_by TEXT NOT NULL DEFAULT '',
        cert_id INTEGER,
        p12_path TEXT NOT NULL DEFAULT '',
        p12_password TEXT NOT NULL DEFAULT '',
        pc_ip TEXT NOT NULL DEFAULT '',
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        approved_at INTEGER,
        consumed_at INTEGER
    )""")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_enroll_token ON enrollments(token)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_enroll_status ON enrollments(status)")
    conn.commit()
    conn.close()


def _now():
    return int(time.time())


def _hash_code(code):
    norm = "".join(ch for ch in (code or "").upper() if ch.isalnum())
    return hashlib.sha256(("mcweb-enroll:" + norm).encode("utf-8")).hexdigest()


def _gen_code(groups=4, group_len=4):
    raw = "".join(secrets.choice(CODE_ALPHABET) for _ in range(groups * group_len))
    return "-".join(raw[i:i + group_len] for i in range(0, len(raw), group_len))


def _row_to_dict(row):
    if not row:
        return None
    d = dict(row)
    # never expose sensitive fields by default
    d.pop("code_hash", None)
    d.pop("p12_password", None)
    d.pop("p12_path", None)
    return d


def _expire_stale(conn):
    now = _now()
    conn.execute(
        "UPDATE enrollments SET status='expired' WHERE status IN ('pending','approved') AND expires_at < ?",
        (now,))


def create_enrollment(cert_name, cert_kind, ttl_seconds, requested_by=""):
    kind = cert_kind if cert_kind in ("trusted", "guest", "rescue") else "trusted"
    ttl_seconds = int(ttl_seconds)
    if kind == "guest":
        ttl_seconds = max(60, min(ttl_seconds, 24 * 3600))
    elif kind == "trusted":
        ttl_seconds = max(3600, min(ttl_seconds, 180 * 24 * 3600))
    else:
        ttl_seconds = max(24 * 3600, min(ttl_seconds, 366 * 24 * 3600))
    name = "".join(c for c in (cert_name or "device") if c.isalnum() or c in "-_")[:48] or "device"

    with _LOCK:
        conn = db.get_conn()
        _expire_stale(conn)
        # generate unique code hash
        for _ in range(20):
            code = _gen_code()
            code_hash = _hash_code(code)
            exists = conn.execute(
                "SELECT 1 FROM enrollments WHERE code_hash=? AND status IN ('pending','approved') AND expires_at >= ?",
                (code_hash, _now())).fetchone()
            if not exists:
                break
        else:
            conn.close()
            raise RuntimeError("не удалось сгенерировать уникальный код")

        token = secrets.token_urlsafe(24)
        now = _now()
        expires_at = now + ENROLL_TTL
        cur = conn.execute("""
            INSERT INTO enrollments
            (code_hash, token, status, cert_name, cert_kind, ttl_seconds, requested_by, created_at, expires_at)
            VALUES (?, ?, 'pending', ?, ?, ?, ?, ?, ?)
        """, (code_hash, token, name, kind, ttl_seconds, requested_by or "", now, expires_at))
        eid = cur.lastrowid
        conn.commit()
        conn.close()

    db.audit(0, "ca", "enroll:created", f"{name} kind={kind} ttl={ttl_seconds}s id={eid}", requested_by or "")
    return {
        "id": eid,
        "code": code,
        "token": token,
        "status": "pending",
        "cert_name": name,
        "cert_kind": kind,
        "ttl_seconds": ttl_seconds,
        "expires_at": expires_at,
        "enroll_url": "/e",
    }


def claim_code(code, pc_ip=""):
    code_hash = _hash_code(code)
    now = _now()
    with _LOCK:
        conn = db.get_conn()
        _expire_stale(conn)
        row = conn.execute(
            """SELECT * FROM enrollments
               WHERE code_hash=? AND status='pending' AND expires_at >= ?
               ORDER BY id DESC LIMIT 1""",
            (code_hash, now)).fetchone()
        if not row:
            conn.close()
            return None
        conn.execute("UPDATE enrollments SET pc_ip=? WHERE id=?", (pc_ip or "", row["id"]))
        conn.commit()
        row = conn.execute("SELECT * FROM enrollments WHERE id=?", (row["id"],)).fetchone()
        conn.close()
    d = _row_to_dict(row)
    # give PC only token + non-sensitive status
    return {
        "ok": True,
        "token": d["token"],
        "status": d["status"],
        "cert_name": d["cert_name"],
        "cert_kind": d["cert_kind"],
        "expires_at": d["expires_at"],
    }


def get_by_token(token):
    conn = db.get_conn()
    _expire_stale(conn)
    row = conn.execute("SELECT * FROM enrollments WHERE token=?", (token or "",)).fetchone()
    conn.commit()
    conn.close()
    return dict(row) if row else None


def public_status(token):
    row = get_by_token(token)
    if not row:
        return None
    status = row["status"]
    if status == "approving":
        status = "pending"
    return {
        "status": status,
        "cert_name": row["cert_name"],
        "cert_kind": row["cert_kind"],
        "expires_at": row["expires_at"],
        "approved": status == "approved",
        "consumed": status == "consumed",
    }


def list_enrollments(limit=50):
    conn = db.get_conn()
    _expire_stale(conn)
    rows = conn.execute(
        "SELECT id,status,cert_name,cert_kind,ttl_seconds,requested_by,approved_by,cert_id,pc_ip,created_at,expires_at,approved_at,consumed_at FROM enrollments ORDER BY id DESC LIMIT ?",
        (int(limit),)).fetchall()
    conn.commit()
    conn.close()
    return [dict(r) for r in rows]


def deny(token_or_id, by=""):
    conn = db.get_conn()
    row = conn.execute("SELECT * FROM enrollments WHERE token=? OR id=?", (str(token_or_id), int(token_or_id) if str(token_or_id).isdigit() else -1)).fetchone()
    if not row:
        conn.close()
        return None
    conn.execute("UPDATE enrollments SET status='denied' WHERE id=? AND status='pending'", (row["id"],))
    conn.commit()
    row = conn.execute("SELECT * FROM enrollments WHERE id=?", (row["id"],)).fetchone()
    conn.close()
    db.audit(0, "ca", "enroll:denied", f"id={row['id']} name={row['cert_name']}", by or "")
    return _row_to_dict(row)


def approve(token_or_id, by=""):
    with _LOCK:
        conn = db.get_conn()
        _expire_stale(conn)
        row = conn.execute(
            "SELECT * FROM enrollments WHERE token=? OR id=?",
            (str(token_or_id), int(token_or_id) if str(token_or_id).isdigit() else -1)).fetchone()
        if not row:
            conn.close()
            raise KeyError("enrollment not found")
        row = dict(row)
        if row["status"] != "pending":
            conn.close()
            raise RuntimeError(f"cannot approve status={row['status']}")
        if row["expires_at"] < _now():
            conn.execute("UPDATE enrollments SET status='expired' WHERE id=?", (row["id"],))
            conn.commit(); conn.close()
            raise RuntimeError("code expired")
        # reserve the slot to prevent double-approval race before issuing cert
        conn.execute("UPDATE enrollments SET status='approving' WHERE id=? AND status='pending'", (row["id"],))
        conn.commit()
        conn.close()

    # issue cert outside DB transaction/connection to avoid SQLite lock contention
    try:
        cert = certs.issue_cert(
            name=row["cert_name"],
            kind=row["cert_kind"],
            ttl_seconds=row["ttl_seconds"],
            issued_by=by or "",
        )
    except Exception:
        conn = db.get_conn()
        conn.execute("UPDATE enrollments SET status='pending' WHERE id=? AND status='approving'", (row["id"],))
        conn.commit(); conn.close()
        raise

    conn = db.get_conn()
    conn.execute("""
        UPDATE enrollments
        SET status='approved', approved_by=?, approved_at=?, cert_id=?, p12_path=?, p12_password=?
        WHERE id=? AND status='approving'
    """, (by or "", _now(), cert["id"], cert.get("p12_path", ""), cert.get("p12_password", ""), row["id"]))
    conn.commit()
    row2 = conn.execute("SELECT * FROM enrollments WHERE id=?", (row["id"],)).fetchone()
    conn.close()

    db.audit(0, "ca", "enroll:approved", f"id={row['id']} name={row['cert_name']} cert_id={cert['id']}", by or "")
    d = _row_to_dict(row2)
    d["p12_password"] = cert.get("p12_password", "")  # shown only to approver (phone)
    d["cert_id"] = cert.get("id")
    d["cert_serial"] = cert.get("serial")
    d["cert_key"] = cert.get("cert_key")
    d["not_after"] = cert.get("not_after")
    return d


def consume_download(token):
    """One-time p12 download for claiming PC. Password is NOT returned."""
    with _LOCK:
        conn = db.get_conn()
        _expire_stale(conn)
        row = conn.execute("SELECT * FROM enrollments WHERE token=?", (token or "",)).fetchone()
        if not row:
            conn.close()
            return None, "not found"
        row = dict(row)
        if row["status"] != "approved":
            conn.close()
            return None, f"status={row['status']}"
        if row["expires_at"] < _now():
            conn.execute("UPDATE enrollments SET status='expired' WHERE id=?", (row["id"],))
            conn.commit(); conn.close()
            return None, "expired"
        p12_path = row.get("p12_path") or ""
        cert_name = row.get("cert_name") or "cert"
        if not p12_path or not os.path.exists(p12_path):
            conn.close()
            return None, "p12 file not found"
        # one-time download; drop password from DB after handoff (phone already saw it)
        conn.execute("UPDATE enrollments SET status='consumed', consumed_at=?, p12_password='' WHERE id=?",
                     (_now(), row["id"]))
        conn.commit()
        conn.close()
    db.audit(0, "ca", "enroll:consumed", f"id={row['id']} name={cert_name}", "")
    return {"p12_path": p12_path, "cert_name": cert_name}, None
