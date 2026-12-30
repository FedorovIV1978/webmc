"""Telegram approval bridge state machine for mc-web.

The bot itself lives outside mc-web (e.g. on another host with access to
api.telegram.org). It long-polls /api/telegram/pending over mTLS using a
dedicated certificate, shows the plain-language message with approve/cancel
buttons, and reports callbacks back to /api/telegram/callback.

Security invariants:
  * one bot cert_key <-> one bound chat_id (telegram_bindings);
  * every approval nonce is one-time, short-lived, and bound to that chat_id;
  * nonce claim is a single atomic SQLite UPDATE, so double-click/replay cannot
    execute the apt command twice;
  * the exact plan + command hash shown in the message is what gets applied;
  * no Telegram bot token is stored in mc-web.
"""
import hashlib
import json
import re
import secrets
import time

import db
import remediate

CHAT_ID_RE = re.compile(r"^-?\d{5,20}$")
CERT_KEY_RE = re.compile(r"^[0-9a-f]{16}$")
APPROVAL_TTL = 900  # 15 minutes
MAX_MESSAGE_LEN = 3800


def init_tables():
    conn = db.get_conn()
    cur = conn.cursor()
    cur.execute("""
    CREATE TABLE IF NOT EXISTS telegram_bindings (
        cert_key TEXT PRIMARY KEY,
        chat_id TEXT NOT NULL,
        label TEXT DEFAULT '',
        enabled INTEGER DEFAULT 1,
        created_at INTEGER,
        created_by TEXT DEFAULT ''
    )""")
    cur.execute("""
    CREATE TABLE IF NOT EXISTS telegram_outbox (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        kind TEXT DEFAULT 'approval',
        nonce TEXT UNIQUE,
        cert_key TEXT NOT NULL,
        chat_id TEXT NOT NULL,
        server_id INTEGER DEFAULT 0,
        server_name TEXT DEFAULT '',
        mode TEXT DEFAULT '',
        packages_json TEXT DEFAULT '{}',
        command TEXT DEFAULT '',
        command_hash TEXT DEFAULT '',
        plan_json TEXT DEFAULT '{}',
        message TEXT DEFAULT '',
        status TEXT DEFAULT 'pending',
        created_at INTEGER,
        expires_at INTEGER,
        telegram_message_id TEXT DEFAULT '',
        result_json TEXT DEFAULT '{}'
    )""")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_tg_outbox_chat ON telegram_outbox(chat_id, status)")
    cur.execute("""
    CREATE TABLE IF NOT EXISTS telegram_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts INTEGER,
        cert_key TEXT DEFAULT '',
        chat_id TEXT DEFAULT '',
        nonce TEXT DEFAULT '',
        action TEXT DEFAULT '',
        detail TEXT DEFAULT ''
    )""")
    conn.commit()
    conn.close()


def bind(chat_id, cert_key, label="", created_by=""):
    chat_id = str(chat_id or "").strip()
    cert_key = str(cert_key or "").strip().lower()
    if not CHAT_ID_RE.match(chat_id):
        raise ValueError("некорректный chat_id (ожидаются цифры)")
    if not CERT_KEY_RE.match(cert_key):
        raise ValueError("некорректный cert_key (16 hex-символов)")
    conn = db.get_conn()
    conn.execute("""INSERT INTO telegram_bindings (cert_key,chat_id,label,enabled,created_at,created_by)
                    VALUES (?,?,?,1,?,?)
                    ON CONFLICT(cert_key) DO UPDATE SET
                      chat_id=excluded.chat_id, label=excluded.label,
                      enabled=1, created_at=excluded.created_at, created_by=excluded.created_by""",
                 (cert_key, chat_id, str(label or "")[:120], int(time.time()), created_by))
    conn.commit()
    conn.close()
    event(cert_key, chat_id, "", "bind", f"bound to {chat_id}")
    return {"cert_key": cert_key, "chat_id": chat_id, "label": label}


def get_binding(cert_key):
    conn = db.get_conn()
    row = conn.execute("SELECT * FROM telegram_bindings WHERE cert_key=? AND enabled=1",
                       (str(cert_key or "").lower(),)).fetchone()
    conn.close()
    return dict(row) if row else None


def all_bindings():
    conn = db.get_conn()
    rows = [dict(r) for r in conn.execute("SELECT * FROM telegram_bindings ORDER BY created_at DESC")]
    conn.close()
    return rows


def event(cert_key, chat_id, nonce, action, detail=""):
    conn = db.get_conn()
    conn.execute("INSERT INTO telegram_events (ts,cert_key,chat_id,nonce,action,detail) VALUES (?,?,?,?,?,?)",
                 (int(time.time()), cert_key, chat_id, nonce, action, str(detail)[:1000]))
    conn.commit()
    conn.close()
    db.audit(0, "telegram", action, f"chat_id={chat_id} nonce={nonce[:8]} {detail}".strip(), cert_key)


def plain_risk(server, items, findings, command, rollback_command=""):
    """Deterministic plain-language risk rephrase (model enrichment can plug in later)."""
    protected = [p for p in items if remediate.is_protected(p)]
    kevs = [str(f.get("cve") or "") for f in findings if f.get("kev") and f.get("cve")]
    highs = [str(f.get("cve") or "") for f in findings
             if str(f.get("severity") or "").lower() in ("high", "critical") and f.get("cve")]
    lines = []
    pkgs = "; ".join(f"{p} {items[p].get('installed','?')} → {items[p].get('fixed','?')}"
                     for p in sorted(items)[:8])
    lines.append(f"Обновим пакеты: {pkgs}")
    if kevs:
        lines.append("⚠️ Среди уязвимостей есть известные эксплуатируемые (CISA KEV): " +
                     ", ".join(sorted(set(kevs))[:5]))
    elif highs:
        lines.append(f"Уязвимости высокого уровня: {', '.join(sorted(set(highs))[:5])}")
    if protected:
        lines.append("⚠️ Простыми словами: среди пакетов есть защищённые сервисы (" +
                     ", ".join(protected[:5]) +
                     "). Их перезапуск может на несколько секунд прервать SSH/веб-доступ "
                     "или работу mc-web; перед применением проверим, что команда безопасна, "
                     "и подготовим откат.")
    else:
        lines.append("Простыми словами: это плановое обновление библиотек без перезапуска "
                     "критичных сервисов; риск невысокий, откат подготовлен.")
    lines.append(f"Команда: {command}")
    if rollback_command:
        lines.append(f"Откат: {rollback_command}")
    return "\n".join(lines)


def format_approval(server, items, findings, command, rollback_command, expires_at):
    kev_count = sum(1 for f in findings if f.get("kev"))
    high_count = sum(1 for f in findings if str(f.get("severity") or "").lower() in ("high", "critical"))
    header = (f"🔐 Запрос подтверждения · mc-web\n"
              f"Сервер: {server['name']} (#{server['id']})\n"
              f"Уязвимостей на хосте: {len(findings)}"
              + (f" (KEV: {kev_count}, high/critical: {high_count})" if (kev_count or high_count) else "")
              + f"\nДействует до: {time.strftime('%H:%M:%S', time.localtime(expires_at))}\n")
    body = plain_risk(server, items, findings, command, rollback_command)
    return (header + "\n" + body)[:MAX_MESSAGE_LEN]


def create_approval(server, plan, mode, items, command, findings, cert_key, chat_id,
                    ttl=APPROVAL_TTL, kind="approval"):
    now = int(time.time())
    expires = now + int(ttl)
    nonce = secrets.token_urlsafe(18)
    command_hash = hashlib.sha256(command.encode()).hexdigest()[:16]
    rollback = ""
    # Deterministic rollback command from the target versions (preflight adds current versions).
    rollback = "apt-get install -y --allow-downgrades " + " ".join(
        f"{p}=<прежняя версия>" for p in sorted(items))
    msg = format_approval(server, items, findings, command, rollback, expires)
    snapshot = {
        "server": {"id": server["id"], "name": server["name"], "type": server.get("type")},
        "plan": plan,
        "mode": mode,
        "packages": sorted(items.keys()),
        "command": command,
        "command_hash": command_hash,
    }
    conn = db.get_conn()
    conn.execute("""INSERT INTO telegram_outbox
        (kind,nonce,cert_key,chat_id,server_id,server_name,mode,packages_json,command,
         command_hash,plan_json,message,status,created_at,expires_at)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,'pending',?,?)""",
        (kind, nonce, cert_key, chat_id, server["id"], server["name"], mode,
         json.dumps(items, ensure_ascii=False), command, command_hash,
         json.dumps(snapshot, ensure_ascii=False), msg, now, expires))
    conn.commit()
    conn.close()
    event(cert_key, chat_id, nonce, "notify", f"approval for {server['name']}: {','.join(sorted(items))}")
    return {"ok": True, "nonce": nonce, "chat_id": chat_id, "expires_at": expires,
            "command_hash": command_hash, "message": msg}


def create_info(chat_id, text, cert_key=""):
    now = int(time.time())
    conn = db.get_conn()
    conn.execute("""INSERT INTO telegram_outbox
        (kind,cert_key,chat_id,message,status,created_at,expires_at)
        VALUES ('info',?,?,?,'pending',?,?)""",
        (cert_key, chat_id, str(text)[:MAX_MESSAGE_LEN], now, now + 86400))
    conn.commit()
    conn.close()
    event(cert_key, chat_id, "", "inform", str(text)[:120])
    return {"ok": True, "chat_id": chat_id}


def pending(chat_id, limit=20):
    now = int(time.time())
    conn = db.get_conn()
    rows = conn.execute("""SELECT * FROM telegram_outbox
        WHERE chat_id=? AND status IN ('pending','delivered') AND expires_at>?
        ORDER BY id ASC LIMIT ?""", (chat_id, now, limit)).fetchall()
    # expire stale pending rows
    conn.execute("""UPDATE telegram_outbox SET status='expired'
        WHERE chat_id=? AND status IN ('pending','delivered') AND expires_at<=?""", (chat_id, now))
    conn.commit()
    conn.close()
    out = []
    for r in rows:
        d = dict(r)
        keyboard = []
        if d["kind"] == "approval" and d["nonce"]:
            keyboard = [[
                {"text": "✅ Подтвердить", "callback_data": "a:" + d["nonce"]},
                {"text": "❌ Отмена", "callback_data": "c:" + d["nonce"]},
            ]]
        out.append({
            "id": d["id"], "kind": d["kind"], "nonce": d["nonce"] or "",
            "message": d["message"], "keyboard": keyboard,
            "chat_id": d["chat_id"], "server_name": d["server_name"],
            "telegram_message_id": d["telegram_message_id"],
            "expires_at": d["expires_at"], "created_at": d["created_at"],
        })
    return out


def ack(chat_id, nonce, message_id="", item_id=0):
    conn = db.get_conn()
    # info messages are one-shot; approvals stay 'delivered' until callback/expiry
    if nonce:
        conn.execute("""UPDATE telegram_outbox
            SET status='delivered', telegram_message_id=COALESCE(NULLIF(?,''),telegram_message_id)
            WHERE chat_id=? AND nonce=?""",
            (str(message_id or ""), chat_id, nonce))
    elif item_id:
        conn.execute("""UPDATE telegram_outbox
            SET status='sent', telegram_message_id=COALESCE(NULLIF(?,''),telegram_message_id)
            WHERE chat_id=? AND id=? AND kind='info'""",
            (str(message_id or ""), chat_id, int(item_id)))
    else:
        conn.execute("""UPDATE telegram_outbox
            SET status='sent', telegram_message_id=COALESCE(NULLIF(?,''),telegram_message_id)
            WHERE chat_id=? AND kind='info' AND status='pending'""",
            (str(message_id or ""), chat_id))
    conn.commit()
    conn.close()
    return {"ok": True}


def claim_nonce(nonce, chat_id):
    """Atomically consume a single-use nonce bound to chat_id."""
    conn = db.get_conn()
    cur = conn.execute("""UPDATE telegram_outbox SET status='claiming'
        WHERE nonce=? AND chat_id=? AND kind='approval'
          AND status IN ('pending','delivered') AND expires_at>?""",
        (nonce, chat_id, int(time.time())))
    ok = cur.rowcount == 1
    row = None
    if ok:
        row = dict(conn.execute("SELECT * FROM telegram_outbox WHERE nonce=?", (nonce,)).fetchone())
    conn.commit()
    conn.close()
    return row if ok else None


def finish_approval(nonce, status, result):
    conn = db.get_conn()
    conn.execute("UPDATE telegram_outbox SET status=?, result_json=? WHERE nonce=?",
                 (status, json.dumps(result, ensure_ascii=False)[:8000], nonce))
    conn.commit()
    conn.close()


def status():
    conn = db.get_conn()
    counts = {}
    for r in conn.execute("SELECT status, COUNT(*) AS n FROM telegram_outbox GROUP BY status"):
        counts[r["status"]] = r["n"]
    events = [dict(r) for r in conn.execute(
        "SELECT * FROM telegram_events ORDER BY id DESC LIMIT 20")]
    conn.close()
    return {"bindings": all_bindings(), "counts": counts, "events": events}
