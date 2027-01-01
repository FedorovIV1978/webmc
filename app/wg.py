"""WireGuard client management for mc-web (wg0 peers + one-time client configs)."""
import os
import re
import stat
import time
import threading
import subprocess
import ipaddress

import db

IFACE = os.environ.get("MCWEB_WG_IFACE", "wg0")
CONF = os.environ.get("MCWEB_WG_CONF", "/etc/wireguard/wg0.conf")
ENDPOINT = os.environ.get("MCWEB_WG_ENDPOINT", "")
SUBNET = os.environ.get("MCWEB_WG_SUBNET", "10.99.0.0/24")
CLIENT_ALLOWED = os.environ.get("MCWEB_WG_CLIENT_ALLOWED_IPS", "10.99.0.0/24")
_lock = threading.RLock()

_PUB_RE = re.compile(r"^[A-Za-z0-9+/]{43}=$")
_IP_RE = re.compile(r"^\s*AllowedIPs\s*=\s*([0-9.]+)/32", re.M)


def init_tables():
    conn = db.get_conn()
    conn.execute("""
    CREATE TABLE IF NOT EXISTS wg_clients (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL DEFAULT '',
        pubkey TEXT NOT NULL UNIQUE,
        ip TEXT NOT NULL DEFAULT '',
        note TEXT NOT NULL DEFAULT '',
        cert_key TEXT NOT NULL DEFAULT '',
        created_at INTEGER,
        revoked_at INTEGER,
        revoked_cert_key TEXT NOT NULL DEFAULT '',
        server_id INTEGER
    )""")
    conn.execute("""
    CREATE TABLE IF NOT EXISTS wg_settings (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL DEFAULT ''
    )""")
    conn.commit()
    conn.close()


def get_setting(key, default=""):
    conn = db.get_conn()
    row = conn.execute("SELECT value FROM wg_settings WHERE key=?", (key,)).fetchone()
    conn.close()
    return row["value"] if row and row["value"] else default


def save_settings(values):
    conn = db.get_conn()
    for k, v in values.items():
        conn.execute("INSERT INTO wg_settings (key,value) VALUES (?,?) "
                     "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (k, str(v or "")))
    conn.commit()
    conn.close()
    return get_all_settings()


def get_all_settings():
    return {
        "endpoint": get_setting("endpoint", ENDPOINT),
        "client_allowed_ips": get_setting("client_allowed_ips", CLIENT_ALLOWED),
        "server_public_key": get_setting("server_public_key", ""),
    }


def _wg(*args, stdin=None):
    return subprocess.run(["wg", *args], input=stdin, capture_output=True,
                          text=True, timeout=20, check=True).stdout.strip()


def _read_conf():
    """Return (header_text, [(pubkey, raw_block), ...]) from wg0.conf."""
    with open(CONF, "r", encoding="utf-8") as f:
        text = f.read()
    parts = re.split(r"(?=^\[Peer\])", text, flags=re.M)
    header = parts[0] if parts else ""
    blocks = []
    for part in parts[1:]:
        m = re.search(r"^\s*PublicKey\s*=\s*(\S+)", part, re.M)
        if m:
            blocks.append((m.group(1), part))
    return header, blocks


def _write_conf(header, blocks):
    tmp = CONF + ".mcweb.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(header.rstrip() + "\n\n")
        for _, block in blocks:
            f.write(block.rstrip() + "\n\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, CONF)


def _used_ips(blocks):
    used = set()
    for pub, block in blocks:
        m = _IP_RE.search(block)
        if m:
            used.add(m.group(1))
    conn = db.get_conn()
    for row in conn.execute("SELECT ip FROM wg_clients WHERE revoked_at IS NULL OR revoked_at=0"):
        if row["ip"]:
            used.add(row["ip"])
    conn.close()
    try:
        dump = _wg("show", IFACE, "dump").splitlines()
    except Exception:
        dump = []
    for line in dump[1:]:
        cols = line.split("\t")
        if len(cols) >= 4:
            for part in cols[3].split(","):
                ip = part.strip().split("/")[0]
                if ip.count(".") == 3:
                    used.add(ip)
    return used


def _next_ip(blocks):
    net = ipaddress.ip_network(SUBNET, strict=False)
    used = _used_ips(blocks)
    for addr in net.hosts():
        s = str(addr)
        # reserve .1 for the server interface
        if s.endswith(".1"):
            continue
        if s not in used:
            return s
    raise RuntimeError("нет свободных IP в подсети " + SUBNET)


def _server_pubkey():
    lines = _wg("show", IFACE, "dump").splitlines()
    if lines and len(lines[0].split("\t")) >= 2:
        return lines[0].split("\t")[1]
    m = re.search(r"^\s*PublicKey\s*=\s*(\S+)", open(CONF).read(), re.M)
    return m.group(1) if m else ""


def _live_peers():
    out = {}
    try:
        lines = _wg("show", IFACE, "dump").splitlines()
    except Exception:
        return out
    for line in lines[1:]:
        c = line.split("\t")
        if len(c) < 8:
            continue
        hs = int(c[4]) if c[4].isdigit() else 0
        out[c[0]] = {
            "endpoint": c[2], "allowed_ips": c[3],
            "last_handshake": hs, "rx": int(c[5] or 0), "tx": int(c[6] or 0),
            "keepalive": c[7],
        }
    return out


def import_existing():
    """Adopt peers already present in wg0.conf so they are visible/manageable."""
    init_tables()
    try:
        _, blocks = _read_conf()
    except (OSError, subprocess.SubprocessError):
        return 0
    conn = db.get_conn()
    n = 0
    for pub, block in blocks:
        if not _PUB_RE.match(pub):
            continue
        m = _IP_RE.search(block)
        ip = m.group(1) if m else ""
        row = conn.execute("SELECT id FROM wg_clients WHERE pubkey=?", (pub,)).fetchone()
        if not row:
            conn.execute("INSERT INTO wg_clients (name, pubkey, ip, note, cert_key, created_at, revoked_at) "
                         "VALUES (?,?,?,?,?,?,0)",
                         (f"импортирован {ip}" if ip else "импортирован", pub, ip,
                          "imported from " + CONF, "", int(time.time())))
            n += 1
    conn.commit()
    conn.close()
    return n


def status():
    live = _live_peers()
    conn = db.get_conn()
    rows = [dict(r) for r in conn.execute("SELECT * FROM wg_clients ORDER BY id DESC")]
    conn.close()
    active_pubs = set(live.keys())
    clients = []
    for r in rows:
        pub = r["pubkey"]
        st = live.get(pub, {})
        clients.append({
            "id": r["id"], "name": r["name"], "pubkey": pub, "ip": r["ip"] or st.get("allowed_ips", ""),
            "note": r.get("note") or "", "cert_key": r.get("cert_key") or "",
            "created_at": r["created_at"], "revoked_at": r["revoked_at"],
            "revoked_cert_key": r.get("revoked_cert_key") or "", "server_id": r.get("server_id"),
            "active": pub in active_pubs and not r["revoked_at"],
            "endpoint": st.get("endpoint", ""), "last_handshake": st.get("last_handshake", 0),
            "rx": st.get("rx", 0), "tx": st.get("tx", 0),
        })
    # peers present in wg0 but missing from DB (safety net)
    known = {c["pubkey"] for c in clients}
    for pub, st in live.items():
        if pub not in known:
            clients.append({
                "id": 0, "name": "внешний пир", "pubkey": pub, "ip": st.get("allowed_ips", ""),
                "note": "не в базе mc-web", "cert_key": "", "created_at": 0, "revoked_at": 0,
                "revoked_cert_key": "", "server_id": None, "active": True,
                "endpoint": st.get("endpoint", ""), "last_handshake": st.get("last_handshake", 0),
                "rx": st.get("rx", 0), "tx": st.get("tx", 0),
            })
    settings = get_all_settings()
    return {
        "interface": IFACE, "public_key": settings["server_public_key"] or _server_pubkey(),
        "live_public_key": _server_pubkey(),
        "endpoint": settings["endpoint"], "settings": settings,
        "subnet": SUBNET, "client_allowed_ips": settings["client_allowed_ips"],
        "address": f"{next(ipaddress.ip_network(SUBNET, strict=False).hosts())}/{ipaddress.ip_network(SUBNET, strict=False).prefixlen}",
        "listen_port": int(settings["endpoint"].rsplit(":", 1)[-1]) if ":" in settings["endpoint"] else 51820,
        "active_count": sum(1 for c in clients if c["active"]),
        "clients": clients,
    }


def add_client(name, note="", cert_key="", allowed_ips=None, endpoint=None):
    ep = (endpoint or get_setting("endpoint", ENDPOINT)).strip()
    if not ep:
        raise RuntimeError("Endpoint WG не задан: укажите его в настройках или в MCWEB_WG_ENDPOINT")
    with _lock:
        header, blocks = _read_conf()
        ip = _next_ip(blocks)
        priv = _wg("genkey")
        pub = _wg("pubkey", stdin=priv)
        if not _PUB_RE.match(pub):
            raise RuntimeError("wg pubkey вернул некорректный ключ")
        # live first, then persist to config file
        _wg("set", IFACE, "peer", pub, "allowed-ips", ip + "/32")
        block = f"[Peer]\nPublicKey = {pub}\nAllowedIPs = {ip}/32\n"
        _write_conf(header, blocks + [(pub, block)])
        conn = db.get_conn()
        cur = conn.execute(
            "INSERT INTO wg_clients (name, pubkey, ip, note, cert_key, created_at, revoked_at) "
            "VALUES (?,?,?,?,?,?,0)", (name or ip, pub, ip, note or "", cert_key or "", int(time.time())))
        cid = cur.lastrowid
        conn.commit()
        conn.close()
        client_conf = (
            "[Interface]\n"
            f"PrivateKey = {priv}\n"
            f"Address = {ip}/32\n\n"
            "[Peer]\n"
            f"PublicKey = {get_setting('server_public_key') or _server_pubkey()}\n"
            f"Endpoint = {ep}\n"
            f"AllowedIPs = {allowed_ips or get_setting('client_allowed_ips', CLIENT_ALLOWED)}\n"
            "PersistentKeepalive = 25\n"
        )
        return {"id": cid, "name": name or ip, "pubkey": pub, "ip": ip,
                "config": client_conf, "endpoint": ep}


def revoke_client(client_id=0, pubkey="", cert_key=""):
    with _lock:
        conn = db.get_conn()
        if client_id:
            row = conn.execute("SELECT * FROM wg_clients WHERE id=?", (int(client_id),)).fetchone()
        else:
            row = conn.execute("SELECT * FROM wg_clients WHERE pubkey=?", (pubkey,)).fetchone()
        if not row:
            conn.close()
            raise KeyError("клиент не найден")
        pub = row["pubkey"]
        header, blocks = _read_conf()
        _wg("set", IFACE, "peer", pub, "remove")
        _write_conf(header, [(p, b) for p, b in blocks if p != pub])
        conn.execute("UPDATE wg_clients SET revoked_at=?, revoked_cert_key=? WHERE id=?",
                     (int(time.time()), cert_key or "", row["id"]))
        conn.commit()
        conn.close()
        return {"ok": True, "id": row["id"], "pubkey": pub, "ip": row["ip"]}


def set_server_id(client_id, server_id):
    conn = db.get_conn()
    conn.execute("UPDATE wg_clients SET server_id=? WHERE id=?", (int(server_id), int(client_id)))
    conn.commit()
    conn.close()
