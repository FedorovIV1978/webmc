import sqlite3
import hashlib
import time
import os

DB_PATH = os.environ.get("MCWEB_DB", "/opt/mc-web/data/mcweb.db")

def get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("""
    CREATE TABLE IF NOT EXISTS servers (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        type TEXT NOT NULL DEFAULT 'ssh', -- ssh | agent
        host TEXT,
        port INTEGER DEFAULT 22,
        username TEXT DEFAULT 'root',
        auth TEXT DEFAULT 'key', -- key | agent
        key_path TEXT,
        agent_id TEXT,
        os_type TEXT DEFAULT 'linux',
        meta TEXT DEFAULT '{}',
        created_at INTEGER
    )""")
    cur.execute("""
    CREATE TABLE IF NOT EXISTS command_history (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        cmd TEXT NOT NULL,
        cmd_hash TEXT NOT NULL UNIQUE,
        count INTEGER DEFAULT 1,
        last_used INTEGER,
        first_used INTEGER,
        last_server TEXT,
        os_type TEXT DEFAULT 'linux',
        is_script INTEGER DEFAULT 0,
        title TEXT DEFAULT ''
    )""")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_cmd_hash ON command_history(cmd_hash)")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_cmd_last ON command_history(last_used DESC)")
    # migrations for command groups/colors
    for col, ddl in [("grp", "TEXT NOT NULL DEFAULT ''"), ("color", "TEXT NOT NULL DEFAULT ''")]:
        try:
            cur.execute(f"ALTER TABLE command_history ADD COLUMN {col} {ddl}")
        except Exception:
            pass
    cur.execute("""
    CREATE TABLE IF NOT EXISTS command_groups (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL UNIQUE,
        color TEXT NOT NULL DEFAULT '#4da3ff',
        created_at INTEGER
    )""")
    cur.execute("""
    CREATE TABLE IF NOT EXISTS scripts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        body TEXT NOT NULL,
        os_type TEXT DEFAULT 'linux',
        tags TEXT DEFAULT '',
        created_at INTEGER,
        updated_at INTEGER
    )""")
    cur.execute("""
    CREATE TABLE IF NOT EXISTS audit (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts INTEGER,
        server_id INTEGER,
        server_name TEXT,
        action TEXT,
        detail TEXT
    )""")
    conn.commit()
    conn.close()

def norm_cmd(cmd: str) -> str:
    # normalize for dedupe: trim, collapse internal whitespace
    return " ".join(cmd.strip().split())

def cmd_hash(cmd: str) -> str:
    return hashlib.sha256(norm_cmd(cmd).encode("utf-8")).hexdigest()

def record_command(cmd: str, server_name: str = "", os_type: str = "linux"):
    cmd = cmd.strip()
    if not cmd:
        return
    # don't store very short/noisy commands optionally, but keep simple
    n = norm_cmd(cmd)
    h = cmd_hash(cmd)
    ts = int(time.time())
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT id, count FROM command_history WHERE cmd_hash=?", (h,))
    row = cur.fetchone()
    if row:
        cur.execute("UPDATE command_history SET count=?, last_used=?, last_server=?, cmd=? WHERE cmd_hash=?",
                    (row["count"] + 1, ts, server_name, n, h))
    else:
        cur.execute("""INSERT INTO command_history (cmd, cmd_hash, count, last_used, first_used, last_server, os_type)
                       VALUES (?,?,?,?,?,?,?)""", (n, h, 1, ts, ts, server_name, os_type))
    conn.commit()
    conn.close()

def search_commands(q: str = "", limit: int = 50, group: str = ""):
    conn = get_conn()
    cur = conn.cursor()
    q = (q or "").strip()
    group = (group or "").strip()
    params = []
    where = []
    if q:
        like = f"%{q}%"
        where.append("cmd LIKE ?")
        params.append(like)
    if group == "__none__":
        where.append("(grp IS NULL OR grp = '')")
    elif group:
        where.append("grp = ?")
        params.append(group)
    where_sql = ("WHERE " + " AND ".join(where)) if where else ""
    order = "ORDER BY "
    if q:
        order += "(cmd LIKE ?) DESC, "
        params2 = params + [f"{q}%"]
    else:
        params2 = params
    order += "last_used DESC, count DESC"
    cur.execute(f"""
        SELECT id, cmd, count, last_used, last_server, os_type, is_script, title, grp, color
        FROM command_history
        {where_sql}
        {order}
        LIMIT ?
    """, tuple(params2 + [limit]))
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows

def list_command_groups():
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("""
        SELECT grp as name,
               COALESCE(MAX(NULLIF(color,'')), '') as color,
               COUNT(*) as cnt,
               MAX(last_used) as last_used
        FROM command_history
        WHERE grp IS NOT NULL AND grp != ''
        GROUP BY grp
        ORDER BY last_used DESC
    """)
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows

def delete_command(cmd_id: int):
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("DELETE FROM command_history WHERE id=?", (cmd_id,))
    conn.commit()
    conn.close()

def update_command_meta(cmd_id: int, grp: str = None, color: str = None):
    conn = get_conn()
    cur = conn.cursor()
    sets = []
    params = []
    if grp is not None:
        sets.append("grp=?")
        params.append((grp or '').strip())
    if color is not None:
        sets.append("color=?")
        params.append((color or '').strip())
    if not sets:
        conn.close(); return
    params.append(cmd_id)
    cur.execute(f"UPDATE command_history SET {', '.join(sets)} WHERE id=?", tuple(params))
    conn.commit()
    conn.close()

def list_servers():
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT * FROM servers ORDER BY id")
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows

def get_server(server_id: int):
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT * FROM servers WHERE id=?", (server_id,))
    row = cur.fetchone()
    conn.close()
    return dict(row) if row else None

def upsert_server(data: dict):
    conn = get_conn()
    cur = conn.cursor()
    ts = int(time.time())
    if data.get("id"):
        cur.execute("""UPDATE servers SET name=?,type=?,host=?,port=?,username=?,auth=?,key_path=?,agent_id=?,os_type=?,meta=?
                       WHERE id=?""",
                    (data.get("name"), data.get("type","ssh"), data.get("host"), data.get("port",22),
                     data.get("username","root"), data.get("auth","key"), data.get("key_path"),
                     data.get("agent_id"), data.get("os_type","linux"), data.get("meta","{}"), data["id"]))
        sid = data["id"]
    else:
        cur.execute("""INSERT INTO servers (name,type,host,port,username,auth,key_path,agent_id,os_type,meta,created_at)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                    (data.get("name"), data.get("type","ssh"), data.get("host"), data.get("port",22),
                     data.get("username","root"), data.get("auth","key"), data.get("key_path"),
                     data.get("agent_id"), data.get("os_type","linux"), data.get("meta","{}"), ts))
        sid = cur.lastrowid
    conn.commit()
    conn.close()
    return sid

def delete_server(server_id: int):
    conn = get_conn()
    conn.execute("DELETE FROM servers WHERE id=?", (server_id,))
    conn.commit()
    conn.close()

def audit(server_id, server_name, action, detail=""):
    conn = get_conn()
    conn.execute("INSERT INTO audit (ts,server_id,server_name,action,detail) VALUES (?,?,?,?,?)",
                 (int(time.time()), server_id, server_name, action, detail))
    conn.commit()
    conn.close()
