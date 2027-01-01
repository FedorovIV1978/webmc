import sqlite3
import hashlib
import json
import time
import os

DB_PATH = os.environ.get("MCWEB_DB", "/opt/mc-web/data/mcweb.db")

def get_conn():
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=30000")
    return conn

def init_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("PRAGMA journal_mode=WAL")
    cur.execute("PRAGMA synchronous=NORMAL")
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
        detail TEXT,
        cert_key TEXT DEFAULT ''
    )""")
    try:
        cur.execute("ALTER TABLE audit ADD COLUMN cert_key TEXT DEFAULT ''")
    except Exception:
        pass
    # --- per-certificate UI session state (layout + idle policy) ---
    cur.execute("""
    CREATE TABLE IF NOT EXISTS ui_sessions (
        cert_key TEXT NOT NULL,
        profile TEXT NOT NULL DEFAULT 'default',
        layout_json TEXT NOT NULL DEFAULT '{}',
        idle_timeout INTEGER NOT NULL DEFAULT 600,
        updated_at INTEGER,
        last_seen INTEGER,
        PRIMARY KEY (cert_key, profile)
    )""")
    # --- security audit (stage 1: read-only collectors + fingerprints) ---
    cur.execute("""
    CREATE TABLE IF NOT EXISTS audit_baselines (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        server_id INTEGER NOT NULL,
        section TEXT NOT NULL,
        fingerprint TEXT NOT NULL,
        content TEXT NOT NULL DEFAULT '',
        updated_at INTEGER,
        run_id INTEGER,
        UNIQUE(server_id, section)
    )""")
    cur.execute("""
    CREATE TABLE IF NOT EXISTS audit_runs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts INTEGER,
        server_id INTEGER,
        server_name TEXT,
        ok INTEGER DEFAULT 1,
        elapsed_ms INTEGER DEFAULT 0,
        summary_json TEXT DEFAULT '{}',
        sections_json TEXT DEFAULT '',
        error TEXT DEFAULT ''
    )""")
    try:
        cur.execute("ALTER TABLE audit_runs ADD COLUMN sections_json TEXT DEFAULT ''")
    except Exception:
        pass
    cur.execute("""
    CREATE TABLE IF NOT EXISTS audit_findings (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        run_id INTEGER,
        server_id INTEGER,
        ts INTEGER,
        severity TEXT,
        category TEXT,
        title TEXT,
        detail TEXT DEFAULT '',
        evidence TEXT DEFAULT '',
        recommendation TEXT DEFAULT '',
        auto_fix_allowed INTEGER DEFAULT 0,
        status TEXT DEFAULT 'open'
    )""")
    for col, decl in [
        ("cve", "TEXT DEFAULT ''"), ("cvss", "REAL"), ("epss", "REAL"),
        ("percentile", "REAL"), ("kev", "INTEGER DEFAULT 0"),
        ("source", "TEXT DEFAULT ''"), ("priority", "INTEGER DEFAULT 0"),
    ]:
        try:
            cur.execute("ALTER TABLE audit_findings ADD COLUMN " + col + " " + decl)
        except Exception:
            pass
    # --- vulnerability feeds cache (NVD, Debian, Ubuntu, OSV/GHSA, EPSS, CISA KEV) ---
    cur.execute("""
    CREATE TABLE IF NOT EXISTS feed_cache (
        name TEXT PRIMARY KEY,
        url TEXT DEFAULT '',
        fetched_at INTEGER,
        size INTEGER DEFAULT 0,
        status TEXT DEFAULT '',
        error TEXT DEFAULT ''
    )""")
    cur.execute("""
    CREATE TABLE IF NOT EXISTS feed_cves (
        cve TEXT PRIMARY KEY,
        cvss REAL,
        severity TEXT DEFAULT '',
        epss REAL,
        percentile REAL,
        kev INTEGER DEFAULT 0,
        kev_due TEXT DEFAULT '',
        kev_ransomware INTEGER DEFAULT 0,
        description TEXT DEFAULT '',
        published TEXT DEFAULT '',
        updated_at INTEGER
    )""")
    cur.execute("""
    CREATE TABLE IF NOT EXISTS feed_distro (
        cve TEXT NOT NULL,
        distro TEXT NOT NULL,
        pkg TEXT NOT NULL,
        fixed_version TEXT NOT NULL DEFAULT '',
        status TEXT DEFAULT '',
        urgency TEXT DEFAULT '',
        usn TEXT DEFAULT '',
        suite TEXT DEFAULT '',
        updated_at INTEGER,
        PRIMARY KEY (cve, distro, pkg, fixed_version, suite)
    )""")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_feed_distro_pkg ON feed_distro(distro, pkg)")
    cur.execute("""
    CREATE TABLE IF NOT EXISTS feed_epss (
        cve TEXT PRIMARY KEY,
        epss REAL,
        percentile REAL
    )""")
    cur.execute("""
    CREATE TABLE IF NOT EXISTS feed_osv (
        vuln_id TEXT PRIMARY KEY,
        json TEXT NOT NULL,
        updated_at INTEGER
    )""")
    cur.execute("""
    CREATE TABLE IF NOT EXISTS feed_watched (
        pkg TEXT PRIMARY KEY,
        updated_at INTEGER
    )""")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_audit_runs_server ON audit_runs(server_id, ts DESC)")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_audit_findings_run ON audit_findings(run_id)")
    # --- resumable copy jobs (visible progress, speed, ETA, retry) ---
    cur.execute("""
    CREATE TABLE IF NOT EXISTS copy_jobs (
        id TEXT PRIMARY KEY,
        status TEXT NOT NULL DEFAULT 'queued',
        src_server_id INTEGER NOT NULL,
        dst_server_id INTEGER NOT NULL,
        src_server_name TEXT DEFAULT '',
        dst_server_name TEXT DEFAULT '',
        src_path TEXT DEFAULT '',
        dst_path TEXT DEFAULT '',
        src_paths_json TEXT DEFAULT '[]',
        cert_key TEXT DEFAULT '',
        bytes_total INTEGER DEFAULT 0,
        bytes_done INTEGER DEFAULT 0,
        speed_bps REAL DEFAULT 0,
        eta_sec INTEGER DEFAULT 0,
        phase TEXT DEFAULT '',
        mode TEXT DEFAULT '',
        progress TEXT DEFAULT '',
        error TEXT DEFAULT '',
        result_json TEXT DEFAULT '',
        attempts INTEGER DEFAULT 0,
        created_at INTEGER,
        started_at INTEGER,
        updated_at INTEGER,
        finished_at INTEGER
    )""")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_copy_jobs_created ON copy_jobs(created_at DESC)")
    conn.commit()
    conn.close()


COPY_JOB_FIELDS = (
    "id", "status", "src_server_id", "dst_server_id", "src_server_name",
    "dst_server_name", "src_path", "dst_path", "src_paths_json", "cert_key",
    "bytes_total", "bytes_done", "speed_bps", "eta_sec", "phase", "mode",
    "progress", "error", "result_json", "attempts", "created_at", "started_at",
    "updated_at", "finished_at",
)


def _copy_row_to_job(row):
    if not row:
        return None
    job = dict(row)
    try:
        job["src_paths"] = json.loads(job.pop("src_paths_json") or "[]")
    except Exception:
        job["src_paths"] = []
    try:
        job["result"] = json.loads(job.pop("result_json") or "null")
    except Exception:
        job["result"] = None
    return job


def save_copy_job(job):
    conn = get_conn()
    data = dict(job)
    data["src_paths_json"] = json.dumps(data.pop("src_paths", []) or [])
    result = data.pop("result", None)
    data["result_json"] = json.dumps(result) if result is not None else ""
    data["updated_at"] = int(time.time())
    cols = [c for c in COPY_JOB_FIELDS if c in data]
    vals = [data[c] for c in cols]
    sets = ", ".join(c + "=excluded." + c for c in cols if c not in ("id",))
    conn.execute("INSERT INTO copy_jobs (" + ",".join(cols) + ") VALUES (" +
                 ",".join("?" for _ in cols) + ") ON CONFLICT(id) DO UPDATE SET " + sets,
                 vals)
    conn.commit()
    conn.close()


def get_copy_job(job_id):
    conn = get_conn()
    row = conn.execute("SELECT * FROM copy_jobs WHERE id=?", (job_id,)).fetchone()
    conn.close()
    return _copy_row_to_job(row)


def list_copy_jobs(limit=40):
    conn = get_conn()
    rows = conn.execute("SELECT * FROM copy_jobs ORDER BY created_at DESC LIMIT ?", (int(limit),)).fetchall()
    conn.close()
    return [_copy_row_to_job(r) for r in rows]


def delete_copy_job(job_id):
    conn = get_conn()
    conn.execute("DELETE FROM copy_jobs WHERE id=?", (job_id,))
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

def audit(server_id, server_name, action, detail="", cert_key=""):
    conn = get_conn()
    conn.execute("INSERT INTO audit (ts,server_id,server_name,action,detail,cert_key) VALUES (?,?,?,?,?,?)",
                 (int(time.time()), server_id, server_name, action, detail, cert_key or ""))
    conn.commit()
    conn.close()


# --- UI session helpers ---

def get_ui_session(cert_key, profile="default"):
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT * FROM ui_sessions WHERE cert_key=? AND profile=?", (cert_key, profile))
    row = cur.fetchone()
    conn.close()
    return dict(row) if row else None


def save_ui_session(cert_key, profile, layout_json, idle_timeout=600, touch=True):
    conn = get_conn()
    now = int(time.time())
    conn.execute("""INSERT INTO ui_sessions (cert_key, profile, layout_json, idle_timeout, updated_at, last_seen)
                    VALUES (?,?,?,?,?,?)
                    ON CONFLICT(cert_key, profile) DO UPDATE SET
                      layout_json=excluded.layout_json, idle_timeout=excluded.idle_timeout,
                      updated_at=excluded.updated_at,
                      last_seen=CASE WHEN excluded.last_seen > ui_sessions.last_seen
                                     THEN excluded.last_seen ELSE ui_sessions.last_seen END""",
                 (cert_key, profile, layout_json, int(idle_timeout), now, now if touch else 0))
    conn.commit()
    conn.close()


def list_ui_sessions():
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT cert_key, profile, idle_timeout, updated_at, last_seen, length(layout_json) AS layout_size "
                "FROM ui_sessions ORDER BY last_seen DESC LIMIT 50")
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows


# --- security audit helpers ---

def get_baselines(server_id):
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT * FROM audit_baselines WHERE server_id=? ORDER BY section", (server_id,))
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows


def save_baseline(server_id, section, fingerprint, content, run_id):
    conn = get_conn()
    conn.execute("""INSERT INTO audit_baselines (server_id, section, fingerprint, content, updated_at, run_id)
                    VALUES (?,?,?,?,?,?)
                    ON CONFLICT(server_id, section) DO UPDATE SET
                      fingerprint=excluded.fingerprint, content=excluded.content,
                      updated_at=excluded.updated_at, run_id=excluded.run_id""",
                 (server_id, section, fingerprint, content, int(time.time()), run_id))
    conn.commit()
    conn.close()


def create_audit_run(server_id, server_name, ok=1, elapsed_ms=0, summary=None, error="", sections=None):
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("""INSERT INTO audit_runs (ts,server_id,server_name,ok,elapsed_ms,summary_json,sections_json,error)
                   VALUES (?,?,?,?,?,?,?,?)""",
                (int(time.time()), server_id, server_name, int(ok), int(elapsed_ms),
                 json.dumps(summary or {}, ensure_ascii=False),
                 json.dumps(sections or {}, ensure_ascii=False), error or ""))
    rid = cur.lastrowid
    conn.commit()
    conn.close()
    return rid


def save_findings(run_id, server_id, findings):
    conn = get_conn()
    ts = int(time.time())
    for f in findings:
        conn.execute("""INSERT INTO audit_findings
                        (run_id,server_id,ts,severity,category,title,detail,evidence,recommendation,auto_fix_allowed,status,
                         cve,cvss,epss,percentile,kev,source,priority)
                        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                     (run_id, server_id, ts, f.get("severity", "info"), f.get("category", ""),
                      f.get("title", ""), f.get("detail", ""), f.get("evidence", ""),
                      f.get("recommendation", ""), 1 if f.get("auto_fix_allowed") else 0,
                      f.get("status", "open"), f.get("cve", ""), f.get("cvss"),
                      f.get("epss"), f.get("percentile"), 1 if f.get("kev") else 0,
                      f.get("source", ""), int(f.get("priority", 0))))
    conn.commit()
    conn.close()


# --- feed cache helpers ---

def get_feed_cache():
    conn = get_conn()
    rows = [dict(r) for r in conn.execute("SELECT * FROM feed_cache ORDER BY name")]
    conn.close()
    return rows


def set_feed_cache(name, url, status, size=0, error=""):
    conn = get_conn()
    conn.execute("""INSERT INTO feed_cache (name,url,fetched_at,size,status,error)
                    VALUES (?,?,?,?,?,?)
                    ON CONFLICT(name) DO UPDATE SET
                      url=excluded.url, fetched_at=excluded.fetched_at,
                      size=excluded.size, status=excluded.status, error=excluded.error""",
                 (name, url, int(time.time()), int(size), status, error or ""))
    conn.commit()
    conn.close()


def update_watched_packages(pkgs):
    conn = get_conn()
    ts = int(time.time())
    conn.executemany("INSERT INTO feed_watched (pkg,updated_at) VALUES (?,?) "
                     "ON CONFLICT(pkg) DO UPDATE SET updated_at=excluded.updated_at",
                     [(p, ts) for p in pkgs])
    conn.commit()
    conn.close()


def get_watched_packages():
    conn = get_conn()
    rows = [r[0] for r in conn.execute("SELECT pkg FROM feed_watched")]
    conn.close()
    return set(rows)


def get_audit_run(run_id):
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT * FROM audit_runs WHERE id=?", (run_id,))
    row = cur.fetchone()
    if not row:
        conn.close()
        return None
    run = dict(row)
    try:
        run["summary"] = json.loads(run.get("summary_json") or "{}")
    except Exception:
        run["summary"] = {}
    try:
        run["sections_raw"] = json.loads(run.get("sections_json") or "{}")
    except Exception:
        run["sections_raw"] = {}
    cur.execute("SELECT * FROM audit_findings WHERE run_id=? ORDER BY kev DESC, priority DESC, CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, id",
                (run_id,))
    run["findings"] = [dict(r) for r in cur.fetchall()]
    conn.close()
    return run


def list_audit_runs(server_id=None, limit=30):
    conn = get_conn()
    cur = conn.cursor()
    if server_id:
        cur.execute("SELECT * FROM audit_runs WHERE server_id=? ORDER BY id DESC LIMIT ?", (server_id, limit))
    else:
        cur.execute("SELECT * FROM audit_runs ORDER BY id DESC LIMIT ?", (limit,))
    rows = []
    for r in cur.fetchall():
        d = dict(r)
        try:
            d["summary"] = json.loads(d.get("summary_json") or "{}")
        except Exception:
            d["summary"] = {}
        rows.append(d)
    conn.close()
    return rows
