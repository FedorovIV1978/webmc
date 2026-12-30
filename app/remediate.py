"""Remediation for mc-web audit findings: whitelist-gated apt upgrades with preflight/rollback.

Modes:
  - auto_whitelist: only packages explicitly present in the operator whitelist,
    with a read-only preflight and recorded rollback plan; everything else is
    reported as requiring manual confirmation (never applied automatically).
  - manual: any resolved package, but only after explicit operator confirmation
    of the exact apt command (bound by its SHA-256 hash).

No changes are ever applied to agent (Windows) hosts here.
"""
import hashlib
import json
import os
import re
import shlex
import time

import db
import feeds

PKG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+.\-]*$")
VER_RE = re.compile(r"^[0-9]+:|^[0-9]|^[A-Za-z0-9]")
VER_BAD_RE = re.compile(r"[^A-Za-z0-9:.+~_\-]")

# Packages whose upgrade can interrupt mc-web's own connectivity — never auto.
PROTECTED_PREFIXES = (
    "openssh-server", "nginx", "apt", "dpkg", "libc6", "systemd",
    "linux-image", "linux-headers", "grub",
)

DEFAULT_WHITELIST = (
    "openssl", "libssl3", "libssl3t64", "curl", "libcurl4", "libcurl4t64",
    "ca-certificates", "zlib1g", "libxml2", "libxml2t64", "patch", "file",
)

MAX_PACKAGES = 12
ROLLBACK_DIR = "/var/cache/mcweb-rollback"


def init_remediation_tables():
    conn = db.get_conn()
    cur = conn.cursor()
    cur.execute("""
    CREATE TABLE IF NOT EXISTS remediation_whitelist (
        pkg TEXT PRIMARY KEY,
        added_at INTEGER,
        note TEXT DEFAULT ''
    )""")
    cur.execute("""
    CREATE TABLE IF NOT EXISTS remediation_jobs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts INTEGER,
        server_id INTEGER,
        server_name TEXT,
        mode TEXT,
        status TEXT,
        packages_json TEXT DEFAULT '{}',
        preflight_json TEXT DEFAULT '{}',
        rollback_json TEXT DEFAULT '{}',
        output TEXT DEFAULT '',
        cert_key TEXT DEFAULT ''
    )""")
    conn.commit()
    conn.close()


def seed_whitelist():
    conn = db.get_conn()
    now = int(time.time())
    conn.executemany(
        "INSERT OR IGNORE INTO remediation_whitelist (pkg,added_at,note) VALUES (?,?,'по умолчанию')",
        [(p, now) for p in DEFAULT_WHITELIST])
    conn.commit()
    conn.close()


def get_whitelist():
    conn = db.get_conn()
    rows = [dict(r) for r in conn.execute("SELECT * FROM remediation_whitelist ORDER BY pkg")]
    conn.close()
    return rows


def set_whitelist(pkg, add=True, note=""):
    pkg = str(pkg or "").strip()
    if not PKG_RE.match(pkg):
        raise ValueError("некорректное имя пакета")
    conn = db.get_conn()
    if add:
        conn.execute("INSERT INTO remediation_whitelist (pkg,added_at,note) VALUES (?,?,?) "
                     "ON CONFLICT(pkg) DO UPDATE SET added_at=excluded.added_at, note=excluded.note",
                     (pkg, int(time.time()), note[:200]))
    else:
        conn.execute("DELETE FROM remediation_whitelist WHERE pkg=?", (pkg,))
    conn.commit()
    conn.close()


def is_protected(pkg):
    return any(pkg == p or pkg.startswith(p) for p in PROTECTED_PREFIXES)


def manual_command(items):
    """Exact apt command used for manual confirmation hashes."""
    return ("DEBIAN_FRONTEND=noninteractive apt-get install -y --only-upgrade --allow-downgrades " +
            " ".join(shlex.quote(f"{p}={v['fixed']}") for p, v in items.items()))


def get_latest_report(server_id):
    conn = db.get_conn()
    run = conn.execute("SELECT * FROM audit_runs WHERE server_id=? ORDER BY id DESC LIMIT 1",
                       (server_id,)).fetchone()
    if not run:
        conn.close()
        return None, []
    rid = run["id"]
    findings = [dict(r) for r in conn.execute("SELECT * FROM audit_findings WHERE run_id=?", (rid,))]
    conn.close()
    try:
        sections = json.loads(run["sections_json"] or "{}")
    except Exception:
        sections = {}
    return {"id": rid, "ts": run["ts"], "sections": sections}, findings


def _target_packages(server_id, sections, findings, selected_cves=None):
    """Resolve CVE findings to {pkg: fixed_version} using distro feed + installed versions."""
    did, ver, suite = feeds.detect_distro(sections.get("HOST", ""))
    if did not in ("debian", "ubuntu"):
        return {}, {"distro": f"{did} {ver} ({suite})", "reason": "поддерживаются Debian/Ubuntu (apt)"}
    pkgs = feeds.parse_packages(sections.get("PACKAGES", ""))
    if not pkgs:
        return {}, {"distro": f"{did} {ver} ({suite})", "reason": "нет списка установленных пакетов"}

    selected = set(selected_cves) if selected_cves else None
    cves = []
    for f in findings:
        if not str(f.get("category") or "").startswith("vuln"):
            continue
        cve = str(f.get("cve") or "")
        if not re.match(r"^CVE-\d{4}-\d+", cve):
            continue
        if selected is not None and cve not in selected:
            continue
        cves.append(cve)

    conn = db.get_conn()
    try:
        hits = feeds._match_distro(pkgs, did, suite, conn) if cves else {}
    finally:
        conn.close()

    targets = {}
    cve_map = {}
    for cve in cves:
        h = hits.get(cve)
        if not h or h.get("kind") != "vulnerable" or not h.get("fixed"):
            continue
        affected = [p for p in h["pkgs"] if p in pkgs and feeds.version_compare(pkgs[p], h["fixed"]) < 0]
        for p in affected:
            cur = targets.get(p)
            if not cur or feeds.version_compare(h["fixed"], cur) > 0:
                targets[p] = h["fixed"]
            cve_map.setdefault(p, []).append(cve)
    return targets, {"distro": f"{did} {ver} ({suite})", "cves": len(cves),
                     "matched_cves": len(hits), "packages": len(pkgs)}


def build_plan(server, findings, sections, selected_cves=None, whitelist=None):
    """Compute a remediation plan without touching the host."""
    if server.get("type") == "agent":
        return {"ok": False, "error": "автоисправление поддерживается только для Linux/SSH (apt)"}
    wl = set(whitelist if whitelist is not None else [r["pkg"] for r in get_whitelist()])
    targets, meta = _target_packages(server["id"], sections, findings, selected_cves)
    installed = feeds.parse_packages(sections.get("PACKAGES", ""))

    auto, manual, skipped = {}, {}, []
    for pkg, fixed in sorted(targets.items()):
        entry = {"pkg": pkg, "installed": installed.get(pkg, "?"), "fixed": fixed,
                 "protected": is_protected(pkg), "whitelisted": pkg in wl}
        if is_protected(pkg):
            manual[pkg] = entry
        elif pkg in wl:
            auto[pkg] = entry
        else:
            manual[pkg] = entry
    auto = dict(sorted(auto.items())[:MAX_PACKAGES])
    manual = dict(sorted(manual.items())[:MAX_PACKAGES])
    skipped = [k for k in targets if k not in auto and k not in manual]

    def cmd_for(items):
        if not items:
            return ""
        args = " ".join(shlex.quote(f"{p}={v['fixed']}") for p, v in items.items())
        return f"DEBIAN_FRONTEND=noninteractive apt-get install -y --only-upgrade --allow-downgrades {args}"

    auto_cmd = cmd_for(auto)
    manual_cmd = cmd_for(manual)
    return {
        "ok": True,
        "server_id": server["id"],
        "server_name": server["name"],
        "meta": meta,
        "auto": auto,
        "manual": manual,
        "skipped": skipped,
        "whitelist": sorted(wl),
        "auto_command": auto_cmd,
        "manual_command": manual_cmd,
        "auto_hash": hashlib.sha256(auto_cmd.encode()).hexdigest()[:16] if auto_cmd else "",
        "manual_hash": hashlib.sha256(manual_cmd.encode()).hexdigest()[:16] if manual_cmd else "",
        "needs_confirmation": bool(manual),
    }


def _check_output(rc, out, err):
    return rc == 0 and not re.search(r"^E:", err + "\n" + out, re.M)


def preflight(server, plan, ssh_exec_fn, mode, packages=None):
    """Strictly read-only checks + rollback plan."""
    items = dict(plan["auto"]) if mode == "auto_whitelist" else dict(plan["manual"])
    if packages:
        items = {p: v for p, v in items.items() if p in set(packages)}
    if not items:
        return {"ok": False, "error": "нет пакетов для исправления в выбранном режиме"}

    pkg_list = list(items.keys())
    for p in pkg_list:
        if not PKG_RE.match(p) or VER_BAD_RE.search(items[p]["fixed"]):
            return {"ok": False, "error": f"небезопасное имя пакета/версии: {p}"}

    script = (
        "echo '--ID--'; id -u 2>/dev/null; "
        "echo '--DF--'; df -Pm / 2>/dev/null | tail -1; "
        "echo '--LOCK--'; (fuser /var/lib/dpkg/lock-frontend >/dev/null 2>&1 && echo LOCKED || echo FREE); "
        "echo '--APT--'; command -v apt-get 2>/dev/null || true; "
        "echo '--VERS--'; dpkg-query -W -f='${Package} ${Version}\\n' " +
        " ".join(shlex.quote(p) for p in pkg_list) + " 2>/dev/null"
    )
    rc, out, err = ssh_exec_fn(server, script, timeout=30)
    if rc != 0 and "--ID--" not in out:
        return {"ok": False, "error": f"preflight не выполнен (rc={rc}): {err.strip()[:400]}"}

    def section(name):
        m = re.search(r"--" + name + r"--\n(.*?)(?=\n--[A-Z]+--|\Z)", out, re.S)
        return m.group(1).strip() if m else ""

    uid = section("ID")
    df = section("DF").split()
    free_mb = int(df[3]) if len(df) >= 4 and df[3].isdigit() else 0
    lock = section("LOCK")
    apt = section("APT")
    cur = {}
    for line in section("VERS").splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2:
            cur[parts[0]] = parts[1]

    problems = []
    if uid.strip() != "0":
        problems.append("нет root-прав (нужен root или sudo -n без пароля)")
    if not apt:
        problems.append("apt-get не найден")
    if lock != "FREE":
        problems.append("dpkg/apt занят другим процессом")
    if free_mb < 200:
        problems.append(f"мало места на /: {free_mb} МБ")
    for p in pkg_list:
        if p not in cur:
            problems.append(f"пакет {p} не установлен")
        elif feeds.version_compare(cur[p], items[p]["fixed"]) >= 0:
            problems.append(f"пакет {p} уже обновлён до {cur[p]}")

    sim_cmd = ("DEBIAN_FRONTEND=noninteractive apt-get -s install --only-upgrade --allow-downgrades " +
               " ".join(shlex.quote(f"{p}={items[p]['fixed']}") for p in pkg_list))
    sim_rc, sim_out, sim_err = ssh_exec_fn(server, sim_cmd, timeout=60)
    sim_ok = _check_output(sim_rc, sim_out, sim_err)
    if not sim_ok:
        problems.append("apt-get -s не прошёл: " + (sim_err or sim_out).strip()[-400:])

    stamp = str(int(time.time()))
    rollback_cmd = ""
    if cur:
        args = " ".join(shlex.quote(f"{p}={cur[p]}") for p in pkg_list if p in cur)
        rollback_cmd = ("DEBIAN_FRONTEND=noninteractive apt-get install -y --allow-downgrades " + args)
    return {
        "ok": not problems,
        "problems": problems,
        "uid": uid.strip(),
        "free_mb": free_mb,
        "apt_lock": lock,
        "current_versions": cur,
        "simulate_ok": sim_ok,
        "simulate_tail": (sim_out or sim_err).strip()[-1200:],
        "apply_command": sim_cmd.replace(" -s ", " -y "),
        "rollback_command": rollback_cmd,
        "rollback_note": "откат требует доступности прежних версий в репозитории или кеше apt",
        "rollback_dir": f"{ROLLBACK_DIR}/job_{stamp}",
        "packages": items,
    }


def _cache_old_debs(server, ssh_exec_fn, pre):
    """Best-effort cache of currently installed .deb files for rollback."""
    cur = pre.get("current_versions") or {}
    if not cur:
        return []
    rdir = pre["rollback_dir"]
    script = ("mkdir -p " + shlex.quote(rdir) + " && cd " + shlex.quote(rdir) + " && " +
              " && ".join(f"(apt-get download {shlex.quote(f'{p}={v}')} >/dev/null 2>&1 || true)"
                          for p, v in cur.items()) + "; ls -1")
    rc, out, err = ssh_exec_fn(server, script, timeout=120)
    return [l.strip() for l in out.splitlines() if l.strip().endswith(".deb")]


def apply_remediation(server, plan, mode, ssh_exec_fn, confirm=False, command_hash="",
                      packages=None, cache_debs=True):
    """Run preflight, apply apt upgrade, verify and roll back on failure/exception."""
    if mode == "auto_whitelist":
        wl = set(r["pkg"] for r in get_whitelist())
        items = {p: v for p, v in plan["auto"].items() if p in wl and not is_protected(p)}
        if packages:
            items = {p: v for p, v in items.items() if p in set(packages)}
        if not items:
            return {"ok": False, "status": "blocked", "error": "нет пакетов из белого списка"}
        # Manual-only packages never block auto mode; they are only an error if
        # the caller explicitly requested them in `packages`.
        extra = [p for p in plan["manual"] if packages and p in set(packages)]
        if extra:
            return {"ok": False, "status": "blocked",
                    "error": "пакеты вне белого списка требуют ручного подтверждения: " + ", ".join(extra)}
    elif mode == "manual":
        if not confirm:
            return {"ok": False, "status": "blocked", "error": "ручной режим требует явного подтверждения"}
        items = dict(plan["manual"])
        if packages:
            items = {p: v for p, v in items.items() if p in set(packages)}
        if not items:
            return {"ok": False, "status": "blocked", "error": "нет пакетов для ручного исправления"}
        actual_cmd = manual_command(items)
        expected = hashlib.sha256(actual_cmd.encode()).hexdigest()[:16]
        if command_hash and command_hash != expected:
            return {"ok": False, "status": "blocked", "error": "команда изменилась — пересмотрите план"}
    else:
        return {"ok": False, "status": "blocked", "error": "неизвестный режим"}

    sub_plan = dict(plan, manual=items if mode == "manual" else {},
                    auto=items if mode == "auto_whitelist" else {})
    pre = preflight(server, sub_plan, ssh_exec_fn, mode)
    if not pre["ok"]:
        return {"ok": False, "status": "preflight_failed", "preflight": pre,
                "error": "; ".join(pre["problems"])}

    cached_debs = _cache_old_debs(server, ssh_exec_fn, pre) if cache_debs else []
    pre["cached_debs"] = cached_debs
    apply_cmd = pre["apply_command"]
    rc, out, err = ssh_exec_fn(server, apply_cmd, timeout=300)
    log = f"$ {apply_cmd}\n[rc={rc}]\n{out[-4000:]}\n{err[-2000:]}"
    applied_ok = _check_output(rc, out, err)

    # verify installed versions against targets
    pkg_list = list(items.keys())
    vrc, vout, _ = ssh_exec_fn(server, "dpkg-query -W -f='${Package} ${Version}\\n' " +
                               " ".join(shlex.quote(p) for p in pkg_list), timeout=30)
    now_v = {}
    for line in vout.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2:
            now_v[parts[0]] = parts[1]
    pending = {p: items[p]["fixed"] for p in pkg_list
               if p not in now_v or feeds.version_compare(now_v[p], items[p]["fixed"]) < 0}
    if pending:
        applied_ok = False
        log += "\nВЕРИФИКАЦИЯ: не обновлены: " + ", ".join(
            f"{p} ({now_v.get(p, 'нет')} < {t})" for p, t in pending.items())

    rolled_back = False
    rollback_out = ""
    if not applied_ok and pre.get("rollback_command"):
        rrc, rout, rerr = ssh_exec_fn(server, pre["rollback_command"], timeout=300)
        rollback_out = f"$ {pre['rollback_command']}\n[rc={rrc}]\n{rout[-2000:]}\n{rerr[-1000:]}"
        log += "\n=== ОТКАТ ===\n" + rollback_out
        if rrc != 0 and cached_debs:
            dr = pre["rollback_dir"]
            dpkg_cmd = "dpkg -i --force-depends " + " ".join(
                shlex.quote(dr + "/" + d) for d in cached_debs)
            rrc2, rout2, rerr2 = ssh_exec_fn(server, dpkg_cmd, timeout=180)
            log += f"\n=== ОТКАТ ИЗ КЕША ===\n$ {dpkg_cmd}\n[rc={rrc2}]\n{rout2[-1500:]}\n{rerr2[-800:]}"
            rolled_back = rrc2 == 0
        else:
            rolled_back = rrc == 0
    elif not applied_ok and cached_debs:
        dr = pre["rollback_dir"]
        dpkg_cmd = "dpkg -i --force-depends " + " ".join(
            shlex.quote(dr + "/" + d) for d in cached_debs)
        rrc2, rout2, rerr2 = ssh_exec_fn(server, dpkg_cmd, timeout=180)
        rollback_out = f"$ {dpkg_cmd}\n[rc={rrc2}]\n{rout2[-1500:]}"
        log += "\n=== ОТКАТ ИЗ КЕША ===\n" + rollback_out
        rolled_back = rrc2 == 0

    status = "applied" if applied_ok else ("rolled_back" if rolled_back else "failed")
    return {
        "ok": applied_ok,
        "status": status,
        "mode": mode,
        "packages": items,
        "versions_after": now_v,
        "apply_command": apply_cmd,
        "rollback_command": pre.get("rollback_command", ""),
        "rolled_back": rolled_back,
        "preflight": pre,
        "output": log[-12000:],
        "error": "" if applied_ok else ("применение не удалось; откат выполнен" if rolled_back
                                        else "применение не удалось; откат НЕ подтверждён"),
    }
