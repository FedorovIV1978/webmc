"""Vulnerability feeds (not search) for mc-web audit.

Sources (all official feeds / APIs, cached locally in SQLite + files):
  - NVD API 2.0            -> CVE / CVSS / descriptions
  - Debian security tracker -> per-package fixed versions by release
  - Ubuntu USN database     -> per-package fixed versions by codename
  - OSV + GitHub Advisories -> non-distro dependencies (PyPI/npm/Go/crates/Packagist)
  - FIRST EPSS              -> exploitation probability / percentile
  - CISA KEV                -> known exploited (always top priority, regardless of CVSS)

Large feeds (Debian ~105 MB JSON, Ubuntu ~462 MB unpacked JSON) are parsed
streaming with ijson so the 1 GB mc-web host never OOMs.
"""
import asyncio
import bz2
import csv
import gzip
import io
import json
import os
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

try:
    import ijson
except ImportError:
    ijson = None

import db

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FEED_DIR = os.environ.get("MCWEB_FEED_DIR", os.path.join(BASE_DIR, "data", "feeds"))
NVD_KEY = os.environ.get("MCWEB_NVD_API_KEY", "")
GH_TOKEN = os.environ.get("MCWEB_GITHUB_TOKEN", "")

URLS = {
    "debian": "https://security-tracker.debian.org/tracker/data/json",
    "ubuntu": "https://usn.ubuntu.com/usn-db/database-all.json.bz2",
    "kev": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "epss": "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
    "nvd": "https://services.nvd.nist.gov/rest/json/cves/2.0",
    "osv": "https://api.osv.dev/v1",
    "ghsa": "https://api.github.com/advisories",
}

TTL = {
    "debian": 86400,
    "ubuntu": 86400,
    "kev": 21600,
    "epss": 86400,
    "nvd": 21600,
    "osv": 86400,
    "ghsa": 86400,
}

DEBIAN_SUITES = {
    "11": "bullseye", "12": "bookworm", "13": "trixie", "14": "forky",
    "bullseye": "bullseye", "bookworm": "bookworm", "trixie": "trixie", "forky": "forky",
}

UA = {"User-Agent": "mc-web-audit/1.0 (+https://cons.docentnecod.ru)"}

_refresh_lock = asyncio.Lock()
_nvd_lock = threading.Lock()
_last_nvd_req = [0.0]


def _get(url, timeout=60):
    req = urllib.request.Request(url, headers=UA)
    if GH_TOKEN and "api.github.com" in url:
        req.add_header("Authorization", "Bearer " + GH_TOKEN)
    return urllib.request.urlopen(req, timeout=timeout)


def _download(url, dest, timeout=180):
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    tmp = dest + ".part"
    size = 0
    with _get(url, timeout=timeout) as r, open(tmp, "wb") as f:
        while True:
            chunk = r.read(1 << 20)
            if not chunk:
                break
            f.write(chunk)
            size += len(chunk)
    os.replace(tmp, dest)
    return size


def _cache_fresh(name):
    row = next((r for r in db.get_feed_cache() if r["name"] == name), None)
    if not row or not row["fetched_at"] or row["status"] != "ok":
        return False
    return (time.time() - row["fetched_at"]) < TTL.get(name, 86400)


def cache_status():
    rows = db.get_feed_cache()
    return [{
        "name": r["name"], "url": URLS.get(r["name"], ""),
        "fetched_at": r["fetched_at"], "age_sec": int(time.time() - (r["fetched_at"] or 0)) if r["fetched_at"] else None,
        "size": r["size"], "status": r["status"], "error": r["error"],
        "fresh": _cache_fresh(r["name"]),
    } for r in rows]


# ---------- Debian version comparison (dpkg algorithm) ----------

def _order(c):
    if c == "~":
        return -1
    if c.isdigit():
        return ord(c)
    if c.isalpha():
        return ord(c) + 256
    return ord(c) + 512


def _cmp_part(a, b):
    i = j = 0
    while i < len(a) or j < len(b):
        # non-digit segment
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            ca = _order(a[i]) if i < len(a) and not a[i].isdigit() else 0
            cb = _order(b[j]) if j < len(b) and not b[j].isdigit() else 0
            if ca != cb:
                return -1 if ca < cb else 1
            if i < len(a) and not a[i].isdigit():
                i += 1
            if j < len(b) and not b[j].isdigit():
                j += 1
        # digit segment
        if i < len(a) and a[i].isdigit() or j < len(b) and b[j].isdigit():
            da = ""
            while i < len(a) and a[i].isdigit():
                da += a[i]; i += 1
            db_ = ""
            while j < len(b) and b[j].isdigit():
                db_ += b[j]; j += 1
            na = int(da or "0"); nb = int(db_ or "0")
            if na != nb:
                return -1 if na < nb else 1
    return 0


def version_compare(a, b):
    """Return -1 if a < b, 0 if equal, 1 if a > b (Debian dpkg version ordering)."""
    def parse(v):
        v = (v or "").strip()
        epoch = 0
        if ":" in v:
            e, v = v.split(":", 1)
            epoch = int(e) if e.isdigit() else 0
        if "-" in v:
            upstream, rev = v.rsplit("-", 1)
        else:
            upstream, rev = v, "0"
        return epoch, upstream, rev
    ea, ua, ra = parse(a)
    eb, ub, rb = parse(b)
    if ea != eb:
        return -1 if ea < eb else 1
    c = _cmp_part(ua, ub)
    if c:
        return c
    return _cmp_part(ra, rb)


# ---------- Distro detection / package parsing ----------

def detect_distro(host_text):
    vals = {}
    for line in (host_text or "").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            vals[k.strip()] = v.strip().strip('"')
    did = vals.get("ID", "").lower()
    ver = vals.get("VERSION_ID", "")
    codename = vals.get("VERSION_CODENAME", "").lower()
    suite = ""
    if did == "debian":
        suite = DEBIAN_SUITES.get(codename) or DEBIAN_SUITES.get(ver, "")
    elif did == "ubuntu":
        suite = codename or {"20.04": "focal", "22.04": "jammy", "24.04": "noble", "26.04": "resolute"}.get(ver, "")
    return did, ver, suite


def parse_packages(text):
    out = {}
    for line in (text or "").splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2 and re.match(r"^[A-Za-z0-9][A-Za-z0-9+.\-]*$", parts[0]):
            out[parts[0]] = parts[1].strip()
    return out


# ---------- Feed parsers (streaming where large) ----------

def parse_debian_file(path, watched, suites, conn):
    if ijson is None:
        raise RuntimeError("python3-ijson не установлен")
    suites = set(suites)
    count = 0
    now = int(time.time())
    with open(path, "rb") as f:
        for pkg, cves in ijson.kvitems(f, ""):
            if pkg not in watched:
                continue
            for cve, doc in (cves or {}).items():
                if not re.match(r"^CVE-\d{4}-\d+", cve):
                    continue
                releases = (doc or {}).get("releases") or {}
                for suite in suites:
                    rel = releases.get(suite)
                    if not rel:
                        continue
                    status = rel.get("status") or ""
                    if status in ("not-affected", "not-yet-committed"):
                        continue
                    fv = str(rel.get("fixed_version") or "")
                    if fv == "0":
                        continue
                    urgency = str(rel.get("urgency") or "")
                    conn.execute(
                        "INSERT INTO feed_distro (cve,distro,pkg,fixed_version,status,urgency,usn,suite,updated_at) "
                        "VALUES (?,'debian',?,?,?,?,'',?,?) "
                        "ON CONFLICT(cve,distro,pkg,fixed_version,suite) DO UPDATE SET "
                        "status=CASE WHEN excluded.status='resolved' THEN 'resolved' ELSE feed_distro.status END, "
                        "urgency=CASE WHEN excluded.urgency IN ('high','critical') OR feed_distro.urgency IN ('unimportant','not yet assigned','') "
                        "THEN excluded.urgency ELSE feed_distro.urgency END, "
                        "updated_at=excluded.updated_at",
                        (cve, pkg, fv, status, urgency, suite, now))
                    count += 1
                    if count % 5000 == 0:
                        conn.commit()
    conn.commit()
    return count


def parse_ubuntu_file(path, watched, codenames, conn):
    """path points to unpacked database-all.json (streamed via ijson)."""
    if ijson is None:
        raise RuntimeError("python3-ijson не установлен")
    codenames = set(codenames)
    count = 0
    now = int(time.time())
    with open(path, "rb") as f:
        for usn, doc in ijson.kvitems(f, ""):
            cves = [c for c in (doc.get("cves") or []) if re.match(r"^CVE-\d{4}-\d+", c)]
            if not cves:
                continue
            releases = doc.get("releases") or {}
            for codename in codenames:
                rel = releases.get(codename) or {}
                sources = rel.get("sources") or {}
                binaries = rel.get("binaries") or {}
                found = []
                for pkg, meta in sources.items():
                    if pkg in watched and meta.get("version"):
                        found.append((pkg, str(meta["version"])))
                for pkg, meta in binaries.items():
                    if pkg in watched and meta.get("version"):
                        found.append((pkg, str(meta["version"])))
                if not found:
                    continue
                for pkg, fv in found:
                    for cve in cves:
                        conn.execute(
                            "INSERT INTO feed_distro (cve,distro,pkg,fixed_version,status,urgency,usn,suite,updated_at) "
                            "VALUES (?,'ubuntu',?,?,'released','',?,?,?) "
                            "ON CONFLICT(cve,distro,pkg,fixed_version,suite) DO UPDATE SET "
                            "status=excluded.status, usn=excluded.usn, updated_at=excluded.updated_at",
                            (cve, pkg, fv, usn, codename, now))
                        count += 1
                        if count % 5000 == 0:
                            conn.commit()
    conn.commit()
    return count


def parse_epss_file(path, conn):
    count = 0
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8", errors="replace") as f:
        reader = csv.reader(f)
        for row in reader:
            if len(row) < 3 or row[0].startswith("#") or row[0] == "cve":
                continue
            try:
                conn.execute("INSERT INTO feed_epss (cve,epss,percentile) VALUES (?,?,?) "
                             "ON CONFLICT(cve) DO UPDATE SET epss=excluded.epss, percentile=excluded.percentile",
                             (row[0], float(row[1]), float(row[2])))
                count += 1
            except Exception:
                continue
    return count


def parse_kev_file(path, conn):
    now = int(time.time())
    with open(path, "r", encoding="utf-8") as f:
        doc = json.load(f)
    count = 0
    for v in doc.get("vulnerabilities") or []:
        cve = v.get("cveID") or ""
        if not re.match(r"^CVE-\d{4}-\d+", cve):
            continue
        conn.execute(
            "INSERT INTO feed_cves (cve,severity,kev,kev_due,kev_ransomware,description,updated_at) "
            "VALUES (?,'critical',1,?,?,?,?) "
            "ON CONFLICT(cve) DO UPDATE SET kev=1, kev_due=excluded.kev_due, "
            "kev_ransomware=excluded.kev_ransomware, severity='critical', updated_at=excluded.updated_at",
            (cve, v.get("dueDate") or "", 1 if "known" in str(v.get("knownRansomwareCampaignUse") or "").lower() else 0,
             (v.get("vulnerabilityName") or "") + " — " + (v.get("requiredAction") or ""), now))
        count += 1
    return count


def _cvss_from_nvd(item):
    metrics = item.get("metrics") or {}
    best = None
    for key, weight in (("cvssMetricV31", 3), ("cvssMetricV30", 2), ("cvssMetricV2", 1)):
        for m in metrics.get(key) or []:
            d = m.get("cvssData") or {}
            score = d.get("baseScore") or m.get("baseScore")
            if score is None:
                continue
            sev = (d.get("baseSeverity") or m.get("baseSeverity") or "").lower()
            if not sev:
                sev = "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"
            cand = (weight, float(score), sev)
            if best is None or cand > best:
                best = cand
    return (best[1], best[2]) if best else (None, "")


def save_nvd_items(items, conn):
    now = int(time.time())
    count = 0
    for item in items:
        cve_doc = item.get("cve") or item
        cve = cve_doc.get("id") or ""
        if not re.match(r"^CVE-\d{4}-\d+", cve):
            continue
        score, sev = _cvss_from_nvd(cve_doc)
        desc = ""
        for d in cve_doc.get("descriptions") or []:
            if d.get("lang") == "en":
                desc = d.get("value") or ""
                break
        pub = cve_doc.get("published") or ""
        conn.execute(
            "INSERT INTO feed_cves (cve,cvss,severity,description,published,updated_at) "
            "VALUES (?,?,?,?,?,?) "
            "ON CONFLICT(cve) DO UPDATE SET cvss=COALESCE(excluded.cvss,feed_cves.cvss), "
            "severity=CASE WHEN feed_cves.kev=1 THEN 'critical' ELSE COALESCE(NULLIF(excluded.severity,''),feed_cves.severity) END, "
            "description=CASE WHEN excluded.description<>'' THEN excluded.description ELSE feed_cves.description END, "
            "published=CASE WHEN excluded.published<>'' THEN excluded.published ELSE feed_cves.published END, "
            "updated_at=excluded.updated_at",
            (cve, score, sev, desc[:2000], pub, now))
        count += 1
    return count


def _nvd_throttle():
    interval = 0.7 if NVD_KEY else 6.5
    with _nvd_lock:
        wait = interval - (time.time() - _last_nvd_req[0])
        if wait > 0:
            time.sleep(wait)
        _last_nvd_req[0] = time.time()


def fetch_nvd_delta(days=7, max_pages=4):
    import datetime
    now = datetime.datetime.now(datetime.timezone.utc)
    start = (now - datetime.timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S.000")
    end = now.strftime("%Y-%m-%dT%H:%M:%S.000")
    all_items = []
    for page in range(max_pages):
        _nvd_throttle()
        url = (URLS["nvd"] + f"?lastModStartDate={start}&lastModEndDate={end}"
               f"&resultsPerPage=2000&startIndex={page * 2000}")
        req = urllib.request.Request(url, headers=UA)
        if NVD_KEY:
            req.add_header("apiKey", NVD_KEY)
        with urllib.request.urlopen(req, timeout=60) as r:
            doc = json.load(r)
        items = doc.get("vulnerabilities") or []
        all_items.extend(items)
        if len(all_items) >= (doc.get("totalResults") or 0) or not items:
            break
    conn = db.get_conn()
    try:
        n = save_nvd_items(all_items, conn)
        conn.commit()
        return n
    finally:
        conn.close()


def fetch_nvd_cves(cve_list, limit=20):
    """Point enriching for CVEs missing from NVD cache."""
    import datetime
    conn = db.get_conn()
    try:
        existing = {r[0] for r in conn.execute(
            f"SELECT cve FROM feed_cves WHERE updated_at > {int(time.time()) - 30*86400} "
            f"AND cve IN ({','.join('?' * max(1, len(cve_list)))})", cve_list)} if cve_list else set()
    finally:
        conn.close()
    todo = [c for c in cve_list if c not in existing][:limit]
    items = []
    for cve in todo:
        _nvd_throttle()
        url = URLS["nvd"] + "?cveId=" + urllib.parse.quote(cve)
        req = urllib.request.Request(url, headers=UA)
        if NVD_KEY:
            req.add_header("apiKey", NVD_KEY)
        try:
            with urllib.request.urlopen(req, timeout=25) as r:
                doc = json.load(r)
            items.extend(doc.get("vulnerabilities") or [])
        except Exception:
            continue
    if not items:
        return 0
    conn = db.get_conn()
    try:
        n = save_nvd_items(items, conn)
        conn.commit()
        return n
    finally:
        conn.close()


def datetime_now():
    import datetime
    return datetime.datetime.now(datetime.timezone.utc)


def enrich_priority_cves(limit=20):
    """Point-enrich top-EPSS / KEV CVEs missing CVSS from NVD (throttled)."""
    conn = db.get_conn()
    try:
        rows = conn.execute("""
            SELECT DISTINCT d.cve FROM feed_distro d
            LEFT JOIN feed_cves c ON c.cve = d.cve
            LEFT JOIN feed_epss e ON e.cve = d.cve
            WHERE (c.cve IS NULL OR c.cvss IS NULL)
              AND COALESCE(e.percentile,0) > 0.05
            ORDER BY COALESCE(c.kev,0) DESC, COALESCE(e.percentile,0) DESC
            LIMIT ?
        """, (max(limit, 1),)).fetchall()
        cves = [r[0] for r in rows]
    finally:
        conn.close()
    return fetch_nvd_cves(cves, limit=limit)


def osv_query(deps):
    """Query OSV for non-distro deps; details are cached in feed_osv."""
    queries = [{"package": {"name": d["name"], "ecosystem": d["ecosystem"]}, "version": d["version"]}
               for d in deps if d.get("name") and d.get("version")]
    ids = []
    for i in range(0, len(queries), 100):
        body = json.dumps({"queries": queries[i:i + 100]}).encode("utf-8")
        req = urllib.request.Request(URLS["osv"] + "/querybatch", data=body,
                                     headers={**UA, "Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=40) as r:
            doc = json.load(r)
        for res in doc.get("results") or []:
            for v in res.get("vulns") or []:
                if v.get("id"):
                    ids.append(v["id"])
    ids = sorted(set(ids))
    conn = db.get_conn()
    try:
        cached = {r[0] for r in conn.execute("SELECT vuln_id FROM feed_osv")}
    finally:
        conn.close()
    todo = [vid for vid in ids if vid not in cached][:60]
    for vid in todo:
        try:
            req = urllib.request.Request(URLS["osv"] + "/vulns/" + urllib.parse.quote(vid), headers=UA)
            with urllib.request.urlopen(req, timeout=20) as r:
                doc = json.load(r)
            conn = db.get_conn()
            try:
                conn.execute("INSERT INTO feed_osv (vuln_id,json,updated_at) VALUES (?,?,?) "
                             "ON CONFLICT(vuln_id) DO UPDATE SET json=excluded.json, updated_at=excluded.updated_at",
                             (vid, json.dumps(doc, ensure_ascii=False), int(time.time())))
                conn.commit()
            finally:
                conn.close()
        except Exception:
            continue
    return ids


def ghsa_refresh(ecosystems=("pip", "npm", "go", "maven", "composer", "rust")):
    """GitHub Advisories public feed, cached into feed_osv as GHSA-* entries."""
    now = int(time.time())
    count = 0
    conn = db.get_conn()
    try:
        for eco in ecosystems:
            for page in (1, 2):
                url = f"{URLS['ghsa']}?ecosystem={eco}&per_page=100&page={page}&sort=updated&direction=desc"
                try:
                    with _get(url, timeout=30) as r:
                        items = json.load(r)
                except Exception:
                    break
                if not isinstance(items, list) or not items:
                    break
                for it in items:
                    gid = it.get("ghsa_id") or ""
                    if not gid:
                        continue
                    aliases = it.get("cve_id") and [it["cve_id"]] or []
                    cvss_obj = it.get("cvss")
                    cvss = cvss_obj.get("score") if isinstance(cvss_obj, dict) else cvss_obj
                    sev = (it.get("severity") or "").lower()
                    vulns = []
                    for v in it.get("vulnerabilities") or []:
                        pkg = v.get("package") or {}
                        fpv = v.get("first_patched_version") or {}
                        fixed = fpv.get("identifier") if isinstance(fpv, dict) else (str(fpv) if fpv else "")
                        vulns.append({
                            "ecosystem": (pkg.get("ecosystem") or eco).lower(),
                            "name": pkg.get("name") or "",
                            "version": v.get("vulnerable_version_range") or "",
                            "fixed": fixed or "",
                        })
                    doc = {"id": gid, "source": "GHSA", "aliases": aliases,
                           "summary": it.get("summary") or "", "severity": sev,
                           "cvss": cvss, "affected": [{"package": {"name": x["name"],
                           "ecosystem": x["ecosystem"]}, "ranges": [{"events": [{"fixed": x["fixed"]}] if x["fixed"] else []}],
                           "versions": [x["version"]] if x["version"] else []} for x in vulns],
                           "published": it.get("published_at") or ""}
                    conn.execute("INSERT INTO feed_osv (vuln_id,json,updated_at) VALUES (?,?,?) "
                                 "ON CONFLICT(vuln_id) DO UPDATE SET json=excluded.json, updated_at=excluded.updated_at",
                                 (gid, json.dumps(doc, ensure_ascii=False), now))
                    count += 1
                if len(items) < 100:
                    break
        conn.commit()
        return count
    finally:
        conn.close()


# ---------- Refresh orchestration ----------

def _refresh_sync(force=False, only=None):
    conn = db.get_conn()
    try:
        watched = [r[0] for r in conn.execute("SELECT pkg FROM feed_watched")]
    finally:
        conn.close()
    watched_set = set(watched)
    if not watched_set:
        # bootstrap from the most recent collected host snapshots
        conn = db.get_conn()
        try:
            for (sj,) in conn.execute("SELECT sections_json FROM audit_runs ORDER BY id DESC LIMIT 10"):
                try:
                    watched_set.update(parse_packages((json.loads(sj or "{}") or {}).get("PACKAGES", "")))
                except Exception:
                    continue
        finally:
            conn.close()
    status = {}
    want = lambda n: (only is None or n in only) and (force or not _cache_fresh(n))

    # 1) CISA KEV (small, highest priority)
    if want("kev"):
        try:
            path = os.path.join(FEED_DIR, "kev.json")
            size = _download(URLS["kev"], path, timeout=60)
            conn = db.get_conn()
            n = parse_kev_file(path, conn)
            conn.commit(); conn.close()
            db.set_feed_cache("kev", URLS["kev"], "ok", size)
            status["kev"] = n
        except Exception as e:
            db.set_feed_cache("kev", URLS["kev"], "error", error=str(e)[:400])
            status["kev"] = "error: " + str(e)[:120]

    # 2) EPSS (3 MB gz)
    if want("epss"):
        try:
            path = os.path.join(FEED_DIR, "epss.csv.gz")
            size = _download(URLS["epss"], path, timeout=90)
            conn = db.get_conn()
            n = parse_epss_file(path, conn)
            conn.commit(); conn.close()
            db.set_feed_cache("epss", URLS["epss"], "ok", size)
            status["epss"] = n
        except Exception as e:
            db.set_feed_cache("epss", URLS["epss"], "error", error=str(e)[:400])
            status["epss"] = "error: " + str(e)[:120]

    # 3) Debian security tracker (105 MB JSON, streamed)
    if want("debian"):
        try:
            path = os.path.join(FEED_DIR, "debian.json")
            size = _download(URLS["debian"], path, timeout=180)
            conn = db.get_conn()
            total = parse_debian_file(path, watched_set,
                                      ("bullseye", "bookworm", "trixie", "forky"), conn)
            conn.close()
            db.set_feed_cache("debian", URLS["debian"], "ok", size)
            status["debian"] = total
        except Exception as e:
            db.set_feed_cache("debian", URLS["debian"], "error", error=str(e)[:400])
            status["debian"] = "error: " + str(e)[:120]

    # 4) Ubuntu USN (60 MB bz2 -> 462 MB JSON, unpacked to disk + streamed)
    if want("ubuntu"):
        try:
            bz = os.path.join(FEED_DIR, "ubuntu-all.json.bz2")
            plain = os.path.join(FEED_DIR, "ubuntu-all.json")
            size = _download(URLS["ubuntu"], bz, timeout=180)
            with bz2.open(bz, "rb") as fi, open(plain, "wb") as fo:
                while True:
                    chunk = fi.read(1 << 20)
                    if not chunk:
                        break
                    fo.write(chunk)
            conn = db.get_conn()
            total = parse_ubuntu_file(plain, watched_set,
                                      ("focal", "jammy", "noble", "resolute", "bionic", "xenial"), conn)
            conn.close()
            try:
                os.remove(plain)  # save 462 MB of disk
            except Exception:
                pass
            db.set_feed_cache("ubuntu", URLS["ubuntu"], "ok", size)
            status["ubuntu"] = total
        except Exception as e:
            db.set_feed_cache("ubuntu", URLS["ubuntu"], "error", error=str(e)[:400])
            status["ubuntu"] = "error: " + str(e)[:120]

    # 5) NVD 7-day delta + point enrichment of top-EPSS CVEs
    if want("nvd"):
        try:
            n = fetch_nvd_delta(days=7, max_pages=4)
            m = enrich_priority_cves(limit=25)
            db.set_feed_cache("nvd", URLS["nvd"], "ok", n + m)
            status["nvd"] = n + m
        except Exception as e:
            db.set_feed_cache("nvd", URLS["nvd"], "error", error=str(e)[:400])
            status["nvd"] = "error: " + str(e)[:120]

    # 6) GitHub Advisories feed (non-repo deps)
    if want("ghsa"):
        try:
            n = ghsa_refresh()
            db.set_feed_cache("ghsa", URLS["ghsa"], "ok", n)
            status["ghsa"] = n
        except Exception as e:
            db.set_feed_cache("ghsa", URLS["ghsa"], "error", error=str(e)[:400])
            status["ghsa"] = "error: " + str(e)[:120]

    return status


async def refresh(force=False, only=None):
    async with _refresh_lock:
        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(None, lambda: _refresh_sync(force=force, only=only))


# ---------- Matching a host against feeds ----------

def _severity_from_cvss(score, fallback=""):
    if score is None:
        return (fallback or "low").lower() if (fallback or "").lower() in ("critical", "high", "medium", "low") else "low"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"


def _osv_fixed_versions(doc):
    out = []
    for aff in doc.get("affected") or []:
        for rng in aff.get("ranges") or []:
            for ev in rng.get("events") or []:
                if ev.get("fixed"):
                    out.append(str(ev["fixed"]))
        if aff.get("database_specific") and aff["database_specific"].get("last_affected"):
            pass
    return sorted(set(out))


def _osv_cvss(doc):
    score = doc.get("cvss")
    if isinstance(score, list):
        score = score[-1] if score else None
    if isinstance(score, dict):
        score = score.get("score")
    if score is None:
        for s in doc.get("severity") or []:
            if "CVSS" in str(s.get("type") or ""):
                m = re.search(r"(\d+\.\d+)", str(s.get("score") or ""))
                if m:
                    score = float(m.group(1)); break
    try:
        return float(score)
    except Exception:
        return None


def _match_distro(pkgs, distro, suite, conn):
    """Return {'cve': {'cves':..,'pkgs':[...],'fixed':...,'urgency':...,'source':...}}"""
    hits = {}
    if not pkgs or not distro:
        return hits
    placeholders = ",".join("?" * len(pkgs))
    rows = conn.execute(
        f"SELECT cve,pkg,fixed_version,status,urgency,usn,suite FROM feed_distro "
        f"WHERE distro=? AND suite=? AND pkg IN ({placeholders})",
        [distro, suite] + list(pkgs)).fetchall()
    for cve, pkg, fv, status, urgency, usn, suite_ in rows:
        # Debian marks non-impacting/unfixed old issues as 'open' + unimportant.
        # Only keep open issues with a real urgency, or resolved ones with a fixed version.
        if not fv and status != "resolved" and (urgency or "").lower() in ("unimportant", "not yet assigned", ""):
            continue
        installed = pkgs.get(pkg) or ""
        if status == "undetermined" and not fv:
            kind = "undetermined"
        elif not fv:
            kind = "unfixed"
        elif version_compare(installed, fv) >= 0:
            continue  # already fixed
        else:
            kind = "vulnerable"
        h = hits.setdefault(cve, {"cve": cve, "pkgs": [], "fixed": "", "urgency": "",
                                  "source": "debian" if distro == "debian" else "ubuntu",
                                  "usn": "", "kind": kind})
        if pkg not in h["pkgs"]:
            h["pkgs"].append(pkg)
        if fv and (not h["fixed"] or version_compare(fv, h["fixed"]) > 0):
            h["fixed"] = fv
        if urgency in ("high", "critical") or not h["urgency"]:
            h["urgency"] = urgency
        if usn:
            h["usn"] = usn
        if kind == "vulnerable":
            h["kind"] = "vulnerable"
    return hits


def _match_deps(deps, conn):
    """Match non-distro dependencies against OSV / GHSA cache."""
    ECO_MAP = {
        "pypi": "PyPI", "pip": "PyPI", "npm": "npm", "go": "Go",
        "crates.io": "crates.io", "rust": "crates.io", "packagist": "Packagist",
        "composer": "Packagist", "maven": "Maven",
    }
    dep_index = {}
    for d in deps:
        eco = ECO_MAP.get(str(d.get("ecosystem") or "").lower(), d.get("ecosystem") or "")
        dep_index[(eco.lower(), str(d.get("name") or "").lower())] = (d, eco)
    hits = {}
    for vid, raw in conn.execute("SELECT vuln_id,json FROM feed_osv"):
        try:
            doc = json.loads(raw)
        except Exception:
            continue
        matched_dep = None
        for aff in doc.get("affected") or []:
            p = aff.get("package") or {}
            key = (str(p.get("ecosystem") or "").lower(), str(p.get("name") or "").lower())
            if key in dep_index:
                matched_dep = dep_index[key]
                break
        if not matched_dep:
            continue
        d, eco = matched_dep
        vid_up = vid.upper()
        cve = next((a for a in (doc.get("aliases") or []) if re.match(r"^CVE-\d{4}-\d+", str(a))), "")
        key = cve or vid_up
        h = hits.setdefault(key, {"cve": cve, "vid": vid_up, "pkgs": [f"{d['name']} {d['version']} ({eco})"],
                                  "fixed": "", "cvss": None, "severity": "", "summary": doc.get("summary") or "",
                                  "source": "ghsa" if vid_up.startswith("GHSA-") else "osv"})
        if h["source"] == "ghsa" and not vid_up.startswith("GHSA-"):
            h["source"] = "osv"
        if h["fixed"]:
            pass
        fixed = _osv_fixed_versions(doc)
        if fixed and not h["fixed"]:
            h["fixed"] = fixed[0]
        score = _osv_cvss(doc)
        if score is not None and (h["cvss"] is None or score > h["cvss"]):
            h["cvss"] = score
        sev = str(doc.get("severity") or doc.get("database_specific", {}).get("severity") or "").lower()
        if sev in ("critical", "high", "medium", "low") and not h["severity"]:
            h["severity"] = sev
        if not h["summary"] and doc.get("summary"):
            h["summary"] = doc["summary"]
    return hits


def analyze_host(sections, server):
    """Synchronous core: match host packages/deps against cached feeds and build findings."""
    import sqlite3
    conn = db.get_conn()
    try:
        did, ver, suite = detect_distro(sections.get("HOST", ""))
        pkgs = parse_packages(sections.get("PACKAGES", ""))
        deps = audit_parse_deps(sections.get("DEPS", ""))
        if pkgs:
            db.update_watched_packages(pkgs.keys())
        distro_hits = _match_distro(pkgs, did, suite, conn) if did in ("debian", "ubuntu") else {}
        dep_hits = _match_deps(deps, conn) if deps else {}

        # merge by CVE (or OSV/GHSA id)
        merged = {}
        for key, h in distro_hits.items():
            merged[key] = dict(h)
        for key, h in dep_hits.items():
            if key in merged:
                cur = merged[key]
                for p in h["pkgs"]:
                    if p not in cur["pkgs"]:
                        cur["pkgs"].append(p)
                if not cur.get("fixed") and h.get("fixed"):
                    cur["fixed"] = h["fixed"]
                if h.get("cvss") and not cur.get("cvss"):
                    cur["cvss"] = h["cvss"]
                if h.get("source"):
                    cur["source"] = cur.get("source") + "+" + h["source"]
            else:
                merged[key] = dict(h)

        if not merged:
            return [], {"distro": f"{did} {ver} ({suite})", "packages": len(pkgs),
                        "deps": len(deps), "vulns": 0, "kev": 0, "feeds": cache_status()}

        cves = list(merged.keys())
        cv_rows = {}
        for i in range(0, len(cves), 400):
            batch = cves[i:i + 400]
            for r in conn.execute(
                    f"SELECT cve,cvss,severity,kev,kev_due,kev_ransomware,description FROM feed_cves "
                    f"WHERE cve IN ({','.join('?' * len(batch))})", batch):
                cv_rows[r[0]] = {"cvss": r[1], "severity": r[2], "kev": r[3],
                                 "kev_due": r[4], "kev_ransomware": r[5], "description": r[6]}
        ep_rows = {}
        for i in range(0, len(cves), 400):
            batch = cves[i:i + 400]
            for r in conn.execute(
                    f"SELECT cve,epss,percentile FROM feed_epss WHERE cve IN ({','.join('?' * len(batch))})", batch):
                ep_rows[r[0]] = {"epss": r[1], "percentile": r[2]}
    finally:
        conn.close()

    findings = []
    kev_count = 0
    for key, h in merged.items():
        nvd = cv_rows.get(key, {})
        ep = ep_rows.get(key, {})
        kev = bool(nvd.get("kev"))
        if kev:
            kev_count += 1
        cvss = h.get("cvss") if h.get("cvss") is not None else nvd.get("cvss")
        if kev:
            sev = "critical"
        else:
            fb = h.get("severity") or nvd.get("severity") or (
                "high" if h.get("urgency") == "high" else "medium" if h.get("urgency") == "medium" else "")
            sev = _severity_from_cvss(cvss, fb)
            if h.get("kind") == "undetermined" and not cvss:
                sev = "low"
        epss = ep.get("epss")
        pct = ep.get("percentile")
        priority = int((pct or 0) * 1000) + int((cvss or 0) * 10)
        pkg_list = ", ".join(h["pkgs"][:8]) + ("…" if len(h["pkgs"]) > 8 else "")
        title = f"[KEV] {key}" if kev else (f"{key} · {pkg_list[:100]}" if key.startswith("CVE-") else f"{key} · {pkg_list[:100]}")
        detail_bits = [f"пакеты: {pkg_list}",
                       f"версия с исправлением: {h.get('fixed') or 'неизвестна'}",
                       f"источник: {h.get('source', '')}"]
        if h.get("usn"):
            detail_bits.append(f"USN-{h['usn']}")
        if cvss is not None:
            detail_bits.append(f"CVSS {cvss}")
        if epss is not None:
            detail_bits.append(f"EPSS {epss * 100:.2f}% (перцентиль {round((pct or 0) * 100, 1)}%)")
        if kev:
            detail_bits.append("CISA KEV: известна эксплуатация в дикой природе")
            if nvd.get("kev_due"):
                detail_bits.append("срок устранения: " + str(nvd["kev_due"]))
        desc = (nvd.get("description") or h.get("summary") or "").strip()
        rec = []
        if kev:
            rec.append("ПРИОРИТЕТ №1 (CISA KEV): устранить независимо от CVSS.")
        if h.get("fixed"):
            rec.append(f"Обновить {pkg_list} до {h['fixed']} или новее.")
        elif h.get("kind") == "unfixed":
            rec.append("Исправление пока не выпущено — применить обходные меры / ограничить доступ.")
        else:
            rec.append("Проверить уязвимость и применить рекомендацию вендора.")
        findings.append({
            "severity": sev,
            "category": "vuln:kev" if kev else "vuln",
            "title": title,
            "detail": "; ".join(detail_bits),
            "evidence": desc[:1500] or (nvd.get("kev_due") or ""),
            "recommendation": " ".join(rec),
            "auto_fix_allowed": False,
            "cve": key,
            "cvss": cvss,
            "epss": epss,
            "percentile": pct,
            "kev": 1 if kev else 0,
            "source": h.get("source", ""),
            "priority": priority,
        })
    return findings, {"distro": f"{did} {ver} ({suite})", "packages": len(pkgs),
                      "deps": len(deps), "vulns": len(findings), "kev": kev_count,
                      "feeds": cache_status()}


def audit_parse_deps(text):
    import audit
    return audit.parse_deps(text)
