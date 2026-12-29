"""Read-only security audit collectors + deterministic findings/fingerprints (stage 1).

No changes are ever applied on remote servers here: every script is strictly read-only.
"""
import asyncio
import difflib
import hashlib
import re
import time

LINUX_COLLECT = r"""
echo '===SEC:HOST==='
hostname 2>/dev/null
uname -a 2>/dev/null
cat /etc/os-release 2>/dev/null | grep -E '^(PRETTY_NAME|VERSION_ID|ID|VERSION_CODENAME)='
echo '===ENDSEC==='

echo '===SEC:SSHD_EFFECTIVE==='
sshd -T 2>/dev/null | grep -vE '^#|^$' | sort -u
echo '===ENDSEC==='

echo '===SEC:SSHD_FILE==='
for f in /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf; do
  [ -f "$f" ] || continue
  stat -c '%a %U:%G %s %Y %n' "$f" 2>/dev/null
  sha256sum "$f" 2>/dev/null
done
echo '===ENDSEC==='

echo '===SEC:USERS==='
cat /etc/passwd 2>/dev/null | sort
echo '--SHADOW_META--'
awk -F: '{ state="HASH"; if ($2=="") state="EMPTY"; else if ($2 ~ /^[!*]/) state="LOCKED";
  printf "%s|%s|%s|%s|%s|%s\n", $1, state, $3, $5, $7, $8 }' /etc/shadow 2>/dev/null | sort
echo '--GROUPS--'
getent group sudo wheel admin adm docker 2>/dev/null | sort
echo '===ENDSEC==='

echo '===SEC:SUDOERS==='
for f in /etc/sudoers /etc/sudoers.d/*; do
  [ -f "$f" ] || continue
  stat -c '%a %U:%G %s %Y %n' "$f" 2>/dev/null
  sha256sum "$f" 2>/dev/null
done
echo '===ENDSEC==='

echo '===SEC:KEYS==='
while IFS=: read -r u _ uid gid _ home shell; do
  [ -n "$home" ] || continue
  [ -d "$home" ] || continue
  if [ "$uid" -ge 1000 ] || [ "$uid" -eq 0 ]; then
    find "$home/.ssh" -maxdepth 2 -type f 2>/dev/null | while read -r f; do
      case "$f" in
        *.pub|*/authorized_keys|*/authorized_keys2)
          stat -c '%a %U:%G %n' "$f" 2>/dev/null
          ssh-keygen -lf "$f" 2>/dev/null | head -40 ;;
        *id_rsa|*id_ed25519|*id_ecdsa|*id_dsa)
          stat -c '%a %U:%G %n' "$f" 2>/dev/null ;;
      esac
    done
  fi
done < /etc/passwd
echo '--KNOWN_HOSTS--'
find /root/.ssh /home -maxdepth 3 -name 'known_hosts' -type f 2>/dev/null | while read -r f; do
  stat -c '%a %U:%G %n' "$f" 2>/dev/null
  sha256sum "$f" 2>/dev/null
  awk '{print $1}' "$f" 2>/dev/null | sort -u | head -60
done
echo '===ENDSEC==='

echo '===SEC:TLS==='
find /etc/ssl /etc/letsencrypt/live /etc/nginx /etc/apache2 /etc/cam-stream/tls /opt/mc-web/certs \
  -maxdepth 4 -type f \( -name '*.crt' -o -name '*.pem' -o -name '*.cer' \) 2>/dev/null \
  | sort -u | head -40 | while read -r f; do
    echo "--CERT: $f"
    stat -c '%a %U:%G %s %n' "$f" 2>/dev/null
    openssl x509 -in "$f" -noout -subject -issuer -startdate -enddate -fingerprint -sha256 2>/dev/null
    openssl x509 -in "$f" -noout -text 2>/dev/null | grep -m1 -E 'Public-Key:|Signature Algorithm:' 
  done
echo '--SSL_CONF--'
nginx -T 2>/dev/null | grep -iE 'ssl_certificate|ssl_protocols|ssl_ciphers' | sort -u | head -40
grep -RhE '^\s*(SSLCertificateFile|SSLProtocol|SSLCipherSuite)' /etc/apache2 2>/dev/null | sort -u | head -30
echo '===ENDSEC==='

echo '===SEC:PROCESSES==='
ps -eo user:16,comm,args --sort=user,comm 2>/dev/null | cut -c1-220 | sort -u | head -300
echo '--LISTEN--'
ss -tulpn 2>/dev/null | sed -E 's/Users:\(\("[^"]+",pid=[0-9]+,fd=[0-9]+\)\)/Users:(PROC)/' | sort -u | head -100
echo '--RUNNING_SERVICES--'
systemctl list-units --type=service --state=running --no-pager --no-legend 2>/dev/null | awk '{print $1}' | sort -u | head -120
echo '===ENDSEC==='

echo '===SEC:LOGS==='
journalctl --since '24 hours ago' --no-pager 2>/dev/null \
  | grep -iE 'Failed password|Invalid user|authentication failure|sudo:|session opened for user root|OOM|killed process|I/O error|ext4-fs error|segfault|Reverse tunnel|Accepted publickey' \
  | tail -150
if [ -f /var/log/auth.log ]; then
  echo '--AUTH_LOG--'
  grep -iE 'Failed password|Invalid user|authentication failure|session opened for user root|Accepted password' /var/log/auth.log 2>/dev/null | tail -80
fi
echo '===ENDSEC==='

echo '===SEC:PACKAGES==='
dpkg-query -W -f='${Package} ${Version}\n' 2>/dev/null | sort | head -2000
echo '===ENDSEC==='

echo '===SEC:DEPS==='
for d in /opt /srv /var/www /root /usr/local /home; do
  [ -d "$d" ] || continue
  find "$d" -maxdepth 5 -type f \( -name 'requirements*.txt' -o -name 'Pipfile.lock' \
    -o -name 'package-lock.json' -o -name 'yarn.lock' -o -name 'go.mod' \
    -o -name 'Cargo.lock' -o -name 'composer.lock' -o -name 'pyproject.toml' \) 2>/dev/null
done | sort -u | head -80 | while read -r f; do
  [ -f "$f" ] || continue
  [ "$(stat -c %s "$f" 2>/dev/null || echo 0)" -le 262144 ] || continue
  echo "--DEP: $f"
  head -200 "$f" 2>/dev/null
done
echo '===ENDSEC==='
"""

WIN_COLLECT = r"""
function Sec($name) { Write-Output ("===SEC:" + $name + "===") }
function EndSec { Write-Output '===ENDSEC===' }
Sec 'HOST'
hostname
[Environment]::OSVersion.VersionString
(Get-CimInstance Win32_OperatingSystem).Caption
EndSec
Sec 'USERS'
Get-LocalUser | Select-Object Name,Enabled,PasswordExpires,LastLogon | Format-Table -AutoSize | Out-String
Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue | Select-Object Name,ObjectClass | Format-Table -AutoSize | Out-String
EndSec
Sec 'SSHD_EFFECTIVE'
$sshd = Get-Command sshd.exe -ErrorAction SilentlyContinue
if ($sshd) { & $sshd.Source -T 2>$null | Sort-Object }
EndSec
Sec 'KEYS'
Get-ChildItem -Path 'C:\Users' -Filter 'authorized_keys' -Recurse -ErrorAction SilentlyContinue -Depth 4 | ForEach-Object {
  "{0}`t{1}" -f $_.FullName, (Get-FileHash $_.FullName -Algorithm SHA256).Hash
}
EndSec
Sec 'TLS'
Get-ChildItem -Path 'Cert:\LocalMachine\My' -ErrorAction SilentlyContinue | ForEach-Object {
  "{0}`t{1}`t{2}`t{3}" -f $_.Subject, $_.Issuer, $_.NotAfter.ToString('yyyy-MM-dd'), $_.Thumbprint
}
EndSec
Sec 'PROCESSES'
Get-Process | Sort-Object Id | Select-Object -First 250 Id,ProcessName,Path | Format-Table -AutoSize | Out-String
Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Select-Object LocalAddress,LocalPort,OwningProcess | Format-Table -AutoSize | Out-String
Get-Service | Where-Object {$_.Status -eq 'Running'} | Select-Object Name,DisplayName | Format-Table -AutoSize | Out-String
EndSec
Sec 'LOGS'
Get-WinEvent -FilterHashtable @{LogName=@('Security','System'); StartTime=(Get-Date).AddHours(-24)} -MaxEvents 500 -ErrorAction SilentlyContinue |
  Where-Object { $_.Message -match '4625|4648|4672|failure|error|OOM' } |
  Select-Object -First 120 | ForEach-Object { "{0:yyyy-MM-dd HH:mm:ss} [{1}] {2}: {3}" -f $_.TimeCreated, $_.Id, $_.ProviderName, ($_.Message -replace '\s+',' ').Substring(0, [Math]::Min(220, ($_.Message -replace '\s+',' ').Length)) }
EndSec
"""


def parse_sections(out):
    sections = {}
    current = None
    buf = []
    for line in (out or "").splitlines():
        if line.startswith("===SEC:") and line.endswith("==="):
            current = line[7:-3].strip()
            buf = []
        elif line.strip() == "===ENDSEC===":
            if current:
                sections[current] = "\n".join(buf).strip()
            current = None
            buf = []
        elif current is not None:
            buf.append(line)
    return sections


def parse_deps(text):
    """Parse non-distro lockfiles/manifests from the DEPS section into (ecosystem, name, version, path)."""
    import json as _json
    out = []
    seen = set()
    cur = ""
    buf = []
    files = []

    def flush():
        nonlocal buf
        if cur and buf:
            files.append((cur, "\n".join(buf)))
        buf = []

    for line in (text or "").splitlines():
        if line.startswith("--DEP: "):
            flush()
            cur = line[7:].strip()
        elif cur:
            buf.append(line)
    flush()

    def add(eco, name, ver, path):
        key = (eco, name.lower(), ver)
        if key in seen or not name or not ver:
            return
        seen.add(key)
        out.append({"ecosystem": eco, "name": name, "version": ver, "path": path})

    for path, body in files:
        base = path.rsplit("/", 1)[-1].lower()
        if base.startswith("requirements") or path.endswith("Pipfile.lock"):
            if base.endswith(".lock"):
                try:
                    d = _json.loads(body)
                    for grp in ("default", "develop"):
                        for name, meta in (d.get(grp) or {}).items():
                            v = str(meta.get("version") or "").lstrip("=<>!~ ")
                            add("PyPI", name, v, path)
                except Exception:
                    pass
            else:
                for line in body.splitlines():
                    line = line.split("#", 1)[0].strip()
                    if not line or line.startswith("-") or line.startswith("http"):
                        continue
                    m = re.match(r"^([A-Za-z0-9_.\-]+)\s*(?:\[[^\]]+\])?\s*==\s*([^\s;,]+)", line)
                    if m:
                        add("PyPI", m.group(1), m.group(2), path)
        elif base == "package-lock.json":
            try:
                d = _json.loads(body)
                for key, meta in (d.get("packages") or {}).items():
                    name = key.rsplit("node_modules/", 1)[-1] if "node_modules/" in key else ""
                    if name and meta.get("version"):
                        add("npm", name, str(meta["version"]), path)
                for name, meta in (d.get("dependencies") or {}).items():
                    if meta.get("version"):
                        add("npm", name, str(meta["version"]), path)
            except Exception:
                pass
        elif base == "go.mod":
            block = False
            for line in body.splitlines():
                s = line.strip()
                if s.startswith("require ("):
                    block = True
                    continue
                if block and s == ")":
                    block = False
                    continue
                if s.startswith("require ") or block:
                    parts = s.replace("require ", "").split()
                    if len(parts) >= 2 and re.match(r"^v\d", parts[1]):
                        add("Go", parts[0], parts[1].lstrip("v"), path)
        elif base == "cargo.lock":
            name = ""
            for line in body.splitlines():
                s = line.strip()
                if s.startswith("name = "):
                    name = s.split("=", 1)[1].strip().strip('"')
                elif s.startswith("version = ") and name:
                    add("crates.io", name, s.split("=", 1)[1].strip().strip('"'), path)
                    name = ""
        elif base == "composer.lock":
            try:
                d = _json.loads(body)
                for grp in ("packages", "packages-dev"):
                    for it in d.get(grp) or []:
                        if it.get("name") and it.get("version"):
                            add("Packagist", it["name"], str(it["version"]).lstrip("v"), path)
            except Exception:
                pass
        elif base == "pyproject.toml":
            in_deps = False
            for line in body.splitlines():
                s = line.strip()
                if s.startswith("dependencies = ["):
                    in_deps = True
                if in_deps and s == "]":
                    in_deps = False
                    continue
                if in_deps:
                    m = re.match(r'["\']([A-Za-z0-9_.\-]+)(?:\[[^\]]+\])?\s*(?:==|>=|~=|>)\s*([0-9][^\s"\',;]*)', s)
                    if m:
                        add("PyPI", m.group(1), m.group(2), path)
    return out


def normalize_section(name, text):
    """Drop inherently volatile process/kernel-worker/one-off command lines."""
    if name != "PROCESSES":
        return text
    out = []
    volatile_comm = {"curl", "wget", "grep", "awk", "sed", "cut", "sort",
                     "head", "tail", "find", "stat", "sha256sum", "openssl"}
    for line in (text or "").splitlines():
        if re.search(r"\b(?:kworker/|ksoftirqd|rcu_|migration/|cpuhp/|irq/\d|watchdog/)", line):
            continue
        if re.search(r"\b(?:bash|sh|python3?|perl) -c\b", line):
            continue
        m = re.match(r"^\S+\s+(\S+)\s", line)
        if m and m.group(1) in volatile_comm:
            continue
        out.append(line)
    return "\n".join(out)


def canon(text):
    lines = [l.rstrip() for l in (text or "").splitlines() if l.strip()]
    # sections collected from files/ps/dpkg are canonicalized by sorting lines
    return "\n".join(sorted(lines))


def fingerprint(text):
    return hashlib.sha256(canon(text).encode("utf-8")).hexdigest()


def short_diff(old, new, limit=60):
    a = canon(old).splitlines()
    b = canon(new).splitlines()
    diff = list(difflib.unified_diff(a, b, fromfile="baseline", tofile="now", lineterm="", n=1))
    if len(diff) > limit:
        diff = diff[:limit] + ["... (diff сокращён)"]
    return "\n".join(diff)


async def collect(server, ssh_exec_fn, agent_exec_fn):
    """Returns (sections, error). Strictly read-only."""
    t0 = time.time()
    try:
        if server.get("type") == "agent":
            res = await agent_exec_fn(server["agent_id"], WIN_COLLECT, timeout=90)
            out, err = res["out"], res["err"]
            rc = res["rc"]
        else:
            loop = asyncio.get_event_loop()
            rc, out, err = await loop.run_in_executor(None, ssh_exec_fn, server, LINUX_COLLECT, 90)
        sections = {k: normalize_section(k, v) for k, v in parse_sections(out).items()}
        err_msg = (err or "").strip()
        if not sections:
            return {}, "сборщик не вернул секции (rc=%s): %s" % (rc, err_msg[:500])
        return sections, err_msg[:1000]
    except Exception as e:
        return {}, str(e)


def _sshd_opts(sections):
    opts = {}
    for line in sections.get("SSHD_EFFECTIVE", "").splitlines():
        if " " in line:
            k, v = line.split(" ", 1)
            opts[k.lower()] = v.strip()
    return opts


def _findings(sections, baselines, server):
    """Deterministic security rules + baseline drift. Stage 1: no auto-fix applied."""
    out = []
    is_win = (server.get("os_type") or "linux").lower() == "windows" or server.get("type") == "agent"

    def add(sev, cat, title, detail="", evidence="", recommendation="", allow=False):
        out.append({
            "severity": sev, "category": cat, "title": title, "detail": detail,
            "evidence": evidence[:4000], "recommendation": recommendation,
            "auto_fix_allowed": bool(allow),
        })

    # --- baseline drift ---
    base_map = {b["section"]: b for b in baselines}
    volatile = {"LOGS"}
    drift_sev = {
        "SSHD_EFFECTIVE": "high", "SSHD_FILE": "high", "SUDOERS": "high",
        "USERS": "high", "KEYS": "high", "TLS": "medium", "PROCESSES": "medium",
        "LOGS": "low", "PACKAGES": "low", "HOST": "low",
    }
    for name, text in sections.items():
        if name in volatile:
            continue
        fp = fingerprint(text)
        b = base_map.get(name)
        if not b:
            continue
        if b["fingerprint"] != fp:
            add(drift_sev.get(name, "low"), "drift",
                f"Изменение отпечатка: {name}",
                f"Отпечаток {b['fingerprint'][:12]} → {fp[:12]} (был {b['updated_at']})",
                short_diff(b["content"], text),
                "Проверить diff; если изменение законно — подтвердить новый отпечаток в «Аудит → Принять отпечатки».")

    if is_win:
        _win_findings(sections, add)
        return out

    opts = _sshd_opts(sections)
    strong_sshd = [
        ("permitrootlogin", ["no", "prohibit-password", "without-password"], "high", "PermitRootLogin разрешает прямой вход root"),
        ("passwordauthentication", ["no"], "high", "В SSH включён вход по паролю"),
        ("permitemptypasswords", ["no"], "critical", "Разрешены пустые пароли в SSH"),
        ("pubkeyauthentication", ["yes"], "high", "Отключена аутентификация по ключу"),
        ("x11forwarding", ["no"], "low", "Включён X11Forwarding"),
        ("allowtcpforwarding", ["no"], "low", "Включён AllowTcpForwarding"),
        ("maxauthtries", None, "low", "Слишком много попыток аутентификации"),
    ]
    for key, good, sev, msg in strong_sshd:
        if key not in opts:
            continue
        val = opts[key].lower()
        if key == "maxauthtries":
            try:
                if int(val) <= 5:
                    continue
            except Exception:
                continue
            add(sev, "sshd", msg, f"{key} {val}", f"{key} {val}", "Рекомендуется MaxAuthTries 3–5.")
        elif good and val not in good:
            add(sev, "sshd", msg, f"{key} {val}", f"{key} {val}",
                "Проверить /etc/ssh/sshd_config.d/ и выполнить sshd -t перед перезагрузкой sshd.")

    if opts.get("clientaliveinterval") == "0":
        add("low", "sshd", "Не задан таймаут неактивных SSH-сессий",
            "ClientAliveInterval=0/не задан", "ClientAliveInterval",
            "Задать ClientAliveInterval 300, ClientAliveCountMax 2.")

    # --- users / shadow metadata ---
    shadow = []
    in_shadow = False
    passwd = []
    groups = []
    mode = "passwd"
    for line in sections.get("USERS", "").splitlines():
        if line == "--SHADOW_META--":
            mode = "shadow"; in_shadow = True; continue
        if line == "--GROUPS--":
            mode = "groups"; continue
        if mode == "passwd" and ":" in line and not line.startswith("#"):
            passwd.append(line)
        elif mode == "shadow" and "|" in line:
            shadow.append(line.split("|"))
        elif mode == "groups" and ":" in line:
            groups.append(line)
    for p in shadow:
        if len(p) < 6:
            continue
        user, state, maxdays = p[0], p[1], p[3]
        if state == "EMPTY":
            add("critical", "users", f"Пустой пароль у учётной записи {user}",
                "В /etc/shadow поле пароля пустое", p[0] + "|EMPTY",
                "Немедленно заблокировать или задать пароль: passwd -l " + user)
    uid0 = [p.split(":")[0] for p in passwd if len(p.split(":")) > 2 and p.split(":")[2] == "0"]
    if len(uid0) > 1:
        add("critical", "users", "Несколько учётных записей с UID 0", ", ".join(uid0),
            "\n".join(p for p in passwd if p.split(":")[0] in uid0),
            "Оставить только root, остальным назначить обычный UID.")
    interactive = []
    for p in passwd:
        f = p.split(":")
        if len(f) > 6 and f[2].isdigit() and int(f[2]) >= 1000 and f[6] not in ("/usr/sbin/nologin", "/bin/false", "/sbin/nologin"):
            interactive.append(f[0])
    smap = {p[0]: p for p in shadow if len(p) >= 6}
    for u in interactive:
        m = smap.get(u)
        if m and m[1] == "LOCKED":
            add("medium", "users", f"Интерактивный пользователь {u} с заблокированным паролем",
                "Вход возможен только по ключу", "|".join(m))
        if m and m[3] in ("", "99999", "0"):
            add("low", "users", f"Бессрочный пароль у {u}", "maxdays не ограничен",
                "|".join(m), "Рассмотреть chage -M 90 " + u)

    # --- ssh keys ---
    key_lines = sections.get("KEYS", "").splitlines()
    weak_key = re.compile(r"\b(1024|768|512)\b|DSA|SHA1", re.I)
    for i, line in enumerate(key_lines):
        if line.startswith("/etc/") or " authorized_keys" in line or ".pub" in line or "id_" in line:
            m = re.match(r"^([0-7]{3,4})\s+\S+\s+(\S+)$", line)
            if m and m.group(1)[-2:] not in ("00", "??") and int(m.group(1)[-1]) & 2:
                add("high", "keys", "Слишком широкие права на SSH-файл",
                    f"{m.group(2)}: {m.group(1)}", line,
                    "chmod 600 для приватных ключей, 644 для публичных/authorized_keys.")
            if weak_key.search(line) and ("ssh-keygen" in " ".join(key_lines[max(0, i-1):i+2]) or "SHA" in line):
                add("medium", "keys", "Слабый ключ или SHA-1 отпечаток",
                    line, "\n".join(key_lines[max(0, i-1):i+3]),
                    "Перейти на ed25519 или RSA ≥ 3072.")

    # --- TLS ---
    tls = sections.get("TLS", "")
    now = time.time()
    cur_subject = ""
    for line in tls.splitlines():
        if line.startswith("--CERT:"):
            cur_subject = line[7:].strip()
        m = re.search(r"notAfter\s*=\s*(.+)", line)
        if m:
            try:
                # openssl format: Dec 28 12:00:00 2026 GMT
                exp = time.mktime(time.strptime(m.group(1).strip(), "%b %d %H:%M:%S %Y %Z"))
                days = (exp - now) / 86400
                if days < 0:
                    add("critical", "tls", f"Истёк сертификат: {cur_subject}", m.group(1),
                        "\n".join(l for l in tls.splitlines() if cur_subject in l or "notAfter" in l)[:800],
                        "Обновить сертификат и перезагрузить сервис.")
                elif days < 14:
                    add("high", "tls", f"Сертификат истекает через {int(days)} дн.: {cur_subject}", m.group(1),
                        cur_subject, "Обновить сертификат (certbot / скрипт развёртывания).")
                elif days < 30:
                    add("medium", "tls", f"Сертификат истекает через {int(days)} дн.: {cur_subject}", m.group(1),
                        cur_subject, "Запланировать обновление.")
            except Exception:
                pass
        if re.search(r"Public-Key:\s*\((\d+)\s*bit\)", line):
            bits = int(re.search(r"Public-Key:\s*\((\d+)\s*bit\)", line).group(1))
            if bits < 2048:
                add("high", "tls", f"Слабый ключ сертификата ({bits} bit): {cur_subject}",
                    line, cur_subject, "Перевыпустить сертификат с ключом ≥ 2048 bit (лучше ECDSA P-256).")
    for line in tls.splitlines():
        clean = line.split("#", 1)[0]
        if re.search(r"ssl_protocols\s+.*(?<![\w.])(?:TLSv1(?:\.1)?|SSLv[23])(?![\w.])", clean, re.I):
            add("high", "tls", "Включены устаревшие протоколы TLS", clean, clean,
                "Оставить TLSv1.2 TLSv1.3.")

    # --- processes / listening ---
    proc = sections.get("PROCESSES", "")
    for line in proc.splitlines():
        if "(deleted)" in line:
            add("critical", "processes", "Запущен удалённый бинарник (deleted)",
                "Исполняемый файл процесса удалён с диска", line,
                "Проверить процесс; часто признак компрометации или обновления без перезапуска.")
        if re.search(r"\b(xmrig|minerd|kthreadds|kinsing)\b", line, re.I):
            add("high", "processes", "Подозрительный процесс (майнер)", line, line,
                "Проверить происхождение и остановить при подтверждении.")

    # --- logs ---
    logs = sections.get("LOGS", "")
    failed = len(re.findall(r"Failed password|Invalid user|authentication failure", logs, re.I))
    if failed >= 5:
        add("medium", "logs", f"Много отказов аутентификации за 24ч ({failed})",
            "Возможен подбор паролей", "\n".join(
                l for l in logs.splitlines() if re.search(r"Failed password|Invalid user|authentication failure", l, re.I)
            )[:2000],
            "Проверить источники, отключить PasswordAuthentication, ограничить доступ по firewall/fail2ban.")
    for pat, sev, title in [
        (r"I/O error|ext4-fs error|Buffer I/O", "high", "Ошибки файловой системы / диска в логах"),
        (r"Out of memory|Killed process", "medium", "OOM / нехватка памяти в логах"),
        (r"segfault|general protection fault", "medium", "Сбои процессов (segfault) в логах"),
    ]:
        hits = [l for l in logs.splitlines() if re.search(pat, l, re.I)]
        if hits:
            add(sev, "logs", title, f"Найдено записей: {len(hits)}", "\n".join(hits[:15]),
                "Проверить журнал и состояние сервисов/диска.")

    return out


def _win_findings(sections, add):
    opts = _sshd_opts(sections)
    if opts.get("passwordauthentication", "").lower() == "yes":
        add("high", "sshd", "В OpenSSH включён вход по паролю", "PasswordAuthentication yes",
            "PasswordAuthentication yes", "Перейти на ключи и отключить пароль.")
    if opts.get("permitrootlogin", "").lower() == "yes":
        add("high", "sshd", "Разрешён прямой вход Administrator/root", "PermitRootLogin yes",
            "PermitRootLogin yes", "Использовать обычную учётную запись + sudo.")
    tls = sections.get("TLS", "")
    now = time.time()
    for line in tls.splitlines():
        parts = line.split("\t")
        if len(parts) >= 3:
            try:
                exp = time.mktime(time.strptime(parts[2], "%Y-%m-%d"))
                days = (exp - now) / 86400
                if days < 0:
                    add("critical", "tls", "Истёк сертификат Windows", line, line, "Обновить сертификат.")
                elif days < 30:
                    add("medium", "tls", f"Сертификат Windows истекает через {int(days)} дн.", line, line,
                        "Запланировать обновление.")
            except Exception:
                pass
    failed = len(re.findall(r"4625|failed|failure", sections.get("LOGS", ""), re.I))
    if failed >= 5:
        add("medium", "logs", f"Много отказов входа в Windows за 24ч ({failed})", "",
            "\n".join(sections.get("LOGS", "").splitlines()[:20]), "Проверить журнал безопасности.")


def analyze(sections, baselines, server, feed_findings=None):
    findings = _findings(sections, baselines, server) + list(feed_findings or [])
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    # CISA KEV always first regardless of CVSS; then severity, then EPSS/CVSS priority.
    findings.sort(key=lambda f: (
        0 if f.get("kev") else 1,
        order.get(f.get("severity"), 9),
        -int(f.get("priority") or 0),
    ))
    return findings


def section_status(sections, baselines):
    base_map = {b["section"]: b for b in baselines}
    volatile = {"LOGS"}
    result = {}
    for name, text in sections.items():
        fp = fingerprint(text)
        b = base_map.get(name)
        if name in volatile:
            state = "volatile"
            prev = b["fingerprint"] if b else None
            changed_at = b["updated_at"] if b else None
        elif not b:
            state = "new"
            prev = None
            changed_at = None
        elif b["fingerprint"] == fp:
            state = "unchanged"
            prev = b["fingerprint"]
            changed_at = b["updated_at"]
        else:
            state = "changed"
            prev = b["fingerprint"]
            changed_at = b["updated_at"]
        result[name] = {
            "fingerprint": fp,
            "prev_fingerprint": prev,
            "status": state,
            "baseline_at": changed_at,
            "diff": short_diff(b["content"], text) if state == "changed" else "",
            "lines": len(canon(text).splitlines()),
        }
    return result
