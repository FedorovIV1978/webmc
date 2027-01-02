import os
import json
import hashlib
import asyncio
import threading
import time
import uuid
import shlex
import traceback
import re
from collections import deque
from urllib.parse import parse_qs

from aiohttp import web, WSMsgType
import paramiko

import db
import agents
import audit
import feeds
import remediate
import telegram as tg
import wg
import certs
import enroll

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATIC_DIR = os.path.join(BASE_DIR, "static")
HOST = os.environ.get("MCWEB_HOST", "127.0.0.1")
PORT = int(os.environ.get("MCWEB_PORT", "8088"))

# --- certificate-bound session identity ---
# nginx sets X-Client-I-DN / X-Client-Serial / X-Client-DN on both HTTP and WS.
# Serial + issuer is stable for a cert and changes on reissue (unlike CN alone).

ACTIVE_WS_BY_CERT = {}  # cert_key -> {id(ws): ws}
ACTIVE_WS_BY_SERIAL = {}  # serial -> {id(ws): ws}
_ACTIVE_WS_LOCK = threading.Lock()


def _ws_track(cert_key, serial, ws):
    with _ACTIVE_WS_LOCK:
        ACTIVE_WS_BY_CERT.setdefault(cert_key or "local", {})[id(ws)] = ws
        if serial:
            ACTIVE_WS_BY_SERIAL.setdefault(serial.upper(), {})[id(ws)] = ws


def _ws_untrack(cert_key, serial, ws):
    with _ACTIVE_WS_LOCK:
        for bucket, key in ((ACTIVE_WS_BY_CERT, cert_key or "local"), (ACTIVE_WS_BY_SERIAL, (serial or "").upper())):
            if not key:
                continue
            m = bucket.get(key)
            if not m:
                continue
            m.pop(id(ws), None)
            if not m:
                bucket.pop(key, None)


async def _ws_close_for(cert_key="", serial="", reason="revoked"):
    targets = []
    with _ACTIVE_WS_LOCK:
        if cert_key:
            targets.extend(list(ACTIVE_WS_BY_CERT.get(cert_key, {}).values()))
        if serial:
            targets.extend(list(ACTIVE_WS_BY_SERIAL.get(serial.upper(), {}).values()))
    seen = set()
    for ws in targets:
        if id(ws) in seen:
            continue
        seen.add(id(ws))
        try:
            if not ws.closed:
                await ws.send_json({"type": "error", "message": f"сертификат {reason}: сессия закрыта"})
                await ws.close()
        except Exception:
            pass


def cert_identity(request):
    issuer = request.headers.get("X-Client-I-DN", "")
    serial = request.headers.get("X-Client-Serial", "")
    dn = request.headers.get("X-Client-DN", "")
    if serial:
        raw = (issuer or dn) + "|" + serial
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
    return "local"


def cert_serial(request):
    return (request.headers.get("X-Client-Serial", "") or "").upper()


def clean_profile(value):
    p = (value or "default").strip().lower()
    if not p or len(p) > 32 or not all(c.isalnum() or c in "-_" for c in p):
        return "default"
    return p


def tmux_session_name(cert_key, slot):
    safe = "".join(c if c.isalnum() or c in "-_" else "_" for c in str(slot or "main"))[:32]
    return "webmc_" + (cert_key or "local")[:12] + "_" + safe


# --- SSH connection helpers ---

def make_ssh_client(server):
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    key_path = server.get("key_path") or None
    password = server.get("password") or None
    kwargs = dict(
        hostname=server["host"],
        port=int(server.get("port") or 22),
        username=server.get("username") or "root",
        timeout=15,
        banner_timeout=15,
        auth_timeout=15,
        look_for_keys=True,
        allow_agent=True,
    )
    if key_path:
        kwargs["key_filename"] = os.path.expanduser(key_path)
    if password:
        kwargs["password"] = password
    client.connect(**kwargs)
    return client


def ssh_exec(server, command, timeout=30):
    client = make_ssh_client(server)
    try:
        stdin, stdout, stderr = client.exec_command(command, timeout=timeout)
        out = stdout.read().decode("utf-8", errors="replace")
        err = stderr.read().decode("utf-8", errors="replace")
        rc = stdout.channel.recv_exit_status()
        return rc, out, err
    finally:
        client.close()


async def agent_exec(agent_id, script, timeout=60):
    res = await agents.hub.call(agent_id, {"type": "exec", "script": script}, timeout=timeout)
    if not res.get("ok"):
        raise RuntimeError(res.get("error") or "agent exec failed")
    return {"rc": int(res.get("rc") or 0), "out": res.get("out") or "", "err": res.get("err") or ""}


def is_agent(server):
    return server.get("type") == "agent"


# ---------- agent terminal bridge ----------

async def ws_term_agent(request, ws, server, cert_key=""):
    agent_id = server.get("agent_id")
    if not agent_id or not agents.hub.is_online(agent_id):
        await ws.send_json({"type": "error", "message": "агент не подключён"})
        return
    sid = uuid.uuid4().hex
    agents.hub.shell_listeners[(agent_id, sid)] = ws
    try:
        res = await agents.hub.call(agent_id, {"type": "shell_open", "sid": sid}, timeout=30)
        if not res.get("ok"):
            raise RuntimeError(res.get("error") or "не удалось запустить PowerShell")
        await ws.send_json({"type": "ready", "server": {"id": server["id"], "name": server["name"], "host": ""}})
        async for msg in ws:
            if msg.type == WSMsgType.TEXT:
                try:
                    payload = json.loads(msg.data)
                except Exception:
                    payload = {"type": "in", "data": msg.data}
                typ = payload.get("type")
                if typ == "in":
                    await agents.hub.send(agent_id, {"type": "shell_in", "sid": sid, "data": payload.get("data", "")})
                elif typ == "exec_record":
                    cmd = (payload.get("cmd") or "").strip()
                    if cmd:
                        db.record_command(cmd, server_name=server.get("name", ""), os_type="windows")
                        db.audit(server["id"], server["name"], "cmd", cmd[:2000], cert_key)
                elif typ == "ping":
                    await ws.send_json({"type": "pong"})
            elif msg.type == WSMsgType.ERROR:
                break
    except Exception as e:
        try:
            await ws.send_json({"type": "error", "message": str(e)})
        except Exception:
            pass
    finally:
        agents.hub.shell_listeners.pop((agent_id, sid), None)
        try:
            await agents.hub.send(agent_id, {"type": "shell_close", "sid": sid})
        except Exception:
            pass


# --- terminal sessions ---
# each ws connection owns a paramiko channel + ssh client

async def ws_term(request):
    ws = web.WebSocketResponse(heartbeat=30)
    await ws.prepare(request)

    cert_key = cert_identity(request)
    serial = cert_serial(request)
    _ws_track(cert_key, serial, ws)
    server_id = request.query.get("server_id")
    if not server_id:
        await ws.send_json({"type": "error", "message": "server_id required"})
        await ws.close()
        return ws
    server = db.get_server(int(server_id))
    if not server:
        await ws.send_json({"type": "error", "message": "server not found"})
        await ws.close()
        return ws

    try:
        idle_timeout = min(max(int(request.query.get("idle_timeout") or 600), 60), 86400)
    except Exception:
        idle_timeout = 600
    slot = (request.query.get("slot") or "").strip()

    if is_agent(server):
        await ws_term_agent(request, ws, server, cert_key)
        try:
            if not ws.closed:
                await ws.close()
        except Exception:
            pass
        return ws

    loop = asyncio.get_event_loop()
    client = None
    chan = None
    tmux_name = None
    stop = threading.Event()
    last_activity = time.time()
    idle_closed = False

    def reader():
        try:
            while not stop.is_set() and chan is not None:
                if chan.recv_ready():
                    data = chan.recv(65536)
                    if not data:
                        break
                    asyncio.run_coroutine_threadsafe(
                        ws.send_json({"type": "out", "data": data.decode("utf-8", errors="replace")}), loop)
                else:
                    if chan.closed or chan.exit_status_ready():
                        # drain
                        while chan.recv_ready():
                            data = chan.recv(65536)
                            if data:
                                asyncio.run_coroutine_threadsafe(
                                    ws.send_json({"type": "out", "data": data.decode("utf-8", errors="replace")}), loop)
                        break
                    time.sleep(0.02)
        except Exception as e:
            try:
                asyncio.run_coroutine_threadsafe(ws.send_json({"type": "error", "message": f"reader: {e}"}), loop)
            except Exception:
                pass
        finally:
            try:
                asyncio.run_coroutine_threadsafe(ws.send_json({"type": "exit"}), loop)
            except Exception:
                pass

    async def watchdog():
        nonlocal idle_closed
        while not idle_closed and not ws.closed:
            await asyncio.sleep(5)
            if idle_closed or ws.closed:
                break
            if time.time() - last_activity > idle_timeout:
                idle_closed = True
                db.audit(server["id"], server["name"], "session:idle",
                         f"закрыта вкладка по бездействию ({idle_timeout}с), tmux-сессия сохранена", cert_key)
                try:
                    await ws.send_json({"type": "idle", "timeout": idle_timeout})
                except Exception:
                    pass
                try:
                    await ws.close()
                except Exception:
                    pass
                break

    wd_task = None
    try:
        client = await loop.run_in_executor(None, make_ssh_client, server)

        def open_channel():
            if slot:
                name = tmux_session_name(cert_key, slot)
                _, out, _ = client.exec_command("command -v tmux >/dev/null 2>&1")
                if out.channel.recv_exit_status() != 0:
                    return client.invoke_shell(term='xterm-256color', width=120, height=32), None, True
                _, out2, _ = client.exec_command(
                    "tmux new-session -d -s " + shlex.quote(name) + " -x 120 -y 32")
                out2.channel.recv_exit_status()
                in3, out3, _ = client.exec_command(
                    "TERM=xterm-256color tmux attach-session -t " + shlex.quote(name),
                    get_pty=True)
                ch = out3.channel
                # keep stdin alive: GC of ChannelStdinFile sends EOF and kills input
                ch._mcweb_stdin = in3
                try:
                    ch.resize_pty(width=120, height=32)
                except Exception:
                    pass
                return ch, name, False
            return client.invoke_shell(term='xterm-256color', width=120, height=32), None, False

        chan, tmux_name, no_tmux = await loop.run_in_executor(None, open_channel)
        chan.settimeout(0.0)
        t = threading.Thread(target=reader, daemon=True)
        t.start()
        wd_task = asyncio.create_task(watchdog())
        await ws.send_json({
            "type": "ready",
            "server": {"id": server["id"], "name": server["name"], "host": server["host"]},
            "tmux": tmux_name or "",
            "notice": "tmux не установлен — сессия не переживёт закрытие вкладки" if no_tmux else "",
        })

        async for msg in ws:
            if msg.type == WSMsgType.TEXT:
                try:
                    payload = json.loads(msg.data)
                except Exception:
                    payload = {"type": "in", "data": msg.data}
                typ = payload.get("type")
                if typ in ("in", "resize", "exec_record", "active"):
                    last_activity = time.time()
                if typ == "in":
                    data = payload.get("data", "")
                    if data:
                        await loop.run_in_executor(None, chan.send, data)
                elif typ == "resize":
                    cols = int(payload.get("cols", 120))
                    rows = int(payload.get("rows", 32))
                    try:
                        chan.resize_pty(width=cols, height=rows)
                    except Exception:
                        pass
                elif typ == "exec_record":
                    cmd = (payload.get("cmd") or "").strip()
                    if cmd:
                        db.record_command(cmd, server_name=server.get("name",""), os_type=server.get("os_type","linux"))
                        db.audit(server["id"], server["name"], "cmd", cmd[:2000], cert_key)
                elif typ == "ping":
                    await ws.send_json({"type": "pong"})
            elif msg.type == WSMsgType.ERROR:
                break
    except Exception as e:
        try:
            await ws.send_json({"type": "error", "message": str(e)})
        except Exception:
            pass
    finally:
        idle_closed = True
        _ws_untrack(cert_key, serial, ws)
        if wd_task:
            wd_task.cancel()
        stop.set()
        try:
            if chan:
                chan.close()
        except Exception:
            pass
        try:
            if client:
                client.close()
        except Exception:
            pass
        try:
            if not ws.closed:
                await ws.close()
        except Exception:
            pass
    return ws


# --- API ---

async def api_servers(request):
    servers = db.list_servers()
    statuses = agents.hub.statuses()
    for s in servers:
        if s.get("type") == "agent":
            st = statuses.get(s.get("agent_id"))
            s["online"] = bool(st and st["online"])
            s["last_seen"] = st["last_seen"] if st else None
    return web.json_response({"servers": servers})


async def api_server_create(request):
    data = await request.json()
    if not data.get("name") or (data.get("type") != "agent" and not data.get("host")):
        return web.json_response({"error": "name and host required"}, status=400)
    sid = db.upsert_server(data)
    return web.json_response({"id": sid, "server": db.get_server(sid)})


async def api_server_update(request):
    sid = int(request.match_info["id"])
    data = await request.json()
    data["id"] = sid
    if not db.get_server(sid):
        return web.json_response({"error": "not found"}, status=404)
    db.upsert_server(data)
    return web.json_response({"id": sid, "server": db.get_server(sid)})


async def api_server_delete(request):
    sid = int(request.match_info["id"])
    db.delete_server(sid)
    return web.json_response({"ok": True})


async def api_server_test(request):
    sid = int(request.match_info["id"])
    server = db.get_server(sid)
    if not server:
        return web.json_response({"error": "not found"}, status=404)
    try:
        if is_agent(server):
            res = await agent_exec(server["agent_id"],
                                   "$OutputEncoding=[Console]::OutputEncoding=[Text.UTF8Encoding]::new(); "
                                   "Write-Output 'MCWEB_OK'; hostname; [Environment]::OSVersion.VersionString", 30)
            return web.json_response({"ok": "MCWEB_OK" in res["out"], "rc": res["rc"], "out": res["out"], "err": res["err"]})
        loop = asyncio.get_event_loop()
        rc, out, err = await loop.run_in_executor(None, ssh_exec, server, "echo MCWEB_OK && hostname && uname -a", 20)
        return web.json_response({"ok": rc == 0, "rc": rc, "out": out, "err": err})
    except Exception as e:
        return web.json_response({"ok": False, "error": str(e)})


async def api_commands_search(request):
    q = request.query.get("q", "")
    limit = int(request.query.get("limit", "50"))
    group = request.query.get("group", "")
    return web.json_response({"items": db.search_commands(q, limit, group), "groups": db.list_command_groups()})


async def api_commands_record(request):
    data = await request.json()
    cmd = (data.get("cmd") or "").strip()
    server_name = data.get("server_name", "")
    os_type = data.get("os_type", "linux")
    if cmd:
        db.record_command(cmd, server_name, os_type)
    return web.json_response({"ok": True})


async def api_command_delete(request):
    cid = int(request.match_info["id"])
    db.delete_command(cid)
    return web.json_response({"ok": True})


async def api_command_update(request):
    cid = int(request.match_info["id"])
    data = await request.json()
    db.update_command_meta(cid, grp=data.get("grp"), color=data.get("color"))
    return web.json_response({"ok": True})


# --- file manager / copy (F5) ---

def _basename(path):
    return [p for p in path.replace('\\', '/').split('/') if p][-1] if path.replace('\\', '/').strip('/') else ''


def _normpath(p):
    p = (p or '').strip()
    if not p:
        return p
    # keep windows drive roots like C:/ or C:    p = p.replace('\\', '/')
    # collapse multiple slashes (but not protocol, none here)
    while '//' in p:
        p = p.replace('//', '/')
    # trim trailing slash except root
    if len(p) > 1 and p.endswith('/'):
        # keep C:/
        if not (len(p) == 3 and p[1] == ':'):
            p = p[:-1]
    return p


def _joinpath(base, name):
    base = _normpath(base)
    if not base:
        return name
    if base.endswith('/'):
        return base + name
    return base + '/' + name


def _parentpath(path):
    p = _normpath(path)
    if not p or p == '/':
        return None
    # windows drive root
    if len(p) == 3 and p[1] == ':' and p[2] == '/':
        return None
    if len(p) == 2 and p[1] == ':':
        return None
    parent = p.rsplit('/', 1)[0]
    if parent == '':
        parent = '/'
    # windows "C:" -> "C:/"
    if len(parent) == 2 and parent[1] == ':':
        parent = parent + '/'
    if parent == p:
        return None
    return parent


def default_fs_root(server):
    if (server.get('os_type') or 'linux').lower() == 'windows':
        return 'C:/'
    return '/'


async def make_file_iface(server):
    loop = asyncio.get_event_loop()
    if is_agent(server):
        return agents.AgentFile(server["agent_id"], "")
    client = await loop.run_in_executor(None, make_ssh_client, server)
    return agents.SSHFile(client, loop)


def _ssh_cmd(server):
    key = os.path.expanduser(server.get("key_path") or "/root/.ssh/id_ed25519")
    port = int(server.get("port") or 22)
    user = server.get("username") or "root"
    host = server.get("host") or "127.0.0.1"
    return ["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
            "-o", "ConnectTimeout=10", "-i", key, "-p", str(port), f"{user}@{host}"]


async def _run_pipe_copy(src_server, dst_server, src_path, dst_path, progress_cb=None, cancel_event=None):
    """Stream copy via tar pipe over two SSH sessions (memory-safe, no Python buffering)."""
    if is_agent(src_server) or is_agent(dst_server):
        return None  # not applicable
    src_path = _normpath(src_path)
    dst_path = _normpath(dst_path)
    # determine if source is dir
    src_iface = await make_file_iface(src_server)
    try:
        st = await src_iface.stat(src_path)
        is_dir = st.get("is_dir")
        size = int(st.get("size") or 0)
    finally:
        await src_iface.close()
    base = _basename(src_path)
    if is_dir:
        parent = _parentpath(src_path)
        # stream directory
        src_cmd = _ssh_cmd(src_server) + ["--", "tar cf - -C " + shlex.quote(parent) + " " + shlex.quote(base)]
        dst_cmd = _ssh_cmd(dst_server) + ["--", "mkdir -p " + shlex.quote(dst_path) + " && tar xf - -C " + shlex.quote(dst_path)]
    else:
        # single file: stream via cat
        # decide target path
        dst_iface = await make_file_iface(dst_server)
        try:
            try:
                dst_st = await dst_iface.stat(dst_path)
                dst_is_dir = dst_st.get("is_dir")
            except Exception:
                dst_is_dir = False
        finally:
            await dst_iface.close()
        target = _joinpath(dst_path, base) if dst_is_dir else dst_path
        parent = target.replace('\\','/').rsplit('/',1)[0] if '/' in target.replace('\\','/') else ''
        if parent:
            # ensure parent
            d_iface = await make_file_iface(dst_server)
            try:
                await d_iface.mkdir(parent)
            finally:
                await d_iface.close()
        src_cmd = _ssh_cmd(src_server) + ["--", "cat -- " + shlex.quote(src_path)]
        dst_cmd = _ssh_cmd(dst_server) + ["--", "cat > " + shlex.quote(target)]
        dst_path = target

    proc_src = await asyncio.create_subprocess_exec(
        *src_cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    proc_dst = await asyncio.create_subprocess_exec(
        *dst_cmd, stdin=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)

    sent = 0
    win = deque()
    async def pump():
        nonlocal sent
        assert proc_src.stdout and proc_dst.stdin
        try:
            while True:
                if cancel_event and cancel_event.is_set():
                    raise InterruptedError("cancelled")
                chunk = await proc_src.stdout.read(1024 * 1024)
                if not chunk:
                    break
                proc_dst.stdin.write(chunk)
                await proc_dst.stdin.drain()
                sent += len(chunk)
                now = time.monotonic()
                win.append((now, len(chunk)))
                while win and now - win[0][0] > 5:
                    win.popleft()
                bps = sum(x[1] for x in win) / max(0.2, now - win[0][0]) if win else 0
                eta = int(max(0, size - sent) / bps) if bps > 0 and size else 0
                if progress_cb:
                    try:
                        progress_cb({"bytes_done": min(sent, size) if size else sent,
                                     "bytes_total": size, "speed_bps": bps,
                                     "eta_sec": eta, "phase": "pipe", "mode": "ssh-pipe"})
                    except Exception:
                        pass
        except (BrokenPipeError, ConnectionResetError):
            pass
        finally:
            try:
                proc_dst.stdin.close()
                await proc_dst.stdin.wait_closed()
            except Exception:
                pass

    async def read_all(stream):
        return await stream.read() if stream else b''

    async def watch_cancel():
        while proc_src.returncode is None or proc_dst.returncode is None:
            if cancel_event and cancel_event.is_set():
                for p in (proc_src, proc_dst):
                    try: p.kill()
                    except Exception: pass
                return
            await asyncio.sleep(1)
    pump_task = asyncio.create_task(pump())
    watch_task = asyncio.create_task(watch_cancel())
    src_err_task = asyncio.create_task(read_all(proc_src.stderr))
    dst_err_task = asyncio.create_task(read_all(proc_dst.stderr))
    try:
        await proc_src.wait()
        await pump_task
        await proc_dst.wait()
    except InterruptedError:
        for p in (proc_src, proc_dst):
            try: p.kill()
            except Exception: pass
        raise
    watch_task.cancel()
    src_err = await src_err_task
    dst_err = await dst_err_task
    if cancel_event and cancel_event.is_set():
        raise InterruptedError("cancelled")
    if proc_src.returncode != 0:
        raise RuntimeError(f"source stream failed (rc={proc_src.returncode}): {src_err.decode(errors='replace')[-500:]}")
    if proc_dst.returncode != 0:
        raise RuntimeError(f"dest stream failed (rc={proc_dst.returncode}): {dst_err.decode(errors='replace')[-500:]}")
    return {"ok": True, "copied_count": 1, "target": dst_path, "mode": "ssh-pipe", "is_dir": is_dir}


# --- Resumable relay copy through mc-web (works for reverse-tunnel hosts) ---
RELAY_CHUNK = 4 * 1024 * 1024
RELAY_MAX_ATTEMPTS = 20


def _sftp_listdir(sftp, path):
    import stat as statmod
    out = []
    for a in sftp.listdir_attr(path):
        out.append({"name": a.filename, "is_dir": statmod.S_ISDIR(a.st_mode), "size": int(a.st_size or 0)})
    return out


def _sftp_collect_dir_files(sftp, root, target, out):
    for entry in _sftp_listdir(sftp, root):
        name = entry.get("name")
        if not name or name in ('.', '..'):
            continue
        sp = _joinpath(root, name)
        dp = _joinpath(target, name)
        if entry.get("is_dir"):
            _sftp_collect_dir_files(sftp, sp, dp, out)
        else:
            out.append((sp, dp, int(entry.get("size") or 0)))


def _sftp_is_dir(sftp, path):
    import stat as statmod
    try:
        return statmod.S_ISDIR(sftp.stat(path).st_mode)
    except Exception:
        return False


def _sftp_size(sftp, path):
    try:
        return int(sftp.stat(path).st_size)
    except Exception:
        return 0


def _run_relay_copy_sync(src_server, dst_server, src_path, dst_path, src_paths=None,
                         progress_cb=None, cancel_event=None):
    """Chunked, auto-retrying, offset-resumable SFTP relay (sync; run in thread)."""
    if is_agent(src_server) or is_agent(dst_server):
        return None
    src_path = _normpath(src_path)
    dst_path = _normpath(dst_path)
    src_paths = [_normpath(str(p)) for p in (src_paths or []) if str(p).strip()]
    cancel = cancel_event or threading.Event()

    src_client = make_ssh_client(src_server)
    dst_client = make_ssh_client(dst_server)
    src_sftp = src_client.open_sftp()
    dst_sftp = dst_client.open_sftp()
    try:
        files = []
        if src_paths:
            dst_client.exec_command(f"mkdir -p {shlex.quote(dst_path)}")
            for sp in src_paths:
                if _sftp_is_dir(src_sftp, sp):
                    _sftp_collect_dir_files(src_sftp, sp, _joinpath(dst_path, _basename(sp)), files)
                else:
                    files.append((sp, _joinpath(dst_path, _basename(sp)), _sftp_size(src_sftp, sp)))
        else:
            is_dir = _sftp_is_dir(src_sftp, src_path)
            dst_is_dir = _sftp_is_dir(dst_sftp, dst_path)
            target = _joinpath(dst_path, _basename(src_path)) if dst_is_dir else dst_path
            if is_dir:
                _sftp_collect_dir_files(src_sftp, src_path, target, files)
            else:
                files.append((src_path, target, _sftp_size(src_sftp, src_path)))

        plan = []
        for sp, dp, size in files:
            parent = _parentpath(dp)
            if parent:
                dst_client.exec_command(f"mkdir -p {shlex.quote(parent)}")
            exists = 0
            try:
                st = dst_sftp.stat(dp)
                import stat as statmod
                if statmod.S_ISDIR(st.st_mode):
                    dp = _joinpath(dp, _basename(sp))
                    exists = 0
                else:
                    exists = int(st.st_size or 0)
            except Exception:
                exists = 0
            if exists > size:
                try:
                    dst_sftp.remove(dp)
                except Exception:
                    pass
                exists = 0
            plan.append([sp, dp, size, exists])

        total = sum(item[2] for item in plan)
        done_before = sum(item[3] for item in plan)
        attempt_no = [0]
        last_err = [""]

        def emit(done, bps, eta, phase="relay", message=""):
            if not progress_cb:
                return
            try:
                progress_cb({"bytes_done": int(done), "bytes_total": int(total),
                             "speed_bps": float(bps), "eta_sec": int(eta),
                             "phase": phase, "mode": "sftp-resumable",
                             "message": message or (f"попытка {attempt_no[0]}" if attempt_no[0] else "")})
            except Exception:
                pass

        emit(done_before, 0, 0, phase="init", message=f"{len(plan)} файл(ов)")

        for idx, (sp, dp, size, initial) in enumerate(plan):
            base_done = sum(item[2] for item in plan[:idx])
            error = None
            for attempt in range(1, RELAY_MAX_ATTEMPTS + 1):
                attempt_no[0] = attempt
                if cancel.is_set():
                    raise InterruptedError("cancelled")
                try:
                    try:
                        cur = int(dst_sftp.stat(dp).st_size)
                    except IOError:
                        cur = 0
                    if cur > size:
                        try: dst_sftp.remove(dp)
                        except Exception: pass
                        cur = 0
                    if cur == size:
                        emit(base_done + size, 0, 0, phase="skip", message="уже передано")
                        break
                    win = deque()
                    sent_this = 0
                    with src_sftp.open(sp, "rb") as rf, dst_sftp.open(dp, "ab") as wf:
                        if cur:
                            rf.seek(cur)
                        while True:
                            if cancel.is_set():
                                raise InterruptedError("cancelled")
                            b = rf.read(RELAY_CHUNK)
                            if not b:
                                break
                            wf.write(b)
                            sent_this += len(b)
                            now = time.monotonic()
                            win.append((now, len(b)))
                            while win and now - win[0][0] > 5:
                                win.popleft()
                            bps = (sum(x[1] for x in win) / max(0.2, now - win[0][0])) if win else 0
                            done = base_done + cur + sent_this
                            eta = int(max(0, total - done) / bps) if bps > 0 else 0
                            emit(done, bps, eta)
                    try:
                        final = int(dst_sftp.stat(dp).st_size)
                    except IOError:
                        final = cur + sent_this
                    if final < size:
                        raise RuntimeError(f"недописано {size - final} байт")
                    emit(base_done + size, 0, 0, phase="file-done",
                         message=f"{idx + 1}/{len(plan)}: {_basename(sp)}")
                    error = None
                    break
                except InterruptedError:
                    raise
                except Exception as e:
                    error = e
                    last_err[0] = str(e)
                    if attempt >= RELAY_MAX_ATTEMPTS:
                        break
                    # reconnect on drop
                    try: src_sftp.close()
                    except Exception: pass
                    try: src_client.close()
                    except Exception: pass
                    try: dst_sftp.close()
                    except Exception: pass
                    try: dst_client.close()
                    except Exception: pass
                    time.sleep(min(2 ** min(attempt - 1, 4), 15))
                    src_client = make_ssh_client(src_server)
                    dst_client = make_ssh_client(dst_server)
                    src_sftp = src_client.open_sftp()
                    dst_sftp = dst_client.open_sftp()
                    emit(base_done + _sftp_size(dst_sftp, dp), 0, 0, phase="retry",
                         message=f"переподключение {attempt}/{RELAY_MAX_ATTEMPTS}: {last_err[0][:120]}")
            if error is not None:
                raise RuntimeError(f"релей {src_server.get('name')} → {dst_server.get('name')}, "
                                   f"файл {_basename(sp)} (попыток {RELAY_MAX_ATTEMPTS}): {last_err[0]}")

        count = len(plan)
        target = plan[-1][1] if plan else dst_path
        if len(plan) > 1:
            target = _parentpath(plan[0][1]) or dst_path
        emit(total, 0, 0, phase="done", message="передача завершена")
        return {"ok": True, "copied_count": count, "target": target,
                "mode": "sftp-resumable", "bytes": total, "files": len(plan)}
    finally:
        for obj in (src_sftp, src_client, dst_sftp, dst_client):
            try: obj.close()
            except Exception: pass


async def _run_relay_copy(src_server, dst_server, src_path, dst_path, src_paths=None,
                          progress_cb=None, cancel_event=None):
    return await asyncio.to_thread(_run_relay_copy_sync, src_server, dst_server,
                                   src_path, dst_path, src_paths, progress_cb, cancel_event)


_RSYNC_PROGRESS_RE = re.compile(
    r"([\d][\d.,\s]*)\s+(\d+)%\s+([\d.,]+)\s*([KMGTP]?B)/s\s+(\d+:\d+(?::\d+)?)")


def _parse_rsync_progress(line, total=0):
    m = _RSYNC_PROGRESS_RE.search(line or "")
    if not m:
        return None
    # rsync may use locale separators: "403.586.736" or "403,586,736"
    raw_done = m.group(1).strip().replace(" ", "")
    done = int(re.sub(r"[.,]", "", raw_done))
    pct = int(m.group(2))
    speed = float(m.group(3).replace(",", ".")) * {"B": 1, "KB": 1024, "MB": 1024**2,
                                 "GB": 1024**3, "TB": 1024**4}.get(m.group(4), 1)
    parts = [int(x) for x in m.group(5).split(":")]
    eta = parts[0] * 3600 + parts[1] * 60 + (parts[2] if len(parts) > 2 else 0)
    # Never derive total from rsync's rounded integer percent: it makes the
    # displayed total/remaining grow within each percent bucket. Use the stable
    # size measured before the transfer (stat / du -sb) instead.
    total = int(total or 0)
    return {"bytes_done": done, "bytes_total": total, "speed_bps": speed,
            "eta_sec": eta, "phase": "rsync", "rsync_pct": pct}


# --- P2P rsync between SSH hosts (direct host->host, resumable, zero Python buffering) ---
P2P_KEY = os.environ.get("MCWEB_P2P_KEY", "/root/.ssh/mcweb-p2p_ed25519")
P2P_SELF_HOST = os.environ.get("MCWEB_P2P_SELF_HOST", "")
_p2p_probe_cache = {}   # (src_id, dst_id) -> (bool, ts)


def _p2p_endpoint(server):
    """Return (user, host, port) reachable from other hosts, or None for tunnel/agent."""
    if not server or is_agent(server):
        return None
    host = server.get("host") or "127.0.0.1"
    port = int(server.get("port") or 22)
    user = server.get("username") or "root"
    if host in ("127.0.0.1", "localhost"):
        # reverse-tunnel slots (non-22 ports on localhost) terminate on the mc-web host only
        if port != 22:
            return None
        host = P2P_SELF_HOST
        if not host:
            return None
    return (user, host, port)


def _p2p_ssh_opts(port):
    return ("ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o ConnectTimeout=10 "
            f"-i {shlex.quote(P2P_KEY)} -p {int(port)}")


async def _p2p_probe(src_server, dst_server):
    key = (int(src_server["id"]), int(dst_server["id"]))
    cached = _p2p_probe_cache.get(key)
    if cached and time.time() - cached[1] < 300:
        return cached[0]
    dst_ep = _p2p_endpoint(dst_server)
    if not _p2p_endpoint(src_server) or not dst_ep:
        _p2p_probe_cache[key] = (False, time.time())
        return False
    du, dh, dp = dst_ep
    inner = ("command -v rsync >/dev/null 2>&1 && " +
             _p2p_ssh_opts(dp) + " " + shlex.quote(f"{du}@{dh}") + " true")
    cmd = _ssh_cmd(src_server) + ["--", inner]
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd, stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
        await asyncio.wait_for(proc.wait(), timeout=20)
        ok = proc.returncode == 0
    except Exception:
        ok = False
    _p2p_probe_cache[key] = (ok, time.time())
    return ok


async def _run_p2p_copy(src_server, dst_server, src_path, dst_path, progress_cb=None, cancel_event=None):
    """Run rsync on src host, pushing directly to dst host over SSH."""
    dst_ep = _p2p_endpoint(dst_server)
    if not dst_ep:
        raise RuntimeError("P2P endpoint unavailable")
    du, dh, dp = dst_ep
    src_path = _normpath(src_path)
    dst_path = _normpath(dst_path)

    src_iface = await make_file_iface(src_server)
    try:
        st = await src_iface.stat(src_path)
        is_dir = bool(st.get("is_dir"))
        src_size = int(st.get("size") or 0)
    finally:
        await src_iface.close()
    if is_dir:
        src_size = 0
        try:
            du_proc = await asyncio.create_subprocess_exec(
                *(_ssh_cmd(src_server) + ["--", "du -sb " + shlex.quote(src_path)]),
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
            du_out, _ = await du_proc.communicate()
            src_size = int(du_out.split()[0])
        except Exception:
            pass
    if progress_cb:
        try:
            progress_cb({"bytes_done": 0, "bytes_total": src_size, "speed_bps": 0,
                         "eta_sec": 0, "phase": "rsync", "mode": "p2p-rsync",
                         "message": "rsync старт"})
        except Exception:
            pass

    dst_iface = await make_file_iface(dst_server)
    try:
        try:
            dst_is_dir = bool((await dst_iface.stat(dst_path)).get("is_dir"))
        except Exception:
            dst_is_dir = False
    finally:
        await dst_iface.close()

    base = _basename(src_path)
    if is_dir:
        parent = _parentpath(dst_path)
        target = _joinpath(dst_path, base) if dst_is_dir else dst_path
        # ensure parent exists; rsync creates the target directory itself
        if parent:
            d = await make_file_iface(dst_server)
            try:
                await d.mkdir(parent)
            finally:
                await d.close()
        src_arg = src_path.rstrip('/') + '/'
    else:
        target = _joinpath(dst_path, base) if dst_is_dir else dst_path
        parent = target.replace('\\', '/').rsplit('/', 1)[0] if '/' in target.replace('\\', '/') else ''
        if parent:
            d = await make_file_iface(dst_server)
            try:
                await d.mkdir(parent)
            finally:
                await d.close()
        src_arg = src_path

    inner_rsync = ("rsync -a --partial --info=progress2 -e " +
                   shlex.quote(_p2p_ssh_opts(dp)) + " -- " +
                   shlex.quote(src_arg) + " " +
                   shlex.quote(f"{du}@{dh}:{target}"))
    cmd = _ssh_cmd(src_server) + ["--", inner_rsync]
    proc = await asyncio.create_subprocess_exec(
        *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    tail = {"out": "", "err": ""}

    async def read_stream(stream, name):
        if not stream:
            return
        buf = ""
        while True:
            chunk = await stream.read(4096)
            if not chunk:
                break
            txt = chunk.decode("utf-8", errors="replace")
            tail[name] = (tail[name] + txt)[-1200:]
            buf += txt
            # rsync --info=progress2 uses \r to update one line
            parts = buf.replace("\r", "\n").split("\n")
            buf = parts[-1]  # keep incomplete fragment
            for part in parts[:-1]:
                line = part.strip()
                if not line:
                    continue
                if "%" in line and progress_cb:
                    try:
                        info = _parse_rsync_progress(line, total=src_size) or {}
                        info["mode"] = "p2p-rsync"
                        info["message"] = line
                        progress_cb(info)
                    except Exception:
                        pass

    async def watch_cancel():
        while proc.returncode is None:
            if cancel_event and cancel_event.is_set():
                try: proc.kill()
                except Exception: pass
                return
            await asyncio.sleep(1)

    watch_task = asyncio.create_task(watch_cancel())
    out_task = asyncio.create_task(read_stream(proc.stdout, "out"))
    err_task = asyncio.create_task(read_stream(proc.stderr, "err"))
    await proc.wait()
    watch_task.cancel()
    await out_task
    await err_task
    if cancel_event and cancel_event.is_set():
        raise InterruptedError("cancelled")
    if proc.returncode != 0:
        msg = (tail["err"] or tail["out"]).strip()[-800:]
        raise RuntimeError(f"P2P rsync failed (rc={proc.returncode}): {msg}")
    return {"ok": True, "copied_count": 1, "target": target,
            "mode": "p2p-rsync", "is_dir": is_dir}


async def api_fs_list(request):
    server_id = int(request.query.get('server_id', '0'))
    path = (request.query.get('path') or '').strip()
    server = db.get_server(server_id)
    if not server:
        return web.json_response({'error': 'server not found'}, status=404)
    if not path:
        path = default_fs_root(server)
    path = _normpath(path)
    iface = await make_file_iface(server)
    try:
        entries = await iface.listdir(path)
        items = []
        for e in entries:
            name = e.get('name')
            if not name or name in ('.', '..'):
                continue
            items.append({
                'name': name,
                'is_dir': bool(e.get('is_dir')),
                'size': int(e.get('size') or 0),
            })
        items.sort(key=lambda x: (0 if x['is_dir'] else 1, x['name'].lower()))
        return web.json_response({'path': path, 'parent': _parentpath(path), 'items': items})
    except Exception as e:
        return web.json_response({'error': str(e), 'path': path}, status=500)
    finally:
        await iface.close()


async def async_copy(src_server, dst_server, src_path, dst_path, progress_cb=None, cancel_event=None):
    """Generic file/dir copy between SSH and agent-backed servers."""
    if not is_agent(src_server) and not is_agent(dst_server):
        if await _p2p_probe(src_server, dst_server):
            return await _run_p2p_copy(src_server, dst_server, src_path, dst_path, progress_cb, cancel_event)
        # SSH->SSH resumable relay (works through tunnels, shows speed/ETA, retries drops)
        try:
            res = await _run_relay_copy(src_server, dst_server, src_path, dst_path,
                                        None, progress_cb, cancel_event)
            if res:
                return res
        except InterruptedError:
            raise
        except Exception:
            traceback.print_exc()
        # Fallback: stream via pipe (no Python buffering / no SFTP whole-file read).
        try:
            res = await _run_pipe_copy(src_server, dst_server, src_path, dst_path, progress_cb, cancel_event)
            if res:
                return res
        except Exception:
            # fall back to SFTP chunked
            traceback.print_exc()
    src = await make_file_iface(src_server)
    dst = await make_file_iface(dst_server)
    copied = []
    try:
        is_dir = False
        try:
            is_dir = (await src.stat(src_path))["is_dir"]
        except Exception:
            pass

        async def copy_file(sp, dp):
            parent = dp.replace('\\', '/').rsplit('/', 1)[0] if '/' in dp.replace('\\', '/') else ''
            if parent:
                await dst.mkdir(parent)
            await agents.copy_file_chunked(src, dst, sp, dp)
            copied.append(dp)

        async def copy_dir(sp, dp):
            await dst.mkdir(dp)
            for entry in await src.listdir(sp):
                name = entry["name"]
                if name in ('.', '..'):
                    continue
                cs = _joinpath(sp, name)
                cd = _joinpath(dp, name)
                if entry.get("is_dir"):
                    await copy_dir(cs, cd)
                else:
                    await copy_file(cs, cd)

        if is_dir:
            target = _joinpath(dst_path, _basename(_normpath(src_path)))
            await copy_dir(_normpath(src_path), target)
        else:
            dst_is_dir = False
            try:
                dst_is_dir = (await dst.stat(dst_path))["is_dir"]
            except Exception:
                pass
            target = _joinpath(dst_path, _basename(src_path)) if dst_is_dir else dst_path
            await copy_file(src_path, target)
        return {"ok": True, "copied_count": len(copied), "target": target, "mode": "sftp-chunked"}
    finally:
        await src.close()
        await dst.close()


async def async_copy_many(src_server, dst_server, src_paths, dst_path, progress_cb=None, cancel_event=None):
    """Copy multiple source paths (files/dirs) into dst_path directory."""
    if not is_agent(src_server) and not is_agent(dst_server):
        if await _p2p_probe(src_server, dst_server):
            di = await make_file_iface(dst_server)
            try:
                await di.mkdir(dst_path)
            finally:
                await di.close()
            copied = []
            for sp in src_paths:
                sp = _normpath(sp)
                if not sp:
                    continue
                res = await _run_p2p_copy(src_server, dst_server, sp, dst_path, progress_cb, cancel_event)
                copied.append(res.get("target", sp))
            return {"ok": True, "copied_count": len(copied), "target": dst_path,
                    "items": len(src_paths), "mode": "p2p-rsync"}
        try:
            return await _run_relay_copy(src_server, dst_server, "", dst_path, src_paths,
                                         progress_cb, cancel_event)
        except InterruptedError:
            raise
        except Exception:
            traceback.print_exc()
        # Fallback: stream each item via tar/cat pipe.
        try:
            dst_iface = await make_file_iface(dst_server)
            try:
                await dst_iface.mkdir(dst_path)
            finally:
                await dst_iface.close()
            copied = []
            for sp in src_paths:
                sp = _normpath(sp)
                if not sp:
                    continue
                res = await _run_pipe_copy(src_server, dst_server, sp, dst_path, progress_cb, cancel_event)
                copied.append(res.get("target", sp))
            return {"ok": True, "copied_count": len(copied), "target": dst_path, "items": len(src_paths), "mode": "ssh-pipe"}
        except Exception:
            traceback.print_exc()
            # fall back to SFTP chunked below

    src = await make_file_iface(src_server)
    dst = await make_file_iface(dst_server)
    copied = []
    try:
        # ensure dst exists as dir
        try:
            st = await dst.stat(dst_path)
            if not st.get("is_dir"):
                raise RuntimeError(f"Целевой путь не является каталогом: {dst_path}")
        except Exception:
            # try to create
            await dst.mkdir(dst_path)

        async def copy_file(sp, dp):
            parent = dp.replace('\\', '/').rsplit('/', 1)[0] if '/' in dp.replace('\\', '/') else ''
            if parent:
                await dst.mkdir(parent)
            await agents.copy_file_chunked(src, dst, sp, dp)
            copied.append(dp)

        async def copy_dir(sp, dp):
            await dst.mkdir(dp)
            for entry in await src.listdir(sp):
                name = entry["name"]
                if name in ('.', '..'):
                    continue
                cs = _joinpath(sp, name)
                cd = _joinpath(dp, name)
                if entry.get("is_dir"):
                    await copy_dir(cs, cd)
                else:
                    await copy_file(cs, cd)

        for sp in src_paths:
            sp = _normpath(sp)
            if not sp:
                continue
            st = await src.stat(sp)
            target = _joinpath(dst_path, _basename(sp))
            if st.get("is_dir"):
                await copy_dir(sp, target)
            else:
                await copy_file(sp, target)
        return {"ok": True, "copied_count": len(copied), "target": dst_path, "items": len(src_paths), "mode": "sftp-chunked"}
    finally:
        await src.close()
        await dst.close()


# --- copy jobs (visible progress/speed/ETA, retry/resume) ---
_copy_jobs = {}
_copy_jobs_lock = threading.Lock()
_copy_cancel = {}


def _human_bytes(n):
    n = float(n or 0)
    for unit in ("Б", "КБ", "МБ", "ГБ", "ТБ"):
        if abs(n) < 1024 or unit == "ТБ":
            return f"{n:.1f} {unit}" if unit != "Б" else f"{int(n)} {unit}"
        n /= 1024.0
    return f"{n:.1f} ТБ"


def _fmt_eta(sec):
    sec = int(sec or 0)
    if sec <= 0:
        return ""
    h, rem = divmod(sec, 3600)
    m, s = divmod(rem, 60)
    if h:
        return f"{h}ч {m:02d}м"
    if m:
        return f"{m}м {s:02d}с"
    return f"{s}с"


def _copy_job_snapshot(job_id):
    with _copy_jobs_lock:
        j = _copy_jobs.get(job_id)
        if j:
            return dict(j)
    j = db.get_copy_job(job_id)
    if j:
        with _copy_jobs_lock:
            _copy_jobs[job_id] = dict(j)
    return j


def _copy_job_update(job_id, **fields):
    with _copy_jobs_lock:
        j = _copy_jobs.setdefault(job_id, {"id": job_id})
        j.update(fields)
        snap = dict(j)
    db.save_copy_job(snap)
    return snap


async def _run_copy_job(job_id):
    j = _copy_job_snapshot(job_id)
    if not j:
        return
    src = db.get_server(int(j["src_server_id"]))
    dst = db.get_server(int(j["dst_server_id"]))
    if not src or not dst:
        _copy_job_update(job_id, status="error", error="сервер не найден",
                         finished_at=int(time.time()), phase="error")
        return
    src_paths = j.get("src_paths") or []
    src_path = j.get("src_path") or ""
    dst_path = j.get("dst_path") or ""
    cert_key = j.get("cert_key") or "local"
    cancel = _copy_cancel.setdefault(job_id, threading.Event())
    cancel.clear()
    _copy_job_update(job_id, status="running", started_at=int(time.time()),
                     finished_at=None, error="", phase="start",
                     attempts=int(j.get("attempts") or 0) + 1)

    last_save = [0.0]
    def on_progress(info):
        if isinstance(info, str):
            info = {"message": info, "phase": "progress"}
        info = dict(info or {})
        msg = info.get("message") or info.get("progress") or ""
        if not msg:
            done = int(info.get("bytes_done") or 0)
            total = int(info.get("bytes_total") or 0)
            bps = float(info.get("speed_bps") or 0)
            eta = int(info.get("eta_sec") or 0)
            if total:
                pct = min(100.0, done * 100.0 / max(1, total))
                msg = f"{_human_bytes(done)} / {_human_bytes(total)} ({pct:.1f}%)"
            elif done:
                msg = _human_bytes(done)
            if bps:
                msg += f" · {_human_bytes(bps)}/с"
            if eta:
                msg += f" · ETA {_fmt_eta(eta)}"
        patch = {
            "progress": msg,
            "phase": info.get("phase") or "copy",
            "mode": info.get("mode") or (j.get("mode") or ""),
            "bytes_done": int(info.get("bytes_done") or 0),
            "bytes_total": int(info.get("bytes_total") or 0),
            "speed_bps": float(info.get("speed_bps") or 0),
            "eta_sec": int(info.get("eta_sec") or 0),
        }
        cur = _copy_job_snapshot(job_id) or {}
        cur_total = int(cur.get("bytes_total") or 0)
        cur_done = int(cur.get("bytes_done") or 0)
        # Keep a stable total (stat/du-sb). Never replace it with a derived/zero value,
        # which makes "bytes left" grow and confuses the operator.
        if not patch["bytes_total"] and cur_total:
            patch["bytes_total"] = cur_total
        elif cur_total and patch["bytes_total"] and patch["bytes_total"] != cur_total:
            # prefer the larger stable/known total; don't jitter from rsync rounding
            patch["bytes_total"] = max(cur_total, patch["bytes_total"])
        if patch["bytes_total"] and patch["bytes_done"] > patch["bytes_total"]:
            patch["bytes_done"] = patch["bytes_total"]
        if not patch["bytes_done"] and cur_done and patch["phase"] not in ("done",):
            patch["bytes_done"] = cur_done
        now = time.monotonic()
        # throttle DB writes; always keep in-memory fresh
        with _copy_jobs_lock:
            jj = _copy_jobs.setdefault(job_id, {"id": job_id})
            jj.update(patch)
            snap = dict(jj)
        if now - last_save[0] >= 1.0 or patch.get("phase") in ("done","file-done","error","retry","init","skip"):
            last_save[0] = now
            db.save_copy_job(snap)

    try:
        if src_paths:
            res = await async_copy_many(src, dst, src_paths, dst_path, on_progress, cancel)
            db.audit(src["id"], src.get("name"), "copy", f"{len(src_paths)} items -> {dst.get('name')}:{dst_path}", cert_key)
        else:
            res = await async_copy(src, dst, src_path, dst_path, on_progress, cancel)
            db.audit(src["id"], src.get("name"), "copy", f"{src_path} -> {dst.get('name')}:{dst_path}", cert_key)
        final_j = _copy_job_snapshot(job_id) or {}
        bytes_done = (res or {}).get("bytes") or final_j.get("bytes_done") or 0
        bytes_total = (res or {}).get("bytes") or final_j.get("bytes_total") or 0
        if bytes_total and bytes_done < bytes_total:
            bytes_done = bytes_total
        _copy_job_update(job_id, status="done", result=res, finished_at=int(time.time()),
                         phase="done", progress="Готово", error="",
                         bytes_done=bytes_done, bytes_total=bytes_total,
                         speed_bps=0, eta_sec=0, mode=(res or {}).get("mode") or "")
    except InterruptedError:
        _copy_job_update(job_id, status="cancelled", error="остановлено пользователем",
                         finished_at=int(time.time()), phase="cancelled", speed_bps=0, eta_sec=0)
    except Exception as e:
        traceback.print_exc()
        _copy_job_update(job_id, status="error", error=str(e),
                         finished_at=int(time.time()), phase="error", speed_bps=0, eta_sec=0)


async def api_copy(request):
    data = await request.json()
    src_id = int(data.get("src_server_id"))
    dst_id = int(data.get("dst_server_id"))
    src_path = (data.get("src_path") or "").strip()
    dst_path = (data.get("dst_path") or "").strip()
    src_paths = data.get("src_paths") or []
    if isinstance(src_paths, str):
        src_paths = [p.strip() for p in src_paths.splitlines() if p.strip()]
    src_paths = [str(p).strip() for p in src_paths if str(p).strip()]
    if (not src_paths and not src_path) or not dst_path:
        return web.json_response({"error": "src_path/src_paths and dst_path required"}, status=400)
    src = db.get_server(src_id)
    dst = db.get_server(dst_id)
    if not src or not dst:
        return web.json_response({"error": "server not found"}, status=404)
    cert_key = cert_identity(request)
    background = bool(data.get("background", True))
    if not background:
        try:
            if src_paths:
                res = await async_copy_many(src, dst, src_paths, dst_path)
                db.audit(src_id, src.get("name"), "copy", f"{len(src_paths)} items -> {dst.get('name')}:{dst_path}", cert_key)
            else:
                res = await async_copy(src, dst, src_path, dst_path)
                db.audit(src_id, src.get("name"), "copy", f"{src_path} -> {dst.get('name')}:{dst_path}", cert_key)
            return web.json_response(res)
        except Exception as e:
            traceback.print_exc()
            return web.json_response({"ok": False, "error": str(e)}, status=500)

    job_id = "cp_" + uuid.uuid4().hex[:12]
    job = {
        "id": job_id, "status": "queued",
        "src_server_id": src_id, "dst_server_id": dst_id,
        "src_server_name": src.get("name"), "dst_server_name": dst.get("name"),
        "src_path": src_path, "dst_path": dst_path, "src_paths": src_paths,
        "cert_key": cert_key,
        "bytes_total": 0, "bytes_done": 0, "speed_bps": 0, "eta_sec": 0,
        "phase": "queued", "mode": "", "progress": "в очереди", "error": "",
        "result": None, "attempts": 0,
        "created_at": int(time.time()), "started_at": None, "updated_at": None, "finished_at": None,
    }
    _copy_job_update(job_id, **job)
    asyncio.create_task(_run_copy_job(job_id))
    return web.json_response({"ok": True, "job_id": job_id, "status": "queued", "background": True})


async def api_copy_job(request):
    job_id = request.match_info["id"]
    j = _copy_job_snapshot(job_id)
    if not j:
        return web.json_response({"error": "not found"}, status=404)
    return web.json_response(j)


async def api_copy_jobs(request):
    limit = int(request.query.get("limit", "40"))
    return web.json_response({"jobs": db.list_copy_jobs(limit=limit)})


async def api_copy_retry(request):
    job_id = request.match_info["id"]
    j = _copy_job_snapshot(job_id)
    if not j:
        return web.json_response({"error": "not found"}, status=404)
    if j.get("status") in ("running", "queued"):
        return web.json_response({"error": "уже выполняется"}, status=409)
    _copy_job_update(job_id, status="queued", error="", finished_at=None,
                     phase="queued", progress="перезапуск...", speed_bps=0, eta_sec=0)
    asyncio.create_task(_run_copy_job(job_id))
    return web.json_response({"ok": True, "job_id": job_id, "status": "queued"})


async def api_copy_cancel(request):
    job_id = request.match_info["id"]
    j = _copy_job_snapshot(job_id)
    if not j:
        return web.json_response({"error": "not found"}, status=404)
    ev = _copy_cancel.setdefault(job_id, threading.Event())
    ev.set()
    _copy_job_update(job_id, status="cancelling", phase="cancel",
                     progress="останавливаю...", error="")
    return web.json_response({"ok": True, "job_id": job_id, "status": "cancelling"})


async def api_copy_delete(request):
    job_id = request.match_info["id"]
    j = _copy_job_snapshot(job_id)
    if not j:
        return web.json_response({"error": "not found"}, status=404)
    if j.get("status") in ("running", "queued", "cancelling"):
        return web.json_response({"error": "сначала остановите задачу"}, status=409)
    db.delete_copy_job(job_id)
    _copy_cancel.pop(job_id, None)
    return web.json_response({"ok": True, "id": job_id})


async def api_copy_clear(request):
    keep = max(0, int(request.query.get("keep", "20")))
    jobs = db.list_copy_jobs(limit=1000)
    # jobs are ordered newest-first; keep the newest `keep` finished ones, delete older
    finished = [j for j in jobs if j.get("status") not in ("running", "queued", "cancelling")]
    removed = 0
    for j in finished[keep:]:
        db.delete_copy_job(j["id"])
        _copy_cancel.pop(j["id"], None)
        removed += 1
    return web.json_response({"ok": True, "removed": removed})


# --- WireGuard clients (console-managed NAT clients) ---

async def api_wg_status(request):
    try:
        return web.json_response(await asyncio.to_thread(wg.status))
    except Exception as e:
        return web.json_response({"error": str(e)}, status=500)


async def api_wg_add(request):
    data = await request.json()
    name = (data.get("name") or "").strip()[:64]
    note = (data.get("note") or "").strip()[:200]
    allowed = (data.get("allowed_ips") or "").strip()
    endpoint = (data.get("endpoint") or "").strip()
    if allowed and not re.match(r"^[0-9./, ]+$", allowed):
        return web.json_response({"error": "allowed_ips: только CIDR"}, status=400)
    if endpoint and not re.match(r"^[A-Za-z0-9._-]+:\d{2,5}$", endpoint):
        return web.json_response({"error": "endpoint: формат host:port"}, status=400)
    cert_key = cert_identity(request)
    try:
        res = await asyncio.to_thread(wg.add_client, name, note, cert_key, allowed or None, endpoint or None)
    except Exception as e:
        traceback.print_exc()
        return web.json_response({"error": str(e)}, status=500)
    server_id = None
    if data.get("create_server"):
        srv = {
            "name": (data.get("server_name") or name or ("wg-" + res["ip"])).strip()[:64],
            "type": "ssh", "host": res["ip"],
            "port": int(data.get("server_port") or 22),
            "username": (data.get("server_user") or "root").strip()[:64],
            "auth": "key", "key_path": (data.get("server_key") or "").strip()[:200] or None,
            "os_type": "linux", "meta": "{}",
        }
        server_id = db.upsert_server(srv)
        wg.set_server_id(res["id"], server_id)
    db.audit(0, "wg", "wg:add",
             f"{res['name']} {res['ip']}" + (f" -> server #{server_id}" if server_id else ""), cert_key)
    res["server_id"] = server_id
    res["ok"] = True
    return web.json_response(res)


async def api_wg_settings(request):
    data = await request.json()
    patch = {}
    for key in ("endpoint", "client_allowed_ips", "server_public_key"):
        if key in data:
            val = str(data.get(key) or "").strip()
            if key == "endpoint" and val and not re.match(r"^[A-Za-z0-9._-]+:\d{2,5}$", val):
                return web.json_response({"error": "endpoint: формат host:port"}, status=400)
            if key == "client_allowed_ips" and val and not re.match(r"^[0-9./, ]+$", val):
                return web.json_response({"error": "client_allowed_ips: только CIDR"}, status=400)
            if key == "server_public_key" and val and not re.match(r"^[A-Za-z0-9+/]{43}=$", val):
                return web.json_response({"error": "server_public_key: некорректный ключ"}, status=400)
            patch[key] = val
    settings = await asyncio.to_thread(wg.save_settings, patch) if patch else wg.get_all_settings()
    if patch:
        db.audit(0, "wg", "wg:settings", ", ".join(sorted(patch.keys())), cert_identity(request))
    return web.json_response({"ok": True, "settings": settings})


async def api_wg_revoke(request):
    cid = int(request.match_info["id"])
    cert_key = cert_identity(request)
    try:
        res = await asyncio.to_thread(wg.revoke_client, cid, "", cert_key)
    except KeyError as e:
        return web.json_response({"error": str(e)}, status=404)
    except Exception as e:
        traceback.print_exc()
        return web.json_response({"error": str(e)}, status=500)
    db.audit(0, "wg", "wg:revoke", f"{res['ip']} {res['pubkey'][:12]}", cert_key)
    return web.json_response({"ok": True, **res})


# --- enrollment (Day 3) ---

ENROLL_HTML = r"""<!doctype html>
<html lang="ru">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>mc-web enrollment</title>
  <style>
    body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#0b1220;color:#e8eef7;margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px}
    .card{width:min(560px,100%);background:#121c2b;border:1px solid #29405f;border-radius:14px;padding:24px;box-shadow:0 10px 30px rgba(0,0,0,.35)}
    h1{margin:0 0 8px;font-size:24px} p{color:#9fb2c9;line-height:1.45}
    label{display:block;margin:14px 0 6px;color:#c9d7e8}
    input{width:100%;box-sizing:border-box;padding:14px 12px;border-radius:10px;border:1px solid #35506f;background:#09111b;color:#eef5ff;font-size:18px;letter-spacing:2px;text-transform:uppercase}
    button,.btn{display:inline-block;margin-top:14px;padding:12px 16px;border-radius:10px;border:1px solid #3a6ea5;background:#1a3a5c;color:#fff;font-size:15px;cursor:pointer;text-decoration:none}
    button:hover,.btn:hover{background:#24507d}
    .muted{color:#9fb2c9;font-size:13px;margin-top:12px}
    .ok{color:#7ee2a0} .err{color:#ff9b9b} .warn{color:#ffd37a}
    .code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace}
    .hidden{display:none}
  </style>
</head>
<body>
  <div class="card">
    <h1>Получить сертификат</h1>
    <p>Введите одноразовый код, который показан на доверенном телефоне в mc-web. После подтверждения на телефоне здесь появится кнопка скачивания сертификата <span class="code">.p12</span>.</p>
    <label for="code">Код</label>
    <input id="code" placeholder="K7M4-Q2WP-9N3D-8T6A" autocomplete="one-time-code" />
    <button id="claimBtn">Продолжить</button>
    <div id="msg" class="muted"></div>
    <div id="after" class="hidden">
      <p id="statusLine" class="warn"></p>
      <p class="muted">Пароль от <span class="code">.p12</span> показывается только на телефоне (там же, где был выдан код). На этом компьютере пароль не отображается.</p>
      <a id="downloadBtn" class="btn hidden" href="#">Скачать сертификат (.p12)</a>
    </div>
  </div>
<script>
const $ = (id) => document.getElementById(id);
let token = null;
let poll = null;

function setMsg(text, cls='muted'){ const el=$('msg'); el.className=cls; el.textContent=text; }

async function claim(){
  const code = $('code').value.trim();
  if(!code){ setMsg('Введите код', 'err'); return; }
  $('claimBtn').disabled = true;
  setMsg('Проверяю код...');
  try{
    const r = await fetch('/api/enroll/claim', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({code})});
    const d = await r.json();
    if(!r.ok) throw new Error(d.error || ('HTTP '+r.status));
    token = d.token;
    $('after').classList.remove('hidden');
    $('downloadBtn').classList.add('hidden');
    setMsg('Код принят. Подтвердите выдачу на телефоне.', 'ok');
    updateStatus(d.status, d);
    if(poll) clearInterval(poll);
    poll = setInterval(checkStatus, 2000);
    checkStatus();
  }catch(e){
    setMsg('Ошибка: ' + e.message, 'err');
  }finally{
    $('claimBtn').disabled = false;
  }
}

function updateStatus(status, d){
  const line = $('statusLine');
  if(status === 'pending'){
    line.className='warn';
    line.textContent='Ожидание подтверждения на телефоне...';
    $('downloadBtn').classList.add('hidden');
  } else if(status === 'approved'){
    line.className='ok';
    line.textContent='Подтверждено. Можно скачать сертификат (один раз).';
    const a = $('downloadBtn');
    a.href = '/api/enroll/download?token=' + encodeURIComponent(token);
    a.classList.remove('hidden');
  } else if(status === 'consumed'){
    line.className='ok';
    line.textContent='Сертификат уже скачан. Если нужно повторно — запросите новый код.';
    $('downloadBtn').classList.add('hidden');
    if(poll) clearInterval(poll);
  } else if(status === 'denied'){
    line.className='err';
    line.textContent='Запрос отклонён на телефоне.';
    $('downloadBtn').classList.add('hidden');
    if(poll) clearInterval(poll);
  } else if(status === 'expired'){
    line.className='err';
    line.textContent='Код истёк. Запросите новый код на телефоне.';
    $('downloadBtn').classList.add('hidden');
    if(poll) clearInterval(poll);
  } else {
    line.className='muted';
    line.textContent='Статус: ' + status;
  }
}

async function checkStatus(){
  if(!token) return;
  try{
    const r = await fetch('/api/enroll/status?token=' + encodeURIComponent(token));
    const d = await r.json();
    if(!r.ok) throw new Error(d.error || ('HTTP '+r.status));
    updateStatus(d.status, d);
  }catch(e){
    // silent polling errors
  }
}

$('claimBtn').addEventListener('click', claim);
$('code').addEventListener('keydown', (e)=>{ if(e.key==='Enter') claim(); });
$('code').addEventListener('input', ()=>{ $('code').value = $('code').value.toUpperCase(); });
</script>
</body>
</html>"""


async def api_enroll_page(request):
    return web.Response(text=ENROLL_HTML, content_type="text/html", charset="utf-8")


async def api_enroll_claim(request):
    try:
        data = await request.json()
    except Exception:
        return web.json_response({"error": "bad json"}, status=400)
    code = (data.get("code") or "").strip()
    if not code:
        return web.json_response({"error": "code required"}, status=400)
    ip = request.headers.get("X-Real-IP") or request.remote or ""
    res = await asyncio.to_thread(enroll.claim_code, code, ip)
    if not res:
        # generic message to avoid code probing
        return web.json_response({"error": "код не найден, истёк или уже использован"}, status=404)
    return web.json_response(res)


async def api_enroll_status(request):
    token = (request.query.get("token") or "").strip()
    if not token:
        return web.json_response({"error": "token required"}, status=400)
    st = await asyncio.to_thread(enroll.public_status, token)
    if not st:
        return web.json_response({"error": "not found"}, status=404)
    return web.json_response(st)


async def api_enroll_download(request):
    token = (request.query.get("token") or "").strip()
    if not token:
        return web.json_response({"error": "token required"}, status=400)
    res, err = await asyncio.to_thread(enroll.consume_download, token)
    if err:
        status = 404 if err == "not found" else 409
        return web.json_response({"error": err}, status=status)
    name = (res.get("cert_name") or "cert") + ".p12"
    return web.FileResponse(path=res["p12_path"], headers={
        "Content-Disposition": f'attachment; filename="{name}"'
    })


async def api_enroll_create(request):
    data = await request.json()
    name = (data.get("name") or "device").strip()[:48]
    kind = (data.get("kind") or "trusted").strip().lower()
    try:
        ttl = _parse_ttl_seconds(data)
    except Exception:
        return web.json_response({"error": "bad ttl"}, status=400)
    by = cert_identity(request)
    try:
        res = await asyncio.to_thread(enroll.create_enrollment, name, kind, ttl, by)
    except Exception as e:
        traceback.print_exc()
        return web.json_response({"error": str(e)}, status=500)
    return web.json_response({"ok": True, "enrollment": res})


async def api_enroll_list(request):
    rows = await asyncio.to_thread(enroll.list_enrollments, int(request.query.get("limit", "50")))
    return web.json_response({"enrollments": rows})


async def api_enroll_approve(request):
    eid = request.match_info["id"]
    by = cert_identity(request)
    try:
        res = await asyncio.to_thread(enroll.approve, eid, by)
    except KeyError as e:
        return web.json_response({"error": str(e)}, status=404)
    except Exception as e:
        traceback.print_exc()
        return web.json_response({"error": str(e)}, status=400)
    return web.json_response({"ok": True, "enrollment": res})


async def api_enroll_deny(request):
    eid = request.match_info["id"]
    by = cert_identity(request)
    res = await asyncio.to_thread(enroll.deny, eid, by)
    if not res:
        return web.json_response({"error": "not found"}, status=404)
    return web.json_response({"ok": True, "enrollment": res})


# --- cert lifecycle (Day 2 MVP) ---

def _parse_ttl_seconds(data):
    # accepts ttl_seconds or ttl_value+ttl_unit
    if data.get("ttl_seconds") is not None:
        return int(data.get("ttl_seconds"))
    val = int(data.get("ttl_value") or 0)
    unit = (data.get("ttl_unit") or "minutes").lower()
    if unit.startswith("min"):
        return val * 60
    if unit.startswith("hour") or unit.startswith("h"):
        return val * 3600
    if unit.startswith("day") or unit.startswith("d"):
        return val * 86400
    return val


async def api_certs_list(request):
    status = request.query.get("status")
    rows = await asyncio.to_thread(certs.list_certs, status)
    return web.json_response({"certs": rows})


async def api_certs_issue(request):
    data = await request.json()
    name = (data.get("name") or "").strip()[:64]
    kind = (data.get("kind") or "guest").strip().lower()
    if kind not in ("trusted", "guest", "rescue"):
        return web.json_response({"error": "kind: trusted|guest|rescue"}, status=400)
    if not name:
        return web.json_response({"error": "name required"}, status=400)
    try:
        ttl = _parse_ttl_seconds(data)
    except Exception:
        return web.json_response({"error": "bad ttl"}, status=400)
    if kind == "guest" and not (60 <= ttl <= 24 * 3600):
        return web.json_response({"error": "guest TTL: 1 минута .. 24 часа"}, status=400)
    if kind == "trusted" and not (3600 <= ttl <= 180 * 86400):
        return web.json_response({"error": "trusted TTL: 1 час .. 180 дней"}, status=400)
    if kind == "rescue" and not (86400 <= ttl <= 366 * 86400):
        return web.json_response({"error": "rescue TTL: 1 .. 366 дней"}, status=400)
    by = cert_identity(request)
    try:
        res = await asyncio.to_thread(certs.issue_cert, name, kind, ttl, by, None)
    except Exception as e:
        traceback.print_exc()
        return web.json_response({"error": str(e)}, status=500)
    # don't leak p12 path internals more than needed; but keep for download endpoint
    return web.json_response({"ok": True, "cert": res})


async def api_certs_revoke(request):
    cid = int(request.match_info["id"])
    data = {}
    try:
        data = await request.json()
    except Exception:
        pass
    reason = (data.get("reason") or "keyCompromise").strip()[:64]
    by = cert_identity(request)
    try:
        row = await asyncio.to_thread(certs.revoke_cert, cid, reason, by, None)
    except KeyError as e:
        return web.json_response({"error": str(e)}, status=404)
    except Exception as e:
        traceback.print_exc()
        return web.json_response({"error": str(e)}, status=500)
    # close active ws for this cert
    await _ws_close_for(cert_key=row.get("cert_key",""), serial=row.get("serial",""), reason="отозван")
    return web.json_response({"ok": True, "cert": row})


async def api_certs_reissue(request):
    cid = int(request.match_info["id"])
    by = cert_identity(request)
    try:
        res = await asyncio.to_thread(certs.reissue_cert, cid, by)
    except KeyError as e:
        return web.json_response({"error": str(e)}, status=404)
    except Exception as e:
        traceback.print_exc()
        return web.json_response({"error": str(e)}, status=500)
    # close WS for old cert (revoke_cert inside reissue handled DB+CRL; close WS here too)
    old = res.get("revoked_old") or {}
    if isinstance(old, dict):
        await _ws_close_for(cert_key=old.get("cert_key",""), serial=old.get("serial",""), reason="перевыпущен")
    return web.json_response({"ok": True, "cert": res})


async def api_certs_download(request):
    cid = int(request.match_info["id"])
    row = await asyncio.to_thread(certs.get_cert, cid)
    if not row:
        return web.json_response({"error": "not found"}, status=404)
    p12 = row.get("p12_path") or ""
    if not p12 or not os.path.exists(p12):
        return web.json_response({"error": "p12 file not found"}, status=404)
    return web.FileResponse(path=p12, headers={
        "Content-Disposition": f'attachment; filename="{os.path.basename(p12)}"'
    })


async def _cert_expiry_watcher(app):
    while True:
        try:
            expired = await asyncio.to_thread(certs.list_certs, "active")
            now = int(time.time())
            for row in expired:
                na = int(row.get("not_after") or 0)
                if na and na < now:
                    await asyncio.to_thread(certs.mark_expired)
                    db.audit(0, "ca", "ca:expired", f"{row.get('name','')} serial={row.get('serial','')}", "")
                    await _ws_close_for(cert_key=row.get("cert_key",""), serial=row.get("serial",""), reason="истёк")
        except asyncio.CancelledError:
            return
        except Exception:
            pass
        await asyncio.sleep(15)


# --- system actions: Linux (SSH) + Windows (agent) ---

WIN_PREFIX = "$OutputEncoding=[Console]::OutputEncoding=[Text.UTF8Encoding]::new(); "


def win_ps_quote(s):
    return "'" + str(s).replace("'", "''") + "'"


async def win_services_list(agent_id):
    script = WIN_PREFIX + """
Get-Service | Select-Object -First 200 | ForEach-Object {
  "{0}`t{1}`t{2}" -f $_.Name, $_.Status, $_.DisplayName
}
"""
    res = await agent_exec(agent_id, script, timeout=30)
    items = []
    for line in res["out"].splitlines():
        parts = line.split("\t")
        if len(parts) >= 3:
            items.append({"name": parts[0], "load": parts[1], "active": parts[2]})
        elif line.strip():
            items.append({"name": line.strip(), "load": "", "active": ""})
    return {"ok": True, "items": items, "err": res["err"]}


async def win_service_action(agent_id, service, action):
    if action not in ("restart", "start", "stop", "status"):
        return {"ok": False, "error": "bad action"}
    if not service or any(c in service for c in "'\r\n`"):
        return {"ok": False, "error": "bad service name"}
    q = win_ps_quote(service)
    act = {
        "start": f"Start-Service -Name {q}",
        "stop": f"Stop-Service -Name {q} -Force",
        "restart": f"Restart-Service -Name {q} -Force",
        "status": "$null",
    }[action]
    script = WIN_PREFIX + f"""
try {{ {act}; $err = '' }} catch {{ $err = $_.Exception.Message }}
$s = Get-Service -Name {q} -ErrorAction SilentlyContinue
Write-Output ("STATE=" + $(if ($s) {{ $s.Status }} else {{ 'NotFound' }}))
if ($err) {{ Write-Output ("ERROR=" + $err) }}
"""
    res = await agent_exec(agent_id, script, timeout=60)
    return {"ok": "ERROR=" not in res["out"], "rc": res["rc"], "out": res["out"], "err": res["err"]}


async def win_logs(agent_id, unit=None, lines=100, grep=None):
    lines = max(10, min(int(lines or 100), 1000))
    qunit = win_ps_quote(unit) if unit else "$null"
    qgrep = win_ps_quote(grep) if grep else "$null"
    script = WIN_PREFIX + f"""
$lines = {lines}
$unit = {qunit}
$grep = {qgrep}
if ($unit -and (Test-Path -LiteralPath $unit)) {{
  $raw = Get-Content -LiteralPath $unit -Tail $lines
}} elseif ($unit) {{
  $ev = Get-WinEvent -LogName $unit -MaxEvents ($lines * 3) -ErrorAction SilentlyContinue
  $raw = $ev | ForEach-Object {{ "{{0:yyyy-MM-dd HH:mm:ss}} [{{1}}] {{2}}: {{3}}" -f $_.TimeCreated, $_.Id, $_.ProviderName, ($_.Message -replace '\\s+',' ') }}
}} else {{
  $ev = Get-WinEvent -FilterHashtable @{{LogName=@('System','Application'); StartTime=(Get-Date).AddHours(-12)}} -ErrorAction SilentlyContinue
  $raw = $ev | Sort-Object TimeCreated | Select-Object -Last $lines | ForEach-Object {{ "{{0:yyyy-MM-dd HH:mm:ss}} [{{1}}] {{2}}: {{3}}" -f $_.TimeCreated, $_.Id, $_.ProviderName, ($_.Message -replace '\\s+',' ') }}
}}
if ($grep) {{ $raw = $raw | Where-Object {{ $_ -like ("*" + $grep + "*") }} }}
$raw | Select-Object -Last $lines
"""
    res = await agent_exec(agent_id, script, timeout=60)
    return {"ok": True, "rc": res["rc"], "out": res["out"][-200000:], "err": res["err"]}


async def win_monitor(agent_id):
    script = WIN_PREFIX + """
$os = Get-CimInstance Win32_OperatingSystem
$cpu = Get-CimInstance Win32_Processor
echo '===HOST==='
hostname
[Environment]::OSVersion.VersionString
echo '===UPTIME==='
$up = (Get-Date) - $os.LastBootUpTime
"Uptime: {0}d {1}h {2}m" -f $up.Days, $up.Hours, $up.Minutes
echo '===LOAD==='
"CPU load: {0}%" -f (($cpu | Measure-Object LoadPercentage -Average).Average)
echo '===MEM==='
"Total: {0:N0} MB" -f ($os.TotalVisibleMemorySize / 1024)
"Free : {0:N0} MB" -f ($os.FreePhysicalMemory / 1024)
"Used : {0:N0} MB" -f (($os.TotalVisibleMemorySize - $os.FreePhysicalMemory) / 1024)
echo '===DISK==='
Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | ForEach-Object {
  "{0} {1:N0}MB free / {2:N0}MB" -f $_.DeviceID, ($_.FreeSpace/1MB), ($_.Size/1MB)
}
echo '===TOPCPU==='
Get-Process | Sort-Object CPU -Descending | Select-Object -First 8 Name,Id,CPU | Format-Table -AutoSize | Out-String
echo '===TOPMEM==='
Get-Process | Sort-Object WorkingSet64 -Descending | Select-Object -First 8 Name,Id,@{N='MB';E={[math]::Round($_.WorkingSet64/1MB,1)}} | Format-Table -AutoSize | Out-String
echo '===NET==='
Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -ne '127.0.0.1' } | Select-Object InterfaceAlias,IPAddress | Format-Table -AutoSize | Out-String
echo '===END==='
"""
    res = await agent_exec(agent_id, script, timeout=60)
    sections, current, buf = {}, None, []
    for line in res["out"].splitlines():
        if line.startswith('===') and line.endswith('==='):
            if current:
                sections[current] = "\n".join(buf).strip()
            current, buf = line.strip('='), []
        else:
            buf.append(line)
    if current:
        sections[current] = "\n".join(buf).strip()
    return {"ok": True, "sections": sections, "raw": res["out"], "err": res["err"]}


def linux_services_list(server):
    # list systemd services
    cmd = "systemctl list-units --type=service --all --no-pager --no-legend | awk '{print $1\"\t\"$3\"\t\"$4}' | head -200"
    rc, out, err = ssh_exec(server, cmd, timeout=20)
    items = []
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) >= 3:
            items.append({"name": parts[0], "load": parts[1], "active": parts[2]})
        elif line.strip():
            items.append({"name": line.strip(), "load": "", "active": ""})
    return {"ok": rc == 0, "items": items, "err": err}


def linux_service_action(server, service, action):
    if action not in ("restart", "start", "stop", "status"):
        return {"ok": False, "error": "bad action"}
    if not service or any(c in service for c in ';&|$`\\n'):
        return {"ok": False, "error": "bad service name"}
    cmd = f"systemctl {action} {shlex.quote(service)} 2>&1; echo '---'; systemctl is-active {shlex.quote(service)} 2>&1"
    rc, out, err = ssh_exec(server, cmd, timeout=30)
    return {"ok": rc == 0 or action == "status", "rc": rc, "out": out, "err": err}


def linux_logs(server, unit=None, lines=100, grep=None):
    lines = max(10, min(int(lines or 100), 1000))
    if unit:
        if any(c in unit for c in ';&|$`\\n'):
            return {"ok": False, "error": "bad unit"}
        cmd = f"journalctl -u {shlex.quote(unit)} -n {lines} --no-pager 2>&1"
    else:
        cmd = f"journalctl -n {lines} --no-pager 2>&1"
    if grep:
        # safe grep
        cmd += f" | grep -F -- {shlex.quote(grep)} | tail -n {lines}"
    rc, out, err = ssh_exec(server, cmd, timeout=30)
    return {"ok": True, "rc": rc, "out": out[-200000:], "err": err}


def linux_monitor(server):
    script = r"""
echo '===HOST==='
hostname
echo '===UPTIME==='
uptime
echo '===LOAD==='
cat /proc/loadavg 2>/dev/null
echo '===MEM==='
free -m 2>/dev/null
echo '===DISK==='
df -hT -x tmpfs -x devtmpfs 2>/dev/null | head -20
echo '===TOPCPU==='
ps aux --sort=-%cpu | head -8
echo '===TOPMEM==='
ps aux --sort=-%mem | head -8
echo '===NET==='
ip -brief addr 2>/dev/null | head -20
echo '===END==='
"""
    rc, out, err = ssh_exec(server, script, timeout=20)
    sections = {}
    current = None
    buf = []
    for line in out.splitlines():
        if line.startswith('===') and line.endswith('==='):
            if current:
                sections[current] = "\n".join(buf).strip()
            current = line.strip('=')
            buf = []
        else:
            buf.append(line)
    if current:
        sections[current] = "\n".join(buf).strip()
    return {"ok": rc == 0, "sections": sections, "raw": out, "err": err}


async def api_services(request):
    sid = int(request.match_info["id"])
    server = db.get_server(sid)
    if not server:
        return web.json_response({"error": "not found"}, status=404)
    try:
        if is_agent(server):
            res = await win_services_list(server["agent_id"])
        else:
            res = await asyncio.get_event_loop().run_in_executor(None, linux_services_list, server)
        return web.json_response(res)
    except Exception as e:
        return web.json_response({"ok": False, "error": str(e)}, status=500)


async def api_service_action(request):
    sid = int(request.match_info["id"])
    server = db.get_server(sid)
    if not server:
        return web.json_response({"error": "not found"}, status=404)
    data = await request.json()
    service = data.get("service", "")
    action = data.get("action", "status")
    try:
        if is_agent(server):
            res = await win_service_action(server["agent_id"], service, action)
        else:
            res = await asyncio.get_event_loop().run_in_executor(None, linux_service_action, server, service, action)
        db.audit(sid, server["name"], f"service:{action}", service, cert_identity(request))
        return web.json_response(res)
    except Exception as e:
        return web.json_response({"ok": False, "error": str(e)}, status=500)


async def api_logs(request):
    sid = int(request.match_info["id"])
    server = db.get_server(sid)
    if not server:
        return web.json_response({"error": "not found"}, status=404)
    unit = request.query.get("unit")
    lines = request.query.get("lines", "120")
    grep = request.query.get("grep")
    try:
        if is_agent(server):
            res = await win_logs(server["agent_id"], unit, lines, grep)
        else:
            res = await asyncio.get_event_loop().run_in_executor(None, linux_logs, server, unit, lines, grep)
        return web.json_response(res)
    except Exception as e:
        return web.json_response({"ok": False, "error": str(e)}, status=500)


async def api_monitor(request):
    sid = int(request.match_info["id"])
    server = db.get_server(sid)
    if not server:
        return web.json_response({"error": "not found"}, status=404)
    try:
        if is_agent(server):
            res = await win_monitor(server["agent_id"])
        else:
            res = await asyncio.get_event_loop().run_in_executor(None, linux_monitor, server)
        return web.json_response(res)
    except Exception as e:
        return web.json_response({"ok": False, "error": str(e)}, status=500)


# --- security audit (stage 1: read-only collection + fingerprints) ---

async def api_audit_run(request):
    try:
        data = await request.json()
    except Exception:
        data = {}
    sid = int(data.get("server_id") or 0)
    accept = bool(data.get("accept_baseline", False))
    server = db.get_server(sid)
    if not server:
        return web.json_response({"ok": False, "error": "server not found"}, status=404)
    t0 = time.time()
    try:
        data = await request.json()
    except Exception:
        data = {}
    force_feeds = bool(data.get("refresh_feeds", False))
    sections, err = await audit.collect(server, ssh_exec, agent_exec)
    if not sections:
        return web.json_response({"ok": False, "error": err or "сбор данных не удалось"}, status=500)

    # keep watched package set up to date before feed refresh/matching
    pkgs = feeds.parse_packages(sections.get("PACKAGES", ""))
    if pkgs:
        await asyncio.to_thread(db.update_watched_packages, pkgs.keys())
    cache = {r["name"]: r for r in db.get_feed_cache()}
    need_core = force_feeds or any(not cache.get(n) or cache[n]["status"] != "ok" for n in ("kev", "epss", "debian", "ubuntu"))
    if need_core:
        # first-time indexing of ~105 MB Debian + ~462 MB Ubuntu takes ~1-3 min
        try:
            await asyncio.wait_for(feeds.refresh(force=force_feeds), timeout=240)
        except Exception as e:
            err = (err + "; " if err else "") + "обновление фидов: " + str(e)[:200]
    elif any(not cache.get(n) or cache[n]["status"] != "ok" or
             time.time() - (cache[n]["fetched_at"] or 0) > feeds.TTL.get(n, 86400)
             for n in ("nvd", "ghsa")):
        asyncio.create_task(feeds.refresh(only=("nvd", "ghsa")))
    else:
        asyncio.create_task(asyncio.to_thread(feeds.enrich_priority_cves, 12))

    baselines = db.get_baselines(sid)
    base_sections = {b["section"] for b in baselines}
    status = audit.section_status(sections, baselines)
    feed_findings, feed_meta = await asyncio.to_thread(feeds.analyze_host, sections, server)
    findings = audit.analyze(sections, baselines, server, feed_findings)
    counts = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    to_save = list(sections.keys()) if accept else [k for k in sections if k not in base_sections]
    elapsed_ms = int((time.time() - t0) * 1000)
    summary = {
        "counts": counts,
        "total": len(findings),
        "initialized": to_save,
        "accepted": accept,
        "first_run": not bool(baselines),
        "sections": {k: {"fingerprint": v["fingerprint"], "status": v["status"]} for k, v in status.items()},
        "feeds": {k: v for k, v in feed_meta.items() if k != "feeds"},
    }
    rid = db.create_audit_run(sid, server["name"], ok=1, elapsed_ms=elapsed_ms,
                              summary=summary, error=err, sections=sections)
    for name in to_save:
        db.save_baseline(sid, name, status[name]["fingerprint"],
                         audit.canon(sections[name]), rid)
    db.save_findings(rid, sid, findings)
    db.audit(sid, server["name"], "audit:run",
             f"{len(findings)} findings ({feed_meta.get('vulns', 0)} vulns, {feed_meta.get('kev', 0)} KEV), "
             f"{len(to_save)} baselines, {elapsed_ms}ms", cert_identity(request))
    return web.json_response({
        "ok": True, "run_id": rid, "server_id": sid, "server_name": server["name"],
        "elapsed_ms": elapsed_ms, "collect_error": err,
        "first_run": summary["first_run"], "initialized": to_save,
        "accepted": accept, "counts": counts, "sections": status, "findings": findings,
        "feeds": feed_meta,
    })


async def api_audit_accept(request):
    try:
        data = await request.json()
    except Exception:
        data = {}
    sid = int(data.get("server_id") or 0)
    rid = int(data.get("run_id") or 0)
    server = db.get_server(sid)
    run = db.get_audit_run(rid) if rid else db.list_audit_runs(sid, 1)[0] if sid else None
    if not server or not run or run.get("server_id") != sid:
        return web.json_response({"ok": False, "error": "run/server not found"}, status=404)
    sections = run.get("sections_raw") or {}
    if not sections:
        return web.json_response({"ok": False, "error": "в запуске нет снимка секций"}, status=400)
    for name, text in sections.items():
        db.save_baseline(sid, name, audit.fingerprint(text), audit.canon(text), run["id"])
    db.audit(sid, server["name"], "audit:accept", f"приняты отпечатки из запуска #{run['id']}", cert_identity(request))
    return web.json_response({"ok": True, "accepted": sorted(sections.keys()), "run_id": run["id"]})


async def api_audit_feeds(request):
    return web.json_response({
        "feeds": feeds.cache_status(),
        "watched_packages": len(db.get_watched_packages()),
    })


async def api_audit_feeds_refresh(request):
    try:
        data = await request.json()
    except Exception:
        data = {}
    force = bool(data.get("force", True))
    try:
        res = await asyncio.wait_for(feeds.refresh(force=force), timeout=300)
    except Exception as e:
        return web.json_response({"ok": False, "error": str(e), "feeds": feeds.cache_status()}, status=500)
    return web.json_response({"ok": True, "updated": res, "feeds": feeds.cache_status()})


# --- whitelist-gated remediation (apt preflight / rollback / manual confirmation) ---

async def api_remediation_whitelist(request):
    if request.method == "GET":
        return web.json_response({"whitelist": remediate.get_whitelist(),
                                  "protected": list(remediate.PROTECTED_PREFIXES)})
    try:
        data = await request.json()
    except Exception:
        return web.json_response({"error": "invalid json"}, status=400)
    pkg = str(data.get("pkg") or "").strip()
    add = bool(data.get("add", True))
    try:
        remediate.set_whitelist(pkg, add=add, note=str(data.get("note") or ""))
    except ValueError as e:
        return web.json_response({"error": str(e)}, status=400)
    db.audit(0, "remediation", f"whitelist:{'add' if add else 'remove'}", pkg, cert_identity(request))
    return web.json_response({"whitelist": remediate.get_whitelist()})


async def api_remediation_plan(request):
    try:
        data = await request.json()
    except Exception:
        data = {}
    sid = int(data.get("server_id") or 0)
    server = db.get_server(sid)
    if not server:
        return web.json_response({"error": "server not found"}, status=404)
    run, findings = remediate.get_latest_report(sid)
    if not run:
        return web.json_response({"error": "сначала проведите аудит этого сервера"}, status=400)
    plan = remediate.build_plan(server, findings, run["sections"],
                                selected_cves=data.get("cves") or None)
    return web.json_response({"plan": plan, "run_id": run["id"]})


async def api_remediation_jobs(request):
    sid = request.query.get("server_id")
    conn = db.get_conn()
    try:
        if sid:
            rows = conn.execute("SELECT * FROM remediation_jobs WHERE server_id=? ORDER BY id DESC LIMIT 30",
                                (int(sid),)).fetchall()
        else:
            rows = conn.execute("SELECT * FROM remediation_jobs ORDER BY id DESC LIMIT 50").fetchall()
    finally:
        conn.close()
    out = []
    for r in rows:
        d = dict(r)
        for k in ("packages_json", "preflight_json", "rollback_json"):
            try:
                d[k.replace("_json", "")] = json.loads(d.pop(k) or "{}")
            except Exception:
                d.pop(k, None)
        out.append(d)
    return web.json_response({"jobs": out})


async def api_remediation_apply(request):
    try:
        data = await request.json()
    except Exception:
        data = {}
    sid = int(data.get("server_id") or 0)
    mode = str(data.get("mode") or "auto_whitelist")
    if mode not in ("auto_whitelist", "manual"):
        return web.json_response({"error": "неизвестный режим"}, status=400)
    server = db.get_server(sid)
    if not server:
        return web.json_response({"error": "server not found"}, status=404)
    run, findings = remediate.get_latest_report(sid)
    if not run:
        return web.json_response({"error": "сначала проведите аудит этого сервера"}, status=400)
    plan = remediate.build_plan(server, findings, run["sections"],
                                selected_cves=data.get("cves") or None)
    if not plan.get("ok"):
        return web.json_response(plan, status=400)
    cert_key = cert_identity(request)
    res = await asyncio.to_thread(
        remediate.apply_remediation, server, plan, mode, ssh_exec,
        bool(data.get("confirm", False)), str(data.get("command_hash") or ""),
        data.get("packages") or None)
    conn = db.get_conn()
    try:
        cur = conn.execute("""INSERT INTO remediation_jobs
            (ts,server_id,server_name,mode,status,packages_json,preflight_json,rollback_json,output,cert_key)
            VALUES (?,?,?,?,?,?,?,?,?,?)""",
            (int(time.time()), sid, server["name"], mode, res.get("status", "failed"),
             json.dumps(res.get("packages") or {}, ensure_ascii=False),
             json.dumps(res.get("preflight") or {}, ensure_ascii=False),
             json.dumps({"rollback_command": res.get("rollback_command", ""),
                         "rolled_back": res.get("rolled_back", False)}, ensure_ascii=False),
             res.get("output", ""), cert_key))
        job_id = cur.lastrowid
        conn.commit()
    finally:
        conn.close()
    db.audit(sid, server["name"], f"remediate:{mode}",
             f"{res.get('status')} ({len(res.get('packages') or {})} pkg): " +
             ", ".join((res.get("packages") or {}).keys()), cert_key)
    res["job_id"] = job_id
    status_code = 200 if res.get("ok") or res.get("status") == "rolled_back" else 400
    return web.json_response(res, status=status_code)


# --- Telegram informer / one-time-nonce approval bridge ---

def _bot_binding(request):
    """Authenticate the bridge by its mTLS cert_key and return the bound chat_id."""
    cert_key = cert_identity(request)
    if cert_key == "local":
        return None, cert_key
    return tg.get_binding(cert_key), cert_key


def _operator_chat(cert_key):
    bindings = tg.all_bindings()
    for b in bindings:
        if b.get("enabled"):
            return b["chat_id"]
    return None


async def api_telegram_status(request):
    return web.json_response(tg.status())


async def api_telegram_bind(request):
    try:
        data = await request.json()
    except Exception:
        return web.json_response({"error": "invalid json"}, status=400)
    try:
        res = tg.bind(data.get("chat_id"), data.get("cert_key"),
                      label=data.get("label", ""), created_by=cert_identity(request))
    except ValueError as e:
        return web.json_response({"error": str(e)}, status=400)
    return web.json_response({"ok": True, "binding": res})


async def api_telegram_inform(request):
    data = await request.json()
    cert_key = cert_identity(request)
    chat_id = str(data.get("chat_id") or _operator_chat(cert_key) or "").strip()
    text = str(data.get("message") or "").strip()
    if not chat_id or not text:
        return web.json_response({"error": "chat_id и message обязательны"}, status=400)
    return web.json_response(tg.create_info(chat_id, text, cert_key))


async def api_remediation_request_approval(request):
    """Create a one-time-nonce Telegram approval for an exact manual apt command."""
    try:
        data = await request.json()
    except Exception:
        data = {}
    sid = int(data.get("server_id") or 0)
    mode = str(data.get("mode") or "manual")
    if mode != "manual":
        return web.json_response({"error": "Telegram-подтверждение доступно только для ручного режима"}, status=400)
    server = db.get_server(sid)
    if not server:
        return web.json_response({"error": "server not found"}, status=404)
    cert_key = cert_identity(request)
    chat_id = str(data.get("chat_id") or _operator_chat(cert_key) or "").strip()
    if not chat_id:
        return web.json_response({"error": "нет привязки cert_key -> chat_id; сначала /api/telegram/bind"}, status=400)
    run, findings = tg.remediate.get_latest_report(sid)
    if not run:
        return web.json_response({"error": "сначала проведите аудит этого сервера"}, status=400)
    plan = remediate.build_plan(server, findings, run["sections"],
                                selected_cves=data.get("cves") or None)
    if not plan.get("ok"):
        return web.json_response(plan, status=400)
    items = dict(plan["manual"])
    packages = data.get("packages") or None
    if packages:
        items = {p: v for p, v in items.items() if p in set(packages)}
    if not items:
        return web.json_response({"error": "нет пакетов для ручного подтверждения"}, status=400)
    # Only the exact command from the plan may be approved.
    command = remediate.manual_command(items)
    res = tg.create_approval(server, plan, "manual", items, command, findings, cert_key, chat_id)
    return web.json_response(res)


async def api_telegram_pending(request):
    binding, cert_key = _bot_binding(request)
    if not binding:
        tg.event(cert_key, "", "", "pending:denied", "unbound bot cert")
        return web.json_response({"error": "bot cert not bound"}, status=403)
    return web.json_response({"chat_id": binding["chat_id"],
                              "items": tg.pending(binding["chat_id"])})


async def api_telegram_ack(request):
    binding, cert_key = _bot_binding(request)
    if not binding:
        return web.json_response({"error": "bot cert not bound"}, status=403)
    data = await request.json()
    return web.json_response(tg.ack(binding["chat_id"], str(data.get("nonce") or ""),
                                    str(data.get("message_id") or ""),
                                    int(data.get("id") or 0)))


async def _execute_approval(row):
    snap = json.loads(row["plan_json"] or "{}")
    server = db.get_server(int(row["server_id"]))
    if not server or snap.get("mode") != "manual":
        return {"ok": False, "status": "blocked", "error": "сервер или план недоступны"}
    items = json.loads(row["packages_json"] or "{}")
    command = row["command"]
    # Recompute the exact command from the snapshot plan to detect tampering.
    expected = remediate.manual_command({p: items[p] for p in items})
    if expected != command or hashlib.sha256(command.encode()).hexdigest()[:16] != row["command_hash"]:
        return {"ok": False, "status": "blocked", "error": "команда не совпадает с подписанной"}
    res = await asyncio.to_thread(
        remediate.apply_remediation, server, snap["plan"], "manual", ssh_exec,
        True, row["command_hash"], sorted(items.keys()))
    conn = db.get_conn()
    try:
        cur = conn.execute("""INSERT INTO remediation_jobs
            (ts,server_id,server_name,mode,status,packages_json,preflight_json,rollback_json,output,cert_key)
            VALUES (?,?,?,?,?,?,?,?,?,?)""",
            (int(time.time()), server["id"], server["name"], "manual", res.get("status", "failed"),
             json.dumps(res.get("packages") or {}, ensure_ascii=False),
             json.dumps(res.get("preflight") or {}, ensure_ascii=False),
             json.dumps({"rollback_command": res.get("rollback_command", ""),
                         "rolled_back": res.get("rolled_back", False)}, ensure_ascii=False),
             res.get("output", ""), "tg:" + row["chat_id"] + ":" + row["nonce"][:8]))
        job_id = cur.lastrowid
        conn.commit()
    finally:
        conn.close()
    res["job_id"] = job_id
    db.audit(server["id"], server["name"], "remediate:manual:telegram",
             f"{res.get('status')} ({len(items)} pkg): {','.join(sorted(items))}",
             "tg:" + row["chat_id"] + ":" + row["nonce"][:8])
    return res


async def api_telegram_callback(request):
    binding, cert_key = _bot_binding(request)
    if not binding:
        tg.event(cert_key, "", "", "callback:denied", "unbound bot cert")
        return web.json_response({"error": "bot cert not bound"}, status=403)
    try:
        data = await request.json()
    except Exception:
        return web.json_response({"error": "invalid json"}, status=400)
    nonce = str(data.get("nonce") or "").strip()
    action = str(data.get("action") or "").strip()
    chat_id = str(data.get("chat_id") or "").strip()
    if chat_id != binding["chat_id"]:
        tg.event(cert_key, chat_id, nonce, "callback:denied", "chat_id mismatch")
        return web.json_response({"error": "chat_id mismatch"}, status=403)
    if action not in ("approve", "cancel"):
        return web.json_response({"error": "unknown action"}, status=400)
    row = tg.claim_nonce(nonce, chat_id)
    if not row:
        tg.event(cert_key, chat_id, nonce, "callback:replay", action)
        return web.json_response({"ok": False, "error": "nonce недействителен, истёк или уже использован"},
                                 status=409)
    tg.event(cert_key, chat_id, nonce, "callback:" + action, row["server_name"])
    try:
        if action == "cancel":
            result = {"ok": True, "status": "cancelled", "error": "отменено оператором"}
            tg.finish_approval(nonce, "cancelled", result)
            text = f"❌ Отменено: {row['server_name']} ({row['mode']}). Ничего не изменялось."
        else:
            result = await _execute_approval(row)
            status = "approved" if result.get("ok") else ("failed" if result.get("status") == "rolled_back" else "blocked")
            tg.finish_approval(nonce, status, result)
            pkgs = ", ".join(sorted(json.loads(row["packages_json"] or "{}")))
            if result.get("ok"):
                text = (f"✅ Применено: {row['server_name']} · {pkgs} "
                        f"(задание #{result.get('job_id')}). Версии проверены, откат подготовлен.")
            else:
                text = (f"⚠️ Не применено: {row['server_name']} · {pkgs}. "
                        f"{result.get('error') or result.get('status')}")
    except Exception as e:
        traceback.print_exc()
        result = {"ok": False, "status": "error", "error": str(e)}
        tg.finish_approval(nonce, "error", result)
        text = f"⚠️ Ошибка выполнения: {e}"
    return web.json_response({"ok": bool(result.get("ok")), "action": action,
                              "status": result.get("status"), "text": text,
                              "answer": text[:200], "result": result})


async def api_audit_report(request):
    rid = int(request.match_info["id"])
    run = db.get_audit_run(rid)
    if not run:
        return web.json_response({"error": "not found"}, status=404)
    run.pop("sections_raw", None)
    return web.json_response(run)


async def api_audit_runs(request):
    sid = request.query.get("server_id")
    limit = min(int(request.query.get("limit", "30")), 100)
    runs = db.list_audit_runs(int(sid) if sid else None, limit)
    for r in runs:
        r.pop("sections_json", None)
    return web.json_response({"runs": runs, "baselines": db.get_baselines(int(sid)) if sid else []})


# --- certificate-bound UI session + live tmux sessions ---

async def api_session_get(request):
    cert_key = cert_identity(request)
    profile = clean_profile(request.query.get("profile"))
    row = db.get_ui_session(cert_key, profile)
    if not row:
        return web.json_response({"cert_key": cert_key, "profile": profile,
                                  "layout": None, "idle_timeout": 600, "updated_at": None})
    try:
        layout = json.loads(row["layout_json"] or "{}")
    except Exception:
        layout = {}
    return web.json_response({"cert_key": cert_key, "profile": profile,
                              "layout": layout, "idle_timeout": row["idle_timeout"],
                              "updated_at": row["updated_at"]})


async def api_session_put(request):
    cert_key = cert_identity(request)
    try:
        data = await request.json()
    except Exception:
        data = {}
    profile = clean_profile(data.get("profile"))
    layout = data.get("layout")
    if layout is None:
        row = db.get_ui_session(cert_key, profile)
        layout = {}
    if not isinstance(layout, dict):
        return web.json_response({"error": "layout must be an object"}, status=400)
    raw = json.dumps(layout, ensure_ascii=False)
    if len(raw) > 131072:
        return web.json_response({"error": "layout too large"}, status=413)
    try:
        idle_timeout = min(max(int(data.get("idle_timeout") or 600), 60), 86400)
    except Exception:
        idle_timeout = 600
    db.save_ui_session(cert_key, profile, raw, idle_timeout)
    return web.json_response({"ok": True, "cert_key": cert_key, "profile": profile,
                              "idle_timeout": idle_timeout})


async def api_sessions_list(request):
    return web.json_response({"sessions": db.list_ui_sessions()})


async def api_tmux_list(request):
    cert_key = cert_identity(request)
    sid = int(request.query.get("server_id") or 0)
    server = db.get_server(sid)
    if not server or is_agent(server):
        return web.json_response({"sessions": []})
    prefix = "webmc_" + cert_key[:12] + "_"
    loop = asyncio.get_event_loop()
    def _list():
        client = make_ssh_client(server)
        try:
            _, out, _ = client.exec_command(
                "command -v tmux >/dev/null 2>&1 && tmux ls -F '#{session_name}|#{session_created}|#{session_last_attached}' 2>/dev/null || true")
            lines = out.read().decode("utf-8", errors="replace").splitlines()
            res = []
            for line in lines:
                name, created, last = (line.split("|") + ["", ""])[:3]
                if name.startswith(prefix):
                    res.append({"name": name, "slot": name[len(prefix):],
                                "server_id": sid, "created": int(created or 0),
                                "last_attached": int(last or 0)})
            return res
        finally:
            client.close()
    try:
        return web.json_response({"sessions": await loop.run_in_executor(None, _list)})
    except Exception as e:
        return web.json_response({"error": str(e), "sessions": []}, status=500)


async def api_tmux_kill(request):
    cert_key = cert_identity(request)
    try:
        data = await request.json()
    except Exception:
        data = {}
    sid = int(data.get("server_id") or 0)
    name = (data.get("name") or "").strip()
    server = db.get_server(sid)
    prefix = "webmc_" + cert_key[:12] + "_"
    if not server or is_agent(server) or not name.startswith(prefix):
        return web.json_response({"error": "not found"}, status=404)
    loop = asyncio.get_event_loop()
    def _kill():
        client = make_ssh_client(server)
        try:
            client.exec_command("tmux kill-session -t " + shlex.quote(name))
        finally:
            client.close()
    try:
        await loop.run_in_executor(None, _kill)
        db.audit(sid, server["name"], "tmux:kill", name, cert_key)
        return web.json_response({"ok": True})
    except Exception as e:
        return web.json_response({"error": str(e)}, status=500)


async def index(request):
    return web.FileResponse(os.path.join(STATIC_DIR, "index.html"))


def seed_default_servers():
    servers = db.list_servers()
    if servers:
        return
    # add localhost as first server
    default_key = ""
    for k in ["/root/.ssh/mcweb_id_ed25519", "/root/.ssh/id_ed25519", "/root/.ssh/id_rsa"]:
        if os.path.exists(k):
            default_key = k
            break
    db.upsert_server({
        "name": "local (mc-web host)",
        "type": "ssh",
        "host": "127.0.0.1",
        "port": 22,
        "username": "root",
        "auth": "key",
        "key_path": default_key,
        "os_type": "linux",
        "meta": "{}",
    })


PUBLIC_ENROLL_PATHS = {
    "/e",
    "/api/enroll/claim",
    "/api/enroll/status",
    "/api/enroll/download",
}


def _is_public_enroll_path(path):
    return path in PUBLIC_ENROLL_PATHS


@web.middleware
async def security_headers(request, handler):
    resp = await handler(request)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "SAMEORIGIN"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Cache-Control"] = "no-store"
    return resp


@web.middleware
async def mtls_guard(request, handler):
    path = request.path
    if _is_public_enroll_path(path):
        return await handler(request)
    verify = request.headers.get("X-Client-Verify", "")
    # Behind nginx we always get X-Client-Verify. Require SUCCESS.
    if verify and verify != "SUCCESS":
        return web.json_response({"error": "client certificate required"}, status=403)
    # If no verify header, only allow loopback (direct local admin/debug).
    if not verify:
        peer = request.remote or ""
        if peer not in ("127.0.0.1", "::1", "localhost"):
            return web.json_response({"error": "client certificate required"}, status=403)
    return await handler(request)


async def _on_startup(app):
    app["cert_expiry_task"] = asyncio.create_task(_cert_expiry_watcher(app))


async def _on_cleanup(app):
    t = app.get("cert_expiry_task")
    if t:
        t.cancel()
        try:
            await t
        except Exception:
            pass


def make_app():
    db.init_db()
    certs.init_tables()
    enroll.init_tables()
    wg.import_existing()
    remediate.init_remediation_tables()
    remediate.seed_whitelist()
    tg.init_tables()
    seed_default_servers()
    app = web.Application(middlewares=[mtls_guard, security_headers])
    app.router.add_get("/", index)
    app.router.add_get("/e", api_enroll_page)
    app.router.add_get("/ws/term", ws_term)
    app.router.add_get("/agent/ws", agents.ws_agent)
    app.router.add_get("/api/servers", api_servers)
    app.router.add_post("/api/servers", api_server_create)
    app.router.add_put("/api/servers/{id}", api_server_update)
    app.router.add_delete("/api/servers/{id}", api_server_delete)
    app.router.add_post("/api/servers/{id}/test", api_server_test)
    app.router.add_get("/api/servers/{id}/services", api_services)
    app.router.add_post("/api/servers/{id}/service-action", api_service_action)
    app.router.add_get("/api/servers/{id}/logs", api_logs)
    app.router.add_get("/api/servers/{id}/monitor", api_monitor)
    app.router.add_get("/api/commands/search", api_commands_search)
    app.router.add_post("/api/commands/record", api_commands_record)
    app.router.add_delete("/api/commands/{id}", api_command_delete)
    app.router.add_put("/api/commands/{id}", api_command_update)
    app.router.add_get("/api/fs/list", api_fs_list)
    app.router.add_get("/api/wg/status", api_wg_status)
    app.router.add_put("/api/wg/settings", api_wg_settings)
    app.router.add_post("/api/wg/clients", api_wg_add)
    app.router.add_post("/api/wg/clients/{id}/revoke", api_wg_revoke)
    app.router.add_get("/api/certs", api_certs_list)
    app.router.add_post("/api/certs/issue", api_certs_issue)
    app.router.add_post("/api/certs/{id}/revoke", api_certs_revoke)
    app.router.add_post("/api/certs/{id}/reissue", api_certs_reissue)
    app.router.add_get("/api/certs/{id}/p12", api_certs_download)
    app.router.add_post("/api/enroll/create", api_enroll_create)
    app.router.add_get("/api/enroll/list", api_enroll_list)
    app.router.add_post("/api/enroll/{id}/approve", api_enroll_approve)
    app.router.add_post("/api/enroll/{id}/deny", api_enroll_deny)
    app.router.add_post("/api/enroll/claim", api_enroll_claim)
    app.router.add_get("/api/enroll/status", api_enroll_status)
    app.router.add_get("/api/enroll/download", api_enroll_download)
    app.router.add_post("/api/copy", api_copy)
    app.router.add_get("/api/copy/jobs", api_copy_jobs)
    app.router.add_post("/api/copy/jobs/clear", api_copy_clear)
    app.router.add_delete("/api/copy/{id}", api_copy_delete)
    app.router.add_get("/api/copy/{id}", api_copy_job)
    app.router.add_post("/api/copy/{id}/retry", api_copy_retry)
    app.router.add_post("/api/copy/{id}/cancel", api_copy_cancel)
    app.router.add_post("/api/audit/run", api_audit_run)
    app.router.add_post("/api/audit/accept", api_audit_accept)
    app.router.add_get("/api/audit/runs", api_audit_runs)
    app.router.add_get("/api/audit/feeds", api_audit_feeds)
    app.router.add_post("/api/audit/feeds/refresh", api_audit_feeds_refresh)
    app.router.add_get("/api/audit/report/{id}", api_audit_report)
    app.router.add_get("/api/remediation/whitelist", api_remediation_whitelist)
    app.router.add_post("/api/remediation/whitelist", api_remediation_whitelist)
    app.router.add_delete("/api/remediation/whitelist", api_remediation_whitelist)
    app.router.add_post("/api/remediation/plan", api_remediation_plan)
    app.router.add_post("/api/remediation/apply", api_remediation_apply)
    app.router.add_get("/api/telegram/status", api_telegram_status)
    app.router.add_post("/api/telegram/bind", api_telegram_bind)
    app.router.add_post("/api/telegram/inform", api_telegram_inform)
    app.router.add_post("/api/remediation/request-approval", api_remediation_request_approval)
    app.router.add_get("/api/telegram/pending", api_telegram_pending)
    app.router.add_post("/api/telegram/ack", api_telegram_ack)
    app.router.add_post("/api/telegram/callback", api_telegram_callback)
    app.router.add_get("/api/remediation/jobs", api_remediation_jobs)
    app.router.add_get("/api/session", api_session_get)
    app.router.add_put("/api/session", api_session_put)
    app.router.add_get("/api/sessions", api_sessions_list)
    app.router.add_get("/api/tmux", api_tmux_list)
    app.router.add_post("/api/tmux/kill", api_tmux_kill)
    app.router.add_static("/static/", STATIC_DIR, show_index=False)
    app.on_startup.append(_on_startup)
    app.on_cleanup.append(_on_cleanup)
    return app


if __name__ == "__main__":
    app = make_app()
    web.run_app(app, host=HOST, port=PORT)
