import os
import json
import hashlib
import asyncio
import threading
import time
import uuid
import shlex
import traceback
from urllib.parse import parse_qs

from aiohttp import web, WSMsgType
import paramiko

import db
import agents
import audit
import feeds
import remediate
import telegram as tg

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATIC_DIR = os.path.join(BASE_DIR, "static")
HOST = os.environ.get("MCWEB_HOST", "127.0.0.1")
PORT = int(os.environ.get("MCWEB_PORT", "8088"))

# --- certificate-bound session identity ---
# nginx sets X-Client-I-DN / X-Client-Serial / X-Client-DN on both HTTP and WS.
# Serial + issuer is stable for a cert and changes on reissue (unlike CN alone).

def cert_identity(request):
    issuer = request.headers.get("X-Client-I-DN", "")
    serial = request.headers.get("X-Client-Serial", "")
    dn = request.headers.get("X-Client-DN", "")
    if serial:
        raw = (issuer or dn) + "|" + serial
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
    return "local"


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


async def _run_pipe_copy(src_server, dst_server, src_path, dst_path):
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

    async def pump():
        assert proc_src.stdout and proc_dst.stdin
        try:
            while True:
                chunk = await proc_src.stdout.read(1024 * 1024)
                if not chunk:
                    break
                proc_dst.stdin.write(chunk)
                await proc_dst.stdin.drain()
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

    pump_task = asyncio.create_task(pump())
    src_err_task = asyncio.create_task(read_all(proc_src.stderr))
    dst_err_task = asyncio.create_task(read_all(proc_dst.stderr))
    await proc_src.wait()
    await pump_task
    await proc_dst.wait()
    src_err = await src_err_task
    dst_err = await dst_err_task
    if proc_src.returncode != 0:
        raise RuntimeError(f"source stream failed (rc={proc_src.returncode}): {src_err.decode(errors='replace')[-500:]}")
    if proc_dst.returncode != 0:
        raise RuntimeError(f"dest stream failed (rc={proc_dst.returncode}): {dst_err.decode(errors='replace')[-500:]}")
    return {"ok": True, "copied_count": 1, "target": dst_path, "mode": "ssh-pipe", "is_dir": is_dir}


# --- P2P rsync between SSH hosts (direct host->host, resumable, zero Python buffering) ---
P2P_KEY = os.environ.get("MCWEB_P2P_KEY", "/root/.ssh/mcweb-p2p_ed25519")
P2P_SELF_HOST = os.environ.get("MCWEB_P2P_SELF_HOST", "45.143.139.200")
_p2p_probe_cache = {}   # (src_id, dst_id) -> (bool, ts)


def _p2p_endpoint(server):
    """Return (user, host, port) reachable from other hosts, or None for tunnel/agent."""
    if not server or is_agent(server):
        return None
    host = server.get("host") or "127.0.0.1"
    port = int(server.get("port") or 22)
    user = server.get("username") or "root"
    if host in ("127.0.0.1", "localhost"):
        # reverse-tunnel slots (e.g. kseniya :2255) terminate on the mc-web host only
        if port != 22:
            return None
        host = P2P_SELF_HOST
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


async def _run_p2p_copy(src_server, dst_server, src_path, dst_path, progress_cb=None):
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
    finally:
        await src_iface.close()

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
    progress = {}
    async def read_err():
        assert proc.stderr
        while True:
            line = await proc.stderr.readline()
            if not line:
                break
            txt = line.decode("utf-8", errors="replace").strip()
            if not txt:
                continue
            if "%" in txt and progress_cb:
                # rsync --info=progress2 emits carriage-return separated progress blocks
                for part in txt.replace("\r", "\n").split("\n"):
                    if "%" in part:
                        progress["line"] = part.strip()
                        try:
                            progress_cb(progress["line"])
                        except Exception:
                            pass
    err_task = asyncio.create_task(read_err())
    out_task = asyncio.create_task(proc.stdout.read() if proc.stdout else asyncio.sleep(0, result=b""))
    await proc.wait()
    out = await out_task
    await err_task
    if proc.returncode != 0:
        tail = (out or b"").decode("utf-8", errors="replace")[-600:]
        raise RuntimeError(f"P2P rsync failed (rc={proc.returncode}): {tail}")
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


async def async_copy(src_server, dst_server, src_path, dst_path, progress_cb=None):
    """Generic file/dir copy between SSH and agent-backed servers."""
    if not is_agent(src_server) and not is_agent(dst_server):
        if await _p2p_probe(src_server, dst_server):
            return await _run_p2p_copy(src_server, dst_server, src_path, dst_path, progress_cb)
        # SSH->SSH stream via pipe (no Python buffering / no SFTP whole-file read).
        try:
            res = await _run_pipe_copy(src_server, dst_server, src_path, dst_path)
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


async def async_copy_many(src_server, dst_server, src_paths, dst_path, progress_cb=None):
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
                res = await _run_p2p_copy(src_server, dst_server, sp, dst_path, progress_cb)
                copied.append(res.get("target", sp))
            return {"ok": True, "copied_count": len(copied), "target": dst_path,
                    "items": len(src_paths), "mode": "p2p-rsync"}
        # Fast path for SSH->SSH: stream each item via tar/cat pipe.
        try:
            # ensure dst exists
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
                res = await _run_pipe_copy(src_server, dst_server, sp, dst_path)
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


# --- copy jobs (big SSH transfers stream chunked; long copies run in background) ---
_copy_jobs = {}
_copy_jobs_lock = threading.Lock()


def _copy_job_snapshot(job_id):
    with _copy_jobs_lock:
        j = _copy_jobs.get(job_id)
        return dict(j) if j else None


async def _run_copy_job(job_id, src, dst, src_path, dst_path, src_paths, cert_key):
    with _copy_jobs_lock:
        j = _copy_jobs[job_id]; j["status"] = "running"; j["started_at"] = int(time.time())
    def on_progress(line):
        with _copy_jobs_lock:
            if job_id in _copy_jobs:
                _copy_jobs[job_id]["progress"] = line
    try:
        if src_paths:
            res = await async_copy_many(src, dst, src_paths, dst_path, on_progress)
            db.audit(src["id"], src.get("name"), "copy", f"{len(src_paths)} items -> {dst.get('name')}:{dst_path}", cert_key)
        else:
            res = await async_copy(src, dst, src_path, dst_path, on_progress)
            db.audit(src["id"], src.get("name"), "copy", f"{src_path} -> {dst.get('name')}:{dst_path}", cert_key)
        with _copy_jobs_lock:
            _copy_jobs[job_id].update({"status": "done", "result": res, "finished_at": int(time.time())})
    except Exception as e:
        traceback.print_exc()
        with _copy_jobs_lock:
            _copy_jobs[job_id].update({"status": "error", "error": str(e), "finished_at": int(time.time())})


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
    background = bool(data.get("background", False))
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
    with _copy_jobs_lock:
        _copy_jobs[job_id] = {
            "id": job_id, "status": "queued", "src": src.get("name"), "dst": dst.get("name"),
            "src_path": src_path, "dst_path": dst_path, "items": len(src_paths) or 1,
            "created_at": int(time.time()), "started_at": None, "finished_at": None,
            "error": "", "result": None, "progress": "",
        }
    asyncio.create_task(_run_copy_job(job_id, src, dst, src_path, dst_path, src_paths, cert_key))
    return web.json_response({"ok": True, "job_id": job_id, "status": "queued", "background": True})


async def api_copy_job(request):
    job_id = request.match_info["id"]
    j = _copy_job_snapshot(job_id)
    if not j:
        return web.json_response({"error": "not found"}, status=404)
    return web.json_response(j)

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


@web.middleware
async def security_headers(request, handler):
    resp = await handler(request)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "SAMEORIGIN"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Cache-Control"] = "no-store"
    return resp


def make_app():
    db.init_db()
    remediate.init_remediation_tables()
    remediate.seed_whitelist()
    tg.init_tables()
    seed_default_servers()
    app = web.Application(middlewares=[security_headers])
    app.router.add_get("/", index)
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
    app.router.add_post("/api/copy", api_copy)
    app.router.add_get("/api/copy/{id}", api_copy_job)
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
    return app


if __name__ == "__main__":
    app = make_app()
    web.run_app(app, host=HOST, port=PORT)
