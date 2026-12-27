import os
import json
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

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATIC_DIR = os.path.join(BASE_DIR, "static")
HOST = os.environ.get("MCWEB_HOST", "127.0.0.1")
PORT = int(os.environ.get("MCWEB_PORT", "8088"))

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


# --- terminal sessions ---
# each ws connection owns a paramiko channel + ssh client

async def ws_term(request):
    ws = web.WebSocketResponse(heartbeat=30)
    await ws.prepare(request)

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

    loop = asyncio.get_event_loop()
    client = None
    chan = None
    stop = threading.Event()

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

    try:
        client = await loop.run_in_executor(None, make_ssh_client, server)
        chan = client.invoke_shell(term='xterm-256color', width=120, height=32)
        chan.settimeout(0.0)
        t = threading.Thread(target=reader, daemon=True)
        t.start()
        await ws.send_json({"type": "ready", "server": {"id": server["id"], "name": server["name"], "host": server["host"]}})

        async for msg in ws:
            if msg.type == WSMsgType.TEXT:
                try:
                    payload = json.loads(msg.data)
                except Exception:
                    payload = {"type": "in", "data": msg.data}
                typ = payload.get("type")
                if typ == "in":
                    data = payload.get("data", "")
                    if data:
                        # record commands on enter
                        # simple heuristic: record when line ends with \r or \n
                        if "\r" in data or "\n" in data:
                            # try to extract last line from buffer is hard; record explicit sends
                            pass
                        await loop.run_in_executor(None, chan.send, data)
                elif typ == "resize":
                    cols = int(payload.get("cols", 120))
                    rows = int(payload.get("rows", 32))
                    try:
                        chan.resize_pty(width=cols, height=rows)
                    except Exception:
                        pass
                elif typ == "exec_record":
                    # frontend tells us a command was executed
                    cmd = (payload.get("cmd") or "").strip()
                    if cmd:
                        db.record_command(cmd, server_name=server.get("name",""), os_type=server.get("os_type","linux"))
                        db.audit(server["id"], server["name"], "cmd", cmd[:2000])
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
    return web.json_response({"servers": db.list_servers()})


async def api_server_create(request):
    data = await request.json()
    if not data.get("name") or not data.get("host"):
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
    loop = asyncio.get_event_loop()
    try:
        rc, out, err = await loop.run_in_executor(None, ssh_exec, server, "echo MCWEB_OK && hostname && uname -a", 20)
        return web.json_response({"ok": rc == 0, "rc": rc, "out": out, "err": err})
    except Exception as e:
        return web.json_response({"ok": False, "error": str(e)})


async def api_commands_search(request):
    q = request.query.get("q", "")
    limit = int(request.query.get("limit", "50"))
    return web.json_response({"items": db.search_commands(q, limit)})


async def api_commands_record(request):
    data = await request.json()
    cmd = (data.get("cmd") or "").strip()
    server_name = data.get("server_name", "")
    os_type = data.get("os_type", "linux")
    if cmd:
        db.record_command(cmd, server_name, os_type)
    return web.json_response({"ok": True})


# --- file copy (F5) ---

def sftp_copy(src_server, dst_server, src_path, dst_path):
    # Supports local-like paths on remote servers via SFTP.
    # Strategy: stream through this host (simple, reliable). For large files could be optimized.
    src_client = make_ssh_client(src_server)
    dst_client = make_ssh_client(dst_server)
    try:
        sftp_src = src_client.open_sftp()
        sftp_dst = dst_client.open_sftp()
        try:
            st = sftp_src.stat(src_path)
            is_dir = __import__('stat').S_ISDIR(st.st_mode)
        except Exception:
            is_dir = False

        copied = []

        def copy_file(sp, dp):
            # ensure parent dir exists
            parent = os.path.dirname(dp)
            if parent:
                try:
                    sftp_dst.stat(parent)
                except Exception:
                    # try mkdir -p via ssh
                    dst_client.exec_command(f"mkdir -p {shlex.quote(parent)}")
                    time.sleep(0.1)
            with sftp_src.open(sp, 'rb') as rf:
                with sftp_dst.open(dp, 'wb') as wf:
                    while True:
                        data = rf.read(1024 * 256)
                        if not data:
                            break
                        wf.write(data)
            copied.append(dp)

        def copy_dir(sp, dp):
            try:
                sftp_dst.mkdir(dp)
            except Exception:
                pass
            for entry in sftp_src.listdir_attr(sp):
                name = entry.filename
                if name in ('.', '..'):
                    continue
                child_s = sp.rstrip('/') + '/' + name
                child_d = dp.rstrip('/') + '/' + name
                mode = entry.st_mode
                import stat as statmod
                if statmod.S_ISDIR(mode):
                    copy_dir(child_s, child_d)
                else:
                    copy_file(child_s, child_d)

        if is_dir:
            # copy dir into dst_path (like mc: copy source dir into target dir)
            base = os.path.basename(src_path.rstrip('/'))
            target = dst_path.rstrip('/') + '/' + base
            copy_dir(src_path.rstrip('/'), target)
        else:
            # if dst is dir, place file inside
            try:
                st = sftp_dst.stat(dst_path)
                import stat as statmod
                if statmod.S_ISDIR(st.st_mode):
                    target = dst_path.rstrip('/') + '/' + os.path.basename(src_path)
                else:
                    target = dst_path
            except Exception:
                # maybe dst_path is a full filename
                target = dst_path
            copy_file(src_path, target)

        return {"ok": True, "copied_count": len(copied), "target": target}
    finally:
        try:
            sftp_src.close()
        except Exception:
            pass
        try:
            sftp_dst.close()
        except Exception:
            pass
        try:
            src_client.close()
        except Exception:
            pass
        try:
            dst_client.close()
        except Exception:
            pass


async def api_copy(request):
    data = await request.json()
    src_id = int(data.get("src_server_id"))
    dst_id = int(data.get("dst_server_id"))
    src_path = (data.get("src_path") or "").strip()
    dst_path = (data.get("dst_path") or "").strip()
    if not src_path or not dst_path:
        return web.json_response({"error": "src_path and dst_path required"}, status=400)
    src = db.get_server(src_id)
    dst = db.get_server(dst_id)
    if not src or not dst:
        return web.json_response({"error": "server not found"}, status=404)
    loop = asyncio.get_event_loop()
    try:
        res = await loop.run_in_executor(None, sftp_copy, src, dst, src_path, dst_path)
        db.audit(src_id, src.get("name"), "copy", f"{src_path} -> {dst.get('name')}:{dst_path}")
        return web.json_response(res)
    except Exception as e:
        traceback.print_exc()
        return web.json_response({"ok": False, "error": str(e)}, status=500)

# --- system actions (Linux-focused; Windows agent later) ---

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
    loop = asyncio.get_event_loop()
    try:
        res = await loop.run_in_executor(None, linux_services_list, server)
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
    loop = asyncio.get_event_loop()
    try:
        res = await loop.run_in_executor(None, linux_service_action, server, service, action)
        db.audit(sid, server["name"], f"service:{action}", service)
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
    loop = asyncio.get_event_loop()
    try:
        res = await loop.run_in_executor(None, linux_logs, server, unit, lines, grep)
        return web.json_response(res)
    except Exception as e:
        return web.json_response({"ok": False, "error": str(e)}, status=500)


async def api_monitor(request):
    sid = int(request.match_info["id"])
    server = db.get_server(sid)
    if not server:
        return web.json_response({"error": "not found"}, status=404)
    loop = asyncio.get_event_loop()
    try:
        res = await loop.run_in_executor(None, linux_monitor, server)
        return web.json_response(res)
    except Exception as e:
        return web.json_response({"ok": False, "error": str(e)}, status=500)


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
    seed_default_servers()
    app = web.Application(middlewares=[security_headers])
    app.router.add_get("/", index)
    app.router.add_get("/ws/term", ws_term)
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
    app.router.add_post("/api/copy", api_copy)
    app.router.add_static("/static/", STATIC_DIR, show_index=False)
    return app


if __name__ == "__main__":
    app = make_app()
    web.run_app(app, host=HOST, port=PORT)
