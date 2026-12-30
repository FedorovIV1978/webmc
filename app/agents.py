"""Agent hub: reverse-WSS transport for Windows (and other) agents."""
import asyncio
import json
import time
import uuid
import shlex

from aiohttp import web, WSMsgType

import db

MAX_MSG = 32 * 1024 * 1024  # 32 MB for file transfers


class AgentHub:
    def __init__(self):
        self.agents = {}   # agent_id -> {"ws": WS, "info": dict, "last_seen": int}
        self.pending = {}  # msg_id -> asyncio.Future
        self.shell_listeners = {}  # (agent_id, sid) -> browser WS

    def is_online(self, agent_id):
        a = self.agents.get(agent_id)
        return bool(a and not a["ws"].closed)

    def statuses(self):
        return {aid: {"online": self.is_online(aid), "info": a["info"], "last_seen": a["last_seen"]}
                for aid, a in self.agents.items()}

    async def send(self, agent_id, payload):
        a = self.agents.get(agent_id)
        if not a or a["ws"].closed:
            raise RuntimeError("агент не подключён")
        await a["ws"].send_str(json.dumps(payload, ensure_ascii=False))

    async def call(self, agent_id, payload, timeout=60):
        msg_id = payload.get("id") or ("m" + uuid.uuid4().hex)
        payload = dict(payload, id=msg_id)
        fut = asyncio.get_event_loop().create_future()
        self.pending[msg_id] = fut
        try:
            await self.send(agent_id, payload)
            return await asyncio.wait_for(fut, timeout=timeout)
        finally:
            self.pending.pop(msg_id, None)

    def resolve(self, msg_id, value):
        fut = self.pending.get(msg_id)
        if fut and not fut.done():
            fut.set_result(value)

    def reject_all(self, agent_id):
        for mid, fut in list(self.pending.items()):
            if not fut.done():
                fut.set_exception(RuntimeError("агент отключился"))
        self.pending.clear()
        for (aid, sid), ws in list(self.shell_listeners.items()):
            if aid == agent_id:
                try:
                    asyncio.create_task(ws.send_json({"type": "exit"}))
                except Exception:
                    pass
                self.shell_listeners.pop((aid, sid), None)


hub = AgentHub()


async def ws_agent(request):
    """WSS endpoint for agents. nginx terminates mTLS on :9443 and sets X-Client-Verify."""
    verify = request.headers.get("X-Client-Verify", "")
    dn = request.headers.get("X-Client-DN", "")
    if verify != "SUCCESS":
        return web.json_response({"error": "client certificate required"}, status=401)
    if "mc-web-agent" not in dn:
        return web.json_response({"error": "agent certificate required"}, status=403)

    ws = web.WebSocketResponse(max_msg_size=MAX_MSG, heartbeat=30)
    await ws.prepare(request)
    agent_id = None
    sid = None

    try:
        async for msg in ws:
            if msg.type != WSMsgType.TEXT:
                continue
            try:
                data = json.loads(msg.data)
            except Exception:
                continue
            typ = data.get("type")

            if typ == "hello":
                agent_id = str(data.get("agent_id") or "").strip()
                if not agent_id:
                    await ws.send_json({"type": "error", "message": "agent_id required"})
                    break
                info = {
                    "hostname": data.get("hostname") or agent_id,
                    "username": data.get("username") or "SYSTEM",
                    "os": data.get("os") or "windows",
                    "version": data.get("version") or "",
                    "dn": dn,
                }
                old = hub.agents.get(agent_id)
                if old and old["ws"] is not old and not old["ws"].closed:
                    hub.reject_all(agent_id)
                    try:
                        await old["ws"].close()
                    except Exception:
                        pass
                hub.agents[agent_id] = {"ws": ws, "info": info, "last_seen": int(time.time())}

                # auto-register as a server in DB
                existing = db.list_servers()
                found = next((s for s in existing if s.get("type") == "agent" and s.get("agent_id") == agent_id), None)
                name = "win:" + info["hostname"]
                if found:
                    db.upsert_server({"id": found["id"], "name": name, "type": "agent",
                                      "agent_id": agent_id, "os_type": "windows",
                                      "username": info["username"], "host": "",
                                      "meta": json.dumps(info, ensure_ascii=False)})
                else:
                    db.upsert_server({"name": name, "type": "agent", "agent_id": agent_id,
                                      "os_type": "windows", "username": info["username"],
                                      "host": "", "meta": json.dumps(info, ensure_ascii=False)})
                await ws.send_json({"type": "hello_ack", "agent_id": agent_id, "ts": int(time.time())})

            elif typ == "heartbeat":
                if agent_id and agent_id in hub.agents:
                    hub.agents[agent_id]["last_seen"] = int(time.time())

            elif typ == "result":
                hub.resolve(data.get("id"), data)

            elif typ == "shell_ready":
                hub.resolve(data.get("id"), data)

            elif typ == "shell_out":
                listener = hub.shell_listeners.get((agent_id, data.get("sid")))
                if listener is not None and not listener.closed:
                    try:
                        await listener.send_json({"type": "out", "data": data.get("data", "")})
                    except Exception:
                        pass

            elif typ == "shell_exit":
                listener = hub.shell_listeners.get((agent_id, data.get("sid")))
                if listener is not None and not listener.closed:
                    try:
                        await listener.send_json({"type": "exit"})
                    except Exception:
                        pass
                hub.shell_listeners.pop((agent_id, data.get("sid")), None)

            elif typ == "log":
                print(f"[agent:{agent_id}] {data.get('message','')}", flush=True)
    except Exception as e:
        print(f"[agent:{agent_id}] ws error: {e}", flush=True)
    finally:
        if agent_id and hub.agents.get(agent_id, {}).get("ws") is ws:
            hub.agents.pop(agent_id, None)
            db.audit(None, agent_id, "agent_disconnect", "")
        hub.reject_all(agent_id) if agent_id else None
        if sid:
            hub.shell_listeners.pop((agent_id, sid), None)
        try:
            if not ws.closed:
                await ws.close()
        except Exception:
            pass
    return ws


# ---------- remote file abstraction for copy ----------

AGENT_COPY_LIMIT = 24 * 1024 * 1024  # keep under WS max_msg_size with base64 overhead


class AgentFile:
    """Minimal SFTP-like interface over an agent."""
    def __init__(self, agent_id, base_path):
        self.agent_id = agent_id
        self.base = base_path

    async def stat(self, path):
        res = await hub.call(self.agent_id, {"type": "file_stat", "path": path}, timeout=30)
        if not res.get("ok"):
            raise FileNotFoundError(res.get("error", path))
        return {"is_dir": bool(res.get("is_dir")), "size": int(res.get("size") or 0)}

    async def listdir(self, path):
        res = await hub.call(self.agent_id, {"type": "file_list", "path": path}, timeout=30)
        if not res.get("ok"):
            raise RuntimeError(res.get("error", path))
        return res.get("items") or []

    async def read(self, path, max_bytes=None):
        import base64
        limit = AGENT_COPY_LIMIT if max_bytes is None else min(max_bytes, AGENT_COPY_LIMIT)
        st = await self.stat(path)
        if int(st.get("size") or 0) > limit:
            raise RuntimeError(f"Файл слишком большой для передачи через агент ({st.get('size')} байт, лимит {limit}). "
                               "Используйте прямой канал (scp/rsync) для больших файлов.")
        res = await hub.call(self.agent_id, {"type": "file_read", "path": path}, timeout=300)
        if not res.get("ok"):
            raise RuntimeError(res.get("error", path))
        return base64.b64decode(res.get("data", ""))

    async def write(self, path, data):
        import base64
        if len(data) > AGENT_COPY_LIMIT:
            raise RuntimeError(f"Файл слишком большой для передачи через агент ({len(data)} байт, лимит {AGENT_COPY_LIMIT}).")
        res = await hub.call(self.agent_id, {"type": "file_write", "path": path,
                                             "data": base64.b64encode(data).decode("ascii")}, timeout=300)
        if not res.get("ok"):
            raise RuntimeError(res.get("error", path))

    async def mkdir(self, path):
        res = await hub.call(self.agent_id, {"type": "file_mkdir", "path": path}, timeout=30)
        if not res.get("ok"):
            raise RuntimeError(res.get("error", path))

    async def close(self):
        pass


class SSHFile:
    """Async wrapper around paramiko SFTP using run_in_executor."""
    def __init__(self, client, loop):
        self.client = client
        self.sftp = client.open_sftp()
        self.loop = loop

    async def stat(self, path):
        import stat as statmod
        st = await self.loop.run_in_executor(None, self.sftp.stat, path)
        return {"is_dir": statmod.S_ISDIR(st.st_mode), "size": st.st_size}

    async def listdir(self, path):
        attrs = await self.loop.run_in_executor(None, self.sftp.listdir_attr, path)
        import stat as statmod
        return [{"name": a.filename, "is_dir": statmod.S_ISDIR(a.st_mode), "size": a.st_size} for a in attrs]

    async def read(self, path, max_bytes=None):
        def _read():
            with self.sftp.open(path, "rb") as f:
                data = f.read() if max_bytes is None else f.read(max_bytes)
                if max_bytes is not None and f.read(1):
                    raise RuntimeError(f"Файл слишком большой для буферизованного чтения (> {max_bytes} байт)")
                return data
        return await self.loop.run_in_executor(None, _read)

    async def write(self, path, data):
        def _write():
            with self.sftp.open(path, "wb") as f:
                f.write(data)
        await self.loop.run_in_executor(None, _write)

    async def mkdir(self, path):
        await self.loop.run_in_executor(None, self.client.exec_command, f"mkdir -p {shlex.quote(path)}")

    async def put_from_local(self, local_path, remote_path):
        await self.loop.run_in_executor(None, self.sftp.put, local_path, remote_path)

    async def get_to_local(self, remote_path, local_path):
        await self.loop.run_in_executor(None, self.sftp.get, remote_path, local_path)

    async def close(self):
        try:
            await self.loop.run_in_executor(None, self.sftp.close)
        except Exception:
            pass
        try:
            await self.loop.run_in_executor(None, self.client.close)
        except Exception:
            pass


async def copy_file_chunked(src, dst, sp, dp, chunk=4 * 1024 * 1024):
    """Copy one file. SSH<->SSH streams in chunks; agent/mixed path is size-limited."""
    if isinstance(src, SSHFile) and isinstance(dst, SSHFile):
        def _copy():
            with src.sftp.open(sp, "rb") as rf, dst.sftp.open(dp, "wb") as wf:
                while True:
                    b = rf.read(chunk)
                    if not b:
                        break
                    wf.write(b)
        await src.loop.run_in_executor(None, _copy)
        return
    st = await src.stat(sp)
    size = int(st.get("size") or 0)
    limit = AGENT_COPY_LIMIT
    if size > limit:
        raise RuntimeError(
            f"Файл слишком большой для передачи через агент/смешанный канал "
            f"({size} байт, лимит {limit}). Для больших файлов используйте прямой rsync/scp между SSH-хостами.")
    data = await src.read(sp, max_bytes=limit)
    await dst.write(dp, data)
