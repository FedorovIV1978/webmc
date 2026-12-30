#!/usr/bin/env python3
"""mc-web Telegram informer / approval bridge (stdlib only, no bot token in mc-web).

Deploy on a host with access to api.telegram.org (e.g. 132.243.195.2).
Config (chmod 600): /opt/mcweb-telegram-bot/bot.conf
  TG_BOT_TOKEN=123456:AA...
  MCWEB_API=https://cons.docentnecod.ru
  MCWEB_CERT=/opt/mcweb-telegram-bot/bridge.crt
  MCWEB_KEY=/opt/mcweb-telegram-bot/bridge.key
  TG_CHAT_ID=123456789            # optional extra pin
  TG_API=https://api.telegram.org  # optional proxy override
  STATE_FILE=/opt/mcweb-telegram-bot/state.json

The bridge cert must be issued by the mc-web CA and bound to TG_CHAT_ID via
POST /api/telegram/bind on mc-web. mc-web never stores the bot token and never
needs outbound access to api.telegram.org.
"""
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

CONF_PATH = os.environ.get("MCWEB_BOT_CONF", "/opt/mcweb-telegram-bot/bot.conf")


def load_conf():
    cfg = {}
    if os.path.exists(CONF_PATH):
        for line in open(CONF_PATH, encoding="utf-8"):
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                cfg[k.strip()] = v.strip().strip('"').strip("'")
    for k in ("TG_BOT_TOKEN", "MCWEB_API", "MCWEB_CERT", "MCWEB_KEY", "TG_CHAT_ID",
              "TG_API", "STATE_FILE"):
        if os.environ.get(k):
            cfg[k] = os.environ[k]
    return cfg


CFG = load_conf()
TOKEN = CFG.get("TG_BOT_TOKEN", "")
API = (CFG.get("MCWEB_API") or "https://cons.docentnecod.ru").rstrip("/")
CERT = CFG.get("MCWEB_CERT") or ""
KEY = CFG.get("MCWEB_KEY") or ""
PIN_CHAT = CFG.get("TG_CHAT_ID") or ""
TG_API = (CFG.get("TG_API") or "https://api.telegram.org").rstrip("/")
STATE_FILE = CFG.get("STATE_FILE") or "/opt/mcweb-telegram-bot/state.json"


def log(msg):
    print(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {msg}", flush=True)


def state():
    try:
        return json.load(open(STATE_FILE, encoding="utf-8"))
    except Exception:
        return {"offset": 0}


def save_state(st):
    os.makedirs(os.path.dirname(STATE_FILE), exist_ok=True)
    tmp = STATE_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(st, f)
    os.replace(tmp, STATE_FILE)


def http_json(url, data=None, mtls=False, timeout=30):
    headers = {}
    body = None
    if data is not None:
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json"
    ctx = None
    if mtls:
        if not (CERT and KEY):
            raise RuntimeError("MCWEB_CERT / MCWEB_KEY не заданы")
        ctx = ssl.create_default_context()
        ctx.load_cert_chain(CERT, KEY)
    req = urllib.request.Request(url, data=body, headers=headers,
                                 method="POST" if body is not None else "GET")
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
        return json.loads(resp.read().decode("utf-8"))


def tg(method, data=None, timeout=35):
    return http_json(f"{TG_API}/bot{TOKEN}/{method}", data=data, timeout=timeout)


def tg_send(chat_id, text, keyboard=None, message_id=None):
    payload = {"chat_id": chat_id, "text": text, "disable_web_page_preview": True}
    if keyboard:
        payload["reply_markup"] = {"inline_keyboard": keyboard}
    if message_id:
        payload["message_id"] = int(message_id)
        if "reply_markup" not in payload:
            payload["reply_markup"] = {"inline_keyboard": []}  # remove buttons after callback
        return tg("editMessageText", payload)
    return tg("sendMessage", payload)


def mcweb(method, data=None, timeout=30):
    return http_json(API + "/api/telegram/" + method, data=data, mtls=True, timeout=timeout)


def handle_updates(st):
    updates = tg("getUpdates", {"offset": st.get("offset", 0), "timeout": 20,
                                "allowed_updates": ["callback_query", "message"]})["result"]
    for u in updates:
        st["offset"] = max(st.get("offset", 0), u["update_id"] + 1)
        save_state(st)
        cb = u.get("callback_query")
        if cb:
            data = cb.get("data") or ""
            chat_id = str(cb.get("message", {}).get("chat", {}).get("id") or "")
            action = "approve" if data.startswith("a:") else ("cancel" if data.startswith("c:") else "")
            nonce = data[2:]
            try:
                if PIN_CHAT and chat_id != PIN_CHAT:
                    res = {"ok": False, "text": "Отклонено: chat_id не совпадает с привязкой"}
                else:
                    res = mcweb("callback", {"nonce": nonce, "action": action, "chat_id": chat_id})
                text = res.get("text") or ("Отклонено: " + str(res.get("error", "unknown")))
                try:
                    tg("answerCallbackQuery", {"callback_query_id": cb["id"], "text": text[:200]})
                except Exception as e:
                    log(f"answerCallbackQuery: {e}")
                try:
                    tg_send(chat_id, text, message_id=cb.get("message", {}).get("message_id"))
                except Exception as e:
                    log(f"editMessageText: {e}")
            except Exception as e:
                log(f"callback failed: {e}")
                try:
                    tg("answerCallbackQuery", {"callback_query_id": cb["id"],
                                               "text": "Ошибка связи с mc-web"})
                except Exception:
                    pass
            continue
        msg = u.get("message") or {}
        chat_id = str(msg.get("chat", {}).get("id") or "")
        text = (msg.get("text") or "").strip()
        if text in ("/ping", "/status") and (not PIN_CHAT or chat_id == PIN_CHAT):
            try:
                s = mcweb("status")
                pending = s.get("counts", {}).get("delivered", 0) + s.get("counts", {}).get("pending", 0)
                bindings = len([b for b in s.get("bindings", []) if b.get("enabled")])
                tg_send(chat_id, f"mc-web: связь OK · привязок: {bindings} · ожидают: {pending}")
            except Exception as e:
                tg_send(chat_id, f"mc-web: ошибка связи: {e}")


def poll_outbox():
    try:
        res = mcweb("pending", timeout=15)
    except Exception as e:
        log(f"pending: {e}")
        return
    chat_id = str(res.get("chat_id") or "")
    if PIN_CHAT and chat_id != PIN_CHAT:
        log(f"chat_id mismatch: bound={chat_id}, pin={PIN_CHAT}")
        return
    for item in res.get("items") or []:
        if PIN_CHAT and item["chat_id"] != PIN_CHAT:
            continue
        try:
            sent = tg_send(item["chat_id"], item["message"], item.get("keyboard") or None,
                           message_id=item.get("telegram_message_id") or None)
            mid = str((sent.get("result") or {}).get("message_id") or item.get("telegram_message_id") or "")
            mcweb("ack", {"nonce": item.get("nonce", ""), "message_id": mid, "id": item.get("id")})
            log(f"sent {item['kind']} id={item['id']} msg={mid}")
        except Exception as e:
            log(f"send failed id={item['id']}: {e}")


def main():
    if not TOKEN or not CERT or not KEY:
        log("нет TG_BOT_TOKEN / MCWEB_CERT / MCWEB_KEY — проверьте bot.conf")
        sys.exit(1)
    # verify mTLS connection on startup
    res = mcweb("pending", timeout=15)
    log(f"mc-web OK, bound chat_id={res.get('chat_id')}")
    st = state()
    while True:
        try:
            handle_updates(st)
            poll_outbox()
        except Exception as e:
            log(f"loop: {e}")
            time.sleep(5)


if __name__ == "__main__":
    main()
