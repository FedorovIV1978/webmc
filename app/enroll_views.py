"""HTTP views for corrected Day 3: QR binding, trusted phone PWA, 3-minute access pages."""
import os
import re
import io
import json
import asyncio
import time
import hashlib
import traceback

from aiohttp import web

import db
import certs
import enroll
import webauthn_mc

TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{32,64}$")
TOKEN_PUBLIC_RE = re.compile(
    r"^/(?:"
    r"b/[A-Za-z0-9_-]{32,64}"
    r"|api/bind/[A-Za-z0-9_-]{32,64}/(?:status|p12|webauthn/options|webauthn/confirm)"
    r"|a/[A-Za-z0-9_-]{32,64}"
    r"|api/access/[A-Za-z0-9_-]{32,64}/(?:enter|status|p12)"
    r")$"
)


def _host(request):
    raw = (request.headers.get("Host") or "localhost").split(",")[0].strip()
    if raw.startswith("["):
        return raw.split("]")[0] + "]"
    return raw.split(":")[0]


def _origin(request):
    proto = request.headers.get("X-Forwarded-Proto") or "https"
    host = (request.headers.get("Host") or "localhost").split(",")[0].strip()
    return f"{proto}://{host}"


def _base_url(request):
    return os.environ.get("MCWEB_BASE_URL", "").rstrip("/") or _origin(request)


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


def mtls_ok(request):
    if request.headers.get("X-Client-Verify") == "SUCCESS":
        return True
    if request.headers.get("X-Client-Verify"):
        return False
    return (request.remote or "") in ("127.0.0.1", "::1", "localhost")


def _qr_svg(url):
    try:
        import qrcode
        import qrcode.image.svg
        img = qrcode.make(url, image_factory=qrcode.image.svg.SvgPathImage)
        buf = io.BytesIO()
        img.save(buf)
        return buf.getvalue().decode("utf-8")
    except Exception:
        return ""


def _err(msg, status=400):
    return web.json_response({"error": msg}, status=status)


async def _body(request):
    try:
        return await request.json()
    except Exception:
        return {}


WEBAUTHN_JS = r"""
function b64uToBuf(s){ const pad='='.repeat((4-s.length%4)%4); const b=atob((s+pad).replace(/-/g,'+').replace(/_/g,'/'));
  const out=new Uint8Array(b.length); for(let i=0;i<b.length;i++) out[i]=b.charCodeAt(i); return out; }
function bufToB64u(b){ let s=''; for(let i=0;i<b.length;i++) s+=String.fromCharCode(b[i]);
  return btoa(s).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,''); }
function packAssertion(cred){
  return {id:cred.id, rawId:bufToB64u(new Uint8Array(cred.rawId)), type:cred.type,
    clientDataJSON:bufToB64u(new Uint8Array(cred.response.clientDataJSON)),
    authenticatorData:bufToB64u(new Uint8Array(cred.response.authenticatorData)),
    signature:bufToB64u(new Uint8Array(cred.response.signature))};
}
function packRegistration(cred){
  return {id:cred.id, rawId:bufToB64u(new Uint8Array(cred.rawId)), type:cred.type,
    clientDataJSON:bufToB64u(new Uint8Array(cred.response.clientDataJSON)),
    attestationObject:bufToB64u(new Uint8Array(cred.response.attestationObject))};
}
async function getAssertion(challenge, allowCredentials, rpId){
  const pk={challenge:b64uToBuf(challenge), rpId, userVerification:'required', timeout:180000};
  if(allowCredentials && allowCredentials.length) pk.allowCredentials=allowCredentials.map(c=>({type:'public-key', id:b64uToBuf(c.id)}));
  const cred=await navigator.credentials.get({publicKey:pk});
  if(!cred) throw new Error('подтверждение отменено');
  return packAssertion(cred);
}
"""


# --- Console routes (strict mTLS, primary operator cert) ---

async def api_enroll_state(request):
    if not mtls_ok(request):
        return _err("client certificate required", 403)
    return web.json_response(enroll.state_summary())


async def api_enroll_bind_create(request):
    if not mtls_ok(request):
        return _err("client certificate required", 403)
    data = await _body(request)
    by = cert_identity(request)
    try:
        res = await asyncio.to_thread(enroll.create_bind, data.get("name") or "phone", by)
    except PermissionError as e:
        return _err(str(e), 403)
    except Exception as e:
        traceback.print_exc()
        return _err(str(e), 500)
    url = _base_url(request) + "/b/" + res["token"]
    return web.json_response({
        "ok": True, "bind": res, "url": url, "qr_svg": _qr_svg(url),
        "password": res["p12_password"], "password_hint": "Покажите пароль на экране сервера и введите его руками на смартфоне",
    })


async def api_enroll_bind_deny(request):
    if not mtls_ok(request):
        return _err("client certificate required", 403)
    try:
        bid = int(request.match_info["id"])
    except Exception:
        return _err("bad id")
    conn = db.get_conn()
    row = conn.execute("SELECT token FROM bind_sessions WHERE id=?", (bid,)).fetchone()
    conn.close()
    if not row:
        return _err("not found", 404)
    return web.json_response({"ok": True, "bind": enroll.deny_bind(row["token"], cert_identity(request))})


async def api_enroll_device_revoke(request):
    if not mtls_ok(request):
        return _err("client certificate required", 403)
    try:
        did = int(request.match_info["id"])
    except Exception:
        return _err("bad id")
    res = await asyncio.to_thread(enroll.revoke_device, did, cert_identity(request))
    if not res:
        return _err("not found", 404)
    return web.json_response({"ok": True, "revoke": res})


async def api_enroll_access_list(request):
    if not mtls_ok(request):
        return _err("client certificate required", 403)
    conn = db.get_conn()
    rows = [dict(r) for r in conn.execute(
        "SELECT id,token,code,status,phone_device_id,cert_name,cert_kind,ttl_seconds,cert_id,client_ip,created_at,expires_at,entered_at,approved_at,consumed_at FROM access_sessions ORDER BY id DESC LIMIT 50")]
    conn.close()
    for r in rows:
        r.pop("p12_password", None)
    return web.json_response({"access": rows})


# --- Bootstrap /b/<token> (short-lived, token-scoped, no cert needed to start) ---

BOOTSTRAP_HTML = r"""<!doctype html>
<html lang="ru"><head><meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"/>
<meta name="apple-mobile-web-app-capable" content="yes"/><meta name="theme-color" content="#0b1220"/>
<title>mc-web · привязка устройства</title><link rel="manifest" href="/manifest.webmanifest"/>
<style>
body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#0b1220;color:#e8eef7;margin:0;padding:20px;line-height:1.45}
.card{max-width:520px;margin:0 auto;background:#121c2b;border:1px solid #29405f;border-radius:14px;padding:20px;box-shadow:0 10px 30px rgba(0,0,0,.35)}
h1{margin:0 0 8px;font-size:21px}p,li{color:#a9bcd2;font-size:14px}ol{padding-left:20px;color:#a9bcd2;font-size:14px}
.btn{display:inline-block;padding:11px 15px;margin:8px 6px 8px 0;border-radius:10px;border:1px solid #3a6ea5;background:#1a3a5c;color:#fff;font-size:15px;text-decoration:none;cursor:pointer}
.btn.primary{background:#22643e;border-color:#2f9c61}.btn:disabled{opacity:.5}
.box{background:#09111b;border:1px solid #35506f;border-radius:10px;padding:12px;margin:12px 0}
.hidden{display:none}.muted{color:#8ea3bb;font-size:12px}.ok{color:#7ee2a0}.err{color:#ff9b9b}.warn{color:#ffd37a}
.big{font-family:ui-monospace,Menlo,monospace;font-size:18px;word-break:break-all}
#countdown{font-weight:700;color:#ffd37a}
</style></head><body><div class="card">
<h1>Привязка доверенного устройства</h1>
<p id="timerLine">Ссылка живёт <span id="countdown">--:--</span>. После истечения сервер её уничтожит.</p>
<div id="step1">
  <p>1. Скачайте и установите сертификат <span class="big">.p12</span> на смартфон.</p>
  <p>2. <b>Пароль к сертификату показан на экране сервера/консоли</b> — введите его руками на смартфоне (исключает дистанционный вариант: оба устройства перед вами).</p>
  <p>3. На iOS: «Загрузить профиль» → Настройки → Основные → VPN и управление устройствами → установить профиль (вводить пароль вручную). Если Safari не предлагает сертификат, включите полное доверие к <b>mc-web-ca</b>: Настройки → Основные → О устройстве → Настройки доверия сертификатам. На Android: импорт сертификата клиента в хранилище браузера/ОС.</p>
  <p>4. После установки нажмите «Проверить сертификат» — страница перезагрузится с вашим новым сертификатом.</p>
  <a id="p12Btn" class="btn primary" href="#">Скачать сертификат (.p12)</a>
  <button class="btn" id="reloadBtn">Проверить сертификат</button>
</div>
<div id="step2" class="hidden">
  <p class="ok">Сертификат распознан: доверенное устройство подтверждено сервером.</p>
  <p>5. Подтвердите привязку биометрией (<b>Face ID / отпечаток</b>). Это создаст passkey только на этом устройстве.</p>
  <button class="btn primary" id="confirmBtn">Подтвердить Face ID / отпечатком</button>
</div>
<div id="step3" class="hidden">
  <p class="ok">Готово. Устройство внесено в доверенные.</p>
  <p>Откройте веб-приложение по новой одноразовой ссылке и добавьте его «На экран «Домой»» (iOS/Android):</p>
  <div class="box"><a id="appLink" class="btn primary" href="#">Открыть веб-приложение</a></div>
  <p class="muted">Каждый новый запуск генерирует новую ссылку, привязанную к отпечатку сертификата этого устройства.</p>
</div>
<div id="msg" class="muted" style="margin-top:12px"></div>
</div>
<script>
const TOKEN = __TOKEN__;
const RP_ID = __RP_ID__;
const $ = (id)=>document.getElementById(id);
let biometry = null;
function setMsg(t,cls='muted'){ const e=$('msg'); e.className=cls; e.textContent=t; }
$('p12Btn').href = '/api/bind/'+TOKEN+'/p12';
$('reloadBtn').onclick = ()=>location.reload();

async function refresh(){
  try{
    const r = await fetch('/api/bind/'+TOKEN+'/status');
    const d = await r.json();
    if(!r.ok){ setMsg(d.error||'Ошибка','err'); return; }
    const left = Math.max(0, d.expires_at - Math.floor(Date.now()/1000));
    $('countdown').textContent = String(Math.floor(left/60)).padStart(2,'0')+':'+String(left%60).padStart(2,'0');
    if(d.status==='expired'||d.status==='denied'){ setMsg('Ссылка уничтожена сервером. Запросите новый QR в консоли.','err'); return; }
    if(d.status==='consumed'){
      $('step1').classList.add('hidden'); $('step2').classList.add('hidden'); $('step3').classList.remove('hidden');
      $('appLink').href = '/phone/s';
      return;
    }
    if(d.cert_seen){
      $('step1').classList.add('hidden'); $('step2').classList.remove('hidden');
      const o = await fetch('/api/bind/'+TOKEN+'/webauthn/options');
      biometry = o.ok ? await o.json() : null;
      if(!biometry) setMsg('Не удалось получить вызов биометрии','err');
    }
  }catch(e){ setMsg('Ошибка связи: '+e.message,'err'); }
}
""" + WEBAUTHN_JS + r"""
$('confirmBtn').onclick = async ()=>{
  if(!biometry){ setMsg('Сначала обновите страницу с установленным сертификатом','err'); return; }
  setMsg('Ожидаем Face ID / отпечаток...','warn');
  try{
    const cred = await navigator.credentials.create({publicKey:{
      challenge: b64uToBuf(biometry.challenge),
      rp:{id:RP_ID,name:'mc-web'},
      user:{id:b64uToBuf(biometry.user_handle),name:'mc-web-phone',displayName:'mc-web phone'},
      pubKeyCredParams:[{type:'public-key',alg:-7},{type:'public-key',alg:-257}],
      authenticatorSelection:{authenticatorAttachment:'platform',userVerification:'required',residentKey:'preferred'},
      attestation:'none', timeout:180000}});
    const r = await fetch('/api/bind/'+TOKEN+'/webauthn/confirm',{
      method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(packRegistration(cred))});
    const d = await r.json();
    if(!r.ok) throw new Error(d.error||('HTTP '+r.status));
    $('appLink').href = '/phone/s';
    $('step2').classList.add('hidden'); $('step3').classList.remove('hidden');
    setMsg('Подтверждено биометрией','ok');
  }catch(e){ setMsg('Ошибка: '+e.message,'err'); }
};
if('serviceWorker' in navigator){ navigator.serviceWorker.register('/sw.js').catch(()=>{}); }
refresh(); setInterval(refresh, 4000);
</script></body></html>"""


async def _maybe_seen_bind_cert(request, row):
    """Recognize the freshly installed phone cert on the bootstrap/status request."""
    if row["status"] != "pending" or not mtls_ok(request):
        return row
    if (cert_serial(request) or "").upper() != (row["phone_cert_serial"] or "").upper():
        return row
    new, err = await asyncio.to_thread(enroll.bind_seen_cert,
                                      request.match_info["token"],
                                      cert_identity(request), cert_serial(request))
    return new or row


async def bootstrap_page(request):
    token = request.match_info["token"]
    row = enroll.get_bind(token)
    if not row or row["expires_at"] < int(time.time()) or row["status"] in ("consumed", "denied", "expired"):
        return web.Response(text="<!doctype html><meta charset='utf-8'><h2>Ссылка уничтожена сервером</h2><p>Время истекло или привязка завершена. Создайте новый QR в консоли.</p>",
                            content_type="text/html", status=410)
    row = await _maybe_seen_bind_cert(request, row)
    html = BOOTSTRAP_HTML.replace("__TOKEN__", json.dumps(token)).replace("__RP_ID__", json.dumps(_host(request)))
    return web.Response(text=html, content_type="text/html", charset="utf-8",
                        headers={"Cache-Control": "no-store"})


async def api_bind_status(request):
    token = request.match_info["token"]
    row = enroll.get_bind(token)
    if not row:
        return _err("not found", 404)
    if row["expires_at"] < int(time.time()) and row["status"] in ("pending", "cert_seen"):
        enroll.expire_stale()
        row = enroll.get_bind(token)
    if row["status"] in ("denied", "expired"):
        return web.json_response({"status": row["status"], "expires_at": row["expires_at"]}, status=410)
    row = await _maybe_seen_bind_cert(request, row)
    out = {
        "status": row["status"], "cert_seen": row["status"] in ("cert_seen", "consumed"),
        "expires_at": row["expires_at"], "name": row["name"],
    }
    if row["status"] == "consumed" and mtls_ok(request):
        dev = enroll.trusted_device_for(cert_identity(request), cert_serial(request))
        if dev and dev.get("cert_id") == row["phone_cert_id"]:
            fresh = enroll.new_phone_link(dev)
            out["phone_link"] = "/phone/s/" + fresh["token"]
    return web.json_response(out)


async def api_bind_p12(request):
    token = request.match_info["token"]
    row = enroll.mark_bind_p12_downloaded(token)
    if not row or row["status"] in ("denied", "expired", "consumed") or row["expires_at"] < int(time.time()):
        return _err("ссылка истекла", 410)
    p12 = row.get("p12_path") or ""
    if not p12 or not os.path.exists(p12):
        return _err("p12 missing", 404)
    resp = web.FileResponse(path=p12, headers={
        "Content-Disposition": f'attachment; filename="{_safe_filename(row["name"])}.p12"'
    })
    # iOS Safari only offers PKCS#12 as an installable profile with this MIME type
    resp.content_type = "application/x-pkcs12"
    return resp


def _safe_filename(s):
    return "".join(c for c in (s or "phone") if c.isalnum() or c in "-_")[:48] or "phone"


async def api_bind_webauthn_options(request):
    token = request.match_info["token"]
    ck, serial = cert_identity(request), cert_serial(request)
    # cert is required at this stage: phone must be recognized by its cert fingerprint
    if not mtls_ok(request):
        return _err("сертификат смартфона не распознан — установите .p12 и обновите страницу", 403)
    row = enroll.get_bind(token)
    if not row:
        return _err("not found", 404)
    if row["status"] == "pending":
        row, err = await asyncio.to_thread(enroll.bind_seen_cert, token, ck, serial)
        if err:
            return _err("сертификат смартфона не распознан: " + err, 403)
    if (ck, serial.upper()) != (row["phone_cert_key"], row["phone_cert_serial"].upper()) or row["status"] != "cert_seen":
        return _err("сертификат смартфона не распознан", 403)
    opts = await asyncio.to_thread(enroll.bind_webauthn_options, token)
    if not opts:
        return _err("bootstrap not ready", 409)
    return web.json_response(opts)


async def api_bind_webauthn_confirm(request):
    token = request.match_info["token"]
    ck, serial = cert_identity(request), cert_serial(request)
    if not mtls_ok(request):
        return _err("сертификат смартфона не распознан", 403)
    row = enroll.get_bind(token)
    if not row:
        return _err("not found", 404)
    if row["status"] == "pending":
        row, err = await asyncio.to_thread(enroll.bind_seen_cert, token, ck, serial)
        if err:
            return _err("сертификат смартфона не распознан: " + err, 403)
    if (ck, serial.upper()) != (row["phone_cert_key"], row["phone_cert_serial"].upper()) or row["status"] != "cert_seen":
        return _err("сертификат смартфона не распознан", 403)
    data = await _body(request)
    res, err = await asyncio.to_thread(
        enroll.confirm_bind_webauthn, token, data, _host(request), _origin(request))
    if err:
        return _err(err, 400)
    return web.json_response({"ok": True, **res})


# --- Trusted phone PWA (strict mTLS + fresh link bound to cert fingerprint) ---

MANIFEST = {
    "name": "mc-web", "short_name": "mc-web", "start_url": "/phone/s",
    "display": "standalone", "background_color": "#0b1220", "theme_color": "#0b1220",
    "icons": [{"src": "/icon.svg", "sizes": "any", "type": "image/svg+xml", "purpose": "any maskable"}],
}

SW_JS = r"""
self.addEventListener('install', e => self.skipWaiting());
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));
self.addEventListener('fetch', e => {
  if(e.request.method !== 'GET') return;
  e.respondWith(fetch(e.request).catch(()=>caches.match(e.request)));
});
"""

ICON_SVG = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="14" fill="#0b1220"/><path d="M14 22l10 10-10 10M30 42h20" fill="none" stroke="#7ee2a0" stroke-width="5" stroke-linecap="round" stroke-linejoin="round"/></svg>'


async def phone_manifest(request):
    if not mtls_ok(request):
        return _err("client certificate required", 403)
    return web.json_response(MANIFEST)


async def phone_sw(request):
    if not mtls_ok(request):
        return _err("client certificate required", 403)
    return web.Response(text=SW_JS, content_type="application/javascript", charset="utf-8")


async def phone_icon(request):
    if not mtls_ok(request):
        return _err("client certificate required", 403)
    return web.Response(text=ICON_SVG, content_type="image/svg+xml")


PHONE_HTML = r"""<!doctype html>
<html lang="ru"><head><meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"/>
<meta name="apple-mobile-web-app-capable" content="yes"/><meta name="theme-color" content="#0b1220"/>
<title>mc-web · доверенный телефон</title><link rel="manifest" href="/manifest.webmanifest"/>
<style>
body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#0b1220;color:#e8eef7;margin:0;padding:16px;line-height:1.45}
.card{max-width:540px;margin:0 auto}
h1{margin:0 0 4px;font-size:20px}p,li{color:#a9bcd2;font-size:14px}
.btn{display:inline-block;padding:12px 16px;margin:8px 6px 8px 0;border-radius:10px;border:1px solid #3a6ea5;background:#1a3a5c;color:#fff;font-size:15px;cursor:pointer;text-decoration:none}
.btn.primary{background:#22643e;border-color:#2f9c61}.btn.danger{background:#6b2626;border-color:#a94444}
.btn:disabled{opacity:.5}
.box{background:#121c2b;border:1px solid #29405f;border-radius:12px;padding:14px;margin:12px 0}
.code{font-family:ui-monospace,Menlo,monospace;font-size:22px;letter-spacing:2px;color:#8be9a8;word-break:break-all;user-select:all}
.url{font-family:ui-monospace,Menlo,monospace;font-size:12px;color:#9fb2c9;word-break:break-all;user-select:all}
.muted{color:#8ea3bb;font-size:12px}.ok{color:#7ee2a0}.err{color:#ff9b9b}.warn{color:#ffd37a}
table{width:100%;border-collapse:collapse;font-size:13px}td,th{text-align:left;padding:6px 4px;border-bottom:1px solid #243852}
</style></head><body><div class="card">
<h1>mc-web · доверенный телефон</h1>
<p class="muted">Устройство: <b id="devName"></b> · отпечаток <span id="devKey"></span> · ссылка обновляется при каждом запросе</p>
<div class="box">
  <p>1. Запросите временную страницу доступа (живёт <b>3 минуты</b>; если за это время в неё не зайдут — сервер убьёт её).</p>
  <button class="btn primary" id="reqBtn">Запросить страницу доступа (Face ID)</button>
  <div id="newAccess" class="hidden">
    <p class="ok" style="margin:12px 0 4px">Код доступа (покажите на экране для ввода):</p>
    <div class="code" id="code"></div>
    <p class="muted" style="margin:8px 0 2px">Одноразовая ссылка (новая при каждом запросе):</p>
    <div class="url" id="accessUrl"></div>
    <div><button class="btn" id="copyBtn">Скопировать ссылку</button><button class="btn danger" id="killBtn">Убить страницу</button></div>
    <p id="accessStatus" class="warn"></p>
  </div>
</div>
<div class="box hidden" id="approveBox">
  <p class="ok">Код введён на целевом устройстве. Подтвердите выдачу биометрией и выберите статус сертификата:</p>
  <div style="display:flex;gap:8px;flex-wrap:wrap">
    <label>Статус
      <select id="kind" style="padding:8px;border-radius:8px;background:#09111b;color:#eef5ff;border:1px solid #35506f">
        <option value="guest">гостевой (15 мин … 24 ч)</option>
        <option value="trusted">доверенный (до 90 дней)</option>
      </select>
    </label>
    <label>Срок
      <select id="ttl" style="padding:8px;border-radius:8px;background:#09111b;color:#eef5ff;border:1px solid #35506f"></select>
    </label>
  </div>
  <button class="btn primary" id="approveBtn">Выдать сертификат (Face ID)</button>
</div>
<div class="box" id="pwdBox" class="hidden">
  <p class="ok">Сертификат выдан. Пароль показан <b>только здесь / в консоли</b> — введите его руками на целевом устройстве:</p>
  <div class="code" id="pwd"></div>
  <p class="muted">Файл .p12 скачивается по ссылке доступа одним разом; пароль в ссылку не входит.</p>
</div>
<div class="box">
  <b>Активные страницы доступа</b>
  <table><tbody id="accessList"></tbody></table>
</div>
<p id="msg" class="muted"></p>
</div>
<script>
let LINK = __LINK__;
const RP_ID = __RP_ID__;
const ORIGIN = __ORIGIN__;
const $ = (id)=>document.getElementById(id);
let currentAccess = null;
function setMsg(t,cls='muted'){ const e=$('msg'); e.className=cls; e.textContent=t; }
function fillTtl(){
  const kind=$('kind').value, ttl=$('ttl'); ttl.innerHTML='';
  const opts = kind==='guest'
    ? [[15,'минут'],[30,'минут'],[60,'час'],[240,'часов'],[720,'часов'],[1440,'минут (24 ч)']]
    : [[1,'день'],[7,'дней'],[30,'дней'],[90,'дней']];
  for(const [v,label] of opts){ const o=document.createElement('option'); o.value=v; o.textContent=v+' '+label; ttl.appendChild(o); }
}
$('kind').onchange = fillTtl; fillTtl();
async function api(path, method='GET', body){
  const r = await fetch(path + (path.includes('?')?'&':'?') + 'link=' + encodeURIComponent(LINK),
    {method, headers: body?{'Content-Type':'application/json'}:{}, body: body?JSON.stringify(body):undefined});
  const d = await r.json().catch(()=>({}));
  if(!r.ok) throw new Error(d.error||('HTTP '+r.status));
  if(d.fresh_link) LINK = d.fresh_link.split('/').pop();
  return d;
}
async function challenge(){
  return await api('/api/phone/challenge','POST');
}
""" + WEBAUTHN_JS + r"""
$('reqBtn').onclick = async ()=>{
  $('reqBtn').disabled=true; setMsg('Подтвердите Face ID / отпечатком...','warn');
  try{
    const ch = await challenge();
    const wa = await getAssertion(ch.challenge, ch.allow_credentials, RP_ID);
    const d = await api('/api/phone/access','POST',{webauthn:wa});
    currentAccess = d.id;
    $('code').textContent = d.code;
    $('accessUrl').textContent = location.origin + d.url;
    $('copyBtn').onclick = async ()=>{ await navigator.clipboard.writeText(location.origin + d.url); setMsg('Ссылка скопирована','ok'); };
    $('killBtn').onclick = async ()=>{ await api('/api/phone/access/'+currentAccess+'/kill','POST'); currentAccess=null;
      $('newAccess').classList.add('hidden'); $('approveBox').classList.add('hidden'); setMsg('Страница убита','ok'); await refresh(); };
    $('newAccess').classList.remove('hidden');
    setMsg('Новая ссылка создана (3 минуты)','ok');
    await refresh();
  }catch(e){ setMsg('Ошибка: '+e.message,'err'); }
  finally{ $('reqBtn').disabled=false; }
};
$('approveBtn').onclick = async ()=>{
  if(!currentAccess){ setMsg('Сначала запросите страницу доступа','err'); return; }
  $('approveBtn').disabled=true; setMsg('Подтвердите Face ID / отпечатком...','warn');
  try{
    const ch = await challenge();
    const wa = await getAssertion(ch.challenge, ch.allow_credentials, RP_ID);
    const ttlUnit = $('kind').value==='guest' ? ($('ttl').value==='1440'||$('ttl').value==='15'||$('ttl').value==='30'?'minutes':'hours') : 'days';
    const d = await api('/api/phone/access/'+currentAccess+'/approve','POST',{
      webauthn:wa, kind:$('kind').value, ttl_value:Number($('ttl').value), ttl_unit:ttlUnit});
    $('pwd').textContent = d.p12_password;
    $('pwdBox').classList.remove('hidden');
    $('approveBox').classList.add('hidden');
    setMsg('Сертификат выдан: '+d.serial,'ok');
    await refresh();
  }catch(e){ setMsg('Ошибка: '+e.message,'err'); }
  finally{ $('approveBtn').disabled=false; }
};
async function refresh(){
  try{
    const d = await api('/api/phone/state');
    $('devName').textContent = d.device.name;
    $('devKey').textContent = d.device.cert_key;
    const rows = d.access||[];
    $('accessList').innerHTML = rows.slice(0,8).map(a=>`<tr><td>${a.code||'—'}</td><td>${a.status}</td><td>${a.cert_kind||''}</td></tr>`).join('') || '<tr><td class="muted">Пока нет запросов</td></tr>';
    const entered = rows.find(a=>a.status==='entered');
    if(entered){ currentAccess=entered.id; $('approveBox').classList.remove('hidden'); }
    else $('approveBox').classList.add('hidden');
    if(currentAccess){ const a=rows.find(x=>x.id===currentAccess);
      if(a && (a.status==='killed'||a.status==='consumed')) $('accessStatus').textContent='Страница '+a.status; }
  }catch(e){ setMsg('Ошибка: '+e.message,'err'); }
}
if('serviceWorker' in navigator){ navigator.serviceWorker.register('/sw.js').catch(()=>{}); }
refresh(); setInterval(refresh, 3000);
</script></body></html>"""


async def phone_link_entry(request):
    token = request.match_info["token"]
    ck, serial = cert_identity(request), cert_serial(request)
    if not mtls_ok(request):
        return _err("client certificate required", 403)
    dev, err = await asyncio.to_thread(enroll.verify_phone_link, token, ck, serial)
    if err:
        return _err("ссылка недействительна или отпечаток сессии не совпадает: " + err, 403)
    html = (PHONE_HTML
            .replace("__LINK__", json.dumps(token))
            .replace("__RP_ID__", json.dumps(_host(request)))
            .replace("__ORIGIN__", json.dumps(_origin(request))))
    return web.Response(text=html, content_type="text/html", charset="utf-8")


async def _phone_auth(request):
    """Verify mTLS + trusted device + fresh link bound to live cert fingerprint."""
    if not mtls_ok(request):
        return None, "client certificate required", 403
    ck, serial = cert_identity(request), cert_serial(request)
    token = (request.query.get("link") or "").strip()
    if not token:
        token = (await _body(request)).get("link", "")
    # Each API call consumes its own fresh link issued by /phone/s/{token} or previous response.
    dev, err = await asyncio.to_thread(enroll.verify_phone_link, token, ck, serial)
    if err:
        return None, err, 403
    return dev, None, 0


async def phone_link_mint(request):
    """mTLS + trusted phone cert -> fresh one-time link bound to live fingerprint."""
    if not mtls_ok(request):
        return _err("client certificate required", 403)
    dev = enroll.trusted_device_for(cert_identity(request), cert_serial(request))
    if not dev:
        return _err("устройство не в списке доверенных", 403)
    fresh = enroll.new_phone_link(dev)
    return web.HTTPFound("/phone/s/" + fresh["token"])


async def api_phone_link(request):
    if not mtls_ok(request):
        return _err("client certificate required", 403)
    dev = enroll.trusted_device_for(cert_identity(request), cert_serial(request))
    if not dev:
        return _err("устройство не в списке доверенных", 403)
    fresh = enroll.new_phone_link(dev)
    return web.json_response({"phone_link": "/phone/s/" + fresh["token"],
                              "device": {"id": dev["id"], "name": dev["name"], "cert_key": dev["cert_key"]}})


async def api_phone_state(request):
    dev, err, status = await _phone_auth(request)
    if err:
        return _err(err, status)
    fresh = enroll.new_phone_link(dev)
    rows = enroll.list_access_for_device(dev["id"])
    return web.json_response({"device": {"id": dev["id"], "name": dev["name"], "cert_key": dev["cert_key"]},
                              "fresh_link": "/phone/s/" + fresh["token"], "access": rows})


async def api_phone_challenge(request):
    dev, err, status = await _phone_auth(request)
    if err:
        return _err(err, status)
    fresh = enroll.new_phone_link(dev)
    return web.json_response({**enroll.phone_assertion_options(dev), "fresh_link": "/phone/s/" + fresh["token"]})


async def api_phone_access_create(request):
    dev, err, status = await _phone_auth(request)
    if err:
        return _err(err, status)
    data = await _body(request)
    ok, err = await asyncio.to_thread(enroll.verify_phone_assertion, dev, data.get("webauthn"), _host(request), _origin(request))
    if not ok:
        return _err(err, 403)
    res = await asyncio.to_thread(enroll.create_access_request, dev)
    fresh = enroll.new_phone_link(dev)
    return web.json_response({"ok": True, **res, "fresh_link": "/phone/s/" + fresh["token"]})


async def api_phone_access_approve(request):
    dev, err, status = await _phone_auth(request)
    if err:
        return _err(err, status)
    data = await _body(request)
    ok, err = await asyncio.to_thread(enroll.verify_phone_assertion, dev, data.get("webauthn"), _host(request), _origin(request))
    if not ok:
        return _err(err, 403)
    token = enroll.get_access_by_id(request.match_info["id"])
    if not token:
        return _err("not found", 404)
    res, err = await asyncio.to_thread(
        enroll.approve_access, token["token"], data.get("kind"),
        data.get("ttl_value"), data.get("ttl_unit"), dev, _host(request), _origin(request))
    if err:
        return _err(err, 400)
    fresh = enroll.new_phone_link(dev)
    return web.json_response({"ok": True, **res, "fresh_link": "/phone/s/" + fresh["token"]})


async def api_phone_access_kill(request):
    dev, err, status = await _phone_auth(request)
    if err:
        return _err(err, status)
    row = enroll.get_access_by_id(request.match_info["id"])
    if not row or row["phone_device_id"] != dev["id"]:
        return _err("not found", 404)
    fresh = enroll.new_phone_link(dev)
    return web.json_response({"ok": True, "access": enroll.kill_access_by_id(row["id"], dev["cert_key"]),
                              "fresh_link": "/phone/s/" + fresh["token"]})


# --- 3-minute access page /a/<token> (code entry, no cert until .p12 installed) ---

ACCESS_HTML = r"""<!doctype html>
<html lang="ru"><head><meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>mc-web · страница доступа</title><style>
body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#0b1220;color:#e8eef7;margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px}
.card{width:min(520px,100%);background:#121c2b;border:1px solid #29405f;border-radius:14px;padding:24px;box-shadow:0 10px 30px rgba(0,0,0,.35)}
h1{margin:0 0 8px;font-size:22px}p,li{color:#a9bcd2;font-size:14px;line-height:1.45}
input{width:100%;box-sizing:border-box;padding:14px 12px;border-radius:10px;border:1px solid #35506f;background:#09111b;color:#eef5ff;font-size:18px;letter-spacing:2px;text-transform:uppercase}
.btn{display:inline-block;padding:12px 16px;margin-top:12px;border-radius:10px;border:1px solid #3a6ea5;background:#1a3a5c;color:#fff;font-size:15px;cursor:pointer;text-decoration:none}
.btn.primary{background:#22643e;border-color:#2f9c61}.btn:disabled{opacity:.5}
.muted{color:#8ea3bb;font-size:12px}.ok{color:#7ee2a0}.err{color:#ff9b9b}.warn{color:#ffd37a}
.code{font-family:ui-monospace,Menlo,monospace;font-size:16px;color:#8be9a8}
.hidden{display:none}#countdown{font-weight:700;color:#ffd37a}
</style></head><body><div class="card">
<h1>Страница доступа mc-web</h1>
<p>Живёт <span id="countdown">--:--</span>. Если код не будет введён вовремя, сервер уничтожит страницу.</p>
<div id="enterBox">
  <p>Введите код, который показан на доверенном телефоне (формат <span class="code">DrY-3Gu-…</span>):</p>
  <input id="code" placeholder="XXX-XXX-XXX-XXX" autocomplete="off" autocapitalize="characters" />
  <button class="btn primary" id="enterBtn">Ввести код</button>
</div>
<div id="waitBox" class="hidden">
  <p class="warn">Код принят. Ожидайте подтверждения Face ID / отпечатком на доверенном телефоне, там же выберите статус сертификата (доверенный до 90 дней / гостевой 15 мин…24 ч).</p>
</div>
<div id="downloadBox" class="hidden">
  <p class="ok">Подтверждено. Пароль к <span class="code">.p12</span> показан на доверенном телефоне / сервере — введите его вручную при установке.</p>
  <a class="btn primary" id="dlBtn" href="#">Скачать сертификат (.p12)</a>
  <p class="muted">Скачивание одноразовое; после него страница уничтожается.</p>
</div>
<div id="deadBox" class="hidden">
  <p class="err" id="deadMsg">Страница уничтожена сервером.</p>
</div>
<p id="msg" class="muted"></p>
</div>
<script>
const TOKEN = __TOKEN__;
const $ = (id)=>document.getElementById(id);
function setMsg(t,cls='muted'){ const e=$('msg'); e.className=cls; e.textContent=t; }
function render(d){
  const left = Math.max(0, d.expires_at - Math.floor(Date.now()/1000));
  $('countdown').textContent = String(Math.floor(left/60)).padStart(2,'0')+':'+String(left%60).padStart(2,'0');
  ['enterBox','waitBox','downloadBox','deadBox'].forEach(id=>$(id).classList.add('hidden'));
  if(d.status==='pending') $('enterBox').classList.remove('hidden');
  else if(d.status==='entered') $('waitBox').classList.remove('hidden');
  else if(d.status==='approved'){ $('downloadBox').classList.remove('hidden'); $('dlBtn').href='/api/access/'+TOKEN+'/p12'; }
  else if(d.status==='consumed'){ $('deadBox').classList.remove('hidden'); $('deadMsg').textContent='Сертификат скачан. Страница уничтожена сервером.'; clearInterval(poll); }
  else { $('deadBox').classList.remove('hidden'); $('deadMsg').textContent='Страница не была использована за 3 минуты и уничтожена сервером.'; clearInterval(poll); }
}
$('enterBtn').onclick = async ()=>{
  const code=$('code').value.trim(); if(!code){ setMsg('Введите код','err'); return; }
  $('enterBtn').disabled=true;
  try{
    const r=await fetch('/api/access/'+TOKEN+'/enter',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({code})});
    const d=await r.json(); if(!r.ok) throw new Error(d.error||('HTTP '+r.status));
    setMsg('Код принят','ok'); await check();
  }catch(e){ setMsg(e.message,'err'); }
  finally{ $('enterBtn').disabled=false; }
};
$('code').addEventListener('keydown',e=>{ if(e.key==='Enter') $('enterBtn').click(); });
async function check(){
  try{
    const r=await fetch('/api/access/'+TOKEN+'/status'); const d=await r.json();
    if(!r.ok){ $('deadBox').classList.remove('hidden'); $('enterBox').classList.add('hidden');
      $('waitBox').classList.add('hidden'); $('downloadBox').classList.add('hidden');
      $('deadMsg').textContent='Страница уничтожена сервером.'; clearInterval(poll); return; }
    render(d);
  }catch(e){}
}
let poll = setInterval(check, 2000); check();
</script></body></html>"""


async def access_page(request):
    token = request.match_info["token"]
    st = enroll.access_public_status(token)
    if not st:
        return web.Response(text="<!doctype html><meta charset='utf-8'><h2>Страница не найдена</h2>",
                            content_type="text/html", status=404)
    html = ACCESS_HTML.replace("__TOKEN__", json.dumps(token))
    return web.Response(text=html, content_type="text/html", charset="utf-8")


async def api_access_enter(request):
    token = request.match_info["token"]
    data = await _body(request)
    ip = request.headers.get("X-Real-IP") or request.remote or ""
    row, err = await asyncio.to_thread(enroll.enter_access_code, token, data.get("code") or "", ip)
    if err:
        status = 410 if err in ("expired",) or err.startswith("status=") else 400
        return _err(err, status)
    return web.json_response({"ok": True, "status": row["status"], "expires_at": row["expires_at"]})


async def api_access_status(request):
    token = request.match_info["token"]
    st = await asyncio.to_thread(enroll.access_public_status, token)
    if not st:
        return _err("not found", 404)
    if st["killed"] or st["consumed"]:
        return web.json_response(st, status=410)
    return web.json_response(st)


async def api_access_p12(request):
    token = request.match_info["token"]
    res, err = await asyncio.to_thread(enroll.download_access_p12, token)
    if err:
        return _err(err, 409)
    resp = web.FileResponse(path=res["p12_path"], headers={
        "Content-Disposition": f'attachment; filename="{_safe_filename(res["cert_name"])}.p12"'
    })
    resp.content_type = "application/x-pkcs12"
    return resp


async def _enroll_expiry_watcher(app):
    while True:
        try:
            await asyncio.to_thread(enroll.expire_stale)
        except asyncio.CancelledError:
            return
        except Exception:
            pass
        await asyncio.sleep(5)
