(() => {
  const state = {
    servers: [],
    screens: [], // [{id, panes:[paneId,...]}]
    panes: {},   // paneId -> pane
    activePaneId: null,
    sourcePaneId: null,
    destPaneId: null,
    screenIndex: 0,
    paletteItems: [],
    paletteSel: 0,
  };

  const $ = (id) => document.getElementById(id);
  const screensEl = $("screens");

  function uid() { return 'p' + Math.random().toString(36).slice(2, 10); }
  function esc(s) { return (s||'').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }

  async function api(url, opts={}) {
    const res = await fetch(url, { headers: {'Content-Type':'application/json'}, ...opts });
    const txt = await res.text();
    let data;
    try { data = JSON.parse(txt); } catch(e) { data = {raw: txt}; }
    if (!res.ok) throw Object.assign(new Error(data.error || res.statusText), {data, status: res.status});
    return data;
  }

  async function loadServers() {
    for (let attempt = 0; attempt < 6; attempt++) {
      try {
        const data = await api('/api/servers');
        state.servers = data.servers || [];
        renderServerSelects();
        renderServersList();
        return;
      } catch (e) {
        if (attempt === 5) {
          const el = $("activeContext");
          if (el) el.textContent = 'Не удалось загрузить список серверов: ' + e.message;
        } else {
          await new Promise(r => setTimeout(r, 800));
        }
      }
    }
  }

  function getServer(id) { return state.servers.find(s => String(s.id) === String(id)); }

  function renderServerSelects() {
    document.querySelectorAll('.pane-server-select').forEach(btn => {
      const pane = state.panes[btn.dataset.paneId];
      const s = pane ? getServer(pane.serverId) : null;
      btn.innerHTML = `<span>${esc(s ? s.name : '-- выбрать сервер --')}</span><span class="caret">▾</span>`;
      btn.title = s ? (s.name + (s.host ? ' (' + s.host + ')' : ' [агент]')) : 'Выбрать сервер';
    });
  }

  let ddPaneId = null;

  function closeServerDropdown() {
    const dd = $("serverDropdown");
    if (dd) { dd.classList.add('hidden'); dd.innerHTML = ''; }
    document.querySelectorAll('.pane-server-select.open').forEach(b => b.classList.remove('open'));
    ddPaneId = null;
  }

  function openServerDropdown(btn) {
    const dd = $("serverDropdown");
    if (!dd) return;
    if (ddPaneId === btn.dataset.paneId) { closeServerDropdown(); return; }
    closeServerDropdown();
    const pane = state.panes[btn.dataset.paneId];
    if (!pane) return;
    ddPaneId = btn.dataset.paneId;
    btn.classList.add('open');
    const opts = [{id:'', name:'-- выбрать сервер --', type:'', meta:''}].concat(state.servers);
    dd.innerHTML = opts.map(s => {
      const sel = String(s.id || '') === String(pane.serverId || '');
      let meta = '';
      if (s.type === 'agent') meta = `<span class="${s.online ? 'sd-on' : 'sd-off'}">${s.online ? '● онлайн' : '● офлайн'}</span>`;
      else if (s.host) meta = `<span class="sd-meta">${esc(s.host)}${s.port && s.port != 22 ? ':' + s.port : ''}</span>`;
      return `<div class="sd-item ${sel ? 'sel' : ''}" data-server-id="${s.id || ''}"><span class="sd-name">${esc(s.name)}</span>${meta}</div>`;
    }).join('');
    const r = btn.getBoundingClientRect();
    dd.classList.remove('hidden');
    const w = dd.offsetWidth, h = dd.offsetHeight;
    let left = r.left, top = r.bottom + 4;
    if (left + w > window.innerWidth - 8) left = Math.max(8, r.right - w);
    if (top + h > window.innerHeight - 8) top = Math.max(8, r.top - h - 4);
    dd.style.left = left + 'px';
    dd.style.top = top + 'px';
    dd.querySelectorAll('.sd-item').forEach(it => {
      it.addEventListener('mousedown', (e) => {
        e.preventDefault(); e.stopPropagation();
        const pid = ddPaneId;
        const newId = it.dataset.serverId ? Number(it.dataset.serverId) : null;
        closeServerDropdown();
        chooseServer(pid, newId);
      });
    });
  }

  function chooseServer(paneId, newId) {
    const pane = state.panes[paneId];
    if (!pane) return;
    if (String(newId) === String(pane.serverId)) return;
    pane.serverId = newId;
    pane.serverName = getServer(newId)?.name;
    renderServerSelects();
    updatePaneHeader(paneId);
    connectPane(paneId);
  }

  function makeScreen(withPanes=2) {
    const screen = { id: uid(), panes: [] };
    state.screens.push(screen);
    for (let i=0; i<withPanes; i++) createPane(screen.id, null, false);
    if (state.screens.length === 1) state.screenIndex = 0;
    renderScreens();
    showScreen(state.screens.length - 1);
  }

  function createPane(screenId, serverId, doRender=true) {
    const screen = state.screens.find(s => s.id === screenId);
    if (!screen) return;
    const paneId = uid();
    const pane = {
      id: paneId, screenId, serverId: serverId || (state.servers[0]?.id || null),
      term: null, fit: null, ws: null, connected: false,
      bufferLine: '', lastCwd: '~',
    };
    state.panes[paneId] = pane;
    screen.panes.push(paneId);
    if (doRender) renderScreens();
    if (!state.activePaneId) setActivePane(paneId);
    return paneId;
  }

  function closePane(paneId) {
    const pane = state.panes[paneId];
    if (!pane) return;
    try { pane.ws?.close(); } catch(e) {}
    try { pane.term?.dispose(); } catch(e) {}
    const screen = state.screens.find(s => s.id === pane.screenId);
    if (screen) screen.panes = screen.panes.filter(id => id !== paneId);
    delete state.panes[paneId];
    if (state.activePaneId === paneId) state.activePaneId = null;
    if (state.sourcePaneId === paneId) state.sourcePaneId = null;
    if (state.destPaneId === paneId) state.destPaneId = null;
    // remove empty screens except last one
    state.screens = state.screens.filter((s, idx) => s.panes.length > 0 || state.screens.length === 1);
    if (state.screenIndex >= state.screens.length) state.screenIndex = state.screens.length - 1;
    renderScreens();
    if (!state.activePaneId) {
      const first = state.screens[0]?.panes[0];
      if (first) setActivePane(first);
    }
    updateMarks();
  }

  function renderScreens() {
    closeServerDropdown();
    screensEl.innerHTML = state.screens.map((screen, si) => `
      <div class="screen" data-screen-id="${screen.id}">
        ${screen.panes.map(pid => renderPane(pid)).join('')}
      </div>
    `).join('');
    // wire controls
    document.querySelectorAll('.pane').forEach(el => {
      const paneId = el.dataset.paneId;
      el.addEventListener('mousedown', () => setActivePane(paneId));
      el.querySelector('.pane-server-select').addEventListener('click', (e) => {
        e.stopPropagation();
        openServerDropdown(e.currentTarget);
      });
      el.querySelector('.btn-mark-src').addEventListener('click', (e) => { e.stopPropagation(); markSource(paneId); });
      el.querySelector('.btn-mark-dst').addEventListener('click', (e) => { e.stopPropagation(); markDest(paneId); });
      el.querySelector('.btn-reconnect').addEventListener('click', (e) => { e.stopPropagation(); connectPane(paneId); });
      el.querySelector('.btn-close-pane').addEventListener('click', (e) => { e.stopPropagation(); closePane(paneId); });
    });
    renderServerSelects();
    applyScreenTransform();
    updateMarks();
    updateActiveContext();
    // (re)attach terminals to fresh DOM nodes
    Object.values(state.panes).forEach(p => {
      const wrap = document.getElementById(`term-${p.id}`);
      if (!wrap) return;
      if (p.term) {
        try {
          // If term element is not inside this wrap, move it (preserve renderer/canvas)
          if (p.term.element && !wrap.contains(p.term.element)) {
            wrap.innerHTML = '';
            wrap.appendChild(p.term.element);
          }
        } catch(e) {
          try { p.term.dispose(); } catch(_) {}
          p.term = null; p.fit = null;
        }
      }
      if (!p.term) {
        initTerminal(p.id);
      } else {
        try { p.fit?.fit(); p.term.refresh(0, p.term.rows - 1); sendResize(p.id); } catch(e) {}
      }
    });
  }

  function renderPane(paneId) {
    const pane = state.panes[paneId];
    const server = getServer(pane.serverId);
    const name = server ? server.name : 'не выбран';
    const host = server ? `${server.username||'root'}@${server.host||''}` : '';
    const active = state.activePaneId === paneId ? 'active' : '';
    return `
      <section class="pane ${active}" data-pane-id="${paneId}" id="pane-${paneId}">
        <div class="pane-header">
          <div class="pane-title">
            <span class="pane-dot ${pane.connected ? 'ok':'err'}" id="dot-${paneId}"></span>
            <span class="pane-name" id="pname-${paneId}">${esc(name)}</span>
            <span class="pane-host" id="phost-${paneId}">${esc(host)}</span>
            <span class="pane-badges">
              <span class="badge src ${state.sourcePaneId===paneId?'':'hidden'}" id="badge-src-${paneId}">ОТКУДА</span>
              <span class="badge dst ${state.destPaneId===paneId?'':'hidden'}" id="badge-dst-${paneId}">КУДА</span>
            </span>
          </div>
          <div class="pane-actions">
            <button type="button" class="pane-server-select" data-pane-id="${paneId}" aria-haspopup="listbox"></button>
            <button class="btn btn-mark-src" title="Отметить как источник (Alt+V)">SRC</button>
            <button class="btn btn-mark-dst" title="Отметить как назначение (Alt+C)">DST</button>
            <button class="btn btn-reconnect" title="Переподключить">↻</button>
            <button class="btn btn-close-pane" title="Закрыть окно">✕</button>
          </div>
        </div>
        <div class="term-wrap" id="term-${paneId}"></div>
      </section>`;
  }

  function updatePaneHeader(paneId) {
    const pane = state.panes[paneId];
    if (!pane) return;
    const server = getServer(pane.serverId);
    const name = server ? server.name : 'не выбран';
    const host = server ? `${server.username||'root'}@${server.host||''}` : '';
    const nameEl = document.getElementById(`pname-${paneId}`);
    const hostEl = document.getElementById(`phost-${paneId}`);
    if (nameEl) nameEl.textContent = name;
    if (hostEl) hostEl.textContent = host;
    updateActiveContext();
  }

  function setActivePane(paneId) {
    state.activePaneId = paneId;
    document.querySelectorAll('.pane').forEach(el => el.classList.toggle('active', el.dataset.paneId === paneId));
    updateActiveContext();
    const pane = state.panes[paneId];
    if (pane?.term) {
      setTimeout(() => { try { pane.term.focus(); } catch(e) {} }, 0);
    }
  }

  function updateActiveContext() {
    const pane = state.panes[state.activePaneId];
    const server = pane ? getServer(pane.serverId) : null;
    const el = $("activeContext");
    if (!pane || !server) { el.textContent = 'нет активного окна / сервер не выбран'; return; }
    const scr = state.screenIndex + 1;
    const total = state.screens.length;
    el.textContent = `Активно: ${server.name} (${server.username||'root'}@${server.host}) — экран ${scr}/${total}`;
  }

  function markSource(paneId) { state.sourcePaneId = paneId; updateMarks(); }
  function markDest(paneId) { state.destPaneId = paneId; updateMarks(); }
  function updateMarks() {
    document.querySelectorAll('.pane').forEach(el => {
      const id = el.dataset.paneId;
      el.classList.toggle('source', state.sourcePaneId === id);
      el.classList.toggle('dest', state.destPaneId === id);
      const bs = document.getElementById(`badge-src-${id}`);
      const bd = document.getElementById(`badge-dst-${id}`);
      if (bs) bs.classList.toggle('hidden', state.sourcePaneId !== id);
      if (bd) bd.classList.toggle('hidden', state.destPaneId !== id);
    });
  }

  function applyScreenTransform() {
    screensEl.style.transform = `translateX(-${state.screenIndex * 100}%)`;
    $("screenIndicator").textContent = `экран ${state.screens.length ? (state.screenIndex+1) : 0}/${state.screens.length}`;
    updateActiveContext();
  }

  function showScreen(idx) {
    if (idx < 0 || idx >= state.screens.length) return;
    closeServerDropdown();
    state.screenIndex = idx;
    applyScreenTransform();
    // focus a pane on this screen
    const screen = state.screens[idx];
    if (screen && screen.panes.length && !screen.panes.includes(state.activePaneId)) {
      setActivePane(screen.panes[0]);
    }
    requestAnimationFrame(() => {
      screen?.panes.forEach(pid => { try { state.panes[pid]?.fit?.fit(); sendResize(pid); } catch(e) {} });
    });
  }

  function initTerminal(paneId) {
    const pane = state.panes[paneId];
    if (!pane) return;
    const wrap = document.getElementById(`term-${paneId}`);
    if (!wrap) return;
    wrap.innerHTML = '';
    const term = new Terminal({
      cursorBlink: true,
      fontSize: 13,
      fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace',
      theme: { background: '#000000', foreground: '#d8e2ea' },
      scrollback: 5000,
      convertEol: false,
    });
    const fit = new FitAddon.FitAddon();
    term.loadAddon(fit);
    term.open(wrap);
    pane.term = term;
    pane.fit = fit;
    try { fit.fit(); } catch(e) {}

    term.onData(data => {
      if (pane.ws && pane.ws.readyState === WebSocket.OPEN) {
        pane.ws.send(JSON.stringify({type: 'in', data}));
        // command capture heuristic: when user presses Enter
        if (data === '\r' || data === '\n') {
          const cmd = pane.bufferLine.trim();
          if (cmd && !cmd.startsWith('#')) {
            recordCommand(cmd, pane);
          }
          pane.bufferLine = '';
        } else if (data === '\u007f') { // backspace
          pane.bufferLine = pane.bufferLine.slice(0, -1);
        } else if (data >= ' ' && data.length === 1) {
          pane.bufferLine += data;
        } else if (data.length > 1 && !data.startsWith('\x1b')) {
          // paste
          pane.bufferLine += data.replace(/[\r\n]+/g, ' ');
        }
      }
    });

    // keep focus behavior
    term.textarea?.addEventListener('focus', () => setActivePane(paneId));
    connectPane(paneId);
  }

  function sendResize(paneId) {
    const pane = state.panes[paneId];
    if (!pane || !pane.ws || pane.ws.readyState !== WebSocket.OPEN || !pane.term) return;
    pane.ws.send(JSON.stringify({type: 'resize', cols: pane.term.cols, rows: pane.term.rows}));
  }

  function connectPane(paneId) {
    const pane = state.panes[paneId];
    if (!pane) return;
    if (!pane.serverId) {
      pane.term?.writeln('\r\n[mc-web] Сервер не выбран. Добавьте сервер в "Серверы" и выберите его в списке.');
      setDot(paneId, false);
      return;
    }
    try { pane.ws?.close(); } catch(e) {}
    setDot(paneId, false);
    pane.connected = false;
    const server = getServer(pane.serverId);
    pane.term?.writeln(`\r\n[mc-web] Подключение к ${server?.name || pane.serverId}...`);

    const proto = location.protocol === 'https:' ? 'wss' : 'ws';
    const ws = new WebSocket(`${proto}://${location.host}/ws/term?server_id=${encodeURIComponent(pane.serverId)}`);
    pane.ws = ws;

    ws.onopen = () => {
      // resize after open
      setTimeout(() => sendResize(paneId), 100);
    };
    ws.onmessage = (ev) => {
      if (pane.ws !== ws) return;
      let msg;
      try { msg = JSON.parse(ev.data); } catch(e) { return; }
      if (msg.type === 'out') {
        pane.term.write(msg.data);
      } else if (msg.type === 'ready') {
        pane.connected = true;
        setDot(paneId, true);
        pane.term.writeln(`\r\n[mc-web] Подключено: ${msg.server?.name} (${msg.server?.host})\r\n`);
        updateActiveContext();
      } else if (msg.type === 'error') {
        pane.connected = false;
        setDot(paneId, false);
        pane.term.writeln(`\r\n[mc-web] Ошибка: ${msg.message}\r\n`);
      } else if (msg.type === 'exit') {
        pane.connected = false;
        setDot(paneId, false);
        pane.term.writeln('\r\n[mc-web] Сессия завершена.\r\n');
      }
    };
    ws.onclose = () => { if (pane.ws === ws) { pane.connected = false; setDot(paneId, false); } };
    ws.onerror = () => { if (pane.ws === ws) { pane.connected = false; setDot(paneId, false); } };
  }

  function setDot(paneId, ok) {
    const dot = document.getElementById(`dot-${paneId}`);
    if (dot) { dot.classList.toggle('ok', !!ok); dot.classList.toggle('err', !ok); }
  }

  async function recordCommand(cmd, pane) {
    const server = getServer(pane?.serverId);
    try {
      await api('/api/commands/record', {method:'POST', body: JSON.stringify({
        cmd, server_name: server?.name || '', os_type: server?.os_type || 'linux'
      })});
    } catch(e) { /* non-fatal */ }
  }

  // ---------- Command palette ----------
  function openPalette() {
    $("paletteOverlay").classList.remove('hidden');
    $("paletteInput").value = '';
    $("paletteInput").focus();
    state.paletteSel = 0;
    loadPalette('');
  }
  function closePalette() { $("paletteOverlay").classList.add('hidden'); focusActiveTerm(); }

  async function loadPalette(q) {
    try {
      const data = await api('/api/commands/search?q=' + encodeURIComponent(q||'') + '&limit=80');
      state.paletteItems = data.items || [];
      state.paletteSel = 0;
      renderPalette();
    } catch(e) {
      $("paletteList").innerHTML = `<div class="muted" style="padding:12px">Ошибка: ${esc(e.message)}</div>`;
    }
  }

  function renderPalette() {
    const items = state.paletteItems;
    $("paletteCount").textContent = `${items.length} команд`;
    $("paletteList").innerHTML = items.map((it, idx) => `
      <div class="pal-item ${idx===state.paletteSel?'sel':''}" data-idx="${idx}">
        <div class="pal-cmd">${esc(it.cmd)}</div>
        <div class="pal-meta">${it.count||1}× · ${it.last_server ? esc(it.last_server) : ''}<br>${it.last_used ? new Date(it.last_used*1000).toLocaleString() : ''}</div>
      </div>
    `).join('') || `<div class="muted" style="padding:12px">Ничего не найдено</div>`;
    $("paletteList").querySelectorAll('.pal-item').forEach(el => {
      el.addEventListener('click', () => { state.paletteSel = Number(el.dataset.idx); runPaletteSelection(); });
    });
  }

  function movePalette(delta) {
    const n = state.paletteItems.length;
    if (!n) return;
    state.paletteSel = (state.paletteSel + delta + n) % n;
    renderPalette();
    const sel = $("paletteList").querySelector('.pal-item.sel');
    sel?.scrollIntoView({block:'nearest'});
  }

  async function runPaletteSelection() {
    const item = state.paletteItems[state.paletteSel];
    if (!item) return;
    const cmd = item.cmd;
    const pane = state.panes[state.activePaneId];
    if (!pane) { alert('Нет активного окна'); return; }
    const run = $("paletteRun").checked;
    const record = $("paletteRecord").checked;
    if (run) {
      if (pane.ws && pane.ws.readyState === WebSocket.OPEN) {
        pane.ws.send(JSON.stringify({type:'in', data: cmd + '\n'}));
        if (record) recordCommand(cmd, pane);
      } else {
        alert('Терминал не подключён');
        return;
      }
    } else {
      // just paste without enter
      if (pane.ws && pane.ws.readyState === WebSocket.OPEN) {
        pane.ws.send(JSON.stringify({type:'in', data: cmd}));
      }
    }
    closePalette();
  }

  // ---------- Servers modal ----------
  function openServers() { $("serversOverlay").classList.remove('hidden'); renderServersList(); clearServerForm(); }
  function closeServers() { $("serversOverlay").classList.add('hidden'); focusActiveTerm(); }

  function renderServersList() {
    const el = $("serversList");
    el.innerHTML = state.servers.map(s => `
      <div class="srv-item" data-id="${s.id}">
        <div class="name">${esc(s.name)} <span class="muted">[${esc(s.os_type||'linux')}]</span>${s.type==='agent' ? (s.online ? ' <span style="color:var(--green)">● онлайн</span>' : ' <span style="color:var(--red)">● офлайн</span>') : ''}</div>
        <div class="meta">${s.type==='agent' ? 'агент (исходящее подключение)' : (esc(s.username||'root') + '@' + esc(s.host) + ':' + (s.port||22) + ' · ' + esc(s.type||'ssh'))}</div>
      </div>
    `).join('') || '<div class="muted" style="padding:12px">Серверов пока нет</div>';
    el.querySelectorAll('.srv-item').forEach(it => it.addEventListener('click', () => loadServerToForm(Number(it.dataset.id))));
  }

  function clearServerForm() {
    $("srvId").value = ''; $("srvName").value=''; $("srvHost").value=''; $("srvPort").value='22';
    $("srvUser").value='root'; $("srvKey").value=''; $("srvOs").value='linux'; $("srvMsg").textContent='';
  }
  function loadServerToForm(id) {
    const s = getServer(id); if (!s) return;
    $("srvId").value = s.id; $("srvName").value=s.name||''; $("srvHost").value=s.host||'';
    $("srvPort").value=s.port||22; $("srvUser").value=s.username||'root'; $("srvKey").value=s.key_path||'';
    $("srvOs").value=s.os_type||'linux'; $("srvMsg").textContent='';
  }

  async function saveServer() {
    const editId = $("srvId").value.trim();
    if (editId && getServer(Number(editId))?.type === 'agent') {
      $("srvMsg").textContent = 'Windows-агент добавляется при установке, редактирование недоступно';
      return;
    }
    const data = {
      name: $("srvName").value.trim(),
      host: $("srvHost").value.trim(),
      port: Number($("srvPort").value||22),
      username: $("srvUser").value.trim() || 'root',
      key_path: $("srvKey").value.trim(),
      os_type: $("srvOs").value,
      type: 'ssh',
      auth: 'key',
    };
    const id = $("srvId").value.trim();
    if (id) data.id = Number(id);
    $("srvMsg").textContent = 'Сохранение...';
    try {
      if (id) await api('/api/servers/' + id, {method:'PUT', body: JSON.stringify(data)});
      else await api('/api/servers', {method:'POST', body: JSON.stringify(data)});
      await loadServers();
      $("srvMsg").textContent = 'Сохранено';
      renderServerSelects();
      Object.keys(state.panes).forEach(updatePaneHeader);
    } catch(e) { $("srvMsg").textContent = 'Ошибка: ' + e.message; }
  }

  async function deleteServer() {
    const id = $("srvId").value.trim();
    if (!id) return;
    if (!confirm('Удалить сервер?')) return;
    try {
      await api('/api/servers/' + id, {method:'DELETE'});
      await loadServers();
      clearServerForm();
      renderServerSelects();
      Object.keys(state.panes).forEach(updatePaneHeader);
    } catch(e) { $("srvMsg").textContent = 'Ошибка: ' + e.message; }
  }

  async function testServer() {
    const id = $("srvId").value.trim();
    if (!id) { $("srvMsg").textContent = 'Сначала сохраните сервер'; return; }
    $("srvMsg").textContent = 'Проверка...';
    try {
      const res = await api('/api/servers/' + id + '/test', {method:'POST', body:'{}'});
      $("srvMsg").textContent = res.ok ? ('OK: ' + (res.out||'').trim()) : ('Ошибка: ' + (res.error || res.err || res.out || ''));
    } catch(e) { $("srvMsg").textContent = 'Ошибка: ' + e.message; }
  }

  // ---------- Copy (F5) ----------
  function openCopy() {
    const src = state.panes[state.sourcePaneId];
    const dst = state.panes[state.destPaneId];
    if (!src || !dst) {
      alert('Сначала отметьте источник (Alt+V, зелёный) и назначение (Alt+C, красный).');
      return;
    }
    const sServer = getServer(src.serverId);
    const dServer = getServer(dst.serverId);
    if (!sServer || !dServer) { alert('У источника/назначения должен быть выбран сервер.'); return; }
    $("copySub").textContent = `${sServer.name} → ${dServer.name}`;
    $("copySrcName").textContent = `${sServer.name} (${sServer.username||'root'}@${sServer.host})`;
    $("copyDstName").textContent = `${dServer.name} (${dServer.username||'root'}@${dServer.host})`;
    if (!$("copySrcPath").value) $("copySrcPath").value = '';
    if (!$("copyDstPath").value) $("copyDstPath").value = '/tmp/';
    $("copyMsg").textContent = '';
    $("copyOverlay").classList.remove('hidden');
    $("copySrcPath").focus();
  }
  function closeCopy() { $("copyOverlay").classList.add('hidden'); focusActiveTerm(); }

  async function runCopy() {
    const src = state.panes[state.sourcePaneId];
    const dst = state.panes[state.destPaneId];
    if (!src || !dst) return;
    const body = {
      src_server_id: src.serverId,
      dst_server_id: dst.serverId,
      src_path: $("copySrcPath").value.trim(),
      dst_path: $("copyDstPath").value.trim(),
    };
    if (!body.src_path || !body.dst_path) { $("copyMsg").textContent = 'Укажите оба пути'; return; }
    $("copyMsg").textContent = 'Копирование...';
    try {
      const res = await api('/api/copy', {method:'POST', body: JSON.stringify(body)});
      $("copyMsg").textContent = res.ok ? `Готово. Скопировано объектов: ${res.copied_count}. Цель: ${res.target}` : ('Ошибка: ' + (res.error||''));
    } catch(e) {
      $("copyMsg").textContent = 'Ошибка: ' + (e.data?.error || e.message);
    }
  }

  function swapCopy() {
    const a = $("copySrcPath").value;
    $("copySrcPath").value = $("copyDstPath").value;
    $("copyDstPath").value = a;
    const sp = state.sourcePaneId;
    state.sourcePaneId = state.destPaneId;
    state.destPaneId = sp;
    updateMarks();
    openCopy();
  }

  // ---------- Side panel (services/monitor/logs) ----------
  let sideMode = null; // 'services' | 'monitor' | 'logs'
  function openSide(mode) {
    const pane = state.panes[state.activePaneId];
    const server = pane ? getServer(pane.serverId) : null;
    if (!server) { alert('Нет активного сервера'); return; }
    sideMode = mode;
    $("sideOverlay").classList.remove('hidden');
    $("sideTitle").textContent = mode === 'services' ? 'Сервисы' : mode === 'monitor' ? 'Мониторинг' : 'Логи';
    $("sideSub").textContent = `${server.name} (${server.username||'root'}@${server.host})`;
    refreshSide();
  }
  function closeSide() { $("sideOverlay").classList.add('hidden'); sideMode = null; focusActiveTerm(); }

  async function refreshSide() {
    const pane = state.panes[state.activePaneId];
    const server = pane ? getServer(pane.serverId) : null;
    if (!server || !sideMode) return;
    const body = $("sideBody");
    body.innerHTML = '<div class="muted">Загрузка...</div>';
    try {
      if (sideMode === 'monitor') {
        const res = await api(`/api/servers/${server.id}/monitor`);
        const s = res.sections || {};
        body.innerHTML = `
          <div class="split">
            <div>
              <h3>Хост / uptime</h3>
              <pre class="pre">${esc((s.HOST||'') + '\n' + (s.UPTIME||''))}</pre>
              <h3>Нагрузка / память</h3>
              <pre class="pre">${esc((s.LOAD||'') + '\n\n' + (s.MEM||''))}</pre>
              <h3>Диски</h3>
              <pre class="pre">${esc(s.DISK||'')}</pre>
            </div>
            <div>
              <h3>Топ CPU</h3>
              <pre class="pre">${esc(s.TOPCPU||'')}</pre>
              <h3>Топ MEM</h3>
              <pre class="pre">${esc(s.TOPMEM||'')}</pre>
              <h3>Сеть</h3>
              <pre class="pre">${esc(s.NET||'')}</pre>
            </div>
          </div>`;
      } else if (sideMode === 'services') {
        const res = await api(`/api/servers/${server.id}/services`);
        const items = res.items || [];
        body.innerHTML = `
          <div style="margin-bottom:10px" class="row">
            <input id="svcFilter" class="input" placeholder="Фильтр по имени сервиса..." style="max-width:420px" />
            <span class="muted">Всего: ${items.length}</span>
          </div>
          <div style="overflow:auto; max-height:62vh;">
            <table class="table">
              <thead><tr><th>Сервис</th><th>Load</th><th>Active</th><th>Действия</th></tr></thead>
              <tbody id="svcTbody">
                ${items.map(it => svcRowHtml(server.id, it)).join('')}
              </tbody>
            </table>
          </div>`;
        $("svcFilter").addEventListener('input', (e) => {
          const q = e.target.value.toLowerCase();
          $("svcTbody").querySelectorAll('tr').forEach(tr => {
            tr.style.display = tr.dataset.name.toLowerCase().includes(q) ? '' : 'none';
          });
        });
        body.querySelectorAll('[data-svc-action]').forEach(btn => btn.addEventListener('click', async () => {
          const svc = btn.dataset.svc;
          const action = btn.dataset.svcAction;
          btn.disabled = true;
          try {
            const r = await api(`/api/servers/${server.id}/service-action`, {method:'POST', body: JSON.stringify({service: svc, action})});
            alert((r.ok ? 'OK' : 'Ошибка') + '\n\n' + (r.out || r.err || r.error || ''));
            if (action !== 'status') refreshSide();
          } catch(err) { alert('Ошибка: ' + err.message); }
          btn.disabled = false;
        }));
      } else if (sideMode === 'logs') {
        body.innerHTML = `
          <div class="row" style="margin-bottom:10px; flex-wrap:wrap;">
            <input id="logUnit" class="input" placeholder="unit (например nginx.service), пусто = системный журнал" style="max-width:420px" />
            <input id="logLines" class="input" type="number" value="120" style="max-width:120px" />
            <input id="logGrep" class="input" placeholder="фильтр (grep -F)" style="max-width:260px" />
            <button class="btn primary" id="logLoad">Показать</button>
          </div>
          <pre class="pre" id="logOut" style="max-height:60vh;">Задайте параметры и нажмите "Показать".</pre>`;
        $("logLoad").addEventListener('click', loadLogs);
        loadLogs();
      }
    } catch(e) {
      body.innerHTML = `<div class="muted">Ошибка: ${esc(e.message)}</div>`;
    }
  }

  function svcRowHtml(serverId, it) {
    return `<tr class="svc-row" data-name="${esc(it.name)}">
      <td>${esc(it.name)}</td><td>${esc(it.load||'')}</td><td>${esc(it.active||'')}</td>
      <td class="row">
        <button class="btn" data-svc="${esc(it.name)}" data-svc-action="status">status</button>
        <button class="btn" data-svc="${esc(it.name)}" data-svc-action="restart">restart</button>
        <button class="btn" data-svc="${esc(it.name)}" data-svc-action="stop">stop</button>
        <button class="btn" data-svc="${esc(it.name)}" data-svc-action="start">start</button>
      </td>
    </tr>`;
  }

  async function loadLogs() {
    const pane = state.panes[state.activePaneId];
    const server = pane ? getServer(pane.serverId) : null;
    if (!server) return;
    const unit = $("logUnit")?.value.trim() || '';
    const lines = $("logLines")?.value || '120';
    const grep = $("logGrep")?.value.trim() || '';
    const out = $("logOut");
    out.textContent = 'Загрузка...';
    try {
      const params = new URLSearchParams({lines});
      if (unit) params.set('unit', unit);
      if (grep) params.set('grep', grep);
      const res = await api(`/api/servers/${server.id}/logs?` + params.toString());
      out.textContent = res.out || res.err || '(пусто)';
    } catch(e) {
      out.textContent = 'Ошибка: ' + e.message;
    }
  }

  function focusActiveTerm() {
    const pane = state.panes[state.activePaneId];
    if (pane?.term) try { pane.term.focus(); } catch(e) {}
  }

  function bindUI() {
    $("prevScreenBtn").addEventListener('click', () => showScreen(state.screenIndex - 1));
    $("nextScreenBtn").addEventListener('click', () => showScreen(state.screenIndex + 1));
    $("addScreenBtn").addEventListener('click', () => makeScreen(2));
    $("addPaneBtn").addEventListener('click', () => {
      const screen = state.screens[state.screenIndex];
      if (screen) createPane(screen.id, state.servers[0]?.id || null);
    });

    $("btnPalette").addEventListener('click', openPalette);
    $("paletteClose").addEventListener('click', closePalette);
    $("paletteInput").addEventListener('input', (e) => loadPalette(e.target.value));
    $("paletteInput").addEventListener('keydown', (e) => {
      if (e.key === 'ArrowDown') { e.preventDefault(); movePalette(1); }
      else if (e.key === 'ArrowUp') { e.preventDefault(); movePalette(-1); }
      else if (e.key === 'Enter') { e.preventDefault(); runPaletteSelection(); }
      else if (e.key === 'Escape') { e.preventDefault(); closePalette(); }
    });

    $("btnServers").addEventListener('click', openServers);
    $("serversClose").addEventListener('click', closeServers);
    $("srvSave").addEventListener('click', saveServer);
    $("srvNew").addEventListener('click', clearServerForm);
    $("srvDelete").addEventListener('click', deleteServer);
    $("srvTest").addEventListener('click', testServer);

    $("btnServices").addEventListener('click', () => openSide('services'));
    $("btnMonitor").addEventListener('click', () => openSide('monitor'));
    $("btnLogs").addEventListener('click', () => openSide('logs'));
    $("sideClose").addEventListener('click', closeSide);
    $("sideRefresh").addEventListener('click', refreshSide);

    $("copyClose").addEventListener('click', closeCopy);
    $("copyRun").addEventListener('click', runCopy);
    $("copySwap").addEventListener('click', swapCopy);

    // close overlays on background click
    ["paletteOverlay","serversOverlay","copyOverlay","sideOverlay"].forEach(id => {
      $(id).addEventListener('click', (e) => { if (e.target === $(id)) $(id).classList.add('hidden'); });
    });

    window.addEventListener('resize', () => {
      closeServerDropdown();
      Object.values(state.panes).forEach(p => { try { p.fit?.fit(); sendResize(p.id); } catch(e) {} });
    });
    document.addEventListener('click', (e) => {
      if (ddPaneId && (!e.target.closest || !e.target.closest('#serverDropdown, .pane-server-select'))) closeServerDropdown();
    }, true);

    // Global hotkeys (capture so we beat xterm)
    window.addEventListener('keydown', (e) => {
      if (e.key === 'Escape' && ddPaneId) { closeServerDropdown(); e.preventDefault(); e.stopPropagation(); return; }
      const paletteOpen = !$("paletteOverlay").classList.contains('hidden');
      if (paletteOpen) return; // palette handles its own keys

      // Ctrl+K - palette
      if ((e.ctrlKey || e.metaKey) && (e.key === 'k' || e.key === 'K' || e.key === 'л' || e.key === 'Л')) {
        e.preventDefault(); e.stopPropagation(); openPalette(); return;
      }
      // F5 - copy
      if (e.key === 'F5') {
        e.preventDefault(); e.stopPropagation(); openCopy(); return;
      }
      // Alt+V - mark source (откуда)
      if (e.altKey && (e.key === 'v' || e.key === 'V' || e.key === 'м' || e.key === 'М')) {
        e.preventDefault(); e.stopPropagation();
        if (state.activePaneId) markSource(state.activePaneId); return;
      }
      // Alt+C - mark dest (куда)
      if (e.altKey && (e.key === 'c' || e.key === 'C' || e.key === 'с' || e.key === 'С')) {
        e.preventDefault(); e.stopPropagation();
        if (state.activePaneId) markDest(state.activePaneId); return;
      }
      // Alt+Left/Right - screens
      if (e.altKey && e.key === 'ArrowLeft') { e.preventDefault(); e.stopPropagation(); showScreen(state.screenIndex - 1); return; }
      if (e.altKey && e.key === 'ArrowRight') { e.preventDefault(); e.stopPropagation(); showScreen(state.screenIndex + 1); return; }
      // Alt+N - new pane
      if (e.altKey && (e.key === 'n' || e.key === 'N' || e.key === 'т' || e.key === 'Т')) {
        e.preventDefault(); e.stopPropagation();
        const screen = state.screens[state.screenIndex];
        if (screen) createPane(screen.id, getServer(state.panes[state.activePaneId]?.serverId)?.id || state.servers[0]?.id || null);
        return;
      }
      // Escape closes side/copy/servers when open
      if (e.key === 'Escape') {
        if (!$("copyOverlay").classList.contains('hidden')) { closeCopy(); e.preventDefault(); }
        else if (!$("sideOverlay").classList.contains('hidden')) { closeSide(); e.preventDefault(); }
        else if (!$("serversOverlay").classList.contains('hidden')) { closeServers(); e.preventDefault(); }
      }
    }, true);
  }

  async function init() {
    bindUI();
    await loadServers();
    // create initial screen with 2 panes
    makeScreen(2);
    // if we have more than 1 server, assign second pane to second server
    const screen = state.screens[0];
    if (screen && screen.panes[1] && state.servers[1]) {
      state.panes[screen.panes[1]].serverId = state.servers[1].id;
      renderScreens();
    }
  }

  window.addEventListener('load', init);
})();
