(() => {
  const state = {
    servers: [],
    screens: [], // [{id, panes:[paneId,...]}]
    panes: {},   // paneId -> pane
    activePaneId: null,
    sourcePaneId: null,
    destPaneId: null,
    sourceMark: null, // {paneId, path, items:[], mode}
    destMark: null,   // {paneId, path}
    screenIndex: 0,
    paletteItems: [],
    paletteSel: 0,
    paletteGroups: [],
    paletteGroupFilter: '',
    // certificate-bound persistent session
    profile: (new URLSearchParams(location.search).get('profile') || 'default').toLowerCase(),
    certKey: 'local',
    idleTimeout: 600,
    lastActivity: Date.now(),
    idleLocked: false,
    sessionSaveTimer: null,
  };

  const $ = (id) => document.getElementById(id);
  const screensEl = $("screens");

  function uid() { return 'p' + Math.random().toString(36).slice(2, 10); }
  function esc(s) { return (s||'').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
  const escapeHtml = esc;
  const escapeAttr = esc;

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
    if (pane.fm && pane.fm.open) {
      const srv = getServer(newId);
      pane.fm.path = fmDefaultPath(srv);
      pane.fm.selected = {};
      loadFM(paneId, pane.fm.path);
    }
  }

  function makeScreen(withPanes=2) {
    const screen = { id: uid(), panes: [] };
    state.screens.push(screen);
    for (let i=0; i<withPanes; i++) createPane(screen.id, null, false);
    if (state.screens.length === 1) state.screenIndex = 0;
    renderScreens();
    showScreen(state.screens.length - 1);
  }

  function createPane(screenId, serverId, doRender=true, preferredId=null, slot=null) {
    const screen = state.screens.find(s => s.id === screenId);
    if (!screen) return;
    const paneId = preferredId || uid();
    const stableSlot = slot || `s${state.screens.indexOf(screen)}p${screen.panes.length}`;
    const pane = {
      id: paneId, screenId, slot: stableSlot, serverId: serverId || (state.servers[0]?.id || null),
      term: null, fit: null, ws: null, connected: false,
      bufferLine: '', lastCwd: '~',
      fm: { open:false, path:'', parent:null, entries:[], selected:{}, cursor:0, loading:false, err:'' },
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
      el.querySelector('.btn-fm').addEventListener('click', (e) => { e.stopPropagation(); toggleFM(paneId); });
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
      const fmWrap = document.getElementById(`fm-${p.id}`);
      if (fmWrap) fmWrap.classList.toggle('hidden', !(p.fm && p.fm.open));
      if (wrap) wrap.classList.toggle('hidden', !!(p.fm && p.fm.open));
    });
    Object.values(state.panes).forEach(p => { if (p.fm && p.fm.open) renderFM(p.id); });
  }

  function renderPane(paneId) {
    const pane = state.panes[paneId];
    const server = getServer(pane.serverId);
    const name = server ? server.name : 'не выбран';
    const host = server ? `${server.username||'root'}@${server.host||''}` : '';
    const active = state.activePaneId === paneId ? 'active' : '';
    const fmOpen = pane.fm && pane.fm.open;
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
              <span class="badge fm ${fmOpen?'':'hidden'}" id="badge-fm-${paneId}">ФАЙЛЫ</span>
            </span>
          </div>
          <div class="pane-actions">
            <button type="button" class="pane-server-select" data-pane-id="${paneId}" aria-haspopup="listbox"></button>
            <button class="btn btn-fm ${fmOpen?'primary':''}" title="Файловый менеджер (Alt+X)">FM</button>
            <button class="btn btn-mark-src" title="Отметить как источник (Alt+V)">SRC</button>
            <button class="btn btn-mark-dst" title="Отметить как назначение (Alt+C)">DST</button>
            <button class="btn btn-reconnect" title="Переподключить">↻</button>
            <button class="btn btn-close-pane" title="Закрыть окно">✕</button>
          </div>
        </div>
        <div class="term-wrap ${fmOpen?'hidden':''}" id="term-${paneId}"></div>
        <div class="fm-wrap ${fmOpen?'':'hidden'}" id="fm-${paneId}"></div>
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
    if (!window.Terminal || !window.FitAddon) {
      wrap.innerHTML = '<div style="color:#ff8888;padding:16px;font:13px monospace;white-space:pre-wrap">Терминал не загружен (xterm.js).\nПроверьте доступ к /static/xterm.min.js и /static/addon-fit.min.js.\nОбновите страницу Ctrl+F5.</div>';
      return;
    }
    let term, fit;
    try {
      term = new Terminal({
        cursorBlink: true,
        fontSize: 13,
        fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace',
        theme: { background: '#000000', foreground: '#d8e2ea' },
        scrollback: 5000,
        convertEol: false,
      });
      fit = new FitAddon.FitAddon();
      term.loadAddon(fit);
      term.open(wrap);
    } catch (e) {
      wrap.innerHTML = '<div style="color:#ff8888;padding:16px;font:13px monospace;white-space:pre-wrap">Ошибка инициализации терминала: ' + esc(String(e && e.message || e)) + '</div>';
      return;
    }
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
    const ws = new WebSocket(`${proto}://${location.host}/ws/term?server_id=${encodeURIComponent(pane.serverId)}`
      + `&slot=${encodeURIComponent(pane.slot || 'main')}&idle_timeout=${encodeURIComponent(state.idleTimeout)}`);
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
        pane.term.writeln(`\r\n[mc-web] Подключено: ${msg.server?.name} (${msg.server?.host})`
          + `${msg.tmux ? ` · tmux:${msg.tmux}` : ''}\r\n`);
        if (msg.notice) pane.term.writeln(`\r\n[mc-web] Внимание: ${msg.notice}\r\n`);
        updateActiveContext();
      } else if (msg.type === 'idle') {
        lockIdle('server', msg.timeout);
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
  const GROUP_COLORS = ['#4da3ff','#2ecc71','#f2c94c','#ff7a59','#b388ff','#00c2a8','#ff5fa2','#9ad1ff'];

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
      const g = state.paletteGroupFilter || '';
      const data = await api('/api/commands/search?q=' + encodeURIComponent(q||'') + '&limit=120&group=' + encodeURIComponent(g));
      state.paletteItems = data.items || [];
      state.paletteGroups = data.groups || [];
      if (state.paletteSel >= state.paletteItems.length) state.paletteSel = Math.max(0, state.paletteItems.length - 1);
      renderPaletteGroups();
      renderPalette();
    } catch(e) {
      $("paletteList").innerHTML = `<div class="muted" style="padding:12px">Ошибка: ${esc(e.message)}</div>`;
    }
  }

  function renderPaletteGroups() {
    const el = $("paletteGroups");
    if (!el) return;
    const groups = state.paletteGroups || [];
    const active = state.paletteGroupFilter || '';
    const chips = [
      {name:'', label:'Все', color:''},
      {name:'__none__', label:'Без каталога', color:'#888'},
      ...groups.map(g => ({name:g.name, label:g.name, color:g.color||'#4da3ff', cnt:g.cnt}))
    ];
    el.innerHTML = chips.map(c => {
      const sel = active === c.name ? 'sel' : '';
      const dot = c.color ? `<span class="pg-dot" style="background:${esc(c.color)}"></span>` : '';
      const cnt = c.cnt ? `<span class="pg-cnt">${c.cnt}</span>` : '';
      return `<button class="pg-chip ${sel}" data-g="${esc(c.name)}">${dot}<span>${esc(c.label)}</span>${cnt}</button>`;
    }).join('') + `<button class="pg-chip pg-new" data-g="__new__">+ каталог</button>`;
    el.querySelectorAll('.pg-chip').forEach(btn => {
      btn.addEventListener('click', (e) => {
        e.preventDefault(); e.stopPropagation();
        const g = btn.dataset.g;
        if (g === '__new__') { createCommandGroup(); return; }
        state.paletteGroupFilter = g;
        loadPalette($("paletteInput").value || '');
      });
    });
  }

  async function createCommandGroup() {
    const name = prompt('Название каталога (например: Серверы, Файлы, Docker):', '');
    if (!name || !name.trim()) return;
    const color = prompt('Цвет (#hex), можно оставить пустым:', GROUP_COLORS[(state.paletteGroups.length) % GROUP_COLORS.length] || '#4da3ff') || '';
    state.paletteGroupFilter = name.trim();
    // no separate group create API; group is assigned to commands. Just set filter and show hint.
    renderPaletteGroups();
    await loadPalette($("paletteInput").value || '');
    alert('Каталог "' + name.trim() + '" будет создан, когда вы назначите его команде (кнопка ✎ у команды).');
  }

  function renderPalette() {
    const items = state.paletteItems;
    $("paletteCount").textContent = `${items.length} команд`;
    $("paletteList").innerHTML = items.map((it, idx) => {
      const color = it.color || (it.grp ? '#4da3ff' : 'transparent');
      const grp = it.grp ? `<span class="pal-grp" style="border-color:${esc(it.color||'#4da3ff')};color:${esc(it.color||'#9ad1ff')}">${esc(it.grp)}</span>` : '';
      return `
      <div class="pal-item ${idx===state.paletteSel?'sel':''}" data-idx="${idx}">
        <div class="pal-color" style="background:${esc(color)}"></div>
        <div class="pal-main">
          <div class="pal-cmd">${esc(it.cmd)}</div>
          <div class="pal-meta-line">${grp}<span>${it.count||1}×</span>${it.last_server ? `<span>· ${esc(it.last_server)}</span>` : ''}<span>· ${it.last_used ? new Date(it.last_used*1000).toLocaleString() : ''}</span></div>
        </div>
        <div class="pal-actions">
          <button class="btn btn-xs pal-edit" data-id="${it.id}" title="Каталог / цвет">✎</button>
          <button class="btn btn-xs danger pal-del" data-id="${it.id}" title="Удалить команду">🗑</button>
        </div>
      </div>`;
    }).join('') || `<div class="muted" style="padding:12px">Ничего не найдено. Можно ввести новую команду и нажать Enter.</div>`;
    $("paletteList").querySelectorAll('.pal-item').forEach(el => {
      el.addEventListener('click', (e) => {
        if (e.target.closest('.pal-actions')) return;
        state.paletteSel = Number(el.dataset.idx); runPaletteSelection();
      });
    });
    $("paletteList").querySelectorAll('.pal-del').forEach(btn => {
      btn.addEventListener('click', async (e) => {
        e.preventDefault(); e.stopPropagation();
        const id = Number(btn.dataset.id);
        if (!confirm('Удалить команду из палитры?')) return;
        try { await api('/api/commands/' + id, {method:'DELETE'}); await loadPalette($("paletteInput").value || ''); }
        catch(err) { alert('Ошибка: ' + err.message); }
      });
    });
    $("paletteList").querySelectorAll('.pal-edit').forEach(btn => {
      btn.addEventListener('click', async (e) => {
        e.preventDefault(); e.stopPropagation();
        const id = Number(btn.dataset.id);
        const item = state.paletteItems.find(x => Number(x.id) === id);
        if (!item) return;
        const grp = prompt('Каталог/коллекция (пусто = без каталога):', item.grp || '');
        if (grp === null) return;
        const colorDefault = item.color || GROUP_COLORS[(state.paletteGroups.length) % GROUP_COLORS.length] || '#4da3ff';
        const color = prompt('Цвет каталога (#hex). Примеры: #4da3ff #2ecc71 #f2c94c #ff7a59 #b388ff', colorDefault);
        if (color === null) return;
        try {
          await api('/api/commands/' + id, {method:'PUT', body: JSON.stringify({grp: grp.trim(), color: color.trim()})});
          await loadPalette($("paletteInput").value || '');
        } catch(err) { alert('Ошибка: ' + err.message); }
      });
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

  async function runPaletteSelection(useInput) {
    const inputCmd = ($("paletteInput").value || '').trimEnd();
    const item = state.paletteItems[state.paletteSel];
    const cmd = (useInput && inputCmd) ? inputCmd : (item ? item.cmd : inputCmd);
    if (!cmd) return;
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

  // ---------- File manager (MC-like, single pane) ----------
  function fmDefaultPath(server) {
    if (!server) return '/';
    return (server.os_type || 'linux').toLowerCase() === 'windows' ? 'C:/' : '/';
  }

  async function toggleFM(paneId) {
    const pane = state.panes[paneId];
    if (!pane) return;
    pane.fm.open = !pane.fm.open;
    const wrap = document.getElementById(`term-${pane.id}`);
    const fmWrap = document.getElementById(`fm-${pane.id}`);
    const badge = document.getElementById(`badge-fm-${pane.id}`);
    const btn = document.querySelector(`#pane-${pane.id} .btn-fm`);
    if (wrap) wrap.classList.toggle('hidden', pane.fm.open);
    if (fmWrap) fmWrap.classList.toggle('hidden', !pane.fm.open);
    if (badge) badge.classList.toggle('hidden', !pane.fm.open);
    if (btn) btn.classList.toggle('primary', pane.fm.open);
    if (pane.fm.open) {
      if (!pane.fm.path) {
        const srv = getServer(pane.serverId);
        pane.fm.path = fmDefaultPath(srv);
      }
      await loadFM(paneId, pane.fm.path);
    } else {
      // back to terminal
      requestAnimationFrame(() => { try { pane.fit?.fit(); pane.term?.focus(); sendResize(pane.id); } catch(e) {} });
    }
  }

  async function loadFM(paneId, path) {
    const pane = state.panes[paneId];
    if (!pane || !pane.serverId) {
      if (pane) { pane.fm.err = 'Сначала выберите сервер'; pane.fm.loading = false; renderFM(paneId); }
      return;
    }
    pane.fm.loading = true;
    pane.fm.err = '';
    renderFM(paneId);
    try {
      const data = await api(`/api/fs/list?server_id=${encodeURIComponent(pane.serverId)}&path=${encodeURIComponent(path||'')}`);
      pane.fm.path = data.path || path;
      pane.fm.parent = data.parent || null;
      pane.fm.entries = data.items || [];
      pane.fm.selected = {};
      pane.fm.cursor = 0;
      pane.fm.loading = false;
      pane.fm.err = '';
    } catch (e) {
      pane.fm.loading = false;
      pane.fm.err = e.data?.error || e.message || String(e);
    }
    renderFM(paneId);
    if (state.activePaneId === paneId) focusFMList(paneId);
  }

  function fmJoin(base, name) {
    const b = (base || '').replace(/\\/g, '/');
    if (!b) return name;
    return b.endsWith('/') ? (b + name) : (b + '/' + name);
  }

  function fmSelectedEntries(pane) {
    const names = Object.keys(pane.fm.selected || {}).filter(k => pane.fm.selected[k]);
    const byName = {};
    pane.fm.entries.forEach(e => byName[e.name] = e);
    return names.map(n => byName[n]).filter(Boolean);
  }

  function fmSelectedPaths(pane) {
    return fmSelectedEntries(pane).map(e => fmJoin(pane.fm.path, e.name));
  }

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

  function markSource(paneId) {
    const pane = state.panes[paneId];
    if (!pane) return;
    state.sourcePaneId = paneId;
    if (pane.fm && pane.fm.open) {
      const sel = fmSelectedPaths(pane);
      if (sel.length > 0) {
        state.sourceMark = { paneId, path: pane.fm.path, items: sel, mode: 'selected' };
      } else {
        state.sourceMark = { paneId, path: pane.fm.path, items: [], mode: 'dir' };
      }
    } else {
      state.sourceMark = { paneId, path: '', items: [], mode: 'dir' };
    }
    updateMarks(); updateActiveContext();
  }

  function markDest(paneId) {
    const pane = state.panes[paneId];
    if (!pane) return;
    state.destPaneId = paneId;
    if (pane.fm && pane.fm.open) {
      state.destMark = { paneId, path: pane.fm.path };
    } else {
      state.destMark = { paneId, path: '' };
    }
    updateMarks(); updateActiveContext();
  }

  function markSourceFiles(paneId) {
    const pane = state.panes[paneId];
    if (!pane || !pane.fm) return;
    const files = pane.fm.entries.filter(e => !e.is_dir).map(e => fmJoin(pane.fm.path, e.name));
    state.sourcePaneId = paneId;
    state.sourceMark = { paneId, path: pane.fm.path, items: files, mode: 'files' };
    updateMarks(); updateActiveContext();
    renderFM(paneId);
  }

  function markSourceDir(paneId) {
    const pane = state.panes[paneId];
    if (!pane || !pane.fm) return;
    state.sourcePaneId = paneId;
    state.sourceMark = { paneId, path: pane.fm.path, items: [], mode: 'dir' };
    updateMarks(); updateActiveContext();
    renderFM(paneId);
  }

  function markSourceSelected(paneId) {
    const pane = state.panes[paneId];
    if (!pane || !pane.fm) return;
    const sel = fmSelectedPaths(pane);
    if (!sel.length) { alert('Сначала выделите объекты (клик/пробел по строкам).'); return; }
    state.sourcePaneId = paneId;
    state.sourceMark = { paneId, path: pane.fm.path, items: sel, mode: 'selected' };
    updateMarks(); updateActiveContext();
    renderFM(paneId);
  }

  function renderFM(paneId) {
    const pane = state.panes[paneId];
    const wrap = document.getElementById(`fm-${paneId}`);
    if (!pane || !wrap) return;
    const fm = pane.fm;
    const selCount = Object.keys(fm.selected || {}).filter(k => fm.selected[k]).length;
    const srcMark = (state.sourcePaneId === paneId && state.sourceMark) ? state.sourceMark : null;
    const dstMark = (state.destPaneId === paneId && state.destMark) ? state.destMark : null;
    const markInfo = srcMark
      ? (srcMark.mode === 'selected' ? `источник: ${srcMark.items.length} объект(ов)` : srcMark.mode === 'files' ? `источник: только файлы (${srcMark.items.length})` : `источник: весь каталог`)
      : (dstMark ? 'назначение: текущий каталог' : '');

    wrap.innerHTML = `
      <div class="fm">
        <div class="fm-bar">
          <button class="btn fm-up" title="Вверх">↑</button>
          <button class="btn fm-refresh" title="Обновить">↻</button>
          <input class="input fm-path" value="${esc(fm.path||'')}" spellcheck="false" />
          <button class="btn fm-go">Открыть</button>
        </div>
        <div class="fm-bar fm-bar2">
          <button class="btn fm-mark-dir ${srcMark && srcMark.mode==='dir'?'primary':''}" title="Отметить текущий каталог как источник (весь каталог)">SRC: весь каталог</button>
          <button class="btn fm-mark-files ${srcMark && srcMark.mode==='files'?'primary':''}" title="Отметить все файлы текущего каталога как источник">SRC: только файлы</button>
          <button class="btn fm-mark-sel ${srcMark && srcMark.mode==='selected'?'primary':''}" title="Отметить выделенные объекты как источник">SRC: выделенное</button>
          <button class="btn fm-mark-dst ${dstMark?'danger':''}" title="Отметить текущий каталог как назначение">DST: сюда</button>
          <span class="muted fm-mark-info">${esc(markInfo)}</span>
        </div>
        <div class="fm-meta">
          <span class="muted">${esc(fm.path||'')}</span>
          <span class="muted">${selCount ? ('выделено: ' + selCount) : ''}</span>
        </div>
        <div class="fm-list" tabindex="0">
          ${fm.loading ? '<div class="fm-msg muted">Загрузка...</div>' : ''}
          ${fm.err ? `<div class="fm-msg err">${esc(fm.err)}</div>` : ''}
          ${(!fm.loading && !fm.err) ? fm.entries.map((e, i) => {
            const sel = !!fm.selected[e.name];
            const cur = i === fm.cursor;
            const size = e.is_dir ? '<DIR>' : fmtSize(e.size);
            return `
              <div class="fm-row ${sel?'sel':''} ${cur?'cur':''}" data-idx="${i}" data-name="${esc(e.name)}" data-dir="${e.is_dir?'1':'0'}">
                <span class="fm-check">${sel ? '☑' : '☐'}</span>
                <span class="fm-icon">${e.is_dir ? '📁' : '📄'}</span>
                <span class="fm-name">${esc(e.name)}</span>
                <span class="fm-size">${esc(size)}</span>
              </div>`;
          }).join('') : ''}
          ${(!fm.loading && !fm.err && !fm.entries.length) ? '<div class="fm-msg muted">Пусто</div>' : ''}
        </div>
        <div class="fm-hint muted">Enter — открыть каталог · Backspace — вверх · Пробел/клик по ☐ — выделить · Alt+V источник · Alt+C назначение · F5 копировать · Alt+X терминал</div>
      </div>`;

    wrap.querySelector('.fm-up').addEventListener('click', (e) => { e.stopPropagation(); if (fm.parent) loadFM(paneId, fm.parent); });
    wrap.querySelector('.fm-refresh').addEventListener('click', (e) => { e.stopPropagation(); loadFM(paneId, fm.path); });
    wrap.querySelector('.fm-go').addEventListener('click', (e) => { e.stopPropagation(); loadFM(paneId, wrap.querySelector('.fm-path').value.trim()); });
    wrap.querySelector('.fm-path').addEventListener('keydown', (e) => {
      if (e.key === 'Enter') { e.preventDefault(); loadFM(paneId, e.currentTarget.value.trim()); }
      e.stopPropagation();
    });
    wrap.querySelector('.fm-mark-dir').addEventListener('click', (e) => { e.stopPropagation(); markSourceDir(paneId); });
    wrap.querySelector('.fm-mark-files').addEventListener('click', (e) => { e.stopPropagation(); markSourceFiles(paneId); });
    wrap.querySelector('.fm-mark-sel').addEventListener('click', (e) => { e.stopPropagation(); markSourceSelected(paneId); });
    wrap.querySelector('.fm-mark-dst').addEventListener('click', (e) => { e.stopPropagation(); markDest(paneId); renderFM(paneId); });

    wrap.querySelectorAll('.fm-row').forEach(row => {
      row.addEventListener('click', (e) => {
        e.stopPropagation(); setActivePane(paneId);
        const idx = Number(row.dataset.idx);
        const ent = fm.entries[idx];
        fm.cursor = idx;
        const name = row.dataset.name;
        const isCheck = e.ctrlKey || e.metaKey || (e.target && e.target.classList && e.target.classList.contains('fm-check'));
        if (isCheck) {
          fm.selected[name] = !fm.selected[name];
          renderFM(paneId);
          focusFMList(paneId);
          return;
        }
        // plain click: open dirs, toggle-select files
        if (ent && ent.is_dir) {
          loadFM(paneId, fmJoin(fm.path, ent.name));
          return;
        }
        fm.selected[name] = !fm.selected[name];
        renderFM(paneId);
        focusFMList(paneId);
      });
      row.addEventListener('dblclick', (e) => {
        e.stopPropagation();
        const idx = Number(row.dataset.idx);
        const ent = fm.entries[idx];
        if (ent && ent.is_dir) loadFM(paneId, fmJoin(fm.path, ent.name));
      });
    });

    const list = wrap.querySelector('.fm-list');
    list.addEventListener('keydown', (e) => {
      if (e.key === 'ArrowDown') { e.preventDefault(); fm.cursor = Math.min(fm.cursor + 1, fm.entries.length - 1); renderFM(paneId); focusFMList(paneId); }
      else if (e.key === 'ArrowUp') { e.preventDefault(); fm.cursor = Math.max(fm.cursor - 1, 0); renderFM(paneId); focusFMList(paneId); }
      else if (e.key === 'Enter') {
        e.preventDefault();
        const ent = fm.entries[fm.cursor];
        if (ent && ent.is_dir) loadFM(paneId, fmJoin(fm.path, ent.name));
      }
      else if (e.key === 'Backspace') { e.preventDefault(); if (fm.parent) loadFM(paneId, fm.parent); }
      else if (e.key === ' ') {
        e.preventDefault();
        const ent = fm.entries[fm.cursor];
        if (ent) { fm.selected[ent.name] = !fm.selected[ent.name]; renderFM(paneId); focusFMList(paneId); }
      }
    });
  }

  function focusFMList(paneId) {
    const list = document.querySelector(`#fm-${paneId} .fm-list`);
    if (list) { list.focus({preventScroll:true}); const cur = list.querySelector('.fm-row.cur'); cur?.scrollIntoView({block:'nearest'}); }
  }

  function fmtSize(n) {
    n = Number(n||0);
    if (n < 1024) return n + ' B';
    if (n < 1024*1024) return (n/1024).toFixed(1) + ' KB';
    if (n < 1024*1024*1024) return (n/1024/1024).toFixed(1) + ' MB';
    return (n/1024/1024/1024).toFixed(1) + ' GB';
  }

  // ---------- Copy (F5) ----------
  let copyPayload = null;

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
    $("copySrcName").textContent = `${sServer.name} (${sServer.username||'root'}@${sServer.host||sServer.type||''})`;
    $("copyDstName").textContent = `${dServer.name} (${dServer.username||'root'}@${dServer.host||dServer.type||''})`;

    const sm = (state.sourceMark && state.sourceMark.paneId === src.id) ? state.sourceMark : null;
    const dm = (state.destMark && state.destMark.paneId === dst.id) ? state.destMark : null;
    copyPayload = { src_paths: null, mode: 'path' };

    if (sm && (sm.mode === 'selected' || sm.mode === 'files') && sm.items && sm.items.length) {
      $("copySrcPath").value = sm.path || '';
      $("copySrcInfo").textContent = (sm.mode === 'files' ? 'Только файлы из каталога: ' : 'Выделенные объекты: ') + sm.items.length + '\n' + sm.items.slice(0, 8).join('\n') + (sm.items.length > 8 ? '\n... и ещё ' + (sm.items.length - 8) : '');
      copyPayload.src_paths = sm.items.slice();
      copyPayload.mode = sm.mode;
    } else if (sm && sm.mode === 'dir' && sm.path) {
      $("copySrcPath").value = sm.path;
      $("copySrcInfo").textContent = 'Будет скопирован весь каталог: ' + sm.path;
      copyPayload.src_paths = null;
      copyPayload.mode = 'dir';
    } else {
      // fallback: keep previous value or empty
      if (!$("copySrcPath").value && src.fm && src.fm.path) $("copySrcPath").value = src.fm.path;
      $("copySrcInfo").textContent = '';
    }

    if (dm && dm.path) {
      $("copyDstPath").value = dm.path;
      $("copyDstInfo").textContent = 'Каталог назначения из файлового менеджера';
    } else {
      if (!$("copyDstPath").value) $("copyDstPath").value = dst.fm && dst.fm.path ? dst.fm.path : '/tmp/';
      $("copyDstInfo").textContent = '';
    }

    $("copyMsg").textContent = '';
    $("copyErr").style.display = 'none';
    $("copyProgressWrap").style.display = 'none';
    $("copyRetry").style.display = 'none';
    $("copyCancel").style.display = 'none';
    $("copyOverlay").classList.remove('hidden');
    $("copySrcPath").focus();
    loadCopyJobs();
  }
  function closeCopy() {
    $("copyOverlay").classList.add('hidden');
    if (copyPollTimer) { clearTimeout(copyPollTimer); copyPollTimer = null; }
    activeCopyJobId = null;
    focusActiveTerm();
  }

  let activeCopyJobId = null;
  let copyPollTimer = null;

  function fmtBytes(n) {
    n = Number(n || 0);
    const units = ['Б','КБ','МБ','ГБ','ТБ'];
    let i = 0; let v = n;
    while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
    return (i === 0 ? String(Math.round(v)) : v.toFixed(1)) + ' ' + units[i];
  }
  function fmtEta(sec) {
    sec = Number(sec || 0);
    if (!sec || sec < 0) return '—';
    const h = Math.floor(sec/3600), m = Math.floor((sec%3600)/60), s = Math.floor(sec%60);
    if (h) return `${h}ч ${String(m).padStart(2,'0')}м`;
    if (m) return `${m}м ${String(s).padStart(2,'0')}с`;
    return `${s}с`;
  }
  function setCopyProgress(job) {
    const wrap = $("copyProgressWrap");
    if (!job) { wrap.style.display='none'; return; }
    wrap.style.display='block';
    const total = Number(job.bytes_total || 0);
    const done = Number(job.bytes_done || 0);
    const pct = total > 0 ? Math.min(100, (done/total)*100) : (job.status === 'done' ? 100 : 0);
    const bar = $("copyProgressBar");
    bar.style.width = pct.toFixed(2) + '%';
    bar.className = 'copy-progress-bar' + (job.status==='error' ? ' err' : (job.status==='done' ? ' done' : ''));
    $("copyProgressPct").textContent = total > 0 ? pct.toFixed(1) + '%' : (job.status || '');
    $("copyProgressLabel").textContent = job.status === 'running' ? 'Передача идёт' :
      job.status === 'queued' ? 'В очереди' :
      job.status === 'done' ? 'Готово' :
      job.status === 'error' ? 'Ошибка' :
      job.status === 'cancelled' ? 'Остановлено' : 'Передача';
    $("copySpeed").textContent = 'Скорость: ' + (job.speed_bps ? fmtBytes(job.speed_bps) + '/с' : '—');
    $("copyEta").textContent = 'ETA: ' + (job.eta_sec ? fmtEta(job.eta_sec) : '—');
    $("copyBytes").textContent = total > 0 ? `${fmtBytes(done)} / ${fmtBytes(total)}` : (done ? fmtBytes(done) : '0 / ?');
    $("copyMode").textContent = job.mode ? `режим: ${job.mode}` : '';
    const err = $("copyErr");
    if (job.error && job.status !== 'done') { err.style.display='block'; err.textContent = 'Ошибка: ' + job.error; }
    else { err.style.display='none'; err.textContent=''; }
    $("copyRetry").style.display = (job.status === 'error' || job.status === 'cancelled') ? '' : 'none';
    $("copyCancel").style.display = (job.status === 'running' || job.status === 'queued' || job.status === 'cancelling') ? '' : 'none';
  }

  function renderCopyJobs(jobs) {
    const box = $("copyJobsList");
    if (!jobs || !jobs.length) { box.textContent = 'Нет задач'; box.classList.add('muted'); return; }
    box.classList.remove('muted');
    box.innerHTML = jobs.map(j => {
      const total = Number(j.bytes_total||0), done = Number(j.bytes_done||0);
      const pct = total>0 ? Math.min(100,(done/total)*100).toFixed(1)+'%' : '';
      const stClass = 'st-' + (j.status||'');
      const name = (j.src_server_name||'?') + ' → ' + (j.dst_server_name||'?');
      const path = (j.src_path || (j.src_paths&&j.src_paths[0]) || '') + ' → ' + (j.dst_path||'');
      const meta = [j.status, pct, j.mode, j.progress || j.error || ''].filter(Boolean).join(' · ');
      return `<div class="copy-job-row">
        <div>
          <div><b>${escapeHtml(name)}</b> <span class="${stClass}">${escapeHtml(j.status||'')}</span></div>
          <div class="meta" title="${escapeAttr(path)}">${escapeHtml(path)}</div>
          <div class="meta" title="${escapeAttr(meta)}">${escapeHtml(meta)}</div>
        </div>
        <div>
          ${(j.status==='error'||j.status==='cancelled') ? `<button class="btn" data-copy-retry="${escapeAttr(j.id)}">Продолжить</button>` : ''}
          ${(j.status==='running'||j.status==='queued') ? `<button class="btn" data-copy-cancel="${escapeAttr(j.id)}">Стоп</button>` : ''}
          <button class="btn" data-copy-watch="${escapeAttr(j.id)}">Открыть</button>
          ${!(j.status==='running'||j.status==='queued'||j.status==='cancelling') ? `<button class="btn icon-btn" data-copy-del="${escapeAttr(j.id)}" title="Удалить из истории">🗑</button>` : ''}
        </div>
      </div>`;
    }).join('');
    box.querySelectorAll('[data-copy-retry]').forEach(btn => btn.addEventListener('click', async () => {
      try { await api('/api/copy/' + encodeURIComponent(btn.dataset.copyRetry) + '/retry', {method:'POST'}); watchCopyJob(btn.dataset.copyRetry); loadCopyJobs(); }
      catch(e) { $("copyMsg").textContent = 'Ошибка: ' + (e.data?.error || e.message); }
    }));
    box.querySelectorAll('[data-copy-cancel]').forEach(btn => btn.addEventListener('click', async () => {
      try { await api('/api/copy/' + encodeURIComponent(btn.dataset.copyCancel) + '/cancel', {method:'POST'}); loadCopyJobs(); }
      catch(e) { $("copyMsg").textContent = 'Ошибка: ' + (e.data?.error || e.message); }
    }));
    box.querySelectorAll('[data-copy-watch]').forEach(btn => btn.addEventListener('click', () => watchCopyJob(btn.dataset.copyWatch)));
    box.querySelectorAll('[data-copy-del]').forEach(btn => btn.addEventListener('click', async () => {
      try { await api('/api/copy/' + encodeURIComponent(btn.dataset.copyDel), {method:'DELETE'}); loadCopyJobs(); }
      catch(e) { $("copyMsg").textContent = 'Ошибка: ' + (e.data?.error || e.message); }
    }));
  }

  let trayDismissed = false;
  let lastTrayJobId = null;

  async function loadCopyJobs() {
    try {
      const r = await api('/api/copy/jobs?limit=20');
      const jobs = r.jobs || [];
      renderCopyJobs(jobs);
      updateCopyTray(jobs);
    } catch(e) { /* ignore */ }
  }

  function updateCopyTray(jobs) {
    const tray = $("copyTray");
    const active = jobs.find(j => j.status === 'running' || j.status === 'queued' || j.status === 'cancelling');
    const failed = jobs.find(j => j.status === 'error' || j.status === 'cancelled');
    const job = active || failed;
    if (active) trayDismissed = false;
    if (!job || trayDismissed) { tray.classList.add('hidden'); return; }
    lastTrayJobId = job.id;
    tray.classList.remove('hidden');
    const total = Number(job.bytes_total||0), done = Number(job.bytes_done||0);
    const pct = total>0 ? Math.min(100,(done/total)*100) : 0;
    $("copyTrayFill").style.width = pct.toFixed(1) + '%';
    $("copyTrayFill").className = 'copy-tray-fill' + (job.status==='error' ? ' err' : '');
    const txt = `${job.src_server_name||'?'} → ${job.dst_server_name||'?'} · ${job.status}` +
      (total>0 ? ` · ${pct.toFixed(1)}% (${fmtBytes(done)}/${fmtBytes(total)})` : '') +
      (job.error && job.status==='error' ? ` · ${job.error.slice(0,90)}` : '');
    $("copyTrayText").textContent = txt;
    $("copyTraySpeed").textContent = job.speed_bps ? fmtBytes(job.speed_bps) + '/с' + (job.eta_sec ? ` · ${fmtEta(job.eta_sec)}` : '') : '';
    $("copyTrayRetry").style.display = (job.status === 'error' || job.status === 'cancelled') ? '' : 'none';
  }

  async function watchCopyJob(jobId) {
    activeCopyJobId = jobId;
    if (copyPollTimer) { clearTimeout(copyPollTimer); copyPollTimer = null; }
    const poll = async () => {
      if (!activeCopyJobId) return;
      try {
        const j = await api('/api/copy/' + encodeURIComponent(activeCopyJobId));
        setCopyProgress(j);
        $("copyMsg").textContent = j.progress || j.status || '';
        if (j.status === 'done') {
          $("copyMsg").textContent = `Готово${j.mode ? ` (${j.mode})` : ''}. Объектов: ${j.result?.copied_count ?? '?'}. Цель: ${j.result?.target || j.dst_path || ''}`;
          const dst = state.panes[state.destPaneId]; const src = state.panes[state.sourcePaneId];
          if (dst && dst.fm && dst.fm.open) loadFM(dst.id, dst.fm.path);
          if (src && src.fm && src.fm.open) loadFM(src.id, src.fm.path);
          loadCopyJobs();
          return;
        }
        if (j.status === 'error' || j.status === 'cancelled') {
          $("copyMsg").textContent = (j.status === 'cancelled' ? 'Остановлено. ' : 'Ошибка: ') + (j.error || '') + ' — можно нажать «Перепнуть / продолжить».';
          loadCopyJobs();
          return;
        }
      } catch(e) {
        $("copyMsg").textContent = 'Ошибка опроса: ' + (e.data?.error || e.message);
      }
      copyPollTimer = setTimeout(poll, 1200);
    };
    poll();
  }

  async function runCopy() {
    const src = state.panes[state.sourcePaneId];
    const dst = state.panes[state.destPaneId];
    if (!src || !dst) return;
    const body = {
      src_server_id: src.serverId,
      dst_server_id: dst.serverId,
      src_path: $("copySrcPath").value.trim(),
      dst_path: $("copyDstPath").value.trim(),
      background: true,
    };
    if (copyPayload && copyPayload.src_paths && copyPayload.src_paths.length) {
      body.src_paths = copyPayload.src_paths;
    }
    if ((!body.src_path && !(body.src_paths && body.src_paths.length)) || !body.dst_path) { $("copyMsg").textContent = 'Укажите источник и назначение'; return; }
    $("copyMsg").textContent = 'Запуск...';
    try {
      const started = await api('/api/copy', {method:'POST', body: JSON.stringify(body)});
      if (!started.background) {
        $("copyMsg").textContent = started.ok ? `Готово. Скопировано объектов: ${started.copied_count}. Цель: ${started.target}` : ('Ошибка: ' + (started.error||''));
        loadCopyJobs();
        return;
      }
      $("copyMsg").textContent = `Задача ${started.job_id} запущена...`;
      loadCopyJobs();
      watchCopyJob(started.job_id);
    } catch(e) {
      $("copyMsg").textContent = 'Ошибка: ' + (e.data?.error || e.message);
    }
  }

  function swapCopy() {
    const sp = state.sourcePaneId;
    state.sourcePaneId = state.destPaneId;
    state.destPaneId = sp;
    const sm = state.sourceMark;
    state.sourceMark = state.destMark ? { paneId: state.sourcePaneId, path: state.destMark.path, items: [], mode: 'dir' } : null;
    state.destMark = sm ? { paneId: state.destPaneId, path: sm.path || (sm.items && sm.items[0] ? sm.items[0] : '') } : null;
    copyPayload = null;
    updateMarks();
    openCopy();
  }

  // ---------- Enrollment (Day 3) ----------
  let enrollPollTimer = null;
  async function openEnroll(){ $("enrollOverlay").classList.remove('hidden'); await loadEnrollList(); startEnrollPoll(); }
  function closeEnroll(){ $("enrollOverlay").classList.add('hidden'); stopEnrollPoll(); $("enrollPasswordBox").style.display='none'; focusActiveTerm(); }
  function startEnrollPoll(){ stopEnrollPoll(); enrollPollTimer = setInterval(() => { if(!$("enrollOverlay").classList.contains('hidden')) loadEnrollList(true); }, 4000); }
  function stopEnrollPoll(){ if(enrollPollTimer){ clearInterval(enrollPollTimer); enrollPollTimer=null; } }
  function enrollTtlSeconds(){
    const val = Number($("enrollTtlVal").value||0), unit = $("enrollTtlUnit").value;
    return unit==='minutes' ? val*60 : unit==='hours' ? val*3600 : val*86400;
  }
  async function loadEnrollList(silent){
    try{
      const r = await api('/api/enroll/list?limit=30');
      const rows = r.enrollments||[];
      $("enrollList").innerHTML = rows.map(e=>{
        const st = e.status==='pending' ? '<span class="st-running">pending</span>'
          : e.status==='approved' ? '<span class="st-done">approved</span>'
          : e.status==='consumed' ? '<span class="st-done">consumed</span>'
          : e.status==='denied' ? '<span class="st-error">denied</span>'
          : '<span class="muted">'+escapeHtml(e.status||'')+'</span>';
        const kind = e.cert_kind==='trusted' ? '90д' : e.cert_kind==='guest' ? 'гость' : 'rescue';
        return `<tr>
          <td><b>${escapeHtml(e.cert_name||'')}</b> <span class="muted">${escapeHtml(kind)}</span><div>${st}</div></td>
          <td class="muted">${fmtTs(e.created_at)}<div>до ${fmtTs(e.expires_at)}</div></td>
          <td class="muted" style="font-size:11px">${escapeHtml(e.pc_ip||'—')}</td>
          <td style="white-space:nowrap">${e.status==='pending'}
            ? `<button class="btn primary" data-enroll-approve="${e.id}">Подтвердить</button>
               <button class="btn danger" data-enroll-deny="${e.id}">Отклонить</button>`
            : ''}</td>
        </tr>`;
      }).join('') || '<tr><td colspan="4" class="muted">Запросов пока нет</td></tr>';
      $("enrollList").querySelectorAll('[data-enroll-approve]').forEach(btn=>btn.addEventListener('click', async ()=>{
        // Face ID / Touch ID gate happens on the phone OS when unlocking the browser/PWA;
        // for WebAuthn assertion see Day 4.
        try{
          const r = await api('/api/enroll/'+btn.dataset.enrollApprove+'/approve', {method:'POST'});
          const c = r.enrollment||{};
          if(c.p12_password){
            $("enrollPasswordBox").style.display='block';
            $("enrollPassword").value = c.p12_password;
            $("enrollPasswordMeta").textContent = `${c.cert_name} (${c.cert_kind}) serial=${c.cert_serial||''} до ${fmtTs(c.not_after)}`;
          }
          $("enrollMsg").textContent = 'Подтверждено — пароль p12 показан на этом устройстве';
          await loadEnrollList();
        }catch(e){ $("enrollMsg").textContent = 'Ошибка: '+(e.data?.error||e.message); }
      }));
      $("enrollList").querySelectorAll('[data-enroll-deny]').forEach(btn=>btn.addEventListener('click', async ()=>{
        try{ await api('/api/enroll/'+btn.dataset.enrollDeny+'/deny', {method:'POST'}); await loadEnrollList(); }
        catch(e){ $("enrollMsg").textContent = 'Ошибка: '+(e.data?.error||e.message); }
      }));
    }catch(e){ if(!silent) $("enrollMsg").textContent = 'Ошибка: '+(e.data?.error||e.message); }
  }
  async function createEnrollCode(){
    $("enrollMsg").textContent='Генерирую код...';
    try{
      const r = await api('/api/enroll/create',{method:'POST', body: JSON.stringify({
        name: $("enrollName").value.trim(),
        kind: $("enrollKind").value,
        ttl_value: Number($("enrollTtlVal").value||0),
        ttl_unit: $("enrollTtlUnit").value,
      })});
      const e = r.enrollment;
      $("enrollCodeBox").style.display='block';
      $("enrollCode").textContent = e.code;
      $("enrollCodeMeta").textContent = `${e.cert_name} (${e.cert_kind}) · действует до ${fmtTs(e.expires_at)} · URL: ${location.origin}/e`;
      $("enrollMsg").textContent='Код создан';
      await loadEnrollList();
    }catch(e){ $("enrollMsg").textContent='Ошибка: '+(e.data?.error||e.message); }
  }

  // ---------- Certs (Day 2) ----------
  async function openCerts(){ $("certsOverlay").classList.remove('hidden'); await loadCerts(); }
  function closeCerts(){ $("certsOverlay").classList.add('hidden'); $("certIssued").style.display='none'; focusActiveTerm(); }
  function fmtTs(ts){ if(!ts) return '—'; const d=new Date(Number(ts)*1000); return d.toLocaleString('ru-RU'); }
  function certTtlLabel(kind){
    if(kind==='trusted'){ $("certTtlVal").value = $("certTtlVal").value||90; $("certTtlUnit").value='days'; }
    else if(kind==='guest'){ if($("certTtlUnit").value==='days' && Number($("certTtlVal").value)>1){ $("certTtlVal").value=60; $("certTtlUnit").value='minutes'; } }
    else if(kind==='rescue'){ $("certTtlVal").value=365; $("certTtlUnit").value='days'; }
  }
  async function loadCerts(){
    try{
      const r = await api('/api/certs');
      const rows = (r.certs||[]).map(c=>{
        const st = c.status==='active' ? '<span class="st-done">active</span>' : (c.status==='revoked'?'<span class="st-error">revoked</span>':'<span class="muted">expired</span>');
        const exp = c.not_after ? fmtTs(c.not_after) : '—';
        const left = c.not_after ? Math.max(0, Math.floor((c.not_after*1000-Date.now())/1000)) : 0;
        const leftS = c.status==='active' && c.not_after ? (left>3600?Math.floor(left/3600)+'ч': left>60?Math.floor(left/60)+'м': left+'с') : '';
        return `<tr>
          <td><b>${escapeHtml(c.name||'')}</b> <span class="muted">${escapeHtml(c.kind||'')}</span></td>
          <td class="muted" style="font-family:monospace;font-size:11px">${escapeHtml((c.serial||'').slice(0,16))}<div>${escapeHtml(c.cert_key||'')}</div></td>
          <td class="muted">${exp}${leftS?`<div>осталось ${leftS}</div>`:''}</td>
          <td>${st}${c.revoke_reason?`<div class="muted">${escapeHtml(c.revoke_reason)}</div>`:''}</td>
          <td style="white-space:nowrap">
            ${c.status==='active'?`<button class="btn" data-cert-reissue="${c.id}">Перевыпустить</button>
            <button class="btn danger" data-cert-revoke="${c.id}">Отозвать</button>`:''}
            <a class="btn" href="/api/certs/${c.id}/p12">p12</a>
          </td>
        </tr>`;
      }).join('');
      $("certsBody").innerHTML = rows || '<tr><td colspan="5" class="muted">Сертификатов ещё нет</td></tr>';
      $("certsBody").querySelectorAll('[data-cert-revoke]').forEach(btn=>btn.addEventListener('click', async ()=>{
        if(!confirm('Отозвать сертификат? Сессии с ним закроются.')) return;
        try{ await api('/api/certs/'+btn.dataset.certRevoke+'/revoke',{method:'POST', body: JSON.stringify({reason:'manual'})}); $("certMsg").textContent='Отозвано'; await loadCerts(); }
        catch(e){ $("certMsg").textContent='Ошибка: '+(e.data?.error||e.message); }
      }));
      $("certsBody").querySelectorAll('[data-cert-reissue]').forEach(btn=>btn.addEventListener('click', async ()=>{
        if(!confirm('Перевыпустить? Старый сертификат будет отозван (CRL+reload), новый нужно установить.')) return;
        try{
          const r = await api('/api/certs/'+btn.dataset.certReissue+'/reissue',{method:'POST'});
          showIssued(r.cert);
          $("certMsg").textContent='Перевыпущено (старый отозван)';
          await loadCerts();
        }catch(e){ $("certMsg").textContent='Ошибка: '+(e.data?.error||e.message); }
      }));
    }catch(e){ $("certsBody").innerHTML = `<tr><td colspan="5" class="copy-err" style="display:block">Ошибка: ${escapeHtml(e.data?.error||e.message)}</td></tr>`; }
  }
  function showIssued(cert){
    if(!cert) return;
    $("certIssued").style.display='block';
    $("certIssuedPass").value = cert.p12_password || '(пароль не возвращён)';
    $("certIssuedMeta").textContent = `${cert.name} (${cert.kind}) serial=${cert.serial||''} до ${fmtTs(cert.not_after)} cert_key=${cert.cert_key||''}`;
    $("certIssuedDownload").href = '/api/certs/' + cert.id + '/p12';
    $("certIssuedDownload").download = (cert.name||'cert') + '.p12';
  }
  async function issueCert(){
    $("certMsg").textContent='Выпускаю...';
    try{
      const r = await api('/api/certs/issue',{method:'POST', body: JSON.stringify({
        name: $("certName").value.trim(),
        kind: $("certKind").value,
        ttl_value: Number($("certTtlVal").value||0),
        ttl_unit: $("certTtlUnit").value,
      })});
      showIssued(r.cert);
      $("certMsg").textContent='Сертификат выпущен';
      await loadCerts();
    }catch(e){ $("certMsg").textContent='Ошибка: '+(e.data?.error||e.message); }
  }

  // ---------- WireGuard clients ----------
  let wgData = null;
  let wgSettingsTouched = false;

  function wgAge(ts) {
    if (!ts) return '—';
    const d = Math.floor(Date.now()/1000 - Number(ts));
    if (d < 0) return 'только что';
    if (d < 60) return d + 'с назад';
    if (d < 3600) return Math.floor(d/60) + 'м назад';
    if (d < 86400) return Math.floor(d/3600) + 'ч назад';
    return Math.floor(d/86400) + 'д назад';
  }

  async function openWG() {
    $("wgOverlay").classList.remove('hidden');
    $("wgMsg").textContent = '';
    await loadWG();
  }
  function closeWG() {
    $("wgOverlay").classList.add('hidden');
    $("wgConfigText").value = '';
    $("wgGenerated").style.display = 'none';
    focusActiveTerm();
  }

  async function loadWG() {
    try {
      wgData = await api('/api/wg/status');
      const iface = wgData.interface || {};
      $("wgSub").textContent = `${iface.interface||'wg0'} · ${iface.address||''} · endpoint ${iface.endpoint||''} · активно ${iface.active_count||0}`;
      const st = wgData.settings || {};
      if (!wgSettingsTouched) {
        $("wgDefEndpoint").value = st.endpoint || iface.endpoint || '';
        $("wgDefAllowed").value = st.client_allowed_ips || '';
        $("wgDefPub").value = st.server_public_key || '';
      }
      $("wgEndpoint").placeholder = st.endpoint || iface.endpoint || 'wg.example.com:51820';
      $("wgAllowed").placeholder = st.client_allowed_ips || '10.99.0.0/24';
      const rows = (wgData.clients||[]).map(c => {
        const badge = c.active ? '<span class="st-done">активен</span>' : (c.revoked_at ? '<span class="st-error">отозван</span>' : '<span class="muted">не на связи</span>');
        const srv = c.server_id ? ` · <a href="#" data-wg-srv="${c.server_id}">сервер #${c.server_id}</a>` : '';
        return `<tr>
          <td><b>${escapeHtml(c.name||'')}</b> ${badge}<div class="muted">${escapeHtml(c.ip||'')}${srv}</div>
            ${c.note ? `<div class="muted">${escapeHtml(c.note)}</div>` : ''}</td>
          <td class="muted" style="font-family:monospace;font-size:11px">${escapeHtml((c.pubkey||'').slice(0,24))}…</td>
          <td>${c.endpoint ? escapeHtml(c.endpoint) + '<div class="muted">' + wgAge(c.last_handshake) + '</div>' : (c.revoked_at ? 'отозван ' + wgAge(c.revoked_at) : '—')}</td>
          <td class="muted">${fmtBytes(c.rx)} / ${fmtBytes(c.tx)}</td>
          <td>${c.active ? `<button class="btn danger" data-wg-revoke="${c.id}">Отозвать</button>` : ''}</td>
        </tr>`;
      }).join('');
      $("wgClients").innerHTML = rows || '<tr><td colspan="5" class="muted">Клиентов пока нет</td></tr>';
      $("wgClients").querySelectorAll('[data-wg-revoke]').forEach(btn => btn.addEventListener('click', async () => {
        if (!confirm('Отозвать этого WG-клиента? Подключение оборвётся сразу.')) return;
        try {
          await api('/api/wg/clients/' + encodeURIComponent(btn.dataset.wgRevoke) + '/revoke', {method:'POST'});
          $("wgMsg").textContent = 'Клиент отозван';
          await loadWG();
        } catch(e) { $("wgMsg").textContent = 'Ошибка: ' + (e.data?.error || e.message); }
      }));
    } catch(e) {
      $("wgClients").innerHTML = `<tr><td colspan="5" class="copy-err" style="display:block">Ошибка: ${escapeHtml(e.data?.error || e.message)}</td></tr>`;
    }
  }

  async function wgAddClient() {
    const body = {
      name: $("wgName").value.trim(),
      note: $("wgNote").value.trim(),
      endpoint: $("wgEndpoint").value.trim(),
      allowed_ips: $("wgAllowed").value.trim(),
      create_server: $("wgCreateServer").checked,
    };
    if (body.create_server) {
      body.server_name = $("wgServerName").value.trim() || body.name;
      body.server_user = $("wgServerUser").value.trim() || 'root';
      body.server_port = Number($("wgServerPort").value) || 22;
      body.server_key = $("wgServerKey").value.trim();
    }
    $("wgMsg").textContent = 'Генерация...';
    try {
      const res = await api('/api/wg/clients', {method:'POST', body: JSON.stringify(body)});
      $("wgConfigText").value = res.config || '';
      $("wgGenerated").style.display = 'block';
      $("wgMsg").textContent = `Клиент ${res.name} (${res.ip}) создан${res.server_id ? `, сервер #${res.server_id}` : ''}`;
      $("wgName").value = '';
      $("wgNote").value = '';
      await loadWG();
    } catch(e) {
      $("wgMsg").textContent = 'Ошибка: ' + (e.data?.error || e.message);
    }
  }

  function wgDownloadConfig() {
    const text = $("wgConfigText").value;
    if (!text) return;
    const name = ($("wgName").value.trim() || 'mcweb-wg') + '.conf';
    const blob = new Blob([text], {type:'text/plain'});
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = name;
    a.click();
    URL.revokeObjectURL(a.href);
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

  // ---------- Security audit (read-only) ----------
  let auditReport = null;
  let auditFilter = '';

  function openAudit() {
    const sel = $("auditServer");
    const active = state.panes[state.activePaneId];
    const activeId = active ? String(active.serverId) : '';
    sel.innerHTML = state.servers.map(s =>
      `<option value="${s.id}">${esc(s.name)}${s.type === 'agent' ? ' [агент]' : ''}</option>`).join('');
    if (activeId) sel.value = activeId;
    $("auditOverlay").classList.remove('hidden');
    $("auditStatus").textContent = '';
    loadAuditHistory();
  }
  function closeAudit() { $("auditOverlay").classList.add('hidden'); focusActiveTerm(); }

  async function runAudit() {
    const sid = Number($("auditServer").value);
    if (!sid) { alert('Выберите сервер'); return; }
    $("auditStatus").textContent = 'Сбор данных (только чтение)...';
    $("auditBody").innerHTML = '<div class="muted">Собираем отпечатки и проверки на сервере...</div>';
    try {
      const res = await api('/api/audit/run', {
        method: 'POST',
        body: JSON.stringify({server_id: sid, accept_baseline: $("auditAcceptRun").checked}),
      });
      auditReport = res;
      auditFilter = '';
      $("auditStatus").textContent = `${res.server_name}: ${res.elapsed_ms} мс · находок ${res.findings.length} · отпечатков ${Object.keys(res.sections).length}`;
      renderAudit();
      loadAuditHistory();
    } catch(e) {
      $("auditStatus").textContent = '';
      $("auditBody").innerHTML = `<div class="muted err">Ошибка: ${esc(e.data?.error || e.message)}</div>`;
    }
  }

  async function acceptAuditBaseline() {
    if (!auditReport) { alert('Сначала проведите аудит'); return; }
    const sid = Number($("auditServer").value);
    if (sid !== auditReport.server_id) { alert('Сервер в отчёте не совпадает с выбранным'); return; }
    if (!confirm('Принять текущие отпечатки как новую базу (это снимет тревоги по изменённым секциям)?')) return;
    try {
      const res = await api('/api/audit/accept', {method:'POST', body: JSON.stringify({server_id: sid, run_id: auditReport.run_id})});
      $("auditStatus").textContent = 'Отпечатки приняты: ' + res.accepted.length + ' секций';
      await runAudit();
    } catch(e) { alert('Ошибка: ' + (e.data?.error || e.message)); }
  }

  async function loadAuditHistory() {
    const sid = Number($("auditServer").value);
    if (!sid) return;
    try {
      const data = await api(`/api/audit/runs?server_id=${sid}&limit=8`);
      const box = $("auditHistory");
      if (!box) return;
      box.innerHTML = (data.runs || []).map(r => {
        const s = r.summary?.counts || {};
        const badge = (s.critical ? `<span class="sev critical">${s.critical}</span>` : '') +
                      (s.high ? `<span class="sev high">${s.high}</span>` : '') +
                      (s.medium ? `<span class="sev medium">${s.medium}</span>` : '');
        return `<button class="audit-hist-item" data-run="${r.id}">#${r.id} · ${new Date(r.ts*1000).toLocaleString()} · ${badge || '<span class="muted">чисто</span>'}</button>`;
      }).join('') || '<span class="muted">запусков пока нет</span>';
      box.querySelectorAll('[data-run]').forEach(b => b.addEventListener('click', () => openAuditReport(Number(b.dataset.run))));
    } catch(e) {}
  }

  async function openAuditReport(runId) {
    try {
      const r = await api('/api/audit/report/' + runId);
      auditReport = {
        run_id: r.id, server_id: r.server_id, server_name: r.server_name,
        findings: r.findings || [], sections: r.summary?.sections || {},
        counts: r.summary?.counts || {}, elapsed_ms: r.elapsed_ms,
        feeds: r.summary?.feeds || {},
      };
      auditFilter = '';
      $("auditStatus").textContent = `Запуск #${r.id} · ${r.server_name}`;
      renderAudit();
    } catch(e) { alert('Ошибка: ' + e.message); }
  }

  async function toggleAuditFeeds() {
    const box = $("auditFeedsBox");
    box.classList.toggle('hidden');
    if (!box.classList.contains('hidden')) await renderAuditFeeds();
  }

  async function renderAuditFeeds() {
    const box = $("auditFeedsBox");
    box.innerHTML = '<div class="muted">Загрузка состояния фидов...</div>';
    try {
      const d = await api('/api/audit/feeds');
      const names = {
        nvd: 'NVD API 2.0 (CVE/CVSS)', debian: 'Debian security tracker',
        ubuntu: 'Ubuntu USN database', osv: 'OSV API', ghsa: 'GitHub Advisories',
        epss: 'FIRST EPSS', kev: 'CISA KEV',
      };
      const fmtAge = s => s === null || s === undefined ? '—' :
        s < 3600 ? `${Math.max(1, Math.round(s/60))} мин` : s < 86400 ? `${Math.round(s/3600)} ч` : `${Math.round(s/86400)} дн`;
      box.innerHTML = `<div class="muted" style="margin-bottom:6px">Источники — официальные фиды (не поиск). Отслеживаемых пакетов: ${d.watched_packages||0}. KEV всегда вверху списка находок.</div>
        <table><thead><tr><th>Фид</th><th>Обновлён</th><th>Размер</th><th>Статус</th></tr></thead><tbody>` +
        (d.feeds || []).map(f => `<tr>
          <td>${esc(names[f.name] || f.name)}</td>
          <td class="muted">${esc(fmtAge(f.age_sec))}</td>
          <td class="muted">${f.size ? (f.size > 1000000 ? (f.size/1000000).toFixed(1)+' МБ' : Math.round(f.size/1000)+' КБ') : (f.status==='ok' ? 'кеш' : '—')}</td>
          <td class="${f.status==='ok'?'audit-feed-ok':'audit-feed-err'}" title="${esc(f.error||'')}">${esc(f.status)}${f.error ? ': '+esc(f.error.slice(0,100)) : ''}</td>
        </tr>`).join('') + '</tbody></table>';
    } catch(e) {
      box.innerHTML = `<div class="muted err">Ошибка: ${esc(e.message)}</div>`;
    }
  }

  async function refreshAuditFeeds() {
    $("auditStatus").textContent = 'Обновление фидов уязвимостей (Debian/Ubuntu/NVD/EPSS/KEV/GHSA)...';
    $("auditFeedsBox").classList.remove('hidden');
    $("auditFeedsBox").innerHTML = '<div class="muted">Загрузка и индексация фидов может занять 1–3 минуты...</div>';
    try {
      const d = await api('/api/audit/feeds/refresh', {method:'POST', body: JSON.stringify({force:true})});
      $("auditStatus").textContent = 'Фиды обновлены';
      await renderAuditFeeds();
    } catch(e) {
      $("auditStatus").textContent = 'Ошибка обновления фидов';
      await renderAuditFeeds();
    }
  }

  function renderAudit() {
    const rep = auditReport;
    if (!rep) return;
    const c = rep.counts || {};
    const sec = rep.sections || {};
    const changed = Object.values(sec).filter(x => x.status === 'changed').length;
    const news = Object.values(sec).filter(x => x.status === 'new').length;
    const sevOrder = ['all','critical','high','medium','low'];
    const findings = (rep.findings || []).filter(f => !auditFilter || f.severity === auditFilter);
    $("auditBody").innerHTML = `
      <div class="audit-summary">
        <span class="sev critical">critical ${c.critical||0}</span>
        <span class="sev high">high ${c.high||0}</span>
        <span class="sev medium">medium ${c.medium||0}</span>
        <span class="sev low">low ${c.low||0}</span>
        <span class="muted">изменённых отпечатков: ${changed} · новых: ${news}</span>
        ${rep.feeds?.distro ? `<span class="muted">фиды: ${esc(rep.feeds.distro)} · пакетов ${rep.feeds.packages||0} · deps ${rep.feeds.deps||0} · CVE ${rep.feeds.vulns||0}${rep.feeds.kev ? ` · <b>KEV ${rep.feeds.kev}</b>` : ''}</span>` : ''}
        ${rep.collect_error ? `<span class="sev medium" title="${esc(rep.collect_error)}">предупреждение сбора</span>` : ''}
      </div>
      <div class="audit-cols">
        <div class="audit-pane">
          <div class="audit-tabs">
            ${sevOrder.map(s => `<button class="btn btn-xs ${auditFilter===s?'primary':''}" data-af="${s}">${s==='all'?'Все':s}</button>`).join('')}
            <span class="muted">${findings.length} находок</span>
          </div>
          <div class="audit-findings">
            ${findings.map(f => `
              <div class="audit-finding">
                <div class="af-head"><span class="sev ${esc(f.severity)}">${esc(f.severity)}</span>
                  <b>${esc(f.title)}</b>
                  <span class="muted">${esc(f.category)}</span>
                  ${f.kev ? '<span class="af-tag kev">CISA KEV</span>' : ''}
                  ${f.cvss !== null && f.cvss !== undefined ? `<span class="af-tag">CVSS ${Number(f.cvss).toFixed(1)}</span>` : ''}
                  ${f.epss !== null && f.epss !== undefined ? `<span class="af-tag epss">EPSS ${(Number(f.epss)*100).toFixed(1)}%</span>` : ''}
                  ${f.source ? `<span class="muted">${esc(f.source)}</span>` : ''}
                  ${f.auto_fix_allowed ? '<span class="sev low">в белом списке</span>' : ''}
                </div>
                ${f.detail ? `<div class="af-detail">${esc(f.detail)}</div>` : ''}
                ${f.evidence ? `<pre class="af-evidence">${esc(f.evidence)}</pre>` : ''}
                ${f.recommendation ? `<div class="af-rec">→ ${esc(f.recommendation)}</div>` : ''}
              </div>`).join('') || '<div class="muted" style="padding:10px">Находок нет</div>'}
          </div>
        </div>
        <div class="audit-pane">
          <h3>Отпечатки секций</h3>
          <table class="table">
            <thead><tr><th>Секция</th><th>Статус</th><th>SHA-256</th><th></th></tr></thead>
            <tbody>
              ${Object.entries(sec).sort().map(([name, v]) => `
                <tr>
                  <td>${esc(name)}</td>
                  <td><span class="audit-st ${esc(v.status)}">${v.status==='unchanged'?'без изм.':v.status==='changed'?'ИЗМЕНИЛСЯ':v.status==='volatile'?'журнал':'новый'}</span></td>
                  <td class="muted mono">${esc((v.fingerprint||'').slice(0,12))}</td>
                  <td>${v.diff ? `<button class="btn btn-xs" data-diff="${esc(name)}">diff</button>` : ''}</td>
                </tr>`).join('')}
            </tbody>
          </table>
          <pre class="pre audit-diff hidden" id="auditDiff"></pre>
          <h3>История запусков</h3>
          <div id="auditHistory" class="audit-history"></div>
        </div>
      </div>`;
    $("auditBody").querySelectorAll('[data-af]').forEach(b => b.addEventListener('click', () => {
      auditFilter = b.dataset.af === 'all' ? '' : b.dataset.af;
      renderAudit();
    }));
    $("auditBody").querySelectorAll('[data-diff]').forEach(b => b.addEventListener('click', () => {
      const pre = $("auditDiff");
      pre.textContent = sec[b.dataset.diff]?.diff || '(нет diff)';
      pre.classList.remove('hidden');
    }));
    loadAuditHistory();
  }

  // ---------- Whitelist-gated remediation ----------
  let remPlan = null;
  let remMode = 'auto_whitelist';

  function remSelectedMode() {
    const el = document.querySelector('input[name="remMode"]:checked');
    return el ? el.value : 'auto_whitelist';
  }

  async function openRemediation() {
    $("remediationOverlay").classList.remove('hidden');
    $("remStatus").textContent = '';
    await loadRemPlan();
  }

  async function loadRemPlan() {
    const sid = Number($("auditServer")?.value || 0);
    if (!sid) { $("remBody").innerHTML = '<div class="muted">Выберите сервер в аудите.</div>'; return; }
    $("remBody").innerHTML = '<div class="muted">Расчёт плана исправления...</div>';
    try {
      const d = await api('/api/remediation/plan', {method:'POST', body: JSON.stringify({server_id: sid})});
      remPlan = d.plan;
      remMode = remSelectedMode();
      $("remServer").textContent = `${d.plan.server_name} · аудит #${d.run_id} · ${esc(d.plan.meta?.distro||'')}`;
      renderRemPlan();
    } catch(e) {
      remPlan = null;
      $("remBody").innerHTML = `<div class="muted err">${esc(e.message)}</div>`;
    }
  }

  function remPkgRows(items, kind) {
    const list = Object.entries(items || {});
    if (!list.length) return `<div class="muted">${kind==='auto' ? 'Нет пакетов из белого списка с доступным исправлением.' : 'Нет пакетов вне белого списка.'}</div>`;
    return `<table class="table"><thead><tr><th>Пакет</th><th>Установлен</th><th>Исправление</th><th>Причина ограничения</th></tr></thead><tbody>` +
      list.map(([p, v]) => `<tr>
        <td><b>${esc(p)}</b></td>
        <td class="mono muted">${esc(v.installed)}</td>
        <td class="mono">${esc(v.fixed)}</td>
        <td class="muted">${v.protected ? 'защищённый сервис — только вручную' : v.whitelisted ? 'белый список' : 'вне белого списка'}</td>
      </tr>`).join('') + '</tbody></table>';
  }

  function renderRemPlan() {
    const p = remPlan;
    if (!p) return;
    const isAuto = remMode === 'auto_whitelist';
    const cmd = isAuto ? p.auto_command : p.manual_command;
    const hash = isAuto ? p.auto_hash : p.manual_hash;
    const items = isAuto ? p.auto : p.manual;
    const count = Object.keys(items || {}).length;
    $("remBody").innerHTML = `
      <div class="rem-box">
        <h3>Авто по белому списку (${Object.keys(p.auto||{}).length} пакет(ов))</h3>
        ${remPkgRows(p.auto, 'auto')}
      </div>
      <div class="rem-box">
        <h3>Требует ручного подтверждения (${Object.keys(p.manual||{}).length} пакет(ов))</h3>
        ${remPkgRows(p.manual, 'manual')}
      </div>
      <div class="rem-box">
        <h3>Команда для режима «${isAuto ? 'Авто по белому списку' : 'Ручное подтверждение'}»</h3>
        ${cmd ? `<div class="rem-code">${esc(cmd)}</div>` : '<div class="muted">Нет изменений для применения.</div>'}
        ${!isAuto && cmd ? `<label class="rem-warn"><input type="checkbox" id="remConfirm" /> Я подтверждаю выполнение именно этой команды (hash ${esc(hash)})</label>` : ''}
        ${isAuto ? '<div class="rem-ok">Перед применением: проверка root/apt/dpkg-лок/диск + <code>apt-get -s</code>, сохранение версий и команды отката. При ошибке — автоматический откат.</div>' : ''}
        <div class="row" style="margin-top:10px">
          <button class="btn primary" id="remApply" ${!cmd || count===0 ? 'disabled' : ''}>Применить (${count})</button>
          ${!isAuto && cmd ? '<button class="btn" id="remTelegram">Запросить в Telegram</button>' : ''}
          <span class="muted" id="remResult"></span>
        </div>
      </div>`;
    const btn = $("remApply");
    if (btn) btn.addEventListener('click', applyRemediation);
    const tgBtn = $("remTelegram");
    if (tgBtn) tgBtn.addEventListener('click', requestTelegramApproval);
  }

  async function requestTelegramApproval() {
    const sid = Number($("auditServer")?.value || 0);
    $("remResult").textContent = 'Создаём одноразовый запрос в Telegram...';
    try {
      const d = await api('/api/remediation/request-approval', {
        method:'POST', body: JSON.stringify({server_id: sid, mode: 'manual'})
      });
      $("remResult").innerHTML = `<span class="rem-ok">Отправлено в Telegram (chat_id ${esc(d.chat_id)}, действует 15 мин, одноразовый nonce ${esc((d.nonce||'').slice(0,8))}…)</span>`;
    } catch(e) {
      $("remResult").innerHTML = `<span class="rem-warn">${esc(e.message)}</span>`;
    }
  }

  async function renderRemTgStatus() {
    const box = $("remTgStatusBox");
    box.classList.toggle('hidden');
    if (box.classList.contains('hidden')) return;
    const d = await api('/api/telegram/status');
    const bindings = d.bindings || [];
    box.innerHTML = `<div class="muted" style="margin-bottom:6px">Привязка сертификата бота → chat_id · одноразовые nonce подтверждений</div>
      <div class="rem-code">${bindings.length ? bindings.map(b => `${esc(b.cert_key)} → chat_id ${esc(b.chat_id)} (${esc(b.label||'без подписи')})`).join('<br>') : 'Привязок пока нет: bind через /api/telegram/bind'}</div>
      <div class="muted" style="margin-top:6px">Очередь: ${Object.entries(d.counts||{}).map(([k,v])=>`${esc(k)}=${v}`).join(', ')||'пусто'}</div>`;
  }

  async function applyRemediation() {
    const sid = Number($("auditServer")?.value || 0);
    const isAuto = remMode === 'auto_whitelist';
    const confirm = !isAuto && !!$("remConfirm")?.checked;
    if (!isAuto && !confirm) { alert('Подтвердите выполнение команды флажком'); return; }
    $("remApply").disabled = true;
    $("remResult").textContent = 'Preflight → применение → проверка версий...';
    try {
      const d = await api('/api/remediation/apply', {
        method:'POST',
        body: JSON.stringify({
          server_id: sid, mode: remMode, confirm,
          command_hash: isAuto ? (remPlan?.auto_hash||'') : (remPlan?.manual_hash||''),
        })
      });
      const tag = d.status === 'applied' ? '<span class="rem-ok">Готово: пакеты обновлены</span>' :
                  d.status === 'rolled_back' ? '<span class="rem-warn">Ошибка, выполнен откат</span>' :
                  `<span class="rem-warn">${esc(d.status)}: ${esc(d.error||'')}</span>`;
      $("remResult").innerHTML = tag;
      $("remBody").insertAdjacentHTML('beforeend', `
        <div class="rem-box">
          <h3>Результат #${d.job_id||'?'} (${esc(d.status)})</h3>
          <div class="muted">Команда: <span class="mono">${esc(d.apply_command||'—')}</span></div>
          <div class="muted">Откат: <span class="mono">${esc(d.rollback_command||'—')}</span></div>
          <pre class="rem-code" style="max-height:260px;overflow:auto">${esc(d.output||d.error||'')}</pre>
        </div>`);
      await loadRemPlan();
      $("remBody").insertAdjacentHTML('beforeend', `<div class="rem-box">${tag}</div>`);
    } catch(e) {
      $("remResult").innerHTML = `<span class="rem-warn">${esc(e.message)}</span>`;
    }
  }

  async function renderRemWhitelist() {
    const box = $("remWhitelistBox");
    box.classList.toggle('hidden');
    if (box.classList.contains('hidden')) return;
    const d = await api('/api/remediation/whitelist');
    const wl = d.whitelist || [];
    box.innerHTML = `<div class="muted" style="margin-bottom:6px">Только эти пакеты допускаются в режиме «Авто по белому списку». Защищённые сервисы (${esc((d.protected||[]).slice(0,5).join(', '))}…) всегда требуют ручного подтверждения.</div>
      <div class="rem-pills">${wl.map(x => `<span class="rem-pill">${esc(x.pkg)} <button data-rem-rm="${esc(x.pkg)}" title="Убрать">✕</button></span>`).join('') || '<span class="muted">Список пуст</span>'}</div>
      <div class="row" style="margin-top:8px">
        <input class="input" id="remPkgInput" placeholder="имя пакета, напр. libxml2" style="max-width:260px" />
        <button class="btn btn-xs primary" id="remPkgAdd">Добавить</button>
      </div>`;
    $("remPkgAdd").addEventListener('click', async () => {
      const pkg = $("remPkgInput").value.trim();
      if (!pkg) return;
      try {
        await api('/api/remediation/whitelist', {method:'POST', body: JSON.stringify({pkg, add:true})});
        await renderRemWhitelist();
        await loadRemPlan();
      } catch(e) { alert(e.message); }
    });
    box.querySelectorAll('[data-rem-rm]').forEach(b => b.addEventListener('click', async () => {
      try {
        await api('/api/remediation/whitelist', {method:'DELETE', body: JSON.stringify({pkg:b.dataset.remRm, add:false})});
        await renderRemWhitelist();
        await loadRemPlan();
      } catch(e) { alert(e.message); }
    }));
  }

  async function renderRemJobs() {
    const box = $("remJobsBox");
    box.classList.toggle('hidden');
    if (box.classList.contains('hidden')) return;
    const sid = Number($("auditServer")?.value || 0);
    const d = await api('/api/remediation/jobs?server_id=' + sid);
    box.innerHTML = '<div class="muted" style="margin-bottom:6px">Последние операции исправления</div>' +
      ((d.jobs||[]).map(j => `<div class="rem-code" style="margin:4px 0">#${j.id} ${new Date(j.ts*1000).toLocaleString()} · ${esc(j.mode)} · <b>${esc(j.status)}</b> · ${esc(Object.keys(j.packages||{}).join(', '))}</div>`).join('') || '<div class="muted">Операций пока нет</div>');
  }

  // ---------- Certificate-bound session, idle lock, tmux sessions ----------
  let lastActiveSignal = 0;
  let lastLayoutJson = '';

  function noteActivity() {
    state.lastActivity = Date.now();
    const now = state.lastActivity;
    if (now - lastActiveSignal > 5000) {
      lastActiveSignal = now;
      Object.values(state.panes).forEach(p => {
        if (p.connected && p.ws && p.ws.readyState === WebSocket.OPEN) {
          try { p.ws.send(JSON.stringify({type:'active'})); } catch(e) {}
        }
      });
    }
  }

  function layoutSnapshot() {
    return {
      screens: state.screens.map((sc, si) => ({
        id: sc.id,
        panes: sc.panes.map((pid, pi) => {
          const p = state.panes[pid] || {};
          return {
            id: pid,
            slot: p.slot || `s${si}p${pi}`,
            serverId: p.serverId || null,
            fmOpen: !!(p.fm && p.fm.open),
            fmPath: (p.fm && p.fm.path) || '',
          };
        }),
      })),
      screenIndex: state.screenIndex,
      activePaneId: state.activePaneId,
      sourcePaneId: state.sourcePaneId,
      destPaneId: state.destPaneId,
    };
  }

  function scheduleSessionSave() {
    if (state.sessionSaveTimer) clearTimeout(state.sessionSaveTimer);
    state.sessionSaveTimer = setTimeout(async () => {
      state.sessionSaveTimer = null;
      try {
        await api('/api/session', {
          method: 'PUT',
          body: JSON.stringify({
            profile: state.profile,
            idle_timeout: state.idleTimeout,
            layout: layoutSnapshot(),
          }),
        });
      } catch(e) { /* non-fatal */ }
    }, 1200);
  }

  function restoreLayout(layout) {
    if (!layout || !Array.isArray(layout.screens) || !layout.screens.length) return false;
    try {
      state.screens = [];
      state.panes = {};
      state.activePaneId = null;
      state.sourcePaneId = null;
      state.destPaneId = null;
      const validIds = new Set(state.servers.map(s => String(s.id)));
      layout.screens.forEach((sc, si) => {
        const screen = { id: String(sc.id || ('sc' + si)), panes: [] };
        state.screens.push(screen);
        (sc.panes || []).forEach((p, pi) => {
          const pid = String(p.id || uid());
          if (state.panes[pid]) return;
          const slot = String(p.slot || `s${si}p${pi}`);
          const serverId = validIds.has(String(p.serverId)) ? Number(p.serverId) : (state.servers[0]?.id || null);
          state.panes[pid] = {
            id: pid, screenId: screen.id, slot, serverId,
            term: null, fit: null, ws: null, connected: false,
            bufferLine: '', lastCwd: '~',
            fm: { open:false, path:p.fmPath || '', parent:null, entries:[], selected:{}, cursor:0, loading:false, err:'' },
          };
          screen.panes.push(pid);
        });
      });
      if (!state.screens.some(sc => sc.panes.length)) return false;
      const idx = Number(layout.screenIndex);
      state.screenIndex = (idx >= 0 && idx < state.screens.length) ? idx : 0;
      const act = layout.activePaneId && state.panes[String(layout.activePaneId)] ? String(layout.activePaneId) : state.screens[state.screenIndex].panes[0];
      state.activePaneId = act;
      state.sourcePaneId = layout.sourcePaneId && state.panes[String(layout.sourcePaneId)] ? String(layout.sourcePaneId) : null;
      state.destPaneId = layout.destPaneId && state.panes[String(layout.destPaneId)] ? String(layout.destPaneId) : null;
      renderScreens();
      showScreen(state.screenIndex);
      setActivePane(act);
      // restore FM views
      Object.values(state.panes).forEach(p => {
        if (p.fm.open && p.serverId) {
          const wrap = document.getElementById(`term-${p.id}`);
          const fmWrap = document.getElementById(`fm-${p.id}`);
          const badge = document.getElementById(`badge-fm-${p.id}`);
          const btn = document.querySelector(`#pane-${p.id} .btn-fm`);
          if (wrap) wrap.classList.add('hidden');
          if (fmWrap) fmWrap.classList.remove('hidden');
          if (badge) badge.classList.remove('hidden');
          if (btn) btn.classList.add('primary');
          loadFM(p.id, p.fm.path);
        }
      });
      return true;
    } catch(e) {
      console.error('restoreLayout failed', e);
      return false;
    }
  }

  async function loadSession() {
    try {
      const s = await api(`/api/session?profile=${encodeURIComponent(state.profile)}`);
      state.certKey = s.cert_key || 'local';
      state.idleTimeout = Number(s.idle_timeout) || 600;
      const sel = $("idleTimeout");
      if (sel && !Array.from(sel.options).some(o => Number(o.value) === state.idleTimeout)) {
        const opt = document.createElement('option');
        opt.value = String(state.idleTimeout);
        opt.textContent = `тишина ${Math.round(state.idleTimeout/60)} мин`;
        sel.appendChild(opt);
      }
      if (sel) sel.value = String(state.idleTimeout);
      if (restoreLayout(s.layout)) return;
    } catch(e) { /* fall back to default layout */ }
    makeScreen(2);
    const screen = state.screens[0];
    if (screen && screen.panes[1] && state.servers[1]) {
      state.panes[screen.panes[1]].serverId = state.servers[1].id;
      renderScreens();
    }
    scheduleSessionSave();
  }

  function lockIdle(reason, timeout) {
    if (state.idleLocked) return;
    state.idleLocked = true;
    Object.values(state.panes).forEach(p => {
      try { p.ws?.close(); } catch(e) {}
      p.connected = false;
      try { p.term?.reset(); } catch(e) {}
      try { p.term?.clear(); } catch(e) {}
    });
    ["paletteOverlay","serversOverlay","enrollOverlay","certsOverlay","wgOverlay","copyOverlay","sideOverlay","auditOverlay","sessionsOverlay"].forEach(id => {
      const el = $(id); if (el) el.classList.add('hidden');
    });
    if (document.activeElement?.blur) document.activeElement.blur();
    const mins = Math.round((timeout || state.idleTimeout) / 60);
    $("idleReason").textContent = reason === 'server'
      ? `Сервер закрыл вкладку после ${mins} мин бездействия. Процессы и наблюдение продолжают работать в tmux.`
      : `Бездействие превысило ${mins} мин. Терминалы очищены, но процессы и наблюдение продолжают работать в tmux на серверах.`;
    $("idleOverlay").classList.remove('hidden');
  }

  function unlockIdle() {
    state.idleLocked = false;
    noteActivity();
    $("idleOverlay").classList.add('hidden');
    renderScreens();
    Object.keys(state.panes).forEach(pid => connectPane(pid));
    focusActiveTerm();
  }

  function idleTick() {
    if (state.idleLocked) return;
    const snap = JSON.stringify(layoutSnapshot());
    if (lastLayoutJson && snap !== lastLayoutJson) scheduleSessionSave();
    lastLayoutJson = snap;
    if (Date.now() - state.lastActivity > state.idleTimeout * 1000) {
      lockIdle('client');
    }
  }

  async function openSessions() {
    $("sessionsOverlay").classList.remove('hidden');
    await renderSessionsList();
  }
  function closeSessions() { $("sessionsOverlay").classList.add('hidden'); focusActiveTerm(); }

  async function renderSessionsList() {
    const box = $("sessionsBody");
    box.innerHTML = '<div class="muted">Загрузка...</div>';
    const servers = state.servers.filter(s => s.type !== 'agent');
    const results = await Promise.all(servers.map(async s => {
      try {
        const d = await api(`/api/tmux?server_id=${encodeURIComponent(s.id)}`);
        return (d.sessions || []).map(x => ({...x, serverName: s.name}));
      } catch(e) { return []; }
    }));
    const all = results.flat().sort((a,b) => (b.last_attached||0) - (a.last_attached||0));
    if (!all.length) { box.innerHTML = '<div class="muted">Живых сессий пока нет — они появятся при первом подключении к серверу.</div>'; return; }
    const fmt = ts => ts ? new Date(ts*1000).toLocaleString() : '—';
    box.innerHTML = `<table class="table"><thead><tr><th>Сервер</th><th>Слот</th><th>Создана</th><th>Последний вход</th><th></th></tr></thead><tbody>` +
      all.map(x => `<tr>
        <td>${esc(x.serverName)}</td><td class="mono">${esc(x.slot)}</td>
        <td class="muted">${esc(fmt(x.created))}</td><td class="muted">${esc(fmt(x.last_attached))}</td>
        <td><button class="btn btn-xs" data-tmux-open="${x.server_id}|${esc(x.slot)}">Открыть</button>
            <button class="btn btn-xs" data-tmux-kill="${x.server_id}|${esc(x.name)}">Убить</button></td>
      </tr>`).join('') + '</tbody></table>';
    box.querySelectorAll('[data-tmux-kill]').forEach(b => b.addEventListener('click', async () => {
      const [sid, name] = b.dataset.tmuxKill.split('|');
      if (!confirm('Убить tmux-сессию ' + name + '? Процессы внутри будут завершены.')) return;
      try { await api('/api/tmux/kill', {method:'POST', body: JSON.stringify({server_id: Number(sid), name})}); }
      catch(e) { alert('Ошибка: ' + e.message); }
      renderSessionsList();
    }));
    box.querySelectorAll('[data-tmux-open]').forEach(b => b.addEventListener('click', () => {
      const [sid, slot] = b.dataset.tmuxOpen.split('|');
      const pid = state.activePaneId;
      if (!pid || !state.panes[pid]) return;
      state.panes[pid].serverId = Number(sid);
      state.panes[pid].slot = slot;
      closeSessions();
      renderScreens();
      scheduleSessionSave();
      connectPane(pid);
    }));
  }

  function focusActiveTerm() {
    const pane = state.panes[state.activePaneId];
    if (pane?.term) try { pane.term.focus(); } catch(e) {}
  }

  function initCopyTrayDrag() {
    const tray = $("copyTray");
    const handles = [$("copyTrayDrag"), $("copyTrayGrip")];
    let drag = null;
    function pos(left, top) {
      const r = tray.getBoundingClientRect();
      const maxL = Math.max(0, window.innerWidth - r.width - 4);
      const maxT = Math.max(0, window.innerHeight - r.height - 4);
      left = Math.min(maxL, Math.max(4, left));
      top = Math.min(maxT, Math.max(4, top));
      tray.style.left = left + 'px';
      tray.style.top = top + 'px';
      tray.style.right = 'auto';
      tray.style.bottom = 'auto';
      localStorage.setItem('mcweb.copyTrayPos', JSON.stringify({left, top}));
    }
    try {
      const saved = JSON.parse(localStorage.getItem('mcweb.copyTrayPos') || 'null');
      if (saved && typeof saved.left === 'number') {
        tray.style.left = saved.left + 'px'; tray.style.top = saved.top + 'px';
        tray.style.right = 'auto'; tray.style.bottom = 'auto';
      }
    } catch(e) {}
    handles.forEach(h => h.addEventListener('pointerdown', (e) => {
      if (e.target.closest('button')) return;
      const r = tray.getBoundingClientRect();
      drag = {dx: e.clientX - r.left, dy: e.clientY - r.top};
      tray.classList.add('dragging');
      h.setPointerCapture(e.pointerId);
      e.preventDefault();
    }));
    window.addEventListener('pointermove', (e) => {
      if (!drag) return;
      pos(e.clientX - drag.dx, e.clientY - drag.dy);
    });
    window.addEventListener('pointerup', () => { drag = null; tray.classList.remove('dragging'); });
    window.addEventListener('resize', () => {
      const r = tray.getBoundingClientRect();
      if (r.width) pos(r.left, r.top);
    });
  }

  function bindUI() {
    initCopyTrayDrag();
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
      else if (e.key === 'Enter') { e.preventDefault(); runPaletteSelection(true); }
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

    $("btnAudit").addEventListener('click', openAudit);
    $("auditClose").addEventListener('click', closeAudit);
    $("auditRun").addEventListener('click', runAudit);
    $("auditFeeds").addEventListener('click', toggleAuditFeeds);
    $("auditFeedsRefresh").addEventListener('click', refreshAuditFeeds);
    $("auditRemediate").addEventListener('click', openRemediation);
    $("remClose").addEventListener('click', () => $("remediationOverlay").classList.add('hidden'));
    $("remPlan").addEventListener('click', loadRemPlan);
    $("remWhitelistBtn").addEventListener('click', renderRemWhitelist);
    $("remJobsBtn").addEventListener('click', renderRemJobs);
    $("remTgStatusBtn").addEventListener('click', renderRemTgStatus);
    document.querySelectorAll('input[name="remMode"]').forEach(el =>
      el.addEventListener('change', () => { remMode = el.value; renderRemPlan(); }));
    $("auditAccept").addEventListener('click', acceptAuditBaseline);
    $("auditServer").addEventListener('change', () => { auditReport = null; $("auditBody").innerHTML = 'Выберите сервер и нажмите «Провести аудит».'; loadAuditHistory(); });

    $("btnSessions").addEventListener('click', openSessions);
    $("sessionsClose").addEventListener('click', closeSessions);
    $("sessionsRefresh").addEventListener('click', renderSessionsList);
    $("idleReconnect").addEventListener('click', unlockIdle);
    $("idleTimeout").addEventListener('change', (e) => {
      state.idleTimeout = Number(e.target.value) || 600;
      noteActivity();
      scheduleSessionSave();
    });
    ['keydown','mousedown','wheel','touchstart'].forEach(ev =>
      document.addEventListener(ev, noteActivity, {passive:true, capture:true}));

    $("btnEnroll").addEventListener('click', openEnroll);
    $("enrollClose").addEventListener('click', closeEnroll);
    $("enrollRefresh").addEventListener('click', () => loadEnrollList());
    $("enrollCreate").addEventListener('click', createEnrollCode);
    $("enrollCodeCopy").addEventListener('click', async () => { try{ await navigator.clipboard.writeText($("enrollCode").textContent); $("enrollMsg").textContent='Код скопирован'; } catch(e){ $("enrollMsg").textContent='Выделите код вручную'; } });
    $("enrollPasswordCopy").addEventListener('click', async () => { try{ await navigator.clipboard.writeText($("enrollPassword").value); $("enrollMsg").textContent='Пароль скопирован'; } catch(e){ $("enrollPassword").select(); document.execCommand('copy'); $("enrollMsg").textContent='Пароль скопирован'; } });
    $("enrollPasswordHide").addEventListener('click', () => { $("enrollPasswordBox").style.display='none'; $("enrollPassword").value=''; });
    $("btnCerts").addEventListener('click', openCerts);
    $("certsClose").addEventListener('click', closeCerts);
    $("certsRefresh").addEventListener('click', loadCerts);
    $("certIssue").addEventListener('click', issueCert);
    $("certKind").addEventListener('change', () => certTtlLabel($("certKind").value));
    $("certIssuedHide").addEventListener('click', () => { $("certIssued").style.display='none'; $("certIssuedPass").value=''; });
    $("certIssuedCopy").addEventListener('click', async () => { try{ await navigator.clipboard.writeText($("certIssuedPass").value); $("certMsg").textContent='Пароль скопирован'; } catch(e){ $("certIssuedPass").select(); document.execCommand('copy'); $("certMsg").textContent='Пароль скопирован'; } });
    $("btnWG").addEventListener('click', openWG);
    $("wgClose").addEventListener('click', closeWG);
    $("wgRefresh").addEventListener('click', loadWG);
    $("wgAdd").addEventListener('click', wgAddClient);
    ['wgDefEndpoint','wgDefAllowed','wgDefPub'].forEach(id => $(id).addEventListener('input', () => { wgSettingsTouched = true; }));
    $("wgSaveSettings").addEventListener('click', async () => {
      $("wgMsg").textContent = 'Сохранение...';
      try {
        await api('/api/wg/settings', {method:'PUT', body: JSON.stringify({
          endpoint: $("wgDefEndpoint").value.trim(),
          client_allowed_ips: $("wgDefAllowed").value.trim(),
          server_public_key: $("wgDefPub").value.trim(),
        })});
        $("wgMsg").textContent = 'Настройки сохранены';
        wgSettingsTouched = false;
        await loadWG();
      } catch(e) { $("wgMsg").textContent = 'Ошибка: ' + (e.data?.error || e.message); }
    });
    $("wgDownload").addEventListener('click', wgDownloadConfig);
    $("wgDone").addEventListener('click', () => { $("wgConfigText").value=''; $("wgGenerated").style.display='none'; });
    $("wgCopy").addEventListener('click', async () => {
      try { await navigator.clipboard.writeText($("wgConfigText").value); $("wgMsg").textContent = 'Скопировано'; }
      catch(e) { $("wgConfigText").select(); document.execCommand('copy'); $("wgMsg").textContent = 'Скопировано'; }
    });
    $("wgCreateServer").addEventListener('change', (e) => {
      $("wgServerFields").style.display = e.target.checked ? '' : 'none';
    });
    $("copyJobsClear").addEventListener('click', async () => {
      if (!confirm('Удалить старые завершённые записи из истории (оставить последние 20)?')) return;
      try { const r = await api('/api/copy/jobs/clear?keep=20', {method:'POST'}); $("copyMsg").textContent = 'Удалено: ' + r.removed; loadCopyJobs(); }
      catch(e) { $("copyMsg").textContent = 'Ошибка: ' + (e.data?.error || e.message); }
    });
    $("copyClose").addEventListener('click', closeCopy);
    $("copyRun").addEventListener('click', runCopy);
    $("copySwap").addEventListener('click', swapCopy);
    $("copyJobsRefresh").addEventListener('click', loadCopyJobs);
    $("copyTrayOpen").addEventListener('click', () => { openCopy(); if (lastTrayJobId) watchCopyJob(lastTrayJobId); });
    $("copyTrayRetry").addEventListener('click', async () => {
      if (!lastTrayJobId) return;
      try { trayDismissed = false; await api('/api/copy/' + encodeURIComponent(lastTrayJobId) + '/retry', {method:'POST'}); loadCopyJobs(); }
      catch(e) { /* ignore */ }
    });
    $("copyTrayClose").addEventListener('click', () => { trayDismissed = true; $("copyTray").classList.add('hidden'); });
    $("copyRetry").addEventListener('click', async () => {
      if (!activeCopyJobId) return;
      try { await api('/api/copy/' + encodeURIComponent(activeCopyJobId) + '/retry', {method:'POST'}); watchCopyJob(activeCopyJobId); loadCopyJobs(); }
      catch(e) { $("copyMsg").textContent = 'Ошибка: ' + (e.data?.error || e.message); }
    });
    $("copyCancel").addEventListener('click', async () => {
      if (!activeCopyJobId) return;
      try { await api('/api/copy/' + encodeURIComponent(activeCopyJobId) + '/cancel', {method:'POST'}); loadCopyJobs(); }
      catch(e) { $("copyMsg").textContent = 'Ошибка: ' + (e.data?.error || e.message); }
    });

    // close overlays on background click
    ["paletteOverlay","serversOverlay","copyOverlay","sideOverlay","auditOverlay","sessionsOverlay"].forEach(id => {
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
      // Alt+X - toggle file manager
      if (e.altKey && (e.key === 'x' || e.key === 'X' || e.key === 'ч' || e.key === 'Ч')) {
        e.preventDefault(); e.stopPropagation();
        if (state.activePaneId) toggleFM(state.activePaneId);
        return;
      }
      // Escape closes side/copy/servers when open
      if (e.key === 'Escape') {
        if (!$("enrollOverlay").classList.contains('hidden')) { closeEnroll(); e.preventDefault(); }
        else if (!$("certsOverlay").classList.contains('hidden')) { closeCerts(); e.preventDefault(); }
        else if (!$("wgOverlay").classList.contains('hidden')) { closeWG(); e.preventDefault(); }
        else if (!$("copyOverlay").classList.contains('hidden')) { closeCopy(); e.preventDefault(); }
        else if (!$("sideOverlay").classList.contains('hidden')) { closeSide(); e.preventDefault(); }
        else if (!$("serversOverlay").classList.contains('hidden')) { closeServers(); e.preventDefault(); }
        else if (!$("auditOverlay").classList.contains('hidden')) { closeAudit(); e.preventDefault(); }
        else if (!$("sessionsOverlay").classList.contains('hidden')) { closeSessions(); e.preventDefault(); }
      }
    }, true);
  }

  async function init() {
    try {
      bindUI();
      await loadServers();
      await loadSession();
      setInterval(idleTick, 3000);
      setInterval(loadCopyJobs, 3000);
      loadCopyJobs();
    } catch (e) {
      console.error('mc-web init failed', e);
      const ctx = $("activeContext");
      if (ctx) ctx.textContent = 'Ошибка инициализации: ' + (e && e.message || e);
      try { makeScreen(1); } catch(_) {}
    }
  }

  window.addEventListener('load', init);
})();
