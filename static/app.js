(() => {
  'use strict';

  const SVG_NS = 'http://www.w3.org/2000/svg';
  const csrfMeta = document.querySelector('meta[name="csrf-token"]');
  const CSRF_TOKEN = csrfMeta ? csrfMeta.getAttribute('content') || '' : '';
  const PAGE = document.body.getAttribute('data-page') || '';
  const IS_AUTHED = document.body.classList.contains('has-shell');

  let cachedSnapshot = null;

  // --------------------------------------------------------------------------
  // Theme persistence (Obsidian dark default, optional Daylight light)
  // --------------------------------------------------------------------------
  const THEME_KEY = 'portlink_theme';

  function applyTheme(theme) {
    if (theme === 'light') {
      document.documentElement.setAttribute('data-theme', 'light');
    } else {
      document.documentElement.removeAttribute('data-theme');
    }
    const btn = document.getElementById('theme-toggle');
    if (btn) {
      const label = theme === 'light' ? 'Switch to dark theme' : 'Switch to light theme';
      btn.setAttribute('aria-label', label);
      btn.setAttribute('title', label);
    }
  }

  function toggleTheme() {
    const next = document.documentElement.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
    applyTheme(next);
    try {
      localStorage.setItem(THEME_KEY, next);
    } catch {}
    showToast(next === 'light' ? 'Daylight theme active' : 'Obsidian dark theme active', 'ok');
  }

  try {
    const saved = localStorage.getItem(THEME_KEY);
    if (saved === 'light' || saved === 'dark') {
      applyTheme(saved);
    }
  } catch {}

  const themeBtn = document.getElementById('theme-toggle');
  if (themeBtn) {
    themeBtn.addEventListener('click', toggleTheme);
  }

  // --------------------------------------------------------------------------
  // Mobile Sidebar Drawer
  // --------------------------------------------------------------------------
  const openSideBtn = document.getElementById('sidebar-open');
  const closeSideBtn = document.getElementById('sidebar-close');
  const sideBackdrop = document.getElementById('sidebar-backdrop');

  function setSidebarOpen(open) {
    document.body.classList.toggle('sidebar-open', open);
  }

  if (openSideBtn) openSideBtn.addEventListener('click', () => setSidebarOpen(true));
  if (closeSideBtn) closeSideBtn.addEventListener('click', () => setSidebarOpen(false));
  if (sideBackdrop) sideBackdrop.addEventListener('click', () => setSidebarOpen(false));

  // --------------------------------------------------------------------------
  // Safe DOM & Formatting Helpers (Strict CSP: zero inline styles, zero raw HTML)
  // --------------------------------------------------------------------------
  function el(tag, attrs = {}, children = []) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (v === null || v === undefined || v === false) continue;
      if (k === 'className') {
        node.className = v;
      } else if (k === 'text') {
        node.textContent = String(v);
      } else if (k.startsWith('data-') || k.startsWith('aria-') || k === 'role' || k === 'title' || k === 'type' || k === 'href') {
        node.setAttribute(k, String(v));
      } else {
        node[k] = v;
      }
    }
    for (const child of children) {
      if (child === null || child === undefined) continue;
      if (typeof child === 'string' || typeof child === 'number') {
        node.appendChild(document.createTextNode(String(child)));
      } else {
        node.appendChild(child);
      }
    }
    return node;
  }

  function svgEl(tag, attrs = {}, children = []) {
    const node = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (v !== null && v !== undefined) {
        node.setAttribute(k, String(v));
      }
    }
    for (const child of children) {
      if (typeof child === 'string' || typeof child === 'number') {
        node.appendChild(document.createTextNode(String(child)));
      } else if (child) {
        node.appendChild(child);
      }
    }
    return node;
  }

  function fmtBytes(b) {
    const n = Number(b) || 0;
    if (n < 1024) return `${n} B`;
    if (n < 1048576) return `${(n / 1024).toFixed(1)} KiB`;
    if (n < 1073741824) return `${(n / 1048576).toFixed(2)} MiB`;
    if (n < 1099511627776) return `${(n / 1073741824).toFixed(2)} GiB`;
    return `${(n / 1099511627776).toFixed(2)} TiB`;
  }

  function fmtRate(bps) {
    return `${fmtBytes(Math.max(0, Math.round(bps)))}/s`;
  }

  function fmtDuration(secs) {
    const s = Math.max(0, Math.floor(Number(secs) || 0));
    const d = Math.floor(s / 86400);
    const h = Math.floor((s % 86400) / 3600);
    const m = Math.floor((s % 3600) / 60);
    const r = s % 60;
    if (d > 0) return `${d}d ${h}h`;
    if (h > 0) return `${h}h ${m}m`;
    if (m > 0) return `${m}m ${r}s`;
    return `${r}s`;
  }

  function parseList(raw) {
    return String(raw || '')
      .split(/[\s,]+/)
      .map((v) => v.trim())
      .filter(Boolean);
  }

  function isLoopbackBind(bindAddr) {
    return bindAddr === '::1' || /^127(?:\.\d{1,3}){3}$/.test(bindAddr);
  }

  function truncate(str, max) {
    const s = String(str || '');
    return s.length > max ? `${s.slice(0, max - 1)}…` : s;
  }

  function downloadTextFile(filename, content, mime = 'text/plain;charset=utf-8') {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  // --------------------------------------------------------------------------
  // API Helper
  // --------------------------------------------------------------------------
  async function api(url, method = 'GET', body = null) {
    const opts = {
      method,
      headers: { 'Content-Type': 'application/json' },
    };
    if (CSRF_TOKEN) {
      opts.headers['X-CSRF-Token'] = CSRF_TOKEN;
    }
    if (body !== null) {
      opts.body = JSON.stringify(body);
    }
    const res = await fetch(url, opts);
    if (res.status === 401 && IS_AUTHED && url !== '/api/v1/auth/password') {
      location.href = '/login';
      throw new Error('Session expired');
    }
    const text = await res.text();
    let data = {};
    try {
      data = text ? JSON.parse(text) : {};
    } catch {}
    if (!res.ok) {
      throw new Error(data.error || text || `HTTP ${res.status}`);
    }
    return data;
  }

  // --------------------------------------------------------------------------
  // Toasts & Confirmation Dialog
  // --------------------------------------------------------------------------
  function showToast(message, variant = 'ok') {
    const stack = document.getElementById('toast-stack');
    if (!stack) return;
    const toast = el('div', { className: `toast toast-${variant}`, text: message });
    stack.appendChild(toast);
    window.setTimeout(() => toast.remove(), 3500);
  }

  function confirmAction({ title, message, confirmLabel = 'Confirm', danger = false }) {
    const dlg = document.getElementById('confirm-modal');
    if (!dlg || typeof dlg.showModal !== 'function') {
      return Promise.resolve(window.confirm(message));
    }
    document.getElementById('confirm-title').textContent = title;
    document.getElementById('confirm-message').textContent = message;
    const okBtn = document.getElementById('confirm-ok');
    okBtn.textContent = confirmLabel;
    okBtn.className = danger ? 'danger' : 'btn-primary';

    return new Promise((resolve) => {
      const onClose = () => {
        dlg.removeEventListener('close', onClose);
        resolve(dlg.returnValue === 'confirm');
      };
      dlg.returnValue = '';
      dlg.addEventListener('close', onClose);
      dlg.showModal();
    });
  }

  document.addEventListener('click', (e) => {
    const closeBtn = e.target.closest('[data-close-modal]');
    if (closeBtn) {
      const dlg = closeBtn.closest('dialog');
      if (dlg) dlg.close('cancel');
      return;
    }

    const openModalBtn = e.target.closest('[data-open-modal]');
    if (openModalBtn) {
      const target = document.getElementById(openModalBtn.getAttribute('data-open-modal'));
      if (target && typeof target.showModal === 'function') {
        if (target.id === 'fwd-modal') openForwardModal(null);
        else if (target.id === 'https-modal') openHttpsModal(null);
        else target.showModal();
      }
      return;
    }

    const cidrChip = e.target.closest('[data-cidr-target]');
    if (cidrChip) {
      const inp = document.getElementById(cidrChip.getAttribute('data-cidr-target'));
      if (inp) {
        inp.value = cidrChip.getAttribute('data-cidr-val') || '';
        inp.dispatchEvent(new Event('input'));
      }
      return;
    }

    const portChip = e.target.closest('[data-port-preset]');
    if (portChip) {
      const inp = document.getElementById('ports-allow-input');
      if (inp) inp.value = portChip.getAttribute('data-port-preset') || '';
      return;
    }

    const copyBtn = e.target.closest('[data-copy-text], [data-copy-target]');
    if (copyBtn) {
      const direct = copyBtn.getAttribute('data-copy-text');
      const label = copyBtn.getAttribute('data-copy-label') || 'Copied to clipboard';
      if (direct !== null) {
        copyText(direct, label);
        return;
      }
      const targetId = copyBtn.getAttribute('data-copy-target');
      const target = targetId ? document.getElementById(targetId) : null;
      if (target) copyText(target.textContent || '', label);
    }
  });

  async function copyText(text, label = 'Copied to clipboard') {
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
      } else {
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.setAttribute('readonly', '');
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        ta.remove();
      }
      showToast(label, 'ok');
    } catch {
      showToast('Unable to copy automatically', 'err');
    }
  }

  // --------------------------------------------------------------------------
  // Sign Out
  // --------------------------------------------------------------------------
  const logoutBtn = document.getElementById('logout-btn');
  async function doLogout() {
    try {
      await api('/api/v1/auth/logout', 'POST');
    } catch {}
    location.href = '/login';
  }
  if (logoutBtn) logoutBtn.addEventListener('click', doLogout);

  // --------------------------------------------------------------------------
  // Login Page
  // --------------------------------------------------------------------------
  const loginForm = document.getElementById('login-form');
  if (loginForm) {
    const togglePw = document.getElementById('toggle-login-pw');
    const pwInput = document.getElementById('password');
    if (togglePw && pwInput) {
      togglePw.addEventListener('click', () => {
        const show = pwInput.type === 'password';
        pwInput.type = show ? 'text' : 'password';
        togglePw.textContent = show ? 'Hide' : 'Show';
      });
    }

    loginForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const msg = document.getElementById('login-msg');
      const submitBtn = loginForm.querySelector('button[type="submit"]');
      msg.textContent = '';
      msg.className = 'msg';
      if (submitBtn) submitBtn.disabled = true;
      try {
        await api('/api/v1/auth/login', 'POST', {
          username: document.getElementById('username').value,
          password: pwInput.value,
        });
        location.href = '/';
      } catch (err) {
        msg.className = 'msg err';
        msg.textContent = err.message;
        if (submitBtn) submitBtn.disabled = false;
      }
    });
  }

  // --------------------------------------------------------------------------
  // Live Throughput Sparkline (Dashboard)
  // --------------------------------------------------------------------------
  const MAX_SAMPLES = 30;
  const rxHistory = new Array(MAX_SAMPLES).fill(0);
  const txHistory = new Array(MAX_SAMPLES).fill(0);
  let lastBytesSample = null;

  function renderSparkline() {
    const stage = document.getElementById('sparkline-stage');
    if (!stage) return;

    const w = 480;
    const h = 180;
    const padX = 8;
    const padY = 14;
    const plotW = w - padX * 2;
    const plotH = h - padY * 2;

    const maxVal = Math.max(1024, ...rxHistory, ...txHistory);
    const stepX = plotW / (MAX_SAMPLES - 1);

    const toPoints = (arr) =>
      arr.map((v, idx) => {
        const x = padX + idx * stepX;
        const y = padY + plotH - (v / maxVal) * plotH;
        return [x.toFixed(1), y.toFixed(1)];
      });

    const rxPts = toPoints(rxHistory);
    const txPts = toPoints(txHistory);

    const linePath = (pts) => pts.map((p, i) => `${i === 0 ? 'M' : 'L'}${p[0]},${p[1]}`).join(' ');
    const areaPath = (pts) =>
      `${linePath(pts)} L${pts[pts.length - 1][0]},${(padY + plotH).toFixed(1)} L${pts[0][0]},${(padY + plotH).toFixed(1)} Z`;

    const svg = svgEl('svg', { class: 'spark-svg', viewBox: `0 0 ${w} ${h}`, preserveAspectRatio: 'none' });

    for (let i = 0; i < 4; i++) {
      const y = (padY + (plotH / 3) * i).toFixed(1);
      svg.appendChild(svgEl('line', { class: 'spark-grid-line', x1: padX, y1: y, x2: w - padX, y2: y }));
    }

    svg.appendChild(svgEl('path', { class: 'spark-area-tx', d: areaPath(txPts) }));
    svg.appendChild(svgEl('path', { class: 'spark-area-rx', d: areaPath(rxPts) }));
    svg.appendChild(svgEl('path', { class: 'spark-line-tx', d: linePath(txPts) }));
    svg.appendChild(svgEl('path', { class: 'spark-line-rx', d: linePath(rxPts) }));

    stage.replaceChildren(svg);

    const peakEl = document.getElementById('spark-peak');
    const peak = Math.max(...rxHistory, ...txHistory);
    if (peakEl) peakEl.textContent = fmtRate(peak);
  }

  function pushTrafficSample(totalRx, totalTx) {
    const now = Date.now();
    let rxRate = 0;
    let txRate = 0;
    if (lastBytesSample) {
      const dt = Math.max(0.5, (now - lastBytesSample.ts) / 1000);
      rxRate = Math.max(0, (totalRx - lastBytesSample.rx) / dt);
      txRate = Math.max(0, (totalTx - lastBytesSample.tx) / dt);
    }
    lastBytesSample = { rx: totalRx, tx: totalTx, ts: now };

    rxHistory.push(rxRate);
    txHistory.push(txRate);
    if (rxHistory.length > MAX_SAMPLES) rxHistory.shift();
    if (txHistory.length > MAX_SAMPLES) txHistory.shift();

    const rateEl = document.getElementById('stat-rate');
    if (rateEl) rateEl.textContent = fmtRate(rxRate + txRate);
    const rxNow = document.getElementById('spark-rx-now');
    if (rxNow) rxNow.textContent = fmtRate(rxRate);
    const txNow = document.getElementById('spark-tx-now');
    if (txNow) txNow.textContent = fmtRate(txRate);

    renderSparkline();
  }

  // --------------------------------------------------------------------------
  // Interactive SVG Tunnel Topology Visualizer (Dashboard)
  // --------------------------------------------------------------------------
  function renderTopology(snap) {
    const stage = document.getElementById('topology-stage');
    if (!stage || !snap) return;

    const w = 640;
    const h = 236;
    const svg = svgEl('svg', { class: 'topo-svg', viewBox: `0 0 ${w} ${h}` });

    const allClients = snap.clients || [];
    const overflow = allClients.length > 4 ? allClients.length - 3 : 0;
    const clients = overflow > 0 ? allClients.slice(0, 3) : allClients;
    const forwards = snap.forwards || [];
    const httpsRoutes = snap.https_routes || [];

    const edgeX = 24;
    const edgeY = h / 2 - 28;
    const coreX = 212;
    const coreY = h / 2 - 34;

    // Edge -> Core link
    const hasAnyActive = snap.dashboard.forwards_active > 0 || snap.dashboard.https_routes_active > 0;
    svg.appendChild(
      svgEl('path', {
        class: hasAnyActive ? 'topo-link-active' : 'topo-link',
        d: `M ${edgeX + 124} ${h / 2} C ${edgeX + 158} ${h / 2}, ${coreX - 34} ${h / 2}, ${coreX} ${h / 2}`,
      })
    );

    // Edge Node
    const edgeGroup = svgEl('g');
    edgeGroup.appendChild(svgEl('rect', { class: 'topo-node-box', x: edgeX, y: edgeY, width: 124, height: 56, rx: 10 }));
    edgeGroup.appendChild(svgEl('text', { class: 'topo-badge-text', x: edgeX + 12, y: edgeY + 18 }, ['PUBLIC EDGE']));
    edgeGroup.appendChild(
      svgEl('text', { class: 'topo-title', x: edgeX + 12, y: edgeY + 34 }, [
        `${snap.dashboard.forwards_active} TCP/UDP`,
      ])
    );
    edgeGroup.appendChild(
      svgEl('text', { class: 'topo-sub', x: edgeX + 12, y: edgeY + 48 }, [
        `${snap.dashboard.https_routes_active} HTTPS routes`,
      ])
    );
    svg.appendChild(edgeGroup);

    // Core Server Node
    const coreGroup = svgEl('g');
    coreGroup.appendChild(svgEl('rect', { class: 'topo-node-core', x: coreX, y: coreY, width: 146, height: 68, rx: 12 }));
    coreGroup.appendChild(svgEl('text', { class: 'topo-badge-text', x: coreX + 14, y: coreY + 20 }, ['PORTLINK CORE']));
    coreGroup.appendChild(svgEl('text', { class: 'topo-title', x: coreX + 14, y: coreY + 38 }, ['TLS 1.3 + Yamux']));
    coreGroup.appendChild(
      svgEl('text', { class: 'topo-sub', x: coreX + 14, y: coreY + 54 }, [
        `${snap.dashboard.active_tcp_conns} tcp · ${snap.dashboard.active_udp_flows} udp`,
      ])
    );
    svg.appendChild(coreGroup);

    // Client Nodes
    const nodeX = 432;
    const nodeW = 186;
    if (clients.length === 0) {
      const emptyY = h / 2 - 26;
      svg.appendChild(
        svgEl('path', {
          class: 'topo-link',
          d: `M ${coreX + 146} ${h / 2} C ${coreX + 180} ${h / 2}, ${nodeX - 34} ${h / 2}, ${nodeX} ${h / 2}`,
        })
      );
      svg.appendChild(svgEl('rect', { class: 'topo-node-offline', x: nodeX, y: emptyY, width: nodeW, height: 52, rx: 10 }));
      svg.appendChild(svgEl('text', { class: 'topo-title', x: nodeX + 14, y: emptyY + 23 }, ['Awaiting Client Node']));
      svg.appendChild(svgEl('text', { class: 'topo-sub', x: nodeX + 14, y: emptyY + 39 }, ['Register on /clients']));
    } else {
      const slotCount = clients.length + (overflow > 0 ? 1 : 0);
      const boxH = slotCount <= 2 ? 54 : 44;
      const gap = slotCount <= 2 ? 18 : 10;
      const totalH = slotCount * boxH + (slotCount - 1) * gap;
      const startY = (h - totalH) / 2;

      clients.forEach((c, idx) => {
        const cy = startY + idx * (boxH + gap);
        const midY = cy + boxH / 2;
        const cFwds = forwards.filter((f) => f.client_id === c.id && f.status === 'Active').length;
        const cHttps = httpsRoutes.filter((r) => r.client_id === c.id && r.status === 'Active').length;

        const linkCls = !c.online
          ? 'topo-link'
          : cHttps > 0 && cFwds === 0
            ? 'topo-link-https'
            : 'topo-link-active';

        svg.appendChild(
          svgEl('path', {
            class: linkCls,
            d: `M ${coreX + 146} ${h / 2} C ${coreX + 190} ${h / 2}, ${nodeX - 42} ${midY}, ${nodeX} ${midY}`,
          })
        );

        const g = svgEl('g');
        g.appendChild(
          svgEl('rect', {
            class: c.online ? 'topo-node-online' : 'topo-node-offline',
            x: nodeX,
            y: cy,
            width: nodeW,
            height: boxH,
            rx: 9,
          })
        );
        g.appendChild(
          svgEl('text', { class: 'topo-title', x: nodeX + 12, y: cy + (boxH > 48 ? 22 : 18) }, [
            truncate(c.name, 18),
          ])
        );
        const statusLine = c.online
          ? `${c.rtt_ms}ms · ${cFwds} fwd · ${cHttps} https`
          : c.enabled
            ? 'offline'
            : 'disabled';
        g.appendChild(
          svgEl('text', { class: 'topo-sub', x: nodeX + 12, y: cy + (boxH > 48 ? 40 : 34) }, [statusLine])
        );
        svg.appendChild(g);
      });

      if (overflow > 0) {
        const cy = startY + clients.length * (boxH + gap);
        const midY = cy + boxH / 2;
        const hiddenOnline = allClients.slice(3).filter((c) => c.online).length;
        svg.appendChild(
          svgEl('path', {
            class: 'topo-link',
            d: `M ${coreX + 146} ${h / 2} C ${coreX + 190} ${h / 2}, ${nodeX - 42} ${midY}, ${nodeX} ${midY}`,
          })
        );
        const moreG = svgEl('g');
        moreG.appendChild(
          svgEl('rect', {
            class: 'topo-node-box',
            x: nodeX,
            y: cy,
            width: nodeW,
            height: boxH,
            rx: 9,
          })
        );
        moreG.appendChild(
          svgEl('text', { class: 'topo-title', x: nodeX + 12, y: cy + 18 }, [
            `+${overflow} more node${overflow === 1 ? '' : 's'}`,
          ])
        );
        moreG.appendChild(
          svgEl('text', { class: 'topo-sub', x: nodeX + 12, y: cy + 34 }, [
            `${hiddenOnline} online · view on /clients`,
          ])
        );
        svg.appendChild(moreG);
      }
    }

    stage.replaceChildren(svg);

    const summary = document.getElementById('topo-summary');
    if (summary) {
      summary.textContent = `${snap.dashboard.clients_online} online · ${snap.dashboard.forwards_active} fwd · ${snap.dashboard.https_routes_active} https`;
    }
  }

  // --------------------------------------------------------------------------
  // Live Snapshot Sync (Zero-Reload DOM Updates!)
  // --------------------------------------------------------------------------
  function updateShellCounters(d) {
    const nc = document.getElementById('nav-clients-count');
    const nf = document.getElementById('nav-forwards-count');
    const nh = document.getElementById('nav-https-count');
    const nu = document.getElementById('nav-uptime');

    if (nc) nc.textContent = `${d.clients_online}/${d.clients_total}`;
    if (nf) nf.textContent = `${d.forwards_active}/${d.forwards_total}`;
    if (nh) nh.textContent = `${d.https_routes_active}/${d.https_routes_total}`;
    if (nu && typeof d.uptime_secs === 'number') nu.textContent = fmtDuration(d.uptime_secs);
  }

  function updateDashboardKpis(d) {
    const elClients = document.getElementById('stat-clients');
    const elClientsMeter = document.getElementById('stat-clients-meter');
    const elFwds = document.getElementById('stat-forwards');
    const elFwdsMeter = document.getElementById('stat-forwards-meter');
    const elHttpsSub = document.getElementById('stat-https-sub');
    const elTcp = document.getElementById('stat-tcp');
    const elUdp = document.getElementById('stat-udp');
    const elRx = document.getElementById('stat-rx');
    const elTx = document.getElementById('stat-tx');

    if (elClients) {
      elClients.replaceChildren(
        document.createTextNode(`${d.clients_online} `),
        el('span', { className: 'kpi-dim', text: `/ ${d.clients_total}` })
      );
    }
    if (elClientsMeter) {
      elClientsMeter.max = Math.max(1, d.clients_total);
      elClientsMeter.value = d.clients_online;
    }
    if (elFwds) {
      elFwds.replaceChildren(
        document.createTextNode(`${d.forwards_active} `),
        el('span', { className: 'kpi-dim', text: `/ ${d.forwards_total}` })
      );
    }
    if (elFwdsMeter) {
      elFwdsMeter.max = Math.max(1, d.forwards_total);
      elFwdsMeter.value = d.forwards_active;
    }
    if (elHttpsSub && typeof d.https_routes_active === 'number') {
      elHttpsSub.textContent = `${d.https_routes_active} / ${d.https_routes_total} HTTPS routes active`;
    }
    if (elTcp) elTcp.textContent = String(d.active_tcp_conns);
    if (elUdp) elUdp.textContent = String(d.active_udp_flows);
    if (elRx) elRx.textContent = fmtBytes(d.total_rx_bytes);
    if (elTx) elTx.textContent = fmtBytes(d.total_tx_bytes);
  }

  function makeStatusChip(kind, text, pulse = false) {
    return el('span', { className: `status-chip chip-${kind}`, title: text }, [
      el('span', { className: pulse ? 'pulse-dot' : 'dot' }),
      text,
    ]);
  }

  function makeClientStatusChip(c) {
    if (!c.enabled) return makeStatusChip('muted', 'Disabled', false);
    if (c.online) return makeStatusChip('ok', 'Online', true);
    return makeStatusChip('warn', 'Offline', false);
  }

  function renderDashboardTables(snap) {
    const cWrap = document.getElementById('dash-clients-container');
    if (cWrap) {
      if (!snap.clients.length) {
        cWrap.replaceChildren(
          el('div', { className: 'empty-state' }, [
            el('p', { className: 'empty-state-title', text: 'No client nodes registered' }),
            el('p', { className: 'empty-state-desc', text: 'Provision a client to obtain a one-time token and establish your first tunnel.' }),
            el('a', { className: 'btn btn-primary sm', href: '/clients#new', text: 'Register First Client' }),
          ])
        );
      } else {
        const tbody = el(
          'tbody',
          {},
          snap.clients.map((c) =>
            el('tr', {}, [
              el('td', {}, [
                el('div', { className: 'cell-stack' }, [
                  el('a', { className: 'cell-title client-link', href: `/clients/${encodeURIComponent(c.id)}`, text: c.name }),
                  el('span', { className: 'cell-sub mono', text: c.last_ip }),
                ]),
              ]),
              el('td', {}, [makeClientStatusChip(c)]),
              el('td', { className: 'mono', text: c.online ? `${c.rtt_ms} ms` : '—' }),
              el('td', { className: 'mono small muted', text: `${c.rx_human} / ${c.tx_human}` }),
            ])
          )
        );
        cWrap.replaceChildren(
          el('div', { className: 'table-wrap' }, [
            el('table', {}, [
              el('thead', {}, [
                el('tr', {}, [
                  el('th', { text: 'Node' }),
                  el('th', { text: 'Status' }),
                  el('th', { text: 'RTT' }),
                  el('th', { text: 'Traffic' }),
                ]),
              ]),
              tbody,
            ]),
          ])
        );
      }
    }

    const fWrap = document.getElementById('dash-forwards-container');
    if (fWrap) {
      if (!snap.forwards.length && !snap.https_routes.length) {
        fWrap.replaceChildren(
          el('div', { className: 'empty-state' }, [
            el('p', { className: 'empty-state-title', text: 'No tunnels configured yet' }),
            el('p', { className: 'empty-state-desc', text: 'Expose a TCP/UDP port or a custom HTTPS domain through any connected node.' }),
            el('a', { className: 'btn btn-primary sm', href: '/forwards#new', text: 'Create First Rule' }),
          ])
        );
      } else {
        const rows = [];
        for (const f of snap.forwards) {
          rows.push(
            el('tr', {}, [
              el('td', {}, [
                el('div', { className: 'cell-stack' }, [
                  el('span', { className: 'cell-title', text: f.name }),
                  el('span', { className: 'cell-sub', text: f.client_name }),
                ]),
              ]),
              el('td', {}, [
                el('div', { className: 'route-inline' }, [
                  el('span', { className: 'proto-tag', text: f.proto }),
                  el('span', { className: 'mono', text: `:${f.public_port} → ${f.target_host}:${f.target_port}` }),
                ]),
              ]),
              el('td', {}, [makeStatusChip(f.status_kind, f.status, f.status_kind === 'ok')]),
              el('td', { className: 'mono small muted', text: `${f.rx_human} / ${f.tx_human}` }),
            ])
          );
        }
        for (const r of snap.https_routes) {
          rows.push(
            el('tr', {}, [
              el('td', {}, [
                el('div', { className: 'cell-stack' }, [
                  el('span', { className: 'cell-title', text: r.name }),
                  el('span', { className: 'cell-sub', text: r.client_name }),
                ]),
              ]),
              el('td', {}, [
                el('div', { className: 'route-inline' }, [
                  el('span', { className: 'proto-tag proto-https', text: 'HTTPS' }),
                  el('span', { className: 'mono', text: `${r.hostname} → :${r.target_port}` }),
                ]),
              ]),
              el('td', {}, [makeStatusChip(r.status_kind, r.status, r.status_kind === 'ok')]),
              el('td', { className: 'mono small muted', text: `${r.rx_human} / ${r.tx_human}` }),
            ])
          );
        }
        fWrap.replaceChildren(
          el('div', { className: 'table-wrap' }, [
            el('table', {}, [
              el('thead', {}, [
                el('tr', {}, [
                  el('th', { text: 'Service' }),
                  el('th', { text: 'Route' }),
                  el('th', { text: 'Status' }),
                  el('th', { text: 'Traffic' }),
                ]),
              ]),
              el('tbody', {}, rows),
            ]),
          ])
        );
      }
    }
  }

  function renderClientsTable(snap) {
    const wrap = document.getElementById('clients-table-container');
    if (!wrap) return;
    const chip = document.getElementById('clients-online-chip');
    if (chip) chip.textContent = `${snap.dashboard.clients_online} / ${snap.dashboard.clients_total} online`;
    const cnt = document.getElementById('clients-count-title');
    if (cnt) cnt.textContent = String(snap.clients.length);

    if (!snap.clients.length) {
      wrap.replaceChildren(
        el('div', { className: 'empty-state' }, [
          el('p', { className: 'empty-state-title', text: 'No registered client nodes' }),
          el('p', { className: 'empty-state-desc', text: 'Enter a node name above to generate your first client.toml credential bundle.' }),
        ])
      );
      return;
    }

    const tbody = el(
      'tbody',
      {},
      snap.clients.map((c) => {
        const state = !c.enabled ? 'disabled' : c.online ? 'online' : 'offline';
        const clientHref = `/clients/${encodeURIComponent(c.id)}`;
        const routesCell = [el('span', { text: `${c.forwards_count} fwd` })];
        if (c.https_routes_count > 0) {
          routesCell.push(el('span', { className: 'muted', text: ` · ${c.https_routes_count} https` }));
        }
        if (c.propositions_count > 0) {
          routesCell.push(
            el('a', {
              href: `${clientHref}#client-propositions-panel`,
              className: 'status-chip chip-accent prop-inline-chip',
              text: `${c.propositions_count} proposed`,
            })
          );
        }
        return el(
          'tr',
          {
            'data-search': `${c.name} ${c.id} ${c.last_ip} ${c.version} ${c.os}`,
            'data-state': state,
          },
          [
            el('td', {}, [
              el('div', { className: 'cell-stack' }, [
                el('a', { className: 'cell-title client-link', href: clientHref, text: c.name }),
                el('span', { className: 'cell-sub' }, [
                  el('code', { text: c.id }),
                  el('button', {
                    type: 'button',
                    className: 'ghost xs',
                    'data-copy-text': c.id,
                    'data-copy-label': 'Client ID copied',
                    text: 'Copy ID',
                  }),
                ]),
              ]),
            ]),
            el('td', {}, [makeClientStatusChip(c)]),
            el('td', { className: 'mono', text: c.online ? `${c.rtt_ms} ms` : '—' }),
            el('td', { className: 'mono small' }, routesCell),
            el('td', {}, [
              el('div', { className: 'cell-stack' }, [
                el('span', { className: 'mono small', text: c.last_ip }),
                el('span', { className: 'cell-sub mono', text: `${c.version} · ${c.os} · ${c.last_seen_human}` }),
              ]),
            ]),
            el('td', { className: 'mono small muted', text: `${c.rx_human} / ${c.tx_human}` }),
            el('td', {}, [
              el(
                'button',
                {
                  type: 'button',
                  role: 'switch',
                  'aria-checked': String(c.enabled),
                  'aria-label': `Toggle client ${c.name}`,
                  className: `toggle-switch ${c.enabled ? 'is-on' : ''}`,
                  'data-client-action': 'toggle',
                  'data-id': c.id,
                  'data-name': c.name,
                  'data-enabled': String(!c.enabled),
                },
                [el('span', { className: 'toggle-knob' })]
              ),
            ]),
            el('td', {}, [
              el('div', { className: 'cell-actions' }, [
                el('a', {
                  href: clientHref,
                  className: 'btn secondary sm',
                  text: c.propositions_count > 0 ? `Inspect (${c.propositions_count})` : 'Inspect',
                }),
                el('button', { type: 'button', className: 'secondary sm', 'data-client-action': 'rename', 'data-id': c.id, 'data-name': c.name, text: 'Rename' }),
                el('button', { type: 'button', className: 'secondary sm', 'data-client-action': 'rotate', 'data-id': c.id, 'data-name': c.name, text: 'Rotate Key' }),
                el('button', { type: 'button', className: 'danger sm', 'data-client-action': 'delete', 'data-id': c.id, 'data-name': c.name, text: 'Delete' }),
              ]),
            ]),
          ]
        );
      })
    );

    wrap.replaceChildren(
      el('div', { className: 'table-wrap' }, [
        el('table', { id: 'clients-table' }, [
          el('thead', {}, [
            el('tr', {}, [
              el('th', { text: 'Node' }),
              el('th', { text: 'Status' }),
              el('th', { text: 'Latency' }),
              el('th', { text: 'Routes' }),
              el('th', { text: 'Agent & IP' }),
              el('th', { text: 'Traffic' }),
              el('th', { text: 'Enabled' }),
              el('th', { text: 'Actions' }),
            ]),
          ]),
          tbody,
        ]),
      ])
    );
    applyClientFilters();
  }

  function buildPropositionRow(c, p, includeBindCol) {
    const procLabel = p.process_name ? p.process_name : 'local listener';
    const subText = p.pid_label ? `${procLabel} · ${p.pid_label}` : procLabel;
    const statusChip = p.already_forwarded
      ? makeStatusChip('ok', includeBindCol ? `Forwarded on :${p.proposed_public_port}` : 'Forwarded', true)
      : makeStatusChip('accent', 'Proposed', false);

    const actions = p.already_forwarded
      ? [el('a', { href: '/forwards', className: 'btn secondary sm', text: includeBindCol ? 'Manage Rule' : 'Manage' })]
      : [
          el('button', {
            type: 'button',
            className: 'btn-primary sm',
            'data-prop-action': 'accept',
            'data-client-id': c.id,
            'data-client-name': c.name,
            'data-name': p.suggested_name,
            'data-proto': p.proto,
            'data-pub': String(p.proposed_public_port),
            'data-thost': p.target_host,
            'data-tport': String(p.target_port),
            text: `Forward :${p.proposed_public_port}`,
          }),
          el('button', {
            type: 'button',
            className: 'secondary sm',
            'data-prop-action': 'customize',
            'data-client-id': c.id,
            'data-client-name': c.name,
            'data-name': p.suggested_name,
            'data-proto': p.proto,
            'data-pub': String(p.proposed_public_port),
            'data-thost': p.target_host,
            'data-tport': String(p.target_port),
            text: 'Customize',
          }),
          el('button', {
            type: 'button',
            className: 'ghost sm',
            'data-prop-action': 'dismiss',
            'data-client-id': c.id,
            'data-proto': p.proto,
            'data-thost': p.target_host,
            'data-tport': String(p.target_port),
            text: 'Dismiss',
          }),
        ];

    const cells = [
      el('td', {}, [
        el('div', { className: 'cell-stack' }, [
          el('span', { className: 'cell-title', text: p.suggested_name }),
          el('span', { className: 'cell-sub mono', text: subText }),
        ]),
      ]),
      el('td', {}, [
        el('div', { className: 'route-flow' }, [
          el('span', { className: 'proto-tag', text: p.proto }),
          el('code', { text: `:${p.proposed_public_port}` }),
          el('span', { className: 'route-arrow', text: '→' }),
          el('code', { text: `${p.target_host}:${p.target_port}` }),
        ]),
      ]),
    ];
    if (includeBindCol) {
      cells.push(el('td', { className: 'mono small muted', text: p.bind_addr }));
    }
    cells.push(el('td', {}, [statusChip]));
    cells.push(el('td', {}, [el('div', { className: 'cell-actions' }, actions)]));

    return el(
      'tr',
      {
        'data-prop-search': `${p.suggested_name} ${p.process_name} ${p.proto} ${p.target_host} ${p.target_port} ${p.proposed_public_port} ${p.bind_addr}`,
      },
      cells
    );
  }

  function renderClientsPropositionsSection(snap) {
    const wrap = document.getElementById('clients-propositions-container');
    if (!wrap) return;
    const totalEl = document.getElementById('clients-props-total');
    if (totalEl) totalEl.textContent = String(snap.dashboard.propositions_total || 0);

    const activeClients = (snap.clients || []).filter((c) => c.online || (c.propositions && c.propositions.length > 0));
    if (!activeClients.length) {
      wrap.replaceChildren(
        el('div', { className: 'empty-state' }, [
          el('p', { className: 'empty-state-title', text: 'No active client propositions yet' }),
          el('p', { className: 'empty-state-desc', text: 'Once a client connects, its locally running listening services will appear here in a section dedicated to that client.' }),
        ])
      );
      return;
    }

    const cards = activeClients.map((c) => {
      const clientHref = `/clients/${encodeURIComponent(c.id)}`;
      const headRight = [];
      if (c.dismissed_propositions_count > 0) {
        headRight.push(
          el('button', {
            type: 'button',
            className: 'ghost sm',
            'data-prop-action': 'reset-dismissed',
            'data-client-id': c.id,
            text: `Restore ${c.dismissed_propositions_count} dismissed`,
          })
        );
      }
      headRight.push(
        el('a', {
          href: `${clientHref}#client-propositions-panel`,
          className: 'btn secondary sm',
          text: 'Open Client Section →',
        })
      );

      const props = c.propositions || [];
      const body = !props.length
        ? el('p', {
            className: 'muted small',
            text: c.discovery_supported
              ? 'No local listening services proposed for this connection yet.'
              : 'Local discovery not reported by this client.',
          })
        : el('div', { className: 'table-wrap' }, [
            el('table', {}, [
              el('thead', {}, [
                el('tr', {}, [
                  el('th', { text: 'Local Service' }),
                  el('th', { text: 'Proposed Route' }),
                  el('th', { text: 'Status' }),
                  el('th', { text: 'Actions' }),
                ]),
              ]),
              el('tbody', {}, props.map((p) => buildPropositionRow(c, p, false))),
            ]),
          ]);

      return el('article', { className: 'prop-card', 'data-prop-client-id': c.id }, [
        el('div', { className: 'prop-card-head' }, [
          el('div', {}, [
            el('div', { className: 'cell-actions' }, [
              el('a', { className: 'cell-title client-link', href: clientHref, text: c.name }),
              el('span', { className: 'status-chip chip-accent', text: `${c.propositions_count} proposed` }),
            ]),
            el('p', { className: 'cell-sub mono', text: `Last scan: ${c.discovery_updated_human} · ${c.os}` }),
          ]),
          el('div', { className: 'cell-actions' }, headRight),
        ]),
        body,
      ]);
    });

    wrap.replaceChildren(el('div', { className: 'prop-cards-grid' }, cards));
  }

  function applyClientDetailPropFilter() {
    const searchEl = document.getElementById('prop-search');
    const q = (searchEl ? searchEl.value : '').trim().toLowerCase();
    document.querySelectorAll('#client-propositions-table tbody tr[data-prop-search]').forEach((row) => {
      const match = !q || (row.getAttribute('data-prop-search') || '').toLowerCase().includes(q);
      row.classList.toggle('is-hidden', !match);
    });
  }

  function renderClientDetailPage(snap) {
    const root = document.getElementById('client-detail-root');
    if (!root) return;
    const cid = root.getAttribute('data-client-id');
    const c = (snap.clients || []).find((it) => it.id === cid);
    if (!c) return;

    const nameEl = document.getElementById('cd-name');
    if (nameEl) nameEl.textContent = c.name;
    const statusWrap = document.getElementById('cd-status-wrap');
    if (statusWrap) {
      const stChip = !c.enabled
        ? makeStatusChip('muted', 'Disabled', false)
        : c.online
          ? makeStatusChip('ok', `Online · ${c.rtt_ms} ms`, true)
          : makeStatusChip('warn', 'Offline', false);
      statusWrap.replaceChildren(
        stChip,
        el('span', { className: 'status-chip chip-accent', id: 'cd-props-chip', text: `${c.propositions_count} proposed` })
      );
    }

    const toggleBtn = document.getElementById('cd-toggle-btn');
    if (toggleBtn) {
      toggleBtn.className = `toggle-switch ${c.enabled ? 'is-on' : ''}`;
      toggleBtn.setAttribute('aria-checked', String(c.enabled));
      toggleBtn.setAttribute('data-name', c.name);
      toggleBtn.setAttribute('data-enabled', String(!c.enabled));
    }
    const renameBtn = document.getElementById('cd-rename-btn');
    if (renameBtn) renameBtn.setAttribute('data-name', c.name);
    const rotateBtn = document.getElementById('cd-rotate-btn');
    if (rotateBtn) rotateBtn.setAttribute('data-name', c.name);

    const agentEl = document.getElementById('cd-agent');
    if (agentEl) agentEl.textContent = `${c.version} · ${c.os}`;
    const ipEl = document.getElementById('cd-ip');
    if (ipEl) ipEl.textContent = `${c.last_ip} · ${c.last_seen_human}`;
    const routesEl = document.getElementById('cd-routes');
    if (routesEl) routesEl.textContent = `${c.forwards_count} forwards · ${c.https_routes_count} HTTPS`;
    const trafficEl = document.getElementById('cd-traffic');
    if (trafficEl) trafficEl.textContent = `${c.rx_human} RX / ${c.tx_human} TX`;

    const propsCountEl = document.getElementById('cd-props-count');
    if (propsCountEl) propsCountEl.textContent = String(c.propositions_count);
    const updatedEl = document.getElementById('cd-discovery-updated');
    if (updatedEl) updatedEl.textContent = c.discovery_updated_human;

    const toolbar = document.querySelector('#client-propositions-panel .toolbar');
    const existingReset = document.getElementById('cd-reset-dismissed-btn');
    if (c.dismissed_propositions_count > 0) {
      if (existingReset) {
        existingReset.textContent = `Restore ${c.dismissed_propositions_count} Dismissed`;
      } else if (toolbar) {
        toolbar.appendChild(
          el('button', {
            type: 'button',
            className: 'secondary sm',
            id: 'cd-reset-dismissed-btn',
            'data-prop-action': 'reset-dismissed',
            'data-client-id': c.id,
            text: `Restore ${c.dismissed_propositions_count} Dismissed`,
          })
        );
      }
    } else if (existingReset) {
      existingReset.remove();
    }

    const propsWrap = document.getElementById('client-propositions-container');
    if (propsWrap) {
      const props = c.propositions || [];
      if (!c.online) {
        propsWrap.replaceChildren(
          el('div', { className: 'empty-state' }, [
            el('p', { className: 'empty-state-title', text: 'Client node is offline' }),
            el('p', { className: 'empty-state-desc', text: 'Start the PortLink client on this machine to automatically discover locally running listening services and send port-forwarding propositions.' }),
          ])
        );
      } else if (!c.discovery_supported) {
        propsWrap.replaceChildren(
          el('div', { className: 'empty-state' }, [
            el('p', { className: 'empty-state-title', text: 'Local service discovery is disabled or unsupported on this client' }),
            el('p', { className: 'empty-state-desc', text: 'Enable discovery_enabled = true under [client] in client.toml to receive local port-forwarding propositions.' }),
          ])
        );
      } else if (!props.length) {
        propsWrap.replaceChildren(
          el('div', { className: 'empty-state' }, [
            el('p', { className: 'empty-state-title', text: 'No local service propositions available' }),
            el('p', { className: 'empty-state-desc', text: 'When a local TCP or UDP service starts listening on this client machine, a port-forwarding proposition will appear here automatically.' }),
          ])
        );
      } else {
        propsWrap.replaceChildren(
          el('div', { className: 'table-wrap' }, [
            el('table', { id: 'client-propositions-table' }, [
              el('thead', {}, [
                el('tr', {}, [
                  el('th', { text: 'Discovered Local Service' }),
                  el('th', { text: 'Proposed Route' }),
                  el('th', { text: 'Bind Address' }),
                  el('th', { text: 'Status' }),
                  el('th', { text: 'Actions' }),
                ]),
              ]),
              el('tbody', {}, props.map((p) => buildPropositionRow(c, p, true))),
            ]),
          ])
        );
        applyClientDetailPropFilter();
      }
    }

    const clientFwds = (snap.forwards || []).filter((f) => f.client_id === c.id);
    const fwdsCountEl = document.getElementById('cd-forwards-count');
    if (fwdsCountEl) fwdsCountEl.textContent = String(clientFwds.length);
    const fwdsWrap = document.getElementById('cd-forwards-container');
    if (fwdsWrap) {
      if (!clientFwds.length) {
        fwdsWrap.replaceChildren(
          el('div', { className: 'empty-state' }, [
            el('p', { className: 'empty-state-title', text: 'No forward rules for this client yet' }),
            el('p', { className: 'empty-state-desc', text: 'Accept a proposition above or create a manual rule on the Forwards page.' }),
          ])
        );
      } else {
        fwdsWrap.replaceChildren(
          el('div', { className: 'table-wrap' }, [
            el('table', {}, [
              el('thead', {}, [
                el('tr', {}, [
                  el('th', { text: 'Rule' }),
                  el('th', { text: 'Route Flow' }),
                  el('th', { text: 'Status' }),
                  el('th', { text: 'Traffic' }),
                  el('th', { text: 'Actions' }),
                ]),
              ]),
              el(
                'tbody',
                {},
                clientFwds.map((f) =>
                  el('tr', {}, [
                    el('td', { className: 'cell-title', text: f.name }),
                    el('td', {}, [
                      el('div', { className: 'route-flow' }, [
                        el('span', { className: 'proto-tag', text: f.proto }),
                        el('code', { text: `${f.bind_addr}:${f.public_port}` }),
                        el('span', { className: 'route-arrow', text: '→' }),
                        el('code', { text: `${f.target_host}:${f.target_port}` }),
                      ]),
                    ]),
                    el('td', {}, [makeStatusChip(f.status_kind, f.status, f.status_kind === 'ok')]),
                    el('td', { className: 'mono small muted', text: `${f.rx_human} / ${f.tx_human}` }),
                    el('td', {}, [
                      el('div', { className: 'cell-actions' }, [
                        el(
                          'button',
                          {
                            type: 'button',
                            role: 'switch',
                            'aria-checked': String(f.enabled),
                            'aria-label': `Toggle forward ${f.name}`,
                            className: `toggle-switch ${f.enabled ? 'is-on' : ''}`,
                            'data-cd-fwd-action': 'toggle',
                            'data-id': f.id,
                            'data-enabled': String(!f.enabled),
                          },
                          [el('span', { className: 'toggle-knob' })]
                        ),
                        el('button', {
                          type: 'button',
                          className: 'danger sm',
                          'data-cd-fwd-action': 'delete',
                          'data-id': f.id,
                          'data-name': f.name,
                          text: 'Delete',
                        }),
                      ]),
                    ]),
                  ])
                )
              ),
            ]),
          ])
        );
      }
    }
  }

  function syncClientSelect(selectId, clients) {
    const sel = document.getElementById(selectId);
    if (!sel) return;
    const prev = sel.value;
    sel.replaceChildren(
      ...(clients || []).map((c) =>
        el('option', { value: c.id, text: `${c.name} (${c.id})` })
      )
    );
    if (prev && (clients || []).some((c) => c.id === prev)) {
      sel.value = prev;
    }
  }

  function renderForwardsTable(snap) {
    syncClientSelect('f-client', snap.clients);
    const wrap = document.getElementById('forwards-table-container');
    if (!wrap) return;
    const chip = document.getElementById('forwards-active-chip');
    if (chip) chip.textContent = `${snap.dashboard.forwards_active} / ${snap.dashboard.forwards_total} active`;
    const cnt = document.getElementById('forwards-count-title');
    if (cnt) cnt.textContent = String(snap.forwards.length);

    if (!snap.forwards.length) {
      const children = [
        el('p', { className: 'empty-state-title', text: 'No forward rules configured' }),
        el('p', { className: 'empty-state-desc', text: 'Click + New Forward Rule to expose a TCP or UDP service in seconds.' }),
      ];
      if (snap.clients.length) {
        children.push(el('button', { type: 'button', className: 'btn-primary sm', 'data-open-modal': 'fwd-modal', text: '+ Create First Forward' }));
      }
      wrap.replaceChildren(el('div', { className: 'empty-state' }, children));
      return;
    }

    const tbody = el(
      'tbody',
      {},
      snap.forwards.map((f) => {
        const secBadges = [];
        if (f.allow_cidrs_count === 0) {
          secBadges.push(el('span', { className: 'status-chip chip-warn', title: 'Accepts connections from any source IP', text: 'Any IP' }));
        } else {
          secBadges.push(
            el('span', {
              className: 'status-chip chip-ok',
              title: f.allow_cidrs_csv,
              text: `${f.allow_cidrs_count} CIDR${f.allow_cidrs_count === 1 ? '' : 's'}`,
            })
          );
        }
        if (f.proxy_protocol && f.proxy_protocol !== 'off') {
          secBadges.push(el('span', { className: 'status-chip chip-violet', text: `PROXY ${f.proxy_protocol}` }));
        }

        const statusStack = [makeStatusChip(f.status_kind, f.status, f.status_kind === 'ok')];
        if (f.active_conns > 0 || f.active_udp_flows > 0) {
          statusStack.push(el('span', { className: 'cell-sub mono', text: `${f.active_conns} tcp · ${f.active_udp_flows} udp` }));
        }

        return el(
          'tr',
          {
            'data-search': `${f.name} ${f.client_name} ${f.proto} ${f.bind_addr} ${f.public_port} ${f.target_host} ${f.target_port} ${f.allow_cidrs_csv} ${f.status}`,
            'data-proto': f.proto,
            'data-status-kind': f.status_kind,
          },
          [
            el('td', {}, [
              el('div', { className: 'cell-stack' }, [
                el('span', { className: 'cell-title', text: f.name }),
                el('span', { className: 'cell-sub', text: f.client_name }),
              ]),
            ]),
            el('td', {}, [
              el('div', { className: 'route-flow' }, [
                el('span', { className: 'proto-tag', text: f.proto }),
                el('code', { text: `${f.bind_addr}:${f.public_port}` }),
                el('span', { className: 'route-arrow', text: '→' }),
                el('code', { text: `${f.target_host}:${f.target_port}` }),
              ]),
            ]),
            el('td', {}, [el('div', { className: 'cell-actions' }, secBadges)]),
            el('td', {}, [el('div', { className: 'cell-stack' }, statusStack)]),
            el('td', {
              className: 'mono small muted',
              title: `${f.rx_bytes} B RX / ${f.tx_bytes} B TX`,
              text: `${f.rx_human} / ${f.tx_human}`,
            }),
            el('td', {}, [
              el(
                'button',
                {
                  type: 'button',
                  role: 'switch',
                  'aria-checked': String(f.enabled),
                  'aria-label': `Toggle forward ${f.name}`,
                  className: `toggle-switch ${f.enabled ? 'is-on' : ''}`,
                  'data-fwd-action': 'toggle',
                  'data-id': f.id,
                  'data-enabled': String(!f.enabled),
                },
                [el('span', { className: 'toggle-knob' })]
              ),
            ]),
            el('td', {}, [
              el('div', { className: 'cell-actions' }, [
                el('button', {
                  type: 'button',
                  className: 'secondary sm',
                  'data-fwd-action': 'edit',
                  'data-id': f.id,
                  'data-name': f.name,
                  'data-client-id': f.client_id,
                  'data-proto': f.proto,
                  'data-bind': f.bind_addr,
                  'data-pub': String(f.public_port),
                  'data-thost': f.target_host,
                  'data-tport': String(f.target_port),
                  'data-proxy': f.proxy_protocol,
                  'data-cidrs': f.allow_cidrs_csv,
                  'data-max-conns': String(f.max_conns),
                  'data-udp-idle': String(f.udp_idle_secs),
                  'data-unbind-offline': String(f.unbind_when_offline),
                  'data-enabled': String(f.enabled),
                  text: 'Edit',
                }),
                el('button', {
                  type: 'button',
                  className: 'danger sm',
                  'data-fwd-action': 'delete',
                  'data-id': f.id,
                  'data-name': f.name,
                  text: 'Delete',
                }),
              ]),
            ]),
          ]
        );
      })
    );

    wrap.replaceChildren(
      el('div', { className: 'table-wrap' }, [
        el('table', { id: 'forwards-table' }, [
          el('thead', {}, [
            el('tr', {}, [
              el('th', { text: 'Rule & Node' }),
              el('th', { text: 'Route Flow' }),
              el('th', { text: 'Security & Options' }),
              el('th', { text: 'Status' }),
              el('th', { text: 'Traffic' }),
              el('th', { text: 'Enabled' }),
              el('th', { text: 'Actions' }),
            ]),
          ]),
          tbody,
        ]),
      ])
    );
    applyForwardFilters();
  }

  function renderHttpsTable(snap) {
    syncClientSelect('hr-client', snap.clients);
    const wrap = document.getElementById('https-table-container');
    if (!wrap) return;
    const cnt = document.getElementById('https-count-title');
    if (cnt) cnt.textContent = String(snap.https_routes.length);

    if (!snap.https_routes.length) {
      const children = [
        el('p', { className: 'empty-state-title', text: 'No HTTPS domain routes configured' }),
        el('p', { className: 'empty-state-desc', text: 'Click + New HTTPS Route to publish a local web app behind TLS 1.3.' }),
      ];
      if (snap.clients.length) {
        children.push(el('button', { type: 'button', className: 'btn-primary sm', 'data-open-modal': 'https-modal', text: '+ Add First HTTPS Route' }));
      }
      wrap.replaceChildren(el('div', { className: 'empty-state' }, children));
      return;
    }

    const tbody = el(
      'tbody',
      {},
      snap.https_routes.map((r) => {
        const secBadges = [];
        if (r.allow_cidrs_count === 0) {
          secBadges.push(el('span', { className: 'status-chip chip-warn', title: 'Accepts connections from any source IP', text: 'Any IP' }));
        } else {
          secBadges.push(
            el('span', {
              className: 'status-chip chip-ok',
              title: r.allow_cidrs_csv,
              text: `${r.allow_cidrs_count} CIDR${r.allow_cidrs_count === 1 ? '' : 's'}`,
            })
          );
        }
        if (!r.preserve_host) {
          secBadges.push(el('span', { className: 'status-chip chip-violet', text: 'Rewrite Host' }));
        }

        return el(
          'tr',
          {
            'data-search': `${r.name} ${r.client_name} ${r.hostname} ${r.target_host} ${r.target_port} ${r.allow_cidrs_csv} ${r.status}`,
            'data-status-kind': r.status_kind,
          },
          [
            el('td', {}, [
              el('div', { className: 'cell-stack' }, [
                el('span', { className: 'cell-title', text: r.name }),
                el('span', { className: 'cell-sub', text: r.client_name }),
              ]),
            ]),
            el('td', {}, [
              el('div', { className: 'cell-actions' }, [
                el('span', { className: 'proto-tag proto-https', text: 'HTTPS' }),
                el('code', { text: r.hostname }),
                el('button', {
                  type: 'button',
                  className: 'ghost xs',
                  'data-copy-text': `https://${r.hostname}`,
                  'data-copy-label': 'URL copied',
                  text: 'Copy',
                }),
              ]),
            ]),
            el('td', {}, [el('code', { text: `http://${r.target_host}:${r.target_port}` })]),
            el('td', {}, [el('div', { className: 'cell-actions' }, secBadges)]),
            el('td', {}, [makeStatusChip(r.status_kind, r.status, r.status_kind === 'ok')]),
            el('td', {
              className: 'mono small muted',
              title: `${r.rx_bytes} B RX / ${r.tx_bytes} B TX`,
              text: `${r.rx_human} / ${r.tx_human}`,
            }),
            el('td', {}, [
              el(
                'button',
                {
                  type: 'button',
                  role: 'switch',
                  'aria-checked': String(r.enabled),
                  'aria-label': `Toggle HTTPS route ${r.hostname}`,
                  className: `toggle-switch ${r.enabled ? 'is-on' : ''}`,
                  'data-https-action': 'toggle',
                  'data-id': r.id,
                  'data-enabled': String(!r.enabled),
                },
                [el('span', { className: 'toggle-knob' })]
              ),
            ]),
            el('td', {}, [
              el('div', { className: 'cell-actions' }, [
                el('button', {
                  type: 'button',
                  className: 'secondary sm',
                  'data-https-action': 'edit',
                  'data-id': r.id,
                  'data-name': r.name,
                  'data-client-id': r.client_id,
                  'data-hostname': r.hostname,
                  'data-thost': r.target_host,
                  'data-tport': String(r.target_port),
                  'data-cidrs': r.allow_cidrs_csv,
                  'data-preserve-host': String(r.preserve_host),
                  'data-max-conns': String(r.max_conns),
                  'data-enabled': String(r.enabled),
                  text: 'Edit',
                }),
                el('button', {
                  type: 'button',
                  className: 'danger sm',
                  'data-https-action': 'delete',
                  'data-id': r.id,
                  'data-name': r.hostname,
                  text: 'Delete',
                }),
              ]),
            ]),
          ]
        );
      })
    );

    wrap.replaceChildren(
      el('div', { className: 'table-wrap' }, [
        el('table', { id: 'https-table' }, [
          el('thead', {}, [
            el('tr', {}, [
              el('th', { text: 'Route & Node' }),
              el('th', { text: 'Public Domain' }),
              el('th', { text: 'Upstream Service' }),
              el('th', { text: 'Access & Headers' }),
              el('th', { text: 'Status' }),
              el('th', { text: 'Traffic' }),
              el('th', { text: 'Enabled' }),
              el('th', { text: 'Actions' }),
            ]),
          ]),
          tbody,
        ]),
      ])
    );
    applyHttpsFilters();
  }

  let refreshTimer = null;
  let snapshotSequence = 0;
  let appliedSnapshotSequence = 0;
  async function refreshSnapshot() {
    if (!IS_AUTHED) return null;
    const sequence = ++snapshotSequence;
    try {
      const snap = await api('/api/v1/snapshot');
      if (sequence < appliedSnapshotSequence) return snap;
      appliedSnapshotSequence = sequence;
      cachedSnapshot = snap;
      updateShellCounters(snap.dashboard);
      if (PAGE === 'dashboard') {
        updateDashboardKpis(snap.dashboard);
        renderTopology(snap);
        renderDashboardTables(snap);
      } else if (PAGE === 'clients') {
        renderClientsTable(snap);
        renderClientsPropositionsSection(snap);
        renderClientDetailPage(snap);
      } else if (PAGE === 'forwards') {
        renderForwardsTable(snap);
      } else if (PAGE === 'https') {
        renderHttpsTable(snap);
      }
      return snap;
    } catch {
      return null;
    }
  }

  function scheduleSnapshotRefresh() {
    // Do not postpone the refresh indefinitely under a busy event stream.
    if (refreshTimer !== null) return;
    refreshTimer = window.setTimeout(() => {
      refreshTimer = null;
      refreshSnapshot();
    }, 250);
  }

  // --------------------------------------------------------------------------
  // Global SSE Telemetry Connection (all authenticated pages)
  // --------------------------------------------------------------------------
  const sseBadge = document.getElementById('sse-indicator');
  if (IS_AUTHED && sseBadge && typeof EventSource !== 'undefined') {
    const setSseState = (ok, label) => {
      sseBadge.className = `status-chip ${ok ? 'chip-ok' : 'chip-warn'}`;
      sseBadge.replaceChildren(el('span', { className: ok ? 'pulse-dot' : 'dot' }), label);
    };

    const es = new EventSource('/api/v1/events');
    es.addEventListener('open', () => {
      setSseState(true, 'Live Telemetry');
      scheduleSnapshotRefresh();
    });
    es.addEventListener('error', () => {
      setSseState(false, 'Reconnecting');
      if (es.readyState === EventSource.CLOSED) {
        // A 401 on reconnect can end EventSource without a terminal event.
        // The normal API auth handler redirects only on confirmed expiry.
        api('/api/v1/auth/me').catch(() => {});
      }
    });
    es.addEventListener('resync', scheduleSnapshotRefresh);
    es.addEventListener('session-expired', () => {
      es.close();
      setSseState(false, 'Session expired');
      location.href = '/login';
    });
    es.addEventListener('event', () => {
      scheduleSnapshotRefresh();
    });
    es.addEventListener('stats', (e) => {
      setSseState(true, 'Live Telemetry');
      let d;
      try {
        d = JSON.parse(e.data);
      } catch {
        return;
      }
      updateShellCounters(d);
      if (PAGE === 'dashboard') {
        updateDashboardKpis(d);
        pushTrafficSample(d.total_rx_bytes, d.total_tx_bytes);
      }
    });

    if (PAGE === 'dashboard') {
      renderSparkline();
      refreshSnapshot();
    }
  }

  // --------------------------------------------------------------------------
  // Command Palette (Ctrl+K / Cmd+K)
  // --------------------------------------------------------------------------
  const cmdDialog = document.getElementById('cmd-palette');
  const cmdTrigger = document.getElementById('cmd-trigger');
  const cmdInput = document.getElementById('cmd-input');
  const cmdList = document.getElementById('cmd-list');
  let cmdActiveIdx = 0;
  let cmdItems = [];

  function buildCommandItems() {
    const items = [
      { title: 'Overview / Mission Control', sub: 'Page · /', badge: 'NAV', run: () => { location.href = '/'; } },
      { title: 'Client Nodes', sub: 'Page · /clients', badge: 'NAV', run: () => { location.href = '/clients'; } },
      { title: 'Port Forwards (TCP / UDP)', sub: 'Page · /forwards', badge: 'NAV', run: () => { location.href = '/forwards'; } },
      { title: 'HTTPS Reverse Proxy', sub: 'Page · /https', badge: 'NAV', run: () => { location.href = '/https'; } },
      { title: 'Audit Log', sub: 'Page · /audit', badge: 'NAV', run: () => { location.href = '/audit'; } },
      { title: 'System Settings', sub: 'Page · /settings', badge: 'NAV', run: () => { location.href = '/settings'; } },
      { title: 'Register New Client Node', sub: 'Quick Action', badge: 'NEW', run: () => { location.href = '/clients#new'; } },
      { title: 'Create New Forward Rule', sub: 'Quick Action', badge: 'NEW', run: () => { if (PAGE === 'forwards') openForwardModal(null); else location.href = '/forwards#new'; } },
      { title: 'Create New HTTPS Route', sub: 'Quick Action', badge: 'NEW', run: () => { if (PAGE === 'https') openHttpsModal(null); else location.href = '/https#new'; } },
      { title: 'Toggle Dark / Daylight Theme', sub: 'Appearance', badge: 'UI', run: toggleTheme },
      { title: 'Sign Out', sub: 'End current admin session', badge: 'AUTH', run: doLogout },
    ];

    if (cachedSnapshot) {
      if (cachedSnapshot.server && cachedSnapshot.server.spki_fingerprint) {
        items.push({
          title: 'Copy TLS SPKI Fingerprint',
          sub: cachedSnapshot.server.spki_fingerprint,
          badge: 'COPY',
          run: () => copyText(cachedSnapshot.server.spki_fingerprint, 'SPKI fingerprint copied'),
        });
      }
      for (const c of cachedSnapshot.clients || []) {
        const propNote = c.propositions_count > 0 ? ` · ${c.propositions_count} proposed` : '';
        items.push({
          title: `Node: ${c.name}`,
          sub: `${c.online ? `Online (${c.rtt_ms}ms)` : 'Offline'} · ${c.last_ip}${propNote}`,
          badge: 'NODE',
          run: () => { location.href = `/clients/${encodeURIComponent(c.id)}`; },
        });
      }
      for (const f of cachedSnapshot.forwards || []) {
        items.push({
          title: `Forward: ${f.name}`,
          sub: `${f.proto.toUpperCase()} :${f.public_port} → ${f.target_host}:${f.target_port} (${f.status})`,
          badge: 'FWD',
          run: () => { location.href = '/forwards'; },
        });
      }
      for (const r of cachedSnapshot.https_routes || []) {
        items.push({
          title: `HTTPS: ${r.hostname}`,
          sub: `${r.name} → ${r.target_host}:${r.target_port} (${r.status})`,
          badge: 'TLS',
          run: () => { location.href = '/https'; },
        });
      }
    }
    return items;
  }

  function renderCommandList() {
    if (!cmdList || !cmdInput) return;
    const q = cmdInput.value.trim().toLowerCase();
    const all = buildCommandItems();
    cmdItems = q
      ? all.filter((it) => `${it.title} ${it.sub} ${it.badge}`.toLowerCase().includes(q))
      : all;
    if (cmdActiveIdx >= cmdItems.length) cmdActiveIdx = 0;

    if (!cmdItems.length) {
      cmdList.replaceChildren(el('div', { className: 'empty-state' }, [el('p', { className: 'empty-state-desc', text: 'No matching commands or resources.' })]));
      return;
    }

    cmdList.replaceChildren(
      ...cmdItems.map((item, idx) => {
        const btn = el(
          'button',
          {
            type: 'button',
            className: `palette-item ${idx === cmdActiveIdx ? 'is-active' : ''}`,
            role: 'option',
          },
          [
            el('span', { className: 'palette-item-left' }, [
              el('span', { text: item.title }),
              el('span', { className: 'palette-item-sub', text: item.sub }),
            ]),
            el('kbd', { text: item.badge }),
          ]
        );
        btn.addEventListener('click', () => {
          cmdDialog.close();
          item.run();
        });
        return btn;
      })
    );
  }

  async function openCommandPalette() {
    if (!cmdDialog || !cmdInput) return;
    cmdInput.value = '';
    cmdActiveIdx = 0;
    renderCommandList();
    cmdDialog.showModal();
    cmdInput.focus();
    if (!cachedSnapshot) {
      await refreshSnapshot();
      renderCommandList();
    }
  }

  if (cmdTrigger && cmdDialog) {
    cmdTrigger.addEventListener('click', openCommandPalette);
    cmdInput.addEventListener('input', () => {
      cmdActiveIdx = 0;
      renderCommandList();
    });
    cmdInput.addEventListener('keydown', (e) => {
      if (e.key === 'ArrowDown') {
        e.preventDefault();
        if (cmdItems.length) cmdActiveIdx = (cmdActiveIdx + 1) % cmdItems.length;
        renderCommandList();
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        if (cmdItems.length) cmdActiveIdx = (cmdActiveIdx - 1 + cmdItems.length) % cmdItems.length;
        renderCommandList();
      } else if (e.key === 'Enter' && cmdItems[cmdActiveIdx]) {
        e.preventDefault();
        const chosen = cmdItems[cmdActiveIdx];
        cmdDialog.close();
        chosen.run();
      }
    });
    cmdDialog.addEventListener('click', (e) => {
      if (e.target === cmdDialog) cmdDialog.close();
    });
  }

  document.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
      if (cmdDialog) {
        e.preventDefault();
        if (cmdDialog.open) cmdDialog.close();
        else openCommandPalette();
      }
    } else if (e.key === 'Escape') {
      setSidebarOpen(false);
    }
  });

  // --------------------------------------------------------------------------
  // Clients Page
  // --------------------------------------------------------------------------
  let clientStateFilter = 'all';

  function applyClientFilters() {
    const searchEl = document.getElementById('client-search');
    const q = (searchEl ? searchEl.value : '').trim().toLowerCase();
    document.querySelectorAll('#clients-table tbody tr[data-search]').forEach((row) => {
      const matchQ = !q || (row.getAttribute('data-search') || '').toLowerCase().includes(q);
      const matchS = clientStateFilter === 'all' || row.getAttribute('data-state') === clientStateFilter;
      row.classList.toggle('is-hidden', !(matchQ && matchS));
    });
  }

  const createClientForm = document.getElementById('create-client-form');
  const clientDetailRoot = document.getElementById('client-detail-root');
  if (createClientForm || clientDetailRoot) {
    let lastRawToken = '';
    let lastToml = '';
    let lastClientName = 'client';
    const tokenBox = document.getElementById('token-box');
    const tokenSnippet = document.getElementById('token-snippet');
    const copyRawBtn = document.getElementById('copy-raw-token-btn');
    const dlTomlBtn = document.getElementById('download-toml-btn');
    const dismissTokenBtn = document.getElementById('dismiss-token-btn');

    if (createClientForm && location.hash === '#new') {
      const inp = document.getElementById('client-name');
      if (inp) inp.focus();
    }

    function revealToken(toml, rawToken, heading, clientName) {
      lastRawToken = rawToken || '';
      lastToml = toml || '';
      lastClientName = (clientName || 'client').replace(/[^a-zA-Z0-9._-]+/g, '-');
      if (tokenSnippet) tokenSnippet.textContent = toml;
      const titleEl = document.getElementById('token-panel-title');
      if (titleEl && heading) titleEl.textContent = heading;
      if (tokenBox) tokenBox.classList.remove('is-hidden');
    }

    if (copyRawBtn) {
      copyRawBtn.addEventListener('click', () => {
        if (lastRawToken) copyText(lastRawToken, 'Raw token copied');
      });
    }
    if (dlTomlBtn) {
      dlTomlBtn.addEventListener('click', () => {
        if (lastToml) {
          downloadTextFile(`${lastClientName}-client.toml`, lastToml);
          showToast(`Downloaded ${lastClientName}-client.toml`, 'ok');
        }
      });
    }
    if (dismissTokenBtn && tokenBox) {
      dismissTokenBtn.addEventListener('click', () => tokenBox.classList.add('is-hidden'));
    }

    if (createClientForm) {
      createClientForm.addEventListener('submit', async (e) => {
        e.preventDefault();
        const msg = document.getElementById('client-msg');
        const nameInput = document.getElementById('client-name');
        msg.textContent = '';
        msg.className = 'msg';
        try {
          const res = await api('/api/v1/clients', 'POST', { name: nameInput.value.trim() });
          revealToken(
            res.client_toml,
            res.token,
            `Node "${res.name}" provisioned — save credentials now (shown once)`,
            res.name
          );
          nameInput.value = '';
          showToast(`Client node "${res.name}" created`, 'ok');
          await refreshSnapshot();
        } catch (err) {
          msg.className = 'msg err';
          msg.textContent = err.message;
        }
      });
    }

    const renameModal = document.getElementById('rename-client-modal');
    const renameForm = document.getElementById('rename-client-form');
    if (renameForm && renameModal) {
      renameForm.addEventListener('submit', async (e) => {
        e.preventDefault();
        const id = document.getElementById('rename-client-id').value;
        const name = document.getElementById('rename-client-name').value.trim();
        try {
          await api(`/api/v1/clients/${encodeURIComponent(id)}`, 'PATCH', { name });
          renameModal.close('confirm');
          showToast(`Renamed node to "${name}"`, 'ok');
          await refreshSnapshot();
        } catch (err) {
          showToast(err.message, 'err');
        }
      });
    }

    const propModal = document.getElementById('prop-accept-modal');
    const propForm = document.getElementById('prop-accept-form');

    function updatePropPreview() {
      const out = document.getElementById('pa-route-preview');
      if (!out) return;
      const bind = (document.getElementById('pa-bind').value || '0.0.0.0').trim();
      const pub = (document.getElementById('pa-pub').value || '????').trim();
      const proto = (document.getElementById('pa-proto').value || 'tcp').toUpperCase();
      const nodeLabel = (document.getElementById('pa-client-name').value || 'node').trim();
      const thost = (document.getElementById('pa-thost').value || 'localhost').trim();
      const tport = (document.getElementById('pa-tport').value || '????').trim();
      out.textContent = `${bind}:${pub} (${proto}) → ${nodeLabel} → ${thost}:${tport}`;
    }

    function openPropModal(data) {
      if (!propModal || !propForm) return;
      document.getElementById('pa-client-id').value = data.clientId || '';
      document.getElementById('pa-client-name').value = data.clientName || 'node';
      document.getElementById('pa-name').value = data.name || '';
      document.getElementById('pa-proto').value = data.proto || 'tcp';
      document.getElementById('pa-bind').value = '0.0.0.0';
      document.getElementById('pa-pub').value = data.pub || '';
      document.getElementById('pa-thost').value = data.thost || 'localhost';
      document.getElementById('pa-tport').value = data.tport || '';
      document.getElementById('pa-allow-cidrs').value = '';
      const msg = document.getElementById('pa-msg');
      if (msg) {
        msg.textContent = '';
        msg.className = 'msg';
      }
      updatePropPreview();
      propModal.showModal();
    }

    if (propForm && propModal) {
      ['pa-bind', 'pa-pub', 'pa-proto', 'pa-thost', 'pa-tport'].forEach((fid) => {
        const node = document.getElementById(fid);
        if (node) {
          node.addEventListener('input', updatePropPreview);
          node.addEventListener('change', updatePropPreview);
        }
      });

      propForm.addEventListener('submit', async (e) => {
        e.preventDefault();
        const cid = document.getElementById('pa-client-id').value.trim();
        const bindAddr = document.getElementById('pa-bind').value.trim();
        const allowCidrs = parseList(document.getElementById('pa-allow-cidrs').value);
        if (!isLoopbackBind(bindAddr) && allowCidrs.length === 0) {
          const ok = await confirmAction({
            title: 'Public Exposure Confirmation',
            message:
              'This proposed forward binds on a non-loopback address and accepts traffic from any source IP. Continue if the local service is secured for public access.',
            confirmLabel: 'Create Public Forward',
            danger: true,
          });
          if (!ok) return;
        }
        const msg = document.getElementById('pa-msg');
        msg.textContent = '';
        msg.className = 'msg';
        try {
          const res = await api(`/api/v1/clients/${encodeURIComponent(cid)}/propositions/accept`, 'POST', {
            name: document.getElementById('pa-name').value.trim(),
            proto: document.getElementById('pa-proto').value,
            bind_addr: bindAddr,
            public_port: Number(document.getElementById('pa-pub').value),
            target_host: document.getElementById('pa-thost').value.trim(),
            target_port: Number(document.getElementById('pa-tport').value),
            allow_cidrs: allowCidrs,
          });
          propModal.close('confirm');
          showToast(`Forward "${res.name}" created on :${res.public_port}`, 'ok');
          await refreshSnapshot();
        } catch (err) {
          msg.className = 'msg err';
          msg.textContent = err.message;
        }
      });
    }

    document.addEventListener('click', async (e) => {
      const filterBtn = e.target.closest('[data-client-filter]');
      if (filterBtn) {
        clientStateFilter = filterBtn.getAttribute('data-client-filter') || 'all';
        document.querySelectorAll('[data-client-filter]').forEach((b) =>
          b.classList.toggle('active', b === filterBtn)
        );
        applyClientFilters();
        return;
      }

      const propBtn = e.target.closest('[data-prop-action]');
      if (propBtn) {
        const action = propBtn.getAttribute('data-prop-action');
        const cid = propBtn.getAttribute('data-client-id');
        try {
          if (action === 'accept') {
            const name = propBtn.getAttribute('data-name') || '';
            const proto = propBtn.getAttribute('data-proto') || 'tcp';
            const pub = Number(propBtn.getAttribute('data-pub'));
            const thost = propBtn.getAttribute('data-thost') || 'localhost';
            const tport = Number(propBtn.getAttribute('data-tport'));
            const cname = propBtn.getAttribute('data-client-name') || cid;
            const ok = await confirmAction({
              title: 'Accept Port Forwarding Proposition',
              message: `Bind public port :${pub} (${proto.toUpperCase()}) on 0.0.0.0 and forward to ${thost}:${tport} on "${cname}"?`,
              confirmLabel: `Forward :${pub}`,
              danger: false,
            });
            if (!ok) return;
            const res = await api(`/api/v1/clients/${encodeURIComponent(cid)}/propositions/accept`, 'POST', {
              name,
              proto,
              bind_addr: '0.0.0.0',
              public_port: pub,
              target_host: thost,
              target_port: tport,
              allow_cidrs: [],
            });
            showToast(`Forward "${res.name}" active on :${res.public_port}`, 'ok');
            await refreshSnapshot();
          } else if (action === 'customize') {
            openPropModal({
              clientId: cid,
              clientName: propBtn.getAttribute('data-client-name') || '',
              name: propBtn.getAttribute('data-name') || '',
              proto: propBtn.getAttribute('data-proto') || 'tcp',
              pub: propBtn.getAttribute('data-pub') || '',
              thost: propBtn.getAttribute('data-thost') || 'localhost',
              tport: propBtn.getAttribute('data-tport') || '',
            });
          } else if (action === 'dismiss') {
            await api(`/api/v1/clients/${encodeURIComponent(cid)}/propositions/dismiss`, 'POST', {
              proto: propBtn.getAttribute('data-proto') || 'tcp',
              target_host: propBtn.getAttribute('data-thost') || '',
              target_port: Number(propBtn.getAttribute('data-tport')),
            });
            showToast('Proposition dismissed', 'ok');
            await refreshSnapshot();
          } else if (action === 'reset-dismissed') {
            await api(`/api/v1/clients/${encodeURIComponent(cid)}/propositions/dismiss`, 'POST', {
              reset: true,
            });
            showToast('Restored dismissed propositions', 'ok');
            await refreshSnapshot();
          }
        } catch (err) {
          showToast(err.message, 'err');
        }
        return;
      }

      const cdFwdBtn = e.target.closest('[data-cd-fwd-action]');
      if (cdFwdBtn) {
        const action = cdFwdBtn.getAttribute('data-cd-fwd-action');
        const fid = cdFwdBtn.getAttribute('data-id');
        try {
          if (action === 'toggle') {
            const enabled = cdFwdBtn.getAttribute('data-enabled') === 'true';
            await api(`/api/v1/forwards/${encodeURIComponent(fid)}/toggle`, 'POST', { enabled });
            showToast(`Forward ${enabled ? 'enabled' : 'disabled'}`, 'ok');
            await refreshSnapshot();
          } else if (action === 'delete') {
            const fname = cdFwdBtn.getAttribute('data-name') || fid;
            const ok = await confirmAction({
              title: 'Delete Forward Rule',
              message: `Unbind and permanently delete forward rule "${fname}"?`,
              confirmLabel: 'Delete Rule',
              danger: true,
            });
            if (!ok) return;
            await api(`/api/v1/forwards/${encodeURIComponent(fid)}`, 'DELETE');
            showToast(`Deleted forward "${fname}"`, 'ok');
            await refreshSnapshot();
          }
        } catch (err) {
          showToast(err.message, 'err');
        }
        return;
      }

      const btn = e.target.closest('[data-client-action]');
      if (!btn) return;
      const action = btn.getAttribute('data-client-action');
      const id = btn.getAttribute('data-id');
      const name = btn.getAttribute('data-name') || id;

      try {
        if (action === 'toggle') {
          const enabled = btn.getAttribute('data-enabled') === 'true';
          await api(`/api/v1/clients/${encodeURIComponent(id)}`, 'PATCH', { enabled });
          showToast(`Node "${name}" ${enabled ? 'enabled' : 'disabled'}`, 'ok');
          await refreshSnapshot();
        } else if (action === 'rename' && renameModal) {
          document.getElementById('rename-client-id').value = id;
          document.getElementById('rename-client-name').value = name;
          renameModal.showModal();
        } else if (action === 'rotate') {
          const ok = await confirmAction({
            title: 'Rotate Client Key',
            message: `Generate a new token for "${name}" and disconnect any active tunnel session?`,
            confirmLabel: 'Rotate Key',
            danger: true,
          });
          if (!ok) return;
          const res = await api(`/api/v1/clients/${encodeURIComponent(id)}/rotate-token`, 'POST');
          revealToken(
            res.client_toml,
            res.token,
            `Key rotated for "${name}" — update client.toml now (shown once)`,
            name
          );
          showToast(`Key rotated for "${name}"`, 'ok');
          await refreshSnapshot();
        } else if (action === 'delete') {
          const ok = await confirmAction({
            title: 'Delete Client Node',
            message: `Permanently delete node "${name}" and all of its forward rules and HTTPS routes?`,
            confirmLabel: 'Delete Node',
            danger: true,
          });
          if (!ok) return;
          await api(`/api/v1/clients/${encodeURIComponent(id)}`, 'DELETE');
          showToast(`Deleted node "${name}"`, 'ok');
          if (clientDetailRoot) {
            location.href = '/clients';
          } else {
            await refreshSnapshot();
          }
        }
      } catch (err) {
        showToast(err.message, 'err');
      }
    });

    const clientSearch = document.getElementById('client-search');
    if (clientSearch) clientSearch.addEventListener('input', applyClientFilters);
    const propSearch = document.getElementById('prop-search');
    if (propSearch) propSearch.addEventListener('input', applyClientDetailPropFilter);
  }

  // --------------------------------------------------------------------------
  // Forwards Page (Guided Unified Modal + Live Route Preview + Zero Reload)
  // --------------------------------------------------------------------------
  let fwdProtoFilter = 'all';

  function applyForwardFilters() {
    const searchEl = document.getElementById('fwd-search');
    const statusEl = document.getElementById('fwd-status-filter');
    const q = (searchEl ? searchEl.value : '').trim().toLowerCase();
    const status = statusEl ? statusEl.value : 'all';
    document.querySelectorAll('#forwards-table tbody tr[data-search]').forEach((row) => {
      const matchQ = !q || (row.getAttribute('data-search') || '').toLowerCase().includes(q);
      const matchProto = fwdProtoFilter === 'all' || row.getAttribute('data-proto') === fwdProtoFilter;
      const matchStatus = status === 'all' || row.getAttribute('data-status-kind') === status;
      row.classList.toggle('is-hidden', !(matchQ && matchProto && matchStatus));
    });
  }

  const fwdModal = document.getElementById('fwd-modal');
  const fwdForm = document.getElementById('fwd-form');

  function updateForwardPreview() {
    const out = document.getElementById('fwd-route-preview');
    if (!out) return;
    const bind = (document.getElementById('f-bind').value || '0.0.0.0').trim();
    const pub = (document.getElementById('f-pub').value || '????').trim();
    const proto = (document.getElementById('f-proto').value || 'tcp').toUpperCase();
    const sel = document.getElementById('f-client');
    const nodeLabel = sel && sel.selectedOptions[0] ? sel.selectedOptions[0].textContent.split(' (')[0] : 'node';
    const thost = (document.getElementById('f-thost').value || 'localhost').trim();
    const tport = (document.getElementById('f-tport').value || '????').trim();
    out.textContent = `${bind}:${pub} (${proto}) → ${nodeLabel} → ${thost}:${tport}`;
  }

  function openForwardModal(editData) {
    if (!fwdModal || !fwdForm) return;
    const isEdit = Boolean(editData);
    document.getElementById('fwd-modal-title').textContent = isEdit ? 'Edit Forward Rule' : 'New Forward Rule';
    document.getElementById('fwd-submit-btn').textContent = isEdit ? 'Save Changes' : 'Create Forward Rule';
    const presets = document.getElementById('fwd-presets-wrap');
    if (presets) presets.classList.toggle('is-hidden', isEdit);

    document.getElementById('f-id').value = isEdit ? editData.id : '';
    document.getElementById('f-name').value = isEdit ? editData.name : '';
    if (isEdit && editData.clientId) document.getElementById('f-client').value = editData.clientId;
    document.getElementById('f-proto').value = isEdit ? editData.proto : 'tcp';
    document.getElementById('f-bind').value = isEdit ? editData.bind : '0.0.0.0';
    document.getElementById('f-pub').value = isEdit ? editData.pub : '';
    document.getElementById('f-thost').value = isEdit ? editData.thost : 'localhost';
    document.getElementById('f-tport').value = isEdit ? editData.tport : '';
    document.getElementById('f-allow-cidrs').value = isEdit ? editData.cidrs : '';
    document.getElementById('f-proxy').value = isEdit ? editData.proxy : 'off';
    document.getElementById('f-max-conns').value = isEdit ? editData.maxConns : '';
    document.getElementById('f-udp-idle').value = isEdit ? editData.udpIdle : '';
    document.getElementById('f-unbind-offline').checked = isEdit ? editData.unbindOffline : false;
    document.getElementById('f-enabled').checked = isEdit ? editData.enabled : true;

    const msg = document.getElementById('fwd-msg');
    if (msg) {
      msg.textContent = '';
      msg.className = 'msg';
    }
    updateForwardPreview();
    fwdModal.showModal();
  }

  if (fwdForm && fwdModal) {
    const openCreateFwdBtn = document.getElementById('open-create-fwd-btn');
    if (openCreateFwdBtn) openCreateFwdBtn.addEventListener('click', () => openForwardModal(null));

    if (location.hash === '#new' && openCreateFwdBtn) {
      openForwardModal(null);
    }

    ['f-bind', 'f-pub', 'f-proto', 'f-client', 'f-thost', 'f-tport'].forEach((id) => {
      const node = document.getElementById(id);
      if (node) {
        node.addEventListener('input', updateForwardPreview);
        node.addEventListener('change', updateForwardPreview);
      }
    });

    fwdForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const id = document.getElementById('f-id').value.trim();
      const allowCidrs = parseList(document.getElementById('f-allow-cidrs').value);
      const bindAddr = document.getElementById('f-bind').value.trim();

      if (!id && !isLoopbackBind(bindAddr) && allowCidrs.length === 0) {
        const ok = await confirmAction({
          title: 'Public Exposure Confirmation',
          message:
            'This forward binds on a non-loopback address and accepts traffic from any source IP. Continue if the target service is secured for public access.',
          confirmLabel: 'Create Public Forward',
          danger: true,
        });
        if (!ok) return;
      }

      const msg = document.getElementById('fwd-msg');
      msg.textContent = '';
      msg.className = 'msg';
      const maxConnsRaw = document.getElementById('f-max-conns').value.trim();
      const udpIdleRaw = document.getElementById('f-udp-idle').value.trim();

      const payload = {
        name: document.getElementById('f-name').value.trim(),
        client_id: document.getElementById('f-client').value,
        proto: document.getElementById('f-proto').value,
        bind_addr: bindAddr,
        public_port: Number(document.getElementById('f-pub').value),
        target_host: document.getElementById('f-thost').value.trim(),
        target_port: Number(document.getElementById('f-tport').value),
        proxy_protocol: document.getElementById('f-proxy').value,
        allow_cidrs: allowCidrs,
        max_conns: maxConnsRaw ? Number(maxConnsRaw) : null,
        udp_idle_secs: udpIdleRaw ? Number(udpIdleRaw) : null,
        unbind_when_offline: document.getElementById('f-unbind-offline').checked,
        enabled: document.getElementById('f-enabled').checked,
      };

      try {
        if (id) {
          await api(`/api/v1/forwards/${encodeURIComponent(id)}`, 'PATCH', payload);
          showToast('Forward rule updated', 'ok');
        } else {
          await api('/api/v1/forwards', 'POST', payload);
          showToast('Forward rule created & bound live', 'ok');
        }
        fwdModal.close('confirm');
        await refreshSnapshot();
      } catch (err) {
        msg.className = 'msg err';
        msg.textContent = err.message;
      }
    });

    document.addEventListener('click', async (e) => {
      const preset = e.target.closest('[data-fwd-preset]');
      if (preset) {
        document.getElementById('f-name').value = preset.getAttribute('data-pname') || '';
        document.getElementById('f-proto').value = preset.getAttribute('data-pproto') || 'tcp';
        document.getElementById('f-pub').value = preset.getAttribute('data-ppub') || '';
        document.getElementById('f-tport').value = preset.getAttribute('data-ptport') || '';
        updateForwardPreview();
        return;
      }

      const protoTab = e.target.closest('[data-fwd-proto]');
      if (protoTab) {
        fwdProtoFilter = protoTab.getAttribute('data-fwd-proto') || 'all';
        document.querySelectorAll('[data-fwd-proto]').forEach((b) =>
          b.classList.toggle('active', b === protoTab)
        );
        applyForwardFilters();
        return;
      }

      const btn = e.target.closest('[data-fwd-action]');
      if (!btn) return;
      const action = btn.getAttribute('data-fwd-action');
      const id = btn.getAttribute('data-id');

      try {
        if (action === 'toggle') {
          const enabled = btn.getAttribute('data-enabled') === 'true';
          await api(`/api/v1/forwards/${encodeURIComponent(id)}/toggle`, 'POST', { enabled });
          showToast(`Forward ${enabled ? 'enabled' : 'disabled'}`, 'ok');
          await refreshSnapshot();
        } else if (action === 'edit') {
          openForwardModal({
            id,
            name: btn.getAttribute('data-name') || '',
            clientId: btn.getAttribute('data-client-id') || '',
            proto: btn.getAttribute('data-proto') || 'tcp',
            bind: btn.getAttribute('data-bind') || '0.0.0.0',
            pub: btn.getAttribute('data-pub') || '',
            thost: btn.getAttribute('data-thost') || 'localhost',
            tport: btn.getAttribute('data-tport') || '',
            proxy: btn.getAttribute('data-proxy') || 'off',
            cidrs: btn.getAttribute('data-cidrs') || '',
            maxConns: btn.getAttribute('data-max-conns') || '',
            udpIdle: btn.getAttribute('data-udp-idle') || '',
            unbindOffline: btn.getAttribute('data-unbind-offline') === 'true',
            enabled: btn.getAttribute('data-enabled') === 'true',
          });
        } else if (action === 'delete') {
          const name = btn.getAttribute('data-name') || id;
          const ok = await confirmAction({
            title: 'Delete Forward Rule',
            message: `Unbind and permanently delete forward rule "${name}"?`,
            confirmLabel: 'Delete Rule',
            danger: true,
          });
          if (!ok) return;
          await api(`/api/v1/forwards/${encodeURIComponent(id)}`, 'DELETE');
          showToast(`Deleted forward "${name}"`, 'ok');
          await refreshSnapshot();
        }
      } catch (err) {
        showToast(err.message, 'err');
      }
    });

    const fwdSearch = document.getElementById('fwd-search');
    const fwdStatusFilter = document.getElementById('fwd-status-filter');
    if (fwdSearch) fwdSearch.addEventListener('input', applyForwardFilters);
    if (fwdStatusFilter) fwdStatusFilter.addEventListener('change', applyForwardFilters);
  }

  // --------------------------------------------------------------------------
  // HTTPS Reverse Proxy Page (Unified Modal + Presets + Zero Reload)
  // --------------------------------------------------------------------------
  function applyHttpsFilters() {
    const searchEl = document.getElementById('https-search');
    const statusEl = document.getElementById('https-status-filter');
    const q = (searchEl ? searchEl.value : '').trim().toLowerCase();
    const st = statusEl ? statusEl.value : 'all';
    document.querySelectorAll('#https-table tbody tr[data-search]').forEach((row) => {
      const matchQ = !q || (row.getAttribute('data-search') || '').toLowerCase().includes(q);
      const matchSt = st === 'all' || row.getAttribute('data-status-kind') === st;
      row.classList.toggle('is-hidden', !(matchQ && matchSt));
    });
  }

  const httpsModal = document.getElementById('https-modal');
  const httpsForm = document.getElementById('https-form');

  function updateHttpsPreview() {
    const out = document.getElementById('https-route-preview');
    if (!out) return;
    const host = (document.getElementById('hr-hostname').value || 'app.example.com').trim();
    const sel = document.getElementById('hr-client');
    const nodeLabel = sel && sel.selectedOptions[0] ? sel.selectedOptions[0].textContent.split(' (')[0] : 'node';
    const thost = (document.getElementById('hr-thost').value || 'localhost').trim();
    const tport = (document.getElementById('hr-tport').value || '3000').trim();
    out.textContent = `https://${host} → TLS 1.3 → ${nodeLabel} → http://${thost}:${tport}`;
  }

  function openHttpsModal(editData) {
    if (!httpsModal || !httpsForm) return;
    const isEdit = Boolean(editData);
    document.getElementById('https-modal-title').textContent = isEdit ? 'Edit HTTPS Domain Route' : 'New HTTPS Domain Route';
    document.getElementById('https-submit-btn').textContent = isEdit ? 'Save Changes' : 'Create HTTPS Route';
    const presets = document.getElementById('https-presets-wrap');
    if (presets) presets.classList.toggle('is-hidden', isEdit);

    document.getElementById('hr-id').value = isEdit ? editData.id : '';
    document.getElementById('hr-name').value = isEdit ? editData.name : '';
    if (isEdit && editData.clientId) document.getElementById('hr-client').value = editData.clientId;
    document.getElementById('hr-hostname').value = isEdit ? editData.hostname : '';
    document.getElementById('hr-thost').value = isEdit ? editData.thost : 'localhost';
    document.getElementById('hr-tport').value = isEdit ? editData.tport : '';
    document.getElementById('hr-allow-cidrs').value = isEdit ? editData.cidrs : '';
    document.getElementById('hr-max-conns').value = isEdit ? editData.maxConns : '';
    document.getElementById('hr-preserve-host').checked = isEdit ? editData.preserveHost : true;
    document.getElementById('hr-enabled').checked = isEdit ? editData.enabled : true;

    const msg = document.getElementById('https-msg');
    if (msg) {
      msg.textContent = '';
      msg.className = 'msg';
    }
    updateHttpsPreview();
    httpsModal.showModal();
  }

  if (httpsForm && httpsModal) {
    const openCreateHttpsBtn = document.getElementById('open-create-https-btn');
    if (openCreateHttpsBtn) openCreateHttpsBtn.addEventListener('click', () => openHttpsModal(null));

    if (location.hash === '#new' && openCreateHttpsBtn) {
      openHttpsModal(null);
    }

    ['hr-hostname', 'hr-client', 'hr-thost', 'hr-tport'].forEach((id) => {
      const node = document.getElementById(id);
      if (node) {
        node.addEventListener('input', updateHttpsPreview);
        node.addEventListener('change', updateHttpsPreview);
      }
    });

    httpsForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const id = document.getElementById('hr-id').value.trim();
      const msg = document.getElementById('https-msg');
      msg.textContent = '';
      msg.className = 'msg';
      const maxConnsRaw = document.getElementById('hr-max-conns').value.trim();

      const payload = {
        name: document.getElementById('hr-name').value.trim(),
        client_id: document.getElementById('hr-client').value,
        hostname: document.getElementById('hr-hostname').value.trim(),
        target_host: document.getElementById('hr-thost').value.trim(),
        target_port: Number(document.getElementById('hr-tport').value),
        allow_cidrs: parseList(document.getElementById('hr-allow-cidrs').value),
        preserve_host: document.getElementById('hr-preserve-host').checked,
        max_conns: maxConnsRaw ? Number(maxConnsRaw) : null,
        enabled: document.getElementById('hr-enabled').checked,
      };

      try {
        if (id) {
          await api(`/api/v1/https-routes/${encodeURIComponent(id)}`, 'PATCH', payload);
          showToast('HTTPS route updated', 'ok');
        } else {
          await api('/api/v1/https-routes', 'POST', payload);
          showToast('HTTPS route activated', 'ok');
        }
        httpsModal.close('confirm');
        await refreshSnapshot();
      } catch (err) {
        msg.className = 'msg err';
        msg.textContent = err.message;
      }
    });

    document.addEventListener('click', async (e) => {
      const preset = e.target.closest('[data-https-preset]');
      if (preset) {
        document.getElementById('hr-name').value = preset.getAttribute('data-pname') || '';
        document.getElementById('hr-hostname').value = preset.getAttribute('data-phost') || '';
        document.getElementById('hr-tport').value = preset.getAttribute('data-ptport') || '';
        updateHttpsPreview();
        return;
      }

      const btn = e.target.closest('[data-https-action]');
      if (!btn) return;
      const action = btn.getAttribute('data-https-action');
      const id = btn.getAttribute('data-id');

      try {
        if (action === 'toggle') {
          const enabled = btn.getAttribute('data-enabled') === 'true';
          await api(`/api/v1/https-routes/${encodeURIComponent(id)}/toggle`, 'POST', { enabled });
          showToast(`HTTPS route ${enabled ? 'enabled' : 'disabled'}`, 'ok');
          await refreshSnapshot();
        } else if (action === 'edit') {
          openHttpsModal({
            id,
            name: btn.getAttribute('data-name') || '',
            clientId: btn.getAttribute('data-client-id') || '',
            hostname: btn.getAttribute('data-hostname') || '',
            thost: btn.getAttribute('data-thost') || 'localhost',
            tport: btn.getAttribute('data-tport') || '',
            cidrs: btn.getAttribute('data-cidrs') || '',
            preserveHost: btn.getAttribute('data-preserve-host') === 'true',
            maxConns: btn.getAttribute('data-max-conns') || '',
            enabled: btn.getAttribute('data-enabled') === 'true',
          });
        } else if (action === 'delete') {
          const name = btn.getAttribute('data-name') || id;
          const ok = await confirmAction({
            title: 'Delete HTTPS Route',
            message: `Permanently delete HTTPS domain route for "${name}"?`,
            confirmLabel: 'Delete Route',
            danger: true,
          });
          if (!ok) return;
          await api(`/api/v1/https-routes/${encodeURIComponent(id)}`, 'DELETE');
          showToast(`Deleted HTTPS route "${name}"`, 'ok');
          await refreshSnapshot();
        }
      } catch (err) {
        showToast(err.message, 'err');
      }
    });

    const httpsSearch = document.getElementById('https-search');
    const httpsStatus = document.getElementById('https-status-filter');
    if (httpsSearch) httpsSearch.addEventListener('input', applyHttpsFilters);
    if (httpsStatus) httpsStatus.addEventListener('change', applyHttpsFilters);
  }

  // --------------------------------------------------------------------------
  // Audit Log Page (Pill Filters + JSON Export)
  // --------------------------------------------------------------------------
  const auditSearch = document.getElementById('audit-search');
  const exportAuditBtn = document.getElementById('export-audit-btn');
  let auditCategory = 'all';

  function filterAudit() {
    const q = (auditSearch ? auditSearch.value : '').trim().toLowerCase();
    document.querySelectorAll('#audit-table tbody tr[data-search]').forEach((row) => {
      const matchQ = !q || (row.getAttribute('data-search') || '').toLowerCase().includes(q);
      const matchCat = auditCategory === 'all' || row.getAttribute('data-category') === auditCategory;
      row.classList.toggle('is-hidden', !(matchQ && matchCat));
    });
  }

  if (auditSearch) {
    auditSearch.addEventListener('input', filterAudit);
    document.addEventListener('click', (e) => {
      const catBtn = e.target.closest('[data-audit-cat]');
      if (!catBtn) return;
      auditCategory = catBtn.getAttribute('data-audit-cat') || 'all';
      document.querySelectorAll('[data-audit-cat]').forEach((b) =>
        b.classList.toggle('active', b === catBtn)
      );
      filterAudit();
    });
  }

  if (exportAuditBtn) {
    exportAuditBtn.addEventListener('click', () => {
      const rows = Array.from(document.querySelectorAll('#audit-table tbody tr:not(.is-hidden)')).map((r) => ({
        ts: Number(r.getAttribute('data-ts')) || 0,
        actor: r.getAttribute('data-actor') || '',
        action: r.getAttribute('data-action') || '',
        target_id: r.getAttribute('data-target') || null,
        detail: r.getAttribute('data-detail') || '',
      }));
      downloadTextFile('portlink-audit.json', JSON.stringify(rows, null, 2), 'application/json');
      showToast(`Exported ${rows.length} audit entries`, 'ok');
    });
  }

  // --------------------------------------------------------------------------
  // Settings Page (Password Strength Meter + Port Policy)
  // --------------------------------------------------------------------------
  const pwForm = document.getElementById('pw-form');
  if (pwForm) {
    const newPwInput = document.getElementById('new-pw');
    const meter = document.getElementById('pw-strength-meter');
    const label = document.getElementById('pw-strength-label');

    if (newPwInput && meter && label) {
      newPwInput.addEventListener('input', () => {
        const v = newPwInput.value;
        let score = 0;
        if (v.length >= 8) score++;
        if (v.length >= 12) score++;
        if (/[A-Z]/.test(v) && /[a-z]/.test(v)) score++;
        if (/\d/.test(v) && /[^A-Za-z0-9]/.test(v)) score++;
        meter.value = score;
        const labels = ['Too short', 'Fair — add length or symbols', 'Good', 'Strong', 'Excellent'];
        label.textContent = v.length ? `Strength: ${labels[score]}` : 'Use 12+ characters mixing letters, digits, and symbols.';
      });
    }

    pwForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const msg = document.getElementById('pw-msg');
      const newPw = newPwInput.value;
      const confirmPw = document.getElementById('confirm-pw').value;
      msg.textContent = '';
      msg.className = 'msg';

      if (newPw !== confirmPw) {
        msg.className = 'msg err';
        msg.textContent = 'New passwords do not match.';
        return;
      }

      try {
        await api('/api/v1/auth/password', 'POST', {
          current_password: document.getElementById('cur-pw').value,
          new_password: newPw,
        });
        msg.className = 'msg ok';
        msg.textContent = 'Password updated. Redirecting to sign in...';
        window.setTimeout(() => {
          location.href = '/login';
        }, 900);
      } catch (err) {
        msg.className = 'msg err';
        msg.textContent = err.message;
      }
    });
  }

  const portsForm = document.getElementById('ports-form');
  if (portsForm) {
    portsForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const msg = document.getElementById('ports-msg');
      msg.textContent = '';
      msg.className = 'msg';
      const allow = parseList(document.getElementById('ports-allow-input').value);
      const deny = parseList(document.getElementById('ports-deny-input').value);
      try {
        const res = await api('/api/v1/settings', 'PATCH', { allow, deny });
        document.getElementById('ports-allow-input').value = (res.allow || []).join(', ');
        document.getElementById('ports-deny-input').value = (res.deny || []).join(', ');
        msg.className = 'msg ok';
        msg.textContent = 'Port exposure policy saved.';
        showToast('Port policy updated', 'ok');
      } catch (err) {
        msg.className = 'msg err';
        msg.textContent = err.message;
      }
    });
  }
})();
