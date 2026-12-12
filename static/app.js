(() => {
  'use strict';

  const csrfMeta = document.querySelector('meta[name="csrf-token"]');
  const CSRF_TOKEN = csrfMeta ? csrfMeta.getAttribute('content') || '' : '';

  // --------------------------------------------------------------------------
  // Theme persistence (dark default, optional light mode)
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
      btn.setAttribute('aria-label', theme === 'light' ? 'Switch to dark theme' : 'Switch to light theme');
      btn.setAttribute('title', theme === 'light' ? 'Switch to dark theme' : 'Switch to light theme');
    }
  }

  try {
    const saved = localStorage.getItem(THEME_KEY);
    if (saved === 'light' || saved === 'dark') {
      applyTheme(saved);
    }
  } catch {
    // Ignore storage access errors in restricted browsers.
  }

  const themeBtn = document.getElementById('theme-toggle');
  if (themeBtn) {
    themeBtn.addEventListener('click', () => {
      const next = document.documentElement.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
      applyTheme(next);
      try {
        localStorage.setItem(THEME_KEY, next);
      } catch {}
    });
  }

  // --------------------------------------------------------------------------
  // API helper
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
  // Toast notifications
  // --------------------------------------------------------------------------
  function showToast(message, variant = 'ok') {
    const stack = document.getElementById('toast-stack');
    if (!stack) return;
    const el = document.createElement('div');
    el.className = `toast toast-${variant}`;
    el.textContent = message;
    stack.appendChild(el);
    window.setTimeout(() => {
      el.remove();
    }, 3400);
  }

  // --------------------------------------------------------------------------
  // Accessible confirmation dialog
  // --------------------------------------------------------------------------
  function confirmAction({ title, message, confirmLabel = 'Confirm', danger = false }) {
    const dlg = document.getElementById('confirm-modal');
    if (!dlg || typeof dlg.showModal !== 'function') {
      return Promise.resolve(window.confirm(message));
    }
    document.getElementById('confirm-title').textContent = title;
    document.getElementById('confirm-message').textContent = message;
    const okBtn = document.getElementById('confirm-ok');
    okBtn.textContent = confirmLabel;
    okBtn.className = danger ? 'danger' : '';

    return new Promise((resolve) => {
      const onClose = () => {
        dlg.removeEventListener('close', onClose);
        resolve(dlg.returnValue === 'confirm');
      };
      dlg.addEventListener('close', onClose);
      dlg.showModal();
    });
  }

  document.querySelectorAll('[data-close-modal]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const dlg = btn.closest('dialog');
      if (dlg) dlg.close('cancel');
    });
  });

  // --------------------------------------------------------------------------
  // Clipboard copy helpers
  // --------------------------------------------------------------------------
  async function copyText(text, label = 'Copied to clipboard') {
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
      } else {
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.setAttribute('readonly', '');
        ta.className = 'is-hidden';
        document.body.appendChild(ta);
        ta.classList.remove('is-hidden');
        ta.select();
        document.execCommand('copy');
        ta.remove();
      }
      showToast(label, 'ok');
    } catch {
      showToast('Unable to copy automatically', 'err');
    }
  }

  document.addEventListener('click', (e) => {
    const copyBtn = e.target.closest('[data-copy-text], [data-copy-target]');
    if (!copyBtn) return;
    const direct = copyBtn.getAttribute('data-copy-text');
    if (direct !== null) {
      copyText(direct, copyBtn.getAttribute('data-copy-label') || 'Copied to clipboard');
      return;
    }
    const targetId = copyBtn.getAttribute('data-copy-target');
    const target = targetId ? document.getElementById(targetId) : null;
    if (target) {
      copyText(target.textContent || '', copyBtn.getAttribute('data-copy-label') || 'Copied to clipboard');
    }
  });

  // --------------------------------------------------------------------------
  // Logout
  // --------------------------------------------------------------------------
  const logoutBtn = document.getElementById('logout-btn');
  if (logoutBtn) {
    logoutBtn.addEventListener('click', async () => {
      try {
        await api('/api/v1/auth/logout', 'POST');
      } catch {}
      location.href = '/login';
    });
  }

  // --------------------------------------------------------------------------
  // Byte formatting
  // --------------------------------------------------------------------------
  function fmtBytes(b) {
    if (b < 1024) return `${b} B`;
    if (b < 1048576) return `${(b / 1024).toFixed(1)} KiB`;
    if (b < 1073741824) return `${(b / 1048576).toFixed(2)} MiB`;
    if (b < 1099511627776) return `${(b / 1073741824).toFixed(2)} GiB`;
    return `${(b / 1099511627776).toFixed(2)} TiB`;
  }

  // --------------------------------------------------------------------------
  // Login page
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
  // Dashboard live SSE stats
  // --------------------------------------------------------------------------
  const sseBadge = document.getElementById('sse-indicator');
  if (sseBadge && typeof EventSource !== 'undefined') {
    const setSseState = (ok, label) => {
      sseBadge.className = `badge ${ok ? 'b-ok' : 'b-warn'}`;
      sseBadge.innerHTML = `<span class="dot${ok ? ' pulse' : ''}"></span>${label}`;
    };

    const es = new EventSource('/api/v1/events');
    es.addEventListener('open', () => setSseState(true, 'Live'));
    es.addEventListener('error', () => setSseState(false, 'Reconnecting'));
    es.addEventListener('stats', (e) => {
      setSseState(true, 'Live');
      let d;
      try {
        d = JSON.parse(e.data);
      } catch {
        return;
      }
      const elClients = document.getElementById('stat-clients');
      const elClientsMeter = document.getElementById('stat-clients-meter');
      const elFwds = document.getElementById('stat-forwards');
      const elFwdsMeter = document.getElementById('stat-forwards-meter');
      const elHttpsSub = document.getElementById('stat-https-sub');
      const elTcp = document.getElementById('stat-tcp');
      const elUdp = document.getElementById('stat-udp');
      const elRx = document.getElementById('stat-rx');
      const elTx = document.getElementById('stat-tx');

      if (elClients) elClients.textContent = `${d.clients_online} / ${d.clients_total}`;
      if (elClientsMeter) {
        elClientsMeter.max = Math.max(1, d.clients_total);
        elClientsMeter.value = d.clients_online;
      }
      if (elFwds) elFwds.textContent = `${d.forwards_active} / ${d.forwards_total}`;
      if (elFwdsMeter) {
        elFwdsMeter.max = Math.max(1, d.forwards_total);
        elFwdsMeter.value = d.forwards_active;
      }
      if (elHttpsSub && typeof d.https_routes_active === 'number') {
        elHttpsSub.textContent = `${d.https_routes_active} / ${d.https_routes_total} HTTPS routes`;
      }
      if (elTcp) elTcp.textContent = String(d.active_tcp_conns);
      if (elUdp) elUdp.textContent = String(d.active_udp_flows);
      if (elRx) elRx.textContent = fmtBytes(d.total_rx_bytes);
      if (elTx) elTx.textContent = fmtBytes(d.total_tx_bytes);
    });
  }

  // --------------------------------------------------------------------------
  // Clients page
  // --------------------------------------------------------------------------
  const createClientForm = document.getElementById('create-client-form');
  if (createClientForm) {
    let lastRawToken = '';
    let shouldReloadOnDismiss = false;
    const tokenBox = document.getElementById('token-box');
    const tokenSnippet = document.getElementById('token-snippet');
    const copyRawBtn = document.getElementById('copy-raw-token-btn');
    const dismissTokenBtn = document.getElementById('dismiss-token-btn');

    function revealToken(toml, rawToken, heading, reloadOnDismiss = false) {
      lastRawToken = rawToken || '';
      shouldReloadOnDismiss = reloadOnDismiss;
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
    if (dismissTokenBtn && tokenBox) {
      dismissTokenBtn.addEventListener('click', () => {
        tokenBox.classList.add('is-hidden');
        if (shouldReloadOnDismiss) {
          location.reload();
        }
      });
    }

    createClientForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const msg = document.getElementById('client-msg');
      const nameInput = document.getElementById('client-name');
      msg.textContent = '';
      msg.className = 'msg';
      try {
        const res = await api('/api/v1/clients', 'POST', { name: nameInput.value });
        revealToken(
          res.client_toml,
          res.token,
          `Client "${res.name}" created — copy this config now (shown once):`,
          true
        );
        nameInput.value = '';
        showToast(`Client "${res.name}" created`, 'ok');
      } catch (err) {
        msg.className = 'msg err';
        msg.textContent = err.message;
      }
    });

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
          location.reload();
        } catch (err) {
          showToast(err.message, 'err');
        }
      });
    }

    document.addEventListener('click', async (e) => {
      const btn = e.target.closest('[data-client-action]');
      if (!btn) return;
      const action = btn.getAttribute('data-client-action');
      const id = btn.getAttribute('data-id');
      const name = btn.getAttribute('data-name') || id;

      try {
        if (action === 'toggle') {
          const enabled = btn.getAttribute('data-enabled') === 'true';
          await api(`/api/v1/clients/${encodeURIComponent(id)}`, 'PATCH', { enabled });
          location.reload();
        } else if (action === 'rename' && renameModal) {
          document.getElementById('rename-client-id').value = id;
          document.getElementById('rename-client-name').value = name;
          renameModal.showModal();
        } else if (action === 'rotate') {
          const ok = await confirmAction({
            title: 'Rotate Client Token',
            message: `Generate a new token for "${name}" and disconnect any active session?`,
            confirmLabel: 'Rotate Token',
            danger: true,
          });
          if (!ok) return;
          const res = await api(`/api/v1/clients/${encodeURIComponent(id)}/rotate-token`, 'POST');
          revealToken(
            res.client_toml,
            res.token,
            `Token rotated for "${name}" — update client.toml now (shown once):`
          );
          showToast(`Token rotated for "${name}"`, 'ok');
        } else if (action === 'delete') {
          const ok = await confirmAction({
            title: 'Delete Client',
            message: `Permanently delete client "${name}" and all of its forward rules?`,
            confirmLabel: 'Delete Client',
            danger: true,
          });
          if (!ok) return;
          await api(`/api/v1/clients/${encodeURIComponent(id)}`, 'DELETE');
          location.reload();
        }
      } catch (err) {
        showToast(err.message, 'err');
      }
    });

    const clientSearch = document.getElementById('client-search');
    if (clientSearch) {
      clientSearch.addEventListener('input', () => {
        const q = clientSearch.value.trim().toLowerCase();
        document.querySelectorAll('#clients-table tbody tr[data-search]').forEach((row) => {
          const hay = (row.getAttribute('data-search') || '').toLowerCase();
          row.classList.toggle('is-hidden', q.length > 0 && !hay.includes(q));
        });
      });
    }
  }

  // --------------------------------------------------------------------------
  // Forwards page
  // --------------------------------------------------------------------------
  function parseCidrList(raw) {
    return raw
      .split(/[\s,]+/)
      .map((v) => v.trim())
      .filter(Boolean);
  }

  function isLoopbackBind(bindAddr) {
    return bindAddr === '::1' || /^127(?:\.\d{1,3}){3}$/.test(bindAddr);
  }

  const createFwdForm = document.getElementById('create-fwd-form');
  if (createFwdForm) {
    createFwdForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const allowCidrs = parseCidrList(document.getElementById('f-allow-cidrs').value);
      const bindAddr = document.getElementById('f-bind').value.trim();
      if (!isLoopbackBind(bindAddr) && allowCidrs.length === 0) {
        const ok = await confirmAction({
          title: 'Public Exposure Warning',
          message:
            'This forward will bind on a non-loopback address and accept connections from any source IP. Continue only if the target service is secured for public exposure.',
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

      try {
        await api('/api/v1/forwards', 'POST', {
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
          enabled: true,
        });
        location.reload();
      } catch (err) {
        msg.className = 'msg err';
        msg.textContent = err.message;
      }
    });

    const editModal = document.getElementById('edit-fwd-modal');
    const editForm = document.getElementById('edit-fwd-form');
    if (editForm && editModal) {
      editForm.addEventListener('submit', async (e) => {
        e.preventDefault();
        const id = document.getElementById('ef-id').value;
        const allowCidrs = parseCidrList(document.getElementById('ef-allow-cidrs').value);
        const bindAddr = document.getElementById('ef-bind').value.trim();
        const msg = document.getElementById('ef-msg');
        msg.textContent = '';
        msg.className = 'msg';
        try {
          await api(`/api/v1/forwards/${encodeURIComponent(id)}`, 'PATCH', {
            name: document.getElementById('ef-name').value.trim(),
            client_id: document.getElementById('ef-client').value,
            proto: document.getElementById('ef-proto').value,
            bind_addr: bindAddr,
            public_port: Number(document.getElementById('ef-pub').value),
            target_host: document.getElementById('ef-thost').value.trim(),
            target_port: Number(document.getElementById('ef-tport').value),
            proxy_protocol: document.getElementById('ef-proxy').value,
            allow_cidrs: allowCidrs,
            max_conns: Number(document.getElementById('ef-max-conns').value) || null,
            udp_idle_secs: Number(document.getElementById('ef-udp-idle').value) || null,
            unbind_when_offline: document.getElementById('ef-unbind-offline').checked,
            enabled: document.getElementById('ef-enabled').checked,
          });
          editModal.close('confirm');
          location.reload();
        } catch (err) {
          msg.className = 'msg err';
          msg.textContent = err.message;
        }
      });
    }

    document.addEventListener('click', async (e) => {
      const btn = e.target.closest('[data-fwd-action]');
      if (!btn) return;
      const action = btn.getAttribute('data-fwd-action');
      const id = btn.getAttribute('data-id');

      try {
        if (action === 'toggle') {
          const enabled = btn.getAttribute('data-enabled') === 'true';
          await api(`/api/v1/forwards/${encodeURIComponent(id)}/toggle`, 'POST', { enabled });
          location.reload();
        } else if (action === 'edit' && editModal) {
          document.getElementById('ef-id').value = id;
          document.getElementById('ef-name').value = btn.getAttribute('data-name') || '';
          document.getElementById('ef-client').value = btn.getAttribute('data-client-id') || '';
          document.getElementById('ef-proto').value = btn.getAttribute('data-proto') || 'tcp';
          document.getElementById('ef-bind').value = btn.getAttribute('data-bind') || '0.0.0.0';
          document.getElementById('ef-pub').value = btn.getAttribute('data-pub') || '';
          document.getElementById('ef-thost').value = btn.getAttribute('data-thost') || '';
          document.getElementById('ef-tport').value = btn.getAttribute('data-tport') || '';
          document.getElementById('ef-proxy').value = btn.getAttribute('data-proxy') || 'off';
          document.getElementById('ef-allow-cidrs').value = btn.getAttribute('data-cidrs') || '';
          document.getElementById('ef-max-conns').value = btn.getAttribute('data-max-conns') || '';
          document.getElementById('ef-udp-idle').value = btn.getAttribute('data-udp-idle') || '';
          document.getElementById('ef-unbind-offline').checked =
            btn.getAttribute('data-unbind-offline') === 'true';
          document.getElementById('ef-enabled').checked =
            btn.getAttribute('data-enabled') === 'true';
          const msg = document.getElementById('ef-msg');
          if (msg) msg.textContent = '';
          editModal.showModal();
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
          location.reload();
        }
      } catch (err) {
        showToast(err.message, 'err');
      }
    });

    const fwdSearch = document.getElementById('fwd-search');
    const fwdProtoFilter = document.getElementById('fwd-proto-filter');
    const fwdStatusFilter = document.getElementById('fwd-status-filter');
    function filterForwards() {
      const q = (fwdSearch ? fwdSearch.value : '').trim().toLowerCase();
      const proto = fwdProtoFilter ? fwdProtoFilter.value : 'all';
      const status = fwdStatusFilter ? fwdStatusFilter.value : 'all';
      document.querySelectorAll('#forwards-table tbody tr[data-search]').forEach((row) => {
        const matchQ = !q || (row.getAttribute('data-search') || '').toLowerCase().includes(q);
        const matchProto = proto === 'all' || row.getAttribute('data-proto') === proto;
        const matchStatus = status === 'all' || row.getAttribute('data-status-kind') === status;
        row.classList.toggle('is-hidden', !(matchQ && matchProto && matchStatus));
      });
    }
    if (fwdSearch) fwdSearch.addEventListener('input', filterForwards);
    if (fwdProtoFilter) fwdProtoFilter.addEventListener('change', filterForwards);
    if (fwdStatusFilter) fwdStatusFilter.addEventListener('change', filterForwards);
  }

  // --------------------------------------------------------------------------
  // Audit log filters
  // --------------------------------------------------------------------------
  const auditSearch = document.getElementById('audit-search');
  const auditCat = document.getElementById('audit-category-filter');
  if (auditSearch || auditCat) {
    function filterAudit() {
      const q = (auditSearch ? auditSearch.value : '').trim().toLowerCase();
      const cat = auditCat ? auditCat.value : 'all';
      document.querySelectorAll('#audit-table tbody tr[data-search]').forEach((row) => {
        const matchQ = !q || (row.getAttribute('data-search') || '').toLowerCase().includes(q);
        const matchCat = cat === 'all' || row.getAttribute('data-category') === cat;
        row.classList.toggle('is-hidden', !(matchQ && matchCat));
      });
    }
    if (auditSearch) auditSearch.addEventListener('input', filterAudit);
    if (auditCat) auditCat.addEventListener('change', filterAudit);
  }

  // --------------------------------------------------------------------------
  // Settings page (password change + editable port policy)
  // --------------------------------------------------------------------------
  const pwForm = document.getElementById('pw-form');
  if (pwForm) {
    pwForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const msg = document.getElementById('pw-msg');
      const newPw = document.getElementById('new-pw').value;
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
      const allow = parseCidrList(document.getElementById('ports-allow-input').value);
      const deny = parseCidrList(document.getElementById('ports-deny-input').value);
      try {
        const res = await api('/api/v1/settings', 'PATCH', { allow, deny });
        document.getElementById('ports-allow-input').value = (res.allow || []).join(', ');
        document.getElementById('ports-deny-input').value = (res.deny || []).join(', ');
        msg.className = 'msg ok';
        msg.textContent = 'Port policy saved.';
        showToast('Port policy updated', 'ok');
      } catch (err) {
        msg.className = 'msg err';
        msg.textContent = err.message;
      }
    });
  }

  // --------------------------------------------------------------------------
  // HTTPS Reverse Proxy page
  // --------------------------------------------------------------------------
  const createHttpsForm = document.getElementById('create-https-form');
  if (createHttpsForm) {
    createHttpsForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const msg = document.getElementById('https-msg');
      msg.textContent = '';
      msg.className = 'msg';
      const allowCidrs = parseCidrList(document.getElementById('hr-allow-cidrs').value);
      const maxConnsRaw = document.getElementById('hr-max-conns').value.trim();

      try {
        await api('/api/v1/https-routes', 'POST', {
          name: document.getElementById('hr-name').value.trim(),
          client_id: document.getElementById('hr-client').value,
          hostname: document.getElementById('hr-hostname').value.trim(),
          target_host: document.getElementById('hr-thost').value.trim(),
          target_port: Number(document.getElementById('hr-tport').value),
          allow_cidrs: allowCidrs,
          preserve_host: document.getElementById('hr-preserve-host').checked,
          max_conns: maxConnsRaw ? Number(maxConnsRaw) : null,
          enabled: true,
        });
        location.reload();
      } catch (err) {
        msg.className = 'msg err';
        msg.textContent = err.message;
      }
    });
  }

  const editHttpsModal = document.getElementById('edit-https-modal');
  const editHttpsForm = document.getElementById('edit-https-form');
  if (editHttpsForm && editHttpsModal) {
    editHttpsForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const id = document.getElementById('ehr-id').value;
      const msg = document.getElementById('ehr-msg');
      msg.textContent = '';
      msg.className = 'msg';
      try {
        await api(`/api/v1/https-routes/${encodeURIComponent(id)}`, 'PATCH', {
          name: document.getElementById('ehr-name').value.trim(),
          client_id: document.getElementById('ehr-client').value,
          hostname: document.getElementById('ehr-hostname').value.trim(),
          target_host: document.getElementById('ehr-thost').value.trim(),
          target_port: Number(document.getElementById('ehr-tport').value),
          allow_cidrs: parseCidrList(document.getElementById('ehr-allow-cidrs').value),
          preserve_host: document.getElementById('ehr-preserve-host').checked,
          max_conns: Number(document.getElementById('ehr-max-conns').value) || null,
          enabled: document.getElementById('ehr-enabled').checked,
        });
        editHttpsModal.close('confirm');
        location.reload();
      } catch (err) {
        msg.className = 'msg err';
        msg.textContent = err.message;
      }
    });
  }

  if (document.getElementById('https-table')) {
    document.addEventListener('click', async (e) => {
      const btn = e.target.closest('[data-https-action]');
      if (!btn) return;
      const action = btn.getAttribute('data-https-action');
      const id = btn.getAttribute('data-id');

      try {
        if (action === 'toggle') {
          const enabled = btn.getAttribute('data-enabled') === 'true';
          await api(`/api/v1/https-routes/${encodeURIComponent(id)}/toggle`, 'POST', { enabled });
          location.reload();
        } else if (action === 'edit' && editHttpsModal) {
          document.getElementById('ehr-id').value = id;
          document.getElementById('ehr-name').value = btn.getAttribute('data-name') || '';
          document.getElementById('ehr-client').value = btn.getAttribute('data-client-id') || '';
          document.getElementById('ehr-hostname').value = btn.getAttribute('data-hostname') || '';
          document.getElementById('ehr-thost').value = btn.getAttribute('data-thost') || '';
          document.getElementById('ehr-tport').value = btn.getAttribute('data-tport') || '';
          document.getElementById('ehr-allow-cidrs').value = btn.getAttribute('data-cidrs') || '';
          document.getElementById('ehr-max-conns').value = btn.getAttribute('data-max-conns') || '';
          document.getElementById('ehr-preserve-host').checked =
            btn.getAttribute('data-preserve-host') === 'true';
          document.getElementById('ehr-enabled').checked =
            btn.getAttribute('data-enabled') === 'true';
          const msg = document.getElementById('ehr-msg');
          if (msg) msg.textContent = '';
          editHttpsModal.showModal();
        } else if (action === 'delete') {
          const name = btn.getAttribute('data-name') || id;
          const ok = await confirmAction({
            title: 'Delete HTTPS Route',
            message: `Permanently delete HTTPS route for "${name}"?`,
            confirmLabel: 'Delete Route',
            danger: true,
          });
          if (!ok) return;
          await api(`/api/v1/https-routes/${encodeURIComponent(id)}`, 'DELETE');
          location.reload();
        }
      } catch (err) {
        showToast(err.message, 'err');
      }
    });

    const httpsSearch = document.getElementById('https-search');
    const httpsStatus = document.getElementById('https-status-filter');
    function filterHttpsRoutes() {
      const q = (httpsSearch ? httpsSearch.value : '').trim().toLowerCase();
      const st = httpsStatus ? httpsStatus.value : 'all';
      document.querySelectorAll('#https-table tbody tr[data-search]').forEach((row) => {
        const matchQ = !q || (row.getAttribute('data-search') || '').toLowerCase().includes(q);
        const matchSt = st === 'all' || row.getAttribute('data-status-kind') === st;
        row.classList.toggle('is-hidden', !(matchQ && matchSt));
      });
    }
    if (httpsSearch) httpsSearch.addEventListener('input', filterHttpsRoutes);
    if (httpsStatus) httpsStatus.addEventListener('change', filterHttpsRoutes);
  }
})();
