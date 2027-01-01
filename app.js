/* DBVault Cloud — Zero-Dependency Supabase REST + Client-Side AES-256-GCM Frontend */
(function () {
  'use strict';

  const CFG = window.DBVAULT_CLOUD_CONFIG || {};
  const SUPABASE_URL = String(CFG.SUPABASE_URL || '').replace(/\/+$/, '');
  const SUPABASE_KEY = String(CFG.SUPABASE_ANON_KEY || '');
  const Icons = window.DBVaultIcons;
  const CLIPBOARD_CLEAR_MS = 30 * 1000;
  const SESSION_KEY = 'dbvault_cloud_session';
  const LAST_ACTIVITY_KEY = 'dbvault_cloud_last_activity';
  const IDLE_LOCK_MS = 30 * 60 * 1000;         // 30 minutes
  const IDLE_SIGNOUT_MS = 24 * 60 * 60 * 1000; // 24 hours
  let lastActivityWrite = 0;

  const ENGINE_LABELS = {
    mssql: 'MSSQL', mysql: 'MySQL', mariadb: 'MariaDB', postgres: 'Postgres',
    oracle: 'Oracle', iris: 'IRIS', mongodb: 'MongoDB', redis: 'Redis', other: 'Other'
  };
  const ENGINE_DEFAULT_PORTS = {
    mssql: '1433', mysql: '3306', mariadb: '3306', postgres: '5432',
    oracle: '1521', iris: '1972', mongodb: '27017', redis: '6379', other: ''
  };
  const ENV_LABELS = { prod: 'PROD', uat: 'UAT', testing: 'TESTING', dev: 'DEV', dr: 'DR', other: 'OTHER' };

  const enc = new TextEncoder();
  const dec = new TextDecoder();

  const state = {
    session: null,      // { access_token, refresh_token, user }
    profile: null,      // profiles row
    vaultPassphrase: '',
    authMode: 'signin', // 'signin' | 'signup'
    servers: [],
    loginCounts: {},
    users: [],
    userAccessMap: {},
    auditLogs: [],
    activeServer: null,
    activeOsLogins: [],
    activeLogins: [],
    filterEngine: 'all',
    filterEnv: 'all',
    filterStatus: 'all',
    search: '',
    compactView: localStorage.getItem('dbvault_compact') === '1',
    expandedGroups: new Set(['pinned']),
    clipboardTimer: null,
    toastTimer: null
  };

  const $ = (id) => document.getElementById(id);

  function escapeHtml(val) {
    return String(val ?? '')
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }

  function formatDateTime24(iso) {
    if (!iso) return '—';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso);
    const p = (n) => String(n).padStart(2, '0');
    return `${p(d.getDate())}/${p(d.getMonth() + 1)}/${d.getFullYear()}, ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
  }

  function pwAgeBadgeHtml(isoDate) {
    if (!isoDate) return '';
    const d = new Date(isoDate);
    if (Number.isNaN(d.getTime())) return '';
    const days = Math.max(0, Math.floor((Date.now() - d.getTime()) / (24 * 60 * 60 * 1000)));
    const label = days === 0 ? 'Updated today' : `Updated ${days}d ago`;
    return `<span class="pw-age-pill${days >= 90 ? ' stale' : ''}" title="Last updated ${escapeHtml(formatDateTime24(isoDate))}">${label}</span>`;
  }

  function b64(bytes) {
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
  }

  function unb64(str) {
    const bin = atob(str);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  async function deriveAesKey(passphrase, salt, iterations = 300000) {
    const mat = await crypto.subtle.importKey('raw', enc.encode(passphrase), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
      mat,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  }

  async function encryptText(plaintext, passphrase = state.vaultPassphrase) {
    if (!plaintext) return '';
    if (!passphrase) throw new Error('Vault passphrase is not unlocked.');
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const key = await deriveAesKey(passphrase, salt, 300000);
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(plaintext)));
    return `c1:${b64(salt)}:${b64(iv)}:${b64(ct)}`;
  }

  const _secretDecCache = new Map();

  async function decryptText(payload, passphrase = state.vaultPassphrase) {
    if (!payload) return '';
    const str = String(payload);
    if (!str.startsWith('c1:')) return '';
    if (!passphrase) throw new Error('Vault passphrase is not unlocked.');
    const cacheKey = `${passphrase.length}:${passphrase}:${str}`;
    if (_secretDecCache.has(cacheKey)) return _secretDecCache.get(cacheKey);
    const [, sB64, iB64, cB64] = str.split(':');
    const key = await deriveAesKey(passphrase, unb64(sB64), 300000);
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(iB64) }, key, unb64(cB64));
    const plain = dec.decode(pt);
    _secretDecCache.set(cacheKey, plain);
    return plain;
  }

  const _hostDecCache = new Map();

  async function encryptHost(plaintext) {
    const s = String(plaintext || '').trim();
    if (!s) return '';
    if (s.startsWith('c1:')) return s;
    return encryptText(s);
  }

  async function decryptHost(payload) {
    const s = String(payload || '');
    if (!s || !s.startsWith('c1:')) return s;
    if (_hostDecCache.has(s)) return _hostDecCache.get(s);
    try {
      const plain = await decryptText(s);
      _hostDecCache.set(s, plain);
      return plain;
    } catch {
      return '[Encrypted — check passphrase]';
    }
  }

  async function encryptBackup(obj, passphrase) {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const key = await deriveAesKey(passphrase, salt, 300000);
    const full = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(JSON.stringify(obj))));
    const ct = full.slice(0, full.length - 16);
    const tag = full.slice(full.length - 16);
    return {
      app: 'DBVault',
      version: 1,
      kdf: 'PBKDF2-SHA256',
      iterations: 300000,
      salt: b64(salt),
      iv: b64(iv),
      tag: b64(tag),
      ciphertext: b64(ct),
      exportedAt: new Date().toISOString()
    };
  }

  async function decryptBackup(env, passphrase) {
    if (!env || env.app !== 'DBVault' || !env.salt || !env.iv || !env.ciphertext) {
      throw new Error('Invalid DBVault backup file.');
    }
    const salt = unb64(env.salt);
    const iv = unb64(env.iv);
    const ct = unb64(env.ciphertext);
    const tag = env.tag ? unb64(env.tag) : new Uint8Array(0);
    const combined = new Uint8Array(ct.length + tag.length);
    combined.set(ct, 0);
    combined.set(tag, ct.length);
    const key = await deriveAesKey(passphrase, salt, Number(env.iterations) || 300000);
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, combined);
    return JSON.parse(dec.decode(pt));
  }

  function generatePassword(length = 20) {
    const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%&*_-+=?';
    const maxValid = Math.floor(0x100000000 / chars.length) * chars.length;
    const buf = new Uint32Array(1);
    let out = '';
    while (out.length < length) {
      crypto.getRandomValues(buf);
      if (buf[0] < maxValid) out += chars[buf[0] % chars.length];
    }
    return out;
  }

  function updateStrengthMeter(meterEl, pw) {
    if (!meterEl) return;
    let score = 0;
    if (pw.length >= 6) score++;
    if (pw.length >= 10) score++;
    if (/[A-Z]/.test(pw) && /[0-9]/.test(pw)) score++;
    if (/[^A-Za-z0-9]/.test(pw) && pw.length >= 8) score++;
    meterEl.querySelectorAll('.pw-seg').forEach((seg, idx) => {
      seg.className = 'pw-seg' + (idx < score ? ` level-${score}` : '');
    });
  }

  function togglePw(input, btn) {
    const show = input.type === 'password';
    input.type = show ? 'text' : 'password';
    btn.innerHTML = show ? Icons.eyeOff : Icons.eye;
  }

  function resetPw(input, btn) {
    if (input) { input.value = ''; input.type = 'password'; }
    if (btn) btn.innerHTML = Icons.eye;
  }

  function showToast(msg, duration = 2600) {
    const el = $('toast');
    $('toast-text').textContent = msg;
    el.classList.remove('hidden');
    clearTimeout(state.toastTimer);
    state.toastTimer = setTimeout(() => el.classList.add('hidden'), duration);
  }

  async function copyText(text, isSecret = false) {
    try { await navigator.clipboard.writeText(text); } catch {
      const ta = document.createElement('textarea');
      ta.value = text; document.body.appendChild(ta); ta.select();
      document.execCommand('copy'); ta.remove();
    }
    clearTimeout(state.clipboardTimer);
    if (isSecret) {
      showToast('Copied — clipboard clears in 30s');
      state.clipboardTimer = setTimeout(() => navigator.clipboard?.writeText?.('').catch(() => {}), CLIPBOARD_CLEAR_MS);
    } else {
      showToast('Copied to clipboard');
    }
  }

  function showConfirm({ title = 'Confirm', message = '', confirmText = 'Confirm', cancelText = 'Cancel' }) {
    return new Promise((resolve) => {
      const modal = $('confirm-modal');
      $('confirm-title').textContent = title;
      $('confirm-message').textContent = message;
      $('confirm-ok-btn').textContent = confirmText;
      $('confirm-cancel-btn').textContent = cancelText;
      modal.classList.remove('hidden');
      const done = (v) => {
        modal.classList.add('hidden');
        $('confirm-ok-btn').onclick = null;
        $('confirm-cancel-btn').onclick = null;
        $('confirm-backdrop').onclick = null;
        resolve(v);
      };
      $('confirm-ok-btn').onclick = () => done(true);
      $('confirm-cancel-btn').onclick = () => done(false);
      $('confirm-backdrop').onclick = () => done(false);
    });
  }

  // ---------- Supabase REST Helpers ----------
  function saveSession(session) {
    state.session = session;
    if (session) localStorage.setItem(SESSION_KEY, JSON.stringify(session));
    else localStorage.removeItem(SESSION_KEY);
  }

  async function sbAuth(path, body, token = null) {
    const headers = { apikey: SUPABASE_KEY, 'Content-Type': 'application/json' };
    if (token) headers.Authorization = `Bearer ${token}`;
    const res = await fetch(`${SUPABASE_URL}/auth/v1${path}`, {
      method: 'POST', headers, body: body ? JSON.stringify(body) : undefined
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.msg || data.error_description || data.error || 'Authentication failed');
    return data;
  }

  async function sbRest(path, opts = {}) {
    const headers = {
      apikey: SUPABASE_KEY,
      'Content-Type': 'application/json',
      ...(state.session?.access_token ? { Authorization: `Bearer ${state.session.access_token}` } : {}),
      ...(opts.headers || {})
    };
    const res = await fetch(`${SUPABASE_URL}/rest/v1${path}`, {
      ...opts,
      headers,
      body: opts.body && typeof opts.body !== 'string' ? JSON.stringify(opts.body) : opts.body
    });
    if (res.status === 204) return null;
    const data = await res.json().catch(() => null);
    if (res.status === 401) {
      saveSession(null);
      handleSignedOut('Session expired. Please sign in again.');
      throw new Error('Session expired');
    }
    if (!res.ok) throw new Error(data?.message || data?.hint || `Request failed (${res.status})`);
    return data;
  }

  async function logAudit(action, targetType, targetId, targetName, details = '') {
    try {
      await sbRest('/audit_logs', {
        method: 'POST',
        headers: { Prefer: 'return=minimal' },
        body: {
          user_id: state.session?.user?.id,
          username: state.profile?.username || state.session?.user?.email || '',
          action,
          target_type: targetType || '',
          target_id: targetId ? String(targetId) : '',
          target_name: targetName || '',
          details
        }
      });
    } catch {}
  }

  // ---------- Auth & Unlock Flow ----------
  function setAuthMode(mode) {
    state.authMode = mode;
    const isUp = mode === 'signup';
    $('mode-signin-btn').className = isUp ? 'btn btn-dark btn-sm' : 'btn btn-primary btn-sm';
    $('mode-signup-btn').className = isUp ? 'btn btn-primary btn-sm' : 'btn btn-dark btn-sm';
    $('auth-name-wrap').classList.toggle('hidden', !isUp);
    $('auth-submit-label').textContent = isUp ? 'Create Account' : 'Sign In';
    $('auth-password').setAttribute('autocomplete', isUp ? 'new-password' : 'current-password');
    $('auth-error').classList.add('hidden');
  }

  function handleSignedOut(msg) {
    state.profile = null;
    state.vaultPassphrase = '';
    _hostDecCache.clear();
    _secretDecCache.clear();
    try { localStorage.removeItem(LAST_ACTIVITY_KEY); } catch {}
    state.servers = [];
    state.activeServer = null;
    state.activeLogins = [];
    state.activeOsLogins = [];
    ['server-detail-modal', 'server-form-modal', 'login-form-modal', 'os-login-modal', 'user-form-modal', 'backup-pw-modal', 'vault-key-modal', 'confirm-modal'].forEach((id) => $(id)?.classList.add('hidden'));
    $('app-shell').classList.add('hidden');
    $('auth-screen').classList.remove('hidden');
    if (msg) showToast(msg);
  }

  async function loadProfileAndPromptKey() {
    const uid = state.session.user.id;
    const rows = await sbRest(`/profiles?id=eq.${encodeURIComponent(uid)}&select=*`);
    if (!rows || !rows.length) throw new Error('Profile not found. Did you run supabase/schema.sql?');
    state.profile = rows[0];
    if (!state.profile.is_active) {
      saveSession(null);
      handleSignedOut('Your account is disabled. Contact an Admin.');
      return;
    }
    $('auth-screen').classList.add('hidden');
    if (!state.vaultPassphrase) {
      $('vk-error').classList.add('hidden');
      resetPw($('vk-input'), $('vk-toggle'));
      $('vault-key-modal').classList.remove('hidden');
      setTimeout(() => $('vk-input').focus(), 40);
    } else {
      enterApp();
    }
  }

  function recordActivity(force = false) {
    if (!state.session || !state.vaultPassphrase) return;
    const now = Date.now();
    if (!force && now - lastActivityWrite < 10000) return;
    lastActivityWrite = now;
    try { localStorage.setItem(LAST_ACTIVITY_KEY, String(now)); } catch {}
  }

  function lockVault(msg = 'Locked after 30 minutes of inactivity. Re-enter your Team Vault Passphrase to continue.') {
    if (!state.session) return;
    state.vaultPassphrase = '';
    _hostDecCache.clear();
    _secretDecCache.clear();
    state.activeServer = null;
    state.activeOsLogins = [];
    state.activeLogins = [];
    ['server-detail-modal', 'server-form-modal', 'login-form-modal', 'os-login-modal', 'user-form-modal', 'backup-pw-modal', 'confirm-modal'].forEach((id) => {
      $(id)?.classList.add('hidden');
    });
    $('app-shell').classList.add('hidden');
    $('vk-error').textContent = msg;
    $('vk-error').classList.remove('hidden');
    resetPw($('vk-input'), $('vk-toggle'));
    $('vault-key-modal').classList.remove('hidden');
    setTimeout(() => $('vk-input')?.focus(), 40);
  }

  async function checkIdleTimeout() {
    if (!state.session) return;
    const raw = Number(localStorage.getItem(LAST_ACTIVITY_KEY) || '0');
    if (!raw) { recordActivity(true); return; }
    const idleMs = Date.now() - raw;
    if (idleMs >= IDLE_SIGNOUT_MS) {
      try { await sbAuth('/logout', null, state.session?.access_token); } catch {}
      saveSession(null);
      handleSignedOut('Signed out after 24 hours of inactivity.');
    } else if (idleMs >= IDLE_LOCK_MS && state.vaultPassphrase) {
      lockVault();
    }
  }

  function enterApp() {
    $('vault-key-modal').classList.add('hidden');
    $('auth-screen').classList.add('hidden');
    $('app-shell').classList.remove('hidden');
    try { localStorage.setItem(LAST_ACTIVITY_KEY, String(Date.now())); } catch {}

    const p = state.profile;
    const isAdmin = p.role === 'admin';
    const isWriter = p.role === 'admin' || p.role === 'dba';

    $('header-user-meta').textContent = p.display_name || p.username;
    const pill = $('header-role-pill');
    pill.textContent = p.role.toUpperCase();
    pill.className = `role-pill header-role-sub role-${p.role}`;

    document.querySelectorAll('.admin-only').forEach((el) => el.classList.toggle('hidden', !isAdmin));
    document.querySelectorAll('.writer-only').forEach((el) => el.classList.toggle('hidden', !isWriter));

    $('settings-email').textContent = p.email || state.session.user.email || '—';
    $('settings-role').textContent = p.role.toUpperCase();
    $('settings-scope').textContent = (isAdmin || p.access_scope === 'all') ? 'All Servers' : 'Assigned Servers Only';

    syncCompactUI();
    switchTab('servers');
    loadServers();
    if (isAdmin) { loadUsers(); loadAudit(); }
  }

  function switchTab(tab) {
    if ((tab === 'team' || tab === 'audit') && state.profile?.role !== 'admin') return;
    document.querySelectorAll('.tab-panel').forEach((p) => p.classList.toggle('active', p.id === `tab-${tab}`));
    document.querySelectorAll('.top-nav-tab, .nav-tab').forEach((b) => b.classList.toggle('active', b.dataset.tab === tab));
    if (tab === 'team') loadUsers();
    if (tab === 'audit') loadAudit();
    window.scrollTo({ top: 0, behavior: 'auto' });
  }

  function syncCompactUI() {
    document.querySelectorAll('#server-list .server-grid').forEach((g) => g.classList.toggle('compact', state.compactView));
    $('compact-toggle-btn').classList.toggle('active', state.compactView);
    $('compact-toggle-label').textContent = state.compactView ? 'Cards' : 'Compact';
  }

  function canWriteServer(serverId) {
    const p = state.profile;
    if (!p) return false;
    if (p.role === 'admin') return true;
    if (p.role === 'dba' && p.access_scope === 'all') return true;
    return p.role === 'dba';
  }

  // ---------- Servers ----------
  async function loadServers() {
    try {
      const [servers, logins] = await Promise.all([
        sbRest('/servers?select=*&order=pinned.desc,name.asc'),
        sbRest('/server_logins?select=server_id')
      ]);
      state.servers = await Promise.all((servers || []).map(async (s) => ({
        ...s,
        host: await decryptHost(s.host)
      })));
      const counts = {};
      for (const l of (logins || [])) counts[l.server_id] = (counts[l.server_id] || 0) + 1;
      state.loginCounts = counts;
      renderServers();
    } catch (err) {
      showToast(err.message || 'Could not load servers');
    }
  }

  function renderServers() {
    const ENV_ORDER = ['prod', 'uat', 'testing', 'dev', 'dr', 'other'];
    const ENV_FULL_LABELS = {
      prod: 'Production',
      uat: 'UAT / Staging',
      testing: 'Testing / QA',
      dev: 'Development',
      dr: 'Disaster Recovery',
      other: 'Other'
    };

    const q = state.search.trim().toLowerCase();
    const tokens = q ? q.split(/\s+/).filter(Boolean) : [];
    const filtered = state.servers.filter((s) => {
      const st = s.status === 'inactive' ? 'inactive' : 'active';
      if (state.filterEngine !== 'all' && s.engine !== state.filterEngine) return false;
      if (state.filterEnv !== 'all' && s.environment !== state.filterEnv) return false;
      if (state.filterStatus !== 'all' && st !== state.filterStatus) return false;
      if (!tokens.length) return true;
      const hay = [
        s.label_name, s.name, s.engine, ENGINE_LABELS[s.engine] || '',
        s.environment, ENV_LABELS[s.environment] || '', ENV_FULL_LABELS[s.environment] || '',
        st, s.host, s.port, s.port ? `${s.host}:${s.port}` : '',
        s.instance_name, s.server_version, s.database_name, s.os_name, s.os_version, s.os_port, s.notes
      ].join(' ').toLowerCase();
      return tokens.every((tok) => hay.includes(tok));
    });

    $('server-count').textContent = `${filtered.length} server${filtered.length === 1 ? '' : 's'}`;
    const list = $('server-list');
    if (!filtered.length) {
      const hasAny = state.servers.length > 0;
      const canAdd = state.profile?.role === 'admin' || state.profile?.role === 'dba';
      list.innerHTML = `<div class="empty-state"><h3>${hasAny ? 'No matching servers' : 'No database servers yet'}</h3><p>${hasAny ? 'Try adjusting your search or filters.' : (canAdd ? 'Add your first server to get started.' : 'Ask your Admin to assign servers to your account.')}</p>${!hasAny && canAdd ? '<button type="button" class="btn btn-primary" id="empty-add-btn">+ Add First Server</button>' : ''}${hasAny ? '<button type="button" class="btn btn-dark" id="empty-clear-filters-btn">Clear filters</button>' : ''}</div>`;
      $('empty-add-btn')?.addEventListener('click', () => openServerForm(null));
      $('empty-clear-filters-btn')?.addEventListener('click', () => {
        state.search = '';
        state.filterEngine = 'all';
        state.filterEnv = 'all';
        state.filterStatus = 'all';
        $('search-input').value = '';
        $('search-clear-btn').classList.add('hidden');
        $('engine-filter').value = 'all';
        $('env-filter').value = 'all';
        $('status-filter').value = 'all';
        renderServers();
      });
      return;
    }

    const renderCard = (s) => {
      const st = s.status === 'inactive' ? 'inactive' : 'active';
      const ep = `${s.host}${s.port ? `:${s.port}` : ''}`;
      const cnt = state.loginCounts[s.id] || 0;
      const showInst = String(s.instance_name || '').trim();
      const engLabel = ENGINE_LABELS[s.engine] || s.engine;
      const labelText = s.label_name || '';
      return `
        <button type="button" class="server-card ${st === 'inactive' ? 'is-inactive' : ''}" data-id="${escapeHtml(s.id)}">
          <div class="sc-main-row">
            <span class="sc-eng-icon" data-engine="${escapeHtml(s.engine)}" aria-hidden="true">${Icons.database}</span>
            <div class="sc-info">
              <div class="sc-title-row">
                <span class="sc-title">${escapeHtml(s.name)}</span>
                ${s.pinned ? `<span class="pin-indicator" title="Pinned">${Icons.starFilled}</span>` : ''}
              </div>
              ${labelText ? `<div class="sc-label-sub">${escapeHtml(labelText)}</div>` : ''}
            </div>
            <span class="sc-status-pill status-${st}"><span class="sc-status-dot"></span>${st === 'inactive' ? 'Inactive' : 'Active'}</span>
          </div>
          <div class="sc-conn-row">
            <span class="sc-conn-icon" aria-hidden="true">${Icons.network}</span>
            <span class="sc-host num">${escapeHtml(ep)}${showInst ? ` · ${escapeHtml(showInst)}` : ''}</span>
          </div>
          <div class="sc-footer">
            <span class="engine-badge" data-engine="${escapeHtml(s.engine)}">${escapeHtml(engLabel)}</span>
            <span class="sc-login-count num">${Icons.key} ${cnt} login${cnt === 1 ? '' : 's'}</span>
          </div>
        </button>`;
    };

    list.classList.remove('server-grid', 'compact');
    list.classList.add('server-groups');

    const pinnedItems = filtered.filter((s) => s.pinned);
    const grouped = new Map();
    for (const env of ENV_ORDER) grouped.set(env, []);
    for (const s of filtered) {
      const k = ENV_ORDER.includes(s.environment) ? s.environment : 'other';
      grouped.get(k).push(s);
    }

    const autoExpand = tokens.length > 0 || state.filterEngine !== 'all' || state.filterEnv !== 'all' || state.filterStatus !== 'all';
    const renderGroup = (key, title, items) => {
      const isOpen = autoExpand || state.expandedGroups.has(key);
      return `
        <div class="env-group env-group-${key}${isOpen ? '' : ' collapsed'}" data-group="${key}">
          <button type="button" class="env-group-header env-hdr-${key}" aria-expanded="${isOpen ? 'true' : 'false'}">
            <span class="env-pill-dot env-dot-${key}" aria-hidden="true"></span>
            <span class="env-group-title">${escapeHtml(title)}</span>
            <span class="env-group-count num">${items.length} server${items.length === 1 ? '' : 's'}</span>
            <span class="env-group-chevron">${Icons.chevronRight}</span>
          </button>
          <div class="env-group-body">
            <div class="server-grid${state.compactView ? ' compact' : ''}">
              ${items.map(renderCard).join('')}
            </div>
          </div>
        </div>
      `;
    };

    const parts = [];
    if (pinnedItems.length > 0) parts.push(renderGroup('pinned', 'Pinned', pinnedItems));
    const visibleEnvs = ENV_ORDER.filter((env) => grouped.get(env).length > 0);
    for (const env of visibleEnvs) parts.push(renderGroup(env, ENV_FULL_LABELS[env], grouped.get(env)));
    list.innerHTML = parts.join('');

    const syncExpandBtn = () => {
      const lbl = $('expand-all-label');
      if (!lbl) return;
      const anyCollapsed = visibleEnvs.some((env) => {
        const el = list.querySelector(`.env-group[data-group="${env}"]`);
        return el && el.classList.contains('collapsed');
      });
      lbl.textContent = anyCollapsed ? 'Expand All' : 'Collapse All';
    };
    syncExpandBtn();

    list.querySelectorAll('.env-group-header').forEach((hdr) => {
      hdr.addEventListener('click', () => {
        const group = hdr.closest('.env-group');
        const key = group.dataset.group;
        const collapsed = group.classList.toggle('collapsed');
        hdr.setAttribute('aria-expanded', collapsed ? 'false' : 'true');
        if (collapsed) state.expandedGroups.delete(key);
        else state.expandedGroups.add(key);
        syncExpandBtn();
      });
    });

    list.querySelectorAll('.server-card').forEach((b) => b.addEventListener('click', () => openServerDetail(b.dataset.id)));
  }

  function sdFieldHtml(label, val, isNum = false) {
    const has = String(val || '').trim() !== '';
    const copy = has ? `<div class="detail-actions"><button type="button" class="mini-icon-btn" data-copy-meta="${escapeHtml(val)}" title="Copy ${escapeHtml(label)}">${Icons.copy}</button></div>` : '';
    return `<div class="sd-field"><div class="sd-field-text"><div class="sd-field-label">${escapeHtml(label)}</div><div class="sd-field-val ${isNum ? 'num' : ''} ${has ? '' : 'sd-field-empty'}">${has ? escapeHtml(val) : '—'}</div></div>${copy}</div>`;
  }

  async function openServerDetail(serverId) {
    try {
      const [srvRows, osLogins, dbLogins] = await Promise.all([
        sbRest(`/servers?id=eq.${encodeURIComponent(serverId)}&select=*`),
        sbRest(`/server_os_logins?server_id=eq.${encodeURIComponent(serverId)}&select=*&order=username.asc`),
        sbRest(`/server_logins?server_id=eq.${encodeURIComponent(serverId)}&select=*&order=username.asc`)
      ]);
      if (!srvRows?.length) return showToast('Server not found or access denied');
      const srv = { ...srvRows[0], host: await decryptHost(srvRows[0].host) };
      const decDbLogins = await Promise.all((dbLogins || []).map(async (l) => ({
        ...l,
        host: await decryptHost(l.host)
      })));
      state.activeServer = srv;
      state.activeOsLogins = osLogins || [];
      state.activeLogins = decDbLogins;
      renderServerDetail();
      $('server-detail-modal').classList.remove('hidden');
    } catch (err) {
      showToast(err.message || 'Could not load server details');
    }
  }

  function renderServerDetail() {
    const s = state.activeServer;
    const writable = canWriteServer(s.id);
    $('sd-engine-badge').textContent = (ENGINE_LABELS[s.engine] || s.engine).toUpperCase();
    const st = s.status === 'inactive' ? 'inactive' : 'active';
    $('sd-env-badge').textContent = (ENV_LABELS[s.environment] || s.environment).toUpperCase();
    const stBadge = $('sd-status-badge');
    if (stBadge) {
      stBadge.textContent = st === 'inactive' ? 'INACTIVE' : 'ACTIVE';
      stBadge.className = `sd-status-pill status-${st}`;
    }
    $('sd-title').textContent = s.name;
    $('sd-host-label').textContent = `${s.host}${s.port ? `:${s.port}` : ''}`;
    $('sd-pin-btn').classList.toggle('pinned', s.pinned);
    $('sd-pin-btn').innerHTML = s.pinned ? Icons.starFilled : Icons.star;
    document.querySelectorAll('.sd-writer-only').forEach((el) => el.classList.toggle('hidden', !writable));

    const osHtml = state.activeOsLogins.length ? state.activeOsLogins.map((o) => `
      <div class="sd-os-cred-item">
        <div class="sd-os-cred-top">
          <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;min-width:0">
            <span class="sd-os-cred-user num">${escapeHtml(o.username)}</span>
            ${pwAgeBadgeHtml(o.updated_at || o.created_at)}
          </div>
          <div class="detail-actions">
            <button type="button" class="mini-icon-btn" data-copy-meta="${escapeHtml(o.username)}" title="Copy">${Icons.copy}</button>
            ${writable ? `<button type="button" class="mini-icon-btn" data-edit-os="${escapeHtml(o.id)}" title="Edit">${Icons.edit}</button><button type="button" class="mini-icon-btn" data-del-os="${escapeHtml(o.id)}" title="Delete">${Icons.trash}</button>` : ''}
          </div>
        </div>
        ${o.password_enc ? `<div class="sd-os-cred-pw"><span class="num" data-os-pw="${escapeHtml(o.id)}" data-shown="0">••••••••••••</span><div class="detail-actions"><button type="button" class="mini-icon-btn" data-rev-os="${escapeHtml(o.id)}" title="Reveal">${Icons.eye}</button><button type="button" class="mini-icon-btn" data-cp-os="${escapeHtml(o.id)}" title="Copy">${Icons.copy}</button></div></div>` : ''}
        ${o.notes ? `<div class="sd-os-cred-notes">${escapeHtml(o.notes)}</div>` : ''}
      </div>`).join('') : `<div class="sd-field"><div class="sd-field-text"><div class="sd-field-val sd-field-empty">No server logins yet.</div></div></div>`;

    $('sd-meta-rows').innerHTML = `
      <div class="sd-card">
        <div class="sd-card-head"><div class="sd-card-head-left"><span class="icon-inline">${Icons.server}</span><span>Host &amp; OS</span></div></div>
        <div class="sd-card-body">
          ${sdFieldHtml('Label Name', s.label_name)}
          <div class="sd-pair-row">${sdFieldHtml('Server Name', s.name)}${sdFieldHtml('Environment', ENV_LABELS[s.environment] || s.environment)}</div>
          <div class="sd-pair-row">${sdFieldHtml('OS', s.os_name)}${sdFieldHtml('OS Version', s.os_version, true)}</div>
          ${sdFieldHtml('OS Port', s.os_port, true)}
        </div>
      </div>
      <div class="sd-card">
        <div class="sd-card-head tint-aqua"><div class="sd-card-head-left"><span class="icon-inline">${Icons.key}</span><span>Server Credentials</span></div>${writable ? `<button type="button" id="sd-add-os-btn" class="sd-card-add-btn">+ Add Login</button>` : ''}</div>
        <div class="sd-card-body">${osHtml}<div class="sd-crypto-note"><span class="icon-inline">${Icons.lock}</span><span>Client-side AES-256-GCM · Audited</span></div></div>
      </div>
      <div class="sd-card">
        <div class="sd-card-head tint-yellow"><div class="sd-card-head-left"><span class="icon-inline">${Icons.database}</span><span>Database Connection</span></div></div>
        <div class="sd-card-body">
          ${sdFieldHtml('Host / IP', s.host, true)}
          <div class="sd-pair-row">${sdFieldHtml('Engine', ENGINE_LABELS[s.engine] || s.engine)}${sdFieldHtml('DB Port', s.port, true)}</div>
          <div class="sd-pair-row">${sdFieldHtml('Instance Name', s.instance_name, true)}${sdFieldHtml('Server Version', s.server_version, true)}</div>
          ${s.database_name ? sdFieldHtml('Default Database', s.database_name, true) : ''}
        </div>
      </div>`;

    const nw = $('sd-notes-wrap');
    if (String(s.notes || '').trim()) { nw.innerHTML = `<strong>Notes</strong>${escapeHtml(s.notes)}`; nw.classList.remove('hidden'); }
    else { nw.classList.add('hidden'); }

    $('sd-meta-rows').querySelectorAll('[data-copy-meta]').forEach((b) => b.addEventListener('click', () => copyText(b.dataset.copyMeta)));
    $('sd-add-os-btn')?.addEventListener('click', () => openOsLoginModal(s.id, null));
    $('sd-meta-rows').querySelectorAll('[data-edit-os]').forEach((b) => b.addEventListener('click', () => openOsLoginModal(s.id, state.activeOsLogins.find((x) => x.id === b.dataset.editOs))));
    $('sd-meta-rows').querySelectorAll('[data-del-os]').forEach((b) => b.addEventListener('click', async () => {
      const o = state.activeOsLogins.find((x) => x.id === b.dataset.delOs);
      if (!o || !(await showConfirm({ title: 'Delete Server Login?', message: `Remove "${o.username}"?`, confirmText: 'Delete' }))) return;
      await sbRest(`/server_os_logins?id=eq.${encodeURIComponent(o.id)}`, { method: 'DELETE' });
      await logAudit('OS_LOGIN_DELETE', 'server', o.id, `${s.name} / ${o.username}`);
      showToast('Server login deleted');
      openServerDetail(s.id);
    }));
    $('sd-meta-rows').querySelectorAll('[data-rev-os]').forEach((b) => b.addEventListener('click', async () => {
      const o = state.activeOsLogins.find((x) => x.id === b.dataset.revOs);
      const el = $('sd-meta-rows').querySelector(`[data-os-pw="${CSS.escape(o.id)}"]`);
      if (el.dataset.shown === '1') { el.textContent = '••••••••••••'; el.dataset.shown = '0'; b.innerHTML = Icons.eye; return; }
      try {
        el.textContent = await decryptText(o.password_enc);
        el.dataset.shown = '1'; b.innerHTML = Icons.eyeOff;
        logAudit('OS_PASSWORD_REVEAL', 'server', o.id, `${s.name} / ${o.username}`);
      } catch { showToast('Wrong Vault Passphrase'); }
    }));
    $('sd-meta-rows').querySelectorAll('[data-cp-os]').forEach((b) => b.addEventListener('click', async () => {
      const o = state.activeOsLogins.find((x) => x.id === b.dataset.cpOs);
      try {
        await copyText(await decryptText(o.password_enc), true);
        logAudit('OS_PASSWORD_COPY', 'server', o.id, `${s.name} / ${o.username}`);
      } catch { showToast('Wrong Vault Passphrase'); }
    }));

    $('sd-login-count').textContent = String(state.activeLogins.length);
    const listEl = $('sd-logins-list');
    if (!state.activeLogins.length) {
      listEl.innerHTML = `<div class="empty-state" style="padding:24px"><p style="margin:0">No database logins saved yet.</p></div>`;
      return;
    }

    listEl.innerHTML = state.activeLogins.map((l) => `
      <div class="login-card">
        <div class="login-card-top">
          <div><div class="login-label">${escapeHtml(l.username)}</div><div class="login-badges"><span class="tag-pill">${escapeHtml(l.auth_type || 'SQL Auth')}</span>${pwAgeBadgeHtml(l.updated_at || l.created_at)}</div></div>
          ${writable ? `<div class="detail-actions"><button type="button" class="mini-icon-btn" data-edit-l="${escapeHtml(l.id)}" title="Edit">${Icons.edit}</button><button type="button" class="mini-icon-btn" data-del-l="${escapeHtml(l.id)}" title="Delete">${Icons.trash}</button></div>` : ''}
        </div>
        <div class="login-kv-grid">
          <div class="login-kv"><div class="login-kv-meta"><span class="login-kv-key">Username</span><span class="login-kv-val num">${escapeHtml(l.username)}</span></div><button type="button" class="mini-icon-btn" data-copy-meta="${escapeHtml(l.username)}" title="Copy">${Icons.copy}</button></div>
          ${l.host ? `<div class="login-kv"><div class="login-kv-meta"><span class="login-kv-key">Host</span><span class="login-kv-val num">${escapeHtml(l.host)}</span></div><button type="button" class="mini-icon-btn" data-copy-meta="${escapeHtml(l.host)}" title="Copy">${Icons.copy}</button></div>` : ''}
          ${l.password_enc ? `<div class="login-kv"><div class="login-kv-meta"><span class="login-kv-key">Password</span><span class="login-kv-val num" data-pw="${escapeHtml(l.id)}" data-shown="0">••••••••••••</span></div><div class="detail-actions"><button type="button" class="mini-icon-btn" data-rev-l="${escapeHtml(l.id)}" title="Reveal">${Icons.eye}</button><button type="button" class="mini-icon-btn" data-cp-l="${escapeHtml(l.id)}" title="Copy">${Icons.copy}</button></div></div>` : ''}
        </div>
        ${l.notes ? `<p class="login-notes">${escapeHtml(l.notes)}</p>` : ''}
      </div>`).join('');

    listEl.querySelectorAll('[data-copy-meta]').forEach((b) => b.addEventListener('click', () => copyText(b.dataset.copyMeta)));
    listEl.querySelectorAll('[data-edit-l]').forEach((b) => b.addEventListener('click', () => openLoginForm(s.id, state.activeLogins.find((x) => x.id === b.dataset.editL))));
    listEl.querySelectorAll('[data-del-l]').forEach((b) => b.addEventListener('click', async () => {
      const l = state.activeLogins.find((x) => x.id === b.dataset.delL);
      if (!l || !(await showConfirm({ title: 'Delete Login?', message: `Remove "${l.username}"?`, confirmText: 'Delete' }))) return;
      await sbRest(`/server_logins?id=eq.${encodeURIComponent(l.id)}`, { method: 'DELETE' });
      await logAudit('LOGIN_DELETE', 'login', l.id, `${s.name} / ${l.username}`);
      showToast('Login deleted');
      await openServerDetail(s.id);
      loadServers();
    }));
    listEl.querySelectorAll('[data-rev-l]').forEach((b) => b.addEventListener('click', async () => {
      const l = state.activeLogins.find((x) => x.id === b.dataset.revL);
      const el = listEl.querySelector(`[data-pw="${CSS.escape(l.id)}"]`);
      if (el.dataset.shown === '1') { el.textContent = '••••••••••••'; el.dataset.shown = '0'; b.innerHTML = Icons.eye; return; }
      try {
        el.textContent = await decryptText(l.password_enc);
        el.dataset.shown = '1'; b.innerHTML = Icons.eyeOff;
        logAudit('PASSWORD_REVEAL', 'login', l.id, `${s.name} / ${l.username}`);
      } catch { showToast('Wrong Vault Passphrase'); }
    }));
    listEl.querySelectorAll('[data-cp-l]').forEach((b) => b.addEventListener('click', async () => {
      const l = state.activeLogins.find((x) => x.id === b.dataset.cpL);
      try {
        await copyText(await decryptText(l.password_enc), true);
        logAudit('PASSWORD_COPY', 'login', l.id, `${s.name} / ${l.username}`);
      } catch { showToast('Wrong Vault Passphrase'); }
    }));
  }

  // ---------- Forms ----------
  function appendInlineServerLoginRow() {
    const container = $('sf-inline-logins');
    if (!container) return;
    const row = document.createElement('div');
    row.className = 'sf-inline-login-card';
    row.innerHTML = `
      <div class="sf-inline-login-head">
        <span class="sf-inline-login-tag">Server Login</span>
        <button type="button" class="icon-btn sf-rm-login danger-hover" aria-label="Remove login" title="Remove">&times;</button>
      </div>
      <div class="sf-inline-login-grid">
        <div class="field-group">
          <label class="field-label">Username</label>
          <input type="text" class="num sf-login-user" placeholder="e.g. sa, adminuser, root" />
        </div>
        <div class="field-group">
          <label class="field-label">Password</label>
          <div class="input-with-action">
            <input type="password" class="sf-login-pw" placeholder="Enter server password" autocomplete="new-password" />
            <button type="button" class="icon-btn sf-login-toggle" aria-label="Show password">${Icons.eye}</button>
            <button type="button" class="icon-btn sf-login-gen" aria-label="Generate password" title="Generate">${Icons.generate}</button>
          </div>
          <div class="pw-strength-meter sf-login-meter" aria-hidden="true">
            <span class="pw-seg"></span><span class="pw-seg"></span><span class="pw-seg"></span><span class="pw-seg"></span>
          </div>
        </div>
        <div class="field-group">
          <label class="field-label">Notes</label>
          <input type="text" class="sf-login-notes" placeholder="e.g. Primary admin, SSH sudo" />
        </div>
      </div>
    `;
    const pw = row.querySelector('.sf-login-pw');
    const tg = row.querySelector('.sf-login-toggle');
    const meter = row.querySelector('.sf-login-meter');
    tg.addEventListener('click', () => togglePw(pw, tg));
    pw.addEventListener('input', () => updateStrengthMeter(meter, pw.value));
    row.querySelector('.sf-login-gen').addEventListener('click', () => {
      const generated = generatePassword(20);
      pw.value = generated;
      pw.type = 'text';
      tg.innerHTML = Icons.eyeOff;
      updateStrengthMeter(meter, generated);
    });
    row.querySelector('.sf-rm-login').addEventListener('click', () => row.remove());
    container.appendChild(row);
    return row;
  }

  function openServerForm(s = null) {
    const isEdit = Boolean(s);
    $('sf-id').value = s ? s.id : '';
    $('sf-title').textContent = isEdit ? 'Edit Database Server' : 'Add Database Server';
    $('sf-label-name').value = s?.label_name || '';
    $('sf-os-name').value = s?.os_name || '';
    $('sf-os-version').value = s?.os_version || '';
    $('sf-name').value = s?.name || '';
    $('sf-os-port').value = s?.os_port || '';
    $('sf-status').value = s?.status === 'inactive' ? 'inactive' : 'active';
    $('sf-engine').value = s?.engine || 'mssql';
    $('sf-host').value = s?.host || '';
    $('sf-port').value = s?.port || (s ? '' : ENGINE_DEFAULT_PORTS.mssql);
    $('sf-instance').value = s?.instance_name || '';
    $('sf-server-version').value = s?.server_version || '';
    $('sf-database').value = s?.database_name || '';
    $('sf-env').value = s?.environment || 'prod';
    $('sf-notes').value = s?.notes || '';

    const credsSection = $('sf-creds-section');
    const inlineList = $('sf-inline-logins');
    if (credsSection && inlineList) {
      inlineList.innerHTML = '';
      credsSection.classList.toggle('hidden', isEdit);
      if (!isEdit) appendInlineServerLoginRow();
    }

    $('server-form-modal').classList.remove('hidden');
  }

  function appendOsLoginRow(o = null, isEdit = false) {
    const row = document.createElement('div');
    row.className = 'login-entry-row';
    row.innerHTML = `
      <div class="login-entry-head"><span class="login-entry-num">${isEdit ? 'Edit Server Login' : 'Server Login'}</span><button type="button" class="icon-btn rm danger-hover">&times;</button></div>
      <div class="os-login-row-3">
        <div class="field-group"><label class="field-label">Username *</label><input type="text" class="num olf-user" value="${escapeHtml(o?.username || '')}" required /></div>
        <div class="field-group"><label class="field-label">Password ${isEdit && o?.password_enc ? '<span class="label-hint">(blank=keep)</span>' : '*'}</label><div class="input-with-action"><input type="password" class="olf-pw" ${isEdit && o?.password_enc ? '' : 'required'} /><button type="button" class="icon-btn tg">${Icons.eye}</button><button type="button" class="icon-btn gn">${Icons.generate}</button></div><div class="pw-strength-meter"><span class="pw-seg"></span><span class="pw-seg"></span><span class="pw-seg"></span><span class="pw-seg"></span></div></div>
        <div class="field-group"><label class="field-label">Notes</label><input type="text" class="olf-notes" value="${escapeHtml(o?.notes || '')}" /></div>
      </div>`;
    const pw = row.querySelector('.olf-pw');
    const tg = row.querySelector('.tg');
    const m = row.querySelector('.pw-strength-meter');
    tg.onclick = () => togglePw(pw, tg);
    pw.oninput = () => updateStrengthMeter(m, pw.value);
    row.querySelector('.gn').onclick = () => { pw.value = generatePassword(20); pw.type = 'text'; tg.innerHTML = Icons.eyeOff; updateStrengthMeter(m, pw.value); };
    row.querySelector('.rm').onclick = () => row.remove();
    $('olf-rows').appendChild(row);
    return row;
  }

  function openOsLoginModal(serverId, o = null) {
    $('olf-id').value = o ? o.id : '';
    $('olf-server-id').value = serverId;
    $('olf-title').textContent = o ? 'Edit Server Login' : 'Add Server Logins';
    $('olf-rows').innerHTML = '';
    $('olf-add-more-wrap').classList.toggle('hidden', Boolean(o));
    appendOsLoginRow(o, Boolean(o));
    $('os-login-modal').classList.remove('hidden');
  }

  function appendLoginRow(l = null, isEdit = false) {
    const row = document.createElement('div');
    row.className = 'login-entry-row';
    row.innerHTML = `
      <div class="login-entry-head"><span class="login-entry-num">${isEdit ? 'Edit Login' : 'Login'}</span><button type="button" class="icon-btn rm danger-hover">&times;</button></div>
      <div class="login-row-5">
        <div class="field-group"><label class="field-label">Username *</label><input type="text" class="num lf-user" value="${escapeHtml(l?.username || '')}" required /></div>
        <div class="field-group"><label class="field-label">Password ${isEdit && l?.password_enc ? '<span class="label-hint">(blank=keep)</span>' : '*'}</label><div class="input-with-action"><input type="password" class="lf-pw" ${isEdit && l?.password_enc ? '' : 'required'} /><button type="button" class="icon-btn tg">${Icons.eye}</button><button type="button" class="icon-btn gn">${Icons.generate}</button></div><div class="pw-strength-meter"><span class="pw-seg"></span><span class="pw-seg"></span><span class="pw-seg"></span><span class="pw-seg"></span></div></div>
        <div class="field-group"><label class="field-label">Host</label><input type="text" class="num lf-host" placeholder="%, localhost" value="${escapeHtml(l?.host || '')}" /></div>
        <div class="field-group"><label class="field-label">Auth Type</label><select class="select-input lf-auth"><option value="SQL Auth">SQL / DB Auth</option><option value="Windows Auth">Windows Auth</option><option value="LDAP / AD">LDAP / AD</option><option value="SSH Tunnel">SSH / Key Auth</option><option value="OS Auth">OS Auth</option><option value="Other">Other</option></select></div>
        <div class="field-group"><label class="field-label">Notes</label><input type="text" class="lf-notes" value="${escapeHtml(l?.notes || '')}" /></div>
      </div>`;
    row.querySelector('.lf-auth').value = l?.auth_type || 'SQL Auth';
    const pw = row.querySelector('.lf-pw');
    const tg = row.querySelector('.tg');
    const m = row.querySelector('.pw-strength-meter');
    tg.onclick = () => togglePw(pw, tg);
    pw.oninput = () => updateStrengthMeter(m, pw.value);
    row.querySelector('.gn').onclick = () => { pw.value = generatePassword(20); pw.type = 'text'; tg.innerHTML = Icons.eyeOff; updateStrengthMeter(m, pw.value); };
    row.querySelector('.rm').onclick = () => row.remove();
    $('lf-rows').appendChild(row);
    return row;
  }

  function openLoginForm(serverId, l = null) {
    $('lf-id').value = l ? l.id : '';
    $('lf-server-id').value = serverId;
    $('lf-title').textContent = l ? 'Edit Database Login' : 'Add Database Logins';
    $('lf-rows').innerHTML = '';
    $('lf-add-more-wrap').classList.toggle('hidden', Boolean(l));
    appendLoginRow(l, Boolean(l));
    $('login-form-modal').classList.remove('hidden');
  }

  // ---------- Team (Admin) ----------
  async function loadUsers() {
    if (state.profile?.role !== 'admin') return;
    try {
      const [users, access] = await Promise.all([
        sbRest('/profiles?select=*&order=username.asc'),
        sbRest('/user_server_access?select=*')
      ]);
      state.users = users || [];
      const map = {};
      for (const a of (access || [])) { (map[a.user_id] = map[a.user_id] || []).push(a.server_id); }
      state.userAccessMap = map;
      $('team-list').innerHTML = state.users.map((u) => {
        const assigned = state.userAccessMap[u.id] || [];
        const scope = (u.role === 'admin' || u.access_scope === 'all') ? 'All Servers' : `${assigned.length} assigned`;
        return `<div class="team-card ${u.is_active ? '' : 'inactive'}">
          <div class="team-card-top"><div><div class="team-name">${escapeHtml(u.display_name)}</div><div class="team-username num">${escapeHtml(u.email)}</div></div><span class="role-pill role-${escapeHtml(u.role)}">${escapeHtml(u.role)}</span></div>
          <div class="team-meta">Access: <strong>${escapeHtml(scope)}</strong> · ${u.is_active ? 'Active' : 'Disabled'}</div>
          <div class="team-actions"><button type="button" class="btn btn-dark btn-sm" data-edit-u="${escapeHtml(u.id)}">Manage</button></div>
        </div>`;
      }).join('');
      $('team-list').querySelectorAll('[data-edit-u]').forEach((b) => b.addEventListener('click', () => {
        const u = state.users.find((x) => x.id === b.dataset.editU);
        if (!u) return;
        $('uf-id').value = u.id;
        $('uf-title').textContent = `Manage ${u.display_name}`;
        $('uf-role').value = u.role;
        $('uf-scope').value = u.access_scope;
        $('uf-active').checked = Boolean(u.is_active);
        const set = new Set(state.userAccessMap[u.id] || []);
        $('uf-servers-list').innerHTML = state.servers.map((s) => `<label class="checkbox-inline"><input type="checkbox" class="uf-cb" value="${escapeHtml(s.id)}" ${set.has(s.id) ? 'checked' : ''} /><span>${escapeHtml(s.name)}</span></label>`).join('');
        $('uf-servers-wrap').classList.toggle('hidden', u.role === 'admin' || u.access_scope !== 'assigned');
        $('user-form-modal').classList.remove('hidden');
      }));
    } catch (err) { showToast(err.message); }
  }

  // ---------- Audit (Admin) ----------
  async function loadAudit() {
    if (state.profile?.role !== 'admin') return;
    try {
      const action = $('audit-action-filter').value;
      const q = $('audit-search-input').value.trim().toLowerCase();
      const path = `/audit_logs?select=*&order=id.desc&limit=200${action && action !== 'ALL' ? `&action=eq.${encodeURIComponent(action)}` : ''}`;
      let logs = await sbRest(path) || [];
      if (q) logs = logs.filter((l) => [l.username, l.action, l.target_name, l.details].join(' ').toLowerCase().includes(q));
      $('audit-list').innerHTML = logs.length ? logs.map((l) => `
        <div class="audit-row">
          <span class="audit-time num">${escapeHtml(formatDateTime24(l.created_at))}</span>
          <span class="audit-action">${escapeHtml(l.action)}</span>
          <span class="audit-user">${escapeHtml(l.username)}</span>
          <span class="audit-detail"><strong>${escapeHtml(l.target_name || '')}</strong>${l.details ? ` — ${escapeHtml(l.details)}` : ''}</span>
        </div>`).join('') : '<div style="padding:24px;text-align:center;color:var(--indigo-soft)">No audit entries found.</div>';
    } catch (err) { showToast(err.message); }
  }

  // ---------- Init ----------
  async function init() {
    $('mode-signin-btn').onclick = () => setAuthMode('signin');
    $('mode-signup-btn').onclick = () => setAuthMode('signup');
    $('auth-toggle-pw').onclick = () => togglePw($('auth-password'), $('auth-toggle-pw'));

    $('auth-form').onsubmit = async (e) => {
      e.preventDefault();
      $('auth-error').classList.add('hidden');
      const email = $('auth-email').value.trim();
      const password = $('auth-password').value;
      try {
        if (state.authMode === 'signup') {
          const data = await sbAuth('/signup', { email, password, data: { display_name: $('auth-displayname').value.trim() || email.split('@')[0], username: email.split('@')[0] } });
          if (data.access_token) { saveSession(data); await loadProfileAndPromptKey(); }
          else showToast('Account created! Check email to confirm, then sign in.');
        } else {
          const data = await sbAuth('/token?grant_type=password', { email, password });
          saveSession(data);
          await loadProfileAndPromptKey();
          logAudit('LOGIN_SUCCESS', 'auth', data.user?.id, email);
        }
      } catch (err) {
        $('auth-error').textContent = err.message;
        $('auth-error').classList.remove('hidden');
      }
    };

    $('vk-toggle').onclick = () => togglePw($('vk-input'), $('vk-toggle'));
    $('vk-signout-btn').onclick = async () => { saveSession(null); handleSignedOut('Signed out'); };
    $('vault-key-form').onsubmit = (e) => {
      e.preventDefault();
      const pw = $('vk-input').value;
      if (pw.length < 8) { $('vk-error').textContent = 'Passphrase must be at least 8 characters.'; $('vk-error').classList.remove('hidden'); return; }
      state.vaultPassphrase = pw;
      _hostDecCache.clear();
      enterApp();
    };

    const doLogout = async () => {
      await logAudit('LOGOUT', 'auth', state.session?.user?.id, state.profile?.username || '');
      try { await sbAuth('/logout', null, state.session?.access_token); } catch {}
      saveSession(null);
      handleSignedOut('Signed out');
    };
    $('header-lock-btn')?.addEventListener('click', () => lockVault('Vault locked. Re-enter your Team Vault Passphrase to continue.'));
    if ($('header-logout-btn')) $('header-logout-btn').onclick = doLogout;
    $('settings-logout-btn').onclick = doLogout;
    $('change-vault-key-btn').onclick = () => { $('vk-input').value = ''; $('vault-key-modal').classList.remove('hidden'); };

    document.querySelectorAll('.top-nav-tab, .nav-tab').forEach((b) => b.onclick = () => switchTab(b.dataset.tab));
    $('search-input').oninput = (e) => { state.search = e.target.value; $('search-clear-btn').classList.toggle('hidden', !state.search); renderServers(); };
    $('search-clear-btn').onclick = () => { state.search = ''; $('search-input').value = ''; $('search-clear-btn').classList.add('hidden'); renderServers(); };
    $('engine-filter').onchange = (e) => { state.filterEngine = e.target.value; renderServers(); };
    $('env-filter').onchange = (e) => { state.filterEnv = e.target.value; renderServers(); };
    $('status-filter').onchange = (e) => { state.filterStatus = e.target.value; renderServers(); };
    $('expand-all-btn')?.addEventListener('click', () => {
      const groups = Array.from(document.querySelectorAll('#server-list .env-group'));
      const envGroups = groups.filter((g) => g.dataset.group !== 'pinned');
      const shouldExpand = envGroups.some((g) => g.classList.contains('collapsed'));
      envGroups.forEach((g) => {
        g.classList.toggle('collapsed', !shouldExpand);
        g.querySelector('.env-group-header')?.setAttribute('aria-expanded', shouldExpand ? 'true' : 'false');
        if (shouldExpand) state.expandedGroups.add(g.dataset.group);
        else state.expandedGroups.delete(g.dataset.group);
      });
      const lbl = $('expand-all-label');
      if (lbl) lbl.textContent = shouldExpand ? 'Collapse All' : 'Expand All';
    });
    $('compact-toggle-btn').onclick = () => { state.compactView = !state.compactView; localStorage.setItem('dbvault_compact', state.compactView ? '1' : '0'); syncCompactUI(); };

    // Server modal
    $('add-server-btn').onclick = () => openServerForm(null);
    $('sf-engine').onchange = () => { if (!$('sf-id').value) $('sf-port').value = ENGINE_DEFAULT_PORTS[$('sf-engine').value] || ''; };
    ['sf-close-btn', 'sf-cancel-btn', 'sf-backdrop'].forEach((id) => $(id).onclick = () => $('server-form-modal').classList.add('hidden'));
    $('sf-add-login-btn')?.addEventListener('click', () => {
      const row = appendInlineServerLoginRow();
      row?.querySelector('.sf-login-user')?.focus();
    });
    $('server-form').onsubmit = async (e) => {
      e.preventDefault();
      const id = $('sf-id').value;
      const inlineLogins = !id
        ? Array.from(document.querySelectorAll('#sf-inline-logins .sf-inline-login-card')).map((r) => ({
            username: r.querySelector('.sf-login-user').value.trim(),
            password: r.querySelector('.sf-login-pw').value,
            notes: r.querySelector('.sf-login-notes').value.trim()
          })).filter((l) => l.username && l.password)
        : [];
      const seenInline = new Set();
      for (const l of inlineLogins) {
        const key = l.username.toLowerCase();
        if (seenInline.has(key)) {
          showToast(`Duplicate server username "${l.username}" is not allowed.`);
          return;
        }
        seenInline.add(key);
      }
      const plainHost = $('sf-host').value.trim();
      const body = {
        label_name: $('sf-label-name').value.trim(), os_name: $('sf-os-name').value.trim(),
        os_version: $('sf-os-version').value.trim(), name: $('sf-name').value.trim(),
        os_port: $('sf-os-port').value.trim(), status: $('sf-status').value, engine: $('sf-engine').value,
        host: await encryptHost(plainHost), port: $('sf-port').value.trim(),
        instance_name: $('sf-instance').value.trim(), server_version: $('sf-server-version').value.trim(),
        database_name: $('sf-database').value.trim(), environment: $('sf-env').value,
        notes: $('sf-notes').value.trim(), updated_by: state.profile.username
      };
      try {
        if (id) {
          await sbRest(`/servers?id=eq.${encodeURIComponent(id)}`, { method: 'PATCH', body });
          logAudit('SERVER_UPDATE', 'server', id, body.name);
          $('server-form-modal').classList.add('hidden');
          await loadServers();
          if (state.activeServer?.id === id) openServerDetail(id);
        } else {
          body.created_by = state.profile.username;
          const res = await sbRest('/servers', { method: 'POST', headers: { Prefer: 'return=representation' }, body });
          const created = res[0];
          if (state.profile.role === 'dba' && state.profile.access_scope === 'assigned') {
            await sbRest('/user_server_access', { method: 'POST', body: { user_id: state.profile.id, server_id: created.id, can_write: true } });
          }
          for (const l of inlineLogins) {
            await sbRest('/server_os_logins', {
              method: 'POST',
              body: { server_id: created.id, username: l.username, password_enc: await encryptText(l.password), notes: l.notes, created_by: state.profile.username, updated_by: state.profile.username }
            });
          }
          logAudit('SERVER_CREATE', 'server', created.id, created.name);
          $('server-form-modal').classList.add('hidden');
          await loadServers();
          openServerDetail(created.id);
        }
        showToast('Server saved');
      } catch (err) { showToast(err.message); }
    };

    // Detail actions
    ['sd-close-btn', 'sd-backdrop'].forEach((id) => $(id).onclick = () => $('server-detail-modal').classList.add('hidden'));
    $('sd-pin-btn').onclick = async () => {
      const s = state.activeServer;
      await sbRest(`/servers?id=eq.${encodeURIComponent(s.id)}`, { method: 'PATCH', body: { pinned: !s.pinned } });
      s.pinned = !s.pinned; renderServerDetail(); loadServers();
    };
    $('sd-dup-btn')?.addEventListener('click', () => {
      const s = state.activeServer;
      if (!s) return;
      $('server-detail-modal').classList.add('hidden');
      openServerForm(null);
      $('sf-title').textContent = 'Duplicate Database Server';
      $('sf-label-name').value = s.label_name || '';
      $('sf-os-name').value = s.os_name || '';
      $('sf-os-version').value = s.os_version || '';
      $('sf-name').value = `${s.name} (Copy)`;
      $('sf-os-port').value = s.os_port || '';
      $('sf-status').value = s.status === 'inactive' ? 'inactive' : 'active';
      $('sf-engine').value = s.engine || 'mssql';
      $('sf-host').value = s.host || '';
      $('sf-port').value = s.port || '';
      $('sf-instance').value = s.instance_name || '';
      $('sf-server-version').value = s.server_version || '';
      $('sf-database').value = s.database_name || '';
      $('sf-env').value = s.environment || 'prod';
      $('sf-notes').value = s.notes || '';
      $('sf-name').select();
    });
    $('sd-edit-btn').onclick = () => openServerForm(state.activeServer);
    $('sd-delete-btn').onclick = async () => {
      const s = state.activeServer;
      if (!(await showConfirm({ title: 'Delete Server?', message: `Delete "${s.name}" and all its logins?`, confirmText: 'Delete' }))) return;
      await sbRest(`/servers?id=eq.${encodeURIComponent(s.id)}`, { method: 'DELETE' });
      logAudit('SERVER_DELETE', 'server', s.id, s.name);
      $('server-detail-modal').classList.add('hidden');
      loadServers(); showToast('Server deleted');
    };
    $('sd-add-login-btn').onclick = () => openLoginForm(state.activeServer.id, null);

    // OS logins form
    ['olf-close-btn', 'olf-cancel-btn', 'olf-backdrop'].forEach((id) => $(id).onclick = () => $('os-login-modal').classList.add('hidden'));
    $('olf-add-more-btn').onclick = () => appendOsLoginRow(null, false);
    $('os-login-form').onsubmit = async (e) => {
      e.preventDefault();
      const id = $('olf-id').value;
      const serverId = $('olf-server-id').value;
      const rows = Array.from(document.querySelectorAll('#olf-rows .login-entry-row'));
      const seenOs = new Set(state.activeOsLogins.filter((o) => o.id !== id).map((o) => String(o.username || '').trim().toLowerCase()));
      for (const r of rows) {
        const u = r.querySelector('.olf-user').value.trim();
        if (seenOs.has(u.toLowerCase())) {
          showToast(`Duplicate server username "${u}" is not allowed.`);
          return;
        }
        seenOs.add(u.toLowerCase());
      }
      try {
        for (const r of rows) {
          const username = r.querySelector('.olf-user').value.trim();
          const pw = r.querySelector('.olf-pw').value;
          const notes = r.querySelector('.olf-notes').value.trim();
          if (id) {
            const patch = { username, notes, updated_by: state.profile.username };
            if (pw) patch.password_enc = await encryptText(pw);
            await sbRest(`/server_os_logins?id=eq.${encodeURIComponent(id)}`, { method: 'PATCH', body: patch });
            logAudit('OS_LOGIN_UPDATE', 'server', id, `${state.activeServer.name} / ${username}`);
          } else {
            await sbRest('/server_os_logins', { method: 'POST', body: { server_id: serverId, username, password_enc: await encryptText(pw), notes, created_by: state.profile.username, updated_by: state.profile.username } });
            logAudit('OS_LOGIN_CREATE', 'server', serverId, `${state.activeServer.name} / ${username}`);
          }
        }
        $('os-login-modal').classList.add('hidden');
        openServerDetail(serverId); showToast('Server login(s) saved');
      } catch (err) { showToast(err.message); }
    };

    // DB logins form
    ['lf-close-btn', 'lf-cancel-btn', 'lf-backdrop'].forEach((id) => $(id).onclick = () => $('login-form-modal').classList.add('hidden'));
    $('lf-add-more-btn').onclick = () => appendLoginRow(null, false);
    $('login-form').onsubmit = async (e) => {
      e.preventDefault();
      const id = $('lf-id').value;
      const serverId = $('lf-server-id').value;
      const rows = Array.from(document.querySelectorAll('#lf-rows .login-entry-row'));
      const seenDb = new Set(state.activeLogins.filter((l) => l.id !== id).map((l) => String(l.username || '').trim().toLowerCase()));
      for (const r of rows) {
        const u = r.querySelector('.lf-user').value.trim();
        if (seenDb.has(u.toLowerCase())) {
          showToast(`Duplicate database username "${u}" is not allowed.`);
          return;
        }
        seenDb.add(u.toLowerCase());
      }
      try {
        for (const r of rows) {
          const username = r.querySelector('.lf-user').value.trim();
          const pw = r.querySelector('.lf-pw').value;
          const host = r.querySelector('.lf-host').value.trim();
          const auth_type = r.querySelector('.lf-auth').value;
          const notes = r.querySelector('.lf-notes').value.trim();
          const encHost = await encryptHost(host);
          if (id) {
            const patch = { username, host: encHost, auth_type, notes, updated_by: state.profile.username };
            if (pw) patch.password_enc = await encryptText(pw);
            await sbRest(`/server_logins?id=eq.${encodeURIComponent(id)}`, { method: 'PATCH', body: patch });
            logAudit('LOGIN_UPDATE', 'login', id, `${state.activeServer.name} / ${username}`);
          } else {
            await sbRest('/server_logins', { method: 'POST', body: { server_id: serverId, username, host: encHost, auth_type, password_enc: await encryptText(pw), notes, created_by: state.profile.username, updated_by: state.profile.username } });
            logAudit('LOGIN_CREATE', 'login', serverId, `${state.activeServer.name} / ${username}`);
          }
        }
        $('login-form-modal').classList.add('hidden');
        await openServerDetail(serverId); loadServers(); showToast('Database login(s) saved');
      } catch (err) { showToast(err.message); }
    };

    // Team form
    $('team-refresh-btn').onclick = loadUsers;
    ['uf-close-btn', 'uf-cancel-btn', 'uf-backdrop'].forEach((id) => $(id).onclick = () => $('user-form-modal').classList.add('hidden'));
    $('uf-role').onchange = () => $('uf-servers-wrap').classList.toggle('hidden', $('uf-role').value === 'admin' || $('uf-scope').value !== 'assigned');
    $('uf-scope').onchange = () => $('uf-servers-wrap').classList.toggle('hidden', $('uf-role').value === 'admin' || $('uf-scope').value !== 'assigned');
    $('user-form').onsubmit = async (e) => {
      e.preventDefault();
      const uid = $('uf-id').value;
      const role = $('uf-role').value;
      const access_scope = role === 'admin' ? 'all' : $('uf-scope').value;
      const is_active = $('uf-active').checked;
      try {
        await sbRest(`/profiles?id=eq.${encodeURIComponent(uid)}`, { method: 'PATCH', body: { role, access_scope, is_active } });
        await sbRest(`/user_server_access?user_id=eq.${encodeURIComponent(uid)}`, { method: 'DELETE' });
        if (access_scope === 'assigned') {
          const ids = Array.from(document.querySelectorAll('.uf-cb:checked')).map((c) => c.value);
          if (ids.length) {
            await sbRest('/user_server_access', { method: 'POST', body: ids.map((sid) => ({ user_id: uid, server_id: sid, can_write: role === 'dba' })) });
          }
        }
        logAudit('USER_UPDATE', 'user', uid, '', `Role: ${role}, Scope: ${access_scope}, Active: ${is_active}`);
        $('user-form-modal').classList.add('hidden');
        loadUsers(); showToast('Member updated');
      } catch (err) { $('uf-error').textContent = err.message; $('uf-error').classList.remove('hidden'); }
    };

    // Audit
    $('audit-refresh-btn').onclick = loadAudit;
    $('audit-action-filter').onchange = loadAudit;
    $('audit-search-input').oninput = loadAudit;

    // Backup Export / Import & Excel CSV
    let backupMode = 'export';
    let pendingEnv = null;
    const openBpw = (mode, env = null) => {
      backupMode = mode; pendingEnv = env;
      $('bpw-title').textContent = mode === 'export' ? 'Export Encrypted Backup' : 'Import Encrypted Backup';
      $('bpw-message').textContent = mode === 'export' ? 'Set a password (8+ chars) to encrypt your .dbvault backup.' : 'Enter the backup password. All passwords will be re-encrypted with your Team Vault Passphrase.';
      $('bpw-submit-btn').textContent = mode === 'export' ? 'Export .dbvault' : 'Decrypt & Import';
      $('bpw-confirm-wrap').classList.toggle('hidden', mode !== 'export');
      $('bpw-confirm').required = mode === 'export';
      $('bpw-error').classList.add('hidden');
      resetPw($('bpw-password'), $('bpw-toggle')); resetPw($('bpw-confirm'), $('bpw-confirm-toggle'));
      $('backup-pw-modal').classList.remove('hidden');
    };
    ['bpw-close-btn', 'bpw-cancel-btn', 'bpw-backdrop'].forEach((id) => $(id).onclick = () => $('backup-pw-modal').classList.add('hidden'));
    $('bpw-toggle').onclick = () => togglePw($('bpw-password'), $('bpw-toggle'));
    $('bpw-confirm-toggle').onclick = () => togglePw($('bpw-confirm'), $('bpw-confirm-toggle'));
    $('backup-export-btn').onclick = () => openBpw('export');
    $('backup-import-btn').onclick = () => $('backup-file-input').click();
    $('backup-file-input').onchange = async (e) => {
      const f = e.target.files?.[0]; e.target.value = '';
      if (!f) return;
      try { openBpw('import', JSON.parse(await f.text())); } catch { showToast('Invalid .dbvault file'); }
    };
    $('backup-pw-form').onsubmit = async (e) => {
      e.preventDefault();
      const pw = $('bpw-password').value;
      const submitBtn = $('bpw-submit-btn');
      if (submitBtn.disabled) return;
      $('bpw-error').classList.add('hidden');

      if (backupMode === 'export') {
        if (pw !== $('bpw-confirm').value) { $('bpw-error').textContent = 'Passwords do not match.'; $('bpw-error').classList.remove('hidden'); return; }
        submitBtn.disabled = true;
        const prevText = submitBtn.textContent;
        submitBtn.textContent = 'Exporting...';
        try {
          const [servers, osL, dbL] = await Promise.all([sbRest('/servers?select=*'), sbRest('/server_os_logins?select=*'), sbRest('/server_logins?select=*')]);
          const srvList = servers || [];
          const osList = osL || [];
          const dbList = dbL || [];
          const srvNameById = new Map(srvList.map((s) => [s.id, s.name]));

          // Decrypt all server hosts, OS passwords, and DB passwords/hosts in parallel (cached)
          const [decSrvHosts, decOsPws, decDbPws, decDbHosts] = await Promise.all([
            Promise.all(srvList.map((s) => decryptHost(s.host))),
            Promise.all(osList.map(async (o) => {
              if (!o.password_enc) return '';
              try { return await decryptText(o.password_enc); }
              catch { throw new Error(`Could not decrypt server login "${o.username}" on "${srvNameById.get(o.server_id) || 'server'}". Check your Team Vault Passphrase.`); }
            })),
            Promise.all(dbList.map(async (l) => {
              if (!l.password_enc) return '';
              try { return await decryptText(l.password_enc); }
              catch { throw new Error(`Could not decrypt DB login "${l.username}" on "${srvNameById.get(l.server_id) || 'server'}". Check your Team Vault Passphrase.`); }
            })),
            Promise.all(dbList.map((l) => l.host ? decryptHost(l.host) : Promise.resolve('')))
          ]);

          const osBySrv = new Map();
          osList.forEach((o, idx) => {
            const arr = osBySrv.get(o.server_id) || [];
            arr.push({ username: o.username, password: decOsPws[idx], notes: o.notes || '' });
            osBySrv.set(o.server_id, arr);
          });
          const dbBySrv = new Map();
          dbList.forEach((l, idx) => {
            const arr = dbBySrv.get(l.server_id) || [];
            arr.push({ username: l.username, host: decDbHosts[idx], password: decDbPws[idx], authType: l.auth_type || 'SQL Auth', notes: l.notes || '' });
            dbBySrv.set(l.server_id, arr);
          });

          const payload = {
            servers: srvList.map((s, idx) => ({
              labelName: s.label_name, name: s.name, engine: s.engine, environment: s.environment,
              status: s.status === 'inactive' ? 'inactive' : 'active',
              host: decSrvHosts[idx], port: s.port, instanceName: s.instance_name,
              serverVersion: s.server_version, databaseName: s.database_name,
              osName: s.os_name, osVersion: s.os_version, osPort: s.os_port,
              notes: s.notes, pinned: s.pinned,
              osLogins: osBySrv.get(s.id) || [],
              logins: dbBySrv.get(s.id) || []
            }))
          };
          const env = await encryptBackup(payload, pw);
          const url = URL.createObjectURL(new Blob([JSON.stringify(env, null, 2)], { type: 'application/octet-stream' }));
          const d = new Date();
          const p = (n) => String(n).padStart(2, '0');
          const stamp = `${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}T${p(d.getHours())}${p(d.getMinutes())}${p(d.getSeconds())}`;
          const a = document.createElement('a');
          a.href = url;
          a.download = `dbvault-backup-${stamp}.dbvault`;
          document.body.appendChild(a);
          a.click();
          a.remove();
          setTimeout(() => URL.revokeObjectURL(url), 1000);
          logAudit('BACKUP_EXPORT', 'backup', '', `${(servers || []).length} server(s)`);
          $('backup-pw-modal').classList.add('hidden');
          showToast('Encrypted backup exported');
        } catch (err) {
          $('bpw-error').textContent = (err && err.message) ? err.message : 'Export failed — check your Team Vault Passphrase.';
          $('bpw-error').classList.remove('hidden');
        } finally {
          submitBtn.disabled = false;
          submitBtn.textContent = prevText;
        }
      } else {
        submitBtn.disabled = true;
        try {
          const decObj = await decryptBackup(pendingEnv, pw);
          const [existingServers, existingOs, existingDb] = await Promise.all([
            sbRest('/servers?select=id,name,host,port,engine,instance_name,environment'),
            sbRest('/server_os_logins?select=server_id,username'),
            sbRest('/server_logins?select=server_id,username,host')
          ]);
          const srvKey = (name, host, port, engine, instanceName, env) => [
            String(name || '').trim().toLowerCase(),
            String(host || '').trim().toLowerCase(),
            String(port || '').trim(),
            String(engine || 'other').trim().toLowerCase(),
            String(instanceName || '').trim().toLowerCase(),
            String(env || 'prod').trim().toLowerCase()
          ].join('|');
          const serverMap = new Map();
          for (const es of (existingServers || [])) {
            serverMap.set(srvKey(es.name, await decryptHost(es.host), es.port, es.engine, es.instance_name, es.environment), es.id);
          }
          const osKeySet = new Set((existingOs || []).map((o) => `${o.server_id}|${String(o.username || '').trim().toLowerCase()}`));
          const dbKeySet = new Set();
          for (const l of (existingDb || [])) {
            dbKeySet.add(`${l.server_id}|${String(l.username || '').trim().toLowerCase()}|${String(await decryptHost(l.host) || '').trim().toLowerCase()}`);
          }

          let added = 0;
          let skipped = 0;
          let loginsAdded = 0;
          for (const s of (decObj.servers || [])) {
            const name = String(s.name || '').trim();
            const host = String(s.host || '').trim();
            const port = String(s.port || '').trim();
            const instanceName = String(s.instanceName || '').trim();
            const engine = String(s.engine || 'other').trim().toLowerCase();
            const environment = String(s.environment || 'prod').trim().toLowerCase();
            if (!name || !host) { skipped++; continue; }
            const key = srvKey(name, host, port, engine, instanceName, environment);
            let sid = serverMap.get(key);
            if (sid) {
              skipped++;
            } else {
              const statusVal = String(s.status || 'active').toLowerCase() === 'inactive' ? 'inactive' : 'active';
              const res = await sbRest('/servers', { method: 'POST', headers: { Prefer: 'return=representation' }, body: { label_name: s.labelName || '', name, engine, environment: s.environment || 'prod', status: statusVal, host: await encryptHost(host), port: s.port || '', instance_name: s.instanceName || '', server_version: s.serverVersion || '', database_name: s.databaseName || '', os_name: s.osName || 'Other', os_version: s.osVersion || '-', os_port: s.osPort || '', notes: s.notes || '', created_by: state.profile.username, updated_by: state.profile.username } });
              sid = res[0].id;
              serverMap.set(key, sid);
              added++;
            }
            if (s.osPassword) {
              const ok = `${sid}|${String(s.osUsername || 'admin').trim().toLowerCase()}`;
              if (!osKeySet.has(ok)) {
                await sbRest('/server_os_logins', { method: 'POST', body: { server_id: sid, username: s.osUsername || 'admin', password_enc: await encryptText(s.osPassword), notes: '' } });
                osKeySet.add(ok);
                loginsAdded++;
              }
            }
            for (const o of (s.osLogins || [])) {
              const ok = `${sid}|${String(o.username || '').trim().toLowerCase()}`;
              if (!o.username || osKeySet.has(ok)) continue;
              await sbRest('/server_os_logins', { method: 'POST', body: { server_id: sid, username: o.username, password_enc: o.password ? await encryptText(o.password) : '', notes: o.notes || '' } });
              osKeySet.add(ok);
              loginsAdded++;
            }
            for (const l of (s.logins || [])) {
              const dk = `${sid}|${String(l.username || '').trim().toLowerCase()}|${String(l.host || '').trim().toLowerCase()}`;
              if (!l.username || dbKeySet.has(dk)) continue;
              await sbRest('/server_logins', { method: 'POST', body: { server_id: sid, username: l.username, host: await encryptHost(l.host || ''), auth_type: l.authType || 'SQL Auth', password_enc: l.password ? await encryptText(l.password) : '', notes: l.notes || '' } });
              dbKeySet.add(dk);
              loginsAdded++;
            }
          }
          logAudit('BACKUP_IMPORT', 'backup', '', `${added} added`, `Skipped ${skipped}, added ${loginsAdded} login(s)`);
          $('backup-pw-modal').classList.add('hidden');
          await loadServers();
          showToast(`Imported: ${added} server(s), ${loginsAdded} login(s) (${skipped} skipped)`);
        } catch (err) {
          $('bpw-error').textContent = err.message || 'Wrong password or invalid backup';
          $('bpw-error').classList.remove('hidden');
        } finally {
          submitBtn.disabled = false;
        }
      }
    };

    $('backup-excel-btn').onclick = async () => {
      if (!(await showConfirm({ title: 'Export to Excel (.xlsx)?', message: 'Downloads a native multi-tab Excel workbook (All Servers + separate tab per DB engine) containing plaintext passwords. Keep it safe.', confirmText: 'Download Excel' }))) return;
      const btn = $('backup-excel-btn');
      const prevBtnHtml = btn.innerHTML;
      btn.disabled = true;
      btn.textContent = 'Exporting...';
      try {
        if (!window.DBVaultXlsx || !window.DBVaultXlsx.createXlsxBytes) {
          throw new Error('Excel exporter module not loaded. Refresh the page.');
        }
        const headers = ['Label Name','OS','OS Version','Server Name','OS Port','OS Username','OS Password','Engine','Host / IP','DB Port','Instance Name','Server Version','Default Database','Environment','Status','Server Notes','Login Username','Login Password','Login Host','Auth Type','Login Notes'];

        const [servers, osL, dbL] = await Promise.all([
          sbRest('/servers?select=*&order=name.asc'),
          sbRest('/server_os_logins?select=*&order=username.asc'),
          sbRest('/server_logins?select=*&order=username.asc')
        ]);

        const srvListAll = servers || [];
        const osListAll = osL || [];
        const dbListAll = dbL || [];
        const srvNameById = new Map(srvListAll.map((s) => [s.id, s.name]));

        // Decrypt ONCE in parallel before building All Servers + per-engine sheets
        const [decSrvHosts, decOsPws, decDbPws, decDbHosts] = await Promise.all([
          Promise.all(srvListAll.map((s) => decryptHost(s.host))),
          Promise.all(osListAll.map(async (o) => {
            if (!o.password_enc) return '';
            try { return await decryptText(o.password_enc); }
            catch { throw new Error(`Could not decrypt server login "${o.username}" on "${srvNameById.get(o.server_id) || 'server'}". Check your Team Vault Passphrase.`); }
          })),
          Promise.all(dbListAll.map(async (l) => {
            if (!l.password_enc) return '';
            try { return await decryptText(l.password_enc); }
            catch { throw new Error(`Could not decrypt DB login "${l.username}" on "${srvNameById.get(l.server_id) || 'server'}". Check your Team Vault Passphrase.`); }
          })),
          Promise.all(dbListAll.map((l) => l.host ? decryptHost(l.host) : Promise.resolve('')))
        ]);

        const hostBySrv = new Map(srvListAll.map((s, idx) => [s.id, decSrvHosts[idx]]));
        const osPwById = new Map(osListAll.map((o, idx) => [o.id, decOsPws[idx]]));
        const dbPwById = new Map(dbListAll.map((l, idx) => [l.id, decDbPws[idx]]));
        const dbHostById = new Map(dbListAll.map((l, idx) => [l.id, decDbHosts[idx]]));

        const buildSections = async (srvList) => {
          const sections = [];
          for (const s of srvList) {
            const srvOs = osListAll.filter((x) => x.server_id === s.id);
            const srvDb = dbListAll.filter((x) => x.server_id === s.id);
            const rowCount = Math.max(1, srvOs.length, srvDb.length);
            const rows = [];
            const srvHostPlain = hostBySrv.get(s.id) || '';
            for (let i = 0; i < rowCount; i++) {
              const o = srvOs[i] || null;
              const l = srvDb[i] || null;
              const osPw = o ? (osPwById.get(o.id) || '') : '';
              const dbPw = l ? (dbPwById.get(l.id) || '') : '';
              const loginHostPlain = l ? (dbHostById.get(l.id) || '') : '';
              rows.push([
                s.label_name, s.os_name, s.os_version, s.name, s.os_port,
                o?.username || '', osPw,
                String(s.engine || '').toUpperCase(), srvHostPlain, s.port, s.instance_name, s.server_version, s.database_name,
                String(s.environment || '').toUpperCase(), String(s.status || 'active').toUpperCase(), s.notes,
                l?.username || '', dbPw, loginHostPlain, l?.auth_type || '', l?.notes || ''
              ]);
            }
            const ep = `${srvHostPlain || ''}${s.port ? `:${s.port}` : ''}`;
            const osInfo = [s.os_name, s.os_version].filter(Boolean).join(' ');
            const title = [
              s.name || 'Server',
              String(s.engine || '').toUpperCase(),
              String(s.environment || '').toUpperCase(),
              String(s.status || 'active').toUpperCase(),
              ep,
              osInfo,
              `(${srvOs.length} Server Login${srvOs.length === 1 ? '' : 's'} · ${srvDb.length} DB Login${srvDb.length === 1 ? '' : 's'})`
            ].filter(Boolean).join('  ·  ');
            sections.push({ title, rows });
          }
          return sections;
        };

        const byEngine = new Map();
        for (const s of (servers || [])) {
          const eng = String(s.engine || 'other').toUpperCase();
          const arr = byEngine.get(eng) || [];
          arr.push(s);
          byEngine.set(eng, arr);
        }

        const sheets = [{ name: 'All Servers', headers, sections: await buildSections(servers || []) }];
        for (const [eng, list] of Array.from(byEngine.entries()).sort((a, b) => a[0].localeCompare(b[0]))) {
          sheets.push({ name: eng, headers, sections: await buildSections(list) });
        }

        const xlsxBytes = window.DBVaultXlsx.createXlsxBytes(sheets);
        const url = URL.createObjectURL(new Blob([xlsxBytes], { type: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet' }));
          const d = new Date();
          const p = (n) => String(n).padStart(2, '0');
          const stamp = `${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}T${p(d.getHours())}${p(d.getMinutes())}${p(d.getSeconds())}`;
          const a = document.createElement('a');
          a.href = url;
          a.download = `dbvault-export-${stamp}.xlsx`;
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
        logAudit('EXCEL_EXPORT', 'backup', '', `${(servers || []).length} server(s)`, `${byEngine.size} engine tab(s)`);
        showToast('Excel workbook exported (.xlsx)');
      } catch (err) {
        showToast((err && err.message) ? err.message : 'Excel export failed');
      } finally {
        btn.disabled = false;
        btn.innerHTML = prevBtnHtml;
      }
    };

    // Idle auto-lock (30 min) & auto-signout (24 hrs)
    ['mousemove', 'mousedown', 'keydown', 'scroll', 'touchstart', 'click'].forEach((ev) => {
      document.addEventListener(ev, () => recordActivity(false), { passive: true });
    });
    document.addEventListener('visibilitychange', () => {
      if (!document.hidden) checkIdleTimeout();
    });
    setInterval(checkIdleTimeout, 30 * 1000);

    // Restore saved session if present
    try {
      const raw = localStorage.getItem(SESSION_KEY);
      if (raw) {
        const lastRaw = Number(localStorage.getItem(LAST_ACTIVITY_KEY) || '0');
        if (lastRaw && (Date.now() - lastRaw) >= IDLE_SIGNOUT_MS) {
          saveSession(null);
          handleSignedOut('Signed out after 24 hours of inactivity.');
        } else {
          state.session = JSON.parse(raw);
          await loadProfileAndPromptKey();
        }
      }
    } catch { saveSession(null); }
  }

  document.addEventListener('DOMContentLoaded', init);
})();
