/** Self-contained Landing / Upload / My Files UI assets (strict CSP, zero inline JS/CSS). */

export const INDEX_HTML = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>HBSP Server — Hive Blob Storage Protocol</title>
  <link rel="stylesheet" href="/_ui/style.css">
  <script src="/_ui/app.js" defer></script>
</head>
<body>
  <main class="container">
    <header class="hero">
      <div class="hero-row">
        <div>
          <h1>HBSP Server</h1>
          <p class="subtitle">Hive Blob Storage Protocol server — content-addressed storage with Hive posting-key auth</p>
        </div>
        <span id="version-badge" class="badge">v0.1.0</span>
      </div>
    </header>

    <section class="panel" aria-labelledby="stats-heading">
      <h2 id="stats-heading">Server Stats</h2>
      <div class="stats-grid">
        <div class="stat-card">
          <div id="stat-blobs" class="stat-val">—</div>
          <div class="stat-label">Total Blobs</div>
        </div>
        <div class="stat-card">
          <div id="stat-bytes" class="stat-val">—</div>
          <div class="stat-label">Storage Used</div>
        </div>
        <div class="stat-card">
          <div id="stat-uploads24h" class="stat-val">—</div>
          <div class="stat-label">Uploads (24h)</div>
        </div>
      </div>
    </section>

    <section class="panel" aria-labelledby="info-heading">
      <h2 id="info-heading">Server Info</h2>
      <dl class="info-list">
        <div class="info-row"><dt>Max upload size</dt><dd id="info-max-bytes">—</dd></div>
        <div class="info-row"><dt>Authentication</dt><dd id="info-auth">Required (Hive Posting Key)</dd></div>
        <div class="info-row"><dt>Accepted types</dt><dd id="info-types">*</dd></div>
        <div class="info-row"><dt>Min Hive reputation</dt><dd id="info-rep-min">—</dd></div>
        <div class="info-row"><dt>Weekly upload quota</dt><dd id="info-quota">—</dd></div>
        <div class="info-row"><dt>Media optimization</dt><dd id="info-media">Disabled (Phase 2)</dd></div>
      </dl>
    </section>

    <section class="panel" aria-labelledby="workspace-heading">
      <div class="workspace-head">
        <h2 id="workspace-heading">Upload &amp; Files</h2>
        <div id="ext-status" class="ext-pill ext-missing">Checking Hive signer…</div>
      </div>

      <form id="auth-form" class="auth-bar" autocomplete="off">
        <label class="sr-only" for="hive-account">Hive account</label>
        <input id="hive-account" type="text" placeholder="Hive account (e.g. alice)" autocapitalize="none" spellcheck="false" required>
        <button id="connect-btn" type="submit" class="btn btn-primary">Connect Hive</button>
        <button id="disconnect-btn" type="button" class="btn btn-ghost" hidden>Disconnect</button>
        <span id="auth-status" class="auth-pill" hidden></span>
      </form>
      <p id="signer-hint" class="muted hint">Sign in with Fire Hive Login (recommended) or Hive Keychain to sign uploads, lists, and deletes with your posting key.</p>
      <div id="auth-error" class="alert alert-error" hidden></div>

      <div class="tabs" role="tablist">
        <button id="tab-upload" type="button" role="tab" aria-selected="true" class="tab active">Upload</button>
        <button id="tab-files" type="button" role="tab" aria-selected="false" class="tab">My Files</button>
      </div>

      <div id="panel-upload" role="tabpanel">
        <div id="dropzone" class="dropzone" tabindex="0" role="button" aria-label="Select or drop files to upload">
          <input id="file-input" type="file" multiple hidden>
          <p class="drop-title">Drop files here, click to select, or paste from clipboard</p>
          <p id="drop-sub" class="muted">Hive posting-key signature required per upload</p>
        </div>
        <div id="upload-list" class="item-list"></div>
      </div>

      <div id="panel-files" role="tabpanel" hidden>
        <div class="files-toolbar">
          <button id="refresh-files-btn" type="button" class="btn btn-ghost">Refresh</button>
          <span id="files-summary" class="muted"></span>
        </div>
        <div id="files-grid" class="files-grid"></div>
        <div id="files-more-wrap" class="more-wrap" hidden>
          <button id="load-more-btn" type="button" class="btn btn-ghost">Load more</button>
        </div>
      </div>
    </section>

    <footer class="footer">
      <a href="/.well-known/hbsp.json">/.well-known/hbsp.json</a>
      <span class="dot">·</span>
      <span>Content-addressed SHA-256 storage · Hive-native auth</span>
    </footer>
  </main>
</body>
</html>
`;

export const STYLE_CSS = `:root {
  color-scheme: dark;
  --bg: #0d1117;
  --panel: #161b22;
  --panel-alt: #1c222b;
  --border: #30363d;
  --text: #e6edf3;
  --muted: #8b949e;
  --accent: #e31337;
  --accent-hover: #ff2b4f;
  --link: #58a6ff;
  --ok: #3fb950;
  --warn: #d29922;
  --err: #f85149;
  --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
}

* {
  box-sizing: border-box;
}

body {
  margin: 0;
  background: var(--bg);
  color: var(--text);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  font-size: 15px;
  line-height: 1.5;
}

a {
  color: var(--link);
  text-decoration: none;
}

a:hover {
  text-decoration: underline;
}

.sr-only {
  position: absolute;
  width: 1px;
  height: 1px;
  overflow: hidden;
  clip: rect(0, 0, 0, 0);
}

.container {
  max-width: 880px;
  margin: 0 auto;
  padding: 28px 18px 48px;
}

.hero {
  margin-bottom: 20px;
}

.hero-row {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 12px;
}

h1 {
  margin: 0 0 4px;
  font-size: 28px;
  letter-spacing: -0.02em;
}

h2 {
  margin: 0 0 14px;
  font-size: 16px;
  font-weight: 600;
  color: var(--text);
}

.subtitle {
  margin: 0;
  color: var(--muted);
}

.badge {
  font-family: var(--mono);
  font-size: 12px;
  padding: 4px 10px;
  border-radius: 999px;
  border: 1px solid var(--border);
  background: var(--panel);
  color: var(--muted);
  white-space: nowrap;
}

.panel {
  background: var(--panel);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 18px 20px;
  margin-bottom: 16px;
}

.stats-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 12px;
}

.stat-card {
  background: var(--panel-alt);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 14px;
}

.stat-val {
  font-size: 24px;
  font-weight: 700;
  letter-spacing: -0.02em;
}

.stat-label {
  font-size: 13px;
  color: var(--muted);
  margin-top: 2px;
}

.info-list {
  margin: 0;
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 10px 24px;
}

.info-row {
  display: flex;
  justify-content: space-between;
  gap: 12px;
  padding: 6px 0;
  border-bottom: 1px solid rgba(48, 54, 61, 0.55);
}

.info-row dt {
  color: var(--muted);
}

.info-row dd {
  margin: 0;
  font-family: var(--mono);
  font-size: 13px;
  text-align: right;
}

.workspace-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
  margin-bottom: 14px;
}

.workspace-head h2 {
  margin: 0;
}

.ext-pill,
.auth-pill {
  font-size: 12px;
  padding: 4px 10px;
  border-radius: 999px;
  border: 1px solid var(--border);
}

.ext-ok,
.auth-pill {
  color: var(--ok);
  border-color: rgba(63, 185, 80, 0.4);
  background: rgba(63, 185, 80, 0.1);
}

.ext-missing {
  color: var(--warn);
  border-color: rgba(210, 153, 34, 0.4);
  background: rgba(210, 153, 34, 0.1);
}

.auth-bar {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  align-items: center;
}

.auth-bar input {
  flex: 1 1 220px;
  min-width: 180px;
  background: var(--bg);
  color: var(--text);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 9px 12px;
  font-size: 14px;
}

.auth-bar input:focus {
  outline: 2px solid var(--link);
  outline-offset: -1px;
}

.btn {
  cursor: pointer;
  border-radius: 6px;
  padding: 9px 14px;
  font-size: 13px;
  font-weight: 600;
  border: 1px solid var(--border);
  background: var(--panel-alt);
  color: var(--text);
}

.btn:hover:not(:disabled) {
  border-color: #8b949e;
}

.btn:disabled {
  opacity: 0.55;
  cursor: not-allowed;
}

.btn-primary {
  background: var(--accent);
  border-color: var(--accent);
  color: #fff;
}

.btn-primary:hover:not(:disabled) {
  background: var(--accent-hover);
  border-color: var(--accent-hover);
}

.btn-danger {
  color: var(--err);
  border-color: rgba(248, 81, 73, 0.4);
}

.btn-danger:hover:not(:disabled) {
  background: rgba(248, 81, 73, 0.14);
}

.btn-sm {
  padding: 5px 10px;
  font-size: 12px;
}

.muted {
  color: var(--muted);
  font-size: 13px;
}

.hint {
  margin: 8px 0 14px;
}

.alert {
  padding: 10px 12px;
  border-radius: 6px;
  font-size: 13px;
  margin-bottom: 12px;
}

.alert-error {
  color: #ffdcd7;
  background: rgba(248, 81, 73, 0.14);
  border: 1px solid rgba(248, 81, 73, 0.45);
}

.tabs {
  display: flex;
  gap: 8px;
  border-bottom: 1px solid var(--border);
  margin-bottom: 14px;
}

.tab {
  cursor: pointer;
  background: transparent;
  border: none;
  border-bottom: 2px solid transparent;
  color: var(--muted);
  padding: 8px 12px;
  font-size: 14px;
  font-weight: 600;
}

.tab.active {
  color: var(--text);
  border-bottom-color: var(--accent);
}

.dropzone {
  border: 2px dashed var(--border);
  border-radius: 8px;
  padding: 32px 16px;
  text-align: center;
  cursor: pointer;
  background: var(--bg);
  transition: border-color 0.15s ease, background 0.15s ease;
}

.dropzone:hover,
.dropzone.dragover,
.dropzone:focus-visible {
  border-color: var(--link);
  background: rgba(88, 166, 255, 0.06);
  outline: none;
}

.drop-title {
  margin: 0 0 4px;
  font-weight: 600;
}

.item-list {
  display: flex;
  flex-direction: column;
  gap: 10px;
  margin-top: 14px;
}

.upload-item {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
  background: var(--bg);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 10px 12px;
}

.upload-meta {
  min-width: 0;
  flex: 1;
}

.upload-name {
  font-weight: 600;
  word-break: break-word;
}

.upload-sub {
  font-size: 12px;
  color: var(--muted);
  font-family: var(--mono);
  word-break: break-all;
}

.status-ok {
  color: var(--ok);
}

.status-err {
  color: var(--err);
}

.upload-actions,
.card-actions {
  display: flex;
  gap: 6px;
  flex-wrap: wrap;
}

.files-toolbar {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 12px;
}

.files-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(220px, 1fr));
  gap: 12px;
}

.file-card {
  display: flex;
  flex-direction: column;
  background: var(--bg);
  border: 1px solid var(--border);
  border-radius: 8px;
  overflow: hidden;
}

.file-preview {
  height: 140px;
  background: #090c10;
  display: flex;
  align-items: center;
  justify-content: center;
  overflow: hidden;
  border-bottom: 1px solid var(--border);
}

.file-preview img {
  width: 100%;
  height: 100%;
  object-fit: cover;
}

.file-preview audio,
.file-preview video {
  width: 94%;
  max-height: 132px;
}

.file-badge {
  font-family: var(--mono);
  font-size: 12px;
  color: var(--muted);
  padding: 6px 10px;
  border: 1px solid var(--border);
  border-radius: 6px;
}

.file-body {
  padding: 10px 12px;
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.file-hash {
  font-family: var(--mono);
  font-size: 12px;
  word-break: break-all;
}

.file-meta {
  font-size: 12px;
  color: var(--muted);
}

.more-wrap {
  margin-top: 14px;
  text-align: center;
}

.footer {
  margin-top: 24px;
  text-align: center;
  font-size: 13px;
  color: var(--muted);
}

.dot {
  margin: 0 6px;
}

@media (max-width: 640px) {
  .stats-grid,
  .info-list {
    grid-template-columns: 1fr;
  }
}
`;

export const APP_JS = `'use strict';

(function () {
  var ACCOUNT_RE = /^(?=.{3,16}$)[a-z][a-z0-9-]+[a-z0-9](?:\\.[a-z][a-z0-9-]+[a-z0-9])*$/;
  var SIG_RE = /^[0-9a-f]{130}$/;

  var state = {
    username: sessionStorage.getItem('hbsp_account') || '',
    listAuth: '',
    listExpiry: 0,
    info: { maxBytes: 20 * 1024 * 1024, repMin: 10, quotaWeekly: 700 },
    filesOffset: 0,
    filesLoaded: false,
    seq: 0,
  };

  function el(id) {
    return document.getElementById(id);
  }

  function formatBytes(n) {
    if (!Number.isFinite(n) || n <= 0) return '0 B';
    var units = ['B', 'KB', 'MB', 'GB', 'TB'];
    var i = 0;
    var v = n;
    while (v >= 1024 && i < units.length - 1) {
      v /= 1024;
      i++;
    }
    return (i === 0 ? String(v) : v.toFixed(v >= 100 ? 0 : 2).replace(/\\.00$/, '')) + ' ' + units[i];
  }

  function formatDate(unix) {
    if (!unix) return '';
    return new Date(unix * 1000).toLocaleString();
  }

  function showError(msg) {
    var box = el('auth-error');
    if (!msg) {
      box.hidden = true;
      box.textContent = '';
      return;
    }
    box.textContent = msg;
    box.hidden = false;
  }

  function setConnectedUi() {
    var connected = Boolean(state.username);
    el('hive-account').value = state.username;
    el('hive-account').disabled = connected;
    el('connect-btn').hidden = connected;
    el('disconnect-btn').hidden = !connected;
    var pill = el('auth-status');
    pill.hidden = !connected;
    pill.textContent = connected ? '@' + state.username + ' connected' : '';
    el('drop-sub').textContent = connected
      ? 'Signed as @' + state.username + ' · Max ' + formatBytes(state.info.maxBytes)
      : 'Connect a Hive account above to sign uploads';
  }

  function detectExtension() {
    var pill = el('ext-status');
    if (window.hive_keychain && typeof window.hive_keychain.requestSignBuffer === 'function') {
      pill.className = 'ext-pill ext-ok';
      pill.textContent = 'Hive signer detected';
      if (typeof window.hive_keychain.requestHandshake === 'function') {
        try {
          window.hive_keychain.requestHandshake(function () {});
        } catch (_e) {
          /* ignore handshake errors */
        }
      }
      return true;
    }
    pill.className = 'ext-pill ext-missing';
    pill.textContent = 'No Hive extension detected';
    return false;
  }

  function signBuffer(username, message) {
    return new Promise(function (resolve, reject) {
      if (!window.hive_keychain || typeof window.hive_keychain.requestSignBuffer !== 'function') {
        reject(new Error('Hive signer extension not found. Install Fire Hive Login (recommended) or Hive Keychain.'));
        return;
      }
      window.hive_keychain.requestSignBuffer(username, message, 'Posting', function (res) {
        if (!res || !res.success) {
          var reason = (res && (res.message || res.error)) || 'Signing cancelled or rejected by extension';
          reject(new Error(String(reason)));
          return;
        }
        var sig = typeof res.result === 'string' ? res.result.trim() : '';
        if (!SIG_RE.test(sig)) {
          reject(new Error('Unexpected signature format from extension (expected 130-char lowercase hex)'));
          return;
        }
        resolve(sig);
      });
    });
  }

  async function sha256Hex(buffer) {
    var digest = await crypto.subtle.digest('SHA-256', buffer);
    var bytes = new Uint8Array(digest);
    var hex = '';
    for (var i = 0; i < bytes.length; i++) {
      hex += bytes[i].toString(16).padStart(2, '0');
    }
    return hex;
  }

  async function loadServerInfo() {
    try {
      var res = await fetch('/.well-known/hbsp.json', { cache: 'no-store' });
      if (!res.ok) return;
      var data = await res.json();
      if (data.version) el('version-badge').textContent = 'v' + data.version;
      if (data.stats) {
        el('stat-blobs').textContent = Number(data.stats.totalBlobs || 0).toLocaleString();
        el('stat-bytes').textContent = formatBytes(Number(data.stats.totalBytes || 0));
        el('stat-uploads24h').textContent = Number(data.stats.uploads24h || 0).toLocaleString();
      }
      if (data.info) {
        state.info = data.info;
        el('info-max-bytes').textContent = formatBytes(Number(data.info.maxBytes || 0));
        el('info-auth').textContent = 'Required (' + (data.info.authMethod || 'Hive Posting Key') + ')';
        el('info-types').textContent = data.info.acceptedTypes || '*';
        el('info-rep-min').textContent = String(data.info.repMin ?? 10);
        el('info-quota').textContent = String(data.info.quotaWeekly ?? 700) + ' / week';
        el('info-media').textContent = data.info.mediaOptimization ? 'Enabled' : 'Disabled (Phase 2)';
        setConnectedUi();
      }
    } catch (_e) {
      /* ignore transient stats fetch error */
    }
  }

  async function ensureListAuth(username) {
    var now = Math.floor(Date.now() / 1000);
    if (state.listAuth && state.username === username && now < state.listExpiry - 30) {
      return state.listAuth;
    }
    var expiry = now + 600;
    var msg = 'hbsp:v1:list:-:' + expiry + ':' + username;
    var sig = await signBuffer(username, msg);
    state.listAuth = 'Hive username=' + username + ' expiry=' + expiry + ' sig=' + sig;
    state.listExpiry = expiry;
    return state.listAuth;
  }

  function switchTab(name) {
    var isUpload = name === 'upload';
    el('tab-upload').classList.toggle('active', isUpload);
    el('tab-files').classList.toggle('active', !isUpload);
    el('tab-upload').setAttribute('aria-selected', String(isUpload));
    el('tab-files').setAttribute('aria-selected', String(!isUpload));
    el('panel-upload').hidden = !isUpload;
    el('panel-files').hidden = isUpload;
    if (!isUpload && state.username && !state.filesLoaded) {
      void loadMyFiles(false);
    }
  }

  function makeCopyButton(url) {
    var btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'btn btn-sm';
    btn.textContent = 'Copy URL';
    btn.addEventListener('click', function () {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(url).then(function () {
          btn.textContent = 'Copied';
          setTimeout(function () { btn.textContent = 'Copy URL'; }, 1200);
        });
      }
    });
    return btn;
  }

  function renderFileCard(desc) {
    var card = document.createElement('div');
    card.className = 'file-card';

    var preview = document.createElement('div');
    preview.className = 'file-preview';
    var mime = String(desc.type || 'application/octet-stream');
    if (mime.indexOf('image/') === 0) {
      var img = document.createElement('img');
      img.src = desc.url;
      img.alt = desc.sha256;
      img.loading = 'lazy';
      preview.appendChild(img);
    } else if (mime.indexOf('audio/') === 0) {
      var audio = document.createElement('audio');
      audio.controls = true;
      audio.preload = 'none';
      audio.src = desc.url;
      preview.appendChild(audio);
    } else if (mime.indexOf('video/') === 0) {
      var video = document.createElement('video');
      video.controls = true;
      video.preload = 'metadata';
      video.src = desc.url;
      preview.appendChild(video);
    } else {
      var badge = document.createElement('span');
      badge.className = 'file-badge';
      badge.textContent = mime;
      preview.appendChild(badge);
    }
    card.appendChild(preview);

    var body = document.createElement('div');
    body.className = 'file-body';

    var link = document.createElement('a');
    link.className = 'file-hash';
    link.href = desc.url;
    link.target = '_blank';
    link.rel = 'noopener';
    link.textContent = desc.sha256.slice(0, 16) + '…' + desc.sha256.slice(-8);
    body.appendChild(link);

    var meta = document.createElement('div');
    meta.className = 'file-meta';
    meta.textContent = mime + ' · ' + formatBytes(desc.size) + (desc.uploaded ? ' · ' + formatDate(desc.uploaded) : '');
    body.appendChild(meta);

    var actions = document.createElement('div');
    actions.className = 'card-actions';
    actions.appendChild(makeCopyButton(desc.url));

    var delBtn = document.createElement('button');
    delBtn.type = 'button';
    delBtn.className = 'btn btn-sm btn-danger';
    delBtn.textContent = 'Delete';
    delBtn.addEventListener('click', async function () {
      if (!window.confirm('Delete blob ' + desc.sha256.slice(0, 12) + '… from your account?')) return;
      delBtn.disabled = true;
      showError('');
      try {
        var expiry = Math.floor(Date.now() / 1000) + 600 + (++state.seq % 120);
        var sig = await signBuffer(state.username, 'hbsp:v1:delete:' + desc.sha256 + ':' + expiry + ':' + state.username);
        var res = await fetch('/' + desc.sha256, {
          method: 'DELETE',
          headers: { authorization: 'Hive username=' + state.username + ' expiry=' + expiry + ' sig=' + sig },
        });
        if (!res.ok) {
          var reason = res.headers.get('x-reason') || ('HTTP ' + res.status);
          throw new Error('Delete failed: ' + reason);
        }
        card.remove();
        void loadServerInfo();
      } catch (err) {
        showError(err.message || String(err));
        delBtn.disabled = false;
      }
    });
    actions.appendChild(delBtn);
    body.appendChild(actions);
    card.appendChild(body);
    return card;
  }

  async function loadMyFiles(append) {
    if (!state.username) {
      el('files-summary').textContent = 'Connect a Hive account to view your files.';
      return;
    }
    showError('');
    var offset = append ? state.filesOffset : 0;
    el('files-summary').textContent = 'Loading…';
    try {
      var auth = await ensureListAuth(state.username);
      var res = await fetch('/list/' + encodeURIComponent(state.username) + '?limit=50&offset=' + offset, {
        headers: { authorization: auth },
        cache: 'no-store',
      });
      if (!res.ok) {
        if (res.status === 401) {
          state.listAuth = '';
          state.listExpiry = 0;
        }
        throw new Error('Failed to load files (' + (res.headers.get('x-reason') || res.status) + ')');
      }
      var items = await res.json();
      var grid = el('files-grid');
      if (!append) grid.textContent = '';
      for (var i = 0; i < items.length; i++) {
        grid.appendChild(renderFileCard(items[i]));
      }
      state.filesOffset = offset + items.length;
      state.filesLoaded = true;
      el('files-summary').textContent = grid.children.length === 0
        ? 'No blobs uploaded yet for @' + state.username
        : 'Showing ' + grid.children.length + ' blob(s)';
      el('files-more-wrap').hidden = items.length < 50;
      return true;
    } catch (err) {
      el('files-summary').textContent = '';
      showError(err.message || String(err));
      return false;
    }
  }

  async function uploadFiles(fileList) {
    if (!fileList || fileList.length === 0) return;
    showError('');
    if (!state.username) {
      var typed = el('hive-account').value.trim().toLowerCase();
      if (!ACCOUNT_RE.test(typed)) {
        showError('Enter a valid Hive account name and connect first.');
        return;
      }
      state.username = typed;
      sessionStorage.setItem('hbsp_account', typed);
      setConnectedUi();
    }

    var listEl = el('upload-list');
    for (var i = 0; i < fileList.length; i++) {
      var file = fileList[i];
      var row = document.createElement('div');
      row.className = 'upload-item';
      var meta = document.createElement('div');
      meta.className = 'upload-meta';
      var nameEl = document.createElement('div');
      nameEl.className = 'upload-name';
      nameEl.textContent = (file.name || 'clipboard-blob') + ' (' + formatBytes(file.size) + ')';
      var subEl = document.createElement('div');
      subEl.className = 'upload-sub';
      subEl.textContent = 'Hashing…';
      meta.appendChild(nameEl);
      meta.appendChild(subEl);
      row.appendChild(meta);
      var actions = document.createElement('div');
      actions.className = 'upload-actions';
      row.appendChild(actions);
      listEl.prepend(row);

      try {
        if (file.size > state.info.maxBytes) {
          throw new Error('File exceeds max upload size (' + formatBytes(state.info.maxBytes) + ')');
        }
        var buf = await file.arrayBuffer();
        var hash = await sha256Hex(buf);
        subEl.textContent = 'Signing with Hive posting key…';
        var expiry = Math.floor(Date.now() / 1000) + 600 + (++state.seq % 120);
        var sig = await signBuffer(state.username, 'hbsp:v1:upload:' + hash + ':' + expiry + ':' + state.username);
        subEl.textContent = 'Uploading…';
        var res = await fetch('/upload', {
          method: 'PUT',
          headers: {
            authorization: 'Hive username=' + state.username + ' expiry=' + expiry + ' sig=' + sig,
            'x-sha-256': hash,
            'content-type': file.type || 'application/octet-stream',
          },
          body: buf,
        });
        if (!res.ok) {
          var reason = res.headers.get('x-reason') || ('HTTP ' + res.status);
          throw new Error(reason);
        }
        var desc = await res.json();
        subEl.className = 'upload-sub status-ok';
        subEl.textContent = (res.status === 200 ? 'Deduplicated (200) · ' : 'Uploaded (201) · ') + desc.type + ' · ';
        var a = document.createElement('a');
        a.href = desc.url;
        a.target = '_blank';
        a.rel = 'noopener';
        a.textContent = desc.url;
        subEl.appendChild(a);
        actions.appendChild(makeCopyButton(desc.url));
        state.filesLoaded = false;
        void loadServerInfo();
      } catch (err) {
        subEl.className = 'upload-sub status-err';
        subEl.textContent = 'Failed: ' + (err.message || String(err));
      }
    }
  }

  document.addEventListener('DOMContentLoaded', function () {
    setConnectedUi();
    void loadServerInfo();
    if (!detectExtension()) {
      setTimeout(detectExtension, 250);
      setTimeout(detectExtension, 750);
    }

    el('auth-form').addEventListener('submit', async function (e) {
      e.preventDefault();
      showError('');
      var acct = el('hive-account').value.trim().toLowerCase();
      if (!ACCOUNT_RE.test(acct)) {
        showError('Invalid Hive account name (3–16 lowercase alphanumeric/dot/hyphen chars).');
        return;
      }
      el('connect-btn').disabled = true;
      try {
        state.username = acct;
        state.listAuth = '';
        state.listExpiry = 0;
        var ok = await loadMyFiles(false);
        if (!ok) {
          state.username = '';
          state.listAuth = '';
          state.listExpiry = 0;
          return;
        }
        sessionStorage.setItem('hbsp_account', acct);
        setConnectedUi();
      } catch (err) {
        state.username = '';
        showError(err.message || String(err));
      } finally {
        el('connect-btn').disabled = false;
      }
    });

    el('disconnect-btn').addEventListener('click', function () {
      state.username = '';
      state.listAuth = '';
      state.listExpiry = 0;
      state.filesLoaded = false;
      sessionStorage.removeItem('hbsp_account');
      el('files-grid').textContent = '';
      el('files-summary').textContent = '';
      el('files-more-wrap').hidden = true;
      showError('');
      setConnectedUi();
    });

    el('tab-upload').addEventListener('click', function () { switchTab('upload'); });
    el('tab-files').addEventListener('click', function () { switchTab('files'); });
    el('refresh-files-btn').addEventListener('click', function () { void loadMyFiles(false); });
    el('load-more-btn').addEventListener('click', function () { void loadMyFiles(true); });

    var dz = el('dropzone');
    var fi = el('file-input');
    dz.addEventListener('click', function () { fi.click(); });
    dz.addEventListener('keydown', function (e) {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        fi.click();
      }
    });
    fi.addEventListener('change', function () {
      void uploadFiles(fi.files);
      fi.value = '';
    });
    dz.addEventListener('dragover', function (e) {
      e.preventDefault();
      dz.classList.add('dragover');
    });
    dz.addEventListener('dragleave', function () {
      dz.classList.remove('dragover');
    });
    dz.addEventListener('drop', function (e) {
      e.preventDefault();
      dz.classList.remove('dragover');
      if (e.dataTransfer && e.dataTransfer.files) {
        void uploadFiles(e.dataTransfer.files);
      }
    });

    window.addEventListener('paste', function (e) {
      if (!e.clipboardData || !e.clipboardData.files || e.clipboardData.files.length === 0) return;
      void uploadFiles(e.clipboardData.files);
    });
  });
})();
`;
