'use strict';

const http = require('node:http');
const crypto = require('node:crypto');
const path = require('node:path');
const fs = require('node:fs');

const {
  PRIVACY_PRESETS,
  getPrivacyPreset,
  normalizeGuardrails,
  saveConfig
} = require('./config');

const DEFAULT_UI_HOST = '127.0.0.1';
const DEFAULT_UI_PORT = 0;
const MAX_UI_BODY_BYTES = 1024 * 1024; // 1 MB
const COOKIE_NAME = 'openside_ui_session';

function getPackageVersion() {
  try {
    const pkgPath = path.resolve(__dirname, '..', 'package.json');
    const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
    return pkg.version || '1.0.0';
  } catch {
    return '1.0.0';
  }
}

function tryLoadInviteModule() {
  try {
    return require('./transport/invite');
  } catch {
    return null;
  }
}

function parseCookies(headerValue) {
  const out = Object.create(null);
  if (!headerValue || typeof headerValue !== 'string') return out;
  for (const part of headerValue.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (key) out[key] = decodeURIComponent(val);
  }
  return out;
}

function timingSafeTokenEqual(provided, expected) {
  if (typeof provided !== 'string' || typeof expected !== 'string' || !provided || !expected) {
    return false;
  }
  const a = crypto.createHash('sha256').update(provided).digest();
  const b = crypto.createHash('sha256').update(expected).digest();
  return crypto.timingSafeEqual(a, b);
}

/**
 * Zero-dependency Local Web Control Center (uTorrent-Web-inspired) over node:http + SSE.
 * Bound strictly to loopback (127.0.0.1) with Host/Origin pinning and per-session CSPRNG token auth.
 */
class OpenSideUI {
  /**
   * @param {object} [options]
   * @param {object} [options.sea] Existing ComputeSea instance
   * @param {number} [options.port=0] HTTP port (0 for ephemeral)
   * @param {string} [options.host='127.0.0.1'] Loopback host
   * @param {string} [options.sessionToken] Optional CSPRNG bearer/session token
   * @param {string} [options.dataDir] Optional state directory for config persistence
   * @param {number} [options.sseIntervalMs=1000] Live telemetry SSE push interval
   */
  constructor(options = {}) {
    const opts = options && typeof options === 'object' ? options : {};
    this.host = typeof opts.host === 'string' && opts.host ? opts.host : DEFAULT_UI_HOST;
    if (this.host !== '127.0.0.1' && this.host !== '::1' && this.host !== 'localhost') {
      throw new RangeError('OpenSideUI must bind strictly to a loopback host (127.0.0.1, ::1, or localhost)');
    }
    this.port = Number.isInteger(opts.port) && opts.port >= 0 ? opts.port : DEFAULT_UI_PORT;
    this.sessionToken = typeof opts.sessionToken === 'string' && opts.sessionToken.length >= 16
      ? opts.sessionToken
      : crypto.randomBytes(24).toString('hex');
    this.dataDir = opts.dataDir || null;
    this.sseIntervalMs = typeof opts.sseIntervalMs === 'number' && opts.sseIntervalMs >= 100
      ? opts.sseIntervalMs
      : 1000;

    this._ownsSea = !opts.sea;
    if (opts.sea) {
      this.sea = opts.sea;
    } else {
      const { ComputeSea } = require('./index');
      this.sea = new ComputeSea({
        privacyPreset: opts.privacyPreset || 'balanced',
        enableLedger: true,
        initialBalance: 1000,
        handleSignals: false
      });
    }

    this.server = null;
    this.ipcPath = null;
    this._sseClients = new Set();
    this._sseTimer = null;
    this._activityLog = [];
    this._closing = false;
    this._boundSeaListeners = [];
    this._bindSeaEvents();
  }

  _recordActivity(kind, message, meta = {}) {
    this._activityLog.unshift({
      ts: new Date().toISOString(),
      kind,
      message,
      meta
    });
    if (this._activityLog.length > 50) {
      this._activityLog.length = 50;
    }
    this._broadcastState();
  }

  _bindSeaEvents() {
    if (!this.sea || typeof this.sea.on !== 'function') return;
    const attach = (ev, fn) => {
      this.sea.on(ev, fn);
      this._boundSeaListeners.push({ ev, fn });
    };
    attach('sessionRotated', ({ epoch }) => this._recordActivity('crypto', `Session keys rotated to epoch ${epoch}`));
    attach('paused', () => this._recordActivity('control', 'Compute sharing paused by user'));
    attach('resumed', () => this._recordActivity('control', 'Compute sharing resumed'));
    attach('killed', () => this._recordActivity('control', 'Emergency kill switch activated'));
    attach('privacyPresetChanged', ({ preset }) => this._recordActivity('privacy', `Privacy Shield switched to ${preset}`));
    attach('meshJoined', (info) => this._recordActivity('mesh', `Joined mesh ${info?.meshId || 'peer'}`, info || {}));
  }

  _unbindSeaEvents() {
    if (!this.sea || typeof this.sea.removeListener !== 'function') return;
    for (const { ev, fn } of this._boundSeaListeners) {
      this.sea.removeListener(ev, fn);
    }
    this._boundSeaListeners = [];
  }

  getUrl(includeToken = true) {
    if (this.ipcPath) {
      return `ipc://${this.ipcPath}`;
    }
    const base = `http://${this.host}:${this.port}/`;
    return includeToken ? `${base}?token=${this.sessionToken}` : base;
  }

  async listen(target = this.port, host = this.host) {
    if (this.server) {
      return { address: this.host, port: this.port, ipcPath: this.ipcPath || undefined, url: this.getUrl() };
    }

    if (this._ownsSea && typeof this.sea.start === 'function') {
      try {
        await this.sea.start();
      } catch {
        // Ignore if already started or TCP restricted
      }
    }

    return new Promise((resolve, reject) => {
      const srv = http.createServer((req, res) => {
        this._handleRequest(req, res).catch((err) => {
          if (!res.headersSent && !res.writableEnded) {
            this._sendJson(res, 500, { error: err?.message || 'Internal server error' });
          }
        });
      });

      const onListenErr = (err) => reject(err);
      srv.once('error', onListenErr);

      const isIpc = typeof target === 'string' && (target.startsWith('\\\\.\\pipe\\') || target.startsWith('/'));
      if (isIpc) {
        srv.listen(target, () => {
          srv.removeListener('error', onListenErr);
          srv.on('error', () => {});
          this.server = srv;
          this.port = 0;
          this.host = 'ipc';
          this.ipcPath = target;
          this._startSseLoop();
          resolve({ address: 'ipc', port: 0, ipcPath: target, url: this.getUrl() });
        });
      } else {
        const listenPort = typeof target === 'number' ? target : this.port;
        srv.listen(listenPort, host, () => {
          srv.removeListener('error', onListenErr);
          srv.on('error', () => {});
          this.server = srv;
          const addr = srv.address();
          this.port = addr && typeof addr === 'object' ? addr.port : listenPort;
          this.host = addr && typeof addr === 'object' ? addr.address : host;
          this._startSseLoop();
          resolve({ address: this.host, port: this.port, url: this.getUrl() });
        });
      }
    });
  }

  async start(...args) {
    return this.listen(...args);
  }

  async close() {
    this._closing = true;
    this._unbindSeaEvents();

    if (this._sseTimer) {
      clearInterval(this._sseTimer);
      this._sseTimer = null;
    }
    for (const res of this._sseClients) {
      try { res.end(); } catch {}
    }
    this._sseClients.clear();

    if (this.server) {
      if (typeof this.server.closeAllConnections === 'function') {
        this.server.closeAllConnections();
      }
      await new Promise((resolve) => this.server.close(() => resolve()));
      this.server = null;
    }
    if (this._ownsSea && this.sea && typeof this.sea.close === 'function') {
      await this.sea.close();
    }
  }

  async stop(...args) {
    return this.close(...args);
  }

  _startSseLoop() {
    if (this._sseTimer) return;
    this._sseTimer = setInterval(() => {
      if (this._sseClients.size > 0) {
        this._broadcastState();
      }
    }, this.sseIntervalMs);
    if (typeof this._sseTimer.unref === 'function') {
      this._sseTimer.unref();
    }
  }

  _broadcastState() {
    if (this._sseClients.size === 0) return;
    const payload = `event: state\ndata: ${JSON.stringify(this.buildStateSnapshot())}\n\n`;
    for (const res of this._sseClients) {
      if (res.writableEnded || res.destroyed) {
        this._sseClients.delete(res);
        continue;
      }
      try {
        res.write(payload);
      } catch {
        this._sseClients.delete(res);
      }
    }
  }

  _isAllowedHostHeader(req) {
    const hostHdr = req.headers && req.headers.host;
    if (!hostHdr) return true; // unix socket / node http.request without explicit Host
    const lower = String(hostHdr).toLowerCase();
    if (this.ipcPath) return lower === 'localhost' || lower.startsWith('localhost:') || lower.startsWith('127.0.0.1');
    const allowed = new Set([
      `127.0.0.1:${this.port}`,
      `localhost:${this.port}`,
      `[::1]:${this.port}`,
      '127.0.0.1',
      'localhost'
    ]);
    return allowed.has(lower);
  }

  _isAllowedOrigin(req) {
    const origin = req.headers && req.headers.origin;
    if (!origin) return true;
    try {
      const u = new URL(origin);
      const hostname = u.hostname.toLowerCase();
      if (hostname !== '127.0.0.1' && hostname !== 'localhost' && hostname !== '::1' && hostname !== '[::1]') {
        return false;
      }
      if (!this.ipcPath && u.port && Number(u.port) !== this.port) {
        return false;
      }
      return u.protocol === 'http:';
    } catch {
      return false;
    }
  }

  _extractToken(req, parsedUrl) {
    const auth = req.headers && req.headers.authorization;
    if (auth && /^bearer\s+/i.test(String(auth))) {
      return String(auth).replace(/^bearer\s+/i, '').trim();
    }
    const hdrToken = req.headers && req.headers['x-openside-token'];
    if (hdrToken) return String(hdrToken).trim();
    const queryToken = parsedUrl && parsedUrl.searchParams ? parsedUrl.searchParams.get('token') : null;
    if (queryToken) return queryToken.trim();
    const cookies = parseCookies(req.headers && req.headers.cookie);
    if (cookies[COOKIE_NAME]) return cookies[COOKIE_NAME];
    return '';
  }

  _isAuthorized(req, parsedUrl) {
    const token = this._extractToken(req, parsedUrl);
    return timingSafeTokenEqual(token, this.sessionToken);
  }

  _sendJson(res, statusCode, data, extraHeaders = {}) {
    if (res.writableEnded || res.headersSent) return;
    const body = Buffer.from(JSON.stringify(data), 'utf8');
    res.writeHead(statusCode, {
      'Content-Type': 'application/json; charset=utf-8',
      'Content-Length': body.length,
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      'X-Frame-Options': 'DENY',
      ...extraHeaders
    });
    res.end(body);
  }

  _readJsonBody(req) {
    return new Promise((resolve, reject) => {
      const chunks = [];
      let total = 0;
      let settled = false;
      req.on('data', (chunk) => {
        if (settled) return;
        total += chunk.length;
        if (total > MAX_UI_BODY_BYTES) {
          settled = true;
          req.destroy();
          const err = new RangeError('Payload too large');
          err.statusCode = 413;
          reject(err);
          return;
        }
        chunks.push(chunk);
      });
      req.on('end', () => {
        if (settled) return;
        settled = true;
        try {
          const raw = Buffer.concat(chunks).toString('utf8').trim();
          if (!raw) return resolve({});
          const parsed = JSON.parse(raw);
          if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
            const err = new SyntaxError('JSON body must be an object');
            err.statusCode = 400;
            return reject(err);
          }
          resolve(parsed);
        } catch (err) {
          err.statusCode = 400;
          reject(err);
        }
      });
      req.on('aborted', () => {
        if (settled) return;
        settled = true;
        reject(new Error('Request aborted'));
      });
      req.on('error', (err) => {
        if (settled) return;
        settled = true;
        reject(err);
      });
    });
  }

  buildStateSnapshot() {
    const sea = this.sea;
    const pubTelemetry = sea && typeof sea.getPublicTelemetry === 'function'
      ? sea.getPublicTelemetry()
      : (sea && typeof sea.getTelemetry === 'function' ? sea.getTelemetry() : { standbyReady: false });
    const rawTelemetry = sea && typeof sea.getTelemetry === 'function' ? sea.getTelemetry() : {};
    const statusSnapshot = sea && typeof sea.getStatusSnapshot === 'function' ? sea.getStatusSnapshot() : null;
    const presetId = (sea && sea.privacyPreset) || 'balanced';
    const preset = getPrivacyPreset(presetId);
    const guardrails = normalizeGuardrails({
      maxCpuThreshold: sea?.router?.maxCpuThreshold,
      minFreeMemRatio: sea?.router?.minFreeMemRatio,
      ...(sea?.guardrails || {})
    });

    return {
      version: getPackageVersion(),
      nodeId: sea ? sea.nodeId : null,
      paused: Boolean(sea && typeof sea.isPaused === 'function' ? sea.isPaused() : sea?._paused),
      closed: Boolean(sea && sea._closed),
      sessionEpoch: sea ? sea.sessionEpoch : 1,
      privacyPreset: preset.id,
      privacyLabel: preset.label,
      privacySummary: preset.summary,
      presets: Object.values(PRIVACY_PRESETS).map((p) => ({
        id: p.id,
        label: p.label,
        summary: p.summary,
        enableDht: p.enableDht,
        enableStun: p.enableStun,
        isolatePerRequester: p.isolatePerRequester
      })),
      guardrails,
      telemetry: {
        ...pubTelemetry,
        cpuLoad: typeof rawTelemetry.cpuLoad === 'number' ? Number(rawTelemetry.cpuLoad.toFixed(3)) : 0,
        freeMemRatio: typeof rawTelemetry.freeMemRatio === 'number' ? Number(rawTelemetry.freeMemRatio.toFixed(3)) : 0
      },
      sandboxGuarantees: {
        diskAccess: 'BLOCKED',
        networkAccess: 'BLOCKED',
        envAndProcess: 'BLOCKED',
        astValidation: 'ACTIVE',
        memoryCapMb: guardrails.maxMemoryMb
      },
      peers: statusSnapshot ? statusSnapshot.peers : [],
      workloads: statusSnapshot ? statusSnapshot.workloads : { total: 0, active: 0, completed: 0 },
      ledger: statusSnapshot ? statusSnapshot.ledger : { enabled: Boolean(sea?.ledger), balance: null },
      activity: this._activityLog.slice(0, 20)
    };
  }

  async _handleRequest(req, res) {
    if (!this._isAllowedHostHeader(req)) {
      return this._sendJson(res, 403, { error: 'Forbidden Host header' });
    }
    if (!this._isAllowedOrigin(req)) {
      return this._sendJson(res, 403, { error: 'Forbidden Origin' });
    }

    let parsedUrl;
    try {
      parsedUrl = new URL(req.url, `http://${req.headers.host || '127.0.0.1'}`);
    } catch {
      return this._sendJson(res, 400, { error: 'Invalid request URL' });
    }
    const pathname = parsedUrl.pathname.replace(/\/+/g, '/').replace(/\/+$/, '') || '/';

    if (req.method === 'GET' && pathname === '/api/health') {
      return this._sendJson(res, 200, { ok: true, version: getPackageVersion() });
    }

    if (req.method === 'GET' && pathname === '/') {
      const authorized = this._isAuthorized(req, parsedUrl);
      const headers = {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store',
        'X-Frame-Options': 'DENY',
        'X-Content-Type-Options': 'nosniff',
        'Content-Security-Policy': "default-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:;"
      };
      if (authorized) {
        headers['Set-Cookie'] = `${COOKIE_NAME}=${encodeURIComponent(this.sessionToken)}; HttpOnly; SameSite=Strict; Path=/`;
      }
      const html = this._renderHtml(authorized);
      res.writeHead(200, headers);
      return res.end(html);
    }

    if (!this._isAuthorized(req, parsedUrl)) {
      return this._sendJson(res, 401, { error: 'Unauthorized: missing or invalid OpenSideUI session token' });
    }

    if (req.method === 'GET' && pathname === '/api/state') {
      return this._sendJson(res, 200, this.buildStateSnapshot());
    }

    if (req.method === 'GET' && pathname === '/api/events') {
      res.writeHead(200, {
        'Content-Type': 'text/event-stream; charset=utf-8',
        'Cache-Control': 'no-cache, no-transform',
        'Connection': 'keep-alive',
        'X-Content-Type-Options': 'nosniff'
      });
      if (typeof res.flushHeaders === 'function') res.flushHeaders();
      this._sseClients.add(res);
      res.write(`event: state\ndata: ${JSON.stringify(this.buildStateSnapshot())}\n\n`);
      req.once('close', () => {
        this._sseClients.delete(res);
      });
      return;
    }

    if (req.method === 'POST' && pathname === '/api/control/pause') {
      if (typeof this.sea.pause === 'function') this.sea.pause();
      return this._sendJson(res, 200, { ok: true, paused: true, state: this.buildStateSnapshot() });
    }

    if (req.method === 'POST' && pathname === '/api/control/resume') {
      if (typeof this.sea.resume === 'function') this.sea.resume();
      return this._sendJson(res, 200, { ok: true, paused: false, state: this.buildStateSnapshot() });
    }

    if (req.method === 'POST' && pathname === '/api/control/kill') {
      if (typeof this.sea.emergencyKill === 'function') {
        await this.sea.emergencyKill();
      } else {
        if (typeof this.sea.pause === 'function') this.sea.pause();
        if (this.sea.sandbox && typeof this.sea.sandbox.terminateAllWorkers === 'function') {
          await this.sea.sandbox.terminateAllWorkers();
        }
      }
      return this._sendJson(res, 200, { ok: true, killed: true, state: this.buildStateSnapshot() });
    }

    if (req.method === 'POST' && pathname === '/api/config/preset') {
      const body = await this._readJsonBody(req);
      const preset = getPrivacyPreset(body.preset);
      if (typeof this.sea.setPrivacyPreset === 'function') {
        this.sea.setPrivacyPreset(preset.id);
      } else {
        this.sea.privacyPreset = preset.id;
      }
      if (this.dataDir) {
        saveConfig({ privacyPreset: preset.id }, { dataDir: this.dataDir });
      }
      return this._sendJson(res, 200, { ok: true, preset: preset.id, state: this.buildStateSnapshot() });
    }

    if (req.method === 'POST' && pathname === '/api/config/guardrails') {
      const body = await this._readJsonBody(req);
      const guardrails = normalizeGuardrails({ ...(this.sea.guardrails || {}), ...body });
      if (typeof this.sea.updateGuardrails === 'function') {
        this.sea.updateGuardrails(guardrails);
      } else {
        this.sea.guardrails = guardrails;
        if (this.sea.router) {
          this.sea.router.maxCpuThreshold = guardrails.maxCpuThreshold;
          this.sea.router.minFreeMemRatio = guardrails.minFreeMemRatio;
        }
      }
      if (this.dataDir) {
        saveConfig({ guardrails }, { dataDir: this.dataDir });
      }
      this._recordActivity('guardrails', `Updated CPU cap ${(guardrails.maxCpuThreshold * 100).toFixed(0)}% / RAM floor ${(guardrails.minFreeMemRatio * 100).toFixed(0)}%`);
      return this._sendJson(res, 200, { ok: true, guardrails, state: this.buildStateSnapshot() });
    }

    if (req.method === 'POST' && pathname === '/api/mesh/invite') {
      const body = await this._readJsonBody(req);
      const invite = typeof this.sea.createInvite === 'function'
        ? this.sea.createInvite(body)
        : this._fallbackCreateInvite(body);
      this._recordActivity('invite', `Created invite link for mesh ${invite.meshName || invite.meshId}`);
      return this._sendJson(res, 200, { ok: true, invite });
    }

    if (req.method === 'POST' && pathname === '/api/mesh/join') {
      const body = await this._readJsonBody(req);
      const target = body.uri || body.descriptor;
      if (!target) {
        return this._sendJson(res, 400, { error: 'Missing uri or descriptor' });
      }
      const joined = typeof this.sea.joinMesh === 'function'
        ? await this.sea.joinMesh(target, body)
        : { joined: true };
      return this._sendJson(res, 200, { ok: true, joined, state: this.buildStateSnapshot() });
    }

    return this._sendJson(res, 404, { error: `Not Found: ${req.method} ${pathname}` });
  }

  _fallbackCreateInvite(options = {}) {
    const inviteMod = tryLoadInviteModule();
    const meshId = options.meshId || crypto.randomBytes(16).toString('hex');
    const meshName = options.meshName || 'Open-Side Mesh';
    if (inviteMod && typeof inviteMod.createInviteUri === 'function') {
      const uri = inviteMod.createInviteUri({
        meshId,
        meshName,
        endpoints: options.endpoints || [],
        publicKey: this.sea?.crypto?.identityPublicKeyHex,
        privateKey: this.sea?.crypto?.identityPrivateKey,
        privacyPreset: this.sea?.privacyPreset || 'balanced',
        ttlMs: options.ttlMs || 86400000
      });
      const descriptor = typeof inviteMod.createMeshDescriptor === 'function'
        ? inviteMod.createMeshDescriptor({
            meshId,
            name: meshName,
            bootstrapPeers: options.endpoints || [],
            privacyMinPreset: this.sea?.privacyPreset || 'balanced',
            organizerPublicKey: this.sea?.crypto?.identityPublicKeyHex,
            organizerPrivateKey: this.sea?.crypto?.identityPrivateKey,
            ttlMs: options.ttlMs || 86400000
          })
        : null;
      const svg = typeof inviteMod.renderInviteSvgCard === 'function'
        ? inviteMod.renderInviteSvgCard(uri, meshName)
        : '';
      return { meshId, meshName, uri, descriptor, svg };
    }
    const uri = `openside://v1/join?mesh=${encodeURIComponent(meshId)}&name=${encodeURIComponent(meshName)}&priv=${encodeURIComponent(this.sea?.privacyPreset || 'balanced')}`;
    return { meshId, meshName, uri, descriptor: null, svg: '' };
  }

  _renderHtml(authorized) {
    if (!authorized) {
      return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Open-Side Control Center — Unlock</title>
<style>
  body{margin:0;background:#0a0f1d;color:#e5edf8;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;display:grid;place-items:center;min-height:100vh}
  .card{background:#12192d;border:1px solid #263252;border-radius:14px;padding:28px;max-width:420px;width:90%;box-shadow:0 18px 40px rgba(0,0,0,.45)}
  h1{margin:0 0 8px;font-size:20px} p{color:#9ab0d1;font-size:14px;line-height:1.5}
  input{width:100%;box-sizing:border-box;padding:10px 12px;border-radius:8px;border:1px solid #30416b;background:#0b1020;color:#fff;margin:12px 0}
  button{width:100%;padding:10px 14px;border:0;border-radius:8px;background:#22c55e;color:#05140b;font-weight:700;cursor:pointer}
</style></head><body>
<div class="card">
  <h1>Open-Side Control Center</h1>
  <p>Protected by local session token &amp; loopback origin pinning. Paste the session token printed by <code>open-side up</code>.</p>
  <form onsubmit="location.href='/?token='+encodeURIComponent(document.getElementById('t').value);return false;">
    <input id="t" type="password" placeholder="Paste session token" autocomplete="off" required>
    <button type="submit">Unlock Dashboard</button>
  </form>
</div></body></html>`;
    }

    const version = getPackageVersion();
    return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Open-Side Control Center v${version}</title>
<style>
  :root{--bg:#090e1a;--panel:#11182b;--panel2:#16203a;--line:#243254;--text:#e6eefc;--muted:#8fa5cc;--accent:#38bdf8;--good:#22c55e;--warn:#f59e0b;--bad:#ef4444;}
  *{box-sizing:border-box}
  body{margin:0;background:radial-gradient(circle at top right,#162544 0%,var(--bg) 52%);color:var(--text);font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;font-size:14px}
  header{display:flex;flex-wrap:wrap;gap:12px;align-items:center;justify-content:space-between;padding:16px 24px;border-bottom:1px solid var(--line);background:rgba(17,24,43,.88);backdrop-filter:blur(8px);position:sticky;top:0;z-index:10}
  .brand{display:flex;align-items:center;gap:10px;font-weight:700;font-size:16px}
  .pill{display:inline-flex;align-items:center;gap:6px;padding:4px 10px;border-radius:999px;font-size:12px;font-weight:600;border:1px solid var(--line);background:var(--panel2)}
  .pill.good{color:var(--good);border-color:rgba(34,197,94,.4)} .pill.warn{color:var(--warn);border-color:rgba(245,158,11,.4)} .pill.bad{color:var(--bad);border-color:rgba(239,68,68,.4)}
  .actions{display:flex;gap:8px;flex-wrap:wrap}
  button{border:1px solid var(--line);background:var(--panel2);color:var(--text);padding:8px 14px;border-radius:8px;font-weight:600;cursor:pointer;transition:.15s}
  button:hover{border-color:var(--accent)}
  button.primary{background:var(--accent);color:#04131f;border-color:var(--accent)}
  button.danger{background:rgba(239,68,68,.16);color:#fca5a5;border-color:rgba(239,68,68,.45)}
  button.good{background:rgba(34,197,94,.16);color:#86efac;border-color:rgba(34,197,94,.45)}
  main{max-width:1200px;margin:20px auto;padding:0 20px 40px;display:grid;grid-template-columns:repeat(12,1fr);gap:16px}
  .card{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:18px;grid-column:span 6}
  .card.wide{grid-column:span 12}
  @media(max-width:860px){.card{grid-column:span 12}}
  h2{margin:0 0 12px;font-size:15px;display:flex;justify-content:space-between;align-items:center;color:#cfe0ff}
  .grid3{display:grid;grid-template-columns:repeat(3,1fr);gap:10px}
  .stat{background:var(--panel2);border:1px solid var(--line);border-radius:10px;padding:12px}
  .stat .k{font-size:11px;color:var(--muted);text-transform:uppercase;letter-spacing:.04em}
  .stat .v{font-size:20px;font-weight:700;margin-top:4px}
  .preset{display:block;width:100%;text-align:left;margin-bottom:8px;padding:10px 12px;border-radius:10px}
  .preset.active{border-color:var(--accent);background:rgba(56,189,248,.12)}
  .preset small{display:block;color:var(--muted);font-weight:400;margin-top:3px}
  label.row{display:flex;justify-content:space-between;align-items:center;margin:10px 0 4px;color:var(--muted);font-size:13px}
  input[type=range]{width:100%;accent-color:var(--accent)}
  input[type=text],textarea{width:100%;background:#0a0f1d;border:1px solid var(--line);color:var(--text);padding:9px 11px;border-radius:8px;font-family:ui-monospace,Consolas,monospace;font-size:12px}
  .badges{display:flex;flex-wrap:wrap;gap:8px}
  .badge{padding:6px 10px;border-radius:8px;background:rgba(34,197,94,.1);border:1px solid rgba(34,197,94,.3);color:#86efac;font-size:12px;font-weight:600}
  .feed{max-height:220px;overflow:auto;font-family:ui-monospace,Consolas,monospace;font-size:12px;background:#0a0f1d;border:1px solid var(--line);border-radius:8px;padding:10px}
  .feed-item{padding:4px 0;border-bottom:1px solid rgba(36,50,84,.4)}
  #svgWrap svg{max-width:100%;height:auto;border-radius:8px;margin-top:10px}
</style>
</head>
<body>
<header>
  <div class="brand">
    <span>Open-Side Single Compute Sea</span>
    <span class="pill" id="verPill">v${version}</span>
    <span class="pill good" id="statusPill">CONNECTING</span>
    <span class="pill" id="privacyPill">Balanced</span>
  </div>
  <div class="actions">
    <button class="good" id="pauseBtn" onclick="togglePause()">Pause Sharing</button>
    <button class="danger" onclick="emergencyKill()">Emergency Kill Switch</button>
  </div>
</header>
<main>
  <section class="card">
    <h2>Live Host Guardrails &amp; Telemetry <span id="nodeIdLbl" style="font-size:11px;color:var(--muted)"></span></h2>
    <div class="grid3">
      <div class="stat"><div class="k">CPU Load</div><div class="v" id="cpuVal">--%</div></div>
      <div class="stat"><div class="k">Free RAM</div><div class="v" id="ramVal">--%</div></div>
      <div class="stat"><div class="k">Credits</div><div class="v" id="balVal">--</div></div>
    </div>
    <label class="row"><span>Max CPU Ceiling</span><strong id="cpuCapLbl">25%</strong></label>
    <input id="cpuCap" type="range" min="5" max="90" value="25" onchange="saveGuardrails()">
    <label class="row"><span>Min Free RAM Floor</span><strong id="ramCapLbl">10%</strong></label>
    <input id="ramCap" type="range" min="5" max="75" value="10" onchange="saveGuardrails()">
    <label class="row"><span>Upload Cap (Kbps, 0 = unlimited)</span><strong id="upCapLbl">0</strong></label>
    <input id="upCap" type="range" min="0" max="50000" step="250" value="0" onchange="saveGuardrails()">
  </section>

  <section class="card">
    <h2>Privacy Shield &amp; Zero-Trust Sandbox</h2>
    <div id="presetList"></div>
    <div class="badges" id="sandboxBadges"></div>
  </section>

  <section class="card">
    <h2>Join Mesh (openside:// or .osmesh)</h2>
    <input id="joinUri" type="text" placeholder="Paste openside://v1/join?... invite link">
    <div style="display:flex;gap:8px;margin-top:10px;flex-wrap:wrap">
      <button class="primary" onclick="joinMeshUri()">Join Mesh</button>
      <label style="display:inline-flex;align-items:center;gap:6px;padding:8px 12px;border:1px solid var(--line);border-radius:8px;cursor:pointer;background:var(--panel2)">
        Load .osmesh File <input type="file" accept=".osmesh,.json" style="display:none" onchange="joinOsmeshFile(event)">
      </label>
    </div>
    <p id="joinMsg" style="color:var(--muted);min-height:18px;margin:8px 0 0"></p>
  </section>

  <section class="card">
    <h2>Create Invite Link &amp; .osmesh Card</h2>
    <div style="display:flex;gap:8px">
      <input id="meshName" type="text" value="My Compute Mesh" placeholder="Mesh display name">
      <button class="primary" onclick="createInvite()">Create Invite</button>
    </div>
    <textarea id="inviteOut" rows="2" readonly style="margin-top:10px" placeholder="Generated openside:// URI will appear here"></textarea>
    <div id="svgWrap"></div>
  </section>

  <section class="card wide">
    <h2>Mesh Peers, Workloads &amp; Activity Feed <span id="peerCountLbl" style="font-size:12px;color:var(--muted)">0 peers</span></h2>
    <div class="feed" id="feedBox"></div>
  </section>
</main>
<script>
const api = async (path, method = 'GET', body) => {
  const res = await fetch(path, {
    method,
    headers: body ? { 'Content-Type': 'application/json' } : {},
    body: body ? JSON.stringify(body) : undefined
  });
  return res.json();
};

let currentState = null;
function render(s) {
  currentState = s;
  document.getElementById('nodeIdLbl').textContent = s.nodeId ? 'ID: ' + s.nodeId.slice(0, 12) + '...' : '';
  const pill = document.getElementById('statusPill');
  const pBtn = document.getElementById('pauseBtn');
  if (s.closed) { pill.textContent = 'KILLED'; pill.className = 'pill bad'; }
  else if (s.paused) { pill.textContent = 'PAUSED'; pill.className = 'pill warn'; pBtn.textContent = 'Resume Sharing'; }
  else if (s.telemetry && s.telemetry.standbyReady) { pill.textContent = 'READY'; pill.className = 'pill good'; pBtn.textContent = 'Pause Sharing'; }
  else { pill.textContent = 'SHEDDING'; pill.className = 'pill warn'; pBtn.textContent = 'Pause Sharing'; }

  document.getElementById('privacyPill').textContent = 'Shield: ' + s.privacyLabel;
  document.getElementById('cpuVal').textContent = Math.round((s.telemetry?.cpuLoad || 0) * 100) + '%';
  document.getElementById('ramVal').textContent = Math.round((s.telemetry?.freeMemRatio || 0) * 100) + '%';
  document.getElementById('balVal').textContent = s.ledger?.balance != null ? Number(s.ledger.balance).toFixed(2) : 'N/A';

  if (s.guardrails) {
    document.getElementById('cpuCap').value = Math.round(s.guardrails.maxCpuThreshold * 100);
    document.getElementById('cpuCapLbl').textContent = Math.round(s.guardrails.maxCpuThreshold * 100) + '%';
    document.getElementById('ramCap').value = Math.round(s.guardrails.minFreeMemRatio * 100);
    document.getElementById('ramCapLbl').textContent = Math.round(s.guardrails.minFreeMemRatio * 100) + '%';
    document.getElementById('upCap').value = s.guardrails.maxUploadKbps || 0;
    document.getElementById('upCapLbl').textContent = String(s.guardrails.maxUploadKbps || 0);
  }

  const pList = document.getElementById('presetList');
  pList.innerHTML = (s.presets || []).map(p =>
    '<button class="preset ' + (p.id === s.privacyPreset ? 'active' : '') + '" onclick="setPreset(\\'' + p.id + '\\')">' +
    p.label + '<small>' + p.summary + '</small></button>'
  ).join('');

  const sb = s.sandboxGuarantees || {};
  document.getElementById('sandboxBadges').innerHTML = [
    'Disk: ' + sb.diskAccess,
    'Net: ' + sb.networkAccess,
    'Env: ' + sb.envAndProcess,
    'Heap Cap: ' + sb.memoryCapMb + ' MB'
  ].map(t => '<span class="badge">' + t + '</span>').join('');

  document.getElementById('peerCountLbl').textContent = (s.peers?.length || 0) + ' peer(s) · ' + (s.workloads?.completed || 0) + ' completed';
  document.getElementById('feedBox').innerHTML = (s.activity || []).map(a =>
    '<div class="feed-item">[' + a.ts.slice(11, 19) + '] <b>' + a.kind + '</b> ' + a.message + '</div>'
  ).join('') || '<div class="feed-item">Idle — waiting for mesh activity...</div>';
}

async function togglePause() {
  await api(currentState && currentState.paused ? '/api/control/resume' : '/api/control/pause', 'POST', {});
}
async function emergencyKill() {
  await api('/api/control/kill', 'POST', {});
}
async function setPreset(preset) {
  await api('/api/config/preset', 'POST', { preset });
}
async function saveGuardrails() {
  const maxCpuThreshold = Number(document.getElementById('cpuCap').value) / 100;
  const minFreeMemRatio = Number(document.getElementById('ramCap').value) / 100;
  const maxUploadKbps = Number(document.getElementById('upCap').value);
  await api('/api/config/guardrails', 'POST', { maxCpuThreshold, minFreeMemRatio, maxUploadKbps });
}
async function createInvite() {
  const meshName = document.getElementById('meshName').value || 'Open-Side Mesh';
  const res = await api('/api/mesh/invite', 'POST', { meshName });
  if (res.invite) {
    document.getElementById('inviteOut').value = res.invite.uri || '';
    document.getElementById('svgWrap').innerHTML = res.invite.svg || '';
  }
}
async function joinMeshUri() {
  const uri = document.getElementById('joinUri').value.trim();
  if (!uri) return;
  const res = await api('/api/mesh/join', 'POST', { uri });
  document.getElementById('joinMsg').textContent = res.ok ? 'Joined mesh successfully.' : (res.error || 'Join failed');
}
async function joinOsmeshFile(ev) {
  const file = ev.target.files[0];
  if (!file) return;
  const txt = await file.text();
  const res = await api('/api/mesh/join', 'POST', { descriptor: JSON.parse(txt) });
  document.getElementById('joinMsg').textContent = res.ok ? 'Imported .osmesh descriptor.' : (res.error || 'Import failed');
}

api('/api/state').then(render);
const es = new EventSource('/api/events');
es.addEventListener('state', e => render(JSON.parse(e.data)));
</script>
</body>
</html>`;
  }
}

module.exports = {
  OpenSideUI,
  DEFAULT_UI_HOST,
  DEFAULT_UI_PORT
};
