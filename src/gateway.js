const http = require('node:http');
const https = require('node:https');
const crypto = require('node:crypto');
const fs = require('node:fs');
const net = require('node:net');
const path = require('node:path');
const { OpenSideMcpServer } = require('./mcp');

const DEFAULT_PORT = 8080;
const DEFAULT_HOST = '127.0.0.1';
const MAX_BODY_SIZE = 10 * 1024 * 1024; // 10MB
const MAX_RESPONSE_HISTORY = 256;
const DEFAULT_UPSTREAM_TIMEOUT_MS = 120000; // 2 minutes (LLM streams must not use 1500ms VM timeout)
const ALLOWED_CORS_HEADERS = 'Content-Type, Authorization, x-api-key, anthropic-version, anthropic-beta, x-request-id, openai-organization, openai-project';

function normalizeHostname(hostname) {
  const raw = String(hostname || '').trim().toLowerCase();
  if (raw.startsWith('[') && raw.endsWith(']')) {
    return raw.slice(1, -1);
  }
  return raw;
}

function isLoopbackHost(hostname) {
  const host = normalizeHostname(hostname);
  if (!host) return false;
  if (host === 'localhost' || host === '::1' || host === '0:0:0:0:0:0:0:1') {
    return true;
  }
  if (net.isIPv4(host)) {
    return host.startsWith('127.');
  }
  if (net.isIPv6(host)) {
    return host === '::1' || host === '::ffff:127.0.0.1';
  }
  return false;
}

function validateUpstreamUrl(rawUrl, allowedHosts = []) {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
    throw new TypeError('Invalid upstream URL: must be a non-empty string');
  }
  let parsed;
  try {
    parsed = new URL(rawUrl.trim());
  } catch (err) {
    throw new TypeError(`Invalid upstream URL '${rawUrl}': ${err.message}`);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new TypeError(`Invalid upstream URL protocol '${parsed.protocol}': only http: and https: are permitted`);
  }
  if (parsed.username || parsed.password) {
    throw new TypeError('Invalid upstream URL: embedded credentials are not allowed');
  }
  const host = normalizeHostname(parsed.hostname);
  const allowSet = new Set(
    (Array.isArray(allowedHosts) ? allowedHosts : []).map((h) => normalizeHostname(h)).filter(Boolean)
  );
  if (!isLoopbackHost(host) && !allowSet.has(host)) {
    throw new Error(
      `Rejected non-loopback upstream URL '${rawUrl}': only loopback hosts (127.0.0.1, localhost, ::1) or explicitly allowlisted hosts are permitted`
    );
  }
  return parsed;
}

function normalizeUpstreamList(opts) {
  const rawList = [];
  if (Array.isArray(opts.upstreamUrls)) {
    rawList.push(...opts.upstreamUrls);
  } else if (typeof opts.upstreamUrls === 'string' && opts.upstreamUrls.trim()) {
    rawList.push(...opts.upstreamUrls.split(',').map((s) => s.trim()).filter(Boolean));
  }
  const single = opts.upstream || opts.upstreamUrl;
  if (typeof single === 'string' && single.trim()) {
    rawList.push(...single.split(',').map((s) => s.trim()).filter(Boolean));
  }
  const allowedHosts = Array.isArray(opts.allowedUpstreamHosts) ? opts.allowedUpstreamHosts : [];
  const validated = [];
  const seen = new Set();
  for (const item of rawList) {
    const parsed = validateUpstreamUrl(String(item), allowedHosts);
    const key = parsed.href;
    if (!seen.has(key)) {
      seen.add(key);
      validated.push(parsed);
    }
  }
  return validated;
}

function readPackageVersion() {
  try {
    const pkgPath = path.resolve(__dirname, '..', 'package.json');
    const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
    return pkg && pkg.version ? String(pkg.version) : '1.0.0';
  } catch {
    return '1.0.0';
  }
}

function getComputeSeaClass() {
  const { ComputeSea } = require('./index');
  return ComputeSea;
}

/**
 * Drop-in AI/Agent HTTP Gateway (OpenAI/Anthropic/MCP-compatible)
 * Routes incoming AI workloads (/v1/chat/completions, /v1/responses, /v1/embeddings, /v1/messages, /mcp)
 * directly into the decentralized Single Compute Sea mesh or explicit opt-in local loopback LLM upstreams.
 */
class OpenSideGateway {
  /**
   * @param {object} [options]
   * @param {object} [options.sea] Existing ComputeSea instance or creates new
   * @param {number} [options.port] Default 8080 (0 allows OS ephemeral port)
   * @param {string} [options.host] Default 127.0.0.1
   * @param {string} [options.apiKey] Optional API key to validate Bearer token
   * @param {string[]|string} [options.upstreamUrls] Opt-in loopback/allowlisted LLM upstream URLs
   * @param {string[]} [options.allowedUpstreamHosts] Explicit allowlisted non-loopback upstream hostnames
   * @param {number} [options.upstreamTimeoutMs] Dedicated upstream HTTP timeout (default 120000ms)
   * @param {OpenSideMcpServer} [options.mcpServer] Optional pre-configured MCP server instance
   */
  constructor(options = {}) {
    const opts = options && typeof options === 'object' ? options : {};
    this.port = Number.isInteger(opts.port) && opts.port >= 0 ? opts.port : DEFAULT_PORT;
    this.host = typeof opts.host === 'string' && opts.host ? opts.host : DEFAULT_HOST;
    this.apiKey = typeof opts.apiKey === 'string' && opts.apiKey ? opts.apiKey : null;
    this.allowedOrigins = Array.isArray(opts.allowedOrigins)
      ? opts.allowedOrigins.map((o) => String(o).trim()).filter(Boolean)
      : (typeof opts.allowedOrigins === 'string' && opts.allowedOrigins.trim()
        ? [opts.allowedOrigins.trim()]
        : []);
    this.allowedUpstreamHosts = Array.isArray(opts.allowedUpstreamHosts)
      ? opts.allowedUpstreamHosts.map((h) => normalizeHostname(h)).filter(Boolean)
      : [];
    this.upstreamUrls = normalizeUpstreamList({ ...opts, allowedUpstreamHosts: this.allowedUpstreamHosts });
    this.upstreamTimeoutMs =
      typeof opts.upstreamTimeoutMs === 'number' && Number.isFinite(opts.upstreamTimeoutMs) && opts.upstreamTimeoutMs > 0
        ? opts.upstreamTimeoutMs
        : DEFAULT_UPSTREAM_TIMEOUT_MS;
    this._upstreamCursor = 0;

    this.inferenceHandler = typeof opts.inferenceHandler === 'function' ? opts.inferenceHandler : null;
    this.version = readPackageVersion();
    const existingSea = opts.sea || opts.computeSea || null;
    this._ownsSea = !existingSea;
    if (existingSea) {
      this.sea = existingSea;
    } else {
      const ComputeSeaClass = getComputeSeaClass();
      this.sea = new ComputeSeaClass({ enableLedger: true, initialBalance: 10000, handleSignals: false });
    }

    if (opts.mcpServer) {
      this.mcpServer = opts.mcpServer;
      this._ownsMcpServer = false;
    } else {
      this.mcpServer = new OpenSideMcpServer({ sea: this.sea, version: this.version });
      this._ownsMcpServer = true;
    }

    // Bounded 256-entry LRU cache for /v1/responses `previous_response_id` state
    this._responseStore = new Map();
    this.maxResponseHistory = MAX_RESPONSE_HISTORY;

    this.server = null;
    this._closing = false;
  }

  /**
   * Starts the HTTP gateway server.
   * @param {number|string} [target] Port number or IPC path
   * @param {string} [host] Default 127.0.0.1 (ignored if target is IPC path)
   * @returns {Promise<{ address: string, port: number, ipcPath?: string }>}
   */
  async listen(target = this.port, host = this.host) {
    if (this.server) {
      const addr = this.server.address();
      if (typeof addr === 'string') {
        return { address: 'ipc', port: 0, ipcPath: addr };
      }
      return {
        address: addr && typeof addr === 'object' ? addr.address : host,
        port: addr && typeof addr === 'object' ? addr.port : (typeof target === 'number' ? target : this.port)
      };
    }

    if (this._ownsSea && typeof this.sea.start === 'function') {
      try {
        await this.sea.start();
      } catch (err) {
        // Fallback or ignore if already running
      }
    }

    return new Promise((resolve, reject) => {
      const srv = http.createServer((req, res) => {
        this._handleRequest(req, res).catch(() => {
          if (!res.headersSent && !res.writableEnded) {
            this._sendError(res, 500, 'Internal server error', 'api_error');
          }
        });
      });

      const onListeningError = (err) => {
        reject(err);
      };
      srv.once('error', onListeningError);

      const isIpc = typeof target === 'string' && (target.startsWith('\\\\.\\pipe\\') || target.startsWith('/'));

      if (isIpc) {
        srv.listen(target, () => {
          srv.removeListener('error', onListeningError);
          srv.on('error', () => {});
          this.server = srv;
          this.port = 0;
          this.host = 'ipc';
          this.ipcPath = target;
          resolve({ address: 'ipc', port: 0, ipcPath: target });
        });
      } else {
        const listenPort = typeof target === 'number' ? target : this.port;
        srv.listen(listenPort, host, () => {
          srv.removeListener('error', onListeningError);
          srv.on('error', () => {});
          this.server = srv;
          const addr = srv.address();
          this.port = addr && typeof addr === 'object' ? addr.port : listenPort;
          this.host = addr && typeof addr === 'object' ? addr.address : host;
          resolve({ address: this.host, port: this.port });
        });
      }
    });
  }

  /**
   * Closes the HTTP gateway and owned resources.
   * @returns {Promise<void>}
   */
  async close() {
    this._closing = true;
    if (this.server) {
      if (this.server.closeAllConnections) {
        this.server.closeAllConnections();
      }
      await new Promise((resolve) => {
        this.server.close(() => resolve());
      });
      this.server = null;
    }
    if (this._ownsMcpServer && this.mcpServer && typeof this.mcpServer.close === 'function') {
      await this.mcpServer.close().catch(() => {});
    }
    if (this._ownsSea && this.sea && typeof this.sea.close === 'function') {
      await this.sea.close();
    }
  }

  async start(...args) {
    return this.listen(...args);
  }

  async stop(...args) {
    return this.close(...args);
  }

  _getCorsHeaders(req) {
    const requestedHeaders = req && req.headers && req.headers['access-control-request-headers'];
    const reqOrigin = req && req.headers && typeof req.headers.origin === 'string' ? req.headers.origin.trim() : '';
    const headers = {
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS, HEAD',
      'Access-Control-Allow-Headers': requestedHeaders || ALLOWED_CORS_HEADERS,
      'Access-Control-Expose-Headers': 'Content-Type, X-Request-ID',
      'Vary': 'Origin'
    };

    if (this.allowedOrigins.includes('*')) {
      headers['Access-Control-Allow-Origin'] = '*';
    } else if (reqOrigin && this.allowedOrigins.includes(reqOrigin)) {
      headers['Access-Control-Allow-Origin'] = reqOrigin;
    } else if (reqOrigin && this.apiKey) {
      headers['Access-Control-Allow-Origin'] = reqOrigin;
    }

    return headers;
  }

  _sendJson(res, statusCode, data, headers = {}, req = null) {
    if (res.writableEnded || res.headersSent) return;
    const body = Buffer.from(JSON.stringify(data), 'utf8');
    res.writeHead(statusCode, {
      'Content-Type': 'application/json; charset=utf-8',
      'Content-Length': body.length,
      ...this._getCorsHeaders(req),
      ...headers
    });
    res.end(body);
  }

  _sendError(res, statusCode, message, type = 'invalid_request_error', code = null, headers = {}, req = null) {
    if (res.writableEnded || res.headersSent) return;
    this._sendJson(res, statusCode, {
      error: {
        message,
        type,
        param: null,
        code
      }
    }, headers, req);
  }

  _readBody(req, options = {}) {
    const allowArray = Boolean(options && options.allowArray);
    return new Promise((resolve, reject) => {
      let settled = false;
      const chunks = [];
      let total = 0;
      req.on('data', (chunk) => {
        if (settled) return;
        total += chunk.length;
        if (total > MAX_BODY_SIZE) {
          settled = true;
          const err = new RangeError('Payload Too Large: request body exceeds maximum allowed size (10MB)');
          err.statusCode = 413;
          req.destroy();
          reject(err);
          return;
        }
        chunks.push(chunk);
      });
      req.on('end', () => {
        if (settled) return;
        settled = true;
        try {
          const raw = Buffer.concat(chunks).toString('utf8');
          if (!raw.trim()) {
            resolve({});
            return;
          }
          const parsed = JSON.parse(raw);
          if (parsed === null || typeof parsed !== 'object' || (!allowArray && Array.isArray(parsed))) {
            const err = new SyntaxError('Request body must be a JSON object');
            err.statusCode = 400;
            reject(err);
            return;
          }
          resolve(parsed);
        } catch (err) {
          const parseErr = new SyntaxError(err.statusCode ? err.message : `Invalid JSON in request body: ${err.message}`);
          parseErr.statusCode = err.statusCode || 400;
          reject(parseErr);
        }
      });
      req.on('aborted', () => {
        if (settled) return;
        settled = true;
        const err = new Error('Client aborted request');
        err.statusCode = 499;
        reject(err);
      });
      req.on('close', () => {
        if (settled || req.complete) return;
        settled = true;
        const err = new Error('Client closed connection before body completed');
        err.statusCode = 499;
        reject(err);
      });
      req.on('error', (err) => {
        if (settled) return;
        settled = true;
        reject(err);
      });
    });
  }

  _checkAuth(req, res) {
    if (!this.apiKey) return true;
    const authHeader = req.headers.authorization || req.headers['x-api-key'];
    if (!authHeader) {
      this._sendError(res, 401, 'Missing Authorization header or x-api-key', 'authentication_error');
      return false;
    }
    const headerStr = String(authHeader).trim();
    const token = /^bearer\s+/i.test(headerStr) ? headerStr.replace(/^bearer\s+/i, '').trim() : headerStr;
    const tokenHash = crypto.createHash('sha256').update(token).digest();
    const keyHash = crypto.createHash('sha256').update(this.apiKey).digest();
    if (!crypto.timingSafeEqual(tokenHash, keyHash)) {
      this._sendError(res, 401, 'Invalid API Key', 'authentication_error');
      return false;
    }
    return true;
  }

  async _handleRequest(req, res) {
    // CORS Preflight
    if (req.method === 'OPTIONS') {
      res.writeHead(204, {
        ...this._getCorsHeaders(req),
        'Access-Control-Max-Age': '86400'
      });
      res.end();
      return;
    }

    let parsedUrl;
    try {
      parsedUrl = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    } catch {
      return this._sendError(res, 400, 'Invalid request URL or host header', 'invalid_request_error');
    }
    // Normalize pathname: strip trailing slashes and multiple consecutive slashes
    const pathname = (parsedUrl.pathname.replace(/\/+/g, '/').replace(/\/+$/, '') || '/');

    // Health check (GET or HEAD)
    if ((req.method === 'GET' || req.method === 'HEAD') && (pathname === '/health' || pathname === '/healthz')) {
      const telemetry = this.sea && typeof this.sea.getPublicTelemetry === 'function'
        ? this.sea.getPublicTelemetry()
        : (this.sea && typeof this.sea.getTelemetry === 'function' ? this.sea.getTelemetry() : null);
      if (req.method === 'HEAD') {
        res.writeHead(200, {
          'Content-Type': 'application/json; charset=utf-8',
          ...this._getCorsHeaders(req)
        });
        return res.end();
      }
      return this._sendJson(res, 200, {
        status: 'ok',
        version: this.version,
        protocol: 'open-side-protocol',
        nodeId: this.sea ? this.sea.nodeId : null,
        telemetry
      }, {}, req);
    }

    // Models endpoint (OpenAI-compatible)
    const availableModels = [
      {
        id: 'open-side-sea',
        object: 'model',
        created: 1700000000,
        owned_by: 'open-side',
        permission: [],
        root: 'open-side-sea',
        parent: null
      },
      {
        id: 'open-side-embeddings',
        object: 'model',
        created: 1700000000,
        owned_by: 'open-side',
        permission: [],
        root: 'open-side-embeddings',
        parent: null
      }
    ];

    if (req.method === 'GET' && pathname === '/v1/models') {
      if (!this._checkAuth(req, res)) return;
      return this._sendJson(res, 200, {
        object: 'list',
        data: availableModels
      }, {}, req);
    }

    if (req.method === 'GET' && pathname.startsWith('/v1/models/')) {
      if (!this._checkAuth(req, res)) return;
      const modelId = decodeURIComponent(pathname.slice('/v1/models/'.length));
      const found = availableModels.find(m => m.id === modelId);
      if (!found) {
        return this._sendError(res, 404, `The model '${modelId}' does not exist`, 'invalid_request_error', 'model_not_found', {}, req);
      }
      return this._sendJson(res, 200, found, {}, req);
    }

    // Chat completions (OpenAI-compatible)
    if (req.method === 'POST' && pathname === '/v1/chat/completions') {
      if (!this._checkAuth(req, res)) return;
      return this._handleChatCompletions(req, res);
    }

    // OpenAI Responses API (/v1/responses)
    if (req.method === 'POST' && pathname === '/v1/responses') {
      if (!this._checkAuth(req, res)) return;
      return this._handleResponses(req, res);
    }

    // Embeddings (OpenAI-compatible)
    if (req.method === 'POST' && pathname === '/v1/embeddings') {
      if (!this._checkAuth(req, res)) return;
      return this._handleEmbeddings(req, res);
    }

    // Anthropic-compatible /v1/messages endpoint
    if (req.method === 'POST' && pathname === '/v1/messages') {
      if (!this._checkAuth(req, res)) return;
      return this._handleAnthropicMessages(req, res);
    }

    // MCP JSON-RPC 2.0 endpoint (POST /mcp)
    if (pathname === '/mcp') {
      if (!this._checkAuth(req, res)) return;
      if (req.method !== 'POST') {
        return this._sendError(res, 405, `Method Not Allowed: ${req.method} /mcp`, 'invalid_request_error', 'method_not_allowed', { Allow: 'POST' }, req);
      }
      return this._handleMcp(req, res);
    }

    // 404 for any other path
    this._sendError(res, 404, `Not Found: ${req.method} ${pathname}`, 'not_found', null, {}, req);
  }

  _storeResponseHistory(responseId, record) {
    if (this._responseStore.has(responseId)) {
      this._responseStore.delete(responseId);
    } else if (this._responseStore.size >= this.maxResponseHistory) {
      const oldestKey = this._responseStore.keys().next().value;
      this._responseStore.delete(oldestKey);
    }
    this._responseStore.set(responseId, record);
  }

  _getResponseHistory(responseId) {
    if (!this._responseStore.has(responseId)) {
      return null;
    }
    const record = this._responseStore.get(responseId);
    // Refresh LRU recency
    this._responseStore.delete(responseId);
    this._responseStore.set(responseId, record);
    return record;
  }

  getResponseHistorySize() {
    return this._responseStore.size;
  }

  _resolveUpstreamTargetUrl(baseUrl, routePath) {
    const validated = validateUpstreamUrl(baseUrl.href, this.allowedUpstreamHosts);
    const target = new URL(validated.href);
    const basePath = target.pathname.replace(/\/+$/, '');
    let suffix = routePath;
    if (basePath.endsWith('/v1') && suffix.startsWith('/v1/')) {
      suffix = suffix.slice('/v1'.length);
    }
    target.pathname = `${basePath}${suffix}` || '/';
    return target;
  }

  async _proxyToUpstream(req, res, routePath, bodyObj) {
    if (!this.upstreamUrls || this.upstreamUrls.length === 0) {
      return this._sendError(res, 502, 'No upstream URLs configured', 'api_error', 'upstream_unavailable', {}, req);
    }

    const bodyBuffer = Buffer.from(JSON.stringify(bodyObj), 'utf8');
    const totalUpstreams = this.upstreamUrls.length;
    const startIdx = this._upstreamCursor % totalUpstreams;
    this._upstreamCursor = (this._upstreamCursor + 1) % totalUpstreams;

    let lastErr = null;
    for (let attempt = 0; attempt < totalUpstreams; attempt++) {
      const baseUrl = this.upstreamUrls[(startIdx + attempt) % totalUpstreams];
      let targetUrl;
      try {
        targetUrl = this._resolveUpstreamTargetUrl(baseUrl, routePath);
      } catch (err) {
        lastErr = err;
        continue;
      }

      const result = await this._forwardHttpRequest(req, res, targetUrl, bodyBuffer);
      if (result.handled) {
        return;
      }
      lastErr = result.error;
    }

    if (!res.headersSent && !res.writableEnded) {
      const msg = lastErr && lastErr.message ? lastErr.message : 'Upstream connection failed';
      const status = lastErr && lastErr.code === 'UPSTREAM_TIMEOUT' ? 504 : 502;
      this._sendError(res, status, `Upstream proxy failed: ${msg}`, 'upstream_error', lastErr && lastErr.code ? lastErr.code : 'upstream_unavailable', {}, req);
    }
  }

  _forwardHttpRequest(clientReq, clientRes, targetUrl, bodyBuffer) {
    return new Promise((resolve) => {
      const transport = targetUrl.protocol === 'https:' ? https : http;
      let settled = false;
      let responseStarted = false;

      const finish = (handled, error = null) => {
        if (settled) return;
        settled = true;
        clientReq.removeListener('close', onClientClose);
        resolve({ handled, error });
      };

      const headers = {
        'Content-Type': 'application/json; charset=utf-8',
        'Content-Length': String(bodyBuffer.length),
        Accept: clientReq.headers.accept || 'application/json, text/event-stream'
      };
      if (clientReq.headers['x-request-id']) {
        headers['x-request-id'] = clientReq.headers['x-request-id'];
      }

      const upstreamReq = transport.request(
        targetUrl,
        {
          method: 'POST',
          headers,
          timeout: this.upstreamTimeoutMs
        },
        (upstreamRes) => {
          responseStarted = true;
          const resHeaders = { ...this._getCorsHeaders(clientReq) };
          for (const [k, v] of Object.entries(upstreamRes.headers)) {
            const lk = k.toLowerCase();
            if (
              lk === 'connection' ||
              lk === 'keep-alive' ||
              lk === 'transfer-encoding' ||
              lk === 'upgrade' ||
              lk.startsWith('access-control-')
            ) {
              continue;
            }
            if (v !== undefined) {
              resHeaders[k] = v;
            }
          }

          if (!clientRes.headersSent && !clientRes.writableEnded) {
            clientRes.writeHead(upstreamRes.statusCode || 200, resHeaders);
          }

          upstreamRes.on('data', (chunk) => {
            if (!clientRes.writableEnded && !clientRes.destroyed) {
              clientRes.write(chunk);
            }
          });
          upstreamRes.on('end', () => {
            if (!clientRes.writableEnded) {
              clientRes.end();
            }
            finish(true);
          });
          upstreamRes.on('error', (err) => {
            if (!clientRes.writableEnded) {
              clientRes.end();
            }
            finish(true, err);
          });
        }
      );

      const onClientClose = () => {
        if (!upstreamReq.destroyed) {
          upstreamReq.destroy();
        }
        finish(true);
      };
      clientReq.once('close', onClientClose);

      upstreamReq.on('timeout', () => {
        const timeoutErr = Object.assign(
          new Error(`Upstream request timed out after ${this.upstreamTimeoutMs}ms`),
          { code: 'UPSTREAM_TIMEOUT' }
        );
        upstreamReq.destroy(timeoutErr);
      });

      upstreamReq.on('error', (err) => {
        if (responseStarted) {
          if (!clientRes.writableEnded) {
            clientRes.end();
          }
          finish(true, err);
          return;
        }
        finish(false, err);
      });

      upstreamReq.end(bodyBuffer);
    });
  }

  async _handleMcp(req, res) {
    let body;
    try {
      body = await this._readBody(req, { allowArray: true });
    } catch (err) {
      const code = err.statusCode || 400;
      const headers = code === 413 ? { Connection: 'close' } : {};
      return this._sendError(res, code, err.message, code === 413 ? 'request_entity_too_large' : 'invalid_request_error', null, headers, req);
    }

    return this.mcpServer.handleHttpRequest(req, res, body, {
      headers: this._getCorsHeaders(req)
    });
  }

  async _handleChatCompletions(req, res) {
    let body;
    try {
      body = await this._readBody(req);
    } catch (err) {
      const code = err.statusCode || 400;
      const headers = code === 413 ? { Connection: 'close' } : {};
      return this._sendError(res, code, err.message, code === 413 ? 'request_entity_too_large' : 'invalid_request_error', null, headers, req);
    }

    const { messages, model = 'open-side-sea', temperature = 0.7, max_tokens, stream = false } = body;
    if (!Array.isArray(messages) || messages.length === 0) {
      return this._sendError(res, 400, "Missing or invalid 'messages' array in request body", 'invalid_request_error', null, {}, req);
    }
    for (let i = 0; i < messages.length; i++) {
      const m = messages[i];
      if (!m || typeof m !== 'object' || Array.isArray(m)) {
        return this._sendError(res, 400, `Invalid message at index ${i}: must be a non-null object`, 'invalid_request_error', null, {}, req);
      }
    }

    if (temperature !== undefined && (typeof temperature !== 'number' || Number.isNaN(temperature) || temperature < 0 || temperature > 2)) {
      return this._sendError(res, 400, "Invalid 'temperature': must be a number between 0 and 2", 'invalid_request_error', null, {}, req);
    }
    if (max_tokens !== undefined && (!Number.isInteger(max_tokens) || max_tokens <= 0)) {
      return this._sendError(res, 400, "Invalid 'max_tokens': must be a positive integer", 'invalid_request_error', null, {}, req);
    }

    // Map input messages (or explicit ComputeSea taskCode/inputData) into encrypted ComputeSea shards
    const customCompute = body.compute && typeof body.compute === 'object' ? body.compute : null;
    if (this.upstreamUrls.length > 0 && !customCompute && !body.localMeshOnly) {
      return this._proxyToUpstream(req, res, '/v1/chat/completions', body);
    }
    const workloadCode = customCompute && typeof customCompute.taskCode === 'string'
      ? customCompute.taskCode
      : `
      return data.map((msg, idx) => {
        const role = msg && msg.role ? String(msg.role) : 'user';
        const rawContent = msg ? msg.content : '';
        const content = typeof rawContent === 'string'
          ? rawContent
          : (rawContent !== undefined && rawContent !== null ? JSON.stringify(rawContent) : '');
        const words = content ? content.split(/\\s+/).filter(Boolean) : [];
        let checksum = 0;
        for (let i = 0; i < content.length; i++) {
          checksum = (checksum * 31 + content.charCodeAt(i)) >>> 0;
        }
        return {
          index: idx,
          role,
          tokens: words.length,
          chars: content.length,
          checksum: checksum.toString(16),
          excerpt: content.slice(0, 160)
        };
      });
    `;
    const workloadData = customCompute && Array.isArray(customCompute.inputData) ? customCompute.inputData : messages;

    let clientAborted = false;
    req.once('close', () => {
      clientAborted = true;
    });

    try {
      const seaResult = await this.sea.submitWorkload(workloadCode, workloadData, {
        chunkSize: Math.max(1, Math.min(workloadData.length, 4))
      });

      if (clientAborted || res.writableEnded) return;

      if (seaResult.status !== 'COMPLETED') {
        const statusMap = {
          REJECTED: 429,
          INSUFFICIENT_CREDIT_BALANCE: 402,
          SANDBOX_VALIDATION_FAILED: 503,
          SHED: 503
        };
        const httpStatus = statusMap[seaResult.status] || 502;
        const errMsg = `Compute Sea workload ${seaResult.status}: ${seaResult.error || seaResult.reason || 'Workload was not completed'}`;

        if (stream && res.headersSent) {
          // Headers already sent on SSE stream: deliver SSE error chunk
          res.write(`data: ${JSON.stringify({
            error: {
              message: errMsg,
              type: 'compute_sea_error',
              code: seaResult.status
            }
          })}\n\n`);
          res.end();
          return;
        }

        return this._sendError(
          res,
          httpStatus,
          errMsg,
          'compute_sea_error',
          seaResult.status,
          {},
          req
        );
      }

      const responseText = await this._formatWorkloadChatResponse({
        model,
        messages,
        temperature,
        max_tokens,
        seaResult,
        isCustomCompute: Boolean(customCompute)
      });
      if (clientAborted || res.writableEnded) return;
      const completionId = `chatcmpl-${crypto.randomUUID()}`;
      const created = Math.floor(Date.now() / 1000);

      if (stream) {
        // Server-Sent Events (SSE) streaming mode
        res.writeHead(200, {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache, no-transform',
          'Connection': 'keep-alive',
          ...this._getCorsHeaders(req)
        });
        if (typeof res.flushHeaders === 'function') {
          res.flushHeaders();
        }

        // Emit role chunk
        const roleChunk = {
          id: completionId,
          object: 'chat.completion.chunk',
          created,
          model,
          choices: [
            {
              index: 0,
              delta: { role: 'assistant', content: responseText },
              finish_reason: null
            }
          ]
        };
        res.write(`data: ${JSON.stringify(roleChunk)}\n\n`);

        // Emit finish chunk
        const finishChunk = {
          id: completionId,
          object: 'chat.completion.chunk',
          created,
          model,
          choices: [
            {
              index: 0,
              delta: {},
              finish_reason: 'stop'
            }
          ]
        };
        res.write(`data: ${JSON.stringify(finishChunk)}\n\n`);
        res.write('data: [DONE]\n\n');
        res.end();
        return;
      }

      // Non-streaming response
      this._sendJson(res, 200, {
        id: completionId,
        object: 'chat.completion',
        created,
        model,
        choices: [
          {
            index: 0,
            message: {
              role: 'assistant',
              content: responseText
            },
            finish_reason: 'stop'
          }
        ],
        usage: {
          prompt_tokens: messages.reduce((acc, m) => {
            const c = m && typeof m.content === 'string' ? m.content : (m && m.content != null ? JSON.stringify(m.content) : '');
            return acc + (c ? c.split(/\s+/).filter(Boolean).length : 0);
          }, 0),
          completion_tokens: responseText.split(/\s+/).filter(Boolean).length,
          total_tokens: messages.reduce((acc, m) => {
            const c = m && typeof m.content === 'string' ? m.content : (m && m.content != null ? JSON.stringify(m.content) : '');
            return acc + (c ? c.split(/\s+/).filter(Boolean).length : 0);
          }, 0) + responseText.split(/\s+/).filter(Boolean).length
        },
        compute_sea: {
          workloadId: seaResult.workloadId,
          status: seaResult.status,
          shardsCount: seaResult.shards?.length || 0,
          totalCost: seaResult.totalCost,
          durationMs: seaResult.durationMs
        }
      }, {}, req);
    } catch (err) {
      if (res.headersSent) {
        res.write(`data: ${JSON.stringify({ error: { message: `Compute Sea workload execution failed: ${err.message}`, type: 'api_error' } })}\n\n`);
        res.end();
        return;
      }
      this._sendError(res, 500, `Compute Sea workload execution failed: ${err.message}`, 'api_error', null, {}, req);
    }
  }

  async _handleEmbeddings(req, res) {
    let body;
    try {
      body = await this._readBody(req);
    } catch (err) {
      const code = err.statusCode || 400;
      const headers = code === 413 ? { Connection: 'close' } : {};
      return this._sendError(res, code, err.message, code === 413 ? 'request_entity_too_large' : 'invalid_request_error', null, headers);
    }

    const { input, model = 'open-side-embeddings' } = body;
    if (input === undefined || input === null) {
      return this._sendError(res, 400, "Missing required 'input' field in request body", 'invalid_request_error');
    }

    const inputs = Array.isArray(input) ? input : [String(input)];
    if (inputs.length === 0) {
      return this._sendError(res, 400, "'input' array must not be empty", 'invalid_request_error');
    }

    if (this.upstreamUrls.length > 0 && !body.localMeshOnly) {
      return this._proxyToUpstream(req, res, '/v1/embeddings', body);
    }

    // Embedding computation distributed across ComputeSea mesh shards
    const workloadCode = `
      // Computes deterministic normalized vector representations across Compute Sea shards
      return data.map((text, idx) => {
        const str = String(text != null ? text : '');
        const dim = 16;
        let sumSq = 0;
        const raw = [];
        for (let d = 0; d < dim; d++) {
          let sum = 0;
          for (let i = 0; i < str.length; i++) {
            sum += (str.charCodeAt(i) * (d + 1) * 31) % 1000;
          }
          const val = sum / 1000;
          raw.push(val);
          sumSq += val * val;
        }
        const norm = Math.sqrt(sumSq) || 1;
        const vec = raw.map(v => Number((v / norm).toFixed(6)));
        return { index: idx, embedding: vec };
      });
    `;

    let clientAborted = false;
    req.once('close', () => {
      clientAborted = true;
    });

    try {
      const seaResult = await this.sea.submitWorkload(workloadCode, inputs, {
        chunkSize: Math.max(1, Math.min(inputs.length, 4))
      });

      if (clientAborted || res.writableEnded) return;

      if (seaResult.status !== 'COMPLETED') {
        const statusMap = {
          REJECTED: 429,
          INSUFFICIENT_CREDIT_BALANCE: 402,
          SANDBOX_VALIDATION_FAILED: 503,
          SHED: 503
        };
        const httpStatus = statusMap[seaResult.status] || 502;
        return this._sendError(
          res,
          httpStatus,
          `Compute Sea workload ${seaResult.status}: ${seaResult.error || seaResult.reason || 'Workload was not completed'}`,
          'compute_sea_error',
          seaResult.status,
          {},
          req
        );
      }

      const embeddingData = [];
      if (Array.isArray(seaResult.output)) {
        for (let i = 0; i < seaResult.output.length; i++) {
          const item = seaResult.output[i];
          embeddingData.push({
            object: 'embedding',
            index: i,
            embedding: item && item.embedding ? item.embedding : []
          });
        }
      }

      this._sendJson(res, 200, {
        object: 'list',
        data: embeddingData,
        model,
        usage: {
          prompt_tokens: inputs.reduce((acc, t) => acc + String(t != null ? t : '').split(/\s+/).filter(Boolean).length, 0),
          total_tokens: inputs.reduce((acc, t) => acc + String(t != null ? t : '').split(/\s+/).filter(Boolean).length, 0)
        },
        compute_sea: {
          workloadId: seaResult.workloadId,
          status: seaResult.status,
          totalCost: seaResult.totalCost,
          durationMs: seaResult.durationMs
        }
      }, {}, req);
    } catch (err) {
      if (clientAborted || res.writableEnded) return;
      this._sendError(res, 500, `Compute Sea embeddings workload failed: ${err.message}`, 'api_error', null, {}, req);
    }
  }

  async _formatWorkloadChatResponse({ model, messages, temperature, max_tokens, seaResult, isCustomCompute }) {
    if (this.inferenceHandler) {
      const customText = await this.inferenceHandler({ model, messages, temperature, max_tokens, seaResult });
      if (typeof customText === 'string' && customText.trim()) {
        return customText;
      }
    }

    const outputs = Array.isArray(seaResult.output) ? seaResult.output : [seaResult.output];
    if (isCustomCompute) {
      return `[Open-Side ComputeSea] Distributed compute completed across ${seaResult.shards?.length || 1} shard(s): ${JSON.stringify(outputs)} (cost=${seaResult.totalCost || 0} credits, duration=${seaResult.durationMs || 0}ms)`;
    }

    const lastUserMsg = outputs.slice().reverse().find((item) => item && item.role === 'user') || outputs[outputs.length - 1];
    const totalTokens = outputs.reduce((sum, item) => sum + (item && typeof item.tokens === 'number' ? item.tokens : 0), 0);
    const totalChars = outputs.reduce((sum, item) => sum + (item && typeof item.chars === 'number' ? item.chars : 0), 0);
    const digest = lastUserMsg && lastUserMsg.checksum ? `sha-tag=${lastUserMsg.checksum}` : 'verified';
    const summary = `[Open-Side ComputeSea] Executed ${seaResult.shards?.length || 1} encrypted shard(s) over ${messages.length} message(s) (${totalTokens} tokens, ${totalChars} chars, ${digest}). Mesh output=${JSON.stringify(outputs)} | Cost=${seaResult.totalCost || 0} credits.`;
    return typeof max_tokens === 'number' && max_tokens > 0
      ? summary.split(/\s+/).slice(0, max_tokens).join(' ')
      : summary;
  }

  async _handleAnthropicMessages(req, res) {
    let body;
    try {
      body = await this._readBody(req);
    } catch (err) {
      const code = err.statusCode || 400;
      const headers = code === 413 ? { Connection: 'close' } : {};
      return this._sendError(res, code, err.message, code === 413 ? 'request_entity_too_large' : 'invalid_request_error', null, headers, req);
    }

    const { messages, model = 'open-side-sea', max_tokens = 1024, stream = false } = body;
    if (!Array.isArray(messages) || messages.length === 0) {
      return this._sendError(res, 400, "Missing or invalid 'messages' array in request body", 'invalid_request_error', null, {}, req);
    }

    for (let i = 0; i < messages.length; i++) {
      const m = messages[i];
      if (!m || typeof m !== 'object' || Array.isArray(m)) {
        return this._sendError(res, 400, `Invalid message at index ${i}: must be a non-null object`, 'invalid_request_error', null, {}, req);
      }
    }

    if (max_tokens !== undefined && (!Number.isInteger(max_tokens) || max_tokens <= 0)) {
      return this._sendError(res, 400, "Invalid 'max_tokens': must be a positive integer", 'invalid_request_error', null, {}, req);
    }

    const customCompute = body.compute && typeof body.compute === 'object' ? body.compute : null;
    if (this.upstreamUrls.length > 0 && !customCompute && !body.localMeshOnly) {
      return this._proxyToUpstream(req, res, '/v1/messages', body);
    }
    const workloadCode = customCompute && typeof customCompute.taskCode === 'string'
      ? customCompute.taskCode
      : `
      return data.map((msg, idx) => {
        const role = msg && msg.role ? String(msg.role) : 'user';
        const rawContent = msg ? msg.content : '';
        const content = typeof rawContent === 'string'
          ? rawContent
          : (rawContent !== undefined && rawContent !== null ? JSON.stringify(rawContent) : '');
        const words = content ? content.split(/\\s+/).filter(Boolean) : [];
        let checksum = 0;
        for (let i = 0; i < content.length; i++) {
          checksum = (checksum * 31 + content.charCodeAt(i)) >>> 0;
        }
        return {
          index: idx,
          role,
          tokens: words.length,
          chars: content.length,
          checksum: checksum.toString(16),
          excerpt: content.slice(0, 160)
        };
      });
    `;
    const workloadData = customCompute && Array.isArray(customCompute.inputData) ? customCompute.inputData : messages;

    let clientAborted = false;
    req.once('close', () => {
      clientAborted = true;
    });

    try {
      const seaResult = await this.sea.submitWorkload(workloadCode, workloadData, {
        chunkSize: Math.max(1, Math.min(workloadData.length, 4))
      });

      if (clientAborted || res.writableEnded) return;

      if (seaResult.status !== 'COMPLETED') {
        const statusMap = {
          REJECTED: 429,
          INSUFFICIENT_CREDIT_BALANCE: 402,
          SANDBOX_VALIDATION_FAILED: 503,
          SHED: 503
        };
        const httpStatus = statusMap[seaResult.status] || 502;
        const errMsg = `Compute Sea workload ${seaResult.status}: ${seaResult.error || seaResult.reason || 'Workload was not completed'}`;

        if (stream && res.headersSent) {
          res.write(`event: error\ndata: ${JSON.stringify({ type: 'error', error: { type: 'api_error', message: errMsg } })}\n\n`);
          res.end();
          return;
        }

        return this._sendError(
          res,
          httpStatus,
          errMsg,
          'compute_sea_error',
          seaResult.status,
          {},
          req
        );
      }

      const msgId = `msg_${crypto.randomUUID()}`;
      const responseText = await this._formatWorkloadChatResponse({
        model,
        messages,
        max_tokens,
        seaResult,
        isCustomCompute: Boolean(customCompute)
      });
      if (clientAborted || res.writableEnded) return;

      const inputTokens = messages.reduce((acc, m) => {
        const c = m && typeof m.content === 'string' ? m.content : (m && m.content != null ? JSON.stringify(m.content) : '');
        return acc + (c ? c.split(/\s+/).filter(Boolean).length : 0);
      }, 0);
      const outputTokens = responseText.split(/\s+/).filter(Boolean).length;

      if (stream) {
        res.writeHead(200, {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache, no-transform',
          'Connection': 'keep-alive',
          ...this._getCorsHeaders(req)
        });
        if (typeof res.flushHeaders === 'function') {
          res.flushHeaders();
        }

        res.write(`event: message_start\ndata: ${JSON.stringify({ type: 'message_start', message: { id: msgId, type: 'message', role: 'assistant', content: [], model, stop_reason: null, stop_sequence: null, usage: { input_tokens: inputTokens, output_tokens: 1 } } })}\n\n`);
        res.write(`event: content_block_start\ndata: ${JSON.stringify({ type: 'content_block_start', index: 0, content_block: { type: 'text', text: '' } })}\n\n`);
        res.write(`event: content_block_delta\ndata: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: responseText } })}\n\n`);
        res.write(`event: content_block_stop\ndata: ${JSON.stringify({ type: 'content_block_stop', index: 0 })}\n\n`);
        res.write(`event: message_delta\ndata: ${JSON.stringify({ type: 'message_delta', delta: { stop_reason: 'end_turn', stop_sequence: null }, usage: { output_tokens: outputTokens } })}\n\n`);
        res.write(`event: message_stop\ndata: ${JSON.stringify({ type: 'message_stop' })}\n\n`);
        res.end();
        return;
      }

      this._sendJson(res, 200, {
        id: msgId,
        type: 'message',
        role: 'assistant',
        content: [
          {
            type: 'text',
            text: responseText
          }
        ],
        model,
        stop_reason: 'end_turn',
        stop_sequence: null,
        usage: {
          input_tokens: inputTokens,
          output_tokens: outputTokens
        },
        compute_sea: {
          workloadId: seaResult.workloadId,
          status: seaResult.status,
          shardsCount: seaResult.shards?.length || 0,
          totalCost: seaResult.totalCost,
          durationMs: seaResult.durationMs
        }
      }, {}, req);
    } catch (err) {
      if (res.headersSent) {
        res.write(`event: error\ndata: ${JSON.stringify({ type: 'error', error: { type: 'api_error', message: err.message } })}\n\n`);
        res.end();
        return;
      }
      this._sendError(res, 500, `Compute Sea workload execution failed: ${err.message}`, 'api_error', null, {}, req);
    }
  }

  async _handleResponses(req, res) {
    let body;
    try {
      body = await this._readBody(req);
    } catch (err) {
      const code = err.statusCode || 400;
      const headers = code === 413 ? { Connection: 'close' } : {};
      return this._sendError(res, code, err.message, code === 413 ? 'request_entity_too_large' : 'invalid_request_error', null, headers, req);
    }

    const {
      input,
      model = 'open-side-sea',
      instructions,
      previous_response_id: previousResponseId,
      temperature = 0.7,
      max_output_tokens: maxOutputTokens,
      max_tokens: maxTokensLegacy,
      stream = false
    } = body;

    if (input === undefined || input === null) {
      return this._sendError(res, 400, "Missing required 'input' field in request body", 'invalid_request_error', null, {}, req);
    }
    if (typeof input !== 'string' && !Array.isArray(input)) {
      return this._sendError(res, 400, "Invalid 'input': must be a string or non-empty array", 'invalid_request_error', null, {}, req);
    }
    if (Array.isArray(input) && input.length === 0) {
      return this._sendError(res, 400, "Invalid 'input': array must not be empty", 'invalid_request_error', null, {}, req);
    }
    if (temperature !== undefined && (typeof temperature !== 'number' || Number.isNaN(temperature) || temperature < 0 || temperature > 2)) {
      return this._sendError(res, 400, "Invalid 'temperature': must be a number between 0 and 2", 'invalid_request_error', null, {}, req);
    }
    const maxTokens = maxOutputTokens !== undefined ? maxOutputTokens : maxTokensLegacy;
    if (maxTokens !== undefined && (!Number.isInteger(maxTokens) || maxTokens <= 0)) {
      return this._sendError(res, 400, "Invalid 'max_output_tokens': must be a positive integer", 'invalid_request_error', null, {}, req);
    }
    if (previousResponseId !== undefined && previousResponseId !== null && (typeof previousResponseId !== 'string' || !previousResponseId.trim())) {
      return this._sendError(res, 400, "Invalid 'previous_response_id': must be a non-empty string", 'invalid_request_error', null, {}, req);
    }

    const customCompute = body.compute && typeof body.compute === 'object' ? body.compute : null;
    if (this.upstreamUrls.length > 0 && !customCompute && !body.localMeshOnly) {
      return this._proxyToUpstream(req, res, '/v1/responses', body);
    }

    let priorMessages = [];
    if (typeof previousResponseId === 'string' && previousResponseId.trim()) {
      const prior = this._getResponseHistory(previousResponseId.trim());
      if (!prior) {
        return this._sendError(
          res,
          404,
          `Previous response '${previousResponseId}' not found or evicted`,
          'invalid_request_error',
          'previous_response_not_found',
          {},
          req
        );
      }
      priorMessages = Array.isArray(prior.messages) ? prior.messages.slice() : [];
    }

    const turnMessages = [];
    if (typeof instructions === 'string' && instructions.trim()) {
      turnMessages.push({ role: 'system', content: instructions });
    }
    if (typeof input === 'string') {
      turnMessages.push({ role: 'user', content: input });
    } else {
      for (let i = 0; i < input.length; i++) {
        const item = input[i];
        if (typeof item === 'string') {
          turnMessages.push({ role: 'user', content: item });
        } else if (item && typeof item === 'object' && !Array.isArray(item)) {
          const contentVal = item.content !== undefined ? item.content : (item.text !== undefined ? item.text : JSON.stringify(item));
          turnMessages.push({ role: item.role ? String(item.role) : 'user', content: contentVal });
        } else {
          return this._sendError(res, 400, `Invalid input item at index ${i}`, 'invalid_request_error', null, {}, req);
        }
      }
    }

    const fullMessages = [...priorMessages, ...turnMessages];
    const workloadCode = customCompute && typeof customCompute.taskCode === 'string'
      ? customCompute.taskCode
      : `
      return data.map((msg, idx) => {
        const role = msg && msg.role ? String(msg.role) : 'user';
        const rawContent = msg ? msg.content : '';
        const content = typeof rawContent === 'string'
          ? rawContent
          : (rawContent !== undefined && rawContent !== null ? JSON.stringify(rawContent) : '');
        const words = content ? content.split(/\\s+/).filter(Boolean) : [];
        let checksum = 0;
        for (let i = 0; i < content.length; i++) {
          checksum = (checksum * 31 + content.charCodeAt(i)) >>> 0;
        }
        return {
          index: idx,
          role,
          tokens: words.length,
          chars: content.length,
          checksum: checksum.toString(16),
          excerpt: content.slice(0, 160)
        };
      });
    `;
    const workloadData = customCompute && Array.isArray(customCompute.inputData) ? customCompute.inputData : fullMessages;

    let clientAborted = false;
    req.once('close', () => {
      clientAborted = true;
    });

    try {
      const seaResult = await this.sea.submitWorkload(workloadCode, workloadData, {
        chunkSize: Math.max(1, Math.min(workloadData.length, 4))
      });

      if (clientAborted || res.writableEnded) return;

      if (seaResult.status !== 'COMPLETED') {
        const statusMap = {
          REJECTED: 429,
          INSUFFICIENT_CREDIT_BALANCE: 402,
          SANDBOX_VALIDATION_FAILED: 503,
          SHED: 503
        };
        const httpStatus = statusMap[seaResult.status] || 502;
        const errMsg = `Compute Sea workload ${seaResult.status}: ${seaResult.error || seaResult.reason || 'Workload was not completed'}`;

        if (stream && res.headersSent) {
          res.write(`event: error\ndata: ${JSON.stringify({ type: 'error', error: { type: 'compute_sea_error', code: seaResult.status, message: errMsg } })}\n\n`);
          res.end();
          return;
        }

        return this._sendError(res, httpStatus, errMsg, 'compute_sea_error', seaResult.status, {}, req);
      }

      const responseText = await this._formatWorkloadChatResponse({
        model,
        messages: fullMessages,
        temperature,
        max_tokens: maxTokens,
        seaResult,
        isCustomCompute: Boolean(customCompute)
      });
      if (clientAborted || res.writableEnded) return;

      const responseId = `resp_${crypto.randomUUID()}`;
      const messageItemId = `msg_${crypto.randomUUID()}`;
      const createdAt = Math.floor(Date.now() / 1000);

      const inputTokens = fullMessages.reduce((acc, m) => {
        const c = m && typeof m.content === 'string' ? m.content : (m && m.content != null ? JSON.stringify(m.content) : '');
        return acc + (c ? c.split(/\s+/).filter(Boolean).length : 0);
      }, 0);
      const outputTokens = responseText.split(/\s+/).filter(Boolean).length;

      const responseObj = {
        id: responseId,
        object: 'response',
        created_at: createdAt,
        status: 'completed',
        model,
        previous_response_id: previousResponseId || null,
        output: [
          {
            id: messageItemId,
            type: 'message',
            status: 'completed',
            role: 'assistant',
            content: [
              {
                type: 'output_text',
                text: responseText,
                annotations: []
              }
            ]
          }
        ],
        output_text: responseText,
        usage: {
          input_tokens: inputTokens,
          output_tokens: outputTokens,
          total_tokens: inputTokens + outputTokens
        },
        compute_sea: {
          workloadId: seaResult.workloadId,
          status: seaResult.status,
          shardsCount: seaResult.shards?.length || 0,
          totalCost: seaResult.totalCost,
          durationMs: seaResult.durationMs
        }
      };

      this._storeResponseHistory(responseId, {
        id: responseId,
        created_at: createdAt,
        model,
        messages: [...fullMessages, { role: 'assistant', content: responseText }],
        output_text: responseText
      });

      if (stream) {
        res.writeHead(200, {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache, no-transform',
          'Connection': 'keep-alive',
          ...this._getCorsHeaders(req)
        });
        if (typeof res.flushHeaders === 'function') {
          res.flushHeaders();
        }

        res.write(`event: response.created\ndata: ${JSON.stringify({
          type: 'response.created',
          response: { id: responseId, object: 'response', created_at: createdAt, status: 'in_progress', model, output: [] }
        })}\n\n`);
        res.write(`event: response.output_item.added\ndata: ${JSON.stringify({
          type: 'response.output_item.added',
          output_index: 0,
          item: { id: messageItemId, type: 'message', status: 'in_progress', role: 'assistant', content: [] }
        })}\n\n`);
        res.write(`event: response.output_text.delta\ndata: ${JSON.stringify({
          type: 'response.output_text.delta',
          item_id: messageItemId,
          output_index: 0,
          content_index: 0,
          delta: responseText
        })}\n\n`);
        res.write(`event: response.output_text.done\ndata: ${JSON.stringify({
          type: 'response.output_text.done',
          item_id: messageItemId,
          output_index: 0,
          content_index: 0,
          text: responseText
        })}\n\n`);
        res.write(`event: response.completed\ndata: ${JSON.stringify({
          type: 'response.completed',
          response: responseObj
        })}\n\n`);
        res.write('data: [DONE]\n\n');
        res.end();
        return;
      }

      this._sendJson(res, 200, responseObj, {}, req);
    } catch (err) {
      if (res.headersSent) {
        res.write(`event: error\ndata: ${JSON.stringify({ type: 'error', error: { type: 'api_error', message: err.message } })}\n\n`);
        res.end();
        return;
      }
      this._sendError(res, 500, `Compute Sea workload execution failed: ${err.message}`, 'api_error', null, {}, req);
    }
  }
}

module.exports = {
  OpenSideGateway,
  DEFAULT_PORT,
  DEFAULT_HOST,
  MAX_BODY_SIZE,
  MAX_RESPONSE_HISTORY,
  DEFAULT_UPSTREAM_TIMEOUT_MS,
  ALLOWED_CORS_HEADERS,
  isLoopbackHost,
  validateUpstreamUrl
};
