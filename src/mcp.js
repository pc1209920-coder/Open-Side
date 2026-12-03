'use strict';

const EventEmitter = require('node:events');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const MCP_PROTOCOL_VERSION = '2024-11-05';
const SUPPORTED_PROTOCOL_VERSIONS = new Set(['2024-11-05', '2025-03-26']);
const MAX_MCP_BODY_BYTES = 10 * 1024 * 1024; // 10 MB

const JSON_RPC_ERRORS = {
  PARSE_ERROR: -32700,
  INVALID_REQUEST: -32600,
  METHOD_NOT_FOUND: -32601,
  INVALID_PARAMS: -32602,
  INTERNAL_ERROR: -32603
};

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

function getWasmModule() {
  return require('./wasm');
}

function getStandbySandboxClass() {
  const { StandbySandbox } = require('./sandbox');
  return StandbySandbox;
}

function makeJsonRpcResult(id, result) {
  return {
    jsonrpc: '2.0',
    id: id !== undefined ? id : null,
    result
  };
}

function makeJsonRpcError(id, code, message, data) {
  const errObj = { code, message };
  if (data !== undefined) {
    errObj.data = data;
  }
  return {
    jsonrpc: '2.0',
    id: id !== undefined ? id : null,
    error: errObj
  };
}

const MCP_TOOLS = [
  {
    name: 'openside_status',
    description: 'Get local Open-Side ComputeSea node status, privacy preset, telemetry, peer summary, workloads, and ledger state.',
    inputSchema: {
      type: 'object',
      properties: {},
      additionalProperties: false
    }
  },
  {
    name: 'openside_capabilities',
    description: 'Inspect runtime capabilities of this Open-Side node (crypto, sandbox, wasm, wasi, p2p, ledger, gateway, dht, nat).',
    inputSchema: {
      type: 'object',
      properties: {},
      additionalProperties: false
    }
  },
  {
    name: 'openside_peers',
    description: 'List known compute peers in the router peer table with readiness, tier, latency, reputation, and active shard count.',
    inputSchema: {
      type: 'object',
      properties: {
        readyOnly: {
          type: 'boolean',
          description: 'Filter to peers currently marked standbyReady'
        }
      },
      additionalProperties: false
    }
  },
  {
    name: 'openside_run',
    description: 'Execute a sandboxed JavaScript or WebAssembly/WASI compute workload on the ComputeSea mesh.',
    inputSchema: {
      type: 'object',
      properties: {
        taskCode: { type: 'string', description: 'JavaScript shard function body (receives `data`)' },
        data: { type: 'array', description: 'Input data array partitioned across shards' },
        wasmBase64: { type: 'string', description: 'Base64-encoded WebAssembly binary' },
        wasmMode: { type: 'string', enum: ['raw', 'wasi-preview1'], description: 'WebAssembly execution mode' },
        exportName: { type: 'string', description: 'Exported WASM function name (default: main or _start)' },
        args: { type: 'array', description: 'Arguments passed to WASM function or WASI argv' },
        stdin: { description: 'Optional WASI stdin JSON value or string' },
        chunkSize: { type: 'integer', minimum: 1, description: 'Dataset items per shard' },
        timeoutMs: { type: 'integer', minimum: 1, description: 'Execution timeout in milliseconds' },
        verifyMode: { type: 'string', enum: ['poc', 'quorum'], description: 'Verification mode' },
        failClosed: { type: 'boolean', description: 'Fail immediately when no ready peers exist' }
      },
      additionalProperties: false
    }
  },
  {
    name: 'openside_ledger',
    description: 'Inspect Proof-of-Compute ledger balances, reserved escrow, and hash-chained audit log integrity.',
    inputSchema: {
      type: 'object',
      properties: {
        nodeId: { type: 'string', description: 'Optional account ID to inspect (defaults to local nodeId)' },
        verifyAudit: { type: 'boolean', description: 'Whether to verify the full hash-chained audit log (default true)' }
      },
      additionalProperties: false
    }
  },
  {
    name: 'openside_bench',
    description: 'Run a bounded local WebAssembly and JavaScript sandbox micro-benchmark.',
    inputSchema: {
      type: 'object',
      properties: {
        iterations: {
          type: 'integer',
          minimum: 1,
          maximum: 500,
          description: 'Number of benchmark iterations (1-500, default 10)'
        }
      },
      additionalProperties: false
    }
  }
];

/**
 * Zero-dependency JSON-RPC 2.0 Model Context Protocol (MCP) server for Open-Side.
 * Supports both `stdio` newline-delimited JSON-RPC and HTTP (`handleHttpRequest`).
 */
class OpenSideMcpServer extends EventEmitter {
  /**
   * @param {object} [options]
   * @param {object} [options.sea] Existing ComputeSea instance
   * @param {string} [options.name] Server name
   * @param {string} [options.version] Server version
   * @param {NodeJS.ReadableStream} [options.stdin] Optional input stream for stdio mode
   * @param {NodeJS.WritableStream} [options.stdout] Optional output stream for stdio mode
   */
  constructor(options = {}) {
    super();
    const opts = options && typeof options === 'object' ? options : {};
    this.name = typeof opts.name === 'string' && opts.name.trim() ? opts.name.trim() : 'open-side-mcp';
    this.version = typeof opts.version === 'string' && opts.version.trim() ? opts.version.trim() : readPackageVersion();
    this.protocolVersion = typeof opts.protocolVersion === 'string' && SUPPORTED_PROTOCOL_VERSIONS.has(opts.protocolVersion)
      ? opts.protocolVersion
      : MCP_PROTOCOL_VERSION;

    const existingSea = opts.sea || opts.computeSea || null;
    this._ownsSea = !existingSea;
    this._sea = existingSea;
    this._seaOptions = opts.seaOptions || { enableLedger: true, initialBalance: 10000, handleSignals: false };

    this.stdin = opts.stdin || null;
    this.stdout = opts.stdout || null;
    this._stdioCleanup = null;
    this._stdioRunning = false;
    this._initialized = false;
  }

  get sea() {
    if (!this._sea) {
      const ComputeSeaClass = getComputeSeaClass();
      this._sea = new ComputeSeaClass(this._seaOptions);
    }
    return this._sea;
  }

  listTools() {
    return MCP_TOOLS.map((t) => ({
      name: t.name,
      description: t.description,
      inputSchema: t.inputSchema
    }));
  }

  async _ensureSeaStarted() {
    const sea = this.sea;
    if (this._ownsSea && sea && typeof sea.start === 'function' && (!sea.p2pNode || !sea.p2pNode.server?.listening)) {
      try {
        await sea.start();
      } catch {
        // Ignore if already started or P2P disabled
      }
    }
    return sea;
  }

  /**
   * Handles a parsed JSON-RPC 2.0 message or batch array.
   * Returns `null` for notifications.
   * @param {object|Array<object>} message
   * @returns {Promise<object|Array<object>|null>}
   */
  async handleMessage(message) {
    if (Array.isArray(message)) {
      if (message.length === 0) {
        return makeJsonRpcError(null, JSON_RPC_ERRORS.INVALID_REQUEST, 'Invalid Request: empty batch');
      }
      const replies = [];
      for (const item of message) {
        const res = await this._handleSingleMessage(item);
        if (res !== null) {
          replies.push(res);
        }
      }
      return replies.length > 0 ? replies : null;
    }
    return this._handleSingleMessage(message);
  }

  async _handleSingleMessage(req) {
    if (!req || typeof req !== 'object' || Array.isArray(req)) {
      return makeJsonRpcError(null, JSON_RPC_ERRORS.INVALID_REQUEST, 'Invalid Request: expected JSON object');
    }
    const id = req.id;
    const isNotification = id === undefined;

    if (req.jsonrpc !== '2.0' || typeof req.method !== 'string' || !req.method.trim()) {
      return isNotification
        ? null
        : makeJsonRpcError(id ?? null, JSON_RPC_ERRORS.INVALID_REQUEST, 'Invalid JSON-RPC 2.0 request');
    }

    const method = req.method.trim();
    const params = req.params && typeof req.params === 'object' && !Array.isArray(req.params) ? req.params : {};

    try {
      if (method === 'initialize') {
        const requestedVersion = typeof params.protocolVersion === 'string' ? params.protocolVersion : this.protocolVersion;
        const negotiated = SUPPORTED_PROTOCOL_VERSIONS.has(requestedVersion) ? requestedVersion : this.protocolVersion;
        this._initialized = true;
        return makeJsonRpcResult(id, {
          protocolVersion: negotiated,
          capabilities: {
            tools: { listChanged: false }
          },
          serverInfo: {
            name: this.name,
            version: this.version
          }
        });
      }

      if (method === 'notifications/initialized' || method === 'initialized') {
        this._initialized = true;
        return isNotification ? null : makeJsonRpcResult(id, {});
      }

      if (method === 'notifications/cancelled') {
        return null;
      }

      if (method === 'ping') {
        return isNotification ? null : makeJsonRpcResult(id, {});
      }

      if (method === 'tools/list') {
        if (isNotification) return null;
        return makeJsonRpcResult(id, {
          tools: this.listTools()
        });
      }

      if (method === 'tools/call') {
        if (isNotification) return null;
        const toolName = typeof params.name === 'string' ? params.name.trim() : '';
        if (!toolName) {
          return makeJsonRpcError(id, JSON_RPC_ERRORS.INVALID_PARAMS, "Missing required parameter 'name'");
        }
        const toolDef = MCP_TOOLS.find((t) => t.name === toolName);
        if (!toolDef) {
          return makeJsonRpcError(id, JSON_RPC_ERRORS.INVALID_PARAMS, `Unknown tool: ${toolName}`);
        }
        if (params.arguments !== undefined && (params.arguments === null || typeof params.arguments !== 'object' || Array.isArray(params.arguments))) {
          return makeJsonRpcError(id, JSON_RPC_ERRORS.INVALID_PARAMS, "'arguments' must be a JSON object");
        }
        const args = params.arguments || {};
        try {
          const resultPayload = await this._callTool(toolName, args);
          return makeJsonRpcResult(id, {
            content: [
              {
                type: 'text',
                text: JSON.stringify(resultPayload, null, 2)
              }
            ],
            isError: false
          });
        } catch (toolErr) {
          const errPayload = {
            error: toolErr && toolErr.message ? toolErr.message : String(toolErr),
            code: toolErr && toolErr.code ? toolErr.code : undefined
          };
          return makeJsonRpcResult(id, {
            content: [
              {
                type: 'text',
                text: JSON.stringify(errPayload, null, 2)
              }
            ],
            isError: true
          });
        }
      }

      return isNotification
        ? null
        : makeJsonRpcError(id, JSON_RPC_ERRORS.METHOD_NOT_FOUND, `Method not found: ${method}`);
    } catch (err) {
      return isNotification
        ? null
        : makeJsonRpcError(id, JSON_RPC_ERRORS.INTERNAL_ERROR, err && err.message ? err.message : String(err));
    }
  }

  async _callTool(name, args) {
    switch (name) {
      case 'openside_status':
        return this._toolStatus();
      case 'openside_capabilities':
        return this._toolCapabilities();
      case 'openside_peers':
        return this._toolPeers(args);
      case 'openside_run':
        return this._toolRun(args);
      case 'openside_ledger':
        return this._toolLedger(args);
      case 'openside_bench':
        return this._toolBench(args);
      default:
        throw new Error(`Unknown tool: ${name}`);
    }
  }

  async _toolStatus() {
    const sea = this.sea;
    const snapshot = typeof sea.getStatusSnapshot === 'function' ? sea.getStatusSnapshot() : { nodeId: sea.nodeId };
    const publicTelemetry = typeof sea.getPublicTelemetry === 'function' ? sea.getPublicTelemetry() : null;
    const telemetry = typeof sea.getTelemetry === 'function' ? sea.getTelemetry() : null;
    return {
      ...snapshot,
      publicTelemetry,
      telemetry
    };
  }

  async _toolCapabilities() {
    const ComputeSeaClass = getComputeSeaClass();
    const { isWasiAvailable } = getWasmModule();
    const caps = typeof ComputeSeaClass.getCapabilities === 'function'
      ? ComputeSeaClass.getCapabilities()
      : {};
    return {
      ...caps,
      wasi: isWasiAvailable(),
      mcp: true
    };
  }

  async _toolPeers(args = {}) {
    const sea = this.sea;
    const readyOnly = Boolean(args.readyOnly);
    const peers = [];
    if (sea.router && sea.router.peerTable instanceof Map) {
      for (const [id, peer] of sea.router.peerTable.entries()) {
        if (readyOnly && !peer.standbyReady) continue;
        peers.push({
          nodeId: id,
          standbyReady: Boolean(peer.standbyReady),
          tier: peer.tier || 'TIER_3',
          latencyMs: peer.latencyMs,
          reputationScore: peer.reputationScore ?? 0.8,
          activeShards: peer.activeShards || 0
        });
      }
    }
    return {
      count: peers.length,
      readyCount: peers.filter((p) => p.standbyReady).length,
      peers
    };
  }

  async _toolRun(args = {}) {
    await this._ensureSeaStarted();
    const sea = this.sea;

    if (typeof args.wasmBase64 === 'string' && args.wasmBase64.trim()) {
      const { WasmEngine } = getWasmModule();
      const wasmBinary = Buffer.from(args.wasmBase64.trim(), 'base64');
      const mode = args.wasmMode || 'raw';
      const engine = new WasmEngine({
        mode,
        maxExecutionMs: typeof args.timeoutMs === 'number' && args.timeoutMs > 0 ? args.timeoutMs : 2000
      });
      try {
        const res = await engine.executeIsolatedWasmAsync({
          shardId: `mcp-wasm-${crypto.randomUUID()}`,
          wasmBinary,
          mode,
          exportName: args.exportName,
          args: Array.isArray(args.args) ? args.args : [],
          stdin: args.stdin,
          timeoutMs: args.timeoutMs
        });
        return {
          status: 'COMPLETED',
          runtime: 'wasm',
          ...res
        };
      } finally {
        await engine.terminateAllWorkers();
      }
    }

    if (typeof args.taskCode !== 'string' || !args.taskCode.trim()) {
      throw new Error("openside_run requires either 'taskCode' (JS) or 'wasmBase64' (WASM)");
    }

    const inputData = Array.isArray(args.data) ? args.data : (args.data !== undefined ? [args.data] : [null]);
    const submitOpts = {};
    if (Number.isInteger(args.chunkSize) && args.chunkSize > 0) submitOpts.chunkSize = args.chunkSize;
    if (typeof args.timeoutMs === 'number' && args.timeoutMs > 0) submitOpts.timeoutMs = args.timeoutMs;
    if (typeof args.verifyMode === 'string') submitOpts.verifyMode = args.verifyMode;
    if (args.failClosed !== undefined) {
      submitOpts.failClosed = Boolean(args.failClosed);
    } else if (sea.router && sea.router.peerTable && sea.router.peerTable.size === 0) {
      submitOpts.failClosed = true;
    }

    const res = await sea.submitWorkload(args.taskCode, inputData, submitOpts);
    if (res && res.status === 'QUEUED' && res.completion) {
      return await res.completion;
    }
    return res;
  }

  async _toolLedger(args = {}) {
    const sea = this.sea;
    if (!sea.ledger) {
      return { enabled: false };
    }
    const targetId = typeof args.nodeId === 'string' && args.nodeId.trim() ? args.nodeId.trim() : sea.nodeId;
    const balance = typeof sea.ledger.getBalance === 'function' ? sea.ledger.getBalance(targetId) : null;
    const account = typeof sea.ledger.getAccount === 'function' ? sea.ledger.getAccount(targetId) : null;
    const totalBalance = typeof sea.ledger.getTotalBalance === 'function' ? sea.ledger.getTotalBalance() : null;
    const totalReserved = typeof sea.ledger.getTotalReserved === 'function' ? sea.ledger.getTotalReserved() : null;
    const verifyAudit = args.verifyAudit !== false;
    const audit = verifyAudit && typeof sea.ledger.verifyAuditLog === 'function'
      ? sea.ledger.verifyAuditLog()
      : null;

    return {
      enabled: true,
      nodeId: targetId,
      balance,
      account,
      totalBalance,
      totalReserved,
      audit
    };
  }

  async _toolBench(args = {}) {
    const rawIter = args.iterations;
    const iterations = Number.isInteger(rawIter) ? Math.max(1, Math.min(500, rawIter)) : 10;

    const { WasmEngine, createMinimalAddWasm, isWasiAvailable } = getWasmModule();
    const StandbySandbox = getStandbySandboxClass();

    const engine = new WasmEngine({ useWorkerPool: false });
    const addWasm = createMinimalAddWasm();
    const wasmTimes = [];
    const wasmStart = performance.now();
    for (let i = 0; i < iterations; i++) {
      const t0 = performance.now();
      const res = engine.execute(addWasm, 'add', [i, i + 1]);
      if (res.output !== i + i + 1) {
        throw new Error('WASM benchmark verification mismatch');
      }
      wasmTimes.push(performance.now() - t0);
    }
    const wasmTotalMs = performance.now() - wasmStart;

    const sandbox = this.sea.sandbox || new StandbySandbox();
    const jsTimes = [];
    const jsStart = performance.now();
    for (let i = 0; i < iterations; i++) {
      const t0 = performance.now();
      const res = sandbox.executeIsolatedShard({
        shardId: `mcp-bench-${i}`,
        taskCode: 'return data.map(x => x * 2);',
        inputData: [i, i + 1]
      });
      if (!Array.isArray(res.output) || res.output[0] !== i * 2) {
        throw new Error('Sandbox benchmark verification mismatch');
      }
      jsTimes.push(performance.now() - t0);
    }
    const jsTotalMs = performance.now() - jsStart;

    const summarize = (times, totalMs) => {
      const sum = times.reduce((a, b) => a + b, 0);
      return {
        avgMs: Number((sum / times.length).toFixed(4)),
        minMs: Number(Math.min(...times).toFixed(4)),
        maxMs: Number(Math.max(...times).toFixed(4)),
        totalMs: Number(totalMs.toFixed(4)),
        opsPerSec: totalMs > 0 ? Number(((times.length / totalMs) * 1000).toFixed(2)) : null
      };
    };

    return {
      iterations,
      wasiAvailable: isWasiAvailable(),
      wasm: summarize(wasmTimes, wasmTotalMs),
      sandbox: summarize(jsTimes, jsTotalMs)
    };
  }

  /**
   * Handles an HTTP request for `POST /mcp` (JSON-RPC 2.0 over HTTP).
   * @param {import('node:http').IncomingMessage} req
   * @param {import('node:http').ServerResponse} res
   * @param {any} [parsedBody] Pre-parsed JSON payload (optional)
   * @param {object} [options] Optional `{ headers }` (e.g. CORS headers)
   * @returns {Promise<void>}
   */
  async handleHttpRequest(req, res, parsedBody = undefined, options = {}) {
    const extraHeaders = options && options.headers && typeof options.headers === 'object' ? options.headers : {};
    const sendJson = (statusCode, payload) => {
      if (res.writableEnded || res.headersSent) return;
      const buf = Buffer.from(JSON.stringify(payload), 'utf8');
      res.writeHead(statusCode, {
        'Content-Type': 'application/json; charset=utf-8',
        'Content-Length': buf.length,
        ...extraHeaders
      });
      res.end(buf);
    };

    if (req.method !== 'POST') {
      sendJson(405, makeJsonRpcError(null, JSON_RPC_ERRORS.INVALID_REQUEST, `Method Not Allowed: ${req.method}`));
      return;
    }

    let payload = parsedBody;
    if (payload === undefined) {
      try {
        payload = await this._readHttpJsonBody(req);
      } catch (err) {
        if (err && err.code === 'PAYLOAD_TOO_LARGE') {
          sendJson(413, makeJsonRpcError(null, JSON_RPC_ERRORS.INVALID_REQUEST, err.message));
          return;
        }
        sendJson(400, makeJsonRpcError(null, JSON_RPC_ERRORS.PARSE_ERROR, err.message || 'Parse error'));
        return;
      }
    }

    const rpcResponse = await this.handleMessage(payload);
    if (rpcResponse === null) {
      if (!res.writableEnded && !res.headersSent) {
        res.writeHead(202, {
          'Content-Length': '0',
          ...extraHeaders
        });
        res.end();
      }
      return;
    }

    sendJson(200, rpcResponse);
  }

  _readHttpJsonBody(req) {
    return new Promise((resolve, reject) => {
      let settled = false;
      let total = 0;
      const chunks = [];
      req.on('data', (chunk) => {
        if (settled) return;
        total += chunk.length;
        if (total > MAX_MCP_BODY_BYTES) {
          settled = true;
          const err = new RangeError('Payload Too Large: MCP request exceeds 10MB');
          err.code = 'PAYLOAD_TOO_LARGE';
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
          resolve(JSON.parse(raw));
        } catch (err) {
          reject(new SyntaxError(`Invalid JSON: ${err.message}`));
        }
      });
      req.on('error', (err) => {
        if (settled) return;
        settled = true;
        reject(err);
      });
    });
  }

  /**
   * Starts newline-delimited JSON-RPC 2.0 MCP server over stdio streams.
   * @param {object} [options]
   * @param {NodeJS.ReadableStream} [options.stdin]
   * @param {NodeJS.WritableStream} [options.stdout]
   */
  startStdio(options = {}) {
    if (this._stdioRunning) {
      return;
    }
    const input = (options && options.stdin) || this.stdin || process.stdin;
    const output = (options && options.stdout) || this.stdout || process.stdout;
    this._stdioRunning = true;

    let buffer = '';
    let chain = Promise.resolve();

    const writeLine = (obj) => {
      if (!obj || output.destroyed || output.writableEnded) return;
      output.write(`${JSON.stringify(obj)}\n`);
    };

    const processLine = async (line) => {
      const trimmed = line.trim();
      if (!trimmed) return;
      let parsed;
      try {
        parsed = JSON.parse(trimmed);
      } catch (err) {
        writeLine(makeJsonRpcError(null, JSON_RPC_ERRORS.PARSE_ERROR, `Parse error: ${err.message}`));
        return;
      }
      const reply = await this.handleMessage(parsed);
      if (reply !== null) {
        writeLine(reply);
      }
    };

    const onData = (chunk) => {
      buffer += typeof chunk === 'string' ? chunk : chunk.toString('utf8');
      if (buffer.length > MAX_MCP_BODY_BYTES) {
        buffer = '';
        writeLine(makeJsonRpcError(null, JSON_RPC_ERRORS.INVALID_REQUEST, 'Message exceeds 10MB limit'));
        return;
      }
      let nlIdx;
      while ((nlIdx = buffer.indexOf('\n')) !== -1) {
        const line = buffer.slice(0, nlIdx);
        buffer = buffer.slice(nlIdx + 1);
        chain = chain.then(() => processLine(line)).catch(() => {});
      }
    };

    const onEnd = () => {
      if (buffer.trim()) {
        const rem = buffer;
        buffer = '';
        chain = chain.then(() => processLine(rem)).catch(() => {});
      }
      chain.then(() => this.emit('stdioEnd'));
    };

    input.on('data', onData);
    input.on('end', onEnd);
    if (typeof input.resume === 'function') {
      input.resume();
    }

    this._stdioCleanup = async () => {
      input.removeListener('data', onData);
      input.removeListener('end', onEnd);
      await chain;
      this._stdioRunning = false;
      this._stdioCleanup = null;
    };
  }

  async stopStdio() {
    if (this._stdioCleanup) {
      await this._stdioCleanup();
    }
  }

  async close() {
    await this.stopStdio();
    if (this._ownsSea && this._sea && typeof this._sea.close === 'function') {
      await this._sea.close();
      this._sea = null;
    }
  }
}

module.exports = {
  OpenSideMcpServer,
  MCP_PROTOCOL_VERSION,
  MCP_TOOLS,
  JSON_RPC_ERRORS
};
