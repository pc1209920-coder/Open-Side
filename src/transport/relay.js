'use strict';

const crypto = require('node:crypto');
const EventEmitter = require('node:events');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const { Duplex } = require('node:stream');

const DEFAULT_HOST = '127.0.0.1';
const DEFAULT_PORT = 0;
const DEFAULT_RELAY_MAX_FRAME_SIZE = 1024 * 1024; // 1 MB
const DEFAULT_MAX_PRE_AUTH_BYTES = 32 * 1024; // 32 KB
const DEFAULT_TTL_MS = 5 * 60 * 1000; // 5 minutes
const MAX_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours
const DEFAULT_MAX_CONCURRENT_STREAMS = 16;
const MAX_CONCURRENT_STREAMS_LIMIT = 1024;
const DEFAULT_MAX_BYTES_PER_MIN = 16 * 1024 * 1024; // 16 MB/min
const DEFAULT_CONNECT_TIMEOUT_MS = 5000;
const SLIDING_WINDOW_MS = 60 * 1000;
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

const RELAY_FRAME_TYPES = Object.freeze({
  CTRL_REGISTER: 0x01,
  CTRL_REGISTER_ACK: 0x02,
  CTRL_DIAL: 0x03,
  CTRL_DIAL_ACK: 0x04,
  CTRL_OPEN: 0x05,
  DATA: 0x06,
  FIN: 0x07,
  RST: 0x08,
  CTRL_UNREGISTER: 0x09,
  CTRL_ERROR: 0x0a
});

class RelayError extends Error {
  constructor(message, code = 'ERR_RELAY') {
    super(message);
    this.name = 'RelayError';
    this.code = code;
  }
}

function isTcpRestrictedError(err) {
  return Boolean(err && (err.code === 'EACCES' || err.code === 'EPERM'));
}

function sha256Hex(input) {
  return crypto.createHash('sha256').update(input).digest('hex');
}

function canonicalJsonSimple(obj) {
  if (obj === null || typeof obj !== 'object') {
    return JSON.stringify(obj);
  }
  if (Array.isArray(obj)) {
    return '[' + obj.map((v) => canonicalJsonSimple(v)).join(',') + ']';
  }
  const keys = Object.keys(obj).filter((k) => obj[k] !== undefined).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalJsonSimple(obj[k])).join(',') + '}';
}

function parseEd25519PublicKey(keyInput) {
  if (!keyInput) {
    throw new TypeError('Missing Ed25519 public key');
  }
  if (typeof keyInput === 'object' && typeof keyInput.export === 'function' && keyInput.type === 'public') {
    if (keyInput.asymmetricKeyType !== 'ed25519') {
      throw new TypeError('Invalid key type: expected ed25519');
    }
    return keyInput;
  }
  if (typeof keyInput === 'string') {
    if (keyInput.startsWith('-----BEGIN')) {
      const obj = crypto.createPublicKey(keyInput);
      if (obj.asymmetricKeyType !== 'ed25519') throw new TypeError('Invalid key type: expected ed25519');
      return obj;
    }
    if (!/^[0-9a-fA-F]+$/.test(keyInput) || keyInput.length % 2 !== 0) {
      throw new TypeError('Invalid Ed25519 hex public key');
    }
    return parseEd25519PublicKey(Buffer.from(keyInput, 'hex'));
  }
  if (Buffer.isBuffer(keyInput)) {
    if (keyInput.length === 32) {
      return crypto.createPublicKey({
        key: Buffer.concat([ED25519_SPKI_PREFIX, keyInput]),
        format: 'der',
        type: 'spki'
      });
    }
    const obj = crypto.createPublicKey({ key: keyInput, format: 'der', type: 'spki' });
    if (obj.asymmetricKeyType !== 'ed25519') throw new TypeError('Invalid key type: expected ed25519');
    return obj;
  }
  throw new TypeError('Invalid Ed25519 public key format');
}

/**
 * Encodes a relay wire frame:
 * [4B bodyLen BE][1B type][4B streamId BE][payload]
 */
function encodeRelayFrame(type, streamId = 0, payload = Buffer.allocUnsafe(0)) {
  const payloadBuf = Buffer.isBuffer(payload)
    ? payload
    : (typeof payload === 'string'
      ? Buffer.from(payload, 'utf8')
      : (payload && typeof payload === 'object'
        ? Buffer.from(JSON.stringify(payload), 'utf8')
        : Buffer.allocUnsafe(0)));
  const bodyLen = 5 + payloadBuf.length;
  const frame = Buffer.allocUnsafe(4 + bodyLen);
  frame.writeUInt32BE(bodyLen, 0);
  frame[4] = type & 0xff;
  frame.writeUInt32BE(streamId >>> 0, 5);
  if (payloadBuf.length > 0) {
    payloadBuf.copy(frame, 9);
  }
  return frame;
}

function readExactFromBufferQueue(parser, n) {
  if (parser.chunks.length === 1 && parser.chunks[0].length === n) {
    const exact = parser.chunks.shift();
    parser.totalBytes -= n;
    return exact;
  }
  if (parser.chunks[0].length > n) {
    const head = parser.chunks[0];
    const slice = Buffer.from(head.subarray(0, n));
    const rem = head.subarray(n);
    parser.chunks[0] = (head.buffer.byteLength > 65536 && rem.length * 4 < head.buffer.byteLength)
      ? Buffer.from(rem)
      : rem;
    parser.totalBytes -= n;
    return slice;
  }
  if (parser.chunks[0].length === n) {
    const exact = parser.chunks.shift();
    parser.totalBytes -= n;
    return exact;
  }
  const out = Buffer.allocUnsafe(n);
  let offset = 0;
  while (offset < n) {
    const head = parser.chunks[0];
    const needed = n - offset;
    if (head.length <= needed) {
      head.copy(out, offset);
      offset += head.length;
      parser.chunks.shift();
    } else {
      head.copy(out, offset, 0, needed);
      const rem = head.subarray(needed);
      parser.chunks[0] = (head.buffer.byteLength > 65536 && rem.length * 4 < head.buffer.byteLength)
        ? Buffer.from(rem)
        : rem;
      offset += needed;
    }
  }
  parser.totalBytes -= n;
  return out;
}

function buildReceiptBody(receipt) {
  return {
    receiptId: receipt.receiptId,
    relayId: receipt.relayId,
    relayPublicKey: receipt.relayPublicKey,
    relayTokenHash: receipt.relayTokenHash,
    payerId: receipt.payerId || null,
    workerId: receipt.workerId || null,
    streamId: receipt.streamId !== undefined ? receipt.streamId : null,
    bytesFromRequester: receipt.bytesFromRequester,
    bytesFromWorker: receipt.bytesFromWorker,
    bytesRelayed: receipt.bytesRelayed,
    cost: receipt.cost,
    timestamp: receipt.timestamp
  };
}

/**
 * Verifies an Ed25519-signed relay settlement receipt produced by BlindedRelayServer.
 * @param {object} receipt
 * @param {string|Buffer|crypto.KeyObject} [publicKey]
 * @returns {boolean}
 */
function verifyRelayReceipt(receipt, publicKey = null) {
  if (!receipt || typeof receipt !== 'object') return false;
  if (typeof receipt.signature !== 'string' || !/^[0-9a-fA-F]{128}$/.test(receipt.signature)) {
    return false;
  }
  const signer = publicKey || receipt.relayPublicKey;
  if (!signer) return false;
  try {
    const pubObj = parseEd25519PublicKey(signer);
    const body = buildReceiptBody(receipt);
    const payloadBytes = Buffer.from(`open-side:v2:relay-receipt:${canonicalJsonSimple(body)}`, 'utf8');
    const sigBuf = Buffer.from(receipt.signature, 'hex');
    return crypto.verify(null, payloadBytes, pubObj, sigBuf);
  } catch {
    return false;
  }
}

/**
 * node:stream.Duplex tunnel spliced over a BlindedRelay connection.
 * Carries opaque bytes unmodified so P2PNode runs ECDH/HKDF/AES-GCM end-to-end.
 */
class RelayTunnelStream extends Duplex {
  constructor(options = {}) {
    super({ allowHalfOpen: true });
    this.streamId = options.streamId;
    this.relayMeta = options.relayMeta || {};
    this.remoteAddress = 'relay';
    this.remotePort = 0;
    this._socket = options.socket;
    this._onLocalClose = typeof options.onLocalClose === 'function' ? options.onLocalClose : null;
    this._localFinSent = false;
    this._remoteClosed = false;
    this._rstSent = false;
  }

  _read(_size) {
    // Push-driven from socket data events
  }

  _write(chunk, encoding, callback) {
    if (this.destroyed || !this._socket || this._socket.destroyed || !this._socket.writable) {
      callback(new RelayError('Relay tunnel socket is closed', 'ERR_RELAY_SOCKET_CLOSED'));
      return;
    }
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, encoding);
    const frame = encodeRelayFrame(RELAY_FRAME_TYPES.DATA, this.streamId, buf);
    try {
      this._socket.write(frame, (err) => {
        if (err) callback(err);
        else callback();
      });
    } catch (err) {
      callback(err);
    }
  }

  _final(callback) {
    if (this._localFinSent || this.destroyed || !this._socket || this._socket.destroyed || !this._socket.writable) {
      callback();
      return;
    }
    this._localFinSent = true;
    const frame = encodeRelayFrame(RELAY_FRAME_TYPES.FIN, this.streamId);
    try {
      this._socket.write(frame, () => callback());
    } catch {
      callback();
    }
  }

  _destroy(err, callback) {
    if (!this._rstSent && !this._localFinSent && !this._remoteClosed && this._socket && !this._socket.destroyed && this._socket.writable) {
      this._rstSent = true;
      const reason = err
        ? { code: err.code || 'ERR_RELAY_RESET', message: err.message || 'Stream destroyed' }
        : { code: 'ERR_RELAY_RESET', message: 'Stream closed' };
      try {
        this._socket.write(encodeRelayFrame(RELAY_FRAME_TYPES.RST, this.streamId, reason));
      } catch {
        // Ignore write errors during teardown
      }
    }
    if (this._onLocalClose) {
      try {
        this._onLocalClose(this.streamId, err);
      } catch {
        // Ignore cleanup hook errors
      }
    }
    callback(err);
  }
}

/**
 * Blinded Relay Server splicing worker and requester Duplex tunnels without inspecting inner traffic.
 * Enforces per-token TTL, max concurrent streams, max frame size, sliding-window byte quotas,
 * metered byte accounting, and optional signed relay settlement receipts.
 */
class BlindedRelayServer extends EventEmitter {
  constructor(options = {}) {
    super();
    this.host = options.host !== undefined ? options.host : DEFAULT_HOST;
    this._configuredPort = options.port !== undefined ? options.port : DEFAULT_PORT;
    this._configuredIpcPath = options.ipcPath !== undefined ? options.ipcPath : null;
    this.allowIpcFallback = options.allowIpcFallback !== undefined ? Boolean(options.allowIpcFallback) : true;

    this.maxFrameSize = Number.isSafeInteger(options.maxFrameSize) && options.maxFrameSize > 0
      ? options.maxFrameSize
      : DEFAULT_RELAY_MAX_FRAME_SIZE;
    this.maxPreAuthBytes = Number.isSafeInteger(options.maxPreAuthBytes) && options.maxPreAuthBytes > 0
      ? options.maxPreAuthBytes
      : DEFAULT_MAX_PRE_AUTH_BYTES;

    this.defaultTtlMs = Number.isFinite(options.defaultTtlMs) && options.defaultTtlMs > 0
      ? options.defaultTtlMs
      : DEFAULT_TTL_MS;
    this.maxTtlMs = Number.isFinite(options.maxTtlMs) && options.maxTtlMs > 0
      ? options.maxTtlMs
      : MAX_TTL_MS;
    this.defaultMaxConcurrentStreams = Number.isSafeInteger(options.defaultMaxConcurrentStreams) && options.defaultMaxConcurrentStreams > 0
      ? options.defaultMaxConcurrentStreams
      : DEFAULT_MAX_CONCURRENT_STREAMS;
    this.defaultMaxBytesPerMin = (options.defaultMaxBytesPerMin === Infinity || (typeof options.defaultMaxBytesPerMin === 'number' && Number.isFinite(options.defaultMaxBytesPerMin) && options.defaultMaxBytesPerMin > 0))
      ? options.defaultMaxBytesPerMin
      : DEFAULT_MAX_BYTES_PER_MIN;
    this.costPerByte = typeof options.costPerByte === 'number' && Number.isFinite(options.costPerByte) && options.costPerByte >= 0
      ? options.costPerByte
      : 0;

    this._now = typeof options.now === 'function' ? options.now : () => Date.now();
    this._net = options.net || net;
    this._os = options.os || os;

    if (options.identityPrivateKey && options.identityPublicKey) {
      this.identityPrivateKey = options.identityPrivateKey;
      this.identityPublicKey = parseEd25519PublicKey(options.identityPublicKey);
    } else {
      const kp = crypto.generateKeyPairSync('ed25519');
      this.identityPrivateKey = kp.privateKey;
      this.identityPublicKey = kp.publicKey;
    }
    this.identityPublicKeyHex = this.identityPublicKey.export({ type: 'spki', format: 'der' }).toString('hex');
    this.relayId = typeof options.relayId === 'string' && options.relayId
      ? options.relayId
      : sha256Hex(this.identityPublicKeyHex).slice(0, 40);

    this.server = null;
    this.address = null;
    this.port = null;
    this.ipcPath = null;
    this._closing = false;
    this._listeningPromise = null;
    this._closePromise = null;
    this._sockets = new Set();
    this._socketMeta = new WeakMap();
    this._registrations = new Map(); // relayToken -> registration record
    this._nextStreamId = 1;
    this._totalBytesRelayed = 0;
    this._totalFramesRelayed = 0;
  }

  _emitError(err, context = {}) {
    this.emit('wireError', err, context);
    if (this.listenerCount('error') > 0) {
      this.emit('error', err);
    }
  }

  _generateIpcPath() {
    const suffix = `relay-${this.relayId.slice(0, 12)}-${crypto.randomUUID()}`;
    if (process.platform === 'win32') {
      return `\\\\.\\pipe\\openside-${suffix}`;
    }
    return path.join(this._os.tmpdir(), `openside-${suffix}.sock`);
  }

  _bindServer(listenTarget, isIpc) {
    return new Promise((resolve, reject) => {
      const server = this._net.createServer((socket) => {
        this._onInboundSocket(socket);
      });

      let settled = false;
      const onError = (err) => {
        if (settled) return;
        settled = true;
        server.removeListener('listening', onListening);
        try { server.close(); } catch {}
        reject(err);
      };

      const onListening = () => {
        if (settled) return;
        settled = true;
        server.removeListener('error', onError);
        server.on('error', (srvErr) => this._emitError(srvErr, { server }));
        this.server = server;
        if (isIpc) {
          this.address = 'ipc';
          this.port = 0;
          this.ipcPath = listenTarget;
          resolve({ address: 'ipc', port: 0, ipcPath: listenTarget });
        } else {
          const addr = server.address();
          this.address = addr && typeof addr === 'object' ? addr.address : listenTarget.host;
          this.port = addr && typeof addr === 'object' ? addr.port : listenTarget.port;
          this.ipcPath = null;
          resolve({ address: this.address, port: this.port });
        }
      };

      server.once('error', onError);
      server.once('listening', onListening);

      try {
        if (isIpc) server.listen(listenTarget);
        else server.listen({ host: listenTarget.host, port: listenTarget.port });
      } catch (err) {
        onError(err);
      }
    });
  }

  /**
   * Starts listening for worker registrations and requester dials.
   * @param {object} [listenOptions]
   * @returns {Promise<{ address: string, port: number, ipcPath?: string }>}
   */
  async listen(listenOptions = {}) {
    if (this._closing) {
      throw new RelayError('Cannot listen: relay server is closing', 'ERR_RELAY_CLOSING');
    }
    if (this.server && this.server.listening) {
      return this.ipcPath
        ? { address: 'ipc', port: 0, ipcPath: this.ipcPath }
        : { address: this.address, port: this.port };
    }
    if (this._listeningPromise) {
      return this._listeningPromise;
    }

    const host = listenOptions.host !== undefined ? listenOptions.host : this.host;
    const port = listenOptions.port !== undefined ? listenOptions.port : this._configuredPort;
    const ipcPath = listenOptions.ipcPath !== undefined ? listenOptions.ipcPath : this._configuredIpcPath;
    const allowIpcFallback = listenOptions.allowIpcFallback !== undefined
      ? Boolean(listenOptions.allowIpcFallback)
      : this.allowIpcFallback;

    this._listeningPromise = (async () => {
      try {
        if (ipcPath) {
          return await this._bindServer(ipcPath, true);
        }
        try {
          return await this._bindServer({ host, port }, false);
        } catch (err) {
          const canFallback = allowIpcFallback && (err.code === 'EACCES' || err.code === 'EPERM' || (port === 0 && err.code === 'EADDRINUSE'));
          if (!canFallback) throw err;
          return await this._bindServer(this._generateIpcPath(), true);
        }
      } finally {
        this._listeningPromise = null;
      }
    })();

    return this._listeningPromise;
  }

  _onInboundSocket(socket) {
    if (this._closing) {
      socket.destroy();
      return;
    }
    this._sockets.add(socket);
    const meta = {
      socket,
      role: null, // 'worker' | 'requester'
      relayToken: null,
      streamId: null,
      closed: false,
      parser: {
        chunks: [],
        totalBytes: 0,
        expectedLength: null
      }
    };
    this._socketMeta.set(socket, meta);

    socket.on('data', (chunk) => this._onSocketData(socket, meta, chunk));
    socket.on('error', (err) => this._emitError(err, { socket, role: meta.role }));
    socket.on('close', () => this._onSocketClose(socket, meta));
  }

  _getMaxAllowedBodyLength(meta) {
    if (!meta.role) {
      return this.maxPreAuthBytes;
    }
    const reg = meta.relayToken ? this._registrations.get(meta.relayToken) : null;
    const tokenMax = reg ? reg.maxFrameSize : this.maxFrameSize;
    return 5 + Math.min(this.maxFrameSize, tokenMax);
  }

  _onSocketData(socket, meta, chunk) {
    if (meta.closed || socket.destroyed) return;
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    if (buf.length === 0) return;

    const parser = meta.parser;
    parser.chunks.push(buf);
    parser.totalBytes += buf.length;

    if (!meta.role && parser.totalBytes > this.maxPreAuthBytes) {
      parser.chunks.length = 0;
      parser.totalBytes = 0;
      this._failSocket(socket, meta, new RelayError('Pre-auth buffer exceeded maxPreAuthBytes', 'ERR_RELAY_PREAUTH_LIMIT'));
      return;
    }

    while (!meta.closed && !socket.destroyed) {
      if (parser.expectedLength === null) {
        if (parser.totalBytes < 4) break;
        const hdr = readExactFromBufferQueue(parser, 4);
        const bodyLen = hdr.readUInt32BE(0);
        const maxBody = this._getMaxAllowedBodyLength(meta);
        if (bodyLen < 5) {
          parser.chunks.length = 0;
          parser.totalBytes = 0;
          this._failSocket(socket, meta, new RelayError('Malformed relay frame header', 'ERR_RELAY_BAD_FRAME'));
          return;
        }
        if (bodyLen > maxBody) {
          parser.chunks.length = 0;
          parser.totalBytes = 0;
          this._failSocket(
            socket,
            meta,
            new RelayError(`Relay frame size (${bodyLen - 5} bytes) exceeds maxFrameSize (${maxBody - 5} bytes)`, 'ERR_RELAY_FRAME_TOO_LARGE')
          );
          return;
        }
        parser.expectedLength = bodyLen;
      }

      if (parser.totalBytes < parser.expectedLength) break;
      const body = readExactFromBufferQueue(parser, parser.expectedLength);
      parser.expectedLength = null;

      const frameType = body[0];
      const streamId = body.readUInt32BE(1);
      const payload = body.subarray(5);
      this._handleFrame(socket, meta, frameType, streamId, payload);
    }
  }

  _failSocket(socket, meta, err) {
    this._emitError(err, { socket, role: meta.role });
    if (socket && !socket.destroyed) {
      if (socket.writable && !meta.role) {
        try {
          socket.write(encodeRelayFrame(RELAY_FRAME_TYPES.CTRL_ERROR, 0, { code: err.code || 'ERR_RELAY', error: err.message }));
        } catch {}
      }
      socket.destroy();
    }
  }

  _handleFrame(socket, meta, frameType, streamId, payload) {
    if (!meta.role) {
      if (frameType === RELAY_FRAME_TYPES.CTRL_REGISTER) {
        this._handleRegister(socket, meta, payload);
        return;
      }
      if (frameType === RELAY_FRAME_TYPES.CTRL_DIAL) {
        this._handleDial(socket, meta, payload);
        return;
      }
      this._failSocket(socket, meta, new RelayError('Unauthenticated relay frame rejected', 'ERR_RELAY_UNAUTHENTICATED'));
      return;
    }

    if (frameType === RELAY_FRAME_TYPES.CTRL_UNREGISTER && meta.role === 'worker') {
      if (meta.relayToken) {
        this.unregisterWorker(meta.relayToken);
      }
      return;
    }

    if (frameType === RELAY_FRAME_TYPES.DATA) {
      this._handleDataFrame(meta, streamId, payload);
      return;
    }

    if (frameType === RELAY_FRAME_TYPES.FIN) {
      this._handleFinFrame(meta, streamId);
      return;
    }

    if (frameType === RELAY_FRAME_TYPES.RST) {
      this._handleRstFrame(meta, streamId, payload);
    }
  }

  _parseJsonPayload(payload) {
    try {
      const parsed = JSON.parse(payload.toString('utf8'));
      return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : null;
    } catch {
      return null;
    }
  }

  _handleRegister(socket, meta, payload) {
    const req = this._parseJsonPayload(payload);
    if (!req || typeof req.relayToken !== 'string' || !req.relayToken.trim()) {
      this._sendAckAndDestroy(socket, RELAY_FRAME_TYPES.CTRL_REGISTER_ACK, {
        ok: false,
        code: 'ERR_INVALID_RELAY_TOKEN',
        error: 'relayToken must be a non-empty string'
      });
      return;
    }

    const relayToken = req.relayToken;
    const ttlMs = req.ttlMs !== undefined ? req.ttlMs : this.defaultTtlMs;
    const maxConcurrentStreams = req.maxConcurrentStreams !== undefined
      ? req.maxConcurrentStreams
      : this.defaultMaxConcurrentStreams;
    const maxFrameSize = req.maxFrameSize !== undefined ? req.maxFrameSize : this.maxFrameSize;
    const maxBytesPerMin = req.maxBytesPerMin !== undefined ? req.maxBytesPerMin : this.defaultMaxBytesPerMin;

    if (typeof ttlMs !== 'number' || !Number.isFinite(ttlMs) || ttlMs <= 0 || ttlMs > this.maxTtlMs) {
      this._sendAckAndDestroy(socket, RELAY_FRAME_TYPES.CTRL_REGISTER_ACK, {
        ok: false,
        code: 'ERR_INVALID_RELAY_POLICY',
        error: `Invalid ttlMs: must be in (0, ${this.maxTtlMs}]`
      });
      return;
    }
    if (!Number.isSafeInteger(maxConcurrentStreams) || maxConcurrentStreams <= 0 || maxConcurrentStreams > MAX_CONCURRENT_STREAMS_LIMIT) {
      this._sendAckAndDestroy(socket, RELAY_FRAME_TYPES.CTRL_REGISTER_ACK, {
        ok: false,
        code: 'ERR_INVALID_RELAY_POLICY',
        error: 'Invalid maxConcurrentStreams'
      });
      return;
    }
    if (!Number.isSafeInteger(maxFrameSize) || maxFrameSize <= 0 || maxFrameSize > this.maxFrameSize) {
      this._sendAckAndDestroy(socket, RELAY_FRAME_TYPES.CTRL_REGISTER_ACK, {
        ok: false,
        code: 'ERR_INVALID_RELAY_POLICY',
        error: `Invalid maxFrameSize: must be in (0, ${this.maxFrameSize}]`
      });
      return;
    }
    if (maxBytesPerMin !== Infinity && (typeof maxBytesPerMin !== 'number' || !Number.isFinite(maxBytesPerMin) || maxBytesPerMin <= 0)) {
      this._sendAckAndDestroy(socket, RELAY_FRAME_TYPES.CTRL_REGISTER_ACK, {
        ok: false,
        code: 'ERR_INVALID_RELAY_POLICY',
        error: 'Invalid maxBytesPerMin: must be positive or Infinity'
      });
      return;
    }

    const now = this._now();
    const existing = this._registrations.get(relayToken);
    if (existing && now <= existing.expiresAt && existing.workerSocket !== socket && !existing.workerSocket.destroyed) {
      this._sendAckAndDestroy(socket, RELAY_FRAME_TYPES.CTRL_REGISTER_ACK, {
        ok: false,
        code: 'ERR_RELAY_TOKEN_EXISTS',
        error: 'Relay token already active'
      });
      return;
    }
    if (existing) {
      this._cleanupRegistration(relayToken, 'ERR_RELAY_REPLACED', 'Relay token replaced');
    }

    const reg = {
      relayToken,
      relayTokenHash: sha256Hex(relayToken),
      workerId: typeof req.workerId === 'string' && req.workerId ? req.workerId : null,
      workerSocket: socket,
      createdAt: now,
      expiresAt: now + ttlMs,
      ttlMs,
      maxConcurrentStreams,
      maxFrameSize,
      maxBytesPerMin,
      activeStreams: new Map(), // streamId -> { streamId, requesterSocket, requesterId, bytesFromRequester, bytesFromWorker, startedAt }
      totalStreamsOpened: 0,
      bytesFromRequester: 0,
      bytesFromWorker: 0,
      framesRelayed: 0,
      windowEntries: [], // [{ ts, bytes }]
      windowHead: 0,
      windowBytes: 0,
      lastActivityAt: now
    };

    this._registrations.set(relayToken, reg);
    meta.role = 'worker';
    meta.relayToken = relayToken;

    const ack = {
      ok: true,
      relayToken,
      relayId: this.relayId,
      relayPublicKey: this.identityPublicKeyHex,
      expiresAt: reg.expiresAt,
      maxConcurrentStreams,
      maxFrameSize,
      maxBytesPerMin
    };
    socket.write(encodeRelayFrame(RELAY_FRAME_TYPES.CTRL_REGISTER_ACK, 0, ack));
    this.emit('workerRegistered', {
      relayTokenHash: reg.relayTokenHash,
      workerId: reg.workerId,
      expiresAt: reg.expiresAt,
      maxConcurrentStreams,
      maxFrameSize,
      maxBytesPerMin
    });
  }

  _handleDial(socket, meta, payload) {
    const req = this._parseJsonPayload(payload);
    if (!req || typeof req.relayToken !== 'string' || !req.relayToken) {
      this._sendAckAndDestroy(socket, RELAY_FRAME_TYPES.CTRL_DIAL_ACK, {
        ok: false,
        code: 'ERR_INVALID_RELAY_TOKEN',
        error: 'Missing relayToken'
      });
      return;
    }

    const reg = this._registrations.get(req.relayToken);
    if (!reg || !reg.workerSocket || reg.workerSocket.destroyed) {
      this._sendAckAndDestroy(socket, RELAY_FRAME_TYPES.CTRL_DIAL_ACK, {
        ok: false,
        code: 'ERR_INVALID_RELAY_TOKEN',
        error: 'Unknown or offline relayToken'
      });
      return;
    }

    const now = this._now();
    if (now > reg.expiresAt) {
      this._cleanupRegistration(req.relayToken, 'ERR_RELAY_TOKEN_EXPIRED', 'Relay token TTL expired');
      this._sendAckAndDestroy(socket, RELAY_FRAME_TYPES.CTRL_DIAL_ACK, {
        ok: false,
        code: 'ERR_RELAY_TOKEN_EXPIRED',
        error: 'Relay token expired'
      });
      return;
    }

    if (reg.activeStreams.size >= reg.maxConcurrentStreams) {
      this._sendAckAndDestroy(socket, RELAY_FRAME_TYPES.CTRL_DIAL_ACK, {
        ok: false,
        code: 'ERR_RELAY_MAX_STREAMS',
        error: `Max concurrent streams (${reg.maxConcurrentStreams}) exceeded`
      });
      return;
    }

    const streamId = this._nextStreamId++;
    if (this._nextStreamId > 0x7fffffff) this._nextStreamId = 1;

    const requesterId = typeof req.requesterId === 'string' && req.requesterId ? req.requesterId : null;
    const streamRecord = {
      streamId,
      requesterSocket: socket,
      requesterId,
      bytesFromRequester: 0,
      bytesFromWorker: 0,
      startedAt: now
    };
    reg.activeStreams.set(streamId, streamRecord);
    reg.totalStreamsOpened += 1;
    reg.lastActivityAt = now;

    meta.role = 'requester';
    meta.relayToken = req.relayToken;
    meta.streamId = streamId;

    // Notify worker to open its corresponding local Duplex tunnel
    reg.workerSocket.write(encodeRelayFrame(RELAY_FRAME_TYPES.CTRL_OPEN, streamId, {
      streamId,
      relayToken: req.relayToken,
      requesterId
    }));

    // Acknowledge requester
    socket.write(encodeRelayFrame(RELAY_FRAME_TYPES.CTRL_DIAL_ACK, streamId, {
      ok: true,
      streamId,
      relayId: this.relayId,
      relayPublicKey: this.identityPublicKeyHex,
      maxFrameSize: reg.maxFrameSize
    }));

    this.emit('tunnelOpened', {
      relayTokenHash: reg.relayTokenHash,
      streamId,
      requesterId,
      workerId: reg.workerId
    });
  }

  _sendAckAndDestroy(socket, frameType, payload) {
    if (!socket || socket.destroyed) return;
    try {
      socket.end(encodeRelayFrame(frameType, 0, payload));
    } catch {
      try { socket.destroy(); } catch {}
    }
  }

  _pruneWindow(reg, now) {
    const cutoff = now - SLIDING_WINDOW_MS;
    while (reg.windowHead < reg.windowEntries.length) {
      const entry = reg.windowEntries[reg.windowHead];
      if (entry.ts >= cutoff) break;
      reg.windowBytes -= entry.bytes;
      reg.windowHead += 1;
    }
    if (reg.windowHead > 256 && reg.windowHead * 2 >= reg.windowEntries.length) {
      reg.windowEntries = reg.windowEntries.slice(reg.windowHead);
      reg.windowHead = 0;
    }
    if (reg.windowBytes < 0) reg.windowBytes = 0;
  }

  _consumeQuota(reg, bytes, now) {
    if (reg.maxBytesPerMin === Infinity) {
      return { allowed: true, windowBytes: 0 };
    }
    this._pruneWindow(reg, now);
    if (reg.windowBytes + bytes > reg.maxBytesPerMin) {
      return { allowed: false, windowBytes: reg.windowBytes };
    }
    reg.windowEntries.push({ ts: now, bytes });
    reg.windowBytes += bytes;
    return { allowed: true, windowBytes: reg.windowBytes };
  }

  _handleDataFrame(meta, streamId, payload) {
    const reg = meta.relayToken ? this._registrations.get(meta.relayToken) : null;
    if (!reg) return;

    const now = this._now();
    if (now > reg.expiresAt) {
      this._cleanupRegistration(meta.relayToken, 'ERR_RELAY_TOKEN_EXPIRED', 'Relay token expired');
      return;
    }

    const targetStreamId = meta.role === 'requester' ? meta.streamId : streamId;
    const stream = reg.activeStreams.get(targetStreamId);
    if (!stream) return;

    if (payload.length > reg.maxFrameSize) {
      this._resetStream(reg, targetStreamId, 'ERR_RELAY_FRAME_TOO_LARGE', 'Frame exceeds token maxFrameSize');
      return;
    }

    const quota = this._consumeQuota(reg, payload.length, now);
    if (!quota.allowed) {
      this.emit('quotaExceeded', {
        relayTokenHash: reg.relayTokenHash,
        streamId: targetStreamId,
        bytes: payload.length,
        windowBytes: quota.windowBytes,
        maxBytesPerMin: reg.maxBytesPerMin
      });
      this._resetStream(
        reg,
        targetStreamId,
        'ERR_RELAY_QUOTA_EXCEEDED',
        `Sliding-window maxBytesPerMin (${reg.maxBytesPerMin}) exceeded`
      );
      return;
    }

    // Blinded forward: relay NEVER parses, inspects, or decrypts `payload`
    reg.framesRelayed += 1;
    reg.lastActivityAt = now;
    this._totalFramesRelayed += 1;
    this._totalBytesRelayed += payload.length;

    if (meta.role === 'requester') {
      stream.bytesFromRequester += payload.length;
      reg.bytesFromRequester += payload.length;
      if (reg.workerSocket && !reg.workerSocket.destroyed && reg.workerSocket.writable) {
        reg.workerSocket.write(encodeRelayFrame(RELAY_FRAME_TYPES.DATA, targetStreamId, payload));
      }
    } else {
      stream.bytesFromWorker += payload.length;
      reg.bytesFromWorker += payload.length;
      if (stream.requesterSocket && !stream.requesterSocket.destroyed && stream.requesterSocket.writable) {
        stream.requesterSocket.write(encodeRelayFrame(RELAY_FRAME_TYPES.DATA, targetStreamId, payload));
      }
    }
  }

  _handleFinFrame(meta, streamId) {
    const reg = meta.relayToken ? this._registrations.get(meta.relayToken) : null;
    if (!reg) return;
    const targetStreamId = meta.role === 'requester' ? meta.streamId : streamId;
    const stream = reg.activeStreams.get(targetStreamId);
    if (!stream) return;

    if (meta.role === 'requester') {
      if (reg.workerSocket && !reg.workerSocket.destroyed && reg.workerSocket.writable) {
        reg.workerSocket.write(encodeRelayFrame(RELAY_FRAME_TYPES.FIN, targetStreamId));
      }
    } else {
      if (stream.requesterSocket && !stream.requesterSocket.destroyed && stream.requesterSocket.writable) {
        stream.requesterSocket.write(encodeRelayFrame(RELAY_FRAME_TYPES.FIN, targetStreamId));
      }
    }
  }

  _handleRstFrame(meta, streamId, payload) {
    const reg = meta.relayToken ? this._registrations.get(meta.relayToken) : null;
    if (!reg) return;
    const targetStreamId = meta.role === 'requester' ? meta.streamId : streamId;
    const info = this._parseJsonPayload(payload) || {};
    this._resetStream(reg, targetStreamId, info.code || 'ERR_RELAY_RESET', info.message || 'Peer reset stream', meta.role);
  }

  _resetStream(reg, streamId, code, message, originRole = null) {
    const stream = reg.activeStreams.get(streamId);
    if (!stream) return;
    reg.activeStreams.delete(streamId);

    const rstFrame = encodeRelayFrame(RELAY_FRAME_TYPES.RST, streamId, { code, message });
    if (originRole !== 'worker' && reg.workerSocket && !reg.workerSocket.destroyed && reg.workerSocket.writable) {
      try { reg.workerSocket.write(rstFrame); } catch {}
    }
    if (originRole !== 'requester' && stream.requesterSocket && !stream.requesterSocket.destroyed && stream.requesterSocket.writable) {
      try {
        stream.requesterSocket.end(rstFrame);
      } catch {
        try { stream.requesterSocket.destroy(); } catch {}
      }
    }
    this.emit('tunnelClosed', {
      relayTokenHash: reg.relayTokenHash,
      streamId,
      bytesFromRequester: stream.bytesFromRequester,
      bytesFromWorker: stream.bytesFromWorker,
      bytesRelayed: stream.bytesFromRequester + stream.bytesFromWorker,
      code
    });
  }

  _cleanupRegistration(relayToken, code = 'ERR_RELAY_UNREGISTERED', message = 'Worker unregistered') {
    const reg = this._registrations.get(relayToken);
    if (!reg) return false;
    this._registrations.delete(relayToken);
    for (const streamId of Array.from(reg.activeStreams.keys())) {
      this._resetStream(reg, streamId, code, message, null);
    }
    this.emit('workerUnregistered', {
      relayTokenHash: reg.relayTokenHash,
      workerId: reg.workerId,
      totalBytes: reg.bytesFromRequester + reg.bytesFromWorker
    });
    return true;
  }

  unregisterWorker(relayToken) {
    return this._cleanupRegistration(relayToken, 'ERR_RELAY_UNREGISTERED', 'Worker unregistered');
  }

  _onSocketClose(socket, meta) {
    if (meta.closed) return;
    meta.closed = true;
    meta.parser.chunks.length = 0;
    this._sockets.delete(socket);

    if (meta.role === 'worker' && meta.relayToken) {
      const reg = this._registrations.get(meta.relayToken);
      if (reg && reg.workerSocket === socket) {
        this._cleanupRegistration(meta.relayToken, 'ERR_RELAY_WORKER_DISCONNECTED', 'Worker disconnected');
      }
    } else if (meta.role === 'requester' && meta.relayToken && meta.streamId !== null) {
      const reg = this._registrations.get(meta.relayToken);
      if (reg && reg.activeStreams.has(meta.streamId)) {
        this._resetStream(reg, meta.streamId, 'ERR_RELAY_PEER_CLOSED', 'Requester closed connection', 'requester');
      }
    }
  }

  /**
   * Returns metered byte accounting & policy status for a registered relayToken.
   * @param {string} relayToken
   * @returns {object|null}
   */
  getUsage(relayToken) {
    const reg = this._registrations.get(relayToken);
    if (!reg) return null;
    const now = this._now();
    this._pruneWindow(reg, now);
    return {
      relayTokenHash: reg.relayTokenHash,
      workerId: reg.workerId,
      activeStreams: reg.activeStreams.size,
      totalStreamsOpened: reg.totalStreamsOpened,
      bytesFromRequester: reg.bytesFromRequester,
      bytesFromWorker: reg.bytesFromWorker,
      totalBytes: reg.bytesFromRequester + reg.bytesFromWorker,
      framesRelayed: reg.framesRelayed,
      windowBytes: reg.windowBytes,
      maxBytesPerMin: reg.maxBytesPerMin,
      maxConcurrentStreams: reg.maxConcurrentStreams,
      maxFrameSize: reg.maxFrameSize,
      expiresAt: reg.expiresAt,
      expired: now > reg.expiresAt
    };
  }

  /**
   * Returns aggregate relay server metrics.
   */
  getStats() {
    let activeStreams = 0;
    for (const reg of this._registrations.values()) {
      activeStreams += reg.activeStreams.size;
    }
    return {
      relayId: this.relayId,
      relayPublicKey: this.identityPublicKeyHex,
      activeTokens: this._registrations.size,
      activeStreams,
      totalBytesRelayed: this._totalBytesRelayed,
      totalFramesRelayed: this._totalFramesRelayed
    };
  }

  /**
   * Creates an Ed25519-signed relay settlement receipt for metered byte accounting
   * compatible with ProofOfComputeLedger.transfer(..., { type: 'RELAY_SETTLEMENT', receipt }).
   * @param {object} params
   * @returns {object}
   */
  createSettlementReceipt(params = {}) {
    if (!params || typeof params !== 'object' || typeof params.relayToken !== 'string' || !params.relayToken) {
      throw new TypeError('relayToken is required to create settlement receipt');
    }
    const reg = this._registrations.get(params.relayToken);
    if (!reg) {
      throw new RelayError('Unknown relayToken for settlement receipt', 'ERR_INVALID_RELAY_TOKEN');
    }
    const stream = params.streamId !== undefined ? reg.activeStreams.get(params.streamId) : null;
    const bytesFromRequester = stream ? stream.bytesFromRequester : reg.bytesFromRequester;
    const bytesFromWorker = stream ? stream.bytesFromWorker : reg.bytesFromWorker;
    const bytesRelayed = bytesFromRequester + bytesFromWorker;
    const costPerByte = typeof params.costPerByte === 'number' && Number.isFinite(params.costPerByte) && params.costPerByte >= 0
      ? params.costPerByte
      : this.costPerByte;
    const cost = params.cost !== undefined
      ? params.cost
      : Number((bytesRelayed * costPerByte).toFixed(6));

    const receipt = {
      receiptId: params.receiptId || `rcpt:${crypto.randomUUID()}`,
      relayId: this.relayId,
      relayPublicKey: this.identityPublicKeyHex,
      relayTokenHash: reg.relayTokenHash,
      payerId: params.payerId || (stream && stream.requesterId) || null,
      workerId: params.workerId || reg.workerId || null,
      streamId: params.streamId !== undefined ? params.streamId : null,
      bytesFromRequester,
      bytesFromWorker,
      bytesRelayed,
      cost,
      timestamp: this._now()
    };

    const payloadBytes = Buffer.from(`open-side:v2:relay-receipt:${canonicalJsonSimple(buildReceiptBody(receipt))}`, 'utf8');
    receipt.signature = crypto.sign(null, payloadBytes, this.identityPrivateKey).toString('hex');
    this.emit('receipt', receipt);
    return receipt;
  }

  close() {
    if (this._closePromise) return this._closePromise;
    this._closing = true;
    this._closePromise = (async () => {
      if (this._listeningPromise) {
        try { await this._listeningPromise; } catch {}
      }
      for (const token of Array.from(this._registrations.keys())) {
        this._cleanupRegistration(token, 'ERR_RELAY_CLOSING', 'Relay server shutting down');
      }
      const sockPromises = [];
      for (const sock of Array.from(this._sockets)) {
        if (!sock.destroyed) {
          sockPromises.push(new Promise((resolve) => {
            sock.once('close', resolve);
            sock.destroy();
          }));
        }
      }
      const srvPromise = new Promise((resolve) => {
        if (!this.server) return resolve();
        this.server.close(() => resolve());
        if (typeof this.server.closeAllConnections === 'function') {
          this.server.closeAllConnections();
        }
      });
      await Promise.all([srvPromise, ...sockPromises]);
      this._sockets.clear();
      this.address = null;
      this.port = null;
      this.ipcPath = null;
    })();
    return this._closePromise;
  }
}

/**
 * Blinded Relay Client for workers (registering relayTokens & accepting tunnels)
 * and requesters (dialing a relayToken to obtain a Duplex tunnel).
 */
class BlindedRelayClient extends EventEmitter {
  constructor(options = {}) {
    super();
    this.host = options.host !== undefined ? options.host : DEFAULT_HOST;
    this.port = options.port !== undefined ? options.port : null;
    this.ipcPath = options.ipcPath !== undefined ? options.ipcPath : null;
    this.connectTimeoutMs = Number.isFinite(options.connectTimeoutMs) && options.connectTimeoutMs > 0
      ? options.connectTimeoutMs
      : DEFAULT_CONNECT_TIMEOUT_MS;
    this.maxFrameSize = Number.isSafeInteger(options.maxFrameSize) && options.maxFrameSize > 0
      ? options.maxFrameSize
      : 16 * 1024 * 1024;
    this.workerId = options.workerId || (options.crypto && options.crypto.nodeId) || null;
    this.requesterId = options.requesterId || (options.crypto && options.crypto.nodeId) || null;
    this._net = options.net || net;

    this._workerSocket = null;
    this._workerStreams = new Map();
    this._dialSockets = new Set();
    this._dialStreams = new Set();
    this._registeredToken = null;
    this._closing = false;
  }

  _connectRaw(endpoint = {}) {
    const ipcPath = endpoint.ipcPath !== undefined ? endpoint.ipcPath : this.ipcPath;
    const host = endpoint.host !== undefined ? endpoint.host : (endpoint.address && endpoint.address !== 'ipc' ? endpoint.address : this.host);
    const port = endpoint.port !== undefined ? endpoint.port : this.port;
    const timeoutMs = endpoint.connectTimeoutMs !== undefined ? endpoint.connectTimeoutMs : this.connectTimeoutMs;

    if (!ipcPath && (!Number.isSafeInteger(port) || port <= 0 || port > 65535)) {
      return Promise.reject(new RangeError('Valid relay endpoint (host/port or ipcPath) is required'));
    }

    const connectOpts = ipcPath ? { path: ipcPath } : { host, port };
    return new Promise((resolve, reject) => {
      let settled = false;
      const sock = this._net.createConnection(connectOpts);
      let timer = null;

      const cleanup = () => {
        if (timer) {
          clearTimeout(timer);
          timer = null;
        }
        sock.removeListener('connect', onConnect);
        sock.removeListener('error', onError);
      };
      const onError = (err) => {
        if (settled) return;
        settled = true;
        cleanup();
        try { sock.destroy(); } catch {}
        reject(err);
      };
      const onConnect = () => {
        if (settled) return;
        settled = true;
        cleanup();
        resolve(sock);
      };
      if (timeoutMs > 0) {
        timer = setTimeout(() => {
          if (settled) return;
          settled = true;
          cleanup();
          try { sock.destroy(); } catch {}
          reject(Object.assign(new Error(`Relay connection timed out after ${timeoutMs}ms`), { code: 'ETIMEDOUT' }));
        }, timeoutMs);
        if (typeof timer.unref === 'function') timer.unref();
      }
      sock.once('error', onError);
      sock.once('connect', onConnect);
    });
  }

  _attachFrameReader(socket, onFrame, onCloseOrError) {
    const parser = { chunks: [], totalBytes: 0, expectedLength: null };
    socket.on('data', (chunk) => {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      if (buf.length === 0) return;
      parser.chunks.push(buf);
      parser.totalBytes += buf.length;
      while (!socket.destroyed) {
        if (parser.expectedLength === null) {
          if (parser.totalBytes < 4) break;
          const hdr = readExactFromBufferQueue(parser, 4);
          const bodyLen = hdr.readUInt32BE(0);
          if (bodyLen < 5 || bodyLen > this.maxFrameSize + 5) {
            parser.chunks.length = 0;
            parser.totalBytes = 0;
            const err = new RelayError('Invalid or oversized relay frame', 'ERR_RELAY_FRAME_TOO_LARGE');
            socket.destroy(err);
            return;
          }
          parser.expectedLength = bodyLen;
        }
        if (parser.totalBytes < parser.expectedLength) break;
        const body = readExactFromBufferQueue(parser, parser.expectedLength);
        parser.expectedLength = null;
        onFrame(body[0], body.readUInt32BE(1), body.subarray(5));
      }
    });
    if (onCloseOrError) {
      socket.on('error', (err) => onCloseOrError(err));
      socket.on('close', () => onCloseOrError(null));
    }
  }

  /**
   * Registers a worker relayToken with the BlindedRelayServer and listens for incoming tunnels.
   * Emits `'tunnel'` (and `'connection'`) with `(duplex, meta)` for each requester connection.
   * @param {object} [options]
   * @returns {Promise<object>}
   */
  async registerWorker(options = {}) {
    if (this._closing) {
      throw new RelayError('Cannot register worker: client is closing', 'ERR_RELAY_CLOSING');
    }
    const relayToken = (typeof options.relayToken === 'string' && options.relayToken)
      ? options.relayToken
      : crypto.randomBytes(24).toString('hex');

    const sock = await this._connectRaw(options);
    this._workerSocket = sock;
    this._registeredToken = relayToken;

    return new Promise((resolve, reject) => {
      let ackSettled = false;
      const timer = setTimeout(() => {
        if (!ackSettled) {
          ackSettled = true;
          try { sock.destroy(); } catch {}
          reject(new RelayError('Relay registration timed out', 'ERR_RELAY_TIMEOUT'));
        }
      }, options.connectTimeoutMs || this.connectTimeoutMs);
      if (typeof timer.unref === 'function') timer.unref();

      const cleanupPendingAck = () => {
        clearTimeout(timer);
      };

      this._attachFrameReader(
        sock,
        (frameType, streamId, payload) => {
          if (!ackSettled && frameType === RELAY_FRAME_TYPES.CTRL_REGISTER_ACK) {
            ackSettled = true;
            cleanupPendingAck();
            let ack;
            try { ack = JSON.parse(payload.toString('utf8')); } catch { ack = null; }
            if (!ack || !ack.ok) {
              const err = new RelayError((ack && ack.error) || 'Relay registration rejected', (ack && ack.code) || 'ERR_RELAY_REGISTER_FAILED');
              try { sock.destroy(); } catch {}
              reject(err);
              return;
            }
            resolve({
              relayToken: ack.relayToken,
              relayId: ack.relayId,
              relayPublicKey: ack.relayPublicKey,
              expiresAt: ack.expiresAt,
              maxConcurrentStreams: ack.maxConcurrentStreams,
              maxFrameSize: ack.maxFrameSize,
              maxBytesPerMin: ack.maxBytesPerMin
            });
            return;
          }

          if (frameType === RELAY_FRAME_TYPES.CTRL_OPEN) {
            let meta = {};
            try { meta = JSON.parse(payload.toString('utf8')); } catch {}
            const tunnel = new RelayTunnelStream({
              streamId,
              socket: sock,
              relayMeta: {
                streamId,
                relayToken: meta.relayToken || relayToken,
                requesterId: meta.requesterId || null
              },
              onLocalClose: (sid) => {
                this._workerStreams.delete(sid);
              }
            });
            this._workerStreams.set(streamId, tunnel);
            this.emit('tunnel', tunnel, tunnel.relayMeta);
            this.emit('connection', tunnel, tunnel.relayMeta);
            return;
          }

          if (frameType === RELAY_FRAME_TYPES.DATA) {
            const tunnel = this._workerStreams.get(streamId);
            if (tunnel && !tunnel.destroyed) {
              tunnel.push(payload);
            }
            return;
          }

          if (frameType === RELAY_FRAME_TYPES.FIN) {
            const tunnel = this._workerStreams.get(streamId);
            if (tunnel && !tunnel._remoteClosed) {
              tunnel._remoteClosed = true;
              tunnel.push(null);
            }
            return;
          }

          if (frameType === RELAY_FRAME_TYPES.RST) {
            const tunnel = this._workerStreams.get(streamId);
            if (tunnel) {
              this._workerStreams.delete(streamId);
              tunnel._remoteClosed = true;
              let info = {};
              try { info = JSON.parse(payload.toString('utf8')); } catch {}
              const err = new RelayError(info.message || 'Relay stream reset', info.code || 'ERR_RELAY_RESET');
              if (!tunnel.destroyed) tunnel.destroy(err);
            }
            return;
          }

          if (frameType === RELAY_FRAME_TYPES.CTRL_ERROR && !ackSettled) {
            ackSettled = true;
            cleanupPendingAck();
            let info = {};
            try { info = JSON.parse(payload.toString('utf8')); } catch {}
            reject(new RelayError(info.error || 'Relay error', info.code || 'ERR_RELAY'));
          }
        },
        (err) => {
          if (!ackSettled) {
            ackSettled = true;
            cleanupPendingAck();
            reject(err || new RelayError('Relay control socket closed', 'ERR_RELAY_CLOSED'));
          }
          for (const tunnel of Array.from(this._workerStreams.values())) {
            tunnel._remoteClosed = true;
            if (!tunnel.destroyed) {
              tunnel.destroy(err || new RelayError('Relay worker connection closed', 'ERR_RELAY_CLOSED'));
            }
          }
          this._workerStreams.clear();
          if (this._workerSocket === sock) {
            this._workerSocket = null;
          }
        }
      );

      const regPayload = {
        relayToken,
        workerId: options.workerId || this.workerId || undefined,
        ...(options.ttlMs !== undefined ? { ttlMs: options.ttlMs } : {}),
        ...(options.maxConcurrentStreams !== undefined ? { maxConcurrentStreams: options.maxConcurrentStreams } : {}),
        ...(options.maxFrameSize !== undefined ? { maxFrameSize: options.maxFrameSize } : {}),
        ...(options.maxBytesPerMin !== undefined ? { maxBytesPerMin: options.maxBytesPerMin } : {})
      };
      sock.write(encodeRelayFrame(RELAY_FRAME_TYPES.CTRL_REGISTER, 0, regPayload));
    });
  }

  /**
   * Dials a registered worker via `{ relayToken }` and returns a `node:stream.Duplex`
   * tunnel spliced directly to the worker.
   * @param {object|string} optionsOrToken
   * @param {object} [extraOpts]
   * @returns {Promise<RelayTunnelStream>}
   */
  async dial(optionsOrToken, extraOpts = {}) {
    if (this._closing) {
      throw new RelayError('Cannot dial: client is closing', 'ERR_RELAY_CLOSING');
    }
    const opts = typeof optionsOrToken === 'string'
      ? { ...extraOpts, relayToken: optionsOrToken }
      : (optionsOrToken && typeof optionsOrToken === 'object' ? optionsOrToken : {});

    if (typeof opts.relayToken !== 'string' || !opts.relayToken) {
      throw new TypeError('dial({ relayToken }) requires a non-empty relayToken');
    }

    const sock = await this._connectRaw(opts);
    this._dialSockets.add(sock);

    return new Promise((resolve, reject) => {
      let ackSettled = false;
      let tunnel = null;
      const timeoutMs = opts.connectTimeoutMs || this.connectTimeoutMs;
      const timer = setTimeout(() => {
        if (!ackSettled) {
          ackSettled = true;
          try { sock.destroy(); } catch {}
          reject(new RelayError('Relay dial timed out', 'ERR_RELAY_TIMEOUT'));
        }
      }, timeoutMs);
      if (typeof timer.unref === 'function') timer.unref();

      this._attachFrameReader(
        sock,
        (frameType, streamId, payload) => {
          if (!ackSettled && frameType === RELAY_FRAME_TYPES.CTRL_DIAL_ACK) {
            ackSettled = true;
            clearTimeout(timer);
            let ack;
            try { ack = JSON.parse(payload.toString('utf8')); } catch { ack = null; }
            if (!ack || !ack.ok) {
              const err = new RelayError((ack && ack.error) || 'Relay dial rejected', (ack && ack.code) || 'ERR_RELAY_DIAL_FAILED');
              try { sock.destroy(); } catch {}
              reject(err);
              return;
            }
            tunnel = new RelayTunnelStream({
              streamId: ack.streamId,
              socket: sock,
              relayMeta: {
                streamId: ack.streamId,
                relayId: ack.relayId,
                relayPublicKey: ack.relayPublicKey,
                relayToken: opts.relayToken,
                maxFrameSize: ack.maxFrameSize
              },
              onLocalClose: () => {
                this._dialStreams.delete(tunnel);
                if (!sock.destroyed) sock.destroy();
              }
            });
            this._dialStreams.add(tunnel);
            resolve(tunnel);
            return;
          }

          if (!tunnel) {
            if (frameType === RELAY_FRAME_TYPES.CTRL_ERROR && !ackSettled) {
              ackSettled = true;
              clearTimeout(timer);
              let info = {};
              try { info = JSON.parse(payload.toString('utf8')); } catch {}
              try { sock.destroy(); } catch {}
              reject(new RelayError(info.error || 'Relay error', info.code || 'ERR_RELAY'));
            }
            return;
          }

          if (frameType === RELAY_FRAME_TYPES.DATA && streamId === tunnel.streamId) {
            if (!tunnel.destroyed) {
              tunnel.push(payload);
            }
            return;
          }

          if (frameType === RELAY_FRAME_TYPES.FIN && streamId === tunnel.streamId) {
            if (!tunnel._remoteClosed) {
              tunnel._remoteClosed = true;
              tunnel.push(null);
            }
            return;
          }

          if (frameType === RELAY_FRAME_TYPES.RST && streamId === tunnel.streamId) {
            tunnel._remoteClosed = true;
            let info = {};
            try { info = JSON.parse(payload.toString('utf8')); } catch {}
            const err = new RelayError(info.message || 'Relay stream reset', info.code || 'ERR_RELAY_RESET');
            if (!tunnel.destroyed) tunnel.destroy(err);
            if (!sock.destroyed) sock.destroy();
          }
        },
        (err) => {
          this._dialSockets.delete(sock);
          if (!ackSettled) {
            ackSettled = true;
            clearTimeout(timer);
            reject(err || new RelayError('Relay socket closed before dial ACK', 'ERR_RELAY_CLOSED'));
            return;
          }
          if (tunnel) {
            this._dialStreams.delete(tunnel);
            tunnel._remoteClosed = true;
            if (!tunnel.destroyed) {
              tunnel.destroy(err || undefined);
            }
          }
        }
      );

      sock.write(encodeRelayFrame(RELAY_FRAME_TYPES.CTRL_DIAL, 0, {
        relayToken: opts.relayToken,
        requesterId: opts.requesterId || this.requesterId || undefined
      }));
    });
  }

  static dial(options) {
    const client = new BlindedRelayClient(options);
    return client.dial(options).then((tunnel) => {
      tunnel.once('close', () => {
        client.close().catch(() => {});
      });
      return tunnel;
    });
  }

  async unregister() {
    if (this._workerSocket && !this._workerSocket.destroyed && this._workerSocket.writable && this._registeredToken) {
      try {
        this._workerSocket.write(encodeRelayFrame(RELAY_FRAME_TYPES.CTRL_UNREGISTER, 0, { relayToken: this._registeredToken }));
      } catch {}
    }
    this._registeredToken = null;
  }

  async close() {
    this._closing = true;
    for (const s of Array.from(this._workerStreams.values())) {
      if (!s.destroyed) s.destroy();
    }
    this._workerStreams.clear();
    for (const s of Array.from(this._dialStreams)) {
      if (!s.destroyed) s.destroy();
    }
    this._dialStreams.clear();

    const sockets = [
      ...(this._workerSocket ? [this._workerSocket] : []),
      ...Array.from(this._dialSockets)
    ];
    await Promise.all(sockets.map((sock) => new Promise((resolve) => {
      if (!sock || sock.destroyed) return resolve();
      sock.once('close', resolve);
      sock.destroy();
    })));
    this._workerSocket = null;
    this._dialSockets.clear();
  }
}

module.exports = {
  BlindedRelayServer,
  BlindedRelayClient,
  RelayTunnelStream,
  RelayError,
  RELAY_FRAME_TYPES,
  DEFAULT_RELAY_MAX_FRAME_SIZE,
  verifyRelayReceipt,
  encodeRelayFrame
};
