const net = require('node:net');
const dgram = require('node:dgram');
const EventEmitter = require('node:events');
const crypto = require('node:crypto');
const os = require('node:os');
const path = require('node:path');
const v8 = require('node:v8');
const { Duplex } = require('node:stream');

const { MeshCryptoEngine } = require('./crypto');
const { StandbySandbox } = require('./sandbox');
const { WebRtcDataChannelStream } = require('./transport/webrtc');
const { isQuicDuplex } = require('./transport/quic');

const DEFAULT_HOST = '127.0.0.1';
const DEFAULT_PORT = 0;
const DEFAULT_LAN_MULTICAST_ADDR = '239.255.79.83';
const DEFAULT_LAN_MULTICAST_PORT = 41234;
const RESERVED_MDNS_PORT = 5353;
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const DEFAULT_MAX_FRAME_SIZE = 16 * 1024 * 1024; // 16 MB
const DEFAULT_MAX_PRE_AUTH_BYTES = 64 * 1024; // 64 KB pre-auth ceiling
const DEFAULT_HANDSHAKE_TIMEOUT_MS = 5000;
const DEFAULT_CONNECT_TIMEOUT_MS = 5000;
const DEFAULT_SHARD_TIMEOUT_MS = 10000;
const DEFAULT_TIME_DRIFT_MS = 60000;
const DEFAULT_KEY_ROTATION_GRACE_MS = 5000;
const DEFAULT_MAX_STREAMS_PER_CONNECTION = 1024;
const DEFAULT_INITIAL_STREAM_WINDOW_BYTES = 256 * 1024;
const DEFAULT_PADDING_BUCKET_BYTES = 256;
const MAX_SEEN_HANDSHAKE_NONCES = 10000;
const MAX_PINNED_PEER_KEYS = 10000;
const MAX_PEX_PEERS_PER_SYNC = 50;
const DEFAULT_PEX_MIN_INTERVAL_MS = 5000;

// Multiplex stream frame flags & constants
const STREAM_FRAME_TAG = 0x03;
const STREAM_FLAG_DATA = 0x00;
const STREAM_FLAG_FIN  = 0x01;
const STREAM_FLAG_RST  = 0x02;
const STREAM_FLAG_MSG  = 0x04;
const STREAM_FLAG_WINDOW_UPDATE = 0x08;

class FrameTooLargeError extends Error {
  constructor(message) {
    super(message);
    this.name = 'FrameTooLargeError';
    this.code = 'ERR_FRAME_TOO_LARGE';
  }
}

class SocketDestroyedError extends Error {
  constructor(message) {
    super(message);
    this.name = 'SocketDestroyedError';
    this.code = 'ERR_SOCKET_DESTROYED';
  }
}

class AlreadyListeningError extends Error {
  constructor(message) {
    super(message);
    this.name = 'AlreadyListeningError';
    this.code = 'ERR_ALREADY_LISTENING';
  }
}

class HandshakeTimeoutError extends Error {
  constructor(message) {
    super(message);
    this.name = 'HandshakeTimeoutError';
    this.code = 'ERR_HANDSHAKE_TIMEOUT';
  }
}

class SecurityError extends Error {
  constructor(message) {
    super(message);
    this.name = 'SecurityError';
    this.code = 'ERR_SECURITY';
  }
}

class MultiplexError extends Error {
  constructor(message, code = 'ERR_MULTIPLEX') {
    super(message);
    this.name = 'MultiplexError';
    this.code = code;
  }
}

class BandwidthLimitError extends Error {
  constructor(message, details = {}) {
    super(message);
    this.name = 'BandwidthLimitError';
    this.code = 'ERR_BANDWIDTH_EXCEEDED';
    this.direction = details.direction || null;
    this.bytes = details.bytes || 0;
    this.waitMs = details.waitMs || 0;
  }
}

function isMulticastIpv4(ip) {
  if (!net.isIPv4(ip)) return false;
  const firstOctet = parseInt(ip.split('.')[0], 10);
  return firstOctet >= 224 && firstOctet <= 239;
}

/**
 * Opt-in site-local UDP multicast LAN discovery (default 239.255.79.83:41234, never 5353).
 * Strictly active in 'balanced' privacyMode only; disabled fail-closed in 'local' and 'strict'.
 */
class LanDiscovery extends EventEmitter {
  constructor(options = {}) {
    super();
    const opts = options && typeof options === 'object' ? options : {};
    this.privacyMode = opts.privacyMode || 'balanced';
    if (!['local', 'balanced', 'strict'].includes(this.privacyMode)) {
      throw new TypeError(`Invalid privacyMode: ${this.privacyMode}`);
    }

    this.multicastAddress = opts.multicastAddress !== undefined
      ? opts.multicastAddress
      : (opts.address !== undefined ? opts.address : DEFAULT_LAN_MULTICAST_ADDR);
    if (typeof this.multicastAddress !== 'string' || !net.isIP(this.multicastAddress)) {
      throw new TypeError(`Invalid multicastAddress: ${this.multicastAddress}`);
    }

    this.port = opts.port !== undefined ? opts.port : DEFAULT_LAN_MULTICAST_PORT;
    if (!Number.isSafeInteger(this.port) || this.port < 0 || this.port > 65535) {
      throw new RangeError('Invalid LAN discovery port: must be an integer between 0 and 65535');
    }
    if (this.port === RESERVED_MDNS_PORT) {
      throw new RangeError('Port 5353 is reserved for OS mDNS and cannot be used by LanDiscovery');
    }

    this.bindAddress = opts.bindAddress !== undefined ? opts.bindAddress : '0.0.0.0';
    this.multicastTtl = Number.isSafeInteger(opts.multicastTtl) && opts.multicastTtl >= 1 ? opts.multicastTtl : 1;
    this.multicastLoopback = opts.multicastLoopback !== undefined ? Boolean(opts.multicastLoopback) : true;
    this.announceIntervalMs = Number.isFinite(opts.announceIntervalMs) && opts.announceIntervalMs > 0
      ? opts.announceIntervalMs
      : 5000;
    this.peerTtlMs = Number.isFinite(opts.peerTtlMs) && opts.peerTtlMs > 0 ? opts.peerTtlMs : 30000;
    this.maxPeers = Number.isSafeInteger(opts.maxPeers) && opts.maxPeers > 0 ? opts.maxPeers : 256;
    this.maxDriftMs = Number.isFinite(opts.maxDriftMs) && opts.maxDriftMs > 0 ? opts.maxDriftMs : DEFAULT_TIME_DRIFT_MS;
    this.requireSignature = opts.requireSignature !== undefined ? Boolean(opts.requireSignature) : false;

    this.nodeId = opts.nodeId || (opts.crypto && opts.crypto.nodeId) || null;
    this.publicKey = opts.publicKey || (opts.crypto && opts.crypto.publicKey) || null;
    this.identityPublicKey = opts.identityPublicKey || (opts.crypto && opts.crypto.identityPublicKeyHex) || null;
    this.listenPort = opts.listenPort || 0;
    this.capabilities = opts.capabilities && typeof opts.capabilities === 'object' ? opts.capabilities : null;
    this.crypto = opts.crypto || null;

    this._dgram = opts.dgram || dgram;
    this._now = typeof opts.now === 'function' ? opts.now : () => Date.now();
    this.socket = null;
    this.boundPort = null;
    this.started = false;
    this._announceTimer = null;
    this.discoveredPeers = new Map();
  }

  isEnabled() {
    return this.privacyMode === 'balanced';
  }

  _assertBalancedMode() {
    if (this.privacyMode !== 'balanced') {
      const err = new Error(`LanDiscovery is disabled in '${this.privacyMode}' privacyMode (balanced mode only)`);
      err.code = 'ERR_PRIVACY_DISCOVERY_DISABLED';
      throw err;
    }
  }

  async start(options = {}) {
    this._assertBalancedMode();
    if (this.started && this.socket) {
      return { address: this.multicastAddress, port: this.boundPort || this.port };
    }
    if (options.listenPort !== undefined) {
      this.listenPort = options.listenPort;
    }

    const sock = this._dgram.createSocket({ type: 'udp4', reuseAddr: true });
    this.socket = sock;

    await new Promise((resolve, reject) => {
      let settled = false;
      const onErr = (err) => {
        if (!settled) {
          settled = true;
          sock.removeListener('listening', onListen);
          try { sock.close(); } catch {}
          if (this.socket === sock) this.socket = null;
          reject(err);
        }
      };
      const onListen = () => {
        if (settled) return;
        settled = true;
        sock.removeListener('error', onErr);
        const addr = typeof sock.address === 'function' ? sock.address() : { port: this.port };
        this.boundPort = addr && typeof addr.port === 'number' ? addr.port : this.port;
        if (isMulticastIpv4(this.multicastAddress)) {
          try {
            if (typeof sock.addMembership === 'function') sock.addMembership(this.multicastAddress);
          } catch {}
          try {
            if (typeof sock.setMulticastTTL === 'function') sock.setMulticastTTL(this.multicastTtl);
          } catch {}
          try {
            if (typeof sock.setMulticastLoopback === 'function') sock.setMulticastLoopback(this.multicastLoopback);
          } catch {}
        }
        resolve();
      };
      sock.once('error', onErr);
      sock.once('listening', onListen);
      try {
        sock.bind(this.port, this.bindAddress);
      } catch (err) {
        onErr(err);
      }
    });

    this.started = true;
    sock.on('error', (err) => {
      this.emit('warn', err);
    });
    sock.on('message', (msg, rinfo) => {
      this._handlePacket(msg, rinfo);
    });

    if (options.autoAnnounce !== false && this.listenPort > 0 && this.nodeId && this.publicKey) {
      this.announce();
    }
    if (options.periodic !== false) {
      this._announceTimer = setInterval(() => {
        if (this.listenPort > 0 && this.nodeId && this.publicKey) {
          try { this.announce(); } catch {}
        }
      }, this.announceIntervalMs);
      if (typeof this._announceTimer.unref === 'function') {
        this._announceTimer.unref();
      }
    }

    return { address: this.multicastAddress, port: this.boundPort || this.port };
  }

  announce(overrides = {}) {
    this._assertBalancedMode();
    if (!this.started || !this.socket) {
      return false;
    }
    const listenPort = overrides.listenPort !== undefined ? overrides.listenPort : this.listenPort;
    if (!Number.isSafeInteger(listenPort) || listenPort <= 0 || listenPort > 65535) {
      return false;
    }
    const nodeId = overrides.nodeId || this.nodeId;
    const publicKey = overrides.publicKey || this.publicKey;
    const identityPublicKey = overrides.identityPublicKey || this.identityPublicKey || null;
    if (typeof nodeId !== 'string' || !nodeId || typeof publicKey !== 'string' || !publicKey) {
      return false;
    }

    const msg = {
      kind: 'OPENSIDE_LAN_ANNOUNCE',
      version: 2,
      nodeId,
      publicKey,
      ...(identityPublicKey ? { identityPublicKey } : {}),
      port: listenPort,
      timestamp: this._now(),
      nonce: crypto.randomBytes(12).toString('hex')
    };
    const caps = overrides.capabilities || this.capabilities;
    if (caps && typeof caps === 'object') {
      msg.capabilities = {
        ...(caps.tier ? { tier: String(caps.tier) } : {}),
        ...(caps.loadBucket ? { loadBucket: String(caps.loadBucket) } : {}),
        ...(caps.memBucket ? { memBucket: String(caps.memBucket) } : {}),
        ...(caps.relayReady !== undefined ? { relayReady: Boolean(caps.relayReady) } : {})
      };
    }

    if (this.crypto && typeof this.crypto.signAttestation === 'function' && identityPublicKey) {
      const transcript = `lan:${msg.nodeId}:${msg.publicKey}:${identityPublicKey}:${msg.port}:${msg.timestamp}:${msg.nonce}`;
      msg.signature = this.crypto.signAttestation(transcript);
    }

    const buf = Buffer.from(JSON.stringify(msg), 'utf8');
    const targetPort = overrides.targetPort || this.port || this.boundPort;
    const targetAddr = overrides.targetAddress || this.multicastAddress;
    this.socket.send(buf, 0, buf.length, targetPort, targetAddr, (err) => {
      if (err) this.emit('warn', err);
    });
    return true;
  }

  _handlePacket(rawMsg, rinfo) {
    if (!Buffer.isBuffer(rawMsg) || rawMsg.length === 0 || rawMsg.length > 8192) return;
    let msg;
    try {
      msg = JSON.parse(rawMsg.toString('utf8'));
    } catch {
      return;
    }
    if (!msg || typeof msg !== 'object' || Array.isArray(msg)) return;
    if (msg.kind !== 'OPENSIDE_LAN_ANNOUNCE') return;
    if (typeof msg.nodeId !== 'string' || !msg.nodeId || typeof msg.publicKey !== 'string' || !msg.publicKey) return;
    if (this.nodeId && msg.nodeId === this.nodeId) return;

    const expectedNodeId = crypto.createHash('sha256').update(msg.publicKey).digest('hex').slice(0, 40);
    if (msg.nodeId !== expectedNodeId) return;
    if (!Number.isSafeInteger(msg.port) || msg.port <= 0 || msg.port > 65535) return;
    if (typeof msg.timestamp !== 'number' || !Number.isFinite(msg.timestamp)) return;
    if (Math.abs(this._now() - msg.timestamp) > this.maxDriftMs) return;

    if (msg.signature && msg.identityPublicKey) {
      try {
        const transcript = `lan:${msg.nodeId}:${msg.publicKey}:${msg.identityPublicKey}:${msg.port}:${msg.timestamp}:${msg.nonce || ''}`;
        const keyDer = Buffer.from(String(msg.identityPublicKey), 'hex');
        const pubObj = keyDer.length === 32
          ? crypto.createPublicKey({ key: Buffer.concat([ED25519_SPKI_PREFIX, keyDer]), format: 'der', type: 'spki' })
          : crypto.createPublicKey({ key: keyDer, format: 'der', type: 'spki' });
        const prefixedBytes = Buffer.from(`open-side:v1:attestation:${transcript}`, 'utf8');
        const sigBuf = Buffer.from(String(msg.signature), 'hex');
        if (!crypto.verify(null, prefixedBytes, pubObj, sigBuf)) {
          return;
        }
      } catch {
        return;
      }
    } else if (this.requireSignature) {
      return;
    }

    const peer = {
      nodeId: msg.nodeId,
      publicKey: msg.publicKey,
      identityPublicKey: msg.identityPublicKey || null,
      host: (rinfo && rinfo.address) ? rinfo.address : '127.0.0.1',
      port: msg.port,
      capabilities: msg.capabilities || null,
      lastSeen: this._now()
    };

    if (this.discoveredPeers.has(peer.nodeId)) {
      this.discoveredPeers.delete(peer.nodeId);
    } else {
      while (this.discoveredPeers.size >= this.maxPeers) {
        const oldest = this.discoveredPeers.keys().next().value;
        if (oldest === undefined) break;
        this.discoveredPeers.delete(oldest);
      }
    }
    this.discoveredPeers.set(peer.nodeId, peer);
    this.emit('peerDiscovered', peer);
    this.emit('peer', peer);
  }

  getDiscoveredPeers() {
    const now = this._now();
    const active = [];
    for (const [id, peer] of this.discoveredPeers.entries()) {
      if (now - peer.lastSeen > this.peerTtlMs) {
        this.discoveredPeers.delete(id);
      } else {
        active.push({ ...peer });
      }
    }
    return active;
  }

  async stop() {
    if (this._announceTimer) {
      clearInterval(this._announceTimer);
      this._announceTimer = null;
    }
    const sock = this.socket;
    this.socket = null;
    this.started = false;
    this.boundPort = null;
    if (!sock) return;

    if (isMulticastIpv4(this.multicastAddress) && typeof sock.dropMembership === 'function') {
      try { sock.dropMembership(this.multicastAddress); } catch {}
    }
    await new Promise((resolve) => {
      try {
        sock.close(() => resolve());
      } catch {
        resolve();
      }
    });
  }

  close() {
    return this.stop();
  }
}

/**
 * Duplex stream representing a multiplexed logical stream over a physical P2P socket.
 */
class P2PStream extends Duplex {
  /**
   * @param {object} options
   * @param {number} options.streamId
   * @param {P2PNode} options.node
   * @param {net.Socket} options.socket
   */
  constructor(options = {}) {
    super({ allowHalfOpen: true, ...(options.streamOptions || {}) });
    this.streamId = options.streamId;
    this.node = options.node;
    this.socket = options.socket;
    this.peerId = options.peerId || null;
    this._remoteClosed = false;
    this._reset = false;
    this._localFinSent = false;
    const initWin = (options.initialWindowBytes > 0 && Number.isSafeInteger(options.initialWindowBytes))
      ? options.initialWindowBytes
      : ((options.node && options.node.initialStreamWindowBytes) || DEFAULT_INITIAL_STREAM_WINDOW_BYTES);
    this.initialWindowBytes = initWin;
    this.sendWindow = initWin;
    this.recvWindow = initWin;
    this._recvConsumed = 0;
    this._windowWaiters = [];
  }

  _wakeWindowWaiters(err = null) {
    if (this._windowWaiters.length === 0) return;
    const waiters = this._windowWaiters.splice(0);
    for (const w of waiters) {
      w(err);
    }
  }

  _grantSendWindow(delta) {
    if (!Number.isSafeInteger(delta) || delta <= 0) return;
    this.sendWindow += delta;
    if (this.sendWindow > 0) {
      this._wakeWindowWaiters(null);
    }
  }

  _waitForSendWindow() {
    if (this.sendWindow > 0) return Promise.resolve();
    if (this._reset || this.destroyed || !this.socket || this.socket.destroyed || !this.socket.writable) {
      return Promise.reject(new SocketDestroyedError(`Cannot write to stream ${this.streamId}: socket or stream closed`));
    }
    return new Promise((resolve, reject) => {
      const waiter = (err) => {
        if (err) {
          reject(err);
        } else if (this._reset || this.destroyed || !this.socket || this.socket.destroyed || !this.socket.writable) {
          reject(new SocketDestroyedError(`Cannot write to stream ${this.streamId}: socket or stream closed`));
        } else if (this.sendWindow > 0) {
          resolve();
        } else {
          this._windowWaiters.push(waiter);
        }
      };
      this._windowWaiters.push(waiter);
    });
  }

  _maybeSendWindowUpdate() {
    if (this._reset || this.destroyed || this._remoteClosed || !this.socket || this.socket.destroyed || !this.socket.writable) {
      return;
    }
    const threshold = Math.max(1, Math.floor(this.initialWindowBytes / 2));
    if (this._recvConsumed >= threshold) {
      const delta = this._recvConsumed;
      this._recvConsumed = 0;
      const deltaBuf = Buffer.allocUnsafe(4);
      deltaBuf.writeUInt32BE(delta >>> 0, 0);
      this.node._sendEncryptedStreamFrame(this.socket, this.streamId, deltaBuf, STREAM_FLAG_WINDOW_UPDATE, 'raw').catch(() => {});
    }
  }

  _read(_size) {
    this._maybeSendWindowUpdate();
  }

  _write(chunk, encoding, callback) {
    if (this._reset || this.destroyed || !this.socket || this.socket.destroyed || !this.socket.writable) {
      callback(new SocketDestroyedError(`Cannot write to stream ${this.streamId}: socket or stream closed`));
      return;
    }
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, encoding);
    const sendChunks = async () => {
      const chunkLimit = Math.max(1, Math.min(this.initialWindowBytes, Math.max(1, this.node.maxFrameSize - 4096)));
      let offset = 0;
      do {
        await this._waitForSendWindow();
        const avail = Math.max(1, Math.min(this.sendWindow, chunkLimit));
        const end = buf.length === 0 ? 0 : Math.min(buf.length, offset + avail);
        const slice = buf.subarray(offset, end);
        this.sendWindow -= slice.length;
        offset = end;
        await this.node._sendEncryptedStreamFrame(this.socket, this.streamId, slice, STREAM_FLAG_DATA, 'raw');
      } while (offset < buf.length);
    };
    sendChunks().then(() => callback(), (err) => callback(err));
  }

  _final(callback) {
    if (this._reset || this.destroyed || !this.socket || this.socket.destroyed || !this.socket.writable) {
      callback();
      return;
    }
    this._localFinSent = true;
    this.node
      ._sendEncryptedStreamFrame(this.socket, this.streamId, Buffer.allocUnsafe(0), STREAM_FLAG_FIN, 'raw')
      .then(() => callback(), (err) => callback(err));
  }

  /**
   * Sends an immediate structured message or payload over this multiplexed stream.
   * @param {any} message
   * @returns {Promise<void>}
   */
  async sendMessage(message) {
    if (this._reset || this.destroyed || !this.socket || this.socket.destroyed || !this.socket.writable) {
      throw new SocketDestroyedError(`Cannot send message on stream ${this.streamId}: stream closed`);
    }
    await this._waitForSendWindow();
    const format = this.node && this.node.useV8Serialization ? 'v8' : 'json';
    const estBytes = Buffer.isBuffer(message) ? message.length : 64;
    this.sendWindow -= estBytes;
    await this.node._sendEncryptedStreamFrame(this.socket, this.streamId, message, STREAM_FLAG_MSG, format);
  }

  /**
   * Sends an RST frame and tears down the stream immediately.
   * @param {Error} [err]
   */
  reset(err) {
    if (this._reset) return;
    this._reset = true;
    const resetErr = err || new MultiplexError(`Stream ${this.streamId} reset`, 'ERR_STREAM_RESET');
    this._wakeWindowWaiters(resetErr);
    if (this.socket && !this.socket.destroyed && this.socket.writable) {
      this.node
        ._sendEncryptedStreamFrame(this.socket, this.streamId, Buffer.allocUnsafe(0), STREAM_FLAG_RST, 'raw')
        .catch(() => {});
    }
    this.destroy(resetErr);
  }

  _destroy(err, callback) {
    this._wakeWindowWaiters(err || new SocketDestroyedError(`Stream ${this.streamId} destroyed`));
    if (!this._reset && !this._localFinSent && !this._remoteClosed && this.socket && !this.socket.destroyed && this.socket.writable) {
      this._reset = true;
      this.node
        ._sendEncryptedStreamFrame(this.socket, this.streamId, Buffer.allocUnsafe(0), STREAM_FLAG_RST, 'raw')
        .catch(() => {});
    }
    callback(err);
  }
}

class P2PNode extends EventEmitter {
  /**
   * Native zero-dependency P2P transport daemon using length-prefixed JSON framing,
   * 2-way ephemeral ECDH + HKDF-SHA512 handshakes, AES-256-GCM encrypted messaging,
   * anti-replay nonce validation, and isolated shard dispatch/execution.
   * @param {object} [options]
   */
  constructor(options = {}) {
    super();

    this.host = options.host !== undefined ? options.host : DEFAULT_HOST;
    this._configuredPort = options.port !== undefined ? options.port : DEFAULT_PORT;
    this._configuredIpcPath = options.ipcPath !== undefined ? options.ipcPath : null;

    if (typeof this.host !== 'string' || !this.host) {
      throw new TypeError('Invalid host: must be a non-empty string');
    }
    if (!Number.isSafeInteger(this._configuredPort) || this._configuredPort < 0 || this._configuredPort > 65535) {
      throw new RangeError('Invalid port: must be an integer between 0 and 65535');
    }
    if (this._configuredIpcPath !== null && (typeof this._configuredIpcPath !== 'string' || !this._configuredIpcPath)) {
      throw new TypeError('Invalid ipcPath: must be a non-empty string or null');
    }

    this.maxFrameSize = options.maxFrameSize !== undefined ? options.maxFrameSize : DEFAULT_MAX_FRAME_SIZE;
    if (!Number.isSafeInteger(this.maxFrameSize) || this.maxFrameSize <= 0) {
      throw new RangeError('Invalid maxFrameSize: must be a positive safe integer');
    }

    this.handshakeTimeoutMs = options.handshakeTimeoutMs !== undefined
      ? options.handshakeTimeoutMs
      : DEFAULT_HANDSHAKE_TIMEOUT_MS;
    if (typeof this.handshakeTimeoutMs !== 'number' || !Number.isFinite(this.handshakeTimeoutMs) || this.handshakeTimeoutMs <= 0) {
      throw new RangeError('Invalid handshakeTimeoutMs: must be a positive finite number');
    }

    this.shardTimeoutMs = options.shardTimeoutMs !== undefined ? options.shardTimeoutMs : DEFAULT_SHARD_TIMEOUT_MS;
    if (typeof this.shardTimeoutMs !== 'number' || !Number.isFinite(this.shardTimeoutMs) || this.shardTimeoutMs <= 0) {
      throw new RangeError('Invalid shardTimeoutMs: must be a positive finite number');
    }

    this.allowIpcFallback = options.allowIpcFallback !== undefined ? Boolean(options.allowIpcFallback) : true;
    this.destroyOnTamper = Boolean(options.destroyOnTamper);
    this.useV8Serialization = Boolean(options.useV8Serialization);

    this.crypto = options.crypto || new MeshCryptoEngine(options.cryptoOptions);
    this.nodeId = this.crypto.nodeId;

    this._sandboxOptions = options.sandboxOptions || {};
    this.sandbox = options.sandbox || null;
    this.router = options.router || null;
    this.bandwidthLimiter = options.bandwidthLimiter !== undefined
      ? options.bandwidthLimiter
      : (this.router && (typeof this.router.consumeBandwidth === 'function' || typeof this.router.canConsumeBandwidth === 'function')
        ? this.router
        : null);
    this.privacyMode = options.privacyMode || 'balanced';
    this.autoDiscover = Boolean(options.autoDiscover);
    this.browserWasmWorker = options.browserWasmWorker ?? null;
    if (this.browserWasmWorker && (!['balanced', 'strict'].includes(this.privacyMode) ||
        this.browserWasmWorker.privacyMode !== this.privacyMode ||
        typeof this.browserWasmWorker.execute !== 'function')) {
      throw new TypeError('Browser WASM workers require balanced or strict Privacy Shield');
    }
    this.lanDiscovery = options.lanDiscovery || null;

    if (options.enforceTelemetry !== undefined) {
      this.enforceTelemetry = Boolean(options.enforceTelemetry);
    } else if (options.checkTelemetry !== undefined) {
      this.enforceTelemetry = Boolean(options.checkTelemetry);
    } else if (options.loadShedding !== undefined) {
      this.enforceTelemetry = Boolean(options.loadShedding);
    } else {
      this.enforceTelemetry = Boolean(this.router);
    }

    this._net = options.net || net;
    this._os = options.os || os;

    this.peers = new Map();
    this.server = null;
    this.address = null;
    this.port = null;
    this.ipcPath = null;

    this._sockets = new Set();
    this._socketMeta = new WeakMap();
    this._pendingShards = new Map();
    this._seenHandshakeNonces = new Map();
    this.pinnedPeerKeys = new Map();
    this.requireHandshakeSignature = options.requireHandshakeSignature !== undefined
      ? Boolean(options.requireHandshakeSignature)
      : true;
    this.maxPreAuthBytes = options.maxPreAuthBytes !== undefined
      ? options.maxPreAuthBytes
      : DEFAULT_MAX_PRE_AUTH_BYTES;
    this.connectTimeoutMs = options.connectTimeoutMs !== undefined
      ? options.connectTimeoutMs
      : DEFAULT_CONNECT_TIMEOUT_MS;
    this.keyRotationGraceMs = options.keyRotationGraceMs !== undefined
      ? options.keyRotationGraceMs
      : DEFAULT_KEY_ROTATION_GRACE_MS;
    this.maxStreamsPerConnection = options.maxStreamsPerConnection !== undefined
      ? options.maxStreamsPerConnection
      : DEFAULT_MAX_STREAMS_PER_CONNECTION;
    this.initialStreamWindowBytes = options.initialStreamWindowBytes !== undefined
      ? options.initialStreamWindowBytes
      : DEFAULT_INITIAL_STREAM_WINDOW_BYTES;
    this.paddingBucketBytes = options.paddingBucketBytes !== undefined
      ? options.paddingBucketBytes
      : DEFAULT_PADDING_BUCKET_BYTES;
    this.maxPinnedPeerKeys = options.maxPinnedPeerKeys !== undefined
      ? options.maxPinnedPeerKeys
      : MAX_PINNED_PEER_KEYS;
    this.noPexShare = this.privacyMode === 'strict' || Boolean(options.noPexShare);
    this.requireEphemeralKey = this.privacyMode === 'strict' || Boolean(options.requireEphemeralKey);
    if (this.browserWasmWorker) {
      this.requireHandshakeSignature = true;
      this.enforceTelemetry = true;
    }
    this._pexRateLimits = new Map();
    this._listeningPromise = null;
    this._closePromise = null;
    this._closing = false;
    this._nextStreamId = 1;
  }

  _now() {
    return typeof this.crypto._now === 'function' ? this.crypto._now() : Date.now();
  }

  _maxDriftMs() {
    return typeof this.crypto.maxTimeDriftMs === 'number' && Number.isFinite(this.crypto.maxTimeDriftMs)
      ? this.crypto.maxTimeDriftMs
      : DEFAULT_TIME_DRIFT_MS;
  }

  _getSandbox() {
    if (!this.sandbox) {
      this.sandbox = new StandbySandbox(this._sandboxOptions);
    }
    return this.sandbox;
  }

  _emitWireError(err, context) {
    this.emit('wireError', err, context);
    if (this.listenerCount('error') > 0) {
      this.emit('error', err);
    }
  }

  /**
   * Encodes an object into a 4-byte big-endian length-prefixed wire frame (JSON or native node:v8).
   * @param {any} payload
   * @param {number} [maxFrameSize]
   * @param {string} [format] 'json' | 'v8'
   * @returns {Buffer}
   */
  static encodeFrame(payload, maxFrameSize = DEFAULT_MAX_FRAME_SIZE, format = 'json') {
    if (payload === undefined || payload === null || typeof payload !== 'object' || Array.isArray(payload)) {
      throw new TypeError('Invalid wire frame payload: must be a non-null plain object');
    }
    let body;
    if (format === 'v8') {
      try {
        const serialized = v8.serialize(payload);
        body = Buffer.allocUnsafe(1 + serialized.length);
        body[0] = 0x02; // Binary frame tag for node:v8
        serialized.copy(body, 1);
      } catch (err) {
        throw new TypeError(`Invalid wire frame payload: v8 serialization failed: ${err.message}`);
      }
    } else {
      const serialized = JSON.stringify(payload);
      if (typeof serialized !== 'string') {
        throw new TypeError('Invalid wire frame payload: must be JSON-serializable');
      }
      body = Buffer.from(serialized, 'utf8');
    }
    if (body.length > maxFrameSize) {
      throw new FrameTooLargeError(`Outbound frame size (${body.length} bytes) exceeds maxFrameSize (${maxFrameSize} bytes)`);
    }
    const frame = Buffer.allocUnsafe(4 + body.length);
    frame.writeUInt32BE(body.length, 0);
    body.copy(frame, 4);
    return frame;
  }

  encodeFrame(payload, format = (this.useV8Serialization ? 'v8' : 'json')) {
    return P2PNode.encodeFrame(payload, this.maxFrameSize, format);
  }

  /**
   * Encodes a multiplexed stream frame with 2-byte streamId and 1-byte flags.
   * Frame wire layout:
   * [4 bytes total payload length] [1 byte STREAM_FRAME_TAG (0x03)] [2 bytes streamId BE] [1 byte flags] [payload data]
   * @param {number} streamId Integer 0 to 65535
   * @param {Buffer|Uint8Array|string|object} data
   * @param {number} [flags] STREAM_FLAG_DATA | STREAM_FLAG_FIN | STREAM_FLAG_RST | STREAM_FLAG_MSG
   * @param {number} [maxFrameSize]
   * @param {string} [format] 'raw' | 'json' | 'v8'
   * @returns {Buffer}
   */
  static encodeStreamFrame(streamId, data = Buffer.allocUnsafe(0), flags = STREAM_FLAG_DATA, maxFrameSize = DEFAULT_MAX_FRAME_SIZE, format = 'raw') {
    if (!Number.isSafeInteger(streamId) || streamId < 0 || streamId > 0xffff) {
      throw new RangeError(`Invalid streamId (${streamId}): must be an integer between 0 and 65535`);
    }
    let payloadBuf;
    if (Buffer.isBuffer(data)) {
      payloadBuf = data;
    } else if (data instanceof Uint8Array) {
      payloadBuf = Buffer.from(data.buffer, data.byteOffset, data.byteLength);
    } else if (typeof data === 'string') {
      payloadBuf = Buffer.from(data, 'utf8');
    } else if (data !== undefined && data !== null && typeof data === 'object') {
      if (format === 'v8') {
        payloadBuf = v8.serialize(data);
      } else {
        payloadBuf = Buffer.from(JSON.stringify(data), 'utf8');
      }
    } else {
      payloadBuf = Buffer.allocUnsafe(0);
    }

    const bodyLength = 4 + payloadBuf.length; // 1 tag + 2 streamId + 1 flags + payload
    if (bodyLength > maxFrameSize) {
      throw new FrameTooLargeError(`Outbound stream frame size (${bodyLength} bytes) exceeds maxFrameSize (${maxFrameSize} bytes)`);
    }

    const frame = Buffer.allocUnsafe(4 + bodyLength);
    frame.writeUInt32BE(bodyLength, 0);
    frame[4] = STREAM_FRAME_TAG; // 0x03
    frame.writeUInt16BE(streamId, 5);
    frame[7] = flags & 0xff;
    if (payloadBuf.length > 0) {
      payloadBuf.copy(frame, 8);
    }
    return frame;
  }

  encodeStreamFrame(streamId, data = Buffer.allocUnsafe(0), flags = STREAM_FLAG_DATA, format = 'raw') {
    return P2PNode.encodeStreamFrame(streamId, data, flags, this.maxFrameSize, format);
  }

  /**
   * Decodes a body buffer into either a control frame or a multiplexed stream frame.
   * @param {Buffer} bodyBuf
   * @returns {{ isStream: boolean, streamId?: number, flags?: number, data: any }}
   */
  static decodeWireBody(bodyBuf) {
    if (!Buffer.isBuffer(bodyBuf)) {
      throw new TypeError('Invalid wire body: must be a Buffer');
    }
    if (bodyBuf.length >= 4 && bodyBuf[0] === STREAM_FRAME_TAG) {
      const streamId = bodyBuf.readUInt16BE(1);
      const flags = bodyBuf.readUInt8(3);
      const data = bodyBuf.subarray(4);
      return { isStream: true, streamId, flags, data };
    }

    // Standard control / encrypted frames (v8 or JSON)
    let message;
    if (bodyBuf.length > 0 && (bodyBuf[0] === 0xff || bodyBuf[0] === 0x02)) {
      const payloadSlice = bodyBuf[0] === 0x02 ? bodyBuf.subarray(1) : bodyBuf;
      message = v8.deserialize(payloadSlice);
    } else {
      const rawSlice = (bodyBuf.length > 0 && bodyBuf[0] === 0x01) ? bodyBuf.subarray(1) : bodyBuf;
      message = JSON.parse(rawSlice.toString('utf8'));
    }
    return { isStream: false, data: message };
  }

  _generateIpcPath() {
    const suffix = `${this.nodeId.slice(0, 12)}-${crypto.randomUUID()}`;
    if (process.platform === 'win32') {
      return `\\\\.\\pipe\\openside-${suffix}`;
    }
    return path.join(this._os.tmpdir(), `openside-${suffix}.sock`);
  }

  _getListeningInfo() {
    if (!this.server || !this.server.listening) {
      return null;
    }
    if (this.ipcPath) {
      return { address: 'ipc', port: 0, ipcPath: this.ipcPath };
    }
    return { address: this.address, port: this.port };
  }

  _bindServer(listenTarget, isIpc) {
    return new Promise((resolve, reject) => {
      const server = this._net.createServer((socket) => {
        this._onInboundConnection(socket);
      });

      let settled = false;

      const onError = (err) => {
        if (settled) return;
        settled = true;
        server.removeListener('listening', onListening);
        try {
          server.close();
        } catch {
          // Ignore cleanup errors on failed bind
        }
        reject(err);
      };

      const onListening = () => {
        if (settled) return;
        settled = true;
        server.removeListener('error', onError);

        server.on('error', (srvErr) => {
          this._emitWireError(srvErr, { server });
        });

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
        if (isIpc) {
          server.listen(listenTarget);
        } else {
          server.listen({ host: listenTarget.host, port: listenTarget.port });
        }
      } catch (syncErr) {
        onError(syncErr);
      }
    });
  }

  /**
   * Starts listening on TCP (host/port) or IPC path, with automatic IPC fallback
   * if TCP bind fails due to EACCES/EPERM (unless allowIpcFallback === false).
   * @param {object} [listenOptions]
   * @returns {Promise<{ address: string, port: number, ipcPath?: string }>}
   */
  async listen(listenOptions = {}) {
    if (this._closing) {
      throw new Error('Cannot listen: node is closing');
    }

    if (this.server && this.server.listening) {
      const current = this._getListeningInfo();
      const reqIpc = listenOptions.ipcPath;
      const reqPort = listenOptions.port;
      if (
        (reqIpc !== undefined && reqIpc !== this.ipcPath) ||
        (reqPort !== undefined && reqPort !== 0 && reqPort !== this.port)
      ) {
        throw new AlreadyListeningError('P2PNode server is already listening on a different endpoint');
      }
      return current;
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

    if (!ipcPath) {
      if (typeof host !== 'string' || !host) {
        throw new TypeError('Invalid host: must be a non-empty string');
      }
      if (!Number.isSafeInteger(port) || port < 0 || port > 65535) {
        throw new RangeError('Invalid port: must be an integer between 0 and 65535');
      }
    } else if (typeof ipcPath !== 'string' || !ipcPath) {
      throw new TypeError('Invalid ipcPath: must be a non-empty string');
    }

    this._listeningPromise = (async () => {
      try {
        if (ipcPath) {
          return await this._bindServer(ipcPath, true);
        }

        try {
          return await this._bindServer({ host, port }, false);
        } catch (err) {
          const canFallback =
            allowIpcFallback &&
            (err.code === 'EACCES' || err.code === 'EPERM' || (port === 0 && err.code === 'EADDRINUSE'));
          if (!canFallback) {
            throw err;
          }
          const fallbackPath = this._generateIpcPath();
          return await this._bindServer(fallbackPath, true);
        }
      } finally {
        this._listeningPromise = null;
      }
    })();

    return this._listeningPromise;
  }

  /**
   * Attaches an already-connected Duplex stream (such as a BlindedRelayClient tunnel)
   * to P2PNode's framing, handshake, and encrypted multiplex pipeline.
   * @param {import('node:stream').Duplex} duplex
   * @param {object} [opts]
   * @returns {import('node:stream').Duplex}
   */
  attachTransportStream(duplex, opts = {}) {
    if (!duplex || typeof duplex.write !== 'function' || typeof duplex.on !== 'function') {
      throw new TypeError('Invalid transport stream: expected a Duplex stream');
    }
    if (duplex.destroyed) {
      throw new SocketDestroyedError('Cannot attach destroyed transport stream');
    }
    if (duplex instanceof WebRtcDataChannelStream && (duplex.privacyMode !== this.privacyMode ||
        !this.requireHandshakeSignature || (this.privacyMode === 'strict' && !this.requireEphemeralKey))) {
      duplex.destroy();
      throw new Error('WebRTC stream does not satisfy the node Privacy Shield preset');
    }
    if (isQuicDuplex(duplex) && (this.privacyMode === 'local' ||
        (this.privacyMode === 'strict' && (!this.requireHandshakeSignature || !this.requireEphemeralKey)))) {
      duplex.destroy();
      throw new Error('QUIC stream does not satisfy the node Privacy Shield preset');
    }
    if (this._closing) {
      try { duplex.destroy(); } catch {}
      throw new Error('Cannot attach transport stream: node is closing');
    }
    if (this._socketMeta.has(duplex)) {
      return duplex;
    }

    const direction = opts && opts.direction === 'outbound' ? 'outbound' : 'inbound';
    const endpoint = (opts && opts.endpoint) || {
      transport: 'duplex',
      ...(duplex.relayMeta ? { relay: true, streamId: duplex.relayMeta.streamId } : {})
    };
    const meta = this._setupSocket(duplex, { direction, endpoint });

    if (direction === 'inbound') {
      const hsTimeout = (opts && typeof opts.handshakeTimeoutMs === 'number' && Number.isFinite(opts.handshakeTimeoutMs) && opts.handshakeTimeoutMs > 0)
        ? opts.handshakeTimeoutMs
        : this.handshakeTimeoutMs;
      meta.inboundAuthTimer = setTimeout(() => {
        if (meta.handshakeState !== 'ESTABLISHED' && !duplex.destroyed && !meta.closed) {
          this._failSocket(duplex, new HandshakeTimeoutError(`Inbound handshake timed out after ${hsTimeout}ms`));
        }
      }, hsTimeout);
      if (typeof meta.inboundAuthTimer.unref === 'function') {
        meta.inboundAuthTimer.unref();
      }
    }

    return duplex;
  }

  _setPrivacyMode(mode) {
    const changed = this.privacyMode !== mode;
    this.privacyMode = mode;
    if (this.browserWasmWorker && this.browserWasmWorker.privacyMode !== mode) this.browserWasmWorker.close?.();
    for (const socket of this._sockets) {
      if ((socket instanceof WebRtcDataChannelStream && socket.privacyMode !== mode) ||
          (changed && isQuicDuplex(socket))) socket.destroy();
    }
  }

  /**
   * Connects to a remote TCP, local IPC, or pre-established Duplex stream peer endpoint
   * and attaches the framed wire parser.
   * @param {{ host?: string, port?: number, ipcPath?: string, stream?: import('node:stream').Duplex, connectTimeoutMs?: number } | string} endpoint
   * @param {object} [options]
   * @returns {Promise<net.Socket | import('node:stream').Duplex>}
   */
  connect(endpoint, options = {}) {
    if (this._closing) {
      return Promise.reject(new Error('Cannot connect: node is closing'));
    }

    const normalized = typeof endpoint === 'string' ? { ipcPath: endpoint } : endpoint;
    if (!normalized || typeof normalized !== 'object') {
      return Promise.reject(new TypeError('Invalid endpoint: must be an object or IPC path string'));
    }

    const prebuiltStream = normalized.stream !== undefined && normalized.stream !== null
      ? normalized.stream
      : (options && options.stream ? options.stream : null);
    if (prebuiltStream) {
      try {
        const attached = this.attachTransportStream(prebuiltStream, {
          direction: 'outbound',
          endpoint: normalized.endpoint || {
            transport: 'duplex',
            ...(normalized.relayToken ? { relay: true } : {}),
            ...(prebuiltStream.relayMeta ? { relay: true, streamId: prebuiltStream.relayMeta.streamId } : {})
          }
        });
        return Promise.resolve(attached);
      } catch (err) {
        return Promise.reject(err);
      }
    }

    let connectOpts;
    let storedEndpoint;
    if (normalized.ipcPath !== undefined && normalized.ipcPath !== null) {
      if (typeof normalized.ipcPath !== 'string' || !normalized.ipcPath) {
        return Promise.reject(new TypeError('Invalid endpoint.ipcPath: must be a non-empty string'));
      }
      connectOpts = { path: normalized.ipcPath };
      storedEndpoint = { ipcPath: normalized.ipcPath };
    } else {
      const host = normalized.host !== undefined
        ? normalized.host
        : (normalized.address !== undefined && normalized.address !== 'ipc' ? normalized.address : DEFAULT_HOST);
      const port = normalized.port;
      if (typeof host !== 'string' || !host) {
        return Promise.reject(new TypeError('Invalid endpoint.host: must be a non-empty string'));
      }
      if (!Number.isSafeInteger(port) || port <= 0 || port > 65535) {
        return Promise.reject(new RangeError('Invalid endpoint.port: must be an integer between 1 and 65535'));
      }
      connectOpts = { host, port };
      storedEndpoint = { host, port };
    }

    const timeoutMs = options.connectTimeoutMs !== undefined
      ? options.connectTimeoutMs
      : (normalized.connectTimeoutMs !== undefined ? normalized.connectTimeoutMs : this.connectTimeoutMs);

    return new Promise((resolve, reject) => {
      let settled = false;
      let socket;
      let connectTimer = null;

      try {
        socket = this._net.createConnection(connectOpts);
      } catch (err) {
        reject(err);
        return;
      }

      this._sockets.add(socket);

      const cleanupPreConnect = () => {
        if (connectTimer) {
          clearTimeout(connectTimer);
          connectTimer = null;
        }
        socket.removeListener('connect', onConnect);
        socket.removeListener('error', onError);
        socket.removeListener('close', onCloseBeforeConnect);
      };

      const onError = (err) => {
        if (settled) return;
        settled = true;
        cleanupPreConnect();
        this._sockets.delete(socket);
        try {
          socket.destroy();
        } catch {
          // Ignore cleanup errors
        }
        reject(err);
      };

      const onCloseBeforeConnect = () => {
        if (settled) return;
        settled = true;
        cleanupPreConnect();
        this._sockets.delete(socket);
        reject(new SocketDestroyedError('Socket closed before connection completed'));
      };

      const onConnect = () => {
        if (settled) return;
        settled = true;
        cleanupPreConnect();
        if (this._closing) {
          this._sockets.delete(socket);
          socket.destroy();
          reject(new Error('Cannot connect: node is closing'));
          return;
        }
        this._setupSocket(socket, { direction: 'outbound', endpoint: storedEndpoint });
        resolve(socket);
      };

      if (typeof timeoutMs === 'number' && Number.isFinite(timeoutMs) && timeoutMs > 0) {
        connectTimer = setTimeout(() => {
          if (settled) return;
          settled = true;
          cleanupPreConnect();
          this._sockets.delete(socket);
          try {
            socket.destroy();
          } catch {
            // Ignore cleanup errors
          }
          const err = new Error(`Connection to ${storedEndpoint.ipcPath || `${storedEndpoint.host}:${storedEndpoint.port}`} timed out after ${timeoutMs}ms`);
          err.code = 'ETIMEDOUT';
          reject(err);
        }, timeoutMs);
        if (typeof connectTimer.unref === 'function') {
          connectTimer.unref();
        }
      }

      socket.once('error', onError);
      socket.once('close', onCloseBeforeConnect);
      socket.once('connect', onConnect);
    });
  }

  _onInboundConnection(socket) {
    if (this._closing) {
      socket.destroy();
      return;
    }

    const endpoint = {
      host: socket.remoteAddress || null,
      port: socket.remotePort || null,
      ...(this.ipcPath ? { ipcPath: this.ipcPath } : {})
    };

    const meta = this._setupSocket(socket, { direction: 'inbound', endpoint });

    meta.inboundAuthTimer = setTimeout(() => {
      if (meta.handshakeState !== 'ESTABLISHED' && !socket.destroyed && !meta.closed) {
        this._failSocket(socket, new HandshakeTimeoutError(`Inbound handshake timed out after ${this.handshakeTimeoutMs}ms`));
      }
    }, this.handshakeTimeoutMs);
    if (typeof meta.inboundAuthTimer.unref === 'function') {
      meta.inboundAuthTimer.unref();
    }
  }

  _setupSocket(socket, { direction, endpoint }) {
    this._sockets.add(socket);

    const meta = {
      socket,
      direction,
      endpoint,
      handshakeState: 'UNAUTHENTICATED',
      peerId: null,
      publicKey: null,
      identityPublicKey: null,
      sessionKey: null,
      epoch: null,
      previousSession: null,
      localEphemeralX25519: null,
      pendingHandshake: null,
      inboundAuthTimer: null,
      closed: false,
      streams: new Map(),
      nextOddStreamId: 1,
      nextEvenStreamId: 2,
      parser: {
        chunks: [],
        totalBytes: 0,
        expectedLength: null
      }
    };

    this._socketMeta.set(socket, meta);

    socket.on('data', (chunk) => {
      this._onSocketData(socket, meta, chunk);
    });

    socket.on('error', (err) => {
      this._handleSocketError(socket, meta, err);
    });

    socket.on('close', () => {
      this._handleSocketClose(socket, meta);
    });

    return meta;
  }

  _readExactFromParser(parser, n) {
    if (parser.chunks.length === 1 && parser.chunks[0].length === n) {
      const exact = parser.chunks.shift();
      parser.totalBytes -= n;
      return exact;
    }

    if (parser.chunks[0].length > n) {
      const head = parser.chunks[0];
      // Copy small prefix when the backing ArrayBuffer slab is significantly larger than the remaining slice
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
      const chunk = parser.chunks[0];
      const needed = n - offset;
      if (chunk.length <= needed) {
        chunk.copy(out, offset);
        offset += chunk.length;
        parser.chunks.shift();
      } else {
        chunk.copy(out, offset, 0, needed);
        const rem = chunk.subarray(needed);
        parser.chunks[0] = (chunk.buffer.byteLength > 65536 && rem.length * 4 < chunk.buffer.byteLength)
          ? Buffer.from(rem)
          : rem;
        offset += needed;
      }
    }
    parser.totalBytes -= n;
    return out;
  }

  _onSocketData(socket, meta, chunk) {
    if (meta.closed || socket.destroyed) {
      return;
    }

    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    if (buf.length === 0) {
      return;
    }

    const downloadCheck = this._consumeBandwidth('download', buf.length, socket, meta);
    if (!downloadCheck.allowed) {
      this._failSocket(socket, downloadCheck.error);
      return;
    }
    this._recordRouterTransfer(meta.peerId, { bytesDown: buf.length });

    const parser = meta.parser;
    parser.chunks.push(buf);
    parser.totalBytes += buf.length;

    if (meta.handshakeState !== 'ESTABLISHED' && parser.totalBytes > Math.min(this.maxFrameSize, this.maxPreAuthBytes)) {
      const limit = Math.min(this.maxFrameSize, this.maxPreAuthBytes);
      const excess = parser.totalBytes;
      parser.chunks.length = 0;
      parser.totalBytes = 0;
      const err = excess > this.maxFrameSize
        ? new FrameTooLargeError(`Incoming pre-auth data (${excess} bytes) exceeds maxFrameSize (${this.maxFrameSize} bytes)`)
        : new SecurityError(`Pre-auth buffer (${excess} bytes) exceeds maxPreAuthBytes (${limit} bytes)`);
      if (!(err instanceof FrameTooLargeError)) err.code = 'ERR_PREAUTH_LIMIT';
      this._failSocket(socket, err);
      return;
    }

    while (!meta.closed && !socket.destroyed) {
      if (parser.expectedLength === null) {
        if (parser.totalBytes < 4) {
          break;
        }
        const header = this._readExactFromParser(parser, 4);
        const frameLength = header.readUInt32BE(0);
        if (frameLength > this.maxFrameSize) {
          parser.chunks.length = 0;
          parser.totalBytes = 0;
          this._failSocket(
            socket,
            new FrameTooLargeError(`Incoming frame length (${frameLength} bytes) exceeds maxFrameSize (${this.maxFrameSize} bytes)`)
          );
          return;
        }
        if (meta.handshakeState !== 'ESTABLISHED' && frameLength > this.maxPreAuthBytes) {
          parser.chunks.length = 0;
          parser.totalBytes = 0;
          const preAuthErr = new SecurityError(`Pre-auth frame length (${frameLength} bytes) exceeds maxPreAuthBytes (${this.maxPreAuthBytes} bytes)`);
          preAuthErr.code = 'ERR_PREAUTH_LIMIT';
          this._failSocket(socket, preAuthErr);
          return;
        }
        if (frameLength === 0) {
          parser.expectedLength = null;
          continue;
        }
        parser.expectedLength = frameLength;
      }

      if (parser.totalBytes < parser.expectedLength) {
        break;
      }

      const bodyBuf = this._readExactFromParser(parser, parser.expectedLength);
      parser.expectedLength = null;

      // Reject ALL raw plaintext multiplexed stream frames (0x03) on the wire fail-closed:
      // multiplexed stream frames must travel inside the AEAD-encrypted session layer.
      if (bodyBuf.length >= 4 && bodyBuf[0] === STREAM_FRAME_TAG) {
        parser.chunks.length = 0;
        parser.totalBytes = 0;
        const streamErr = meta.handshakeState !== 'ESTABLISHED'
          ? Object.assign(new SecurityError('Multiplexed stream frame received on unauthenticated connection'), { code: 'ERR_UNAUTHENTICATED_STREAM_FRAME' })
          : Object.assign(new SecurityError('Plaintext multiplexed stream frame rejected: stream frames must be AEAD-encrypted'), { code: 'ERR_PLAINTEXT_STREAM_FRAME' });
        this._failSocket(socket, streamErr);
        return;
      }

      // Reject pre-auth V8 deserialization fail-closed
      if (meta.handshakeState !== 'ESTABLISHED' && bodyBuf.length > 0 && (bodyBuf[0] === 0xff || bodyBuf[0] === 0x02)) {
        parser.chunks.length = 0;
        parser.totalBytes = 0;
        const v8Err = new SecurityError('Pre-auth V8 deserialization rejected');
        v8Err.code = 'ERR_PREAUTH_V8_REJECTED';
        this._failSocket(socket, v8Err);
        return;
      }

      let message;
      try {
        if (bodyBuf.length > 0 && (bodyBuf[0] === 0xff || bodyBuf[0] === 0x02)) {
          const payloadSlice = bodyBuf[0] === 0x02 ? bodyBuf.subarray(1) : bodyBuf;
          message = v8.deserialize(payloadSlice);
        } else {
          const rawSlice = (bodyBuf.length > 0 && bodyBuf[0] === 0x01) ? bodyBuf.subarray(1) : bodyBuf;
          message = JSON.parse(rawSlice.toString('utf8'));
        }
      } catch (err) {
        parser.chunks.length = 0;
        parser.totalBytes = 0;
        const parseErr = new SyntaxError(`Invalid wire frame: ${err.message}`);
        parseErr.code = 'ERR_INVALID_WIRE_JSON';
        this._failSocket(socket, parseErr);
        return;
      }

      if (!message || typeof message !== 'object' || Array.isArray(message)) {
        parser.chunks.length = 0;
        parser.totalBytes = 0;
        const shapeErr = new TypeError('Invalid wire frame: expected JSON object');
        shapeErr.code = 'ERR_INVALID_WIRE_FRAME';
        this._failSocket(socket, shapeErr);
        return;
      }

      this._handleWireFrame(socket, meta, message);
    }
  }

  _failSocket(socket, err) {
    const meta = this._socketMeta.get(socket);
    if (meta && meta.pendingHandshake) {
      const pending = meta.pendingHandshake;
      meta.pendingHandshake = null;
      clearTimeout(pending.timer);
      pending.reject(err);
    }
    if (meta && meta.inboundAuthTimer) {
      clearTimeout(meta.inboundAuthTimer);
      meta.inboundAuthTimer = null;
    }
    this._emitWireError(err, { socket, peerId: meta ? meta.peerId : null });
    if (!socket.destroyed) {
      socket.destroy();
    }
  }

  _handleSocketError(socket, meta, err) {
    if (meta.pendingHandshake) {
      const pending = meta.pendingHandshake;
      meta.pendingHandshake = null;
      clearTimeout(pending.timer);
      pending.reject(err);
    }
    this._emitWireError(err, { socket, peerId: meta.peerId });
  }

  _handleSocketClose(socket, meta) {
    if (meta.closed) {
      return;
    }
    meta.closed = true;
    meta.parser.chunks.length = 0;
    meta.parser.totalBytes = 0;
    meta.parser.expectedLength = null;

    if (meta.inboundAuthTimer) {
      clearTimeout(meta.inboundAuthTimer);
      meta.inboundAuthTimer = null;
    }

    if (meta.pendingHandshake) {
      const pending = meta.pendingHandshake;
      meta.pendingHandshake = null;
      clearTimeout(pending.timer);
      pending.reject(new SocketDestroyedError('Socket closed before handshake completed'));
    }

    if (meta.streams) {
      for (const stream of meta.streams.values()) {
        if (!stream.destroyed) {
          stream.destroy();
        }
      }
      meta.streams.clear();
    }

    this._sockets.delete(socket);

    const peerId = meta.peerId;
    if (peerId) {
      const peerEntry = this.peers.get(peerId);
      let remainingLiveSocket = null;
      if (peerEntry && peerEntry.socket === socket) {
        // Check if another established socket exists for the same peer
        for (const s of this._sockets) {
          const sMeta = this._socketMeta.get(s);
          if (sMeta && sMeta.peerId === peerId && sMeta.handshakeState === 'ESTABLISHED' && !s.destroyed) {
            remainingLiveSocket = sMeta;
            break;
          }
        }
        if (remainingLiveSocket) {
          this._storePeerSession(remainingLiveSocket, {
            peerId,
            publicKey: remainingLiveSocket.publicKey,
            identityPublicKey: remainingLiveSocket.identityPublicKey,
            sessionKey: remainingLiveSocket.sessionKey,
            epoch: remainingLiveSocket.epoch
          });
        } else {
          if (peerEntry.pendingRotation) {
            clearTimeout(peerEntry.pendingRotation.timer);
            peerEntry.pendingRotation.reject(new SocketDestroyedError('Peer disconnected during key rotation'));
            peerEntry.pendingRotation = null;
          }
          this.peers.delete(peerId);
          // Do not resetReplayState(peerId) across reconnects so replay protection persists across session flaps
        }
      }

      // Reject any pending shard requests waiting on this peer if no socket remains (or bound to this socket)
      for (const [requestId, pending] of this._pendingShards.entries()) {
        if (pending.peerId === peerId && (!remainingLiveSocket || pending.socket === socket)) {
          clearTimeout(pending.timer);
          this._pendingShards.delete(requestId);
          const err = new SocketDestroyedError(`Peer ${peerId} disconnected during shard dispatch`);
          err.code = 'ERR_PEER_DISCONNECTED';
          pending.reject(err);
        }
      }

      if (!remainingLiveSocket) {
        if (!this._closing && this.router && typeof this.router.handlePeerDisconnect === 'function') {
          this.router.handlePeerDisconnect(peerId);
        }
        this.emit('peerDisconnected', { peerId, socket });
      }
    }
  }

  async _sendEncryptedStreamFrame(socket, streamId, data = Buffer.allocUnsafe(0), flags = STREAM_FLAG_DATA, format = 'raw') {
    if (!socket || socket.destroyed || !socket.writable) {
      throw new SocketDestroyedError(`Cannot write to stream ${streamId}: socket closed`);
    }
    const meta = this._socketMeta.get(socket);
    if (!meta || meta.closed || meta.handshakeState !== 'ESTABLISHED') {
      throw new SocketDestroyedError(`Cannot write to stream ${streamId}: handshake not established`);
    }
    // Validate bounds and encode stream payload safely
    const encoded = P2PNode.encodeStreamFrame(streamId, data, flags, this.maxFrameSize, format);
    const payloadBuf = encoded.subarray(8);
    await this.sendEncryptedMessage(socket, 'STREAM_FRAME', {
      streamId,
      flags,
      format,
      dataB64: payloadBuf.length > 0 ? payloadBuf.toString('base64') : ''
    });
  }

  _handleEncryptedStreamPayload(socket, meta, framePayload) {
    if (!framePayload || typeof framePayload !== 'object') return;
    const { streamId, flags, dataB64 } = framePayload;
    if (!Number.isSafeInteger(streamId) || streamId < 0 || streamId > 0xffff) return;
    if (!Number.isSafeInteger(flags) || flags < 0 || flags > 0xff) return;
    const payloadData = (typeof dataB64 === 'string' && dataB64.length > 0)
      ? Buffer.from(dataB64, 'base64')
      : Buffer.allocUnsafe(0);
    this._handleStreamFrame(socket, meta, streamId, flags, payloadData);
  }

  _handleStreamFrame(socket, meta, streamId, flags, payloadData) {
    if (meta.closed || socket.destroyed) return;

    let stream = meta.streams.get(streamId);
    if (!stream) {
      if (flags & STREAM_FLAG_RST) {
        // Stream already gone or reset, ignore
        return;
      }
      if (meta.streams.size >= this.maxStreamsPerConnection) {
        const capErr = new MultiplexError(`Max streams per connection (${this.maxStreamsPerConnection}) exceeded`, 'ERR_MAX_STREAMS');
        this._emitWireError(capErr, { socket, peerId: meta.peerId, streamId });
        this._sendEncryptedStreamFrame(socket, streamId, Buffer.allocUnsafe(0), STREAM_FLAG_RST, 'raw').catch(() => {});
        return;
      }
      // Allocate inbound P2PStream
      stream = new P2PStream({
        streamId,
        node: this,
        socket,
        peerId: meta.peerId
      });
      meta.streams.set(streamId, stream);
      stream.on('close', () => {
        if (meta.streams.get(streamId) === stream) {
          meta.streams.delete(streamId);
        }
      });
      this.emit('stream', stream, { peerId: meta.peerId, socket, streamId });
    }

    if (flags & STREAM_FLAG_WINDOW_UPDATE) {
      if (payloadData.length >= 4) {
        const delta = payloadData.readUInt32BE(0);
        stream._grantSendWindow(delta);
      }
      return;
    }

    if (flags & STREAM_FLAG_RST) {
      stream._reset = true;
      meta.streams.delete(streamId);
      stream.destroy(new MultiplexError(`Stream ${streamId} reset by remote peer`, 'ERR_STREAM_RESET'));
      return;
    }

    if (flags & STREAM_FLAG_MSG) {
      // Decode structured message safely (never run v8.deserialize on unvalidated raw buffers without flag)
      let parsed = null;
      try {
        if (payloadData.length > 0 && (payloadData[0] === 0xff || payloadData[0] === 0x02)) {
          const slice = payloadData[0] === 0x02 ? payloadData.subarray(1) : payloadData;
          parsed = v8.deserialize(slice);
        } else {
          parsed = JSON.parse(payloadData.toString('utf8'));
        }
      } catch {
        parsed = payloadData;
      }
      const msgBytes = payloadData.length > 0 ? payloadData.length : 64;
      stream._recvConsumed += msgBytes;
      stream._maybeSendWindowUpdate();
      stream.emit('message', parsed);
      this.emit('streamMessage', { streamId, data: parsed, peerId: meta.peerId, socket });
    } else if (payloadData.length > 0) {
      stream._recvConsumed += payloadData.length;
      const canPushMore = stream.push(payloadData);
      if (canPushMore) {
        stream._maybeSendWindowUpdate();
      }
    }

    if (flags & STREAM_FLAG_FIN) {
      stream._remoteClosed = true;
      stream.push(null);
    }
  }

  /**
   * Creates or allocates a new multiplexed logical duplex stream over an existing connection.
   * Uses odd/even streamId parity (outbound=odd, inbound=even) when auto-assigning IDs.
   * @param {string | net.Socket} peerIdOrSocket
   * @param {object} [options]
   * @param {number} [options.streamId] Explicit stream ID (0-65535) or auto-assigned
   * @returns {P2PStream}
   */
  createStream(peerIdOrSocket, options = {}) {
    if (this._closing) {
      throw new Error('Cannot create stream: node is closing');
    }
    const resolved = this._resolvePeerTarget(peerIdOrSocket);
    if (resolved.error) {
      throw resolved.error;
    }
    const { peerId, socket } = resolved;
    const meta = this._socketMeta.get(socket);
    if (!meta || meta.closed || !socket || socket.destroyed || !socket.writable) {
      throw new SocketDestroyedError(`Cannot create stream on disconnected peer or socket`);
    }
    if (meta.streams.size >= this.maxStreamsPerConnection) {
      throw new MultiplexError(`Max streams per connection (${this.maxStreamsPerConnection}) exceeded`, 'ERR_MAX_STREAMS');
    }

    let streamId = options.streamId;
    if (streamId !== undefined) {
      if (!Number.isSafeInteger(streamId) || streamId < 0 || streamId > 0xffff) {
        throw new RangeError(`Invalid streamId (${streamId}): must be an integer between 0 and 65535`);
      }
      if (meta.streams.has(streamId)) {
        throw new MultiplexError(`Stream ID ${streamId} already active on this socket`, 'ERR_STREAM_EXISTS');
      }
    } else {
      // Auto-assign parity-separated streamId: outbound initiator uses odd IDs, inbound responder uses even IDs
      const isOutbound = meta.direction === 'outbound';
      let candidate = isOutbound ? meta.nextOddStreamId : meta.nextEvenStreamId;
      let attempts = 0;
      const maxSlots = 32768;
      while (meta.streams.has(candidate) && attempts < maxSlots) {
        candidate += 2;
        if (candidate > 0xffff) {
          candidate = isOutbound ? 1 : 2;
        }
        attempts++;
      }
      if (attempts >= maxSlots) {
        throw new MultiplexError('Exhausted stream ID space on connection', 'ERR_STREAM_EXHAUSTED');
      }
      let next = candidate + 2;
      if (next > 0xffff) next = isOutbound ? 1 : 2;
      if (isOutbound) {
        meta.nextOddStreamId = next;
      } else {
        meta.nextEvenStreamId = next;
      }
      streamId = candidate;
    }

    const stream = new P2PStream({
      streamId,
      node: this,
      socket,
      peerId,
      initialWindowBytes: options.initialWindowBytes,
      streamOptions: options
    });

    meta.streams.set(streamId, stream);
    stream.on('close', () => {
      if (meta.streams.get(streamId) === stream) {
        meta.streams.delete(streamId);
      }
    });

    return stream;
  }

  _consumeBandwidth(direction, bytes, socket = null, meta = null) {
    const limiter = this.bandwidthLimiter;
    if (!limiter) {
      return { allowed: true };
    }
    const canCheck = typeof limiter.canConsumeBandwidth === 'function'
      ? limiter.canConsumeBandwidth(direction, bytes)
      : true;
    const res = canCheck && typeof limiter.consumeBandwidth === 'function'
      ? limiter.consumeBandwidth(direction, bytes)
      : { allowed: canCheck, waitMs: 0 };
    if (!canCheck || (res && res.allowed === false)) {
      const waitMs = (res && typeof res.waitMs === 'number') ? res.waitMs : 0;
      const err = new BandwidthLimitError(
        `${direction === 'upload' ? 'Upload' : 'Download'} bandwidth limit exceeded (${bytes} bytes)`,
        { direction, bytes, waitMs }
      );
      this.emit('bandwidthExceeded', {
        direction,
        bytes,
        waitMs,
        socket,
        peerId: meta ? meta.peerId : null
      });
      return { allowed: false, error: err };
    }
    return { allowed: true };
  }

  _recordRouterTransfer(peerId, stats) {
    if (!peerId || !this.router || typeof this.router.recordPeerTransfer !== 'function') {
      return;
    }
    if (this.router.peerTable && !this.router.peerTable.has(peerId)) {
      return;
    }
    try {
      this.router.recordPeerTransfer(peerId, stats);
    } catch {
      // Ignore unregistered peer metrics errors
    }
  }

  _writeFrame(socket, payload, format) {
    return new Promise((resolve, reject) => {
      if (!socket || socket.destroyed || !socket.writable) {
        reject(new SocketDestroyedError('Cannot write to closed or destroyed socket'));
        return;
      }

      let frame;
      try {
        frame = this.encodeFrame(payload, format);
      } catch (err) {
        reject(err);
        return;
      }

      const meta = this._socketMeta.get(socket);
      const uploadCheck = this._consumeBandwidth('upload', frame.length, socket, meta);
      if (!uploadCheck.allowed) {
        reject(uploadCheck.error);
        return;
      }
      if (meta && meta.peerId) {
        this._recordRouterTransfer(meta.peerId, { bytesUp: frame.length });
      }

      try {
        socket.write(frame, (err) => {
          if (err) {
            reject(err);
          } else {
            resolve();
          }
        });
      } catch (err) {
        reject(err);
      }
    });
  }

  _validateHandshakeTimestampAndNonce(msg) {
    if (typeof msg.nodeId !== 'string' || !msg.nodeId) {
      return { ok: false, error: new TypeError('Invalid handshake nodeId: must be a non-empty string') };
    }
    if (typeof msg.publicKey !== 'string' || !msg.publicKey) {
      return { ok: false, error: new TypeError('Invalid handshake publicKey: must be a non-empty string') };
    }
    if (!Number.isSafeInteger(msg.epoch) || msg.epoch < 0) {
      return { ok: false, error: new RangeError('Invalid handshake epoch: must be a non-negative safe integer') };
    }
    if (typeof msg.timestamp !== 'number' || !Number.isSafeInteger(msg.timestamp) || msg.timestamp <= 0) {
      return { ok: false, error: new RangeError('Invalid handshake timestamp: must be a positive safe integer') };
    }

    const drift = Math.abs(this._now() - msg.timestamp);
    const maxDrift = this._maxDriftMs();
    if (drift > maxDrift) {
      return {
        ok: false,
        error: new Error(`Handshake timestamp drift (${drift}ms) exceeds tolerance (${maxDrift}ms)`)
      };
    }

    const validNonce =
      (typeof msg.nonce === 'string' && msg.nonce.length > 0) ||
      (typeof msg.nonce === 'number' && Number.isSafeInteger(msg.nonce) && msg.nonce > 0);
    if (!validNonce) {
      return { ok: false, error: new TypeError('Invalid handshake nonce') };
    }

    const nonceKey = `${msg.nodeId}:${String(msg.nonce)}`;
    if (this._seenHandshakeNonces.has(nonceKey)) {
      return { ok: false, error: new Error('Replayed handshake nonce detected') };
    }

    this._recordHandshakeNonce(msg.nodeId, msg.nonce);

    return { ok: true };
  }

  _recordHandshakeNonce(nodeId, nonce) {
    const now = this._now();
    const maxDrift = this._maxDriftMs();
    const nonceKey = `${nodeId}:${String(nonce)}`;
    this._seenHandshakeNonces.set(nonceKey, now);
    if (this._seenHandshakeNonces.size > MAX_SEEN_HANDSHAKE_NONCES) {
      for (const [k, ts] of this._seenHandshakeNonces.entries()) {
        if (now - ts > maxDrift) {
          this._seenHandshakeNonces.delete(k);
        }
        if (this._seenHandshakeNonces.size <= MAX_SEEN_HANDSHAKE_NONCES) break;
      }
      while (this._seenHandshakeNonces.size > MAX_SEEN_HANDSHAKE_NONCES) {
        const oldest = this._seenHandshakeNonces.keys().next().value;
        this._seenHandshakeNonces.delete(oldest);
      }
    }
  }

  _generateEphemeralX25519() {
    const kp = crypto.generateKeyPairSync('x25519');
    return {
      privateKey: kp.privateKey,
      publicKeyHex: kp.publicKey.export({ type: 'spki', format: 'der' }).toString('hex')
    };
  }

  _pinPeerKeys(nodeId, publicKey, identityPublicKey) {
    const existing = this.pinnedPeerKeys.get(nodeId);
    if (existing) {
      const pinnedPub = typeof existing === 'string' ? existing : existing.publicKey;
      const pinnedIdPub = typeof existing === 'object' && existing ? existing.identityPublicKey : null;
      if (pinnedPub !== publicKey) {
        return { ok: false, error: new Error(`Handshake failed: TOFU key mismatch for peer ${nodeId}`) };
      }
      if (pinnedIdPub && identityPublicKey && pinnedIdPub !== identityPublicKey) {
        return { ok: false, error: new Error(`Handshake failed: TOFU Ed25519 identity key mismatch for peer ${nodeId}`) };
      }
      // Refresh LRU position
      this.pinnedPeerKeys.delete(nodeId);
      this.pinnedPeerKeys.set(nodeId, { publicKey, identityPublicKey: identityPublicKey || pinnedIdPub || null });
      return { ok: true };
    }
    while (this.pinnedPeerKeys.size >= this.maxPinnedPeerKeys) {
      const oldest = this.pinnedPeerKeys.keys().next().value;
      if (oldest === undefined) break;
      this.pinnedPeerKeys.delete(oldest);
    }
    this.pinnedPeerKeys.set(nodeId, { publicKey, identityPublicKey: identityPublicKey || null });
    return { ok: true };
  }

  _deriveEpochSessionKey(peerPublicKey, epoch, connectionSalt) {
    const opts = {
      epoch,
      info: `open-side-v1-session-key-epoch:${epoch}`
    };
    if (connectionSalt) {
      opts.salt = connectionSalt;
    }
    return this.crypto.deriveSessionKey(peerPublicKey, opts);
  }

  _deriveHandshakeSessionKey(meta, msg, agreedEpoch, localNonce, peerNonce) {
    const staticDerived = this.crypto.deriveSessionKey(msg.publicKey, {
      epoch: agreedEpoch,
      info: `open-side-v1-session-key-epoch:${agreedEpoch}`
    });

    if (!meta.localEphemeralX25519 || !msg.ephemeralX25519PublicKey) {
      if (this.requireEphemeralKey) {
        if (Buffer.isBuffer(staticDerived)) staticDerived.fill(0);
        throw new Error('Missing ephemeral X25519 key: forward secrecy required');
      }
      return staticDerived;
    }

    let ephemeralSecret;
    let ikm;
    try {
      const peerDer = Buffer.from(String(msg.ephemeralX25519PublicKey), 'hex');
      const peerPubObj = crypto.createPublicKey({ key: peerDer, format: 'der', type: 'spki' });
      if (peerPubObj.asymmetricKeyType !== 'x25519') {
        throw new Error('Invalid ephemeral key type: expected x25519');
      }
      ephemeralSecret = crypto.diffieHellman({
        privateKey: meta.localEphemeralX25519.privateKey,
        publicKey: peerPubObj
      });
      ikm = Buffer.concat([ephemeralSecret, staticDerived]);
      const nonces = [String(localNonce || ''), String(peerNonce || '')].sort();
      const ephs = [meta.localEphemeralX25519.publicKeyHex, String(msg.ephemeralX25519PublicKey)].sort();
      const salt = crypto.createHash('sha512').update(`${nonces.join(':')}|${ephs.join(':')}`, 'utf8').digest();
      const info = Buffer.from(`open-side-v2-session-key-epoch:${agreedEpoch}`, 'utf8');
      return Buffer.from(crypto.hkdfSync('sha512', ikm, salt, info, 32));
    } finally {
      if (Buffer.isBuffer(staticDerived)) staticDerived.fill(0);
      if (Buffer.isBuffer(ephemeralSecret)) ephemeralSecret.fill(0);
      if (Buffer.isBuffer(ikm)) ikm.fill(0);
    }
  }

  _deriveRekeySessionKey(currentSessionKey, localNextEph, peerNextEphHex, targetEpoch) {
    let ephSecret;
    try {
      const peerDer = Buffer.from(String(peerNextEphHex), 'hex');
      const peerPubObj = crypto.createPublicKey({ key: peerDer, format: 'der', type: 'spki' });
      if (peerPubObj.asymmetricKeyType !== 'x25519') {
        throw new Error('Invalid rekey ephemeral key type: expected x25519');
      }
      ephSecret = crypto.diffieHellman({
        privateKey: localNextEph.privateKey,
        publicKey: peerPubObj
      });
      const info = Buffer.from(`open-side-v2-rekey-epoch:${targetEpoch}`, 'utf8');
      return Buffer.from(crypto.hkdfSync('sha512', ephSecret, currentSessionKey, info, 32));
    } finally {
      if (Buffer.isBuffer(ephSecret)) ephSecret.fill(0);
    }
  }

  _storePeerSession(meta, { peerId, publicKey, identityPublicKey, sessionKey, epoch }) {
    meta.handshakeState = 'ESTABLISHED';
    meta.peerId = peerId;
    meta.publicKey = publicKey;
    meta.identityPublicKey = identityPublicKey || meta.identityPublicKey || null;
    meta.sessionKey = sessionKey;
    meta.epoch = epoch;

    if (meta.inboundAuthTimer) {
      clearTimeout(meta.inboundAuthTimer);
      meta.inboundAuthTimer = null;
    }

    const newEntry = {
      peerId,
      nodeId: peerId,
      publicKey,
      identityPublicKey: meta.identityPublicKey,
      sessionKey,
      epoch,
      socket: meta.socket,
      endpoint: meta.endpoint,
      state: 'ESTABLISHED',
      direction: meta.direction,
      connectedAt: this._now(),
      pendingRotation: null,
      choked: false,
      peerChoking: false,
      interested: false,
      bitfield: null
    };

    const existing = this.peers.get(peerId);
    if (!existing || !existing.socket || existing.socket.destroyed || existing.socket === meta.socket) {
      this.peers.set(peerId, newEntry);
      return;
    }

    if (existing.publicKey !== publicKey) {
      throw new Error(`Cannot overwrite active established peer ${peerId} with different public key`);
    }

    // Deterministic tie-breaking for simultaneous bidirectional connections (T2.F27.03):
    // Higher nodeId prefers its outbound connection; lower nodeId prefers its inbound connection.
    const preferredDirection = this.nodeId > peerId ? 'outbound' : 'inbound';
    if (meta.direction === preferredDirection && existing.direction !== preferredDirection) {
      this.peers.set(peerId, newEntry);
    }
  }

  _handleWireFrame(socket, meta, frame) {
    if (frame.kind === 'ENCRYPTED') {
      if (meta.handshakeState !== 'ESTABLISHED') {
        this._failSocket(socket, new Error('Fail-closed: received ENCRYPTED frame before handshake completed'));
        return;
      }
      this._handleEncryptedFrame(socket, meta, frame);
      return;
    }

    if (frame.type === 'HANDSHAKE') {
      this._handleIncomingHandshake(socket, meta, frame);
      return;
    }

    if (frame.type === 'HANDSHAKE_ACK') {
      this._handleIncomingHandshakeAck(socket, meta, frame);
      return;
    }

    if (meta.handshakeState !== 'ESTABLISHED') {
      this._failSocket(
        socket,
        new Error(`Fail-closed: unexpected unauthenticated frame type '${String(frame.type || frame.kind)}'`)
      );
      return;
    }

    this._failSocket(
      socket,
      new Error(`Fail-closed: unencrypted control frame '${String(frame.type || frame.kind)}' rejected on established session`)
    );
  }

  _handleIncomingHandshake(socket, meta, msg) {
    if (meta.handshakeState === 'ESTABLISHED') {
      this._failSocket(socket, new Error('Unexpected HANDSHAKE on already established socket'));
      return;
    }

    if (msg && (msg.nodeId === this.nodeId || msg.publicKey === this.crypto.publicKey)) {
      this._failSocket(socket, new Error('Handshake self-reflection rejected: remote nodeId equals local nodeId'));
      return;
    }

    const pending = meta.pendingHandshake;
    if (pending && pending.expectedPeerPublicKey && msg.publicKey !== pending.expectedPeerPublicKey) {
      this._failSocket(socket, new Error('Handshake failed: peer public key does not match expectedPeerPublicKey'));
      return;
    }

    const expectedNodeId = crypto.createHash('sha256').update(String(msg && msg.publicKey ? msg.publicKey : '')).digest('hex').slice(0, 40);
    if (!msg || msg.nodeId !== expectedNodeId) {
      this._failSocket(socket, new Error(`Handshake failed: nodeId mismatch with sha256(publicKey): ${msg ? msg.nodeId : 'null'} !== ${expectedNodeId}`));
      return;
    }

    const validation = this._validateHandshakeTimestampAndNonce(msg);
    if (!validation.ok) {
      this._failSocket(socket, validation.error);
      return;
    }

    if (this.requireHandshakeSignature && (!msg.signature || !msg.identityPublicKey)) {
      this._failSocket(socket, new Error('Handshake failed: mandatory Ed25519 identity signature missing'));
      return;
    }

    if (msg.signature && msg.identityPublicKey && this.crypto && typeof this.crypto.verifyAttestation === 'function') {
      const boundTranscript = `${msg.nodeId}:${msg.publicKey}:${msg.identityPublicKey}:${msg.ephemeralX25519PublicKey || ''}:${msg.epoch}:${msg.timestamp}:${msg.nonce}`;
      const valid = this.crypto.verifyAttestation(boundTranscript, undefined, msg.signature, msg.identityPublicKey);
      if (!valid) {
        this._failSocket(socket, new Error('Handshake failed: invalid Ed25519 transcript signature'));
        return;
      }
    }

    // TOFU (Trust-On-First-Use) Key Pinning binding nodeId <-> (publicKey, identityPublicKey)
    const pinCheck = this._pinPeerKeys(msg.nodeId, msg.publicKey, msg.identityPublicKey || null);
    if (!pinCheck.ok) {
      this._failSocket(socket, pinCheck.error);
      return;
    }

    let agreedEpoch = msg.epoch;
    if (pending && pending.epoch !== msg.epoch) {
      agreedEpoch = msg.nodeId > this.nodeId ? msg.epoch : pending.epoch;
    }

    if (!meta.localEphemeralX25519) {
      meta.localEphemeralX25519 = this._generateEphemeralX25519();
    }
    const ackNonce = crypto.randomBytes(16).toString('hex');
    const localNonceForKey = (pending && meta.localHandshakeNonce) ? meta.localHandshakeNonce : ackNonce;

    let sessionKey;
    try {
      sessionKey = this._deriveHandshakeSessionKey(meta, msg, agreedEpoch, localNonceForKey, msg.nonce);
    } catch (err) {
      this._failSocket(socket, err);
      return;
    }

    const ack = {
      type: 'HANDSHAKE_ACK',
      nodeId: this.nodeId,
      publicKey: this.crypto.publicKey,
      identityPublicKey: this.crypto.identityPublicKeyHex,
      ephemeralX25519PublicKey: meta.localEphemeralX25519.publicKeyHex,
      peerNonce: msg.nonce,
      peerEphemeralX25519PublicKey: msg.ephemeralX25519PublicKey || '',
      epoch: agreedEpoch,
      timestamp: this._now(),
      nonce: ackNonce
    };
    if (this.crypto && typeof this.crypto.signAttestation === 'function') {
      const transcript = `${ack.nodeId}:${ack.publicKey}:${ack.identityPublicKey}:${ack.ephemeralX25519PublicKey}:${ack.epoch}:${ack.timestamp}:${ack.nonce}:${ack.peerNonce}:${ack.peerEphemeralX25519PublicKey}`;
      ack.signature = this.crypto.signAttestation(transcript);
    }

    this._writeFrame(socket, ack, 'json').catch((err) => {
      this._failSocket(socket, err);
    });

    this._storePeerSession(meta, {
      peerId: msg.nodeId,
      publicKey: msg.publicKey,
      identityPublicKey: msg.identityPublicKey || null,
      sessionKey,
      epoch: agreedEpoch
    });

    this.emit('peerConnected', {
      peerId: msg.nodeId,
      publicKey: msg.publicKey,
      identityPublicKey: msg.identityPublicKey || null,
      epoch: agreedEpoch,
      socket
    });

    if (pending) {
      meta.pendingHandshake = null;
      clearTimeout(pending.timer);
      pending.resolve(sessionKey);
    }
  }

  _handleIncomingHandshakeAck(socket, meta, msg) {
    // If simultaneous handshake on same socket already promoted state via HANDSHAKE, ignore duplicate ACK for same peer
    if (meta.handshakeState === 'ESTABLISHED') {
      if (msg.nodeId === meta.peerId && msg.publicKey === meta.publicKey && msg.epoch === meta.epoch) {
        return;
      }
      this._failSocket(socket, new Error('Mismatched HANDSHAKE_ACK on established socket'));
      return;
    }

    const pending = meta.pendingHandshake;
    if (!pending) {
      this._failSocket(socket, new Error('Unexpected HANDSHAKE_ACK without pending handshake'));
      return;
    }

    if (pending.expectedPeerPublicKey && msg.publicKey !== pending.expectedPeerPublicKey) {
      this._failSocket(socket, new Error('Handshake failed: peer public key does not match expectedPeerPublicKey'));
      return;
    }

    if (msg && (msg.nodeId === this.nodeId || msg.publicKey === this.crypto.publicKey)) {
      this._failSocket(socket, new Error('Handshake ACK self-reflection rejected: remote nodeId equals local nodeId'));
      return;
    }

    const expectedNodeId = crypto.createHash('sha256').update(String(msg && msg.publicKey ? msg.publicKey : '')).digest('hex').slice(0, 40);
    if (!msg || msg.nodeId !== expectedNodeId) {
      this._failSocket(socket, new Error(`Handshake ACK failed: nodeId mismatch with sha256(publicKey): ${msg ? msg.nodeId : 'null'} !== ${expectedNodeId}`));
      return;
    }

    const validation = this._validateHandshakeTimestampAndNonce(msg);
    if (!validation.ok) {
      this._failSocket(socket, validation.error);
      return;
    }

    if (msg.peerNonce !== undefined && msg.peerNonce !== meta.localHandshakeNonce) {
      this._failSocket(socket, new Error('Handshake ACK failed: peerNonce challenge mismatch'));
      return;
    }
    if (
      msg.peerEphemeralX25519PublicKey !== undefined &&
      meta.localEphemeralX25519 &&
      msg.peerEphemeralX25519PublicKey !== meta.localEphemeralX25519.publicKeyHex
    ) {
      this._failSocket(socket, new Error('Handshake ACK failed: peerEphemeralX25519PublicKey binding mismatch'));
      return;
    }

    if (this.requireHandshakeSignature && (!msg.signature || !msg.identityPublicKey)) {
      this._failSocket(socket, new Error('Handshake failed: mandatory Ed25519 identity signature missing'));
      return;
    }

    if (msg.signature && msg.identityPublicKey && this.crypto && typeof this.crypto.verifyAttestation === 'function') {
      const boundAckTranscript = `${msg.nodeId}:${msg.publicKey}:${msg.identityPublicKey}:${msg.ephemeralX25519PublicKey || ''}:${msg.epoch}:${msg.timestamp}:${msg.nonce}:${msg.peerNonce || ''}:${msg.peerEphemeralX25519PublicKey || ''}`;
      const valid = this.crypto.verifyAttestation(boundAckTranscript, undefined, msg.signature, msg.identityPublicKey);
      if (!valid) {
        this._failSocket(socket, new Error('Handshake failed: invalid Ed25519 transcript signature'));
        return;
      }
    }

    // TOFU (Trust-On-First-Use) Key Pinning binding nodeId <-> (publicKey, identityPublicKey)
    const pinCheck = this._pinPeerKeys(msg.nodeId, msg.publicKey, msg.identityPublicKey || null);
    if (!pinCheck.ok) {
      this._failSocket(socket, pinCheck.error);
      return;
    }

    if (msg.epoch !== pending.epoch) {
      this._failSocket(socket, new Error(`Handshake epoch mismatch: expected ${pending.epoch}, got ${msg.epoch}`));
      return;
    }

    let sessionKey;
    try {
      sessionKey = this._deriveHandshakeSessionKey(meta, msg, pending.epoch, meta.localHandshakeNonce, msg.nonce);
    } catch (err) {
      this._failSocket(socket, err);
      return;
    }

    this._storePeerSession(meta, {
      peerId: msg.nodeId,
      publicKey: msg.publicKey,
      identityPublicKey: msg.identityPublicKey || null,
      sessionKey,
      epoch: pending.epoch
    });

    meta.pendingHandshake = null;
    clearTimeout(pending.timer);

    this.emit('peerConnected', {
      peerId: msg.nodeId,
      publicKey: msg.publicKey,
      identityPublicKey: msg.identityPublicKey || null,
      epoch: pending.epoch,
      socket
    });

    pending.resolve(sessionKey);
  }

  /**
   * Executes a live 2-way ephemeral X25519 + static ECDH + HKDF-SHA512 handshake over a connected socket.
   * @param {net.Socket} socket
   * @param {string} [expectedPeerPublicKey]
   * @param {object} [options]
   * @returns {Promise<Buffer>} Derived 32-byte session key
   */
  initiateHandshake(socket, expectedPeerPublicKey, options = {}) {
    if (!socket || typeof socket.write !== 'function') {
      return Promise.reject(new TypeError('Invalid socket: expected net.Socket'));
    }
    if (socket.destroyed) {
      return Promise.reject(new SocketDestroyedError('Cannot initiate handshake on destroyed socket'));
    }
    if (expectedPeerPublicKey !== undefined && expectedPeerPublicKey !== null && typeof expectedPeerPublicKey !== 'string') {
      return Promise.reject(new TypeError('Invalid expectedPeerPublicKey: must be a string'));
    }
    if (expectedPeerPublicKey && expectedPeerPublicKey === this.crypto.publicKey) {
      return Promise.reject(new Error('Handshake self-reflection rejected: cannot initiate handshake with own public key'));
    }

    let meta = this._socketMeta.get(socket);
    if (!meta) {
      meta = this._setupSocket(socket, { direction: 'outbound', endpoint: null });
    }
    if (meta.handshakeState === 'ESTABLISHED') {
      if (expectedPeerPublicKey && meta.publicKey !== expectedPeerPublicKey) {
        const mismatchErr = new Error('Peer public key mismatch on established socket');
        this._failSocket(socket, mismatchErr);
        return Promise.reject(mismatchErr);
      }
      return Promise.resolve(meta.sessionKey);
    }
    if (meta.pendingHandshake) {
      return Promise.reject(new Error('Handshake already in progress on this socket'));
    }

    const epoch = options.epoch !== undefined ? options.epoch : 1;
    if (!Number.isSafeInteger(epoch) || epoch < 0) {
      return Promise.reject(new RangeError('Invalid handshake epoch: must be a non-negative safe integer'));
    }
    const timeoutMs = options.timeoutMs !== undefined ? options.timeoutMs : this.handshakeTimeoutMs;

    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        if (meta.pendingHandshake) {
          const timeoutErr = new HandshakeTimeoutError(`Handshake timed out after ${timeoutMs}ms`);
          this._failSocket(socket, timeoutErr);
        }
      }, timeoutMs);
      if (typeof timer.unref === 'function') {
        timer.unref();
      }

      meta.localEphemeralX25519 = this._generateEphemeralX25519();
      const hsNonce = crypto.randomBytes(16).toString('hex');
      meta.localHandshakeNonce = hsNonce;

      meta.pendingHandshake = {
        epoch,
        expectedPeerPublicKey: expectedPeerPublicKey || null,
        resolve,
        reject,
        timer
      };

      const handshakeFrame = {
        type: 'HANDSHAKE',
        nodeId: this.nodeId,
        publicKey: this.crypto.publicKey,
        identityPublicKey: this.crypto.identityPublicKeyHex,
        ephemeralX25519PublicKey: meta.localEphemeralX25519.publicKeyHex,
        epoch,
        timestamp: this._now(),
        nonce: hsNonce
      };
      if (this.crypto && typeof this.crypto.signAttestation === 'function') {
        const transcript = `${handshakeFrame.nodeId}:${handshakeFrame.publicKey}:${handshakeFrame.identityPublicKey}:${handshakeFrame.ephemeralX25519PublicKey}:${handshakeFrame.epoch}:${handshakeFrame.timestamp}:${handshakeFrame.nonce}`;
        handshakeFrame.signature = this.crypto.signAttestation(transcript);
      }

      this._recordHandshakeNonce(this.nodeId, handshakeFrame.nonce);

      this._writeFrame(socket, handshakeFrame, 'json').catch((err) => {
        if (meta.pendingHandshake) {
          this._failSocket(socket, err);
        }
      });
    });
  }

  /**
   * Returns the established 32-byte HKDF-SHA512 session key for a peer, or null.
   * @param {string} peerId
   * @returns {Buffer | null}
   */
  getSessionKey(peerId) {
    const peer = this.peers.get(peerId);
    return peer ? peer.sessionKey : null;
  }

  /**
   * Returns peer connection metadata for a connected peer, or null.
   * @param {string} peerId
   * @returns {object | null}
   */
  getPeer(peerId) {
    return this.peers.get(peerId) || null;
  }

  _resolvePeerTarget(peerIdOrSocket) {
    if (typeof peerIdOrSocket === 'string') {
      const peer = this.peers.get(peerIdOrSocket);
      if (!peer) {
        return { error: new Error(`Unknown or unconnected peer: ${peerIdOrSocket}`) };
      }
      return { peerId: peerIdOrSocket, peer, socket: peer.socket };
    }
    if (peerIdOrSocket && typeof peerIdOrSocket.write === 'function') {
      const meta = this._socketMeta.get(peerIdOrSocket);
      if (!meta || !meta.peerId || meta.handshakeState !== 'ESTABLISHED') {
        return { error: new Error('Cannot send encrypted message: socket handshake is not established') };
      }
      const peer = this.peers.get(meta.peerId);
      const sessionObj = peer && peer.socket === peerIdOrSocket
        ? peer
        : {
            peerId: meta.peerId,
            publicKey: meta.publicKey,
            sessionKey: meta.sessionKey,
            epoch: meta.epoch,
            socket: peerIdOrSocket,
            state: meta.handshakeState
          };
      return { peerId: meta.peerId, peer: sessionObj, socket: peerIdOrSocket };
    }
    return { error: new TypeError('Invalid target: must be a peerId string or established net.Socket') };
  }

  /**
   * Encrypts and sends a framed AES-256-GCM message bound with AAD and monotonic sequence nonce.
   * Encapsulates senderId, msgType, and epoch inside the ciphertext with optional bucketed padding.
   * @param {string | net.Socket} peerIdOrSocket
   * @param {string} type
   * @param {any} payload
   * @returns {Promise<void>}
   */
  async sendEncryptedMessage(peerIdOrSocket, type, payload = null) {
    if (typeof type !== 'string' || !type) {
      throw new TypeError('Invalid message type: must be a non-empty string');
    }

    const resolved = this._resolvePeerTarget(peerIdOrSocket);
    if (resolved.error) {
      throw resolved.error;
    }

    const { peerId, peer, socket } = resolved;
    if (peer.state !== 'ESTABLISHED' || !Buffer.isBuffer(peer.sessionKey)) {
      throw new Error(`Peer session not established for ${peerId}`);
    }
    if (!socket || socket.destroyed || !socket.writable) {
      throw new SocketDestroyedError(`Cannot send to peer ${peerId}: socket is destroyed`);
    }

    const inner = {
      senderId: this.nodeId,
      type,
      payload,
      epoch: peer.epoch
    };

    if (this.paddingBucketBytes > 0) {
      const baseLen = Buffer.byteLength(JSON.stringify(inner), 'utf8');
      const bucket = this.paddingBucketBytes;
      const targetLen = Math.ceil((baseLen + 10) / bucket) * bucket;
      const padLen = Math.max(0, targetLen - baseLen - 9);
      if (padLen > 0) {
        inner.pad = 'p'.repeat(padLen);
      }
    }

    const aad = `${this.nodeId}:${peerId}:${peer.epoch}`;
    const packet = this.crypto.encryptShard(inner, peer.sessionKey, { aad });
    // Strip plaintext aad from wire packet so no metadata leaks outside ciphertext
    const { aad: _omittedAad, ...wirePacket } = packet;

    const wireFrame = {
      kind: 'ENCRYPTED',
      packet: wirePacket
    };

    await this._writeFrame(socket, wireFrame);
  }

  /**
   * Initiates authenticated ephemeral X25519 session key rotation with a connected peer,
   * bumping epoch and deriving a forward-secret HKDF-SHA512 session key once acknowledged.
   * @param {string} peerId
   * @param {number} [newEpoch]
   * @param {object} [options]
   * @returns {Promise<Buffer>}
   */
  async rotateSessionKey(peerId, newEpoch, options = {}) {
    const peer = this.peers.get(peerId);
    if (!peer || peer.state !== 'ESTABLISHED') {
      throw new Error(`Cannot rotate key: peer ${peerId} is not established`);
    }
    if (peer.pendingRotation) {
      throw new Error(`Key rotation already in progress for peer ${peerId}`);
    }

    const nextEpoch = newEpoch !== undefined ? newEpoch : peer.epoch + 1;
    if (!Number.isSafeInteger(nextEpoch) || nextEpoch <= peer.epoch) {
      throw new RangeError(`Invalid newEpoch (${nextEpoch}): must be a safe integer greater than current epoch (${peer.epoch})`);
    }

    const localNextEph = this._generateEphemeralX25519();
    const timeoutMs = options.timeoutMs !== undefined ? options.timeoutMs : this.handshakeTimeoutMs;

    const ackPromise = new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        if (peer.pendingRotation && peer.pendingRotation.epoch === nextEpoch) {
          peer.pendingRotation = null;
          reject(new HandshakeTimeoutError(`Key rotation timed out after ${timeoutMs}ms`));
        }
      }, timeoutMs);
      if (typeof timer.unref === 'function') {
        timer.unref();
      }

      peer.pendingRotation = {
        epoch: nextEpoch,
        localEphemeral: localNextEph,
        previousSessionKey: peer.sessionKey,
        previousEpoch: peer.epoch,
        resolve,
        reject,
        timer
      };
    });
    ackPromise.catch(() => {});

    try {
      await this.sendEncryptedMessage(peerId, 'KEY_ROTATE', {
        nextEpoch,
        epoch: nextEpoch,
        ephemeralX25519PublicKey: localNextEph.publicKeyHex,
        requestAck: true,
        timestamp: this._now()
      });
    } catch (err) {
      if (peer.pendingRotation && peer.pendingRotation.epoch === nextEpoch) {
        clearTimeout(peer.pendingRotation.timer);
        peer.pendingRotation = null;
      }
      throw err;
    }

    return ackPromise;
  }

  _handleEncryptedFrame(socket, meta, frame) {
    const rejectEncrypted = (err) => {
      const errSender = frame.senderId || meta.peerId;
      if (/Anti-replay|Replay detected|Timestamp/i.test(err.message)) {
        this.emit('replayRejected', { senderId: errSender, error: err, frame, socket });
      }
      this._emitWireError(err, { socket, frame, senderId: errSender });
      if (this.destroyOnTamper && !socket.destroyed) {
        socket.destroy();
      }
    };

    if (!frame.packet || typeof frame.packet !== 'object') {
      rejectEncrypted(new TypeError('Missing encrypted packet in wire frame'));
      return;
    }

    const senderId = meta.peerId;
    if (frame.senderId !== undefined && (typeof frame.senderId !== 'string' || !frame.senderId || frame.senderId !== senderId)) {
      rejectEncrypted(new Error('Invalid senderId in encrypted wire frame'));
      return;
    }
    if (frame.msgType !== undefined && (typeof frame.msgType !== 'string' || !frame.msgType)) {
      rejectEncrypted(new TypeError('Invalid msgType in encrypted wire frame'));
      return;
    }
    if (frame.epoch !== undefined) {
      if (!Number.isSafeInteger(frame.epoch) || frame.epoch < 0) {
        rejectEncrypted(new RangeError('Invalid epoch in encrypted wire frame'));
        return;
      }
      if (frame.packet.epoch !== undefined && frame.packet.epoch !== frame.epoch) {
        rejectEncrypted(new Error('Encrypted packet epoch mismatch with wire frame epoch'));
        return;
      }
    }

    const peer = this.peers.get(senderId);
    const activeEpoch = peer && peer.socket === socket ? peer.epoch : meta.epoch;
    const activeKey = peer && peer.socket === socket ? peer.sessionKey : meta.sessionKey;
    const now = this._now();

    let decrypted = null;
    let usedEpoch = activeEpoch;
    let usedKey = activeKey;

    if (frame.epoch !== undefined) {
      // Explicit legacy outer epoch field path
      if (frame.epoch !== activeEpoch) {
        if (meta.previousSession && now <= meta.previousSession.expiresAt && frame.epoch === meta.previousSession.epoch) {
          usedEpoch = meta.previousSession.epoch;
          usedKey = meta.previousSession.sessionKey;
        } else {
          rejectEncrypted(new Error(`Epoch mismatch: expected ${activeEpoch}, got ${frame.epoch}`));
          return;
        }
      }
      const aadCandidates = frame.msgType !== undefined
        ? [`${senderId}:${this.nodeId}:${frame.msgType}`, `${senderId}:${this.nodeId}:${usedEpoch}`]
        : [`${senderId}:${this.nodeId}:${usedEpoch}`];

      let lastErr;
      for (const aad of aadCandidates) {
        try {
          decrypted = this.crypto.decryptShard(frame.packet, usedKey, {
            validateReplay: true,
            senderId,
            aad
          });
          break;
        } catch (err) {
          lastErr = err;
          if (/Anti-replay|Replay detected|Timestamp/i.test(err.message)) {
            break;
          }
        }
      }
      if (!decrypted) {
        rejectEncrypted(lastErr);
        return;
      }
    } else {
      // Zero-metadata encapsulated wire format: try active session key, then dual-epoch grace session if active
      try {
        decrypted = this.crypto.decryptShard(frame.packet, activeKey, {
          validateReplay: true,
          senderId,
          aad: `${senderId}:${this.nodeId}:${activeEpoch}`
        });
        usedEpoch = activeEpoch;
        usedKey = activeKey;
      } catch (primaryErr) {
        if (
          meta.previousSession &&
          now <= meta.previousSession.expiresAt &&
          !/Anti-replay|Replay detected|Timestamp/i.test(primaryErr.message)
        ) {
          try {
            decrypted = this.crypto.decryptShard(frame.packet, meta.previousSession.sessionKey, {
              validateReplay: true,
              senderId,
              aad: `${senderId}:${this.nodeId}:${meta.previousSession.epoch}`
            });
            usedEpoch = meta.previousSession.epoch;
            usedKey = meta.previousSession.sessionKey;
          } catch (graceErr) {
            rejectEncrypted(graceErr);
            return;
          }
        } else {
          rejectEncrypted(primaryErr);
          return;
        }
      }
    }

    if (!decrypted || typeof decrypted !== 'object' || typeof decrypted.type !== 'string' || !decrypted.type) {
      rejectEncrypted(new Error('Invalid decrypted message structure'));
      return;
    }
    if (frame.msgType !== undefined && decrypted.type !== frame.msgType) {
      rejectEncrypted(new Error('Inner decrypted message type mismatch with wire frame msgType'));
      return;
    }
    if (decrypted.senderId !== undefined && decrypted.senderId !== senderId) {
      rejectEncrypted(new Error('Inner decrypted senderId mismatch with authenticated socket'));
      return;
    }
    if (decrypted.epoch !== undefined && decrypted.epoch !== usedEpoch) {
      rejectEncrypted(new Error(`Inner decrypted epoch (${decrypted.epoch}) mismatch with active epoch (${usedEpoch})`));
      return;
    }

    // Once peer proves it has switched to activeEpoch, immediately close dual-epoch grace window
    if (usedEpoch === activeEpoch && meta.previousSession) {
      meta.previousSession = null;
    }

    const payload = decrypted.payload;

    if (decrypted.type === 'STREAM_FRAME') {
      this._handleEncryptedStreamPayload(socket, meta, payload);
      return;
    }

    this.emit('message', {
      senderId,
      type: decrypted.type,
      payload,
      epoch: usedEpoch,
      socket
    });

    if (decrypted.type === 'KEY_ROTATE') {
      this._handleKeyRotate(socket, meta, senderId, payload);
      return;
    }

    if (decrypted.type === 'KEY_ROTATE_ACK') {
      if (peer && peer.pendingRotation && payload && payload.epoch === peer.pendingRotation.epoch) {
        const pendingRot = peer.pendingRotation;
        let nextKey;
        try {
          if (payload.ephemeralX25519PublicKey && pendingRot.localEphemeral) {
            nextKey = this._deriveRekeySessionKey(
              pendingRot.previousSessionKey,
              pendingRot.localEphemeral,
              payload.ephemeralX25519PublicKey,
              pendingRot.epoch
            );
          } else {
            nextKey = this._deriveEpochSessionKey(peer.publicKey, pendingRot.epoch);
          }
        } catch (err) {
          peer.pendingRotation = null;
          clearTimeout(pendingRot.timer);
          pendingRot.reject(err);
          return;
        }
        peer.pendingRotation = null;
        clearTimeout(pendingRot.timer);
        meta.previousSession = {
          epoch: pendingRot.previousEpoch,
          sessionKey: pendingRot.previousSessionKey,
          expiresAt: this._now() + this.keyRotationGraceMs
        };
        peer.epoch = pendingRot.epoch;
        peer.sessionKey = nextKey;
        meta.epoch = pendingRot.epoch;
        meta.sessionKey = nextKey;
        this.emit('keyRotated', { peerId: senderId, epoch: pendingRot.epoch });
        pendingRot.resolve(nextKey);
      }
      return;
    }

    if (decrypted.type === 'SHARD_DISPATCH') {
      this._handleShardDispatch(socket, meta, senderId, usedKey, payload);
      return;
    }

    if (decrypted.type === 'SHARD_RESULT') {
      this._handleShardResult(senderId, usedKey, payload);
      return;
    }

    if (decrypted.type === 'SHARD_REJECTED') {
      this._handleShardRejected(senderId, payload);
      return;
    }

    this._handleSwarmControlMessage(socket, meta, senderId, decrypted.type, payload);
  }

  _handleKeyRotate(socket, meta, senderId, payload) {
    const peer = this.peers.get(senderId);
    if (!peer || peer.socket !== socket) {
      this._emitWireError(new Error('Rejected KEY_ROTATE on inactive or mismatched socket'), { socket, senderId });
      return;
    }
    const currentEpoch = peer.epoch;
    const currentKey = peer.sessionKey;
    const currentPub = peer.publicKey;
    const targetEpoch = payload && payload.nextEpoch !== undefined
      ? payload.nextEpoch
      : (payload && payload.epoch !== undefined ? payload.epoch : currentEpoch + 1);

    if (!Number.isSafeInteger(targetEpoch) || targetEpoch <= currentEpoch) {
      this._emitWireError(new RangeError(`Invalid KEY_ROTATE epoch ${targetEpoch} (current: ${currentEpoch})`), { socket, senderId });
      return;
    }

    let nextKey;
    let respNextEph = null;
    try {
      if (payload && payload.ephemeralX25519PublicKey) {
        respNextEph = this._generateEphemeralX25519();
        nextKey = this._deriveRekeySessionKey(currentKey, respNextEph, payload.ephemeralX25519PublicKey, targetEpoch);
      } else {
        nextKey = this._deriveEpochSessionKey(currentPub, targetEpoch);
      }
    } catch (err) {
      this._emitWireError(err, { socket, senderId });
      return;
    }

    // Send ACK under currentEpoch BEFORE committing epoch bump so initiator can decrypt ACK and derive ephemeral nextKey
    const sendAckPromise = (payload && payload.requestAck === true)
      ? this.sendEncryptedMessage(peer.socket === socket ? senderId : socket, 'KEY_ROTATE_ACK', {
          epoch: targetEpoch,
          ...(respNextEph ? { ephemeralX25519PublicKey: respNextEph.publicKeyHex } : {})
        })
      : Promise.resolve();

    meta.previousSession = {
      epoch: currentEpoch,
      sessionKey: currentKey,
      expiresAt: this._now() + this.keyRotationGraceMs
    };
    meta.epoch = targetEpoch;
    meta.sessionKey = nextKey;
    peer.epoch = targetEpoch;
    peer.sessionKey = nextKey;

    this.emit('keyRotated', { peerId: senderId, epoch: targetEpoch });

    sendAckPromise.catch((err) => {
      this._emitWireError(err, { socket, senderId });
    });
  }

  _handleSwarmControlMessage(socket, meta, senderId, msgType, payload) {
    const peer = this.peers.get(senderId);
    switch (msgType) {
      case 'PEX_SYNC': {
        const now = this._now();
        const lastPex = this._pexRateLimits.get(senderId) || 0;
        if (now - lastPex < DEFAULT_PEX_MIN_INTERVAL_MS) {
          return;
        }
        this._pexRateLimits.set(senderId, now);
        const added = Array.isArray(payload && payload.added)
          ? payload.added.slice(0, MAX_PEX_PEERS_PER_SYNC)
          : [];
        const dropped = Array.isArray(payload && payload.dropped)
          ? payload.dropped.slice(0, MAX_PEX_PEERS_PER_SYNC)
          : [];
        this.emit('pexSync', { peerId: senderId, added, dropped, socket });
        break;
      }
      case 'CHOKE':
        if (peer) peer.peerChoking = true;
        this.emit('choke', { peerId: senderId, socket });
        break;
      case 'UNCHOKE':
        if (peer) peer.peerChoking = false;
        this.emit('unchoke', { peerId: senderId, socket });
        break;
      case 'INTERESTED':
        if (peer) peer.interested = true;
        this.emit('interested', { peerId: senderId, socket });
        break;
      case 'NOT_INTERESTED':
        if (peer) peer.interested = false;
        this.emit('notInterested', { peerId: senderId, socket });
        break;
      case 'HAVE_SHARD':
        this.emit('haveShard', { peerId: senderId, shardId: payload && payload.shardId, index: payload && payload.index, socket });
        break;
      case 'BITFIELD':
        if (peer && payload) peer.bitfield = payload.bitfield || null;
        this.emit('bitfield', { peerId: senderId, bitfield: payload && payload.bitfield, socket });
        break;
      case 'CANCEL':
        this.emit('cancelShard', { peerId: senderId, shardId: payload && payload.shardId, socket });
        break;
      default:
        break;
    }
  }

  async sendPexSync(peerIdOrSocket, { added = [], dropped = [] } = {}) {
    if (this.noPexShare) return false;
    const sanitize = (list) => (Array.isArray(list) ? list : [])
      .filter((p) => p && !p.noPexShare && typeof p.id === 'string' && p.id)
      .slice(0, MAX_PEX_PEERS_PER_SYNC)
      .map((p) => ({
        id: p.id,
        ...(p.address ? { address: p.address } : {}),
        ...(p.port ? { port: p.port } : {}),
        ...(p.flags !== undefined ? { flags: p.flags } : {})
      }));
    await this.sendEncryptedMessage(peerIdOrSocket, 'PEX_SYNC', {
      added: sanitize(added),
      dropped: Array.isArray(dropped) ? dropped.slice(0, MAX_PEX_PEERS_PER_SYNC) : []
    });
    return true;
  }

  async sendChoke(peerIdOrSocket) {
    const resolved = this._resolvePeerTarget(peerIdOrSocket);
    if (!resolved.error && resolved.peer) resolved.peer.choked = true;
    await this.sendEncryptedMessage(peerIdOrSocket, 'CHOKE', {});
  }

  async sendUnchoke(peerIdOrSocket) {
    const resolved = this._resolvePeerTarget(peerIdOrSocket);
    if (!resolved.error && resolved.peer) resolved.peer.choked = false;
    await this.sendEncryptedMessage(peerIdOrSocket, 'UNCHOKE', {});
  }

  async sendInterested(peerIdOrSocket) {
    await this.sendEncryptedMessage(peerIdOrSocket, 'INTERESTED', {});
  }

  async sendNotInterested(peerIdOrSocket) {
    await this.sendEncryptedMessage(peerIdOrSocket, 'NOT_INTERESTED', {});
  }

  async sendHaveShard(peerIdOrSocket, shardId, index) {
    await this.sendEncryptedMessage(peerIdOrSocket, 'HAVE_SHARD', { shardId, index });
  }

  async sendBitfield(peerIdOrSocket, bitfield) {
    await this.sendEncryptedMessage(peerIdOrSocket, 'BITFIELD', { bitfield });
  }

  async sendCancelShard(peerIdOrSocket, shardId) {
    await this.sendEncryptedMessage(peerIdOrSocket, 'CANCEL', { shardId });
  }

  async _handleShardDispatch(socket, meta, senderId, sessionKey, payload) {
    const shard = payload && payload.shard && typeof payload.shard === 'object' ? payload.shard : payload;
    const requestId = payload && typeof payload.requestId === 'string' && payload.requestId
      ? payload.requestId
      : (shard && typeof shard.shardId === 'string' ? shard.shardId : null);

    const sendReply = async (msgType, replyPayload) => {
      if (socket.destroyed || meta.closed || this._closing) {
        return;
      }
      const peer = this.peers.get(senderId);
      const target = peer && peer.socket === socket ? senderId : socket;
      try {
        await this.sendEncryptedMessage(target, msgType, replyPayload);
      } catch (err) {
        this._emitWireError(err, { socket, senderId });
      }
    };

    const browserJob = Boolean(this.browserWasmWorker);
    if (!shard || typeof shard !== 'object' || typeof shard.shardId !== 'string' || !shard.shardId ||
        (browserJob
          ? this.browserWasmWorker.privacyMode !== this.privacyMode || typeof shard.wasmKernel !== 'string' || shard.taskCode !== undefined
          : typeof shard.taskCode !== 'string' || !shard.taskCode || shard.wasmKernel !== undefined)) {
      await sendReply('SHARD_REJECTED', {
        shardId: shard && shard.shardId ? shard.shardId : null,
        requestId,
        reason: 'INVALID_SHARD',
        error: browserJob ? 'Browser worker accepts only WASM kernel jobs' : 'Invalid shard payload: shardId and taskCode are required',
        workerId: this.nodeId
      });
      return;
    }

    const sandbox = this._getSandbox();

    // Telemetry load-shedding check (if enabled)
    if (this.enforceTelemetry) {
      if (this.router && typeof this.router.canAcceptShard === 'function') {
        const gate = this.router.canAcceptShard();
        if (!gate || !gate.accepted) {
          await sendReply('SHARD_REJECTED', {
            shardId: shard.shardId,
            requestId,
            reason: (gate && gate.loadShedState) || 'LOAD_SHEDDING',
            loadShedState: gate ? gate.loadShedState : 'LOAD_SHEDDING',
            telemetry: browserJob ? this.router.getPublicTelemetry?.() : gate?.telemetry,
            error: `Worker load-shedding active (${(gate && gate.loadShedState) || 'LOAD_SHEDDING'})`,
            workerId: this.nodeId
          });
          return;
        }
      } else {
        const standby = typeof sandbox.isDeviceInStandby === 'function' ? sandbox.isDeviceInStandby() : null;
        let memLow = false;
        try {
          const rawTotal = this._os.totalmem();
          const rawFree = this._os.freemem();
          if (typeof rawTotal === 'number' && rawTotal > 0 && typeof rawFree === 'number') {
            if (rawFree / rawTotal < 0.10) memLow = true;
          }
        } catch {}
        const cpuOver = Boolean(standby && (!standby.standbyReady || (standby.metrics && standby.metrics.normalizedLoad > 0.25)));
        if (cpuOver || memLow) {
          const reason = (cpuOver && memLow) ? 'CPU_AND_MEMORY_EXHAUSTED' : (cpuOver ? 'CPU_OVERLOAD' : 'MEMORY_EXHAUSTED');
          await sendReply('SHARD_REJECTED', {
            shardId: shard.shardId,
            requestId,
            reason: reason,
            loadShedState: reason,
            error: `Worker node is shedding load (${reason})`,
            workerId: this.nodeId
          });
          return;
        }
      }
    }

    // Optional M4 static AST validation
    if (!browserJob && typeof sandbox.validateTaskCode === 'function') {
      const validation = sandbox.validateTaskCode(shard.taskCode);
      if (!validation || validation.valid !== true) {
        await sendReply('SHARD_REJECTED', {
          shardId: shard.shardId,
          requestId,
          reason: 'SANDBOX_VALIDATION_FAILED',
          error: (validation && validation.error) || 'Task code rejected by sandbox pre-validator',
          workerId: this.nodeId
        });
        return;
      }
    }

    let execResult;
    try {
      if (browserJob) {
        const controller = new AbortController();
        const disconnect = () => controller.abort();
        const cancel = (evt) => {
          if (evt.socket === socket && evt.shardId === shard.shardId) controller.abort();
        };
        socket.once('close', disconnect);
        this.on('cancelShard', cancel);
        try {
          const timeoutMs = Math.min(30000, this.shardTimeoutMs,
            Number.isInteger(payload.timeoutMs) && payload.timeoutMs > 0 ? payload.timeoutMs : Infinity);
          execResult = await this.browserWasmWorker.execute(shard.wasmKernel, shard.args, {
            timeoutMs: Math.max(1, Math.floor(timeoutMs)), signal: controller.signal
          });
        } finally {
          socket.off('close', disconnect);
          this.off('cancelShard', cancel);
        }
      } else if (typeof sandbox.executeIsolatedShardAsync === 'function') {
        const execOptions = {};
        const localMaxTimeout = this.shardTimeoutMs || DEFAULT_SHARD_TIMEOUT_MS;
        const localMaxMem = (sandbox && sandbox.maxMemoryMb) || 128;
        if (payload && payload.timeoutMs !== undefined && typeof payload.timeoutMs === 'number' && Number.isFinite(payload.timeoutMs) && payload.timeoutMs > 0) {
          execOptions.timeoutMs = Math.min(payload.timeoutMs, localMaxTimeout);
        } else {
          execOptions.timeoutMs = localMaxTimeout;
        }
        if (payload && payload.memoryLimitMb !== undefined && typeof payload.memoryLimitMb === 'number' && Number.isFinite(payload.memoryLimitMb) && payload.memoryLimitMb > 0) {
          execOptions.memoryLimitMb = Math.min(payload.memoryLimitMb, localMaxMem);
        } else {
          execOptions.memoryLimitMb = localMaxMem;
        }
        execResult = await sandbox.executeIsolatedShardAsync(shard, execOptions);
      } else {
        execResult = sandbox.executeIsolatedShard(shard);
      }
    } catch (err) {
      await sendReply('SHARD_REJECTED', {
        shardId: shard.shardId,
        requestId,
        reason: 'EXECUTION_FAILED',
        error: err && err.message ? err.message : String(err),
        workerId: this.nodeId
      });
      return;
    }

    try {
      // Use the latest peer sessionKey in case rotation occurred, or the sessionKey active for this connection
      const currentPeer = this.peers.get(senderId);
      const signingKey = (currentPeer && currentPeer.socket === socket ? currentPeer.sessionKey : meta.sessionKey) || sessionKey;
      const proofOfCompute = this.crypto.signProofOfCompute(shard.shardId, execResult.output, signingKey);

      await sendReply('SHARD_RESULT', {
        shardId: shard.shardId,
        requestId,
        index: shard.index,
        output: execResult.output,
        executionTimeMs: execResult.executionTimeMs,
        proofOfCompute,
        workerId: this.nodeId
      });
    } catch (err) {
      await sendReply('SHARD_REJECTED', {
        shardId: shard.shardId,
        requestId,
        reason: 'PROOF_GENERATION_FAILED',
        error: err && err.message ? err.message : String(err),
        workerId: this.nodeId
      });
    }
  }

  _findPendingShard(senderId, payload) {
    if (!payload || typeof payload !== 'object') {
      return null;
    }
    if (typeof payload.requestId === 'string' && this._pendingShards.has(payload.requestId)) {
      const entry = this._pendingShards.get(payload.requestId);
      if (entry.peerId === senderId) {
        return { key: payload.requestId, entry };
      }
    }
    if (typeof payload.shardId === 'string') {
      for (const [key, entry] of this._pendingShards.entries()) {
        if (entry.peerId === senderId && entry.shardId === payload.shardId) {
          return { key, entry };
        }
      }
    }
    return null;
  }

  _handleShardResult(senderId, sessionKey, payload) {
    const match = this._findPendingShard(senderId, payload);
    if (!match) {
      return;
    }
    const { key, entry } = match;
    clearTimeout(entry.timer);
    this._pendingShards.delete(key);

    if (payload.shardId !== entry.shardId) {
      const err = new Error(`Shard ID correlation mismatch: expected ${entry.shardId}, received ${payload.shardId}`);
      err.code = 'ERR_SHARD_MISMATCH';
      entry.reject(err);
      return;
    }

    const validPoC = this.crypto.verifyProofOfCompute(
      payload.shardId,
      payload.output,
      payload.proofOfCompute,
      sessionKey
    );
    if (!validPoC) {
      const err = new Error(`Proof-of-Compute verification failed for shard ${payload.shardId}`);
      err.code = 'ERR_INVALID_POC';
      entry.reject(err);
      return;
    }

    entry.resolve({
      shardId: payload.shardId,
      output: payload.output,
      proofOfCompute: payload.proofOfCompute,
      executionTimeMs: payload.executionTimeMs,
      workerId: payload.workerId || senderId
    });
  }

  _handleShardRejected(senderId, payload) {
    const match = this._findPendingShard(senderId, payload);
    if (!match) {
      return;
    }
    const { key, entry } = match;
    clearTimeout(entry.timer);
    this._pendingShards.delete(key);

    const reason = (payload && payload.reason) || 'SHARD_REJECTED';
    const detail = (payload && payload.error) || `Shard ${entry.shardId} rejected by worker ${senderId} (${reason})`;
    const err = new Error(detail);
    err.code = 'ERR_SHARD_REJECTED';
    err.reason = reason;
    err.shardId = entry.shardId;
    err.workerId = (payload && payload.workerId) || senderId;
    entry.reject(err);
  }

  /**
   * Dispatches an encrypted compute shard to an established peer and resolves once
   * the signed Proof-of-Compute result is verified.
   * @param {string | net.Socket} peerIdOrSocket
   * @param {{ shardId: string, index?: number, taskCode: string, inputData: any[] }} shard
   * @param {object} [options]
   * @returns {Promise<{ shardId: string, output: any, proofOfCompute: string, executionTimeMs: number, workerId: string }>}
   */
  async dispatchRemoteShard(peerIdOrSocket, shard, options = {}) {
    if (this._closing) {
      throw new Error('Cannot dispatch shard: node is closing');
    }
    if (!shard || typeof shard !== 'object' || typeof shard.shardId !== 'string' || !shard.shardId ||
        !(typeof shard.taskCode === 'string' && shard.taskCode ||
          typeof shard.wasmKernel === 'string' && shard.wasmKernel)) {
      throw new TypeError('Invalid shard: expected shardId and either taskCode or wasmKernel');
    }

    const resolved = this._resolvePeerTarget(peerIdOrSocket);
    if (resolved.error) {
      throw resolved.error;
    }

    const { peerId, socket } = resolved;
    const timeoutMs = options.timeoutMs !== undefined ? options.timeoutMs : this.shardTimeoutMs;
    if (typeof timeoutMs !== 'number' || !Number.isFinite(timeoutMs) || timeoutMs <= 0) {
      throw new RangeError('Invalid timeoutMs: must be a positive finite number');
    }

    const requestId = crypto.randomUUID();

    const resultPromise = new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        if (this._pendingShards.has(requestId)) {
          this._pendingShards.delete(requestId);
          const err = new Error(`Remote shard dispatch (${shard.shardId}) timed out after ${timeoutMs}ms`);
          err.code = 'ERR_SHARD_TIMEOUT';
          reject(err);
        }
      }, timeoutMs);
      if (typeof timer.unref === 'function') {
        timer.unref();
      }

      this._pendingShards.set(requestId, {
        requestId,
        shardId: shard.shardId,
        peerId,
        socket,
        resolve,
        reject,
        timer
      });
    });
    resultPromise.catch(() => {});

    const dispatchPayload = {
      ...shard,
      requestId
    };
    if (options.executionTimeoutMs !== undefined) {
      if (typeof options.executionTimeoutMs === 'number' && Number.isFinite(options.executionTimeoutMs) && options.executionTimeoutMs > 0) {
        dispatchPayload.timeoutMs = Math.min(options.executionTimeoutMs, timeoutMs);
      } else {
        dispatchPayload.timeoutMs = timeoutMs;
      }
    }
    if (options.memoryLimitMb !== undefined) {
      dispatchPayload.memoryLimitMb = options.memoryLimitMb;
    }
    if (options.sync !== undefined) {
      dispatchPayload.sync = Boolean(options.sync);
    }

    try {
      await this.sendEncryptedMessage(peerIdOrSocket, 'SHARD_DISPATCH', dispatchPayload);
    } catch (err) {
      const pending = this._pendingShards.get(requestId);
      if (pending) {
        clearTimeout(pending.timer);
        this._pendingShards.delete(requestId);
      }
      throw err;
    }

    return resultPromise;
  }

  /**
   * Starts opt-in site-local UDP multicast LAN discovery (balanced mode only, never port 5353).
   * @param {object} [options]
   * @returns {Promise<{ address: string, port: number }>}
   */
  async startLanDiscovery(options = {}) {
    const privacyMode = (options && options.privacyMode) || this.privacyMode || 'balanced';
    if (!this.lanDiscovery) {
      this.lanDiscovery = new LanDiscovery({
        privacyMode,
        nodeId: this.nodeId,
        publicKey: this.crypto.publicKey,
        identityPublicKey: this.crypto.identityPublicKeyHex,
        listenPort: this.port || 0,
        crypto: this.crypto,
        ...(options || {})
      });
      this.lanDiscovery.on('peerDiscovered', (peer) => {
        this.emit('lanPeerDiscovered', peer);
      });
    } else if (this.port && !this.lanDiscovery.listenPort) {
      this.lanDiscovery.listenPort = this.port;
    }
    return this.lanDiscovery.start(options);
  }

  /**
   * Stops LAN multicast discovery if running.
   * @returns {Promise<void>}
   */
  async stopLanDiscovery() {
    if (this.lanDiscovery) {
      await this.lanDiscovery.stop();
    }
  }

  /**
   * Gracefully shuts down the P2P server, destroys all active sockets, clears pending timers,
   * and resolves once all handles are closed cleanly.
   * @returns {Promise<void>}
   */
  close() {
    if (this._closePromise) {
      return this._closePromise;
    }

    this._closing = true;

    this._closePromise = (async () => {
      await this.stopLanDiscovery();
      // If listen() is currently in progress, wait for it to settle so we don't leak a binding server
      if (this._listeningPromise) {
        try {
          await this._listeningPromise;
        } catch {
          // Ignore bind errors during shutdown
        }
      }

      // Reject all pending shard dispatches
      for (const [requestId, pending] of this._pendingShards.entries()) {
        clearTimeout(pending.timer);
        this._pendingShards.delete(requestId);
        const err = new SocketDestroyedError('Node closed during pending shard dispatch');
        err.code = 'ERR_NODE_CLOSED';
        pending.reject(err);
      }

      // Reject all pending key rotations
      for (const peer of this.peers.values()) {
        if (peer.pendingRotation) {
          clearTimeout(peer.pendingRotation.timer);
          peer.pendingRotation.reject(new SocketDestroyedError('Node closed during key rotation'));
          peer.pendingRotation = null;
        }
      }

      // Destroy all tracked sockets and wait for their close events
      const socketClosePromises = [];
      for (const socket of Array.from(this._sockets)) {
        const meta = this._socketMeta.get(socket);
        if (meta && meta.pendingHandshake) {
          const pending = meta.pendingHandshake;
          meta.pendingHandshake = null;
          clearTimeout(pending.timer);
          pending.reject(new SocketDestroyedError('Node closed during handshake'));
        }
        if (meta && meta.inboundAuthTimer) {
          clearTimeout(meta.inboundAuthTimer);
          meta.inboundAuthTimer = null;
        }

        if (socket.closed === false || (!socket.destroyed && socket.closed === undefined)) {
          socketClosePromises.push(
            new Promise((resolve) => {
              socket.once('close', resolve);
              if (!socket.destroyed) {
                socket.destroy();
              }
            })
          );
        } else {
          this._sockets.delete(socket);
        }
      }

      // Close server if created
      const serverClosePromise = new Promise((resolve) => {
        if (!this.server) {
          resolve();
          return;
        }
        if (!this.server.listening) {
          try {
            this.server.close(() => resolve());
          } catch {
            resolve();
          }
          return;
        }
        this.server.close(() => resolve());
        if (typeof this.server.closeAllConnections === 'function') {
          this.server.closeAllConnections();
        }
      });

      await Promise.all([serverClosePromise, ...socketClosePromises]);

      this.peers.clear();
      this._sockets.clear();
      this._seenHandshakeNonces.clear();
      if (typeof this.crypto.resetReplayState === 'function') {
        this.crypto.resetReplayState();
      }
      this.port = null;
      this.address = null;
      this.ipcPath = null;
    })();

    return this._closePromise;
  }

  /**
   * Pipelined Shard Dispatching:
   * Dispatches multiple shards in parallel over the wire without blocking sequentially.
   * Shards fly concurrently and results are resolved as they complete.
   * @param {string|net.Socket} peerIdOrSocket
   * @param {Array<object>} shards Array of shard objects { shardId, taskCode, inputData, ... }
   * @param {object} [options] Options passed to sendShard (timeoutMs, etc.)
   * @returns {Promise<Array<object>>} Resolves with array of execution outputs in order of input shards
   */
  async dispatchPipelinedBatch(peerIdOrSocket, shards, options = {}) {
    if (!Array.isArray(shards)) {
      throw new TypeError('Invalid shards: must be an Array');
    }
    if (shards.length === 0) {
      return [];
    }

    const promises = shards.map((shard) => {
      return this.dispatchRemoteShard(peerIdOrSocket, shard, options);
    });

    return Promise.all(promises);
  }
}

module.exports = {
  P2PNode,
  P2PStream,
  LanDiscovery,
  MultiplexError,
  BandwidthLimitError,
  SecurityError,
  STREAM_FRAME_TAG,
  STREAM_FLAG_DATA,
  STREAM_FLAG_FIN,
  STREAM_FLAG_RST,
  STREAM_FLAG_MSG,
  STREAM_FLAG_WINDOW_UPDATE,
  DEFAULT_LAN_MULTICAST_ADDR,
  DEFAULT_LAN_MULTICAST_PORT,
  FrameTooLargeError,
  SocketDestroyedError,
  AlreadyListeningError,
  HandshakeTimeoutError
};
