const crypto = require('node:crypto');
const EventEmitter = require('node:events');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { MeshCryptoEngine } = require('./crypto');
const { GridRouter, QueueFullError } = require('./router');
const { StandbySandbox } = require('./sandbox');
const {
  PRIVACY_PRESETS,
  DEFAULT_PRIVACY_PRESET,
  getPrivacyPreset,
  normalizeGuardrails,
  resolveStatePaths,
  ensureStateDir
} = require('./config');

const DEFAULT_QUEUE_TIMEOUT_MS = 5000;
const DEFAULT_SHARD_TIMEOUT_MS = 10000;
const DEFAULT_TELEMETRY_POLL_MS = 25;
const DEFAULT_CHUNK_SIZE = 2;

const RECOVERABLE_TRANSPORT_CODES = new Set([
  'ERR_SOCKET_DESTROYED',
  'ERR_PEER_DISCONNECTED',
  'ERR_SHARD_TIMEOUT',
  'ERR_HANDSHAKE_TIMEOUT',
  'PEER_DISCONNECTED',
  'PEER_TIMEOUT',
  'ECONNRESET',
  'EPIPE',
  'ETIMEDOUT',
  'ECONNREFUSED',
  'EHOSTUNREACH',
  'ENETUNREACH',
  'ENOTCONN',
  'ENOENT',
  'ENOTSOCK',
  'EACCES',
  'EPERM'
]);

function isTcpRestrictedError(err) {
  return Boolean(err && (err.code === 'EACCES' || err.code === 'EPERM'));
}

function isRecoverableTransportError(err) {
  if (!err || typeof err !== 'object') return false;
  if (err.code && RECOVERABLE_TRANSPORT_CODES.has(err.code)) return true;
  if (typeof err.message === 'string' && /destroyed|disconnected|timed out|socket closed/i.test(err.message)) {
    return true;
  }
  return false;
}

function mergeGuardrailConfigs(base = {}, override = {}) {
  const b = base && typeof base === 'object' ? base : {};
  const o = override && typeof override === 'object' ? override : {};
  return {
    ...b,
    ...o,
    schedule: { ...(b.schedule || {}), ...(o.schedule || {}) },
    thermal: { ...(b.thermal || {}), ...(o.thermal || {}) },
    power: { ...(b.power || {}), ...(o.power || {}) },
    gameMode: { ...(b.gameMode || {}), ...(o.gameMode || {}) }
  };
}

function tryRequireOptional(relativePath, exportName) {
  let resolved;
  try {
    resolved = require.resolve(relativePath);
  } catch (err) {
    if (err && err.code === 'MODULE_NOT_FOUND') {
      return null;
    }
    throw err;
  }
  const mod = require(resolved);
  if (!exportName) {
    return mod;
  }
  return mod && typeof mod[exportName] === 'function' ? mod[exportName] : null;
}

function extractIncomingMessage(arg1, arg2, arg3) {
  if (arg1 && typeof arg1 === 'object' && typeof arg1.type === 'string') {
    return {
      type: arg1.type,
      payload: arg1.payload !== undefined ? arg1.payload : arg1.data,
      peerId: arg1.peerId || arg1.senderId || arg1.from || (typeof arg2 === 'string' ? arg2 : undefined)
    };
  }
  if (typeof arg1 === 'string') {
    return {
      type: arg1,
      payload: arg2,
      peerId: typeof arg3 === 'string' ? arg3 : undefined
    };
  }
  return null;
}

class ComputeSea extends EventEmitter {
  /**
   * Unified Single Compute Sea orchestrator integrating cryptography, routing/telemetry,
   * zero-trust sandboxing, live P2P transport, and Proof-of-Compute ledger settlement.
   * @param {object} [options]
   */
  constructor(options = {}) {
    super();

    this._P2PNodeClass = options.P2PNode || null;
    this._LedgerClass = options.ProofOfComputeLedger || null;

    const presetName = options.privacyPreset || DEFAULT_PRIVACY_PRESET;
    this.privacyPreset = getPrivacyPreset(presetName).id;
    const activePreset = getPrivacyPreset(this.privacyPreset);
    this.guardrails = normalizeGuardrails({
      ...(options.guardrails || {}),
      ...(options.maxCpuThreshold !== undefined ? { maxCpuThreshold: options.maxCpuThreshold } : {}),
      ...(options.minFreeMemRatio !== undefined ? { minFreeMemRatio: options.minFreeMemRatio } : {})
    });

    this.enableP2P = options.enableP2P !== undefined ? Boolean(options.enableP2P) : activePreset.enableP2P;
    this.failClosed = options.failClosed !== undefined ? Boolean(options.failClosed) : activePreset.failClosed;
    this.strictTransport = options.strictTransport !== undefined ? Boolean(options.strictTransport) : activePreset.strictTransport;
    this.allowLocalLoopback = options.allowLocalLoopback !== undefined ? Boolean(options.allowLocalLoopback) : activePreset.allowLocalLoopback;
    this.defaultChunkSize = options.chunkSize !== undefined ? options.chunkSize : DEFAULT_CHUNK_SIZE;
    this.defaultQueueTimeoutMs = options.queueTimeoutMs !== undefined
      ? options.queueTimeoutMs
      : (options.queueWaitTimeoutMs !== undefined
        ? options.queueWaitTimeoutMs
        : (options.deadlineMs !== undefined ? options.deadlineMs : DEFAULT_QUEUE_TIMEOUT_MS));
    this.defaultShardTimeoutMs = options.shardTimeoutMs !== undefined ? options.shardTimeoutMs : DEFAULT_SHARD_TIMEOUT_MS;
    this.telemetryPollIntervalMs = options.telemetryPollIntervalMs !== undefined
      ? options.telemetryPollIntervalMs
      : DEFAULT_TELEMETRY_POLL_MS;
    this.sessionEpoch = options.sessionEpoch !== undefined ? options.sessionEpoch : 1;
    this.rotateAfterShards = options.rotateAfterShards || 0;
    this.autoDiscover = Boolean(options.autoDiscover);
    this.dataDir = options.dataDir || null;
    this.persistLedger = Boolean(options.persistLedger);
    this._statePaths = resolveStatePaths({ dataDir: this.dataDir });
    this.ledgerFile = (typeof options.ledgerFile === 'string' && options.ledgerFile.trim())
      ? path.resolve(options.ledgerFile.trim())
      : (this.persistLedger ? this._statePaths.ledgerFile : null);

    if (!Number.isFinite(this.defaultQueueTimeoutMs) || this.defaultQueueTimeoutMs <= 0) {
      throw new RangeError('Invalid queueTimeoutMs/deadlineMs: must be a positive finite number');
    }
    if (!Number.isFinite(this.defaultShardTimeoutMs) || this.defaultShardTimeoutMs <= 0) {
      throw new RangeError('Invalid shardTimeoutMs: must be a positive finite number');
    }

    this.p2pNode = options.p2pNode || null;
    if (options.crypto) {
      this.crypto = options.crypto;
    } else if (this.p2pNode && this.p2pNode.crypto) {
      this.crypto = this.p2pNode.crypto;
    } else {
      this.crypto = new MeshCryptoEngine(options.cryptoOptions);
    }

    if (!this.p2pNode && this.enableP2P) {
      const P2PNodeClass = this._resolveP2PNodeClass();
      if (P2PNodeClass) {
        const mergedP2POptions = {
          ...(activePreset.requireHandshakeSignature ? { requireHandshakeSignature: true } : {}),
          noPexShare: !activePreset.allowPex,
          ...(activePreset.strictTransport ? { requireEphemeralKey: true } : {}),
          ...(options.p2pOptions || {}),
          privacyMode: activePreset.id,
          crypto: this.crypto
        };
        this.p2pNode = new P2PNodeClass(mergedP2POptions);
      }
    }

    this.nodeId = (typeof options.nodeId === 'string' && options.nodeId)
      ? options.nodeId
      : ((this.p2pNode && this.p2pNode.nodeId) ? this.p2pNode.nodeId : this.crypto.nodeId);

    const routerOptions = {
      guardrails: this.guardrails,
      ...(options.maxCpuThreshold !== undefined ? { maxCpuThreshold: options.maxCpuThreshold } : {}),
      ...(options.minFreeMemRatio !== undefined ? { minFreeMemRatio: options.minFreeMemRatio } : {}),
      ...(options.routerOptions || {})
    };
    if (routerOptions.requireRegisteredPeers === undefined) {
      routerOptions.requireRegisteredPeers = true;
    }
    this.router = options.router || new GridRouter(this.nodeId, routerOptions);

    if (this.p2pNode && !options.p2pNode) {
      const explicitLimiter = options.p2pOptions && options.p2pOptions.bandwidthLimiter !== undefined;
      if (!explicitLimiter && !this.p2pNode.bandwidthLimiter && this.router &&
          (typeof this.router.consumeBandwidth === 'function' || typeof this.router.canConsumeBandwidth === 'function')) {
        this.p2pNode.bandwidthLimiter = this.router;
      }
    }

    const sandboxOptions = {
      maxMemoryMb: this.guardrails.maxMemoryMb,
      maxExecutionMs: this.defaultShardTimeoutMs,
      privacyMode: activePreset.sandboxPrivacyMode,
      isolatePerRequester: Boolean(activePreset.isolatePerRequester),
      ...(options.sandboxOptions || {})
    };
    this.sandbox = options.sandbox || new StandbySandbox(sandboxOptions);

    this.ledger = null;
    if (options.ledger !== undefined) {
      this.ledger = options.ledger;
    } else if (this.persistLedger && this.ledgerFile && fs.existsSync(this.ledgerFile)) {
      this.loadLedger(this.ledgerFile, options.ledgerOptions || {});
    } else if (options.enableLedger === true || this.persistLedger) {
      const LedgerClass = this._resolveLedgerClass();
      if (LedgerClass) {
        this.ledger = new LedgerClass(options.ledgerOptions || {});
      }
    }
    if (this.ledger && typeof options.initialBalance === 'number' && options.initialBalance > 0) {
      this.fundAccount(this.nodeId, options.initialBalance);
    }

    this._peerRegistry = new Map();
    this._localWorkers = new Map();
    this._sessionKeys = new Map();
    this._connectedPeers = new Map();
    this._pendingConnections = new Map();
    this._pendingKeyRotations = new Map();
    this._pendingP2PShards = new Map();
    this._handledP2PMessages = new Set();
    this._localActiveShards = new Map();
    this._lanDiscovery = null;
    this._capabilityGossip = null;

    this._workloads = new Map();
    this._shardTrackers = new Map();
    this._activeShardIds = new Set();
    this._activeRawPartitionIds = new Set();
    this._dispatchedInEpoch = 0;
    this._preferIpcForLocalWorkers = Boolean(options.preferIpc);
    this._loopbackFallbackCrypto = null;
    this._closed = false;
    this._closing = false;
    this._paused = false;
    this._teardownPromise = null;
    this._internalPocSecret = crypto.randomBytes(32);
    this._joinedMeshes = [];
    this._peerEpochMutexes = new Map();

    this._teardownGracePeriodMs = typeof options.teardownGracePeriodMs === 'number' && Number.isFinite(options.teardownGracePeriodMs) && options.teardownGracePeriodMs > 0
      ? options.teardownGracePeriodMs
      : 5000;
    this._teardownSignalHandlers = [];
    if (options.handleSignals !== false) {
      this._registerSignalHandlers();
    }

    this._bindRouterEvents();
    if (this.p2pNode && typeof this.p2pNode.on === 'function') {
      this.p2pNode.on('peerDisconnected', (peerId) => {
        this._failPendingP2PShardsForPeer(peerId, `Peer ${peerId} disconnected`);
      });
    }
    if (this.p2pNode && typeof this.p2pNode.dispatchRemoteShard !== 'function') {
      this._bindCoordinatorP2P(this.p2pNode);
    }
  }

  static getCapabilities() {
    const P2PNodeClass = tryRequireOptional('./node', 'P2PNode');
    const LedgerClass = tryRequireOptional('./ledger', 'ProofOfComputeLedger');
    const wasmMod = tryRequireOptional('./wasm');
    const wasm = Boolean(wasmMod && typeof wasmMod.WasmEngine === 'function');
    let wasi = false;
    if (wasm) {
      if (typeof wasmMod.isWasiAvailable === 'function') {
        try { wasi = Boolean(wasmMod.isWasiAvailable()); } catch { wasi = false; }
      } else {
        try {
          const wasiMod = require('node:wasi');
          wasi = Boolean(wasiMod && typeof wasiMod.WASI === 'function');
        } catch {
          wasi = false;
        }
      }
    }
    const relay = Boolean(
      tryRequireOptional('./transport/relay', 'BlindedRelayClient') ||
      tryRequireOptional('./transport/relay', 'BlindedRelayServer')
    );
    const dag = typeof ComputeSea.prototype.submitDAG === 'function';
    const quorum = Boolean(
      GridRouter &&
      GridRouter.prototype &&
      typeof GridRouter.prototype.evaluateConsensus === 'function' &&
      typeof GridRouter.prototype.triggerEndgame === 'function'
    );
    const sandboxProto = StandbySandbox && StandbySandbox.prototype;
    let version = '1.0.0';
    try {
      const pkg = JSON.parse(fs.readFileSync(path.resolve(__dirname, '..', 'package.json'), 'utf8'));
      if (pkg && pkg.version) version = pkg.version;
    } catch {}
    return {
      version,
      crypto: typeof MeshCryptoEngine === 'function',
      router: typeof GridRouter === 'function',
      sandbox: typeof StandbySandbox === 'function',
      sandboxHardened: Boolean(
        sandboxProto &&
        typeof sandboxProto.validateTaskCode === 'function' &&
        typeof sandboxProto.executeIsolatedShardAsync === 'function'
      ),
      p2p: Boolean(P2PNodeClass),
      ledger: Boolean(LedgerClass),
      wasm,
      wasi,
      dag,
      quorum,
      relay,
      quic: isQuicAvailable(),
      dht: Boolean(tryRequireOptional('./dht', 'KademliaDHT')),
      nat: Boolean(tryRequireOptional('./transport/nat', 'StunClient')),
      websocket: Boolean(tryRequireOptional('./transport/websocket', 'WebSocketServer')),
      gateway: Boolean(tryRequireOptional('./gateway', 'OpenSideGateway')),
      mcp: Boolean(tryRequireOptional('./mcp', 'OpenSideMcpServer')),
      checkpoint: Boolean(tryRequireOptional('./checkpoint', 'CheckpointManager')),
      daemon: Boolean(tryRequireOptional('./daemon', 'OpenSideDaemon')),
      ui: Boolean(tryRequireOptional('./ui', 'OpenSideUI')),
      invite: Boolean(tryRequireOptional('./transport/invite', 'createInviteUri')),
      config: Boolean(tryRequireOptional('./config', 'getPrivacyPreset'))
    };
  }

  _resolveP2PNodeClass() {
    if (!this._P2PNodeClass) {
      this._P2PNodeClass = tryRequireOptional('./node', 'P2PNode');
    }
    return this._P2PNodeClass;
  }

  _resolveLedgerClass() {
    if (!this._LedgerClass) {
      this._LedgerClass = tryRequireOptional('./ledger', 'ProofOfComputeLedger');
    }
    return this._LedgerClass;
  }

  _bindRouterEvents() {
    this._onShardDispatched = ({ shard, peer }) => {
      const tracker = this._shardTrackers.get(shard.shardId);
      if (!tracker || tracker.workload.settled) {
        return;
      }
      tracker.currentPeerId = peer.nodeId;
      // Defer execution by one microtask so synchronous multi-shard dispatch loops finish queuing first
      Promise.resolve().then(() => this._executeDispatchedShard(shard, peer, tracker));
    };

    this._onShardFailed = (failure) => {
      if (!failure || !failure.shard) return;
      const tracker = this._shardTrackers.get(failure.shard.shardId);
      if (!tracker || tracker.workload.settled) return;
      this._failWorkload(
        tracker.workload,
        'FAILED',
        failure.reason || 'SHARD_FAILED',
        `Shard ${failure.shard.shardId} failed after ${failure.attempts || 0} attempts (${failure.reason || 'UNKNOWN'})`
      );
    };

    this._onShardExpired = (record) => {
      if (!record || !record.shard) return;
      const tracker = this._shardTrackers.get(record.shard.shardId);
      if (!tracker || tracker.workload.settled) return;
      this._failWorkload(
        tracker.workload,
        'TIMEOUT',
        record.reason || 'QUEUE_TTL_EXPIRED',
        `Shard ${record.shard.shardId} expired in queue after ${record.ageMs || 0}ms`
      );
    };

    this.router.on('shardDispatched', this._onShardDispatched);
    this.router.on('shardFailed', this._onShardFailed);
    this.router.on('shardExpired', this._onShardExpired);
  }

  _bindCoordinatorP2P(p2pNode) {
    if (!p2pNode || p2pNode._computeSeaCoordBound) return;
    p2pNode._computeSeaCoordBound = true;

    const handleMsg = (arg1, arg2, arg3) => {
      const msg = extractIncomingMessage(arg1, arg2, arg3);
      if (!msg) return;
      if (msg.type === 'SHARD_RESULT' || msg.type === 'SHARD_ERROR' || msg.type === 'SHARD_REJECTED') {
        const payload = msg.payload || {};
        const dedupToken = payload.dispatchId || `${payload.shardId || ''}:${payload.attempt || ''}`;
        const key = `${msg.type}:${dedupToken}`;
        if (payload.shardId && this._handledP2PMessages.has(key)) {
          return;
        }
        if (payload.shardId) {
          this._handledP2PMessages.add(key);
          if (this._handledP2PMessages.size > 2000) {
            const first = this._handledP2PMessages.values().next().value;
            this._handledP2PMessages.delete(first);
          }
        }
        let pending = null;
        if (payload.dispatchId && this._pendingP2PShards.has(payload.dispatchId)) {
          pending = this._pendingP2PShards.get(payload.dispatchId);
          this._pendingP2PShards.delete(payload.dispatchId);
        } else if (payload.shardId && this._pendingP2PShards.has(payload.shardId)) {
          pending = this._pendingP2PShards.get(payload.shardId);
          this._pendingP2PShards.delete(payload.shardId);
        }
        if (pending && (!pending.dispatchId || !payload.dispatchId || pending.dispatchId === payload.dispatchId)) {
          clearTimeout(pending.timer);
          pending.resolve({ type: msg.type, payload, fromPeerId: msg.peerId });
        }
      }
    };

    p2pNode.on('message', handleMsg);
    p2pNode.on('SHARD_RESULT', (payload, peerId) => handleMsg('SHARD_RESULT', payload, peerId));
    p2pNode.on('SHARD_ERROR', (payload, peerId) => handleMsg('SHARD_ERROR', payload, peerId));
    p2pNode.on('SHARD_REJECTED', (payload, peerId) => handleMsg('SHARD_REJECTED', payload, peerId));
    p2pNode.on('peerDisconnected', (data) => {
      const peerId = typeof data === 'string' ? data : (data?.peerId || data?.nodeId);
      if (peerId) {
        this._connectedPeers.delete(peerId);
        this._failPendingP2PShardsForPeer(peerId, `Peer ${peerId} disconnected`);
        this.router.handlePeerDisconnect(peerId, { remove: false });
      }
    });
  }

  /**
   * Attaches a ProofOfComputeLedger instance and optionally seeds initial balance.
   */
  attachLedger(ledger, options = {}) {
    this.ledger = ledger || null;
    if (this.ledger && typeof options.initialBalance === 'number' && options.initialBalance > 0) {
      this.fundAccount(this.nodeId, options.initialBalance);
    }
    return this.ledger;
  }

  /**
   * Loads and verifies a persisted ProofOfComputeLedger snapshot from disk (AppData ledger.json).
   * Validates Ed25519 signature (if signed) and hash-chained auditLog fail-closed.
   * @param {string} [filePath]
   * @param {object} [ledgerOptions]
   * @returns {object} ProofOfComputeLedger instance
   */
  loadLedger(filePath = this.ledgerFile, ledgerOptions = {}) {
    const targetPath = typeof filePath === 'string' && filePath.trim()
      ? path.resolve(filePath.trim())
      : (this.ledgerFile || this._statePaths.ledgerFile);
    const LedgerClass = this._resolveLedgerClass();
    if (!LedgerClass) {
      throw new Error('Cannot load ledger: ProofOfComputeLedger module is unavailable');
    }
    const raw = fs.readFileSync(targetPath, 'utf8');
    const snapshot = JSON.parse(raw);
    const loaded = LedgerClass.fromState(snapshot, {
      throwOnInvalidAudit: true,
      strict: true,
      ...(ledgerOptions && typeof ledgerOptions === 'object' ? ledgerOptions : {})
    });
    const audit = typeof loaded.verifyAuditLog === 'function' ? loaded.verifyAuditLog() : { valid: true };
    if (!audit || audit.valid !== true) {
      throw new Error(`Persisted ledger auditLog verification failed: ${audit && audit.error ? audit.error : 'INVALID'}`);
    }
    this.ledger = loaded;
    this.ledgerFile = targetPath;
    return loaded;
  }

  /**
   * Atomically persists the active ProofOfComputeLedger state to AppData ledger.json.
   * Uses ProofOfComputeLedger.exportState() signed with this node's Ed25519 identity key.
   * @param {string} [filePath]
   * @returns {{ filePath: string, totalBalance: number, auditLength: number }}
   */
  saveLedger(filePath = this.ledgerFile) {
    if (!this.ledger) {
      throw new Error('Cannot save ledger: no ProofOfComputeLedger attached');
    }
    if (typeof this.ledger.exportState !== 'function') {
      throw new Error('Attached ledger does not support exportState()');
    }
    const targetPath = typeof filePath === 'string' && filePath.trim()
      ? path.resolve(filePath.trim())
      : (this.ledgerFile || this._statePaths.ledgerFile);
    ensureStateDir(path.dirname(targetPath));

    const snapshot = this.ledger.exportState({
      privateKey: this.crypto.identityPrivateKey,
      publicKey: this.crypto.identityPublicKey
    });
    const payload = JSON.stringify(snapshot, null, 2) + '\n';
    const tmpPath = `${targetPath}.${process.pid}.${Date.now()}.${crypto.randomBytes(4).toString('hex')}.tmp`;
    fs.writeFileSync(tmpPath, payload, { encoding: 'utf8', mode: 0o600 });
    try {
      fs.renameSync(tmpPath, targetPath);
    } catch {
      fs.writeFileSync(targetPath, payload, { encoding: 'utf8', mode: 0o600 });
      try { fs.unlinkSync(tmpPath); } catch {}
    }
    this.ledgerFile = targetPath;
    return {
      filePath: targetPath,
      totalBalance: typeof this.ledger.getTotalBalance === 'function' ? this.ledger.getTotalBalance() : 0,
      auditLength: Array.isArray(this.ledger.auditLog) ? this.ledger.auditLog.length : 0
    };
  }

  /**
   * Seeds or credits an account balance on the attached ledger safely.
   */
  fundAccount(nodeId, amount) {
    if (!this.ledger) {
      throw new Error('Cannot fund account: no ProofOfComputeLedger attached');
    }
    if (typeof nodeId !== 'string' || !nodeId) {
      throw new TypeError('Invalid nodeId: must be a non-empty string');
    }
    if (typeof amount !== 'number' || !Number.isFinite(amount) || amount < 0) {
      throw new RangeError('Invalid amount: must be a non-negative finite number');
    }

    const before = typeof this.ledger.getBalance === 'function' ? this.ledger.getBalance(nodeId) : 0;
    const methods = ['creditAccount', 'credit', 'deposit', 'fundAccount', 'fund', 'createAccount'];
    for (const m of methods) {
      if (typeof this.ledger[m] === 'function') {
        const res = this.ledger[m](nodeId, amount);
        const after = typeof this.ledger.getBalance === 'function'
          ? this.ledger.getBalance(nodeId)
          : (res && typeof res.balance === 'number' ? res.balance : before + amount);
        return after;
      }
    }

    if (this.ledger.accounts instanceof Map) {
      const existing = this.ledger.accounts.get(nodeId);
      if (existing) {
        existing.balance = (existing.balance || 0) + amount;
      } else {
        this.ledger.accounts.set(nodeId, {
          nodeId,
          balance: amount,
          totalEarned: 0,
          totalSpent: 0
        });
      }
      return this.ledger.accounts.get(nodeId).balance;
    }

    throw new Error('Attached ledger does not expose a supported account funding method');
  }

  getTelemetry() {
    const t = this.router.getHardwareTelemetry();
    if (this._paused) {
      return { ...t, standbyReady: false, paused: true, loadShedState: 'PAUSED' };
    }
    return t;
  }

  getPublicTelemetry() {
    if (typeof this.router.getPublicTelemetry === 'function') {
      const pub = this.router.getPublicTelemetry();
      return this._paused ? { ...pub, standbyReady: false, paused: true } : pub;
    }
    const raw = this.getTelemetry();
    const loadPct = Math.round((raw.cpuLoad || 0) * 100);
    const loadBucket = loadPct <= 25 ? 'LOW' : (loadPct <= 60 ? 'MEDIUM' : 'HIGH');
    const memPct = Math.round((raw.freeMemRatio || 0) * 100);
    const memBucket = memPct >= 50 ? 'HIGH' : (memPct >= 20 ? 'MEDIUM' : 'LOW');
    const cores = raw.cpuCount || 1;
    const tier = cores >= 16 ? 'TIER_1' : (cores >= 6 ? 'TIER_2' : 'TIER_3');
    return {
      standbyReady: Boolean(raw.standbyReady && !this._paused),
      paused: this._paused,
      tier,
      loadBucket,
      memBucket
    };
  }

  isPaused() {
    return this._paused;
  }

  pause() {
    if (!this._paused) {
      this._paused = true;
      this.emit('paused', { nodeId: this.nodeId });
    }
    return true;
  }

  resume() {
    if (this._paused) {
      this._paused = false;
      this.emit('resumed', { nodeId: this.nodeId });
      if (this.router && this.router.taskQueue.length > 0) {
        try { this.router.flushQueue(); } catch {}
      }
    }
    return true;
  }

  setPrivacyPreset(presetName) {
    const preset = getPrivacyPreset(presetName);
    this.privacyPreset = preset.id;
    this.failClosed = preset.failClosed;
    this.strictTransport = preset.strictTransport;
    this.allowLocalLoopback = preset.allowLocalLoopback;
    if (this.sandbox) {
      this.sandbox.privacyMode = preset.sandboxPrivacyMode;
      this.sandbox.isolatePerRequester = Boolean(preset.isolatePerRequester);
    }
    if (this.p2pNode) {
      if (typeof this.p2pNode._setPrivacyMode === 'function') this.p2pNode._setPrivacyMode(preset.id);
      this.p2pNode.noPexShare = !preset.allowPex;
      this.p2pNode.requireEphemeralKey = Boolean(preset.strictTransport);
    }
    if (preset.id !== 'balanced') {
      if (this._lanDiscovery && typeof this._lanDiscovery.stop === 'function') {
        Promise.resolve(this._lanDiscovery.stop()).catch(() => {});
        this._lanDiscovery = null;
      }
      if (this._capabilityGossip) {
        try {
          if (typeof this._capabilityGossip.close === 'function') this._capabilityGossip.close();
          else if (typeof this._capabilityGossip.stop === 'function') this._capabilityGossip.stop();
        } catch {}
        this._capabilityGossip = null;
      }
    }
    this.emit('privacyPresetChanged', { preset: preset.id, label: preset.label });
    return preset;
  }

  updateGuardrails(nextGuardrails = {}) {
    const normalized = normalizeGuardrails(mergeGuardrailConfigs(this.guardrails, nextGuardrails));
    this.guardrails = normalized;
    if (this.router) {
      if (typeof this.router.updateGuardrails === 'function') {
        this.router.updateGuardrails(normalized);
      } else {
        this.router.maxCpuThreshold = normalized.maxCpuThreshold;
        this.router.minFreeMemRatio = normalized.minFreeMemRatio;
      }
    }
    if (this.sandbox) {
      this.sandbox.maxMemoryMb = normalized.maxMemoryMb;
    }
    for (const worker of this._localWorkers.values()) {
      if (worker.router) {
        if (typeof worker.router.updateGuardrails === 'function') {
          worker.router.updateGuardrails(normalized);
        } else {
          worker.router.maxCpuThreshold = normalized.maxCpuThreshold;
          worker.router.minFreeMemRatio = normalized.minFreeMemRatio;
        }
      }
      if (worker.sandbox) {
        worker.sandbox.maxMemoryMb = normalized.maxMemoryMb;
      }
    }
    this.emit('guardrailsUpdated', normalized);
    return normalized;
  }

  getStatusSnapshot() {
    const peers = [];
    for (const [id, peer] of this.router.peerTable.entries()) {
      peers.push({
        nodeId: id,
        standbyReady: Boolean(peer.standbyReady),
        tier: peer.tier || 'TIER_3',
        latencyMs: peer.latencyMs,
        reputationScore: peer.reputationScore ?? 0.8,
        activeShards: peer.activeShards || 0
      });
    }
    let completed = 0;
    let active = 0;
    for (const wl of this._workloads.values()) {
      if (wl.settled) completed += 1;
      else active += 1;
    }
    return {
      nodeId: this.nodeId,
      paused: this._paused,
      privacyPreset: this.privacyPreset,
      peers,
      joinedMeshes: this._joinedMeshes.slice(),
      workloads: {
        total: this._workloads.size,
        active,
        completed
      },
      ledger: {
        enabled: Boolean(this.ledger),
        balance: this.ledger && typeof this.ledger.getBalance === 'function' ? this.ledger.getBalance(this.nodeId) : null
      }
    };
  }

  createInvite(options = {}) {
    const inviteMod = tryRequireOptional('./transport/invite');
    const meshId = options.meshId || crypto.randomBytes(16).toString('hex');
    const meshName = options.meshName || options.name || 'Open-Side Compute Mesh';
    const ttlMs = typeof options.ttlMs === 'number' && options.ttlMs > 0 ? options.ttlMs : 86400000;
    const endpoints = Array.isArray(options.endpoints) ? options.endpoints.slice() : [];
    if (endpoints.length === 0 && this.p2pNode && this.p2pNode.port) {
      const host = this.p2pNode.address || '127.0.0.1';
      endpoints.push(`${host}:${this.p2pNode.port}`);
    }

    if (inviteMod && typeof inviteMod.createInviteUri === 'function') {
      const uri = inviteMod.createInviteUri({
        meshId,
        meshName,
        endpoints,
        dhtBootstrap: options.dhtBootstrap || [],
        publicKey: this.crypto.identityPublicKeyHex,
        privateKey: this.crypto.identityPrivateKey,
        privacyPreset: options.privacyPreset || this.privacyPreset,
        ttlMs
      });
      const descriptor = typeof inviteMod.createMeshDescriptor === 'function'
        ? inviteMod.createMeshDescriptor({
            meshId,
            name: meshName,
            bootstrapPeers: endpoints,
            relayEndpoints: options.relayEndpoints || [],
            stunServers: options.stunServers || [],
            privacyMinPreset: options.privacyPreset || this.privacyPreset,
            policy: options.policy || { maxMemoryMb: this.guardrails.maxMemoryMb },
            organizerPublicKey: this.crypto.identityPublicKeyHex,
            organizerPrivateKey: this.crypto.identityPrivateKey,
            ttlMs
          })
        : null;
      const svg = typeof inviteMod.renderInviteSvgCard === 'function'
        ? inviteMod.renderInviteSvgCard(uri, meshName)
        : '';
      return { meshId, meshName, uri, descriptor, svg };
    }

    const params = new URLSearchParams({
      mesh: meshId,
      name: meshName,
      priv: options.privacyPreset || this.privacyPreset,
      pk: this.crypto.identityPublicKeyHex || ''
    });
    if (endpoints.length > 0) params.set('ep', endpoints[0]);
    const uri = `openside://v1/join?${params.toString()}`;
    return { meshId, meshName, uri, descriptor: null, svg: '' };
  }

  async joinMesh(uriOrDescriptor, options = {}) {
    const inviteMod = tryRequireOptional('./transport/invite');
    let parsed;

    if (typeof uriOrDescriptor === 'string') {
      const trimmed = uriOrDescriptor.trim();
      if (trimmed.startsWith('{')) {
        uriOrDescriptor = JSON.parse(trimmed);
      } else if (inviteMod && typeof inviteMod.verifyInviteUri === 'function') {
        const res = inviteMod.verifyInviteUri(trimmed, { now: options.now });
        if (!res || res.valid === false) {
          throw new Error(res?.error || 'Invalid or expired openside:// invite URI');
        }
        parsed = res.data || (typeof inviteMod.parseInviteUri === 'function' ? inviteMod.parseInviteUri(trimmed) : null);
      } else {
        if (!trimmed.startsWith('openside://')) {
          throw new TypeError('Invalid invite URI: must start with openside://');
        }
        const u = new URL(trimmed);
        parsed = {
          meshId: u.searchParams.get('mesh') || u.searchParams.get('xt') || 'mesh',
          meshName: u.searchParams.get('name') || u.searchParams.get('dn') || 'Open-Side Mesh',
          privacyPreset: u.searchParams.get('priv') || u.searchParams.get('mode') || 'balanced',
          endpoints: u.searchParams.getAll('ep'),
          publicKey: u.searchParams.get('pk') || null
        };
      }
    }

    if (!parsed && uriOrDescriptor && typeof uriOrDescriptor === 'object') {
      if (inviteMod && typeof inviteMod.verifyMeshDescriptor === 'function') {
        const res = inviteMod.verifyMeshDescriptor(uriOrDescriptor, { now: options.now });
        if (!res || res.valid === false) {
          throw new Error(res?.error || 'Invalid or expired .osmesh descriptor');
        }
      }
      parsed = {
        meshId: uriOrDescriptor.meshId || 'mesh',
        meshName: uriOrDescriptor.name || uriOrDescriptor.meshName || 'Open-Side Mesh',
        privacyPreset: uriOrDescriptor.privacyMinPreset || uriOrDescriptor.privacyPreset || 'balanced',
        endpoints: uriOrDescriptor.bootstrapPeers || uriOrDescriptor.endpoints || [],
        publicKey: uriOrDescriptor.organizerPublicKey || uriOrDescriptor.publicKey || null
      };
    }

    if (!parsed) {
      throw new TypeError('joinMesh requires an openside:// URI string or .osmesh descriptor object');
    }

    const joinedInfo = {
      meshId: parsed.meshId,
      meshName: parsed.meshName || 'Open-Side Mesh',
      privacyPreset: parsed.privacyPreset || this.privacyPreset,
      endpoints: Array.isArray(parsed.endpoints) ? parsed.endpoints : [],
      joinedAt: new Date().toISOString()
    };
    this._joinedMeshes.push(joinedInfo);
    if (this._joinedMeshes.length > 32) this._joinedMeshes.shift();
    this.emit('meshJoined', joinedInfo);
    return joinedInfo;
  }

  async emergencyKill() {
    this.pause();
    for (const [id, wl] of this._workloads.entries()) {
      if (!wl.settled) {
        this._failWorkload(wl, 'CANCELLED', 'EMERGENCY_KILL', `Workload ${id} halted by emergency kill switch`);
      }
    }
    if (this.sandbox && typeof this.sandbox.terminateAllWorkers === 'function') {
      try { await this.sandbox.terminateAllWorkers(); } catch {}
    }
    for (const w of this._localWorkers.values()) {
      if (w.sandbox && typeof w.sandbox.terminateAllWorkers === 'function') {
        try { await w.sandbox.terminateAllWorkers(); } catch {}
      }
    }
    this.emit('killed', { nodeId: this.nodeId });
    return true;
  }

  /**
   * Rotates the active HKDF-SHA512 session epoch and invalidates cached session keys.
   */
  rotateSessionKeys(nextEpoch) {
    if (nextEpoch !== undefined) {
      if (!Number.isSafeInteger(nextEpoch) || nextEpoch < 0) {
        throw new RangeError('Invalid epoch: must be a non-negative safe integer');
      }
      this.sessionEpoch = nextEpoch;
    } else {
      this.sessionEpoch += 1;
    }
    this._sessionKeys.clear();
    this._dispatchedInEpoch = 0;
    this.emit('sessionRotated', { epoch: this.sessionEpoch });
    return this.sessionEpoch;
  }

  /**
   * Derives or retrieves the cached 32-byte HKDF-SHA512 session key for a peer.
   */
  getSessionKey(peerId, peerPublicKey, epoch = this.sessionEpoch) {
    if (this.p2pNode && typeof this.p2pNode.getSessionKey === 'function') {
      const p2pKey = this.p2pNode.getSessionKey(peerId, epoch);
      if (p2pKey) {
        return p2pKey;
      }
    }
    let pubKey = peerPublicKey;
    if (!pubKey) {
      const reg = this._peerRegistry.get(peerId) || this.router.peerTable.get(peerId);
      pubKey = reg ? reg.publicKey : null;
    }
    if (!pubKey) {
      throw new Error(`Unknown peer public key for ${peerId}`);
    }
    const cacheKey = `${this.nodeId}:${peerId}:${epoch}`;
    let key = this._sessionKeys.get(cacheKey);
    if (!key) {
      key = this.crypto.deriveSessionKey(pubKey, { epoch });
      this._sessionKeys.set(cacheKey, key);
    }
    return key;
  }

  _getPairwiseSessionKey(engine, localId, remoteId, remotePublicKey, epoch = this.sessionEpoch) {
    const cacheKey = `${localId}:${remoteId}:${epoch}`;
    let key = this._sessionKeys.get(cacheKey);
    if (!key) {
      key = engine.deriveSessionKey(remotePublicKey, { epoch });
      this._sessionKeys.set(cacheKey, key);
    }
    return key;
  }

  _makeLocalIpcPath(workerId) {
    const suffix = `${String(workerId).slice(0, 12)}-${process.pid}-${crypto.randomUUID()}`;
    if (process.platform === 'win32') {
      return `\\\\.\\pipe\\openside-sea-${suffix}`;
    }
    return path.join(os.tmpdir(), `openside-sea-${suffix}.sock`);
  }

  /**
   * Registers a compute peer and optional transport/execution descriptors.
   */
  registerPeer(peerNodeId, publicKey, telemetryOrOptions = {}) {
    const opts = telemetryOrOptions && typeof telemetryOrOptions === 'object' ? telemetryOrOptions : {};
    const endpoint = opts.endpoint || ((opts.port !== undefined || opts.ipcPath !== undefined)
      ? { host: opts.host || '127.0.0.1', port: opts.port, ipcPath: opts.ipcPath }
      : null);

    this._peerRegistry.set(peerNodeId, {
      nodeId: peerNodeId,
      publicKey,
      endpoint,
      p2pNode: opts.p2pNode || null,
      crypto: opts.crypto || null,
      sandbox: opts.sandbox || null,
      router: opts.router || null,
      executor: typeof opts.executor === 'function' ? opts.executor : null,
      checkHostTelemetry: Boolean(opts.checkHostTelemetry || opts.os),
      isLocalWorker: Boolean(opts.isLocalWorker),
      localEndpointAuto: Boolean(opts.localEndpointAuto),
      localWorkerHandle: opts.localWorkerHandle || null,
      p2pOptions: opts.p2pOptions || null
    });

    // Populate registry BEFORE router.registerPeer because router may autoFlush queued shards immediately
    this.router.registerPeer(peerNodeId, publicKey, telemetryOrOptions);
  }

  updatePeerTelemetry(peerNodeId, telemetry = {}) {
    return this.router.updatePeerTelemetry(peerNodeId, telemetry);
  }

  unregisterPeer(peerNodeId, options = { remove: true }) {
    this._failPendingP2PShardsForPeer(peerNodeId, `Peer ${peerNodeId} unregistered`);
    const outcome = this.router.handlePeerDisconnect(peerNodeId, options);
    this._connectedPeers.delete(peerNodeId);
    this._pendingConnections.delete(peerNodeId);
    this._pendingKeyRotations.delete(peerNodeId);
    if (options && options.remove) {
      this._peerRegistry.delete(peerNodeId);
    }
    for (const key of this._sessionKeys.keys()) {
      if (key.includes(`:${peerNodeId}:`) || key.startsWith(`${peerNodeId}:`)) {
        this._sessionKeys.delete(key);
      }
    }
    return outcome;
  }

  /**
   * Creates, binds (over P2P loopback TCP/IPC when available), and registers a local standby worker node.
   */
  async addLocalWorker(options = {}) {
    if (this._closed) {
      throw new Error('Cannot add worker: ComputeSea is closed');
    }

    const activePreset = getPrivacyPreset(this.privacyPreset);
    const workerGuardrails = normalizeGuardrails(mergeGuardrailConfigs(this.guardrails, {
      ...(options.guardrails || {}),
      ...(options.maxCpuThreshold !== undefined ? { maxCpuThreshold: options.maxCpuThreshold } : {}),
      ...(options.minFreeMemRatio !== undefined ? { minFreeMemRatio: options.minFreeMemRatio } : {}),
      ...(options.maxConcurrentShards !== undefined ? { maxConcurrentShards: options.maxConcurrentShards } : {})
    }));

    let workerCrypto = options.crypto || new MeshCryptoEngine(options.cryptoOptions);
    const workerSandbox = options.sandbox || new StandbySandbox({
      maxMemoryMb: workerGuardrails.maxMemoryMb,
      maxExecutionMs: this.defaultShardTimeoutMs,
      privacyMode: activePreset.sandboxPrivacyMode,
      isolatePerRequester: Boolean(activePreset.isolatePerRequester),
      ...(options.sandboxOptions || {})
    });
    const workerRouter = options.router || new GridRouter(workerCrypto.nodeId, {
      guardrails: workerGuardrails,
      ...(options.maxCpuThreshold !== undefined ? { maxCpuThreshold: options.maxCpuThreshold } : {}),
      ...(options.minFreeMemRatio !== undefined ? { minFreeMemRatio: options.minFreeMemRatio } : {}),
      ...(options.routerOptions || {}),
      os: options.os || (options.routerOptions && options.routerOptions.os)
    });
    const checkHostTelemetry = Boolean(options.checkHostTelemetry || options.os);
    const localEndpointAuto = Boolean(
      !options.endpoint &&
      !options.p2pNode &&
      options.port === undefined &&
      options.host === undefined &&
      options.ipcPath === undefined &&
      !options.preferTcpOnly
    );

    let workerP2P = options.p2pNode || null;
    let endpoint = options.endpoint || null;

    const useP2P = options.useP2P !== undefined ? Boolean(options.useP2P) : this.enableP2P;
    if (!workerP2P && useP2P) {
      const P2PNodeClass = this._resolveP2PNodeClass();
      if (P2PNodeClass) {
        workerP2P = new P2PNodeClass({
          crypto: workerCrypto,
          router: workerRouter,
          sandbox: workerSandbox,
          enforceTelemetry: checkHostTelemetry,
          ...(options.p2pOptions || {})
        });
        if (workerP2P.crypto && !options.crypto) {
          workerCrypto = workerP2P.crypto;
        }
      }
    }

    const workerId = (workerP2P && workerP2P.nodeId) ? workerP2P.nodeId : workerCrypto.nodeId;
    if (workerRouter.localNodeId !== workerId) {
      workerRouter.localNodeId = workerId;
    }

    if (workerP2P) {
      if (typeof workerP2P._handleShardDispatch !== 'function') {
        this._bindWorkerP2P(workerP2P, workerCrypto, workerSandbox, workerRouter, {
          checkHostTelemetry
        });
      }
      if (!endpoint && typeof workerP2P.listen === 'function') {
        let listenOpts;
        if (options.ipcPath) {
          listenOpts = { ipcPath: options.ipcPath };
        } else if (options.port !== undefined || options.host !== undefined) {
          listenOpts = {
            host: options.host || '127.0.0.1',
            port: options.port !== undefined ? options.port : 0,
            allowIpcFallback: !options.preferTcpOnly
          };
        } else if (this._preferIpcForLocalWorkers || options.preferIpc) {
          listenOpts = { ipcPath: this._makeLocalIpcPath(workerId) };
        }
        const addr = listenOpts ? await workerP2P.listen(listenOpts) : await workerP2P.listen();
        endpoint = {
          host: (addr && addr.address) || '127.0.0.1',
          port: addr && addr.port,
          ipcPath: addr && addr.ipcPath
        };
      }
    }

    let initialTelemetry = {
      standbyReady: options.standbyReady !== undefined ? options.standbyReady : true,
      latencyMs: options.latencyMs !== undefined ? options.latencyMs : 10,
      capacityScore: options.capacityScore !== undefined ? options.capacityScore : 100,
      cpuLoad: options.cpuLoad !== undefined ? options.cpuLoad : 0.10,
      freeMemRatio: options.freeMemRatio !== undefined ? options.freeMemRatio : 0.65,
      maxConcurrentShards: options.maxConcurrentShards
    };

    if (options.os || options.checkHostTelemetry) {
      const live = workerRouter.getHardwareTelemetry();
      initialTelemetry = {
        ...initialTelemetry,
        standbyReady: live.standbyReady,
        cpuLoad: live.cpuLoad,
        freeMemRatio: live.freeMemRatio,
        freeMemBytes: live.freeMemBytes
      };
    }

    const handle = {
      workerId,
      nodeId: workerId,
      publicKey: workerCrypto.publicKey,
      crypto: workerCrypto,
      sandbox: workerSandbox,
      router: workerRouter,
      p2pNode: workerP2P,
      endpoint,
      setTelemetry: (telem) => this.updatePeerTelemetry(workerId, telem),
      close: async () => {
        this.unregisterPeer(workerId, { remove: true });
        this._localWorkers.delete(workerId);
        const activeP2P = handle.p2pNode;
        if (activeP2P && typeof activeP2P.close === 'function') {
          await activeP2P.close();
        }
      }
    };

    this._localWorkers.set(workerId, handle);
    this.registerPeer(workerId, workerCrypto.publicKey, {
      ...initialTelemetry,
      endpoint,
      p2pNode: workerP2P,
      crypto: workerCrypto,
      sandbox: workerSandbox,
      router: workerRouter,
      checkHostTelemetry,
      isLocalWorker: true,
      localEndpointAuto,
      localWorkerHandle: handle,
      p2pOptions: options.p2pOptions || null
    });

    return handle;
  }

  _bindWorkerP2P(workerP2P, workerCrypto, workerSandbox, workerRouter, opts = {}) {
    if (!workerP2P || workerP2P._computeSeaWorkerBound) return;
    workerP2P._computeSeaWorkerBound = true;
    const workerId = workerP2P.nodeId || workerCrypto.nodeId;
    const processed = new Set();
    const activeExecutions = new Map();

    const handleCancel = (cancelInfo) => {
      const shardId = cancelInfo && typeof cancelInfo === 'object' ? cancelInfo.shardId : cancelInfo;
      if (typeof shardId !== 'string' || !shardId) return;
      const active = activeExecutions.get(shardId);
      if (active) {
        active.aborted = true;
        try { active.abortController.abort(new Error(`Shard ${shardId} cancelled`)); } catch {}
      }
      if (opts.wasmEngine && typeof opts.wasmEngine.cancel === 'function') {
        try { opts.wasmEngine.cancel(shardId); } catch {}
      }
      this.emit('workerShardCancelled', { workerId, shardId });
    };

    workerP2P.on('cancelShard', handleCancel);
    workerP2P.on('CANCEL', handleCancel);

    const onDispatch = async (arg1, arg2, arg3) => {
      const msg = extractIncomingMessage(arg1, arg2, arg3);
      if (!msg) return;
      if (msg.type === 'CANCEL') {
        handleCancel(msg.payload);
        return;
      }
      if (msg.type !== 'SHARD_DISPATCH') return;

      const payload = msg.payload || {};
      const shard = payload.shard;
      const requesterId = payload.requesterId || msg.peerId;
      if (!shard || !shard.shardId || !requesterId) return;

      const dedupKey = payload.dispatchId || `${shard.shardId}:${shard.attempts || 1}`;
      if (processed.has(dedupKey)) return;
      processed.add(dedupKey);
      if (processed.size > 2000) {
        const first = processed.values().next().value;
        processed.delete(first);
      }

      const abortController = new AbortController();
      const execState = { abortController, aborted: false };
      activeExecutions.set(shard.shardId, execState);

      try {
        if (opts.checkHostTelemetry) {
          const gate = workerRouter.canAcceptShard();
          if (!gate.accepted) {
            await workerP2P.sendEncryptedMessage(requesterId, 'SHARD_REJECTED', {
              dispatchId: payload.dispatchId,
              shardId: shard.shardId,
              attempt: shard.attempts || 1,
              reason: gate.loadShedState,
              telemetry: gate.telemetry
            });
            return;
          }
        }

        const execResult = await this._runSandboxExecution(workerSandbox, shard, {
          ...(payload.execOptions || {}),
          signal: abortController.signal
        });
        if (execState.aborted || abortController.signal.aborted) {
          return;
        }
        const workerPocSecret = (typeof workerP2P.getSessionKey === 'function' ? workerP2P.getSessionKey(requesterId, payload.epoch) : null) ||
          (payload.requesterPublicKey && typeof workerCrypto.deriveSessionKey === 'function'
            ? workerCrypto.deriveSessionKey(payload.requesterPublicKey, { epoch: payload.epoch ?? 1 })
            : this._internalPocSecret);
        const proofOfCompute = workerCrypto.signProofOfCompute(shard.shardId, execResult.output, workerPocSecret);

        await workerP2P.sendEncryptedMessage(requesterId, 'SHARD_RESULT', {
          dispatchId: payload.dispatchId,
          shardId: shard.shardId,
          index: shard.index,
          attempt: shard.attempts || 1,
          output: execResult.output,
          executionTimeMs: execResult.executionTimeMs,
          proofOfCompute,
          workerId,
          workerPublicKey: workerCrypto.publicKey
        });
      } catch (err) {
        if (execState.aborted || abortController.signal.aborted || (err && err.code === 'ERR_SHARD_CANCELLED')) {
          return;
        }
        try {
          await workerP2P.sendEncryptedMessage(requesterId, 'SHARD_ERROR', {
            dispatchId: payload.dispatchId,
            shardId: shard.shardId,
            attempt: shard.attempts || 1,
            reason: err && err.code ? err.code : 'SANDBOX_EXECUTION_ERROR',
            error: err && err.message ? err.message : String(err)
          });
        } catch {
          // Ignore send failure if requester socket already closed
        }
      } finally {
        if (activeExecutions.get(shard.shardId) === execState) {
          activeExecutions.delete(shard.shardId);
        }
      }
    };

    workerP2P.on('message', onDispatch);
    workerP2P.on('SHARD_DISPATCH', (payload, peerId) => onDispatch('SHARD_DISPATCH', payload, peerId));
  }

  async start(startOptions = {}) {
    let listening = null;
    if (this.p2pNode && typeof this.p2pNode.listen === 'function' && !this.p2pNode.server?.listening) {
      listening = await this.p2pNode.listen();
    }

    const shouldDiscover = startOptions && startOptions.autoDiscover !== undefined
      ? Boolean(startOptions.autoDiscover)
      : this.autoDiscover;

    if (shouldDiscover && this.privacyPreset === 'balanced' && this.p2pNode) {
      const LanDiscoveryClass = tryRequireOptional('./node', 'LanDiscovery');
      if (LanDiscoveryClass && !this._lanDiscovery) {
        try {
          const listenPort = (listening && listening.port) || this.p2pNode.port || 0;
          this._lanDiscovery = new LanDiscoveryClass({
            privacyMode: this.privacyPreset,
            nodeId: this.nodeId,
            publicKey: this.crypto.publicKey,
            identityPublicKey: this.crypto.identityPublicKeyHex,
            listenPort,
            crypto: this.crypto,
            capabilities: this.getPublicTelemetry(),
            multicastAddress: startOptions.multicastAddress || '239.255.79.83',
            port: startOptions.multicastPort !== undefined ? startOptions.multicastPort : 41234,
            ...(startOptions.lanDiscoveryOptions || {})
          });
          this._lanDiscovery.on('warn', () => {});
          this._lanDiscovery.on('peerDiscovered', (peerInfo) => {
            if (peerInfo && peerInfo.nodeId && peerInfo.nodeId !== this.nodeId && peerInfo.publicKey) {
              if (!this.router.peerTable.has(peerInfo.nodeId)) {
                try {
                  this.registerPeer(peerInfo.nodeId, peerInfo.publicKey, {
                    host: peerInfo.host || peerInfo.address || '127.0.0.1',
                    port: peerInfo.port,
                    standbyReady: true,
                    ...(peerInfo.capabilities && typeof peerInfo.capabilities === 'object' ? peerInfo.capabilities : {})
                  });
                } catch {}
              }
              this.emit('peerDiscovered', peerInfo);
            }
          });
          if (typeof this._lanDiscovery.start === 'function') {
            await this._lanDiscovery.start().catch(() => {});
          }
        } catch {
          this._lanDiscovery = null;
        }
      }

      const CapabilityGossipClass = tryRequireOptional('./gossip', 'CapabilityGossip');
      if (CapabilityGossipClass && !this._capabilityGossip) {
        try {
          this._capabilityGossip = new CapabilityGossipClass({
            nodeId: this.nodeId,
            privacyMode: this.privacyPreset
          });
          if (typeof this._capabilityGossip.attachNode === 'function') {
            this._capabilityGossip.attachNode(this.p2pNode);
          }
          if (typeof this._capabilityGossip.publishLocal === 'function') {
            this._capabilityGossip.publishLocal(this.getPublicTelemetry());
          }
          this._capabilityGossip.on('peerUpdated', (ev) => {
            if (ev && ev.peerId && ev.peerId !== this.nodeId && ev.capability && this.router.peerTable.has(ev.peerId)) {
              try { this.router.updatePeerTelemetry(ev.peerId, ev.capability); } catch {}
            }
            this.emit('gossipPeerUpdated', ev);
          });
        } catch {
          this._capabilityGossip = null;
        }
      }
    }

    return listening;
  }

  async listen() {
    return this.start();
  }

  async stop() {
    return this.close();
  }

  _failPendingP2PShardsForPeer(peerId, reasonMessage) {
    for (const [shardId, pending] of this._pendingP2PShards.entries()) {
      if (pending.peerId === peerId) {
        this._pendingP2PShards.delete(shardId);
        clearTimeout(pending.timer);
        pending.reject(Object.assign(new Error(reasonMessage), {
          code: 'PEER_DISCONNECTED',
          recoverable: true
        }));
      }
    }
  }

  async _ensureP2PSession(peerId, descriptor) {
    if (!this.p2pNode) {
      throw new Error('P2PNode not available on coordinator');
    }

    if (typeof this.p2pNode.getPeer === 'function') {
      const livePeer = this.p2pNode.getPeer(peerId);
      if (livePeer && livePeer.state === 'ESTABLISHED' && livePeer.socket && !livePeer.socket.destroyed && livePeer.socket.writable) {
        const entry = {
          socket: livePeer.socket,
          sessionKey: livePeer.sessionKey,
          p2pPeerId: peerId
        };
        this._connectedPeers.set(peerId, entry);
        return entry;
      }
    }

    const existing = this._connectedPeers.get(peerId);
    if (existing && existing.socket && !existing.socket.destroyed && existing.socket.writable !== false) {
      return existing;
    }

    if (this._pendingConnections.has(peerId)) {
      return this._pendingConnections.get(peerId);
    }

    const connectPromise = (async () => {
      try {
        let socket;
        try {
          socket = await this.p2pNode.connect(descriptor.endpoint);
        } catch (connErr) {
          const canFallbackToIpc = Boolean(
            isTcpRestrictedError(connErr) &&
            descriptor.isLocalWorker &&
            descriptor.localEndpointAuto &&
            descriptor.endpoint &&
            !descriptor.endpoint.ipcPath &&
            descriptor.p2pNode &&
            descriptor.crypto
          );
          if (!canFallbackToIpc) {
            throw connErr;
          }

          const P2PNodeClass = this._resolveP2PNodeClass();
          if (!P2PNodeClass) {
            throw connErr;
          }

          this._preferIpcForLocalWorkers = true;
          const oldP2P = descriptor.p2pNode;
          if (oldP2P && typeof oldP2P.close === 'function') {
            await oldP2P.close().catch(() => {});
          }

          const replacementP2P = new P2PNodeClass({
            crypto: descriptor.crypto,
            router: descriptor.router,
            sandbox: descriptor.sandbox,
            enforceTelemetry: Boolean(descriptor.checkHostTelemetry),
            ...(descriptor.p2pOptions || {})
          });

          if (typeof replacementP2P._handleShardDispatch !== 'function') {
            this._bindWorkerP2P(replacementP2P, descriptor.crypto, descriptor.sandbox, descriptor.router, {
              checkHostTelemetry: Boolean(descriptor.checkHostTelemetry)
            });
          }

          const ipcPath = this._makeLocalIpcPath(peerId);
          const addr = await replacementP2P.listen({ ipcPath });
          const nextEndpoint = {
            host: 'ipc',
            port: 0,
            ipcPath: addr && addr.ipcPath ? addr.ipcPath : ipcPath
          };

          descriptor.p2pNode = replacementP2P;
          descriptor.endpoint = nextEndpoint;
          if (descriptor.localWorkerHandle) {
            descriptor.localWorkerHandle.p2pNode = replacementP2P;
            descriptor.localWorkerHandle.endpoint = nextEndpoint;
          }

          socket = await this.p2pNode.connect(descriptor.endpoint);
        }

        let sessionKey = null;
        if (typeof this.p2pNode.initiateHandshake === 'function') {
          sessionKey = await this.p2pNode.initiateHandshake(socket, descriptor.publicKey, {
            epoch: this.sessionEpoch
          });
        }

        let p2pPeerId = peerId;
        if (typeof this.p2pNode.getPeer === 'function' && !this.p2pNode.getPeer(peerId) && this.p2pNode.peers instanceof Map) {
          for (const [id, p] of this.p2pNode.peers.entries()) {
            if (p && p.socket === socket) {
              p2pPeerId = id;
              break;
            }
          }
        }

        const entry = { socket, sessionKey, p2pPeerId };
        this._connectedPeers.set(peerId, entry);

        if (socket && typeof socket.once === 'function') {
          socket.once('close', () => {
            if (this._connectedPeers.get(peerId) === entry) {
              this._connectedPeers.delete(peerId);
            }
            this._failPendingP2PShardsForPeer(peerId, `Peer ${peerId} socket closed mid-shard`);
          });
          socket.once('error', (err) => {
            if (this._connectedPeers.get(peerId) === entry) {
              this._connectedPeers.delete(peerId);
            }
            this._failPendingP2PShardsForPeer(peerId, `Peer ${peerId} socket error: ${err && err.message ? err.message : 'UNKNOWN'}`);
          });
        }

        return entry;
      } finally {
        this._pendingConnections.delete(peerId);
      }
    })();

    this._pendingConnections.set(peerId, connectPromise);
    return connectPromise;
  }

  async _syncPeerP2PEpoch(targetPeerId, targetEpoch, sessionEntry) {
    if (!this.p2pNode || typeof this.p2pNode.getPeer !== 'function') {
      return sessionEntry ? sessionEntry.sessionKey : null;
    }

    if (!this._peerEpochMutexes) {
      this._peerEpochMutexes = new Map();
    }
    const currentMutex = this._peerEpochMutexes.get(targetPeerId) || Promise.resolve();
    let releaseMutex;
    const nextMutex = new Promise((resolve) => { releaseMutex = resolve; });
    this._peerEpochMutexes.set(targetPeerId, nextMutex);

    await currentMutex;
    try {
      const livePeer = this.p2pNode.getPeer(targetPeerId);
      if (!livePeer || typeof this.p2pNode.rotateSessionKey !== 'function') {
        return sessionEntry ? sessionEntry.sessionKey : null;
      }

      if (livePeer.epoch >= targetEpoch) {
        if (sessionEntry) {
          sessionEntry.sessionKey = livePeer.sessionKey;
        }
        return livePeer.sessionKey;
      }

      const rotatedKey = await this.p2pNode.rotateSessionKey(targetPeerId, targetEpoch);
      if (sessionEntry) {
        sessionEntry.sessionKey = rotatedKey;
      }
      return rotatedKey;
    } finally {
      releaseMutex();
      if (this._peerEpochMutexes.get(targetPeerId) === nextMutex) {
        this._peerEpochMutexes.delete(targetPeerId);
      }
    }
  }

  async _runSandboxExecution(sandbox, shard, options = {}) {
    const signal = options && options.signal ? options.signal : null;
    if (signal && signal.aborted) {
      const abortErr = new Error(`Shard ${shard && shard.shardId ? shard.shardId : ''} cancelled`);
      abortErr.code = 'ERR_SHARD_CANCELLED';
      throw abortErr;
    }

    const timeoutMs = options.timeoutMs !== undefined ? options.timeoutMs : options.shardTimeoutMs;

    const runCore = async () => {
      if (shard && shard.wasmBinary) {
        const WasmEngineClass = tryRequireOptional('./wasm', 'WasmEngine');
        if (!WasmEngineClass) {
          throw Object.assign(new Error('WasmEngine unavailable for wasmBinary shard'), { code: 'WASM_UNAVAILABLE' });
        }
        const engine = options.wasmEngine || new WasmEngineClass({ maxExecutionMs: timeoutMs || this.defaultShardTimeoutMs });
        return engine.executeIsolatedWasmAsync({
          shardId: shard.shardId,
          wasmBinary: shard.wasmBinary,
          exportName: shard.exportName || 'main',
          args: Array.isArray(shard.args) ? shard.args : (Array.isArray(shard.inputData) ? shard.inputData : []),
          inputData: shard.inputData,
          mode: shard.mode || (shard.runtime === 'wasi' ? 'wasi-preview1' : 'raw'),
          timeoutMs: timeoutMs || this.defaultShardTimeoutMs,
          signal
        });
      }

      if (typeof sandbox.validateTaskCode === 'function') {
        const validation = sandbox.validateTaskCode(shard.taskCode);
        if (!validation || validation.valid !== true) {
          const err = new Error(validation && validation.error ? validation.error : 'Task code failed static AST validation');
          err.code = 'SANDBOX_VALIDATION_FAILED';
          throw err;
        }
      }

      if (typeof sandbox.executeIsolatedShardAsync === 'function' && options.syncSandbox !== true) {
        return sandbox.executeIsolatedShardAsync(shard, {
          timeoutMs,
          memoryLimitMb: options.memoryLimitMb
        });
      }

      return sandbox.executeIsolatedShard(shard);
    };

    if (!signal) {
      return runCore();
    }

    return new Promise((resolve, reject) => {
      let settled = false;
      const onAbort = () => {
        if (settled) return;
        settled = true;
        const abortErr = new Error(`Shard ${shard && shard.shardId ? shard.shardId : ''} cancelled`);
        abortErr.code = 'ERR_SHARD_CANCELLED';
        reject(abortErr);
      };
      signal.addEventListener('abort', onAbort, { once: true });
      runCore().then(
        (res) => {
          if (settled) return;
          settled = true;
          signal.removeEventListener('abort', onAbort);
          resolve(res);
        },
        (err) => {
          if (settled) return;
          settled = true;
          signal.removeEventListener('abort', onAbort);
          reject(err);
        }
      );
    });
  }

  _checkRequesterCredit(requesterId, partitions, options = {}) {
    if (!this.ledger) {
      return { ok: true, estimatedCost: 0 };
    }

    let estimatedCost;
    if (typeof options.estimatedCost === 'number' && Number.isFinite(options.estimatedCost)) {
      estimatedCost = Math.max(0, options.estimatedCost);
    } else if (typeof this.ledger.calculateCredit === 'function') {
      const estMs = options.estimatedExecutionMs !== undefined ? options.estimatedExecutionMs : 1;
      estimatedCost = partitions.reduce((acc, part) => {
        const size = Array.isArray(part.inputData) ? Math.max(1, part.inputData.length) : 1;
        const unit = this.ledger.calculateCredit(estMs, size);
        return acc + (typeof unit === 'number' && Number.isFinite(unit) && unit > 0 ? unit : 0);
      }, 0);
    } else {
      estimatedCost = partitions.length;
    }

    const readAvailableBalance = () => {
      if (typeof this.ledger.getAccount === 'function') {
        const acct = this.ledger.getAccount(requesterId);
        if (!acct) return { exists: false, balance: 0 };
        const bal = typeof acct.availableBalance === 'number' ? acct.availableBalance : acct.balance;
        return { exists: true, balance: typeof bal === 'number' ? bal : 0 };
      }
      const bal = typeof this.ledger.getBalance === 'function' ? this.ledger.getBalance(requesterId) : 0;
      return { exists: true, balance: bal };
    };

    if (typeof this.ledger.checkCreditAvailable === 'function') {
      try {
        const available = this.ledger.checkCreditAvailable(requesterId, estimatedCost);
        if (available === false) {
          return {
            ok: false,
            estimatedCost,
            balance: readAvailableBalance().balance,
            error: `Insufficient credit balance for requester ${requesterId}: required >= ${estimatedCost}`
          };
        }
      } catch (err) {
        return {
          ok: false,
          estimatedCost,
          balance: readAvailableBalance().balance,
          error: err && err.message ? err.message : String(err)
        };
      }
    }

    const acctInfo = readAvailableBalance();
    if (!acctInfo.exists) {
      return {
        ok: false,
        estimatedCost,
        balance: 0,
        error: `Unknown requester account: ${requesterId}`
      };
    }
    const balance = acctInfo.balance;
    if (typeof balance !== 'number' || !Number.isFinite(balance) || balance < estimatedCost) {
      return {
        ok: false,
        estimatedCost,
        balance,
        error: `Insufficient credit balance for requester ${requesterId}: balance=${balance}, required=${estimatedCost}`
      };
    }

    return { ok: true, estimatedCost, balance };
  }

  /**
   * Orchestrates deterministic "Single Compute Sea" workload execution across
   * available P2P / local loopback nodes with fail-closed policy enforcement.
   * @param {string} taskCode
   * @param {any[]} datasetArray
   * @param {object} [options]
   * @returns {Promise<object>}
   */
  async submitWorkload(taskCode, datasetArray, options = {}) {
    if (this._closed || this._closing) {
      return {
        status: 'REJECTED',
        reason: 'COMPUTE_SEA_CLOSED',
        error: 'ComputeSea instance is closed',
        workloadId: null
      };
    }
    if (this._paused) {
      return {
        status: 'REJECTED',
        reason: 'COMPUTE_SEA_PAUSED',
        error: 'ComputeSea node is paused',
        workloadId: null
      };
    }

    if (options.shardTimeoutMs !== undefined && (!Number.isFinite(options.shardTimeoutMs) || options.shardTimeoutMs <= 0)) {
      throw new RangeError('Invalid shardTimeoutMs: must be a positive finite number');
    }
    if (options.timeoutMs !== undefined && (!Number.isFinite(options.timeoutMs) || options.timeoutMs <= 0)) {
      throw new RangeError('Invalid timeoutMs: must be a positive finite number');
    }

    const chunkSize = options.chunkSize !== undefined ? options.chunkSize : this.defaultChunkSize;
    const requesterId = options.requesterId || this.nodeId;
    const failClosed = options.failClosed !== undefined ? Boolean(options.failClosed) : this.failClosed;
    const verifyMode = options.verifyMode !== undefined ? String(options.verifyMode) : 'poc';
    if (verifyMode !== 'poc' && verifyMode !== 'quorum') {
      throw new RangeError(`Invalid verifyMode "${verifyMode}": must be 'poc' or 'quorum'`);
    }
    const quorumSize = options.quorumSize !== undefined ? options.quorumSize : 3;
    if (!Number.isSafeInteger(quorumSize) || quorumSize < 2) {
      throw new RangeError('Invalid quorumSize: must be an integer >= 2');
    }
    const quorumFallback = options.quorumFallback !== undefined ? String(options.quorumFallback) : 'fail';
    if (quorumFallback !== 'fail' && quorumFallback !== 'best-effort') {
      throw new RangeError(`Invalid quorumFallback "${quorumFallback}": must be 'fail' or 'best-effort'`);
    }
    const speculativeEndgame = options.speculativeEndgame !== undefined
      ? Boolean(options.speculativeEndgame)
      : (verifyMode === 'quorum');

    const deadlineMs = options.deadlineMs !== undefined
      ? options.deadlineMs
      : (options.queueTimeoutMs !== undefined
        ? options.queueTimeoutMs
        : (options.queueWaitTimeoutMs !== undefined ? options.queueWaitTimeoutMs : this.defaultQueueTimeoutMs));

    if (!Number.isFinite(deadlineMs) || deadlineMs <= 0) {
      throw new RangeError('Invalid deadlineMs/queueTimeoutMs: must be a positive finite number');
    }

    // 1. Partition deterministically via GridRouter (or wrap single direct DAG shard)
    const rawPartitions = options._directShard
      ? [options._directShard]
      : this.router.createTaskPartitions(taskCode, datasetArray, chunkSize);
    const workloadId = crypto.randomUUID();
    const startTime = performance.now();

    // 2. Fail-closed static AST pre-validation before any dispatch/credit spend when hardened sandbox exists
    if (!options._directShard || options._directShard.taskCode) {
      const codeToValidate = options._directShard ? options._directShard.taskCode : taskCode;
      if (typeof this.sandbox.validateTaskCode === 'function') {
        const validation = this.sandbox.validateTaskCode(codeToValidate);
        if (!validation || validation.valid !== true) {
          const res = {
            status: 'REJECTED',
            reason: 'SANDBOX_VALIDATION_FAILED',
            error: validation && validation.error ? validation.error : 'Task code rejected by sandbox pre-validator',
            workloadId,
            shardCount: rawPartitions.length,
            results: []
          };
          if (options.throwOnError) throw Object.assign(new Error(res.error), { reason: res.reason });
          return res;
        }
      }
    }

    if (rawPartitions.length === 0) {
      return {
        status: 'COMPLETED',
        workloadId,
        output: [],
        shardCount: 0,
        shards: [],
        proofs: [],
        settlements: [],
        totalCost: 0,
        durationMs: Number((performance.now() - startTime).toFixed(2))
      };
    }

    // 3. Refresh any OS-monitored local workers before selecting peers
    this._refreshLocalWorkerTelemetry();

    // 4. Evaluate node availability & quorum policy
    const peerCount = this.router.peerTable.size;
    const readyNodes = verifyMode === 'quorum'
      ? this.router.selectOptimalNodes(rawPartitions[0].shardId, quorumSize)
      : this.router.selectOptimalNodes(rawPartitions[0].shardId, 1);

    let effectiveQuorumSize = 1;
    if (verifyMode === 'quorum') {
      if (readyNodes.length < quorumSize) {
        if (quorumFallback === 'fail') {
          const reason = peerCount === 0
            ? 'FAIL_CLOSED_NO_NODES'
            : (readyNodes.length === 0 && failClosed ? 'ALL_PEERS_BUSY_OR_SHEDDING' : 'INSUFFICIENT_QUORUM_PEERS');
          const res = {
            status: 'REJECTED',
            reason,
            error: `Quorum (${quorumSize}) requires ${quorumSize} ready peers, found ${readyNodes.length}`,
            workloadId,
            shardCount: rawPartitions.length,
            requiredPeers: quorumSize,
            availablePeers: readyNodes.length,
            results: []
          };
          if (options.throwOnError) throw Object.assign(new Error(res.error), { reason: res.reason });
          return res;
        }
        effectiveQuorumSize = Math.max(1, readyNodes.length);
      } else {
        effectiveQuorumSize = quorumSize;
      }
    }

    if (peerCount === 0 && failClosed) {
      const res = {
        status: 'REJECTED',
        reason: 'FAIL_CLOSED_NO_NODES',
        error: 'Fail-closed: no compute nodes available in peerTable',
        workloadId,
        shardCount: rawPartitions.length,
        results: []
      };
      if (options.throwOnError) throw Object.assign(new Error(res.error), { reason: res.reason });
      return res;
    }

    if (peerCount > 0 && readyNodes.length === 0 && failClosed) {
      const res = {
        status: 'REJECTED',
        reason: 'ALL_PEERS_BUSY_OR_SHEDDING',
        error: 'Fail-closed: all compute nodes are busy or load-shedding (CPU > 25% or memory low)',
        workloadId,
        shardCount: rawPartitions.length,
        results: []
      };
      if (options.throwOnError) throw Object.assign(new Error(res.error), { reason: res.reason });
      return res;
    }

    // 5. Fail-closed pre-dispatch credit check via ProofOfComputeLedger when attached
    const creditCheckPartitions = verifyMode === 'quorum'
      ? rawPartitions.flatMap((p) => Array.from({ length: effectiveQuorumSize }, () => p))
      : rawPartitions;
    const creditCheck = this._checkRequesterCredit(requesterId, creditCheckPartitions, options);
    if (!creditCheck.ok) {
      const res = {
        status: 'REJECTED',
        reason: 'INSUFFICIENT_CREDIT_BALANCE',
        error: creditCheck.error,
        workloadId,
        requesterId,
        requiredCredit: creditCheck.estimatedCost,
        availableCredit: creditCheck.balance,
        shardCount: rawPartitions.length,
        results: []
      };
      if (options.throwOnError) throw Object.assign(new Error(res.error), { reason: res.reason });
      return res;
    }

    // Avoid shardId collision in GridRouter.inFlightShards if an identical task/dataset shard is currently active
    for (const part of rawPartitions) {
      if (this._activeRawPartitionIds.has(part.shardId)) {
        const res = {
          status: 'REJECTED',
          reason: 'DUPLICATE_INFLIGHT_SHARD',
          error: `Shard ${part.shardId} is already active in another in-flight workload`,
          workloadId,
          shardCount: rawPartitions.length,
          results: []
        };
        if (options.throwOnError) throw Object.assign(new Error(res.error), { reason: res.reason });
        return res;
      }
    }

    // Salt shardId per workload to prevent cross-workload collisions; expand replicas in quorum mode
    const basePartitions = rawPartitions.map((rawShard) => {
      const saltedShardId = crypto.createHash('sha256')
        .update(`${workloadId}:${rawShard.shardId}:${rawShard.index}`)
        .digest('hex');
      return {
        ...rawShard,
        shardId: saltedShardId,
        rawShardId: rawShard.shardId
      };
    });

    const quorumGroups = new Map();
    let partitions;
    if (verifyMode === 'quorum') {
      partitions = [];
      for (const basePart of basePartitions) {
        const selectedPeers = this.router.selectOptimalNodes(basePart.shardId, effectiveQuorumSize);
        const replicaList = [];
        const assignedPeerIds = selectedPeers.map((p) => p.nodeId);
        for (let rIdx = 0; rIdx < effectiveQuorumSize; rIdx++) {
          const replicaShardId = `${basePart.shardId}#r${rIdx}`;
          const preferredPeerId = assignedPeerIds[rIdx];
          const excludedPeerIds = assignedPeerIds.filter((_, idx) => idx !== rIdx);
          const replica = {
            ...basePart,
            shardId: replicaShardId,
            baseShardId: basePart.shardId,
            replicaIndex: rIdx,
            ...(preferredPeerId ? { preferredPeerId } : {}),
            ...(excludedPeerIds.length > 0 ? { excludedPeerIds } : {})
          };
          partitions.push(replica);
          replicaList.push(replica);
          if (speculativeEndgame && preferredPeerId && typeof this.router.registerSpeculativeReplica === 'function') {
            this.router.registerSpeculativeReplica(basePart.shardId, preferredPeerId);
          }
        }
        quorumGroups.set(basePart.shardId, {
          baseShardId: basePart.shardId,
          index: basePart.index,
          effectiveQuorumSize,
          majorityNeeded: Math.floor(effectiveQuorumSize / 2) + 1,
          replicas: replicaList,
          completed: [],
          failed: [],
          consensusSettled: false,
          consensus: null
        });
      }
    } else {
      partitions = basePartitions;
    }

    // Real escrow reservation per partition in ProofOfComputeLedger when available
    const reservedEscrowShardIds = [];
    if (this.ledger && typeof this.ledger.reserveEscrow === 'function') {
      const estMs = options.estimatedExecutionMs !== undefined ? options.estimatedExecutionMs : 1;
      try {
        for (const part of partitions) {
          const shardSize = Array.isArray(part.inputData) ? Math.max(1, part.inputData.length) : 1;
          const shardCost = typeof this.ledger.calculateCredit === 'function'
            ? this.ledger.calculateCredit(estMs, shardSize)
            : 1;
          if (shardCost > 0) {
            this.ledger.reserveEscrow(requesterId, shardCost, part.shardId);
            reservedEscrowShardIds.push(part.shardId);
          }
        }
      } catch (escrowErr) {
        for (const sId of reservedEscrowShardIds) {
          try {
            this.ledger.releaseEscrow(requesterId, undefined, sId);
          } catch {}
        }
        const res = {
          status: 'REJECTED',
          reason: 'ESCROW_RESERVATION_FAILED',
          error: escrowErr.message,
          workloadId,
          shardCount: partitions.length,
          results: []
        };
        if (options.throwOnError) throw Object.assign(new Error(res.error), { reason: res.reason });
        return res;
      }
    }

    // 6. Initialize workload orchestration state
    let resolveCompletion;
    const completionPromise = new Promise((resolve) => {
      resolveCompletion = resolve;
    });

    const workload = {
      id: workloadId,
      requesterId,
      verifyMode,
      quorumSize: effectiveQuorumSize,
      speculativeEndgame,
      quorumGroups,
      partitionCount: basePartitions.length,
      partitions,
      rawShardIds: new Set(rawPartitions.map((p) => p.shardId)),
      shardIds: new Set(partitions.map((p) => p.shardId)),
      settledShardIds: new Set(),
      reservedEscrowShardIds: new Set(reservedEscrowShardIds),
      options,
      startTime,
      results: new Map(),
      settlements: [],
      totalCost: 0,
      settled: false,
      deadlineTimer: null,
      pollTimer: null,
      resolve: (outcome) => {
        if (workload.settled) return;
        workload.settled = true;
        this._cleanupWorkloadResources(workload);
        resolveCompletion(outcome);
      }
    };

    this._workloads.set(workloadId, workload);
    if (this._workloads.size > 1000) {
      for (const [oldId, oldWl] of this._workloads.entries()) {
        if (this._workloads.size <= 1000) break;
        if (oldWl.settled && oldId !== workloadId) {
          this._workloads.delete(oldId);
        }
      }
    }

    for (const rawPart of rawPartitions) {
      this._activeRawPartitionIds.add(rawPart.shardId);
    }
    for (const part of partitions) {
      this._activeShardIds.add(part.shardId);
      this._shardTrackers.set(part.shardId, {
        workload,
        shard: part,
        currentPeerId: null
      });
    }

    // Bound total queue wait & drive automatic draining as peers recover or register
    workload.deadlineTimer = setTimeout(() => {
      if (workload.settled) return;
      const reason = this.router.peerTable.size === 0 ? 'QUEUE_TIMEOUT_NO_NODES' : 'QUEUE_TIMEOUT_PEERS_UNAVAILABLE';
      this._failWorkload(
        workload,
        'TIMEOUT',
        reason,
        `Workload ${workloadId} exceeded deadline (${deadlineMs}ms) with ${workload.results.size}/${partitions.length} shards completed`
      );
    }, deadlineMs);
    if (typeof workload.deadlineTimer.unref === 'function') {
      workload.deadlineTimer.unref();
    }

    workload.pollTimer = setInterval(() => {
      if (workload.settled) return;
      try {
        this._refreshLocalWorkerTelemetry();
        this.router.pruneExpiredQueue();
        if (this.router.taskQueue.length > 0) {
          this.router.flushQueue();
        }
      } catch {
        // Ignore transient poll tick errors; per-shard error paths handle failures cleanly
      }
    }, this.telemetryPollIntervalMs);
    if (typeof workload.pollTimer.unref === 'function') {
      workload.pollTimer.unref();
    }

    // 7. Atomic bounded queue capacity pre-check when queuing will occur
    this.router.pruneExpiredQueue();
    if (readyNodes.length === 0 && (this.router.taskQueue.length + partitions.length > this.router.maxQueueSize)) {
      this._failWorkload(
        workload,
        'REJECTED',
        'QUEUE_FULL',
        `Task queue capacity (${this.router.maxQueueSize}) exceeded`
      );
      const outcome = await completionPromise;
      if (options.throwOnError) throw new QueueFullError(outcome.error);
      return outcome;
    }

    // 8. Dispatch/queue all partitions atomically via GridRouter
    let queuedCount = 0;
    let lastQueueReason = peerCount === 0 ? 'FAIL_CLOSED_NO_NODES' : 'ALL_PEERS_BUSY_OR_SHEDDING';

    try {
      for (const part of partitions) {
        const dispatchOutcome = this.router.dispatchShard(part, { failClosed: false });
        if (dispatchOutcome.status === 'QUEUED') {
          queuedCount += 1;
          lastQueueReason = dispatchOutcome.reason || lastQueueReason;
        }
      }
    } catch (err) {
      const reason = err instanceof QueueFullError || err?.code === 'ERR_QUEUE_FULL'
        ? 'QUEUE_FULL'
        : 'DISPATCH_ERROR';
      this._failWorkload(workload, 'REJECTED', reason, err && err.message ? err.message : String(err));
      const outcome = await completionPromise;
      if (options.throwOnError) throw err;
      return outcome;
    }

    // 9. Policy handling when queued with no immediate dispatch or returnOnQueue requested:
    //    - No compute nodes available (peerCount === 0) and waitForDrain !== true -> immediate { status: 'QUEUED' } with timeout/auto-drain
    //    - Caller explicitly requested waitForDrain: false / returnOnQueue: true when queued -> immediate { status: 'QUEUED' } with timeout/auto-drain
    const shouldReturnQueuedImmediately = queuedCount > 0 && (
      options.returnOnQueue === true ||
      options.waitForDrain === false ||
      (peerCount === 0 && options.waitForDrain !== true)
    );

    if (shouldReturnQueuedImmediately) {
      return {
        status: 'QUEUED',
        reason: lastQueueReason,
        workloadId,
        shardCount: partitions.length,
        queuedCount,
        queueLength: this.router.taskQueue.length,
        queuedShards: partitions.map((p) => p.shardId),
        completion: completionPromise
      };
    }

    const finalOutcome = await completionPromise;
    if (options.throwOnError && finalOutcome.status !== 'COMPLETED') {
      const err = new Error(finalOutcome.error || finalOutcome.reason);
      err.reason = finalOutcome.reason;
      err.status = finalOutcome.status;
      throw err;
    }
    return finalOutcome;
  }

  _refreshLocalWorkerTelemetry() {
    for (const [peerId, descriptor] of this._peerRegistry.entries()) {
      if (descriptor && descriptor.router && descriptor.checkHostTelemetry) {
        const gate = typeof descriptor.router.canAcceptShard === 'function'
          ? descriptor.router.canAcceptShard()
          : null;
        const live = gate ? gate.telemetry : descriptor.router.getHardwareTelemetry();
        const standbyReady = gate ? Boolean(gate.accepted) : live.standbyReady;
        try {
          this.router.updatePeerTelemetry(peerId, {
            standbyReady,
            cpuLoad: live.cpuLoad,
            freeMemRatio: live.freeMemRatio,
            freeMemBytes: live.freeMemBytes
          });
        } catch {
          // Peer might have been unregistered concurrently
        }
      }
    }
  }

  _isLoadShedRejectionReason(reason) {
    return (
      reason === 'CPU_OVERLOAD' ||
      reason === 'MEMORY_EXHAUSTED' ||
      reason === 'CPU_AND_MEMORY_EXHAUSTED' ||
      reason === 'LOAD_SHEDDING' ||
      reason === 'TELEMETRY_INVALID' ||
      reason === 'OUTSIDE_SCHEDULE' ||
      reason === 'SCHEDULE_USER_ACTIVE' ||
      reason === 'POWER_ON_BATTERY' ||
      reason === 'BATTERY_LOW' ||
      reason === 'THERMAL_THROTTLED' ||
      reason === 'GAME_MODE_ACTIVE' ||
      reason === 'GPU_BUSY' ||
      reason === 'EVENT_LOOP_LAG'
    );
  }

  _cancelReplicaExecution(replicaShardId, peerId) {
    if (this.router) {
      if (typeof this.router.removeQueuedShard === 'function') {
        this.router.removeQueuedShard(replicaShardId);
      }
      if (this.router.inFlightShards && this.router.inFlightShards.has(replicaShardId)) {
        this.router.completeShard(replicaShardId);
      }
    }
    this._activeShardIds.delete(replicaShardId);
    this._shardTrackers.delete(replicaShardId);

    for (const [key, pending] of this._pendingP2PShards.entries()) {
      if (pending && (pending.shardId === replicaShardId || key === replicaShardId)) {
        clearTimeout(pending.timer);
        this._pendingP2PShards.delete(key);
        try {
          pending.reject(Object.assign(new Error(`Replica ${replicaShardId} cancelled`), {
            code: 'ERR_SHARD_CANCELLED',
            recoverable: false
          }));
        } catch {}
      }
    }

    const localCtl = this._localActiveShards.get(replicaShardId);
    if (localCtl) {
      this._localActiveShards.delete(replicaShardId);
      try { localCtl.abort(new Error(`Replica ${replicaShardId} cancelled`)); } catch {}
    }

    if (peerId && this.p2pNode && typeof this.p2pNode.sendCancelShard === 'function') {
      const p2pPeer = typeof this.p2pNode.getPeer === 'function' ? this.p2pNode.getPeer(peerId) : null;
      if (p2pPeer) {
        this.p2pNode.sendCancelShard(peerId, replicaShardId).catch(() => {});
      }
    }
  }

  _settleShardOnLedger(workload, shardId, workerId, workerPublicKey, inputData, resultOutput, executionTimeMs, proofOfCompute, pocSecret, index, attempts) {
    if (!this.ledger) return null;
    const execMs = typeof executionTimeMs === 'number' && Number.isFinite(executionTimeMs) && executionTimeMs > 0
      ? executionTimeMs
      : 1;
    const inputSize = Array.isArray(inputData) ? inputData.length : 1;

    let settlement;
    try {
      const settleParams = {
        requesterId: workload.requesterId,
        workerId,
        shardId,
        resultData: resultOutput,
        proofOfCompute,
        executionMetrics: {
          executionTimeMs: execMs,
          inputSize
        },
        attestationNonce: `${workload.id}:${index}:${attempts || 1}`,
        workerPublicKey,
        inputData
      };
      if (pocSecret && pocSecret !== workerPublicKey) {
        settleParams.hmacSecret = pocSecret;
      }
      settlement = this.ledger.verifyAndSettle(settleParams);
    } catch (ledgerErr) {
      if (ledgerErr && !ledgerErr.code) {
        ledgerErr.code = 'LEDGER_SETTLEMENT_FAILED';
      }
      if (ledgerErr && typeof ledgerErr === 'object') {
        ledgerErr.recoverable = false;
      }
      throw ledgerErr;
    }

    if (!settlement || settlement.settled !== true) {
      const detail = settlement && (settlement.error || settlement.reason) ? `: ${settlement.error || settlement.reason}` : '';
      const err = new Error(`Ledger settlement rejected for shard ${shardId}${detail}`);
      err.code = (settlement && settlement.reason) || 'LEDGER_SETTLEMENT_FAILED';
      err.recoverable = false;
      throw err;
    }
    if (workload.settledShardIds) {
      workload.settledShardIds.add(shardId);
    }
    workload.settlements.push({ shardId, workerId, ...settlement });
    workload.totalCost += typeof settlement.cost === 'number' ? settlement.cost : 0;
    return settlement;
  }

  _tryFinalizeWorkload(workload) {
    const targetCount = workload.partitionCount !== undefined ? workload.partitionCount : workload.partitions.length;
    if (workload.results.size === targetCount && !workload.settled) {
      const collected = Array.from(workload.results.values());
      const orderedShards = collected.slice().sort((a, b) => a.index - b.index);
      const aggregatedOutput = (workload.options && workload.options._directOutput)
        ? orderedShards[0].output
        : this.router.aggregateResults(collected, targetCount);

      const outcome = {
        status: 'COMPLETED',
        workloadId: workload.id,
        output: aggregatedOutput,
        shardCount: targetCount,
        shards: orderedShards,
        proofs: orderedShards.map((s) => ({
          shardId: s.shardId,
          workerId: s.workerId,
          proofOfCompute: s.proofOfCompute
        })),
        settlements: workload.settlements,
        totalCost: workload.totalCost,
        durationMs: Number((performance.now() - workload.startTime).toFixed(2))
      };

      if (workload.verifyMode === 'quorum' && workload.quorumGroups) {
        outcome.verifyMode = 'quorum';
        outcome.quorumSize = workload.quorumSize;
        outcome.consensus = Array.from(workload.quorumGroups.values()).map((g) => ({
          baseShardId: g.baseShardId,
          index: g.index,
          ...(g.consensus || {})
        }));
      }

      workload.resolve(outcome);
    }
  }

  _handleQuorumReplicaSuccess(workload, shard, peer, execInfo) {
    const group = workload.quorumGroups && workload.quorumGroups.get(shard.baseShardId);
    if (!group) return;

    this._activeShardIds.delete(shard.shardId);
    this._shardTrackers.delete(shard.shardId);
    this.router.completeShard(shard.shardId);

    if (group.consensusSettled || workload.settled) {
      if (this.ledger && typeof this.ledger.releaseEscrow === 'function') {
        try { this.ledger.releaseEscrow(workload.requesterId, undefined, shard.shardId); } catch {}
      }
      return;
    }

    group.completed.push({
      shardId: shard.shardId,
      index: shard.index,
      attempts: shard.attempts,
      peerId: peer.nodeId,
      workerId: peer.nodeId,
      output: execInfo.output,
      executionTimeMs: execInfo.executionTimeMs,
      proofOfCompute: execInfo.proofOfCompute,
      workerPublicKey: execInfo.workerPublicKey,
      pocSecret: execInfo.pocSecret,
      inputData: shard.inputData
    });

    const totalCompleted = group.completed.length;
    const totalFinished = totalCompleted + group.failed.length;
    const canEvaluate = workload.speculativeEndgame
      ? (totalCompleted >= group.majorityNeeded)
      : (totalFinished >= group.effectiveQuorumSize);

    if (!canEvaluate) {
      return;
    }

    let consensus = null;
    try {
      const candidate = this.router.evaluateConsensus(group.completed, {
        requireRegisteredPeers: false, minimumVotes: group.majorityNeeded
      });
      if (candidate && Array.isArray(candidate.consensusPeers) && candidate.consensusPeers.length >= group.majorityNeeded) {
        consensus = candidate;
      }
    } catch {
      consensus = null;
    }

    if (!consensus) {
      if (totalFinished >= group.effectiveQuorumSize) {
        this._failWorkload(
          workload,
          'FAILED',
          'QUORUM_CONSENSUS_FAILED',
          `Quorum consensus failed for shard ${group.baseShardId} (${totalCompleted}/${group.effectiveQuorumSize} completed without majority ${group.majorityNeeded})`
        );
      }
      return;
    }

    group.consensusSettled = true;
    group.consensus = {
      agreementRatio: consensus.agreementRatio,
      consensusPeers: consensus.consensusPeers.slice(),
      dissentingPeers: consensus.dissentingPeers.slice()
    };

    const consensusPeerSet = new Set(consensus.consensusPeers);
    let winningRecord = null;
    const settledReplicas = [];

    for (const entry of group.completed) {
      if (consensusPeerSet.has(entry.peerId)) {
        const settlement = this._settleShardOnLedger(
          workload,
          entry.shardId,
          entry.workerId,
          entry.workerPublicKey,
          entry.inputData,
          entry.output,
          entry.executionTimeMs,
          entry.proofOfCompute,
          entry.pocSecret,
          entry.index,
          entry.attempts
        );
        const rec = {
          shardId: entry.shardId,
          index: entry.index,
          output: entry.output,
          executionTimeMs: entry.executionTimeMs || 0,
          proofOfCompute: entry.proofOfCompute,
          workerId: entry.workerId,
          settlement
        };
        settledReplicas.push(rec);
        if (!winningRecord) winningRecord = rec;
      } else if (this.ledger && typeof this.ledger.releaseEscrow === 'function') {
        try { this.ledger.releaseEscrow(workload.requesterId, undefined, entry.shardId); } catch {}
      }
    }

    if (winningRecord) {
      winningRecord.output = consensus.consensusOutput;
    }

    if (workload.speculativeEndgame && typeof this.router.triggerEndgame === 'function') {
      const winningPeerId = winningRecord ? winningRecord.workerId : consensus.consensusPeers[0];
      this.router.triggerEndgame(group.baseShardId, winningPeerId, (cancelPeerId) => {
        for (const rep of group.replicas) {
          if (rep.preferredPeerId === cancelPeerId || (this.router.inFlightShards.get(rep.shardId)?.peerId === cancelPeerId)) {
            this._cancelReplicaExecution(rep.shardId, cancelPeerId);
          }
        }
      });
    }

    // Cancel and release unused escrow for any remaining unsettled sibling replicas
    const finishedReplicaIds = new Set(group.completed.map((c) => c.shardId));
    for (const rep of group.replicas) {
      if (!finishedReplicaIds.has(rep.shardId)) {
        const tracker = this._shardTrackers.get(rep.shardId);
        const activePeerId = tracker ? tracker.currentPeerId : rep.preferredPeerId;
        this._cancelReplicaExecution(rep.shardId, activePeerId);
        if (this.ledger && typeof this.ledger.releaseEscrow === 'function') {
          try { this.ledger.releaseEscrow(workload.requesterId, undefined, rep.shardId); } catch {}
        }
      }
    }

    if (winningRecord) {
      workload.results.set(group.baseShardId, winningRecord);
    }
    this._tryFinalizeWorkload(workload);
  }

  _handleQuorumReplicaFailure(workload, shard, err) {
    const group = workload.quorumGroups && workload.quorumGroups.get(shard.baseShardId);
    if (!group) return false;

    this._activeShardIds.delete(shard.shardId);
    this._shardTrackers.delete(shard.shardId);
    this.router.completeShard(shard.shardId);
    if (this.ledger && typeof this.ledger.releaseEscrow === 'function') {
      try { this.ledger.releaseEscrow(workload.requesterId, undefined, shard.shardId); } catch {}
    }

    if (group.consensusSettled || workload.settled) {
      return true;
    }

    group.failed.push({ shardId: shard.shardId, error: err && err.message ? err.message : String(err) });
    const remainingPossible = group.effectiveQuorumSize - (group.completed.length + group.failed.length);
    if (group.completed.length + remainingPossible < group.majorityNeeded || remainingPossible === 0) {
      if (group.completed.length >= group.majorityNeeded) {
        try {
          const consensus = this.router.evaluateConsensus(group.completed, {
            requireRegisteredPeers: false, minimumVotes: group.majorityNeeded
          });
          if (consensus && consensus.consensusPeers.length >= group.majorityNeeded) {
            return true;
          }
        } catch {}
      }
      if (remainingPossible === 0 || group.completed.length + remainingPossible < group.majorityNeeded) {
        this._failWorkload(
          workload,
          'FAILED',
          'QUORUM_CONSENSUS_FAILED',
          err && err.message ? err.message : `Quorum failed for shard ${group.baseShardId}`
        );
      }
    }
    return true;
  }

  async _executeDispatchedShard(shard, peer, tracker) {
    const workload = tracker.workload;
    const isOwnAttempt = () => {
      if (workload.settled || this._closed) return false;
      const entry = this.router.inFlightShards.get(shard.shardId);
      return Boolean(entry && entry.peerId === peer.nodeId && entry.attempts === shard.attempts);
    };

    if (!isOwnAttempt()) {
      return;
    }

    const descriptor = this._peerRegistry.get(peer.nodeId);
    const execOptions = workload.options || {};
    const localAbortController = new AbortController();
    this._localActiveShards.set(shard.shardId, localAbortController);

    try {
      let resultOutput;
      let executionTimeMs;
      let proofOfCompute;
      const workerPublicKey = peer.publicKey;
      let pocSecret = workerPublicKey;

      // Validate peer EC public key & establish HKDF-SHA512 session key
      if (this.rotateAfterShards > 0 && this._dispatchedInEpoch >= this.rotateAfterShards) {
        this.rotateSessionKeys();
      }
      this._dispatchedInEpoch += 1;
      const dispatchEpoch = this.sessionEpoch;

      const useP2P = Boolean(
        this.p2pNode &&
        descriptor &&
        descriptor.endpoint &&
        (descriptor.endpoint.port || descriptor.endpoint.ipcPath)
      );

      if (useP2P) {
        // Live P2P socket path (ECDH handshake + HKDF-SHA512 + AES-256-GCM wire stream)
        let sessionEntry;
        try {
          sessionEntry = await this._ensureP2PSession(peer.nodeId, descriptor);
        } catch (connErr) {
          if (!isOwnAttempt()) return;
          connErr.recoverable = isRecoverableTransportError(connErr);
          throw connErr;
        }
        if (!isOwnAttempt()) return;

        const targetPeerId = (typeof this.p2pNode.getPeer === 'function' && this.p2pNode.getPeer(peer.nodeId))
          ? peer.nodeId
          : (sessionEntry.p2pPeerId || peer.nodeId);
        const shardTimeoutMs = execOptions.shardTimeoutMs || this.defaultShardTimeoutMs;

        if (typeof this.p2pNode.dispatchRemoteShard === 'function') {
          let activeSessionKey;
          try {
            activeSessionKey = await this._syncPeerP2PEpoch(targetPeerId, this.sessionEpoch, sessionEntry);
          } catch (rotErr) {
            if (!isOwnAttempt()) return;
            rotErr.recoverable = isRecoverableTransportError(rotErr);
            throw rotErr;
          }
          if (!isOwnAttempt()) return;

          let res;
          try {
            const dispatchOpts = { timeoutMs: shardTimeoutMs };
            if (execOptions.timeoutMs !== undefined) dispatchOpts.executionTimeoutMs = execOptions.timeoutMs;
            if (execOptions.memoryLimitMb !== undefined) dispatchOpts.memoryLimitMb = execOptions.memoryLimitMb;
            if (execOptions.syncSandbox !== undefined) dispatchOpts.sync = Boolean(execOptions.syncSandbox);

            const target = (typeof this.p2pNode.getPeer === 'function' && this.p2pNode.getPeer(targetPeerId))
              ? targetPeerId
              : sessionEntry.socket;
            res = await this.p2pNode.dispatchRemoteShard(target, shard, dispatchOpts);
          } catch (p2pErr) {
            if (!isOwnAttempt()) return;

            if (p2pErr && p2pErr.code === 'ERR_SHARD_REJECTED') {
              const rejReason = p2pErr.reason || 'LOAD_SHEDDING';
              if (this._isLoadShedRejectionReason(rejReason)) {
                const p = this.router.peerTable.get(peer.nodeId);
                if (p) p.standbyReady = false;
                const resched = this.router.rescheduleShard(shard.shardId, { preserveAttempts: true });
                if (resched.status === 'RESCHEDULED' && this.router.autoFlush) {
                  this.router.flushQueue();
                }
                return;
              }
              const fatalErr = new Error(p2pErr.message || `Shard rejected by worker (${rejReason})`);
              fatalErr.code = rejReason;
              fatalErr.recoverable = false;
              throw fatalErr;
            }

            p2pErr.recoverable = isRecoverableTransportError(p2pErr);
            throw p2pErr;
          }

          if (!isOwnAttempt()) return;

          const postKey = typeof this.p2pNode.getSessionKey === 'function'
            ? this.p2pNode.getSessionKey(targetPeerId, res?.epoch ?? this.sessionEpoch)
            : null;
          pocSecret = postKey || activeSessionKey || sessionEntry.sessionKey;
          if (!pocSecret) {
            const keyErr = new Error(`Missing HKDF session key for PoC verification on peer ${peer.nodeId}`);
            keyErr.code = 'POC_VERIFICATION_FAILED';
            keyErr.recoverable = false;
            throw keyErr;
          }

          resultOutput = res.output;
          executionTimeMs = res.executionTimeMs;
          proofOfCompute = res.proofOfCompute;
        } else {
          // Mock/legacy P2PNode fallback path (sendEncryptedMessage + event listener)
          const dispatchId = crypto.randomUUID();
          const p2pReply = await new Promise((resolve, reject) => {
            const timer = setTimeout(() => {
              this._pendingP2PShards.delete(dispatchId);
              reject(Object.assign(new Error(`P2P shard ${shard.shardId} timed out after ${shardTimeoutMs}ms`), {
                code: 'PEER_TIMEOUT',
                recoverable: true
              }));
            }, shardTimeoutMs);
            if (typeof timer.unref === 'function') timer.unref();

            this._pendingP2PShards.set(dispatchId, {
              resolve,
              reject,
              timer,
              peerId: peer.nodeId,
              shardId: shard.shardId,
              dispatchId
            });

            this.p2pNode.sendEncryptedMessage(peer.nodeId, 'SHARD_DISPATCH', {
              dispatchId,
              shard,
              requesterId: this.nodeId,
              requesterPublicKey: this.crypto.publicKey,
              epoch: this.sessionEpoch,
              execOptions: {
                timeoutMs: execOptions.timeoutMs,
                memoryLimitMb: execOptions.memoryLimitMb,
                syncSandbox: execOptions.syncSandbox
              }
            }).catch((err) => {
              if (this._pendingP2PShards.has(dispatchId)) {
                this._pendingP2PShards.delete(dispatchId);
                clearTimeout(timer);
                err.recoverable = true;
                reject(err);
              }
            });
          });

          if (!isOwnAttempt()) return;

          if (p2pReply.type === 'SHARD_REJECTED') {
            const rejPayload = p2pReply.payload || {};
            const rejReason = rejPayload.reason || 'LOAD_SHEDDING';
            if (!this._isLoadShedRejectionReason(rejReason)) {
              const fatalErr = new Error(rejPayload.error || `Shard rejected by worker (${rejReason})`);
              fatalErr.code = rejReason;
              fatalErr.recoverable = false;
              throw fatalErr;
            }
            if (rejPayload.telemetry) {
              try {
                this.router.updatePeerTelemetry(peer.nodeId, { ...rejPayload.telemetry, standbyReady: false });
              } catch {
                // Ignore if peer removed
              }
            } else {
              const p = this.router.peerTable.get(peer.nodeId);
              if (p) p.standbyReady = false;
            }
            const resched = this.router.rescheduleShard(shard.shardId, { preserveAttempts: true });
            if (resched.status === 'RESCHEDULED' && this.router.autoFlush) {
              this.router.flushQueue();
            }
            return;
          }

          if (p2pReply.type === 'SHARD_ERROR') {
            const errPayload = p2pReply.payload || {};
            const err = new Error(errPayload.error || 'Worker shard execution failed');
            err.code = errPayload.reason || 'SANDBOX_EXECUTION_ERROR';
            err.recoverable = false;
            throw err;
          }

          const resPayload = p2pReply.payload || {};
          resultOutput = resPayload.output;
          executionTimeMs = resPayload.executionTimeMs;
          proofOfCompute = resPayload.proofOfCompute;
          try {
            pocSecret = this.getSessionKey(peer.nodeId, peer.publicKey, this.sessionEpoch);
          } catch {
            pocSecret = this._internalPocSecret;
          }
        }
      } else {
        // In-process cryptographic loopback worker path (ECDH + HKDF-SHA512 + AES-256-GCM + AAD + Anti-Replay)
        if (this.strictTransport && (!descriptor || (!descriptor.crypto && !descriptor.executor))) {
          throw Object.assign(new Error(`Strict transport enabled: peer ${peer.nodeId} has no live P2P endpoint or worker`), {
            code: 'PEER_TRANSPORT_UNAVAILABLE',
            recoverable: false
          });
        }

        // Check worker-side load-shedding telemetry before running
        if (descriptor && descriptor.router && descriptor.checkHostTelemetry) {
          const gate = descriptor.router.canAcceptShard();
          if (!gate.accepted) {
            this.router.updatePeerTelemetry(peer.nodeId, {
              standbyReady: false,
              cpuLoad: gate.telemetry.cpuLoad,
              freeMemRatio: gate.telemetry.freeMemRatio,
              freeMemBytes: gate.telemetry.freeMemBytes
            });
            const resched = this.router.rescheduleShard(shard.shardId);
            if (resched.status === 'RESCHEDULED' && this.router.autoFlush) {
              this.router.flushQueue();
            }
            return;
          }
        }

        if (descriptor && descriptor.executor) {
          // Custom executor with HKDF-SHA512 key validation & encrypted envelope
          const coordSessKey = this.getSessionKey(peer.nodeId, peer.publicKey, dispatchEpoch);
          const aad = `${this.nodeId}:${shard.shardId}`;
          const encryptedPacket = this.crypto.encryptShard(shard, coordSessKey, { epoch: dispatchEpoch, aad });
          const execOut = await descriptor.executor({
            shard,
            encryptedPacket,
            sessionKey: coordSessKey,
            aad,
            peer,
            signal: localAbortController.signal
          });
          if (!isOwnAttempt()) return;
          resultOutput = execOut.output;
          executionTimeMs = execOut.executionTimeMs || 1;
          proofOfCompute = execOut.proofOfCompute;
          if (execOut.hmacSecret !== undefined) {
            pocSecret = execOut.hmacSecret;
          }
        } else if (descriptor && descriptor.crypto) {
          const workerCrypto = descriptor.crypto;
          const workerSandbox = descriptor.sandbox || this.sandbox;
          const coordSessKey = this._getPairwiseSessionKey(this.crypto, this.nodeId, peer.nodeId, workerCrypto.publicKey, dispatchEpoch);
          const workerSessKey = this._getPairwiseSessionKey(workerCrypto, peer.nodeId, this.nodeId, this.crypto.publicKey, dispatchEpoch);

          const reqAad = `${this.nodeId}:${shard.shardId}`;
          const encryptedPacket = this.crypto.encryptShard(shard, coordSessKey, {
            epoch: dispatchEpoch,
            aad: reqAad
          });
          const decryptedShard = workerCrypto.decryptShard(encryptedPacket, workerSessKey, {
            validateReplay: true,
            senderId: this.nodeId,
            aad: reqAad
          });

          const execRes = await this._runSandboxExecution(workerSandbox, decryptedShard, {
            ...execOptions,
            signal: localAbortController.signal
          });
          if (!isOwnAttempt()) return;
          const rawPoc = workerCrypto.signProofOfCompute(decryptedShard.shardId, execRes.output, workerSessKey);

          const resAad = `${peer.nodeId}:${decryptedShard.shardId}:result`;
          const encResPacket = workerCrypto.encryptShard({
            shardId: decryptedShard.shardId,
            index: decryptedShard.index,
            output: execRes.output,
            executionTimeMs: execRes.executionTimeMs,
            proofOfCompute: rawPoc
          }, workerSessKey, {
            epoch: this.sessionEpoch,
            aad: resAad
          });
          const decResPacket = this.crypto.decryptShard(encResPacket, coordSessKey, {
            validateReplay: true,
            senderId: peer.nodeId,
            aad: resAad
          });

          resultOutput = decResPacket.output;
          executionTimeMs = decResPacket.executionTimeMs;
          proofOfCompute = decResPacket.proofOfCompute;
          pocSecret = coordSessKey;
        } else {
          // Bare peer metadata (only peerNodeId + publicKey registered): validate EC key via HKDF-SHA512
          // and run through internal loopback worker engine
          if (!this.allowLocalLoopback) {
            throw Object.assign(new Error(`Peer ${peer.nodeId} has no live transport or local loopback enabled`), {
              code: 'PEER_TRANSPORT_UNAVAILABLE',
              recoverable: false
            });
          }
          // Still validates peer.publicKey on prime256v1 fail-closed!
          this.getSessionKey(peer.nodeId, peer.publicKey, dispatchEpoch);

          if (!this._loopbackFallbackCrypto) {
            this._loopbackFallbackCrypto = new MeshCryptoEngine();
          }
          const lbCrypto = this._loopbackFallbackCrypto;
          const coordSessKey = this._getPairwiseSessionKey(this.crypto, this.nodeId, lbCrypto.nodeId, lbCrypto.publicKey, dispatchEpoch);
          const lbSessKey = this._getPairwiseSessionKey(lbCrypto, lbCrypto.nodeId, this.nodeId, this.crypto.publicKey, dispatchEpoch);

          const reqAad = `${this.nodeId}:${shard.shardId}`;
          const encryptedPacket = this.crypto.encryptShard(shard, coordSessKey, {
            epoch: dispatchEpoch,
            aad: reqAad
          });
          const decryptedShard = lbCrypto.decryptShard(encryptedPacket, lbSessKey, {
            validateReplay: true,
            senderId: this.nodeId,
            aad: reqAad
          });

          const execRes = await this._runSandboxExecution(this.sandbox, decryptedShard, {
            ...execOptions,
            signal: localAbortController.signal
          });
          if (!isOwnAttempt()) return;
          resultOutput = execRes.output;
          executionTimeMs = execRes.executionTimeMs;
          proofOfCompute = lbCrypto.signProofOfCompute(decryptedShard.shardId, resultOutput, lbSessKey);
          pocSecret = coordSessKey;
        }
      }

      if (!isOwnAttempt()) {
        return;
      }

      // Verify HMAC-SHA256 Proof-of-Compute constant-time
      const pocValid = this.crypto.verifyProofOfCompute(
        shard.shardId,
        resultOutput,
        proofOfCompute,
        pocSecret
      );
      if (!pocValid) {
        const err = new Error(`Proof-of-Compute signature verification failed for shard ${shard.shardId}`);
        err.code = 'POC_VERIFICATION_FAILED';
        err.recoverable = false;
        throw err;
      }

      if (workload.verifyMode === 'quorum' && shard.baseShardId) {
        this._handleQuorumReplicaSuccess(workload, shard, peer, {
          output: resultOutput,
          executionTimeMs,
          proofOfCompute,
          workerPublicKey,
          pocSecret
        });
        return;
      }

      // Settle credits on ProofOfComputeLedger if attached
      const settlement = this._settleShardOnLedger(
        workload,
        shard.shardId,
        peer.nodeId,
        workerPublicKey,
        shard.inputData,
        resultOutput,
        executionTimeMs,
        proofOfCompute,
        pocSecret,
        shard.index,
        shard.attempts
      );

      const shardRecord = {
        shardId: shard.shardId,
        index: shard.index,
        output: resultOutput,
        executionTimeMs: executionTimeMs || 0,
        proofOfCompute,
        workerId: peer.nodeId,
        settlement
      };

      workload.results.set(shard.shardId, shardRecord);
      this._activeShardIds.delete(shard.shardId);
      this._shardTrackers.delete(shard.shardId);
      this.router.completeShard(shard.shardId);

      this._tryFinalizeWorkload(workload);
    } catch (err) {
      if (!isOwnAttempt()) {
        return;
      }

      if (err && err.code === 'ERR_SHARD_CANCELLED') {
        return;
      }

      if (err && err.recoverable) {
        // Recoverable peer/socket failure: disconnect peer and reschedule shard to queue head
        const outcome = this.router.handlePeerDisconnect(peer.nodeId, { remove: false });
        this._connectedPeers.delete(peer.nodeId);
        if (outcome && outcome.failed && outcome.failed.length > 0) {
          const myFail = outcome.failed.find((f) => f.shard && f.shard.shardId === shard.shardId);
          if (myFail) {
            if (workload.verifyMode === 'quorum' && shard.baseShardId) {
              this._handleQuorumReplicaFailure(workload, shard, err);
            } else {
              this._failWorkload(workload, 'FAILED', myFail.reason || 'MAX_RETRIES_EXCEEDED', err.message);
            }
          }
        }
        return;
      }

      if (workload.verifyMode === 'quorum' && shard.baseShardId) {
        this._handleQuorumReplicaFailure(workload, shard, err);
        return;
      }

      const reason = (err && err.code) ? err.code : 'SHARD_EXECUTION_FAILED';
      this._failWorkload(workload, 'FAILED', reason, err && err.message ? err.message : String(err));
    } finally {
      if (this._localActiveShards.get(shard.shardId) === localAbortController) {
        this._localActiveShards.delete(shard.shardId);
      }
    }
  }

  _failWorkload(workload, status, reason, errorMessage) {
    if (workload.settled) return;
    const partialResults = Array.from(workload.results.values()).sort((a, b) => a.index - b.index);
    workload.resolve({
      status,
      reason,
      error: errorMessage,
      workloadId: workload.id,
      completedShards: partialResults.length,
      shardCount: workload.partitions.length,
      results: partialResults,
      settlements: workload.settlements,
      totalCost: workload.totalCost,
      durationMs: Number((performance.now() - workload.startTime).toFixed(2))
    });
  }

  _cleanupWorkloadResources(workload) {
    if (workload.deadlineTimer) {
      clearTimeout(workload.deadlineTimer);
      workload.deadlineTimer = null;
    }
    if (workload.pollTimer) {
      clearInterval(workload.pollTimer);
      workload.pollTimer = null;
    }

    if (workload.rawShardIds) {
      for (const id of workload.rawShardIds) {
        this._activeRawPartitionIds.delete(id);
      }
    }

    if (this.ledger && typeof this.ledger.releaseEscrow === 'function') {
      for (const shardId of workload.shardIds) {
        const alreadySettled = workload.settledShardIds
          ? workload.settledShardIds.has(shardId)
          : workload.results.has(shardId);
        if (!alreadySettled) {
          try {
            this.ledger.releaseEscrow(workload.requesterId, undefined, shardId);
          } catch {}
        }
      }
    }

    // Purge any remaining queued shards belonging solely to this workload first
    if (this.router && Array.isArray(this.router.taskQueue) && this.router.taskQueue.length > 0) {
      this.router.taskQueue = this.router.taskQueue.filter((s) => !workload.shardIds.has(s.shardId));
    }

    const inFlightToRelease = [];
    for (const shardId of workload.shardIds) {
      this._shardTrackers.delete(shardId);
      this._activeShardIds.delete(shardId);
      if (this.router && this.router.inFlightShards && this.router.inFlightShards.has(shardId)) {
        inFlightToRelease.push(shardId);
      }
    }

    for (const [key, pending] of this._pendingP2PShards.entries()) {
      if (pending && (workload.shardIds.has(pending.shardId) || workload.shardIds.has(key))) {
        clearTimeout(pending.timer);
        this._pendingP2PShards.delete(key);
      }
    }

    for (const shardId of inFlightToRelease) {
      this.router.completeShard(shardId);
    }
  }

  getWorkloadStatus(workloadId) {
    const workload = this._workloads.get(workloadId);
    if (!workload) return null;
    return {
      workloadId: workload.id,
      settled: workload.settled,
      completedShards: workload.results.size,
      totalShards: workload.partitions.length,
      totalCost: workload.totalCost
    };
  }

  cancelWorkload(workloadId, reason = 'WORKLOAD_CANCELLED') {
    const workload = this._workloads.get(workloadId);
    if (!workload || workload.settled) return false;
    this._failWorkload(workload, 'CANCELLED', reason, `Workload ${workloadId} cancelled (${reason})`);
    return true;
  }

  /**
   * Executes a multi-stage Directed Acyclic Graph (DAG) workload across peers.
   * Performs fail-closed topology validation (missing deps, cycle detection, max depth),
   * AST/WASM pre-validation, scoreStagePlacement() peer selection, JS/WASM stage execution,
   * and optional AST-validated string or trusted callback reduceFn.
   * @param {{ stages: Array<object>, reduceFn?: string|Function, maxDepth?: number }} dagSpec
   * @param {object} [options]
   * @returns {Promise<object>}
   */
  async submitDAG(dagSpec, options = {}) {
    if (this._closed || this._closing) {
      return {
        status: 'REJECTED',
        reason: 'COMPUTE_SEA_CLOSED',
        error: 'ComputeSea instance is closed',
        workloadId: null
      };
    }
    if (this._paused) {
      return {
        status: 'REJECTED',
        reason: 'COMPUTE_SEA_PAUSED',
        error: 'ComputeSea node is paused',
        workloadId: null
      };
    }

    if (!dagSpec || typeof dagSpec !== 'object' || Array.isArray(dagSpec)) {
      throw new TypeError('Invalid dagSpec: must be a non-null object');
    }
    const rawStages = Array.isArray(dagSpec.stages) ? dagSpec.stages : null;
    if (!rawStages || rawStages.length === 0) {
      throw new TypeError('Invalid dagSpec: stages must be a non-empty Array');
    }
    const maxStages = options.maxStages !== undefined ? options.maxStages : 256;
    if (rawStages.length > maxStages) {
      throw new RangeError(`DAG exceeds maximum stage count (${maxStages})`);
    }

    const maxDepth = options.maxDepth !== undefined
      ? options.maxDepth
      : (dagSpec.maxDepth !== undefined ? dagSpec.maxDepth : 32);
    if (!Number.isSafeInteger(maxDepth) || maxDepth < 1) {
      throw new RangeError('Invalid maxDepth: must be a positive safe integer');
    }

    const workloadId = crypto.randomUUID();
    const startTime = performance.now();
    const stageMap = new Map();

    // 1. Validate each stage definition fail-closed
    for (const st of rawStages) {
      if (!st || typeof st !== 'object' || typeof st.id !== 'string' || !st.id.trim()) {
        throw new TypeError('Invalid DAG stage: each stage must have a non-empty string id');
      }
      if (stageMap.has(st.id)) {
        return {
          status: 'REJECTED',
          reason: 'DAG_DUPLICATE_STAGE_ID',
          error: `Duplicate DAG stage id "${st.id}"`,
          workloadId
        };
      }
      const deps = Array.isArray(st.dependsOn) ? st.dependsOn.slice() : [];
      for (const d of deps) {
        if (typeof d !== 'string' || !d.trim()) {
          throw new TypeError(`Invalid dependency in stage "${st.id}"`);
        }
      }

      const hasJs = typeof st.taskCode === 'string' && st.taskCode.trim().length > 0;
      const hasWasm = Boolean(st.wasmBinary);
      if (!hasJs && !hasWasm) {
        return {
          status: 'REJECTED',
          reason: 'DAG_INVALID_STAGE',
          error: `Stage "${st.id}" must specify either taskCode or wasmBinary`,
          workloadId
        };
      }

      if (hasJs && typeof this.sandbox.validateTaskCode === 'function') {
        const validation = this.sandbox.validateTaskCode(st.taskCode);
        if (!validation || validation.valid !== true) {
          return {
            status: 'REJECTED',
            reason: 'SANDBOX_VALIDATION_FAILED',
            error: `Stage "${st.id}" failed AST validation: ${(validation && validation.error) || 'INVALID'}`,
            workloadId
          };
        }
      }

      if (hasWasm) {
        const wasmMod = tryRequireOptional('./wasm');
        if (!wasmMod || typeof wasmMod.WasmEngine !== 'function') {
          return {
            status: 'REJECTED',
            reason: 'WASM_UNAVAILABLE',
            error: `Stage "${st.id}" requires WasmEngine`,
            workloadId
          };
        }
        if (typeof wasmMod.isValidWasmHeader === 'function' && !wasmMod.isValidWasmHeader(st.wasmBinary)) {
          return {
            status: 'REJECTED',
            reason: 'INVALID_WASM_BINARY',
            error: `Stage "${st.id}" has invalid WebAssembly binary header`,
            workloadId
          };
        }
      }

      stageMap.set(st.id, { ...st, dependsOn: deps });
    }

    // 2. Validate dependencies exist and run Kahn's topological sort for cycle + depth check
    const inDegree = new Map();
    const dependents = new Map();
    for (const [id, st] of stageMap.entries()) {
      inDegree.set(id, st.dependsOn.length);
      dependents.set(id, []);
    }
    for (const [id, st] of stageMap.entries()) {
      for (const depId of st.dependsOn) {
        if (!stageMap.has(depId)) {
          return {
            status: 'REJECTED',
            reason: 'DAG_MISSING_DEPENDENCY',
            error: `Stage "${id}" depends on unknown stage "${depId}"`,
            workloadId
          };
        }
        dependents.get(depId).push(id);
      }
    }

    const depthByStage = new Map();
    const queue = [];
    for (const [id, deg] of inDegree.entries()) {
      if (deg === 0) {
        depthByStage.set(id, 1);
        queue.push(id);
      }
    }

    const topoOrder = [];
    const levels = [];
    let currentFrontier = queue.slice();
    while (currentFrontier.length > 0) {
      levels.push(currentFrontier);
      const nextFrontier = [];
      for (const id of currentFrontier) {
        topoOrder.push(id);
        const curDepth = depthByStage.get(id) || 1;
        if (curDepth > maxDepth) {
          return {
            status: 'REJECTED',
            reason: 'DAG_MAX_DEPTH_EXCEEDED',
            error: `DAG depth (${curDepth}) exceeds maxDepth (${maxDepth}) at stage "${id}"`,
            workloadId
          };
        }
        for (const childId of dependents.get(id)) {
          const nextDepth = Math.max(depthByStage.get(childId) || 1, curDepth + 1);
          depthByStage.set(childId, nextDepth);
          const rem = inDegree.get(childId) - 1;
          inDegree.set(childId, rem);
          if (rem === 0) {
            nextFrontier.push(childId);
          }
        }
      }
      currentFrontier = nextFrontier;
    }

    if (topoOrder.length !== stageMap.size) {
      return {
        status: 'REJECTED',
        reason: 'DAG_CYCLE_DETECTED',
        error: 'DAG topology contains a cycle (fail-closed rejection)',
        workloadId
      };
    }

    // 3. Validate reduceFn upfront
    const reduceFn = dagSpec.reduceFn !== undefined ? dagSpec.reduceFn : options.reduceFn;
    if (reduceFn !== undefined && reduceFn !== null) {
      if (typeof reduceFn === 'string') {
        if (typeof this.sandbox.validateTaskCode === 'function') {
          const val = this.sandbox.validateTaskCode(reduceFn);
          if (!val || val.valid !== true) {
            return {
              status: 'REJECTED',
              reason: 'SANDBOX_VALIDATION_FAILED',
              error: `reduceFn failed AST validation: ${(val && val.error) || 'INVALID'}`,
              workloadId
            };
          }
        }
      } else if (typeof reduceFn === 'function') {
        if (options.allowTrustedCallbacks === false) {
          return {
            status: 'REJECTED',
            reason: 'UNTRUSTED_REDUCE_CALLBACK',
            error: 'Trusted reduceFn callbacks are disabled (allowTrustedCallbacks: false)',
            workloadId
          };
        }
      } else {
        throw new TypeError('Invalid reduceFn: must be a JS taskCode string or trusted function');
      }
    }

    // 4. Execute topological levels concurrently
    const stageOutputs = new Map();
    const stageResults = {};
    let totalCost = 0;

    for (const levelIds of levels) {
      const levelExecs = levelIds.map(async (stageId) => {
        const stage = stageMap.get(stageId);
        let stageInput;
        if (stage.dependsOn.length === 0) {
          stageInput = stage.inputData !== undefined ? stage.inputData : (options.inputData !== undefined ? options.inputData : []);
        } else if (stage.dependsOn.length === 1 && stage.mergeInputs !== true && stage.inputData === undefined) {
          stageInput = stageOutputs.get(stage.dependsOn[0]);
        } else {
          const depObj = {};
          for (const depId of stage.dependsOn) {
            depObj[depId] = stageOutputs.get(depId);
          }
          stageInput = stage.inputData !== undefined ? { inputData: stage.inputData, deps: depObj } : depObj;
        }

        // Select optimal peer via scoreStagePlacement(stage, peer)
        this._refreshLocalWorkerTelemetry();
        let bestPeerId = null;
        let bestScore = -Infinity;
        if (typeof this.router.scoreStagePlacement === 'function') {
          for (const peer of this.router.peerTable.values()) {
            const sc = this.router.scoreStagePlacement({ ...stage, inputData: stageInput }, peer);
            if (sc > bestScore) {
              bestScore = sc;
              bestPeerId = peer.nodeId;
            }
          }
        }

        let res;
        if (stage.wasmBinary) {
          const WasmEngineClass = tryRequireOptional('./wasm', 'WasmEngine');
          const wasmEngine = new WasmEngineClass({
            maxExecutionMs: stage.timeoutMs || options.shardTimeoutMs || this.defaultShardTimeoutMs
          });
          if (this.router.peerTable.size === 0 && (options.failClosed ?? this.failClosed)) {
            res = {
              status: 'REJECTED',
              reason: 'FAIL_CLOSED_NO_NODES',
              error: 'Fail-closed: no compute nodes available for WASM DAG stage'
            };
          } else {
            try {
              const wasmShardId = crypto.createHash('sha256').update(`${workloadId}:${stage.id}`).digest('hex');
              const wasmOut = await wasmEngine.executeIsolatedWasmAsync({
                shardId: wasmShardId,
                wasmBinary: stage.wasmBinary,
                exportName: stage.exportName || 'main',
                args: Array.isArray(stage.args) ? stage.args : (Array.isArray(stageInput) ? stageInput : []),
                inputData: stageInput,
                mode: stage.mode || (stage.runtime === 'wasi' ? 'wasi-preview1' : 'raw'),
                timeoutMs: stage.timeoutMs || options.shardTimeoutMs || this.defaultShardTimeoutMs
              });
              res = {
                status: 'COMPLETED',
                output: wasmOut.output,
                totalCost: 0,
                shards: [{ shardId: wasmShardId, index: 0, output: wasmOut.output, executionTimeMs: wasmOut.executionTimeMs, workerId: bestPeerId || this.nodeId }]
              };
            } catch (wasmErr) {
              res = {
                status: 'FAILED',
                reason: wasmErr && wasmErr.code ? wasmErr.code : 'WASM_EXECUTION_FAILED',
                error: wasmErr && wasmErr.message ? wasmErr.message : String(wasmErr)
              };
            } finally {
              if (typeof wasmEngine.terminateAllWorkers === 'function') {
                await wasmEngine.terminateAllWorkers().catch(() => {});
              }
            }
          }
        } else if (stage.partition === true && Array.isArray(stageInput)) {
          res = await this.submitWorkload(stage.taskCode, stageInput, {
            ...options,
            chunkSize: stage.chunkSize !== undefined ? stage.chunkSize : options.chunkSize,
            ...(stage.timeoutMs !== undefined ? { shardTimeoutMs: stage.timeoutMs } : {})
          });
        } else {
          const directShardId = crypto.createHash('sha256').update(`${workloadId}:dag:${stage.id}`).digest('hex');
          const directShard = {
            shardId: directShardId,
            index: 0,
            taskCode: stage.taskCode,
            inputData: stageInput,
            ...(bestPeerId ? { preferredPeerId: bestPeerId } : {})
          };
          res = await this.submitWorkload(stage.taskCode, [stageInput], {
            ...options,
            _directShard: directShard,
            _directOutput: true,
            ...(stage.timeoutMs !== undefined ? { shardTimeoutMs: stage.timeoutMs } : {})
          });
        }

        if (!res || res.status !== 'COMPLETED') {
          return { ok: false, stageId, res };
        }

        stageOutputs.set(stageId, res.output);
        stageResults[stageId] = {
          stageId,
          status: 'COMPLETED',
          output: res.output,
          totalCost: res.totalCost || 0,
          shards: res.shards || []
        };
        totalCost += res.totalCost || 0;

        if (options.checkpointStages !== false && this.router && this.router.checkpoints && typeof this.router.checkpoints.saveCheckpoint === 'function') {
          try {
            this.router.checkpoints.saveCheckpoint(stageId, res.output, { workloadId, stageId });
          } catch {}
        }

        return { ok: true, stageId };
      });

      const outcomes = await Promise.all(levelExecs);
      const failedStage = outcomes.find((o) => !o.ok);
      if (failedStage) {
        const failRes = failedStage.res || {};
        const out = {
          status: failRes.status || 'FAILED',
          reason: failRes.reason || 'DAG_STAGE_FAILED',
          error: failRes.error || `DAG stage "${failedStage.stageId}" failed`,
          failedStageId: failedStage.stageId,
          workloadId,
          stageResults,
          totalCost,
          durationMs: Number((performance.now() - startTime).toFixed(2))
        };
        if (options.throwOnError) throw Object.assign(new Error(out.error), { reason: out.reason, status: out.status });
        return out;
      }
    }

    // 5. Reduce / terminal output
    const stagesObj = {};
    for (const [k, v] of stageOutputs.entries()) {
      stagesObj[k] = v;
    }

    let finalOutput;
    if (typeof reduceFn === 'string') {
      const redRes = await this._runSandboxExecution(this.sandbox, {
        shardId: `dag-reduce-${workloadId}`,
        taskCode: reduceFn,
        inputData: stagesObj
      }, options);
      finalOutput = redRes.output;
    } else if (typeof reduceFn === 'function') {
      finalOutput = await reduceFn(stagesObj, { stageResults, workloadId });
    } else {
      const leafIds = Array.from(stageMap.keys()).filter((id) => dependents.get(id).length === 0);
      finalOutput = leafIds.length === 1 ? stageOutputs.get(leafIds[0]) : stagesObj;
    }

    return {
      status: 'COMPLETED',
      workloadId,
      output: finalOutput,
      stages: stagesObj,
      stageResults,
      topoOrder,
      totalCost,
      durationMs: Number((performance.now() - startTime).toFixed(2))
    };
  }

  _registerSignalHandlers() {
    const handleSignal = (sig) => {
      this.gracefulTeardown(this._teardownGracePeriodMs, sig).catch((err) => {
        this.emit('error', err);
      });
    };
    const sigint = () => handleSignal('SIGINT');
    const sigterm = () => handleSignal('SIGTERM');

    process.once('SIGINT', sigint);
    process.once('SIGTERM', sigterm);

    this._teardownSignalHandlers.push({ signal: 'SIGINT', fn: sigint }, { signal: 'SIGTERM', fn: sigterm });
  }

  _unregisterSignalHandlers() {
    for (const { signal, fn } of this._teardownSignalHandlers) {
      process.removeListener(signal, fn);
    }
    this._teardownSignalHandlers = [];
  }

  /**
   * Graceful Teardown:
   * Drains active shards within a grace period before closing sockets and terminating workers.
   * Coalesces concurrent teardown invocations into one single promise.
   * @param {number} [gracePeriodMs]
   * @param {string} [signal]
   * @returns {Promise<{ drained: boolean, remainingShards: number }>}
   */
  async gracefulTeardown(gracePeriodMs = this._teardownGracePeriodMs, signal = 'MANUAL') {
    if (this._closed) {
      return { drained: true, remainingShards: 0 };
    }
    if (this._teardownPromise) {
      return this._teardownPromise;
    }

    this._teardownPromise = (async () => {
      this._closing = true;
      this.emit('teardownStart', { signal, gracePeriodMs });

      // 1. Drain active shards within grace period
      const startTime = Date.now();
      let remaining = this.router.inFlightShards.size;

      while (remaining > 0 && Date.now() - startTime < gracePeriodMs) {
        await new Promise((resolve) => setTimeout(resolve, 50));
        remaining = this.router.inFlightShards.size;
      }

      const drained = remaining === 0;
      this.emit('teardownDrained', { drained, remainingShards: remaining });

      // 2. Close sea, sockets, and terminate workers
      await this.close();

      this.emit('teardownComplete', { drained, signal });
      return { drained, remainingShards: remaining };
    })();

    return this._teardownPromise;
  }

  async close() {
    this._unregisterSignalHandlers();
    this._closed = true;
    this._closing = true;

    if (this.sandbox && typeof this.sandbox.terminateAllWorkers === 'function') {
      try {
        this.sandbox.terminateAllWorkers();
      } catch {}
    }
    for (const worker of this._localWorkers.values()) {
      if (worker.sandbox && typeof worker.sandbox.terminateAllWorkers === 'function') {
        try {
          worker.sandbox.terminateAllWorkers();
        } catch {}
      }
    }

    for (const workload of this._workloads.values()) {
      if (!workload.settled) {
        this._failWorkload(workload, 'CANCELLED', 'COMPUTE_SEA_CLOSED', 'ComputeSea closed before workload completed');
      } else {
        this._cleanupWorkloadResources(workload);
      }
    }
    this._workloads.clear();

    for (const pending of this._pendingP2PShards.values()) {
      clearTimeout(pending.timer);
    }
    this._pendingP2PShards.clear();

    if (this.persistLedger && this.ledger && this.ledgerFile) {
      try {
        this.saveLedger(this.ledgerFile);
      } catch {}
    }

    if (this._lanDiscovery && typeof this._lanDiscovery.stop === 'function') {
      try { await this._lanDiscovery.stop(); } catch {}
      this._lanDiscovery = null;
    }
    if (this._capabilityGossip) {
      try {
        if (typeof this._capabilityGossip.close === 'function') this._capabilityGossip.close();
        else if (typeof this._capabilityGossip.stop === 'function') this._capabilityGossip.stop();
      } catch {}
      this._capabilityGossip = null;
    }

    if (this.router && typeof this.router.close === 'function') {
      try { this.router.close(); } catch {}
    }
    this.router.removeListener('shardDispatched', this._onShardDispatched);
    this.router.removeListener('shardFailed', this._onShardFailed);
    this.router.removeListener('shardExpired', this._onShardExpired);

    const closePromises = [];
    for (const worker of this._localWorkers.values()) {
      if (worker.router && typeof worker.router.close === 'function') {
        try { worker.router.close(); } catch {}
      }
      if (worker.p2pNode && typeof worker.p2pNode.close === 'function') {
        closePromises.push(worker.p2pNode.close());
      }
    }
    this._localWorkers.clear();

    if (this.p2pNode && typeof this.p2pNode.close === 'function') {
      closePromises.push(this.p2pNode.close());
    }

    await Promise.allSettled(closePromises);
    this._connectedPeers.clear();
    this._pendingConnections.clear();
    this._pendingKeyRotations.clear();
    this._sessionKeys.clear();
  }
}

const OpenSideProtocol = ComputeSea;

/**
 * Backward-compatible synchronous v0.4.2 baseline protocol simulation.
 */
function runProtocolSimulation() {
  console.log(`🌐 OPEN-SIDE v${ComputeSea.getCapabilities().version} — SINGLE COMPUTE SEA PROTOCOL`);
  const coordinator = new MeshCryptoEngine();
  const workerNode = new MeshCryptoEngine();
  const sandbox = new StandbySandbox();
  const router = new GridRouter(coordinator.nodeId);

  const telemetry = sandbox.isDeviceInStandby();
  router.registerPeer(workerNode.nodeId, workerNode.publicKey, { standbyReady: true, latencyMs: 12 });
  const tasks = router.createTaskPartitions('return data.map(n => (n * n) + 42);', [10, 20, 30, 40], 2);

  const coordKey = coordinator.deriveSharedKey(workerNode.publicKey);
  const workerKey = workerNode.deriveSharedKey(coordinator.publicKey);

  for (const task of tasks) {
    const packet = coordinator.encryptShard(task, coordKey);
    const decrypted = workerNode.decryptShard(packet, workerKey);
    const res = sandbox.executeIsolatedShard(decrypted);
    const sig = workerNode.signProofOfCompute(task.shardId, res.output, workerKey);
    if (!coordinator.verifyProofOfCompute(task.shardId, res.output, sig, coordKey)) {
      throw new Error(`Protocol simulation PoC verification failed for ${task.shardId}`);
    }
    console.log(`[OK] Task Partition ${task.shardId.slice(0, 8)} -> Output: ${JSON.stringify(res.output)} | Proof: ${sig.slice(0, 12)}...`);
  }
  return { ok: true, telemetry, shardCount: tasks.length };
}

/**
 * Full "Single Compute Sea" end-to-end simulation exercising:
 * - Fail-closed zero-node rejection
 * - Bounded queuing + automatic drain on worker join
 * - Load-shedding (CPU > 25%) + recovery
 * - HKDF-SHA512 + AES-256-GCM + Sandbox + PoC + Ledger settlement + Aggregation
 */
async function runFullSeaSimulation(options = {}) {
  const silent = Boolean(options.silent);
  const log = silent ? () => {} : (...args) => console.log(...args);

  const caps = ComputeSea.getCapabilities();
  const sea = new ComputeSea({
    enableLedger: caps.ledger,
    initialBalance: 1000,
    queueTimeoutMs: options.queueTimeoutMs || 3000
  });

  try {
    await sea.start();
    log(`🌊 SINGLE COMPUTE SEA ORCHESTRATOR | P2P=${caps.p2p ? 'LIVE_NET' : 'LOOPBACK'} | LEDGER=${caps.ledger ? 'ACTIVE' : 'OPTIONAL'}`);

    // 1. No compute nodes available (failClosed: true)
    const failClosedRes = await sea.submitWorkload('return data;', [1, 2], { failClosed: true });
    if (failClosedRes.status !== 'REJECTED' || failClosedRes.reason !== 'FAIL_CLOSED_NO_NODES') {
      throw new Error(`Expected FAIL_CLOSED_NO_NODES rejection, got ${JSON.stringify(failClosedRes)}`);
    }
    log(`[SEA] Fail-closed empty grid verified -> ${failClosedRes.status} (${failClosedRes.reason})`);

    // 2. Queued mode when no nodes available, followed by automatic drain on worker join
    const queuedHandle = await sea.submitWorkload('return data.map(n => n * 2);', [5, 10], { failClosed: false });
    if (queuedHandle.status !== 'QUEUED') {
      throw new Error(`Expected QUEUED status, got ${JSON.stringify(queuedHandle)}`);
    }
    const workerA = await sea.addLocalWorker({ latencyMs: 10, capacityScore: 200, maxConcurrentShards: 2 });
    const workerB = await sea.addLocalWorker({ latencyMs: 20, capacityScore: 150, maxConcurrentShards: 2 });

    const drainedRes = await queuedHandle.completion;
    if (drainedRes.status !== 'COMPLETED' || JSON.stringify(drainedRes.output) !== JSON.stringify([10, 20])) {
      throw new Error(`Auto-drain failed: ${JSON.stringify(drainedRes)}`);
    }
    const transportTag = workerA.endpoint && workerA.endpoint.ipcPath ? 'LIVE_IPC' : (caps.p2p ? 'LIVE_TCP' : 'LOOPBACK');
    log(`[SEA] Queued auto-drain completed [${transportTag}] -> Output: ${JSON.stringify(drainedRes.output)}`);

    // 3. Load-shedding (CPU > 25%) -> bounded wait -> automatic recovery
    workerA.setTelemetry({ cpuLoad: 0.42, freeMemRatio: 0.60 });
    workerB.setTelemetry({ cpuLoad: 0.38, freeMemRatio: 0.60 });
    const shedWorkloadPromise = sea.submitWorkload('return data.map(n => n + 1);', [1, 2, 3, 4], {
      chunkSize: 2,
      deadlineMs: 3000
    });
    const recoverTimer = setTimeout(() => {
      workerA.setTelemetry({ cpuLoad: 0.12, freeMemRatio: 0.65 });
      workerB.setTelemetry({ cpuLoad: 0.15, freeMemRatio: 0.65 });
    }, 20);
    if (typeof recoverTimer.unref === 'function') recoverTimer.unref();

    const recoveredRes = await shedWorkloadPromise;
    if (recoveredRes.status !== 'COMPLETED' || JSON.stringify(recoveredRes.output) !== JSON.stringify([2, 3, 4, 5])) {
      throw new Error(`Load-shed recovery failed: ${JSON.stringify(recoveredRes)}`);
    }
    log(`[SEA] Load-shed recovery completed -> Output: ${JSON.stringify(recoveredRes.output)}`);

    // 4. Full healthy compute sea workload with HKDF rotation, PoC, ledger settlement & aggregation
    sea.rotateSessionKeys();
    const fullRes = await sea.submitWorkload(
      'return data.map(n => (n * n) + 42);',
      [10, 20, 30, 40, 50, 60],
      { chunkSize: 2 }
    );
    if (fullRes.status !== 'COMPLETED') {
      throw new Error(`Full Sea workload failed: ${JSON.stringify(fullRes)}`);
    }
    if (JSON.stringify(fullRes.output) !== JSON.stringify([142, 442, 942, 1642, 2542, 3642])) {
      throw new Error(`Unexpected aggregated output: ${JSON.stringify(fullRes.output)}`);
    }
    if (sea.ledger) {
      if (!(fullRes.totalCost > 0)) {
        throw new Error(`Expected positive ledger settlement cost, got ${fullRes.totalCost}`);
      }
      if (typeof sea.ledger.verifyAuditLog === 'function') {
        const audit = sea.ledger.verifyAuditLog();
        if (!audit.valid) {
          throw new Error(`Ledger audit log invalid: ${audit.error}`);
        }
      }
      if (typeof sea.ledger.getTotalBalance === 'function' && sea.ledger.getTotalBalance() !== 1000) {
        throw new Error(`Ledger credit conservation violated: total=${sea.ledger.getTotalBalance()}`);
      }
    }
    log(`[SEA] Full Compute Sea completed (${fullRes.shardCount} shards, epoch=${sea.sessionEpoch}, cost=${fullRes.totalCost}) -> Output: ${JSON.stringify(fullRes.output)}`);

    return {
      ok: true,
      capabilities: caps,
      failClosedRes,
      drainedRes,
      recoveredRes,
      fullRes
    };
  } finally {
    await sea.close();
  }
}

const { OpenSideGateway } = require('./gateway');
const { OpenSideMcpServer } = require('./mcp');
const { OpenSideUI } = require('./ui');
const { CheckpointManager } = require('./checkpoint');
const { KademliaDHT, RoutingTable, KBucket, xorDistance } = require('./dht');
const { WasmEngine, isWasiAvailable, isValidWasmHeader, createMinimalAddWasm } = require('./wasm');
const { CapabilityGossip } = require('./gossip');
const { createIceLiteDescription, WebRtcDataChannelStream, BrowserWasmWorker, listenWebRtcBridge } = require('./transport/webrtc');
const { isQuicAvailable, createQuicDuplex, openQuicDuplex } = require('./transport/quic');
const { LanDiscovery, BandwidthLimitError, P2PNode } = require('./node');
const {
  BlindedRelayServer,
  BlindedRelayClient,
  RelayTunnelStream,
  verifyRelayReceipt
} = require('./transport/relay');
const configModule = require('./config');
const inviteModule = tryRequireOptional('./transport/invite');
const {
  WebSocketConnection,
  WebSocketServer,
  WebSocketClient
} = require('./transport/websocket');
const {
  StunClient,
  NatTraversal,
  UdpHolePuncher,
  NAT_TYPE,
  STUN_MAGIC_COOKIE,
  STUN_MSG_TYPE,
  STUN_ATTR_TYPE,
  encodeStunMessage,
  parseStunMessage,
  encodeXorMappedAddressAttr,
  encodeMappedAddressAttr,
  decodeXorMappedAddress,
  decodeMappedAddress
} = require('./transport/nat');

module.exports = {
  ComputeSea,
  OpenSideProtocol,
  OpenSideGateway,
  OpenSideMcpServer,
  OpenSideUI,
  CheckpointManager,
  KademliaDHT,
  RoutingTable,
  KBucket,
  xorDistance,
  WasmEngine,
  isWasiAvailable,
  isValidWasmHeader,
  createMinimalAddWasm,
  CapabilityGossip,
  createIceLiteDescription,
  WebRtcDataChannelStream,
  BrowserWasmWorker,
  listenWebRtcBridge,
  isQuicAvailable,
  createQuicDuplex,
  openQuicDuplex,
  LanDiscovery,
  BandwidthLimitError,
  P2PNode,
  BlindedRelayServer,
  BlindedRelayClient,
  RelayTunnelStream,
  verifyRelayReceipt,
  PRIVACY_PRESETS,
  getPrivacyPreset: configModule.getPrivacyPreset,
  loadConfig: configModule.loadConfig,
  saveConfig: configModule.saveConfig,
  resolveStatePaths: configModule.resolveStatePaths,
  ...(inviteModule ? {
    createInviteUri: inviteModule.createInviteUri,
    parseInviteUri: inviteModule.parseInviteUri,
    verifyInviteUri: inviteModule.verifyInviteUri,
    createMeshDescriptor: inviteModule.createMeshDescriptor,
    verifyMeshDescriptor: inviteModule.verifyMeshDescriptor,
    renderInviteSvgCard: inviteModule.renderInviteSvgCard
  } : {}),
  WebSocketConnection,
  WebSocketServer,
  WebSocketClient,
  StunClient,
  NatTraversal,
  UdpHolePuncher,
  NAT_TYPE,
  STUN_MAGIC_COOKIE,
  STUN_MSG_TYPE,
  STUN_ATTR_TYPE,
  encodeStunMessage,
  parseStunMessage,
  encodeXorMappedAddressAttr,
  encodeMappedAddressAttr,
  decodeXorMappedAddress,
  decodeMappedAddress,
  runProtocolSimulation,
  runFullSeaSimulation
};

if (require.main === module) {
  runProtocolSimulation();
  runFullSeaSimulation().catch((err) => {
    console.error('[SEA] Simulation error:', err);
    process.exitCode = 1;
  });
}
