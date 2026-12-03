const crypto = require('node:crypto');
const EventEmitter = require('node:events');
const fs = require('node:fs');
const { execFile } = require('node:child_process');
const { monitorEventLoopDelay } = require('node:perf_hooks');
const { CheckpointManager } = require('./checkpoint');
const { canonicalize } = require('./sandbox');
const { normalizeGuardrails, isWithinSchedule } = require('./config');

function canonicalJson(obj, seen = new WeakSet()) {
  if (obj === undefined) return undefined;
  if (obj === null || typeof obj !== 'object') {
    if (typeof obj === 'bigint') return `${obj.toString()}n`;
    if (typeof obj === 'number' && (!Number.isFinite(obj) || Number.isNaN(obj))) {
      throw new TypeError('Cannot serialize non-finite numbers in canonical JSON');
    }
    return JSON.stringify(obj);
  }
  if (seen.has(obj)) {
    throw new TypeError('Cannot serialize circular structures in canonical JSON');
  }
  seen.add(obj);
  try {
    if (obj instanceof Date) {
      const val = Number.isNaN(obj.getTime()) ? 'NaN' : obj.toISOString();
      return `{"__os_type":"Date","value":${JSON.stringify(val)}}`;
    }
    if (obj instanceof RegExp) {
      return `{"__os_type":"RegExp","flags":${JSON.stringify(obj.flags)},"source":${JSON.stringify(obj.source)}}`;
    }
    if (obj instanceof Map) {
      const entries = [];
      for (const [k, v] of obj.entries()) {
        const ck = canonicalJson(k, seen);
        const cv = canonicalJson(v, seen);
        entries.push([ck === undefined ? 'null' : ck, cv === undefined ? 'null' : cv]);
      }
      entries.sort((a, b) => (a[0] < b[0] ? -1 : (a[0] > b[0] ? 1 : 0)));
      return `{"__os_type":"Map","entries":[${entries.map(([k, v]) => `[${k},${v}]`).join(',')}]}`;
    }
    if (obj instanceof Set) {
      const items = [];
      for (const item of obj.values()) {
        const ci = canonicalJson(item, seen);
        items.push(ci === undefined ? 'null' : ci);
      }
      items.sort();
      return `{"__os_type":"Set","values":[${items.join(',')}]}`;
    }
    if (obj instanceof ArrayBuffer) {
      const bytes = Array.from(new Uint8Array(obj));
      return `{"__os_type":"ArrayBuffer","data":[${bytes.join(',')}]}`;
    }
    if (ArrayBuffer.isView(obj)) {
      const tag = Object.prototype.toString.call(obj);
      const view = obj instanceof DataView
        ? new Uint8Array(obj.buffer, obj.byteOffset, obj.byteLength)
        : obj;
      const items = Array.from(view, (x) => (typeof x === 'bigint' ? JSON.stringify(`${x.toString()}n`) : String(x)));
      return `{"__os_type":${JSON.stringify(tag)},"data":[${items.join(',')}]}`;
    }
    if (Array.isArray(obj)) {
      return '[' + obj.map((item) => {
        const res = canonicalJson(item, seen);
        return res === undefined ? 'null' : res;
      }).join(',') + ']';
    }
    const keys = Object.keys(obj).filter((k) => obj[k] !== undefined).sort();
    return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalJson(obj[k], seen)).join(',') + '}';
  } finally {
    seen.delete(obj);
  }
}

const DEFAULT_MAX_CPU_THRESHOLD = 0.25;
const DEFAULT_MIN_FREE_MEM_RATIO = 0.10;
const DEFAULT_CPU_HYSTERESIS_MARGIN = 0.03;
const DEFAULT_MEM_HYSTERESIS_MARGIN = 0.0;
const DEFAULT_CPU_RECOVERY_STREAK = 2;
const DEFAULT_MAX_QUEUE_SIZE = 1000;
const DEFAULT_MAX_RETRIES = 3;
const DEFAULT_MAX_QUEUE_TIME_MS = 60000;
const DEFAULT_TELEMETRY_CACHE_TTL_MS = 10;
const DEFAULT_HOST_PROBE_CACHE_TTL_MS = 7500;
const DEFAULT_HOST_PROBE_TIMEOUT_MS = 500;
const DEFAULT_HEARTBEAT_INTERVAL_MS = 5000;
const DEFAULT_DEAD_PEER_TIMEOUT_MS = 15000;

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

function execFileProbe(file, args, timeoutMs = DEFAULT_HOST_PROBE_TIMEOUT_MS) {
  return new Promise((resolve) => {
    try {
      execFile(file, args, { timeout: timeoutMs, windowsHide: true, maxBuffer: 256 * 1024 }, (err, stdout) => {
        if (err) {
          resolve(null);
          return;
        }
        resolve(typeof stdout === 'string' ? stdout : String(stdout || ''));
      });
    } catch {
      resolve(null);
    }
  });
}

function readTickValue(val) {
  if (val === undefined) {
    return { valid: true, value: 0n };
  }
  if (typeof val === 'bigint') {
    return val >= 0n ? { valid: true, value: val } : { valid: false };
  }
  if (typeof val === 'number' && Number.isFinite(val) && val >= 0) {
    return { valid: true, value: BigInt(Math.trunc(val)) };
  }
  return { valid: false };
}

function extractCpuTotals(cpus) {
  if (!Array.isArray(cpus) || cpus.length === 0) {
    return { valid: false };
  }

  let totalIdle = 0n;
  let totalTicks = 0n;

  for (const cpu of cpus) {
    if (!cpu || typeof cpu !== 'object' || !cpu.times || typeof cpu.times !== 'object') {
      return { valid: false };
    }
    const { user, nice, sys, idle, irq } = cpu.times;
    // At least user, sys, idle must exist or be valid ticks; missing irq/nice (e.g. across OS differences) default to 0
    if (idle === undefined && user === undefined && sys === undefined) {
      return { valid: false };
    }
    const u = readTickValue(user);
    const n = readTickValue(nice);
    const s = readTickValue(sys);
    const id = readTickValue(idle);
    const iq = readTickValue(irq);
    if (!u.valid || !n.valid || !s.valid || !id.valid || !iq.valid) {
      return { valid: false };
    }

    const coreTotal = u.value + n.value + s.value + id.value + iq.value;
    totalIdle += id.value;
    totalTicks += coreTotal;
  }

  return {
    valid: true,
    cpuCount: cpus.length,
    totalIdle,
    totalTicks
  };
}

class QueueFullError extends Error {
  constructor(message) {
    super(message);
    this.name = 'QueueFullError';
    this.code = 'ERR_QUEUE_FULL';
  }
}

class GridRouter extends EventEmitter {
  /**
   * @param {string} localNodeId
   * @param {object} [options]
   */
  constructor(localNodeId, options = {}) {
    super();
    const opts = options && typeof options === 'object' ? options : {};
    this.localNodeId = localNodeId;
    const rawGuardrails = opts.guardrails && typeof opts.guardrails === 'object' ? opts.guardrails : {};
    this.guardrails = normalizeGuardrails(mergeGuardrailConfigs(rawGuardrails, {
      ...(opts.maxCpuThreshold !== undefined ? { maxCpuThreshold: opts.maxCpuThreshold } : {}),
      ...(opts.minFreeMemRatio !== undefined ? { minFreeMemRatio: opts.minFreeMemRatio } : {}),
      ...(opts.maxConcurrentShards !== undefined ? { maxConcurrentShards: opts.maxConcurrentShards } : {})
    }));
    this.maxCpuThreshold = opts.maxCpuThreshold !== undefined ? opts.maxCpuThreshold : this.guardrails.maxCpuThreshold;
    this.minFreeMemRatio = opts.minFreeMemRatio !== undefined ? opts.minFreeMemRatio : this.guardrails.minFreeMemRatio;
    this.minFreeMemBytes = opts.minFreeMemBytes !== undefined ? opts.minFreeMemBytes : 0;
    this.cpuHysteresisMargin = opts.cpuHysteresisMargin !== undefined ? opts.cpuHysteresisMargin : DEFAULT_CPU_HYSTERESIS_MARGIN;
    this.memHysteresisMargin = opts.memHysteresisMargin !== undefined ? opts.memHysteresisMargin : DEFAULT_MEM_HYSTERESIS_MARGIN;
    this.cpuRecoveryStreakRequired = opts.cpuRecoveryStreakRequired !== undefined ? opts.cpuRecoveryStreakRequired : DEFAULT_CPU_RECOVERY_STREAK;
    this.maxQueueSize = opts.maxQueueSize !== undefined ? opts.maxQueueSize : DEFAULT_MAX_QUEUE_SIZE;
    this.maxRetries = opts.maxRetries !== undefined ? opts.maxRetries : DEFAULT_MAX_RETRIES;
    this.maxQueueTimeMs = opts.maxQueueTimeMs !== undefined ? opts.maxQueueTimeMs : DEFAULT_MAX_QUEUE_TIME_MS;
    this.autoFlush = opts.autoFlush !== undefined ? Boolean(opts.autoFlush) : true;
    this.onDispatch = typeof opts.onDispatch === 'function' ? opts.onDispatch : null;

    if (typeof this.maxCpuThreshold !== 'number' || !Number.isFinite(this.maxCpuThreshold) || this.maxCpuThreshold <= 0 || this.maxCpuThreshold > 1) {
      throw new RangeError('Invalid maxCpuThreshold: must be a finite number in (0, 1]');
    }
    if (typeof this.minFreeMemRatio !== 'number' || !Number.isFinite(this.minFreeMemRatio) || this.minFreeMemRatio < 0 || this.minFreeMemRatio >= 1) {
      throw new RangeError('Invalid minFreeMemRatio: must be a finite number in [0, 1)');
    }
    if (typeof this.minFreeMemBytes !== 'number' || !Number.isFinite(this.minFreeMemBytes) || this.minFreeMemBytes < 0) {
      throw new RangeError('Invalid minFreeMemBytes: must be a non-negative finite number');
    }
    if (!Number.isSafeInteger(this.maxQueueSize) || this.maxQueueSize < 0) {
      throw new RangeError('Invalid maxQueueSize: must be a non-negative safe integer');
    }
    if (!Number.isSafeInteger(this.maxRetries) || this.maxRetries < 1) {
      throw new RangeError('Invalid maxRetries: must be a positive safe integer');
    }
    if (typeof this.cpuHysteresisMargin !== 'number' || !Number.isFinite(this.cpuHysteresisMargin) || this.cpuHysteresisMargin < 0 || this.cpuHysteresisMargin > 1) {
      throw new RangeError('Invalid cpuHysteresisMargin: must be a finite number in [0, 1]');
    }
    if (typeof this.memHysteresisMargin !== 'number' || !Number.isFinite(this.memHysteresisMargin) || this.memHysteresisMargin < 0 || this.memHysteresisMargin > 1) {
      throw new RangeError('Invalid memHysteresisMargin: must be a finite number in [0, 1]');
    }
    if (!Number.isSafeInteger(this.cpuRecoveryStreakRequired) || this.cpuRecoveryStreakRequired < 1) {
      throw new RangeError('Invalid cpuRecoveryStreakRequired: must be a positive safe integer');
    }
    if (typeof this.maxQueueTimeMs !== 'number' || !Number.isFinite(this.maxQueueTimeMs) || this.maxQueueTimeMs <= 0) {
      throw new RangeError('Invalid maxQueueTimeMs: must be a positive finite number');
    }

    this._osProvider = opts.os || null;
    this._hasCustomNow = typeof opts.now === 'function';
    this._now = this._hasCustomNow ? opts.now : () => Date.now();
    this._cacheNow = this._hasCustomNow ? () => this._now() : () => performance.now();

    const defaultTelemetryCacheTtlMs = this._osProvider ? 0 : DEFAULT_TELEMETRY_CACHE_TTL_MS;
    this.telemetryCacheTtlMs = opts.telemetryCacheTtlMs !== undefined
      ? opts.telemetryCacheTtlMs
      : defaultTelemetryCacheTtlMs;
    if (typeof this.telemetryCacheTtlMs !== 'number' || !Number.isFinite(this.telemetryCacheTtlMs) || this.telemetryCacheTtlMs < 0) {
      throw new RangeError('Invalid telemetryCacheTtlMs: must be a non-negative finite number');
    }
    if (this.telemetryCacheTtlMs === 0) {
      this.telemetryCacheTtlMs = 0;
    }

    this.heartbeatIntervalMs = opts.heartbeatIntervalMs !== undefined
      ? opts.heartbeatIntervalMs
      : DEFAULT_HEARTBEAT_INTERVAL_MS;
    if (typeof this.heartbeatIntervalMs !== 'number' || !Number.isFinite(this.heartbeatIntervalMs) || this.heartbeatIntervalMs <= 0) {
      throw new RangeError('Invalid heartbeatIntervalMs: must be a positive finite number');
    }

    this.deadPeerTimeoutMs = opts.deadPeerTimeoutMs !== undefined
      ? opts.deadPeerTimeoutMs
      : DEFAULT_DEAD_PEER_TIMEOUT_MS;
    if (typeof this.deadPeerTimeoutMs !== 'number' || !Number.isFinite(this.deadPeerTimeoutMs) || this.deadPeerTimeoutMs <= 0) {
      throw new RangeError('Invalid deadPeerTimeoutMs: must be a positive finite number');
    }

    this.deadPeerEvictionMs = opts.deadPeerEvictionMs !== undefined
      ? opts.deadPeerEvictionMs
      : this.deadPeerTimeoutMs * 4;
    if (typeof this.deadPeerEvictionMs !== 'number' || !Number.isFinite(this.deadPeerEvictionMs) || this.deadPeerEvictionMs <= 0) {
      throw new RangeError('Invalid deadPeerEvictionMs: must be a positive finite number');
    }

    this.requireRegisteredPeers = Boolean(opts.requireRegisteredPeers);
    this.defaultMaxConcurrentShards = opts.defaultMaxConcurrentShards !== undefined
      ? opts.defaultMaxConcurrentShards
      : 16;
    if (!Number.isSafeInteger(this.defaultMaxConcurrentShards) || this.defaultMaxConcurrentShards < 1) {
      throw new RangeError('Invalid defaultMaxConcurrentShards: must be a positive safe integer');
    }

    const derivedUploadBps = this.guardrails.maxUploadKbps > 0
      ? Math.max(1, Math.round((this.guardrails.maxUploadKbps * 1000) / 8))
      : Infinity;
    const derivedDownloadBps = this.guardrails.maxDownloadKbps > 0
      ? Math.max(1, Math.round((this.guardrails.maxDownloadKbps * 1000) / 8))
      : Infinity;
    this.maxUploadBytesPerSec = opts.maxUploadBytesPerSec !== undefined ? opts.maxUploadBytesPerSec : derivedUploadBps;
    this.maxDownloadBytesPerSec = opts.maxDownloadBytesPerSec !== undefined ? opts.maxDownloadBytesPerSec : derivedDownloadBps;
    for (const [k, v] of [['maxUploadBytesPerSec', this.maxUploadBytesPerSec], ['maxDownloadBytesPerSec', this.maxDownloadBytesPerSec]]) {
      if (typeof v !== 'number' || Number.isNaN(v) || v <= 0) {
        throw new RangeError(`Invalid ${k}: must be a positive number or Infinity`);
      }
    }

    this._onHeartbeatPing = typeof opts.onHeartbeatPing === 'function' ? opts.onHeartbeatPing : null;
    this._heartbeatTimer = null;

    this.hostProbeCacheTtlMs = opts.hostProbeCacheTtlMs !== undefined
      ? opts.hostProbeCacheTtlMs
      : DEFAULT_HOST_PROBE_CACHE_TTL_MS;
    if (typeof this.hostProbeCacheTtlMs !== 'number' || !Number.isFinite(this.hostProbeCacheTtlMs) || this.hostProbeCacheTtlMs < 0) {
      throw new RangeError('Invalid hostProbeCacheTtlMs: must be a non-negative finite number');
    }
    this.hostProbeTimeoutMs = opts.hostProbeTimeoutMs !== undefined
      ? opts.hostProbeTimeoutMs
      : DEFAULT_HOST_PROBE_TIMEOUT_MS;
    if (typeof this.hostProbeTimeoutMs !== 'number' || !Number.isFinite(this.hostProbeTimeoutMs) || this.hostProbeTimeoutMs <= 0) {
      throw new RangeError('Invalid hostProbeTimeoutMs: must be a positive finite number');
    }
    this._probeProvider = typeof opts.probeProvider === 'function' ? opts.probeProvider : null;
    this._enableHostProbes = opts.enableHostProbes !== undefined
      ? Boolean(opts.enableHostProbes)
      : (!this._osProvider || Boolean(this._probeProvider));
    this._hostProbeCache = {
      sampledAt: null,
      inFlight: null,
      data: {
        tempC: null,
        onBattery: null,
        batteryPct: null,
        gpuUtilRatio: null,
        watchlistMatch: null,
        userIdleSec: null,
        isUserIdle: null,
        eventLoopDelayMs: null
      }
    };
    this._eldHistogram = null;
    if (this.guardrails.gameMode.enabled && opts.enableEventLoopMonitor !== false && typeof monitorEventLoopDelay === 'function') {
      try {
        this._eldHistogram = monitorEventLoopDelay({ resolution: 20 });
        this._eldHistogram.enable();
      } catch {
        this._eldHistogram = null;
      }
    }

    this.peerTable = new Map();
    this.taskQueue = [];
    this.inFlightShards = new Map();
    this.failedTasks = [];
    this.expiredTasks = [];

    this.checkpoints = opts.checkpointManager || new CheckpointManager();

    this._cpuShedActive = false;
    this._cpuHealthyStreak = 0;
    this._memShedActive = false;
    this._lastCpuLoad = null;
    this._cachedTelemetry = null;
    this._cachedAt = null;
    this._prevCpuSnapshot = this._captureCpuSnapshotSafe();

    const nowTs = this._now();
    this._bandwidthBuckets = {
      upload: {
        rate: this.maxUploadBytesPerSec,
        capacity: Number.isFinite(this.maxUploadBytesPerSec) ? this.maxUploadBytesPerSec : Infinity,
        tokens: Number.isFinite(this.maxUploadBytesPerSec) ? this.maxUploadBytesPerSec : Infinity,
        lastRefillAt: nowTs
      },
      download: {
        rate: this.maxDownloadBytesPerSec,
        capacity: Number.isFinite(this.maxDownloadBytesPerSec) ? this.maxDownloadBytesPerSec : Infinity,
        tokens: Number.isFinite(this.maxDownloadBytesPerSec) ? this.maxDownloadBytesPerSec : Infinity,
        lastRefillAt: nowTs
      }
    };
    this._chokeRound = 0;
    this._optimisticPeerId = null;
    this._endgameReplicas = new Map();

    if (opts.autoStartHeartbeat) {
      this.startHeartbeatMonitor();
    }
  }

  _getOs() {
    if (this._osProvider) {
      return this._osProvider;
    }
    return require('node:os');
  }

  _captureCpuSnapshotSafe() {
    try {
      const osMod = this._getOs();
      const cpus = osMod.cpus();
      const snap = extractCpuTotals(cpus);
      return snap.valid ? snap : null;
    } catch {
      return null;
    }
  }

  /**
   * Sets a dispatch handler callback invoked when shards are routed or flushed from queue.
   * @param {function(object, object): void} fn
   */
  setDispatchHandler(fn) {
    if (fn !== null && typeof fn !== 'function') {
      throw new TypeError('Dispatch handler must be a function or null');
    }
    this.onDispatch = fn;
  }

  /**
   * Stateless fail-closed evaluation of raw telemetry metrics against thresholds.
   * @param {{ cpuLoad?: number, freeMemRatio?: number, freeMemBytes?: number }} metrics
   * @returns {{ standbyReady: boolean, cpuOverload: boolean, memLow: boolean, loadShedState: string, valid: boolean }}
   */
  evaluateTelemetry(metrics) {
    if (!metrics || typeof metrics !== 'object') {
      return { standbyReady: false, cpuOverload: false, memLow: false, loadShedState: 'TELEMETRY_INVALID', valid: false };
    }

    const cpuLoad = metrics.cpuLoad;
    const freeMemRatio = metrics.freeMemRatio;
    const freeMemBytes = metrics.freeMemBytes;

    const cpuValid = typeof cpuLoad === 'number' && Number.isFinite(cpuLoad) && cpuLoad >= 0 && cpuLoad <= 1;
    const memRatioValid = typeof freeMemRatio === 'number' && Number.isFinite(freeMemRatio) && freeMemRatio >= 0 && freeMemRatio <= 1;
    const memBytesValid = freeMemBytes === undefined || (typeof freeMemBytes === 'number' && Number.isFinite(freeMemBytes) && freeMemBytes >= 0);

    if (!cpuValid || !memRatioValid || !memBytesValid) {
      return { standbyReady: false, cpuOverload: false, memLow: false, loadShedState: 'TELEMETRY_INVALID', valid: false };
    }

    const cpuOverload = cpuLoad > this.maxCpuThreshold;
    const memLow = freeMemRatio < this.minFreeMemRatio || (freeMemBytes !== undefined && freeMemBytes < this.minFreeMemBytes);

    let loadShedState = 'NOMINAL';
    if (cpuOverload && memLow) {
      loadShedState = 'CPU_AND_MEMORY_EXHAUSTED';
    } else if (cpuOverload) {
      loadShedState = 'CPU_OVERLOAD';
    } else if (memLow) {
      loadShedState = 'MEMORY_EXHAUSTED';
    }

    return {
      standbyReady: !cpuOverload && !memLow,
      cpuOverload,
      memLow,
      loadShedState,
      valid: true
    };
  }

  /**
   * Computes real-time OS-level CPU delta across cores and free memory headroom,
   * enforcing strict 25% CPU ceiling and 10% memory floor with fail-closed hysteresis.
   * @param {{ forceRefresh?: boolean }} [options]
   */
  getHardwareTelemetry(options = {}) {
    const forceRefresh = Boolean(options && options.forceRefresh);
    if (!forceRefresh && this.telemetryCacheTtlMs > 0 && this._cachedTelemetry !== null && this._cachedAt !== null) {
      const cacheNow = this._cacheNow();
      const elapsed = cacheNow - this._cachedAt;
      if (elapsed >= 0 && elapsed < this.telemetryCacheTtlMs) {
        return { ...this._cachedTelemetry };
      }
    }

    const osMod = this._getOs();
    const prevShedState = this._cpuShedActive || this._memShedActive;

    // 1. CPU Delta Sampling
    let cpuValid = true;
    let cpuCount = 0;
    let cpuLoad = 0.0;
    let isZeroDelta = false;

    try {
      const current = extractCpuTotals(osMod.cpus());
      if (!current.valid) {
        cpuValid = false;
      } else {
        cpuCount = current.cpuCount;
        if (!this._prevCpuSnapshot) {
          this._prevCpuSnapshot = current;
          cpuLoad = this._lastCpuLoad !== null ? this._lastCpuLoad : 0.0;
        } else {
          const deltaTotal = current.totalTicks - this._prevCpuSnapshot.totalTicks;
          const deltaIdle = current.totalIdle - this._prevCpuSnapshot.totalIdle;

          if (deltaTotal === 0n) {
            // Identical tick sample within sub-millisecond window: avoid 0/0 NaN
            isZeroDelta = true;
            cpuLoad = this._lastCpuLoad !== null ? this._lastCpuLoad : 0.0;
          } else if (deltaTotal < 0n || deltaIdle < 0n || deltaIdle > deltaTotal) {
            // Negative delta (e.g. core re-enumeration) clamped safely to 0.0
            cpuLoad = 0.0;
            this._lastCpuLoad = cpuLoad;
            this._prevCpuSnapshot = current;
          } else {
            const deltaBusy = deltaTotal - deltaIdle;
            const scaled = Number((deltaBusy * 1000000n) / deltaTotal) / 1000000;
            cpuLoad = Math.min(1.0, Math.max(0.0, scaled));
            this._lastCpuLoad = cpuLoad;
            this._prevCpuSnapshot = current;
          }
        }
      }
    } catch {
      cpuValid = false;
    }

    // 2. Memory Headroom Sampling
    let memValid = true;
    let freeMemBytes = 0;
    let totalMemBytes = 0;
    let freeMemRatio = 0.0;

    try {
      const rawFree = osMod.freemem();
      const rawTotal = osMod.totalmem();

      if (typeof rawTotal !== 'number' || !Number.isFinite(rawTotal) || rawTotal <= 0) {
        memValid = false;
        totalMemBytes = 0;
        freeMemBytes = 0;
        freeMemRatio = 0.0;
      } else if (typeof rawFree !== 'number' || !Number.isFinite(rawFree)) {
        memValid = false;
        totalMemBytes = rawTotal;
        freeMemBytes = 0;
        freeMemRatio = 0.0;
      } else {
        totalMemBytes = rawTotal;
        freeMemBytes = Math.max(0, rawFree);
        freeMemRatio = Math.min(1.0, Math.max(0.0, freeMemBytes / totalMemBytes));
      }
    } catch {
      memValid = false;
    }

    // 3. Fail-Closed Evaluation + Schmitt Trigger Hysteresis
    const telemetryValid = cpuValid && memValid;
    let standbyReady = false;
    let loadShedState = 'TELEMETRY_INVALID';

    if (!telemetryValid) {
      if (!cpuValid) {
        cpuLoad = 1.0;
      }
      this._cpuShedActive = !cpuValid ? true : this._cpuShedActive;
      this._cpuHealthyStreak = 0;
      this._memShedActive = !memValid ? true : this._memShedActive;
      standbyReady = false;
      loadShedState = 'TELEMETRY_INVALID';
    } else {
      if (!isZeroDelta) {
        const cpuRecoveryCeiling = Math.max(0, this.maxCpuThreshold - this.cpuHysteresisMargin);
        if (this._cpuShedActive) {
          if (cpuLoad <= cpuRecoveryCeiling) {
            this._cpuShedActive = false;
            this._cpuHealthyStreak = 0;
          } else if (cpuLoad <= this.maxCpuThreshold) {
            this._cpuHealthyStreak += 1;
            if (this._cpuHealthyStreak >= this.cpuRecoveryStreakRequired) {
              this._cpuShedActive = false;
              this._cpuHealthyStreak = 0;
            }
          } else {
            this._cpuHealthyStreak = 0;
          }
        } else if (cpuLoad > this.maxCpuThreshold) {
          this._cpuShedActive = true;
          this._cpuHealthyStreak = 0;
        }
      }

      const memRecoveryFloor = Math.min(1.0, this.minFreeMemRatio + this.memHysteresisMargin);
      const belowBytesFloor = freeMemBytes < this.minFreeMemBytes;
      if (this._memShedActive) {
        if (freeMemRatio >= memRecoveryFloor && !belowBytesFloor) {
          this._memShedActive = false;
        }
      } else if (freeMemRatio < this.minFreeMemRatio || belowBytesFloor) {
        this._memShedActive = true;
      }

      if (this._cpuShedActive && this._memShedActive) {
        loadShedState = 'CPU_AND_MEMORY_EXHAUSTED';
        standbyReady = false;
      } else if (this._cpuShedActive) {
        loadShedState = 'CPU_OVERLOAD';
        standbyReady = false;
      } else if (this._memShedActive) {
        loadShedState = 'MEMORY_EXHAUSTED';
        standbyReady = false;
      } else {
        loadShedState = 'NOMINAL';
        standbyReady = true;
      }
    }

    const sampledAt = this._now();
    const result = {
      cpuLoad,
      cpuCount,
      cpuCores: cpuCount,
      freeMemBytes,
      totalMemBytes,
      freeMemRatio,
      standbyReady,
      loadShedState,
      telemetryValid,
      timestamp: sampledAt
    };

    if (this.telemetryCacheTtlMs > 0) {
      this._cachedTelemetry = { ...result };
      this._cachedAt = this._hasCustomNow ? sampledAt : this._cacheNow();
    } else {
      this._cachedTelemetry = null;
      this._cachedAt = null;
    }

    const currentShedState = !standbyReady;
    if (!prevShedState && currentShedState) {
      this.emit('loadShed', result);
    } else if (prevShedState && !currentShedState) {
      this.emit('telemetryRecovered', result);
    }

    return result;
  }

  /**
   * Checks whether local host memory headroom satisfies the operational floor.
   * @returns {boolean}
   */
  isMemoryAvailable() {
    const osMod = this._getOs();
    let rawFree;
    let rawTotal;
    try {
      rawFree = osMod.freemem();
      rawTotal = osMod.totalmem();
    } catch {
      this._cachedTelemetry = null;
      this._cachedAt = null;
      const prevShed = this._cpuShedActive || this._memShedActive;
      this._memShedActive = true;
      if (!prevShed) {
        this.emit('loadShed', {
          standbyReady: false,
          loadShedState: this._cpuShedActive ? 'CPU_AND_MEMORY_EXHAUSTED' : 'MEMORY_EXHAUSTED',
          freeMemBytes: 0,
          freeMemRatio: 0,
          timestamp: this._now()
        });
      }
      return false;
    }

    if (typeof rawTotal !== 'number' || !Number.isFinite(rawTotal) || rawTotal <= 0) {
      this._cachedTelemetry = null;
      this._cachedAt = null;
      const prevShed = this._cpuShedActive || this._memShedActive;
      this._memShedActive = true;
      if (!prevShed) {
        this.emit('loadShed', {
          standbyReady: false,
          loadShedState: this._cpuShedActive ? 'CPU_AND_MEMORY_EXHAUSTED' : 'MEMORY_EXHAUSTED',
          freeMemBytes: 0,
          freeMemRatio: 0,
          timestamp: this._now()
        });
      }
      return false;
    }
    if (typeof rawFree !== 'number' || !Number.isFinite(rawFree) || rawFree < 0) {
      this._cachedTelemetry = null;
      this._cachedAt = null;
      const prevShed = this._cpuShedActive || this._memShedActive;
      this._memShedActive = true;
      if (!prevShed) {
        this.emit('loadShed', {
          standbyReady: false,
          loadShedState: this._cpuShedActive ? 'CPU_AND_MEMORY_EXHAUSTED' : 'MEMORY_EXHAUSTED',
          freeMemBytes: 0,
          freeMemRatio: 0,
          timestamp: this._now()
        });
      }
      return false;
    }

    const freeMemBytes = Math.max(0, rawFree);
    const freeMemRatio = Math.min(1.0, freeMemBytes / rawTotal);
    const memRecoveryFloor = Math.min(1.0, this.minFreeMemRatio + this.memHysteresisMargin);
    const belowBytesFloor = freeMemBytes < this.minFreeMemBytes;
    const prevShedState = this._cpuShedActive || this._memShedActive;

    if (this._memShedActive) {
      if (freeMemRatio >= memRecoveryFloor && !belowBytesFloor) {
        this._memShedActive = false;
        this._cachedTelemetry = null;
        this._cachedAt = null;
        const currentShedState = this._cpuShedActive || this._memShedActive;
        if (prevShedState && !currentShedState) {
          this.emit('telemetryRecovered', {
            standbyReady: true,
            loadShedState: 'NOMINAL',
            freeMemBytes,
            freeMemRatio,
            timestamp: this._now()
          });
        }
        return true;
      }
      return false;
    }

    if (freeMemRatio < this.minFreeMemRatio || belowBytesFloor) {
      this._memShedActive = true;
      this._cachedTelemetry = null;
      this._cachedAt = null;
      const currentShedState = this._cpuShedActive || this._memShedActive;
      if (!prevShedState && currentShedState) {
        this.emit('loadShed', {
          standbyReady: false,
          loadShedState: this._cpuShedActive ? 'CPU_AND_MEMORY_EXHAUSTED' : 'MEMORY_EXHAUSTED',
          freeMemBytes,
          freeMemRatio,
          timestamp: this._now()
        });
      }
      return false;
    }
    return true;
  }

  /**
   * Updates guardrails at runtime, syncing CPU/memory thresholds, bandwidth token-bucket rates,
   * and game-mode event-loop delay monitoring.
   * @param {object} [nextGuardrails]
   * @returns {object}
   */
  updateGuardrails(nextGuardrails = {}) {
    const merged = mergeGuardrailConfigs(this.guardrails, nextGuardrails);
    const normalized = normalizeGuardrails(merged);
    this.guardrails = normalized;
    this.maxCpuThreshold = normalized.maxCpuThreshold;
    this.minFreeMemRatio = normalized.minFreeMemRatio;

    const uploadBps = normalized.maxUploadKbps > 0
      ? Math.max(1, Math.round((normalized.maxUploadKbps * 1000) / 8))
      : Infinity;
    const downloadBps = normalized.maxDownloadKbps > 0
      ? Math.max(1, Math.round((normalized.maxDownloadKbps * 1000) / 8))
      : Infinity;

    this.maxUploadBytesPerSec = uploadBps;
    this.maxDownloadBytesPerSec = downloadBps;
    for (const [dir, rate] of [['upload', uploadBps], ['download', downloadBps]]) {
      const b = this._bandwidthBuckets[dir];
      b.rate = rate;
      b.capacity = Number.isFinite(rate) ? rate : Infinity;
      b.tokens = Number.isFinite(rate) ? Math.min(b.tokens, rate) : Infinity;
      b.lastRefillAt = this._now();
    }

    if (normalized.gameMode.enabled) {
      if (!this._eldHistogram && typeof monitorEventLoopDelay === 'function') {
        try {
          this._eldHistogram = monitorEventLoopDelay({ resolution: 10 });
          this._eldHistogram.enable();
        } catch {
          this._eldHistogram = null;
        }
      }
    } else if (this._eldHistogram) {
      try { this._eldHistogram.disable(); } catch {}
      this._eldHistogram = null;
    }

    this._cachedTelemetry = null;
    this._cachedAt = null;
    this.emit('guardrailsUpdated', normalized);
    return normalized;
  }

  /**
   * Returns current measured event-loop delay in milliseconds (above sampling resolution).
   * @returns {number}
   */
  getEventLoopDelayMs() {
    const cached = this._hostProbeCache && this._hostProbeCache.data
      ? this._hostProbeCache.data.eventLoopDelayMs
      : null;
    if (typeof cached === 'number' && Number.isFinite(cached) && cached >= 0) {
      return cached;
    }
    if (!this._eldHistogram || this._eldHistogram.count === 0) {
      return 0;
    }
    const rawMeanMs = Number(this._eldHistogram.mean) / 1e6;
    if (!Number.isFinite(rawMeanMs)) return 0;
    return Math.max(0, Number((rawMeanMs - 10).toFixed(2)));
  }

  async _probeThermalAsync(timeoutMs) {
    if (process.platform === 'linux') {
      try {
        const zones = await fs.promises.readdir('/sys/class/thermal');
        let maxC = null;
        for (const z of zones) {
          if (!z.startsWith('thermal_zone')) continue;
          try {
            const raw = await fs.promises.readFile(`/sys/class/thermal/${z}/temp`, 'utf8');
            const val = Number(String(raw).trim());
            if (Number.isFinite(val) && val > 0) {
              const c = val > 1000 ? val / 1000 : val;
              if (c > 0 && c < 150 && (maxC === null || c > maxC)) maxC = c;
            }
          } catch {}
        }
        return maxC;
      } catch {
        return null;
      }
    }
    if (process.platform === 'win32') {
      const out = await execFileProbe(
        'wmic',
        ['/namespace:\\\\root\\wmi', 'PATH', 'MSAcpi_ThermalZoneTemperature', 'get', 'CurrentTemperature'],
        timeoutMs
      );
      if (!out) return null;
      const nums = out.match(/\b\d{3,5}\b/g);
      if (!nums) return null;
      let maxC = null;
      for (const n of nums) {
        const tenthsKelvin = Number(n);
        if (Number.isFinite(tenthsKelvin) && tenthsKelvin > 2000 && tenthsKelvin < 4500) {
          const c = (tenthsKelvin / 10) - 273.15;
          if (maxC === null || c > maxC) maxC = Number(c.toFixed(1));
        }
      }
      return maxC;
    }
    return null;
  }

  async _probePowerAsync(timeoutMs) {
    if (process.platform === 'linux') {
      try {
        const supplies = await fs.promises.readdir('/sys/class/power_supply');
        const bats = supplies.filter((s) => s.startsWith('BAT'));
        if (bats.length === 0) return { onBattery: false, batteryPct: 100 };
        let onBattery = false;
        let minPct = null;
        for (const bat of bats) {
          try {
            const status = (await fs.promises.readFile(`/sys/class/power_supply/${bat}/status`, 'utf8')).trim().toLowerCase();
            if (status === 'discharging') onBattery = true;
            const cap = Number((await fs.promises.readFile(`/sys/class/power_supply/${bat}/capacity`, 'utf8')).trim());
            if (Number.isFinite(cap) && cap >= 0 && cap <= 100) {
              minPct = minPct === null ? cap : Math.min(minPct, cap);
            }
          } catch {}
        }
        return { onBattery, batteryPct: minPct };
      } catch {
        return { onBattery: null, batteryPct: null };
      }
    }
    if (process.platform === 'darwin') {
      const out = await execFileProbe('pmset', ['-g', 'batt'], timeoutMs);
      if (!out) return { onBattery: null, batteryPct: null };
      const onBattery = /Battery Power/i.test(out);
      const pctMatch = out.match(/(\d{1,3})%/);
      const batteryPct = pctMatch ? Math.min(100, Math.max(0, Number(pctMatch[1]))) : null;
      return { onBattery, batteryPct };
    }
    if (process.platform === 'win32') {
      const out = await execFileProbe(
        'wmic',
        ['path', 'Win32_Battery', 'get', 'BatteryStatus,EstimatedChargeRemaining'],
        timeoutMs
      );
      if (!out) return { onBattery: null, batteryPct: null };
      const lines = out.split(/\r?\n/).map((l) => l.trim()).filter((l) => /^\d+\s+\d+$/.test(l));
      if (lines.length === 0) return { onBattery: false, batteryPct: 100 };
      let onBattery = false;
      let minPct = null;
      for (const line of lines) {
        const parts = line.split(/\s+/).map(Number);
        if (parts[0] === 1) onBattery = true;
        if (Number.isFinite(parts[1]) && parts[1] >= 0 && parts[1] <= 100) {
          minPct = minPct === null ? parts[1] : Math.min(minPct, parts[1]);
        }
      }
      return { onBattery, batteryPct: minPct };
    }
    return { onBattery: null, batteryPct: null };
  }

  async _probeGpuAsync(timeoutMs) {
    const out = await execFileProbe(
      'nvidia-smi',
      ['--query-gpu=utilization.gpu', '--format=csv,noheader,nounits'],
      timeoutMs
    );
    if (!out) return null;
    const vals = out
      .split(/\r?\n/)
      .map((s) => Number(s.trim()))
      .filter((n) => Number.isFinite(n) && n >= 0 && n <= 100);
    if (vals.length === 0) return null;
    return Number((Math.max(...vals) / 100).toFixed(3));
  }

  async _probeWatchlistAsync(timeoutMs) {
    const watchlist = (this.guardrails && this.guardrails.gameMode && Array.isArray(this.guardrails.gameMode.processWatchlist))
      ? this.guardrails.gameMode.processWatchlist
      : [];
    if (watchlist.length === 0) return null;
    const out = process.platform === 'win32'
      ? await execFileProbe('tasklist', ['/FO', 'CSV', '/NH'], timeoutMs)
      : await execFileProbe('ps', ['-A', '-o', 'comm='], timeoutMs);
    if (!out) return null;
    const lowerOut = out.toLowerCase();
    for (const proc of watchlist) {
      const needle = String(proc).trim().toLowerCase();
      if (needle && lowerOut.includes(needle)) {
        return proc;
      }
    }
    return null;
  }

  async _probeUserIdleAsync(timeoutMs) {
    if (process.platform === 'darwin') {
      const out = await execFileProbe('ioreg', ['-c', 'IOHIDSystem'], timeoutMs);
      if (out) {
        const match = out.match(/"HIDIdleTime"\s*=\s*(\d+)/);
        if (match) {
          return Number((Number(match[1]) / 1e9).toFixed(2));
        }
      }
    } else if (process.platform === 'linux') {
      const out = await execFileProbe('xprintidle', [], timeoutMs);
      if (out && /^\d+/.test(out.trim())) {
        return Number((Number(out.trim()) / 1000).toFixed(2));
      }
    }
    return null;
  }

  _applyProbeResult(rawData) {
    const d = rawData && typeof rawData === 'object' ? rawData : {};
    this._hostProbeCache.data = {
      tempC: (typeof d.tempC === 'number' && Number.isFinite(d.tempC)) ? d.tempC : null,
      onBattery: typeof d.onBattery === 'boolean' ? d.onBattery : null,
      batteryPct: (typeof d.batteryPct === 'number' && Number.isFinite(d.batteryPct)) ? d.batteryPct : null,
      gpuUtilRatio: (typeof d.gpuUtilRatio === 'number' && Number.isFinite(d.gpuUtilRatio)) ? d.gpuUtilRatio : null,
      watchlistMatch: (typeof d.watchlistMatch === 'string' && d.watchlistMatch) ? d.watchlistMatch : null,
      userIdleSec: (typeof d.userIdleSec === 'number' && Number.isFinite(d.userIdleSec)) ? d.userIdleSec : null,
      isUserIdle: typeof d.isUserIdle === 'boolean' ? d.isUserIdle : null,
      eventLoopDelayMs: (typeof d.eventLoopDelayMs === 'number' && Number.isFinite(d.eventLoopDelayMs)) ? d.eventLoopDelayMs : null
    };
    this._hostProbeCache.sampledAt = this._cacheNow();
  }

  /**
   * Refreshes cached OS thermal, power, GPU, process watchlist, and idle probes asynchronously (bounded by 500ms timeout).
   * @param {{ forceRefresh?: boolean }} [options]
   * @returns {Promise<object>}
   */
  async refreshHostProbes(options = {}) {
    const force = Boolean(options && options.forceRefresh);
    const cacheNow = this._cacheNow();
    if (
      !force &&
      this.hostProbeCacheTtlMs > 0 &&
      this._hostProbeCache.sampledAt !== null &&
      (cacheNow - this._hostProbeCache.sampledAt) >= 0 &&
      (cacheNow - this._hostProbeCache.sampledAt) < this.hostProbeCacheTtlMs
    ) {
      return { ...this._hostProbeCache.data };
    }

    if (this._hostProbeCache.inFlight) {
      return this._hostProbeCache.inFlight;
    }

    const runPromise = (async () => {
      try {
        if (this._probeProvider) {
          const custom = await this._probeProvider();
          this._applyProbeResult(custom);
        } else {
          const tMs = this.hostProbeTimeoutMs;
          const [tempC, power, gpuUtilRatio, watchlistMatch, userIdleSec] = await Promise.all([
            this.guardrails.thermal.enabled ? this._probeThermalAsync(tMs) : Promise.resolve(null),
            this._probePowerAsync(tMs),
            this.guardrails.gameMode.enabled ? this._probeGpuAsync(tMs) : Promise.resolve(null),
            this.guardrails.gameMode.enabled ? this._probeWatchlistAsync(tMs) : Promise.resolve(null),
            (this.guardrails.schedule.enabled && this.guardrails.schedule.idleOnly)
              ? this._probeUserIdleAsync(tMs)
              : Promise.resolve(null)
          ]);
          this._applyProbeResult({
            tempC,
            onBattery: power ? power.onBattery : null,
            batteryPct: power ? power.batteryPct : null,
            gpuUtilRatio,
            watchlistMatch,
            userIdleSec,
            isUserIdle: null,
            eventLoopDelayMs: null
          });
        }
        if (this._eldHistogram && typeof this._eldHistogram.reset === 'function') {
          this._eldHistogram.reset();
        }
      } catch {
        // Fail open when OS telemetry probes are unavailable
        this._hostProbeCache.sampledAt = this._cacheNow();
      } finally {
        this._hostProbeCache.inFlight = null;
      }
      return { ...this._hostProbeCache.data };
    })();

    this._hostProbeCache.inFlight = runPromise;
    return runPromise;
  }

  _maybeScheduleHostProbeRefresh(options = {}) {
    const force = Boolean(options && options.forceRefresh);
    const cacheNow = this._cacheNow();
    const isFresh = (
      !force &&
      this.hostProbeCacheTtlMs > 0 &&
      this._hostProbeCache.sampledAt !== null &&
      (cacheNow - this._hostProbeCache.sampledAt) >= 0 &&
      (cacheNow - this._hostProbeCache.sampledAt) < this.hostProbeCacheTtlMs
    );
    if (isFresh) return;

    if (this._probeProvider) {
      try {
        const res = this._probeProvider();
        if (res && typeof res.then === 'function') {
          if (!this._hostProbeCache.inFlight) {
            this._hostProbeCache.inFlight = Promise.resolve(res)
              .then((val) => {
                this._applyProbeResult(val);
                return { ...this._hostProbeCache.data };
              })
              .catch(() => {
                this._hostProbeCache.sampledAt = this._cacheNow();
                return { ...this._hostProbeCache.data };
              })
              .finally(() => {
                this._hostProbeCache.inFlight = null;
              });
          }
        } else {
          this._applyProbeResult(res);
        }
      } catch {
        this._hostProbeCache.sampledAt = this._cacheNow();
      }
      return;
    }

    if (!this._enableHostProbes) return;
    if (!this._hostProbeCache.inFlight) {
      void this.refreshHostProbes({ forceRefresh: force });
    }
  }

  getHostProbeTelemetry(options = {}) {
    this._maybeScheduleHostProbeRefresh(options);
    return {
      ...this._hostProbeCache.data,
      eventLoopDelayMs: this.getEventLoopDelayMs()
    };
  }

  _evaluateHostGuardrails(telemetry, options = {}) {
    const probes = this.getHostProbeTelemetry(options);
    const g = this.guardrails || normalizeGuardrails();

    if (g.schedule && g.schedule.enabled) {
      const nowDate = options && options.nowDate instanceof Date ? options.nowDate : new Date(this._now());
      if (!isWithinSchedule(g.schedule, nowDate)) {
        return { accepted: false, loadShedState: 'OUTSIDE_SCHEDULE', probes };
      }
      if (g.schedule.idleOnly) {
        const minIdleSec = options && typeof options.minIdleSec === 'number' ? options.minIdleSec : 30;
        const hasIdleProbe = probes.isUserIdle !== null || probes.userIdleSec !== null;
        const userActiveByProbe = probes.isUserIdle === false || (probes.userIdleSec !== null && probes.userIdleSec < minIdleSec);
        const userActiveByHeuristic = !hasIdleProbe && (
          g.gameMode && g.gameMode.enabled &&
          probes.eventLoopDelayMs > g.gameMode.maxEventLoopDelayMs
        );
        if (userActiveByProbe || userActiveByHeuristic) {
          return { accepted: false, loadShedState: 'SCHEDULE_USER_ACTIVE', probes };
        }
      }
    }

    if (g.power) {
      if (probes.onBattery === true) {
        if (g.power.pauseOnBattery) {
          return { accepted: false, loadShedState: 'POWER_ON_BATTERY', probes };
        }
        if (probes.batteryPct !== null && probes.batteryPct < g.power.minBatteryPct) {
          return { accepted: false, loadShedState: 'BATTERY_LOW', probes };
        }
      }
    }

    if (g.thermal && g.thermal.enabled && probes.tempC !== null) {
      if (probes.tempC > g.thermal.maxTempC) {
        return { accepted: false, loadShedState: 'THERMAL_THROTTLED', probes };
      }
    }

    if (g.gameMode && g.gameMode.enabled) {
      if (probes.watchlistMatch) {
        return { accepted: false, loadShedState: 'GAME_MODE_ACTIVE', probes };
      }
      if (probes.gpuUtilRatio !== null && probes.gpuUtilRatio > g.gameMode.maxGpuUtilRatio) {
        return { accepted: false, loadShedState: 'GPU_BUSY', probes };
      }
      if (probes.eventLoopDelayMs !== null && probes.eventLoopDelayMs > g.gameMode.maxEventLoopDelayMs) {
        return { accepted: false, loadShedState: 'EVENT_LOOP_LAG', probes };
      }
    }

    return { accepted: true, loadShedState: telemetry.loadShedState, probes };
  }

  /**
   * Fail-closed admission gate for an incoming shard on this worker node.
   * Checks hardware CPU/memory, schedule (+ idleOnly), thermal, battery/power, and game-mode gates.
   * @param {{ forceRefresh?: boolean, nowDate?: Date }} [options]
   * @returns {{ accepted: boolean, action: string, loadShedState: string, telemetry: object }}
   */
  canAcceptShard(options) {
    const opts = options && typeof options === 'object' ? options : {};
    const telemetry = this.getHardwareTelemetry(opts);
    if (!telemetry.standbyReady) {
      return {
        accepted: false,
        action: 'REJECT_OR_PAUSE',
        loadShedState: telemetry.loadShedState,
        telemetry
      };
    }

    const gate = this._evaluateHostGuardrails(telemetry, opts);
    if (!gate.accepted) {
      return {
        accepted: false,
        action: 'REJECT_OR_PAUSE',
        loadShedState: gate.loadShedState,
        telemetry: {
          ...telemetry,
          standbyReady: false,
          loadShedState: gate.loadShedState
        }
      };
    }

    return {
      accepted: true,
      action: 'ACCEPT',
      loadShedState: telemetry.loadShedState,
      telemetry
    };
  }

  /**
   * Privacy-preserving quantized telemetry for external peers.
   * Never exposes exact cpuCount, totalMemBytes, freeMemBytes, raw load, temperatures, battery %, or process lists.
   * @param {{ forceRefresh?: boolean }} [options]
   * @returns {{ standbyReady: boolean, tier: string, loadBucket: string, memBucket: string, thermalBucket: string, powerBucket: string, loadShedState: string }}
   */
  getPublicTelemetry(options = {}) {
    const t = this.getHardwareTelemetry(options);
    const gate = t.standbyReady ? this._evaluateHostGuardrails(t, options) : { accepted: false, loadShedState: t.loadShedState, probes: this.getHostProbeTelemetry(options) };
    const effectiveReady = Boolean(t.standbyReady && gate.accepted);
    const effectiveState = effectiveReady ? t.loadShedState : gate.loadShedState;
    const probes = gate.probes || {};

    const loadBucket = !t.telemetryValid
      ? 'UNKNOWN'
      : (t.cpuLoad <= 0.15 ? 'LOW' : (t.cpuLoad <= this.maxCpuThreshold ? 'MEDIUM' : 'HIGH'));
    const memBucket = !t.telemetryValid
      ? 'UNKNOWN'
      : (t.freeMemRatio >= 0.25 ? 'HIGH' : (t.freeMemRatio >= this.minFreeMemRatio ? 'MEDIUM' : 'LOW'));

    const maxTempC = (this.guardrails && this.guardrails.thermal && this.guardrails.thermal.maxTempC) || 80;
    const thermalBucket = (probes.tempC === null || probes.tempC === undefined || !Number.isFinite(probes.tempC))
      ? 'UNKNOWN'
      : (probes.tempC > maxTempC ? 'HOT' : (probes.tempC >= maxTempC - 15 ? 'WARM' : 'COOL'));

    const minBat = (this.guardrails && this.guardrails.power && this.guardrails.power.minBatteryPct) || 25;
    const powerBucket = (probes.onBattery === null || probes.onBattery === undefined)
      ? 'UNKNOWN'
      : (!probes.onBattery ? 'AC' : (probes.batteryPct !== null && probes.batteryPct < minBat ? 'BATTERY_LOW' : 'BATTERY_OK'));

    const tier = !effectiveReady
      ? 'TIER_3'
      : (loadBucket === 'LOW' && memBucket === 'HIGH' ? 'TIER_1' : 'TIER_2');

    return {
      standbyReady: effectiveReady,
      tier,
      loadBucket,
      memBucket,
      thermalBucket,
      powerBucket,
      loadShedState: effectiveState
    };
  }

  _derivePeerReadiness(telemetry, existingPeer = null) {
    if (!telemetry || typeof telemetry !== 'object') {
      return { standbyReady: false, cpuLoad: undefined, freeMemRatio: undefined };
    }

    const cpuLoad = telemetry.cpuLoad !== undefined
      ? telemetry.cpuLoad
      : (existingPeer ? existingPeer.cpuLoad : undefined);
    const freeMemRatio = telemetry.freeMemRatio !== undefined
      ? telemetry.freeMemRatio
      : (existingPeer ? existingPeer.freeMemRatio : undefined);

    if (cpuLoad !== undefined) {
      if (typeof cpuLoad !== 'number' || !Number.isFinite(cpuLoad) || cpuLoad < 0 || cpuLoad > this.maxCpuThreshold) {
        return { standbyReady: false, cpuLoad, freeMemRatio };
      }
    }
    if (freeMemRatio !== undefined) {
      if (typeof freeMemRatio !== 'number' || !Number.isFinite(freeMemRatio) || freeMemRatio < this.minFreeMemRatio || freeMemRatio > 1) {
        return { standbyReady: false, cpuLoad, freeMemRatio };
      }
    }

    let standbyReady;
    if (telemetry.standbyReady !== undefined) {
      standbyReady = telemetry.standbyReady === true;
    } else if (cpuLoad !== undefined || freeMemRatio !== undefined) {
      standbyReady = true;
    } else if (existingPeer) {
      standbyReady = existingPeer.standbyReady === true;
    } else {
      standbyReady = false;
    }

    return { standbyReady, cpuLoad, freeMemRatio };
  }

  registerPeer(peerNodeId, publicKey, telemetry = {}) {
    if (typeof peerNodeId !== 'string' || !peerNodeId) {
      throw new TypeError('Invalid peerNodeId: must be a non-empty string');
    }
    if (typeof publicKey !== 'string' || !publicKey) {
      throw new TypeError('Invalid publicKey: must be a non-empty string');
    }

    const readiness = this._derivePeerReadiness(telemetry, null);
    const rawLatency = telemetry && telemetry.latencyMs !== undefined ? telemetry.latencyMs : 20;
    const latencyMs = (typeof rawLatency === 'number' && Number.isFinite(rawLatency))
      ? Math.max(0, rawLatency)
      : 9999;

    const rawCap = telemetry && telemetry.capacityScore !== undefined ? telemetry.capacityScore : 100;
    const capacityScore = (typeof rawCap === 'number' && Number.isFinite(rawCap) && rawCap >= 0)
      ? rawCap
      : 0;

    const maxConcurrentShards = (telemetry && Number.isSafeInteger(telemetry.maxConcurrentShards) && telemetry.maxConcurrentShards > 0)
      ? telemetry.maxConcurrentShards
      : this.defaultMaxConcurrentShards;

    const existingPeer = this.peerTable.get(peerNodeId);
    if (existingPeer && existingPeer.publicKey !== publicKey && !(telemetry && telemetry.allowKeyRotation === true)) {
      throw new Error(`Public key mismatch for peer ${peerNodeId}: key pinning violation`);
    }

    const activeShards = existingPeer && typeof existingPeer.activeShards === 'number' && Number.isFinite(existingPeer.activeShards)
      ? Math.max(0, existingPeer.activeShards)
      : 0;

    const peerInfo = {
      nodeId: peerNodeId,
      publicKey,
      standbyReady: readiness.standbyReady,
      latencyMs,
      capacityScore,
      cpuLoad: readiness.cpuLoad,
      freeMemRatio: readiness.freeMemRatio,
      freeMemBytes: (telemetry && typeof telemetry.freeMemBytes === 'number' && Number.isFinite(telemetry.freeMemBytes))
        ? Math.max(0, telemetry.freeMemBytes)
        : undefined,
      activeShards,
      maxConcurrentShards,
      lastSeen: this._now(),
      disconnected: false,
      disconnectedAt: null,
      bytesUploaded: existingPeer ? (existingPeer.bytesUploaded || 0) : 0,
      bytesDownloaded: existingPeer ? (existingPeer.bytesDownloaded || 0) : 0,
      verifiedShards: existingPeer ? (existingPeer.verifiedShards || 0) : 0,
      failedShards: existingPeer ? (existingPeer.failedShards || 0) : 0,
      unchoked: existingPeer && existingPeer.unchoked !== undefined ? existingPeer.unchoked : true
    };

    if (existingPeer && existingPeer.reputationScore !== undefined && (telemetry === null || telemetry.reputationScore === undefined)) {
      peerInfo.reputationScore = existingPeer.reputationScore;
      peerInfo.tier = existingPeer.tier;
    }

    this.peerTable.set(peerNodeId, peerInfo);

    if (telemetry && telemetry.reputationScore !== undefined) {
      this.updatePeerReputation(peerNodeId, telemetry.reputationScore);
    }

    if (peerInfo.standbyReady && this.autoFlush && this.taskQueue.length > 0) {
      this.flushQueue();
    }
  }

  updatePeerTelemetry(peerNodeId, telemetry = {}) {
    const peer = this.peerTable.get(peerNodeId);
    if (!peer) {
      throw new Error(`Unknown peer: ${peerNodeId}`);
    }
    if (!telemetry || typeof telemetry !== 'object') {
      peer.standbyReady = false;
      peer.lastSeen = this._now();
      return peer;
    }

    const readiness = this._derivePeerReadiness(telemetry, peer);
    peer.standbyReady = readiness.standbyReady;
    peer.cpuLoad = readiness.cpuLoad;
    peer.freeMemRatio = readiness.freeMemRatio;
    peer.disconnected = false;
    peer.disconnectedAt = null;

    if (telemetry.latencyMs !== undefined) {
      peer.latencyMs = (typeof telemetry.latencyMs === 'number' && Number.isFinite(telemetry.latencyMs))
        ? Math.max(0, telemetry.latencyMs)
        : 9999;
    }
    if (telemetry.capacityScore !== undefined && typeof telemetry.capacityScore === 'number' && Number.isFinite(telemetry.capacityScore) && telemetry.capacityScore >= 0) {
      peer.capacityScore = telemetry.capacityScore;
    }
    if (telemetry.freeMemBytes !== undefined && typeof telemetry.freeMemBytes === 'number' && Number.isFinite(telemetry.freeMemBytes)) {
      peer.freeMemBytes = Math.max(0, telemetry.freeMemBytes);
    }
    if (telemetry.maxConcurrentShards !== undefined && Number.isSafeInteger(telemetry.maxConcurrentShards) && telemetry.maxConcurrentShards > 0) {
      peer.maxConcurrentShards = telemetry.maxConcurrentShards;
    }
    peer.lastSeen = this._now();

    if (peer.standbyReady && this.autoFlush && this.taskQueue.length > 0) {
      this.flushQueue();
    }
    return peer;
  }

  /**
   * Updates peer reputation score [0.0 - 1.0] and auto-assigns tier level:
   * Tier 1: Data Center / High Performance (Score >= 0.85, low latency, high capacity)
   * Tier 2: Workstation / Desktop (Score >= 0.60)
   * Tier 3: Edge / IoT / Low-RAM (Score < 0.60)
   * @param {string} peerNodeId
   * @param {number|object} deltaOrScore Either raw score or { success: boolean, executionTimeMs?: number }
   * @returns {object} Updated peer
   */
  updatePeerReputation(peerNodeId, deltaOrScore) {
    const peer = this.peerTable.get(peerNodeId);
    if (!peer) {
      throw new Error(`Unknown peer: ${peerNodeId}`);
    }

    if (peer.reputationScore === undefined) {
      peer.reputationScore = 0.8; // Default baseline score
    }

    if (typeof deltaOrScore === 'number' && Number.isFinite(deltaOrScore)) {
      peer.reputationScore = Math.round(Math.max(0.0, Math.min(1.0, deltaOrScore)) * 100) / 100;
    } else if (deltaOrScore && typeof deltaOrScore === 'object') {
      if (deltaOrScore.success) {
        // Boost reputation on successful verified attestation
        peer.reputationScore = Math.round(Math.min(1.0, peer.reputationScore + 0.05) * 100) / 100;
      } else {
        // Slash reputation on tampered result or failed verification
        peer.reputationScore = Math.round(Math.max(0.0, peer.reputationScore - 0.25) * 100) / 100;
      }
    }

    // Dynamic Tier Classification
    const latency = Number.isFinite(peer.latencyMs) ? peer.latencyMs : 999;
    if (peer.reputationScore >= 0.85 && (peer.capacityScore || 0) >= 80 && latency < 100) {
      peer.tier = 'TIER_1'; // High performance
    } else if (peer.reputationScore >= 0.60) {
      peer.tier = 'TIER_2'; // Standard desktop / workstation
    } else {
      peer.tier = 'TIER_3'; // Low reliability / Edge
    }

    this.emit('peerReputationUpdated', {
      peerId: peerNodeId,
      reputationScore: peer.reputationScore,
      tier: peer.tier
    });

    return peer;
  }

  /**
   * Sets the callback invoked when a heartbeat ping should be transmitted to a peer.
   * @param {function(string, object): void} fn
   */
  setHeartbeatPingHandler(fn) {
    if (fn !== null && typeof fn !== 'function') {
      throw new TypeError('Heartbeat ping handler must be a function or null');
    }
    this._onHeartbeatPing = fn;
  }

  /**
   * Starts periodic 5-second heartbeat pinging and dead peer detection (15s default).
   * @param {number} [intervalMs]
   */
  startHeartbeatMonitor(intervalMs = this.heartbeatIntervalMs) {
    if (this._heartbeatTimer) return;
    this.heartbeatIntervalMs = intervalMs;
    this._heartbeatTimer = setInterval(() => {
      this.checkHeartbeats();
    }, this.heartbeatIntervalMs);
    if (typeof this._heartbeatTimer.unref === 'function') {
      this._heartbeatTimer.unref();
    }
  }

  /**
   * Stops the periodic heartbeat monitor.
   */
  stopHeartbeatMonitor() {
    if (this._heartbeatTimer) {
      clearInterval(this._heartbeatTimer);
      this._heartbeatTimer = null;
    }
  }

  /**
   * Stops event-loop delay monitor and heartbeat timer cleanly.
   */
  close() {
    this.stopHeartbeatMonitor();
    if (this._eldHistogram) {
      try { this._eldHistogram.disable(); } catch {}
      this._eldHistogram = null;
    }
  }

  /**
   * Records a heartbeat pong received from a peer, updating its lastSeen timestamp
   * and optionally refreshing telemetry.
   * @param {string} peerNodeId
   * @param {object} [telemetry]
   */
  recordHeartbeatPong(peerNodeId, telemetry = null) {
    const peer = this.peerTable.get(peerNodeId);
    if (!peer) return false;
    peer.lastSeen = this._now();
    peer.disconnected = false;
    peer.disconnectedAt = null;
    if (telemetry && typeof telemetry === 'object') {
      this.updatePeerTelemetry(peerNodeId, telemetry);
    }
    this.emit('peerHeartbeat', { peerId: peerNodeId, lastSeen: peer.lastSeen });
    return true;
  }

  /**
   * Inspects all registered peers, sends heartbeat pings for live peers,
   * detects dead peers (exceeding deadPeerTimeoutMs), marks them disconnected,
   * evicts stale dead peers past deadPeerEvictionMs, and re-dispatches in-flight shards.
   * @returns {{ deadPeers: Array<string>, pingedPeers: Array<string>, redispatched: Array<object>, evictedPeers: Array<string> }}
   */
  checkHeartbeats() {
    const now = this._now();
    const deadPeers = [];
    const pingedPeers = [];
    const redispatched = [];
    const evictedPeers = [];

    for (const [peerId, peer] of Array.from(this.peerTable.entries())) {
      if (peer.disconnected) {
        const downElapsed = now - (peer.disconnectedAt !== null && peer.disconnectedAt !== undefined ? peer.disconnectedAt : (peer.lastSeen || 0));
        if (downElapsed > this.deadPeerEvictionMs) {
          this.peerTable.delete(peerId);
          evictedPeers.push(peerId);
        }
        continue;
      }

      const elapsed = now - (peer.lastSeen || 0);
      if (elapsed > this.deadPeerTimeoutMs) {
        peer.disconnected = true;
        peer.disconnectedAt = now;
        deadPeers.push(peerId);
      } else {
        pingedPeers.push(peerId);
        if (this._onHeartbeatPing) {
          try {
            this._onHeartbeatPing(peerId, peer);
          } catch {
            // Heartbeat ping transmission failure handled cleanly
          }
        }
        this.emit('heartbeatPing', { peerId, peer });
      }
    }

    for (const deadPeerId of deadPeers) {
      this.emit('deadPeerDetected', { peerId: deadPeerId });
      const { rescheduled } = this.handlePeerDisconnect(deadPeerId);
      for (const s of rescheduled) {
        redispatched.push(s);
      }
    }

    return { deadPeers, pingedPeers, redispatched, evictedPeers };
  }

  /**
   * Unregisters or marks a peer disconnected and reschedules all its in-flight shards
   * to the front of the bounded queue (bounded by maxRetries).
   * @param {string} peerNodeId
   * @param {{ remove?: boolean }} [options]
   */
  handlePeerDisconnect(peerNodeId, options = {}) {
    const opts = options && typeof options === 'object' ? options : {};
    const peer = this.peerTable.get(peerNodeId);
    if (peer) {
      peer.standbyReady = false;
      peer.activeShards = 0;
      if (opts.remove) {
        this.peerTable.delete(peerNodeId);
      }
    }

    const affected = [];
    for (const [shardId, entry] of this.inFlightShards.entries()) {
      if (entry.peerId === peerNodeId) {
        affected.push(shardId);
      }
    }

    // Reschedule in reverse index order so unshifting preserves original priority order
    affected.reverse();
    const rescheduled = [];
    const failed = [];

    for (const shardId of affected) {
      const outcome = this.rescheduleShard(shardId);
      if (outcome.status === 'RESCHEDULED') {
        rescheduled.push(outcome.shard);
      } else {
        failed.push(outcome);
      }
    }

    if (this.autoFlush && this.taskQueue.length > 0) {
      this.flushQueue();
    }

    return { rescheduled, failed };
  }

  /**
   * Fail-closed peer selection and scoring.
   * Returns [] when no eligible standby peers exist or count <= 0.
   * @param {string} taskHash
   * @param {number} [count=1]
   * @param {{ excludedPeerIds?: Set<string>|string[], targetPeerId?: string }} [options]
   */
  selectOptimalNodes(taskHash, count = 1, options = {}) {
    if (typeof count !== 'number' || !Number.isFinite(count) || count <= 0) {
      return [];
    }

    const opts = options && typeof options === 'object' ? options : {};
    const excluded = opts.excludedPeerIds instanceof Set
      ? opts.excludedPeerIds
      : (Array.isArray(opts.excludedPeerIds) && opts.excludedPeerIds.length > 0 ? new Set(opts.excludedPeerIds) : null);
    const targetPeerId = typeof opts.targetPeerId === 'string' && opts.targetPeerId ? opts.targetPeerId : null;

    const hashSeed = typeof taskHash === 'string' ? taskHash : String(taskHash || '');
    const snapshot = Array.from(this.peerTable.values());

    const activeNodes = snapshot.filter((p) => {
      if (!p || p.standbyReady !== true || p.disconnected === true || p.unchoked === false) return false;
      if (excluded && excluded.has(p.nodeId)) return false;
      if (targetPeerId && p.nodeId !== targetPeerId) return false;
      if (p.cpuLoad !== undefined && (!Number.isFinite(p.cpuLoad) || p.cpuLoad < 0 || p.cpuLoad > this.maxCpuThreshold)) return false;
      if (p.freeMemRatio !== undefined && (!Number.isFinite(p.freeMemRatio) || p.freeMemRatio < this.minFreeMemRatio || p.freeMemRatio > 1)) return false;
      if (this.minFreeMemBytes > 0 && p.freeMemBytes !== undefined && (!Number.isFinite(p.freeMemBytes) || p.freeMemBytes < this.minFreeMemBytes)) return false;
      if ((p.activeShards || 0) >= (p.maxConcurrentShards || this.defaultMaxConcurrentShards)) return false;
      return true;
    });

    if (activeNodes.length === 0) {
      return [];
    }

    const tieHashCache = new Map();
    const getTieHash = (nodeId) => {
      let h = tieHashCache.get(nodeId);
      if (!h) {
        h = crypto.createHash('sha256').update(`${hashSeed}:${nodeId}`).digest('hex');
        tieHashCache.set(nodeId, h);
      }
      return h;
    };

    const titForTatScore = (p) => {
      const up = p.bytesUploaded || 0;
      const down = p.bytesDownloaded || 0;
      const verified = p.verifiedShards || 0;
      const failed = p.failedShards || 0;
      return down + verified * 1024 - failed * 4096 + Math.min(up, down);
    };

    activeNodes.sort((a, b) => {
      // Prioritize higher reputation score if available
      const repA = a.reputationScore !== undefined ? a.reputationScore : 0.8;
      const repB = b.reputationScore !== undefined ? b.reputationScore : 0.8;
      const diff = repB - repA;
      if (Math.round(Math.abs(diff) * 100) / 100 >= 0.1) {
        return diff > 0 ? 1 : -1; // Higher reputation preferred
      }
      if (a.latencyMs !== b.latencyMs) {
        return a.latencyMs - b.latencyMs;
      }
      if (a.capacityScore !== b.capacityScore) {
        return b.capacityScore - a.capacityScore;
      }
      const tftDiff = titForTatScore(b) - titForTatScore(a);
      if (tftDiff !== 0) {
        return tftDiff > 0 ? 1 : -1;
      }
      const ha = getTieHash(a.nodeId);
      const hb = getTieHash(b.nodeId);
      if (ha < hb) return -1;
      if (ha > hb) return 1;
      return a.nodeId < b.nodeId ? -1 : (a.nodeId > b.nodeId ? 1 : 0);
    });

    return activeNodes.slice(0, Math.floor(count));
  }

  /**
   * Scores placement of a DAG stage on a candidate peer using split-cost estimation
   * (RTT + transfer bytes vs compute capacity/reputation) and CheckpointManager locality.
   * Returns -Infinity when the peer is ineligible.
   * @param {object} stage
   * @param {object} peer
   * @returns {number}
   */
  scoreStagePlacement(stage, peer) {
    if (!stage || typeof stage !== 'object') {
      throw new TypeError('Invalid stage: must be a non-null object');
    }
    if (!peer || typeof peer !== 'object' || typeof peer.nodeId !== 'string' || !peer.nodeId) {
      throw new TypeError('Invalid peer: must be an object with non-empty nodeId');
    }

    if (peer.standbyReady === false || peer.disconnected === true || peer.unchoked === false) {
      return -Infinity;
    }
    if (peer.cpuLoad !== undefined && (!Number.isFinite(peer.cpuLoad) || peer.cpuLoad < 0 || peer.cpuLoad > this.maxCpuThreshold)) {
      return -Infinity;
    }
    if (peer.freeMemRatio !== undefined && (!Number.isFinite(peer.freeMemRatio) || peer.freeMemRatio < this.minFreeMemRatio || peer.freeMemRatio > 1)) {
      return -Infinity;
    }
    if ((peer.activeShards || 0) >= (peer.maxConcurrentShards || this.defaultMaxConcurrentShards)) {
      return -Infinity;
    }
    if ((stage.runtime === 'wasi' || stage.wasi === true) && peer.capabilities && peer.capabilities.wasi === false) {
      return -Infinity;
    }

    const repScore = typeof peer.reputationScore === 'number' && Number.isFinite(peer.reputationScore)
      ? peer.reputationScore
      : 0.8;
    const capScore = typeof peer.capacityScore === 'number' && Number.isFinite(peer.capacityScore)
      ? peer.capacityScore
      : 100;
    const latencyMs = typeof peer.latencyMs === 'number' && Number.isFinite(peer.latencyMs)
      ? Math.max(0, peer.latencyMs)
      : 20;

    let estimatedBytes = 0;
    if (typeof stage.estimatedBytes === 'number' && Number.isFinite(stage.estimatedBytes) && stage.estimatedBytes >= 0) {
      estimatedBytes = stage.estimatedBytes;
    } else if (stage.inputData !== undefined) {
      try {
        estimatedBytes = Buffer.byteLength(JSON.stringify(stage.inputData), 'utf8');
      } catch {
        estimatedBytes = 1024;
      }
    }

    let localityHits = 0;
    const checkpointKeys = [];
    if (typeof stage.checkpointId === 'string' && stage.checkpointId) checkpointKeys.push(stage.checkpointId);
    if (typeof stage.shardId === 'string' && stage.shardId) checkpointKeys.push(stage.shardId);
    if (Array.isArray(stage.checkpointIds)) {
      for (const id of stage.checkpointIds) {
        if (typeof id === 'string' && id) checkpointKeys.push(id);
      }
    }
    if (Array.isArray(stage.dependsOn)) {
      for (const dep of stage.dependsOn) {
        if (typeof dep === 'string' && dep) checkpointKeys.push(dep);
      }
    }

    const peerCached = peer.cachedCheckpoints instanceof Set
      ? peer.cachedCheckpoints
      : new Set(Array.isArray(peer.cachedCheckpoints) ? peer.cachedCheckpoints : []);

    for (const cpKey of checkpointKeys) {
      if (peerCached.has(cpKey)) {
        localityHits += 1;
      } else if (peer.nodeId === this.localNodeId && this.checkpoints && typeof this.checkpoints.getLatestCheckpoint === 'function') {
        if (this.checkpoints.getLatestCheckpoint(cpKey)) {
          localityHits += 1;
        }
      }
    }

    if (typeof stage.model === 'string' && stage.model && Array.isArray(peer.models) && peer.models.includes(stage.model)) {
      localityHits += 1;
    }

    const localityBonus = Math.min(150, localityHits * 50);
    const effectiveTransferBytes = localityHits > 0 ? Math.floor(estimatedBytes * 0.25) : estimatedBytes;
    const splitTransferCost = (latencyMs * 0.5) + (effectiveTransferBytes / 65536) * (1 + latencyMs / 100);
    const congestionPenalty = (peer.activeShards || 0) * 15;

    const score = (repScore * 100) + Math.min(100, capScore * 0.25) + localityBonus - splitTransferCost - congestionPenalty;
    return Number(score.toFixed(4));
  }

  _refillBucket(direction) {
    const bucket = this._bandwidthBuckets[direction];
    if (!bucket) {
      throw new TypeError(`Invalid bandwidth direction: ${direction}`);
    }
    if (!Number.isFinite(bucket.rate)) {
      return bucket;
    }
    const now = this._now();
    const elapsedSec = Math.max(0, (now - bucket.lastRefillAt) / 1000);
    if (elapsedSec > 0) {
      bucket.tokens = Math.min(bucket.capacity, bucket.tokens + elapsedSec * bucket.rate);
      bucket.lastRefillAt = now;
    }
    return bucket;
  }

  /**
   * Token-bucket bandwidth admission check & consumption for BitTorrent-style upload/download caps.
   * @param {'upload'|'download'} direction
   * @param {number} bytes
   * @returns {{ allowed: boolean, waitMs: number, remainingBytes: number }}
   */
  consumeBandwidth(direction, bytes) {
    if (typeof bytes !== 'number' || !Number.isFinite(bytes) || bytes < 0) {
      throw new RangeError('Invalid bytes: must be a non-negative finite number');
    }
    const bucket = this._refillBucket(direction);
    if (!Number.isFinite(bucket.rate)) {
      return { allowed: true, waitMs: 0, remainingBytes: Infinity };
    }
    if (bytes > bucket.capacity) {
      return {
        allowed: false,
        waitMs: Math.ceil(((bytes - bucket.tokens) / bucket.rate) * 1000),
        remainingBytes: Math.floor(bucket.tokens)
      };
    }
    if (bucket.tokens >= bytes) {
      bucket.tokens -= bytes;
      return { allowed: true, waitMs: 0, remainingBytes: Math.floor(bucket.tokens) };
    }
    const deficit = bytes - bucket.tokens;
    return {
      allowed: false,
      waitMs: Math.ceil((deficit / bucket.rate) * 1000),
      remainingBytes: Math.floor(bucket.tokens)
    };
  }

  canConsumeBandwidth(direction, bytes) {
    if (typeof bytes !== 'number' || !Number.isFinite(bytes) || bytes < 0) {
      throw new RangeError('Invalid bytes: must be a non-negative finite number');
    }
    const bucket = this._refillBucket(direction);
    if (!Number.isFinite(bucket.rate)) return true;
    return bucket.tokens >= bytes;
  }

  getBandwidthStats() {
    const up = this._refillBucket('upload');
    const down = this._refillBucket('download');
    return {
      upload: { rateBytesPerSec: up.rate, availableBytes: Number.isFinite(up.tokens) ? Math.floor(up.tokens) : Infinity },
      download: { rateBytesPerSec: down.rate, availableBytes: Number.isFinite(down.tokens) ? Math.floor(down.tokens) : Infinity }
    };
  }

  /**
   * Records peer transfer & verification metrics for tit-for-tat choking/unchoking.
   */
  recordPeerTransfer(peerNodeId, stats = {}) {
    const peer = this.peerTable.get(peerNodeId);
    if (!peer) {
      throw new Error(`Unknown peer: ${peerNodeId}`);
    }
    if (stats && typeof stats === 'object') {
      if (typeof stats.bytesUp === 'number' && Number.isFinite(stats.bytesUp) && stats.bytesUp > 0) {
        peer.bytesUploaded = (peer.bytesUploaded || 0) + stats.bytesUp;
      }
      if (typeof stats.bytesDown === 'number' && Number.isFinite(stats.bytesDown) && stats.bytesDown > 0) {
        peer.bytesDownloaded = (peer.bytesDownloaded || 0) + stats.bytesDown;
      }
      if (stats.verified === true) {
        peer.verifiedShards = (peer.verifiedShards || 0) + 1;
      }
      if (stats.failed === true) {
        peer.failedShards = (peer.failedShards || 0) + 1;
      }
    }
    return peer;
  }

  /**
   * BitTorrent-style tit-for-tat choking/unchoking round with optimistic unchoke rotation.
   * @param {number} [maxUnchoked=4]
   * @returns {{ round: number, unchoked: string[], choked: string[], optimisticPeerId: string|null }}
   */
  runChokingRound(maxUnchoked = 4) {
    if (!Number.isSafeInteger(maxUnchoked) || maxUnchoked < 1) {
      throw new RangeError('Invalid maxUnchoked: must be a positive safe integer');
    }
    this._chokeRound += 1;

    const candidates = Array.from(this.peerTable.values()).filter((p) => p && !p.disconnected);
    candidates.sort((a, b) => {
      const scoreA = (a.bytesDownloaded || 0) + (a.verifiedShards || 0) * 1024 - (a.failedShards || 0) * 4096 + (a.reputationScore || 0.8) * 100;
      const scoreB = (b.bytesDownloaded || 0) + (b.verifiedShards || 0) * 1024 - (b.failedShards || 0) * 4096 + (b.reputationScore || 0.8) * 100;
      if (scoreB !== scoreA) return scoreB - scoreA;
      return (a.latencyMs || 0) - (b.latencyMs || 0);
    });

    const regularSlots = candidates.length > maxUnchoked ? Math.max(0, maxUnchoked - 1) : maxUnchoked;
    const unchokedSet = new Set();
    for (let i = 0; i < Math.min(regularSlots, candidates.length); i++) {
      unchokedSet.add(candidates[i].nodeId);
    }

    const remaining = candidates.filter((p) => !unchokedSet.has(p.nodeId) && p.standbyReady);
    if (remaining.length > 0 && unchokedSet.size < maxUnchoked) {
      if (!this._optimisticPeerId || !remaining.some((p) => p.nodeId === this._optimisticPeerId) || this._chokeRound % 3 === 1) {
        const idx = (this._chokeRound - 1) % remaining.length;
        this._optimisticPeerId = remaining[idx].nodeId;
      }
      unchokedSet.add(this._optimisticPeerId);
    }

    const unchoked = [];
    const choked = [];
    for (const p of candidates) {
      if (unchokedSet.has(p.nodeId)) {
        p.unchoked = true;
        unchoked.push(p.nodeId);
      } else {
        p.unchoked = false;
        choked.push(p.nodeId);
      }
    }

    const result = {
      round: this._chokeRound,
      unchoked,
      choked,
      optimisticPeerId: this._optimisticPeerId
    };
    this.emit('chokingRoundCompleted', result);
    return result;
  }

  /**
   * BitTorrent BEP 3 rarest-first shard selector.
   * @param {Array<object>} shards
   * @param {Map<string, number|Set<string>>|object} availabilityMap
   * @returns {object|null}
   */
  selectRarestShard(shards, availabilityMap) {
    if (!Array.isArray(shards) || shards.length === 0) {
      return null;
    }
    const getCount = (shardId) => {
      if (!availabilityMap) return 1;
      const raw = availabilityMap instanceof Map ? availabilityMap.get(shardId) : availabilityMap[shardId];
      if (raw instanceof Set) return raw.size;
      if (Array.isArray(raw)) return raw.length;
      if (typeof raw === 'number' && Number.isFinite(raw)) return raw;
      return Infinity;
    };

    const available = [];
    const unavailable = [];
    for (const shard of shards) {
      if (!shard || typeof shard !== 'object') continue;
      const cnt = getCount(shard.shardId);
      if (cnt > 0 && Number.isFinite(cnt)) {
        available.push({ shard, cnt });
      } else {
        unavailable.push({ shard, cnt });
      }
    }

    const pool = available.length > 0 ? available : unavailable;
    if (pool.length === 0) return null;

    pool.sort((a, b) => {
      if (a.cnt !== b.cnt) return a.cnt - b.cnt;
      const idxA = typeof a.shard.index === 'number' ? a.shard.index : Number.MAX_SAFE_INTEGER;
      const idxB = typeof b.shard.index === 'number' ? b.shard.index : Number.MAX_SAFE_INTEGER;
      if (idxA !== idxB) return idxA - idxB;
      return String(a.shard.shardId || '').localeCompare(String(b.shard.shardId || ''));
    });

    return pool[0].shard;
  }

  /**
   * Tracks a speculative redundant replica for endgame cancellation.
   */
  registerSpeculativeReplica(shardId, peerId) {
    if (typeof shardId !== 'string' || !shardId || typeof peerId !== 'string' || !peerId) {
      throw new TypeError('Invalid shardId or peerId');
    }
    let set = this._endgameReplicas.get(shardId);
    if (!set) {
      set = new Set();
      this._endgameReplicas.set(shardId, set);
    }
    set.add(peerId);
  }

  /**
   * Speculative endgame cancellation: cancels redundant replicas once winningPeerId completes shardId.
   * @param {string} shardId
   * @param {string} winningPeerId
   * @param {function(string, string): void} [cancelCallback]
   * @returns {{ shardId: string, winningPeerId: string, cancelledPeers: string[] }}
   */
  triggerEndgame(shardId, winningPeerId, cancelCallback = null) {
    const replicas = this._endgameReplicas.get(shardId);
    const cancelledPeers = [];
    if (replicas) {
      for (const peerId of replicas) {
        if (peerId === winningPeerId) continue;
        cancelledPeers.push(peerId);
        const peer = this.peerTable.get(peerId);
        if (peer && peer.activeShards > 0) {
          peer.activeShards -= 1;
        }
        if (typeof cancelCallback === 'function') {
          try {
            cancelCallback(peerId, shardId);
          } catch {
            // Best-effort cancellation callback
          }
        }
      }
      this._endgameReplicas.delete(shardId);
    }
    const summary = { shardId, winningPeerId, cancelledPeers };
    this.emit('endgameCancelled', summary);
    return summary;
  }

  /**
   * Enqueues a shard into the bounded FIFO queue (or head if priority=true).
   * Throws QueueFullError fail-closed if queue capacity is reached.
   * @param {object} shard
   * @param {{ priority?: boolean }} [options]
   */
  enqueueTask(shard, options = {}) {
    const opts = options && typeof options === 'object' ? options : {};
    if (!shard || typeof shard !== 'object' || typeof shard.shardId !== 'string' || !shard.shardId) {
      throw new TypeError('Invalid shard: must be an object with non-empty shardId');
    }

    if (this.inFlightShards.has(shard.shardId) || this.taskQueue.some((t) => t.shardId === shard.shardId)) {
      throw new Error(`Duplicate shardId already in flight: ${shard.shardId}`);
    }

    this.pruneExpiredQueue();

    if (this.taskQueue.length >= this.maxQueueSize) {
      throw new QueueFullError(`Task queue capacity (${this.maxQueueSize}) exceeded: fail-closed rejection`);
    }

    const queuedItem = {
      ...shard,
      enqueuedAt: shard.enqueuedAt !== undefined ? shard.enqueuedAt : this._now()
    };

    if (opts.priority) {
      this.taskQueue.unshift(queuedItem);
    } else {
      this.taskQueue.push(queuedItem);
    }

    this.emit('shardQueued', queuedItem);
    return queuedItem;
  }

  /**
   * Removes and returns a queued shard by its shardId without failing the task.
   * Returns null if not found in queue.
   * @param {string} shardId
   * @returns {object|null}
   */
  removeQueuedShard(shardId) {
    if (typeof shardId !== 'string' || !shardId) return null;
    const idx = this.taskQueue.findIndex((t) => t.shardId === shardId);
    if (idx === -1) return null;
    const [removed] = this.taskQueue.splice(idx, 1);
    return removed;
  }

  /**
   * Dequeues the next non-expired shard from the FIFO queue, or null if empty.
   * @returns {object | null}
   */
  dequeueTask() {
    this.pruneExpiredQueue();
    if (this.taskQueue.length === 0) {
      return null;
    }
    return this.taskQueue.shift();
  }

  /**
   * Purges expired queued tasks exceeding maxQueueTimeMs without silent loss.
   * @returns {Array<object>}
   */
  pruneExpiredQueue() {
    if (!Number.isFinite(this.maxQueueTimeMs) || this.maxQueueTimeMs <= 0) {
      return [];
    }

    const now = this._now();
    const expired = [];
    const remaining = [];

    for (const shard of this.taskQueue) {
      const age = now - (shard.enqueuedAt !== undefined ? shard.enqueuedAt : now);
      if (age > this.maxQueueTimeMs) {
        const record = { shard, reason: 'QUEUE_TTL_EXPIRED', expiredAt: now, ageMs: age };
        expired.push(record);
        this.expiredTasks.push(record);
        this.emit('shardExpired', record);
      } else {
        remaining.push(shard);
      }
    }

    if (expired.length > 0) {
      this.taskQueue = remaining;
    }
    return expired;
  }

  /**
   * Reschedules an in-flight shard back to the head of the task queue,
   * or fails closed permanently if maxRetries is exceeded.
   * @param {string} shardId
   */
  rescheduleShard(shardId, options = {}) {
    const opts = options && typeof options === 'object' ? options : {};
    const entry = this.inFlightShards.get(shardId);
    if (!entry) {
      return { status: 'NOT_FOUND', shardId };
    }

    this.inFlightShards.delete(shardId);
    const peer = this.peerTable.get(entry.peerId);
    if (peer && peer.activeShards > 0) {
      peer.activeShards -= 1;
    }

    const effectiveAttempts = opts.preserveAttempts ? Math.max(0, entry.attempts - 1) : entry.attempts;
    if (effectiveAttempts >= this.maxRetries) {
      const failure = {
        shard: entry.shard,
        reason: 'MAX_RETRIES_EXCEEDED',
        attempts: entry.attempts,
        failedAt: this._now()
      };
      this.failedTasks.push(failure);
      this.emit('shardFailed', failure);
      return { status: 'FAILED', ...failure };
    }

    // Check if there is an existing checkpoint to resume from
    let resumeCheckpoint = null;
    if (this.checkpoints) {
      try {
        resumeCheckpoint = this.checkpoints.restoreCheckpoint(shardId);
      } catch (err) {
        this.emit('checkpointCorruptedOnReschedule', { shardId, error: err.message });
      }
    }

    const updatedShard = {
      ...entry.shard,
      attempts: effectiveAttempts,
      enqueuedAt: this._now(),
      resumeCheckpoint: resumeCheckpoint || entry.shard.resumeCheckpoint || null
    };
    delete updatedShard.dispatchId;

    this.pruneExpiredQueue();

    if (this.taskQueue.length >= this.maxQueueSize) {
      const failure = {
        shard: updatedShard,
        reason: 'QUEUE_FULL_ON_RESCHEDULE',
        attempts: entry.attempts,
        failedAt: this._now()
      };
      this.failedTasks.push(failure);
      this.emit('shardFailed', failure);
      return { status: 'FAILED', ...failure };
    }

    this.taskQueue = this.taskQueue.filter((t) => t.shardId !== updatedShard.shardId);
    this.taskQueue.unshift(updatedShard);
    this.emit('shardRescheduled', updatedShard);
    return { status: 'RESCHEDULED', shard: updatedShard };
  }

  /**
   * Routes a shard to the best available standby peer, or safely queues it fail-closed
   * when no compute nodes are available or all nodes are busy/load-shedding.
   * @param {object} shard
   * @param {{ failClosed?: boolean, onDispatch?: function }} [options]
   */
  dispatchShard(shard, options = {}) {
    const opts = options && typeof options === 'object' ? options : {};
    if (!shard || typeof shard !== 'object' || typeof shard.shardId !== 'string' || !shard.shardId) {
      throw new TypeError('Invalid shard: must be an object with non-empty shardId');
    }
    if (opts.onDispatch !== undefined && opts.onDispatch !== null && typeof opts.onDispatch !== 'function') {
      throw new TypeError('Dispatch callback must be a function');
    }

    this.pruneExpiredQueue();
    const candidates = this.selectOptimalNodes(shard.shardId, 1, {
      excludedPeerIds: opts.excludedPeerIds || shard.excludedPeerIds,
      targetPeerId: opts.targetPeerId || shard.preferredPeerId
    });

    if (candidates.length === 0) {
      const reason = this.peerTable.size === 0 ? 'FAIL_CLOSED_NO_NODES' : 'ALL_PEERS_BUSY_OR_SHEDDING';
      if (opts.failClosed) {
        return { status: 'REJECTED', reason, shard };
      }
      const queued = this.enqueueTask(shard);
      return { status: 'QUEUED', reason, queueLength: this.taskQueue.length, shard: queued };
    }

    if (this.inFlightShards.has(shard.shardId)) {
      throw new Error(`Duplicate shardId already in flight: ${shard.shardId}`);
    }

    return this._assignShardToPeer(shard, candidates[0], opts.onDispatch);
  }

  routeShard(shard, options = {}) {
    return this.dispatchShard(shard, options);
  }

  _assignShardToPeer(shard, peer, dispatchCallback, assignState = null) {
    if (!shard || typeof shard !== 'object' || typeof shard.shardId !== 'string' || !shard.shardId) {
      throw new TypeError('Invalid shard: must be an object with non-empty shardId');
    }
    if (!peer || typeof peer !== 'object' || typeof peer.nodeId !== 'string' || !peer.nodeId) {
      throw new TypeError('Invalid peer: must be a peer object with non-empty nodeId');
    }
    if (dispatchCallback !== undefined && dispatchCallback !== null && typeof dispatchCallback !== 'function') {
      throw new TypeError('Dispatch callback must be a function');
    }

    if (this.inFlightShards.has(shard.shardId) || this.taskQueue.some((t) => t.shardId === shard.shardId)) {
      throw new Error(`Duplicate shardId already in flight: ${shard.shardId}`);
    }

    const attempts = (shard.attempts || 0) + 1;
    const dispatchId = crypto.randomBytes(16).toString('hex');
    const assignedShard = { ...shard, attempts, dispatchId };
    const assignedAt = this._now();

    const hadPrevEntry = this.inFlightShards.has(assignedShard.shardId);
    const prevEntry = hadPrevEntry ? this.inFlightShards.get(assignedShard.shardId) : null;
    const entry = {
      shard: assignedShard,
      peerId: peer.nodeId,
      assignedAt,
      attempts,
      dispatchId
    };

    peer.activeShards = (peer.activeShards || 0) + 1;
    this.inFlightShards.set(assignedShard.shardId, entry);

    try {
      const handler = typeof dispatchCallback === 'function' ? dispatchCallback : this.onDispatch;
      if (handler) {
        handler(assignedShard, peer);
      }

      this.emit('shardDispatched', { shard: assignedShard, peer });
    } catch (err) {
      if (this.inFlightShards.get(assignedShard.shardId) === entry) {
        if (hadPrevEntry) {
          this.inFlightShards.set(assignedShard.shardId, prevEntry);
        } else {
          this.inFlightShards.delete(assignedShard.shardId);
        }
        if (typeof peer.activeShards === 'number' && peer.activeShards > 0) {
          peer.activeShards -= 1;
        } else {
          peer.activeShards = 0;
        }
      } else if (assignState && typeof assignState === 'object') {
        assignState.settledExternally = true;
      }
      throw err;
    }

    return { status: 'DISPATCHED', peer, shard: assignedShard };
  }

  /**
   * Marks an in-flight shard completed, freeing peer capacity and flushing queued shards.
   * If expectedDispatchId is provided, rejects stale attempts fail-closed.
   * @param {string} shardId
   * @param {string} [expectedDispatchId]
   */
  completeShard(shardId, expectedDispatchId) {
    const entry = this.inFlightShards.get(shardId);
    if (!entry) {
      return false;
    }
    if (expectedDispatchId && entry.dispatchId && entry.dispatchId !== expectedDispatchId) {
      return false; // Stale dispatch completion ignored
    }
    this.inFlightShards.delete(shardId);
    const peer = this.peerTable.get(entry.peerId);
    if (peer && peer.activeShards > 0) {
      peer.activeShards -= 1;
    }
    if (this.autoFlush && this.taskQueue.length > 0) {
      this.flushQueue();
    }
    return true;
  }

  /**
   * Dispatches as many queued shards as currently available peer capacity allows.
   * @param {function} [dispatchCallback]
   * @returns {Array<{ shard: object, peer: object }>}
   */
  flushQueue(dispatchCallback) {
    if (dispatchCallback !== undefined && dispatchCallback !== null && typeof dispatchCallback !== 'function') {
      throw new TypeError('Dispatch callback must be a function');
    }
    this.pruneExpiredQueue();
    const dispatched = [];

    while (this.taskQueue.length > 0) {
      const nextShard = this.taskQueue[0];
      const candidates = this.selectOptimalNodes(nextShard.shardId, 1, {
        excludedPeerIds: nextShard.excludedPeerIds,
        targetPeerId: nextShard.preferredPeerId
      });
      if (candidates.length === 0) {
        break;
      }
      this.taskQueue.shift();
      const assignState = { settledExternally: false };
      try {
        const assignment = this._assignShardToPeer(nextShard, candidates[0], dispatchCallback, assignState);
        dispatched.push({ shard: assignment.shard, peer: assignment.peer });
      } catch (err) {
        if (!assignState.settledExternally) {
          this.taskQueue.unshift(nextShard);
        }
        if (dispatched.length > 0) {
          try {
            this.emit('queueFlushed', dispatched);
          } catch {
            // Preserve original dispatch error
          }
        }
        throw err;
      }
    }

    if (dispatched.length > 0) {
      this.emit('queueFlushed', dispatched);
    }
    return dispatched;
  }

  createTaskPartitions(taskCode, datasetArray, chunkSize = 2) {
    if (typeof taskCode !== 'string' || !taskCode) {
      throw new TypeError('Invalid taskCode: must be a non-empty string');
    }
    if (!Array.isArray(datasetArray)) {
      throw new TypeError('Invalid datasetArray: must be an Array');
    }
    if (typeof chunkSize !== 'number' || !Number.isSafeInteger(chunkSize) || chunkSize <= 0) {
      throw new RangeError('Invalid chunkSize: must be a positive safe integer');
    }

    const partitions = [];
    for (let i = 0; i < datasetArray.length; i += chunkSize) {
      const chunk = datasetArray.slice(i, i + chunkSize);
      const serializedChunk = JSON.stringify(chunk, (_k, v) => (typeof v === 'bigint' ? v.toString() : v));
      const partitionId = crypto
        .createHash('sha256')
        .update(`${taskCode}:${serializedChunk}:${i}`)
        .digest('hex')
        .slice(0, 40);

      partitions.push({
        shardId: partitionId,
        index: Math.floor(i / chunkSize),
        taskCode,
        inputData: chunk
      });
    }
    return partitions;
  }

  /**
   * Deterministically reassembles worker shard outputs in index order,
   * rejecting missing or duplicate partition indices fail-closed.
   * @param {Array<{ shardId?: string, index: number, output: any }>} results
   * @param {number} [expectedCount]
   * @returns {any[]}
   */
  aggregateResults(results, expectedCount) {
    if (!Array.isArray(results)) {
      throw new TypeError('Invalid results: must be an Array');
    }
    if (expectedCount !== undefined) {
      if (typeof expectedCount !== 'number' || !Number.isSafeInteger(expectedCount) || expectedCount < 0) {
        throw new RangeError('Invalid expectedCount: must be a non-negative safe integer');
      }
    }
    if (results.length === 0) {
      if (expectedCount !== undefined && expectedCount > 0) {
        throw new Error('Incomplete shard aggregation: missing shard index 0');
      }
      return [];
    }

    const seenIndices = new Set();
    let maxIndex = -1;

    for (const item of results) {
      if (!item || typeof item !== 'object' || !Number.isSafeInteger(item.index) || item.index < 0) {
        throw new TypeError('Invalid shard result: each item must have a non-negative integer index');
      }
      if (expectedCount !== undefined && item.index >= expectedCount) {
        throw new RangeError(`Shard index out of range: ${item.index} >= expectedCount (${expectedCount})`);
      }
      if (seenIndices.has(item.index)) {
        throw new Error(`Duplicate shard index: ${item.index}`);
      }
      seenIndices.add(item.index);
      if (item.index > maxIndex) {
        maxIndex = item.index;
      }
    }

    const targetCount = expectedCount !== undefined ? expectedCount : (maxIndex + 1);
    for (let i = 0; i < targetCount; i++) {
      if (!seenIndices.has(i)) {
        throw new Error(`Incomplete shard aggregation: missing shard index ${i}`);
      }
    }

    const sorted = results.slice().sort((a, b) => a.index - b.index);
    const allArrays = sorted.every((r) => Array.isArray(r.output));

    if (allArrays) {
      const aggregated = [];
      for (const r of sorted) {
        for (const el of r.output) {
          aggregated.push(el);
        }
      }
      return aggregated;
    }

    return sorted.map((r) => r.output);
  }

  /**
   * Evaluates Byzantine majority consensus across redundant shard outputs.
   * If a majority agreement exists (e.g., 2-of-3 or 2-of-2), returns the consensus output
   * and lists consensus/dissenting peer nodes.
   * Throws Error fail-closed if no majority consensus is achieved.
   * @param {Array<{ output: any, peerId?: string, workerId?: string }>} executions
   * @returns {{ consensusOutput: any, agreementRatio: number, consensusPeers: string[], dissentingPeers: string[] }}
   */
  evaluateConsensus(executions, options = {}) {
    if (!Array.isArray(executions) || executions.length === 0) {
      throw new TypeError('Invalid executions: expected non-empty Array');
    }
    const opts = options && typeof options === 'object' ? options : {};
    const requireRegistered = opts.requireRegisteredPeers !== undefined
      ? Boolean(opts.requireRegisteredPeers)
      : this.requireRegisteredPeers;

    // Deduplicate executions by peerId / workerId: reject missing/'unknown' peerIds fail-closed
    const peerSeen = new Set();
    const uniqueExecutions = [];
    for (const exec of executions) {
      if (!exec || typeof exec !== 'object') {
        throw new TypeError('Invalid execution entry: expected object');
      }
      const rawPid = exec.peerId !== undefined ? exec.peerId : exec.workerId;
      if (typeof rawPid !== 'string' || !rawPid.trim() || rawPid === 'unknown') {
        throw new Error('Consensus failed: missing or invalid peerId in execution');
      }
      if (requireRegistered && !this.peerTable.has(rawPid)) {
        throw new Error(`Consensus failed: unregistered peer "${rawPid}"`);
      }
      if (peerSeen.has(rawPid)) {
        continue; // ignore duplicate submissions from the same peer
      }
      peerSeen.add(rawPid);
      uniqueExecutions.push(exec);
    }

    const effectiveExecutions = uniqueExecutions;

    // Map each output to deterministic canonical serialization hash using key-sorted canonical JSON
    const hashes = effectiveExecutions.map((exec, idx) => {
      let canonicalStr;
      try {
        const canon = canonicalize(exec.output);
        canonicalStr = canonicalJson(canon);
      } catch {
        try {
          canonicalStr = canonicalJson(exec.output);
        } catch {
          canonicalStr = `__unserializable_output_${idx}_${crypto.randomBytes(8).toString('hex')}`;
        }
      }
      if (canonicalStr === undefined) {
        canonicalStr = '__undefined__';
      }
      const hash = crypto.createHash('sha256').update(String(canonicalStr)).digest('hex');
      const pid = exec.peerId !== undefined ? exec.peerId : exec.workerId;
      return {
        hash,
        exec,
        peerId: pid
      };
    });

    const frequency = new Map();
    for (const h of hashes) {
      const count = (frequency.get(h.hash) || 0) + 1;
      frequency.set(h.hash, count);
    }

    let winningHash = null;
    let maxCount = 0;
    for (const [hash, count] of frequency.entries()) {
      if (count > maxCount) {
        maxCount = count;
        winningHash = hash;
      }
    }

    const minimumVotes = opts.minimumVotes ?? 1;
    if (!Number.isSafeInteger(minimumVotes) || minimumVotes < 1) throw new RangeError('minimumVotes must be a positive integer');
    const majorityNeeded = Math.max(Math.floor(effectiveExecutions.length / 2) + 1, minimumVotes);
    if (maxCount < majorityNeeded) {
      throw new Error(`Consensus failed: largest agreement (${maxCount}/${effectiveExecutions.length}) did not meet majority (${majorityNeeded})`);
    }

    const consensusPeers = [];
    const dissentingPeers = [];
    let winningRawOutput;
    let hasWinningOutput = false;

    for (const h of hashes) {
      if (h.hash === winningHash) {
        consensusPeers.push(h.peerId);
        if (!hasWinningOutput) {
          hasWinningOutput = true;
          winningRawOutput = h.exec.output;
        }
      } else {
        dissentingPeers.push(h.peerId);
      }
    }

    let consensusOutput = winningRawOutput;
    try {
      consensusOutput = canonicalize(winningRawOutput);
    } catch {
      consensusOutput = winningRawOutput;
    }

    // Update reputation of participating peers
    for (const peerId of consensusPeers) {
      if (this.peerTable.has(peerId)) {
        this.updatePeerReputation(peerId, { success: true });
      }
    }
    for (const peerId of dissentingPeers) {
      if (this.peerTable.has(peerId)) {
        this.updatePeerReputation(peerId, { success: false });
      }
    }

    return {
      consensusOutput,
      agreementRatio: maxCount / effectiveExecutions.length,
      consensusPeers,
      dissentingPeers
    };
  }
}

module.exports = { GridRouter, QueueFullError };
