'use strict';

const crypto = require('node:crypto');
const EventEmitter = require('node:events');

const CODEC_MAGIC = Buffer.from('OSCP1\0', 'ascii');
const DEFAULT_MAX_CODEC_NODES = 100_000;
const DEFAULT_MAX_CODEC_BYTES = 64 * 1024 * 1024;
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const TYPED_ARRAY_CONSTRUCTORS = {
  Buffer: null,
  Int8Array,
  Uint8Array,
  Uint8ClampedArray,
  Int16Array,
  Uint16Array,
  Int32Array,
  Uint32Array,
  Float32Array,
  Float64Array,
  BigInt64Array,
  BigUint64Array,
  DataView
};

/**
 * Constant-time string equality comparison using crypto.timingSafeEqual.
 * Prevents timing side-channel attacks on cryptographic digests.
 * @param {string} a
 * @param {string} b
 * @returns {boolean}
 */
function constantTimeCompare(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function clonePlainSafe(value, seen = new WeakMap()) {
  if (value === null || typeof value !== 'object') {
    return value;
  }
  if (seen.has(value)) {
    return seen.get(value);
  }
  if (Buffer.isBuffer(value)) {
    return Buffer.from(value);
  }
  if (value instanceof Date) {
    return new Date(value.getTime());
  }
  if (value instanceof RegExp) {
    return new RegExp(value.source, value.flags);
  }
  if (Array.isArray(value)) {
    const arr = [];
    seen.set(value, arr);
    for (let i = 0; i < value.length; i++) {
      arr.push(clonePlainSafe(value[i], seen));
    }
    return arr;
  }
  const out = {};
  seen.set(value, out);
  for (const key of Object.keys(value)) {
    if (FORBIDDEN_KEYS.has(key)) continue;
    Object.defineProperty(out, key, {
      value: clonePlainSafe(value[key], seen),
      enumerable: true,
      writable: true,
      configurable: true
    });
  }
  return out;
}

function parseEncryptionKey(rawKey) {
  if (rawKey === undefined || rawKey === null) return null;
  if (Buffer.isBuffer(rawKey)) {
    if (rawKey.length !== 32) {
      throw new RangeError('Invalid encryptionKey: Buffer must be exactly 32 bytes (AES-256-GCM)');
    }
    return Buffer.from(rawKey);
  }
  if (typeof rawKey === 'string' && /^[0-9a-fA-F]{64}$/.test(rawKey)) {
    return Buffer.from(rawKey, 'hex');
  }
  throw new TypeError('Invalid encryptionKey: must be a 32-byte Buffer or 64-character hex string');
}

/**
 * Encodes an arbitrary JS value graph (primitives, BigInt, Date, RegExp, Map, Set,
 * ArrayBuffer, TypedArrays, Arrays, plain Objects, and circular references) into
 * the safe OSCP1 binary-prefixed JSON graph format without node:v8.
 */
function encodeStructuredState(state, maxNodes = DEFAULT_MAX_CODEC_NODES) {
  const nodes = [];
  const objToId = new Map();

  function encodeVal(val) {
    if (val === undefined) return ['U'];
    if (val === null || typeof val === 'boolean' || typeof val === 'string') {
      return ['P', val];
    }
    if (typeof val === 'number') {
      if (Number.isNaN(val)) return ['NUM', 'NaN'];
      if (val === Infinity) return ['NUM', 'Inf'];
      if (val === -Infinity) return ['NUM', '-Inf'];
      if (Object.is(val, -0)) return ['NUM', '-0'];
      return ['P', val];
    }
    if (typeof val === 'bigint') {
      return ['BI', val.toString()];
    }
    if (typeof val !== 'object') {
      throw new TypeError(`State cannot be serialized: unsupported type ${typeof val}`);
    }

    if (objToId.has(val)) {
      return ['REF', objToId.get(val)];
    }

    if (nodes.length >= maxNodes) {
      throw new RangeError(`Checkpoint state exceeds maximum node count (${maxNodes})`);
    }

    const id = nodes.length;
    objToId.set(val, id);
    nodes.push(null); // reserve slot for circular references

    if (Buffer.isBuffer(val)) {
      nodes[id] = ['TA', 'Buffer', val.toString('base64')];
    } else if (val instanceof ArrayBuffer) {
      nodes[id] = ['AB', Buffer.from(val).toString('base64')];
    } else if (ArrayBuffer.isView(val)) {
      const ctorName = val.constructor ? val.constructor.name : 'Uint8Array';
      if (!Object.prototype.hasOwnProperty.call(TYPED_ARRAY_CONSTRUCTORS, ctorName)) {
        throw new TypeError(`Unsupported TypedArray view: ${ctorName}`);
      }
      const bytes = Buffer.from(val.buffer, val.byteOffset, val.byteLength);
      nodes[id] = ['TA', ctorName, bytes.toString('base64')];
    } else if (val instanceof Date) {
      nodes[id] = ['D', Number.isNaN(val.getTime()) ? null : val.getTime()];
    } else if (val instanceof RegExp) {
      nodes[id] = ['R', val.source, val.flags];
    } else if (val instanceof Map) {
      const entries = [];
      for (const [k, v] of val.entries()) {
        entries.push([encodeVal(k), encodeVal(v)]);
      }
      nodes[id] = ['M', entries];
    } else if (val instanceof Set) {
      const items = [];
      for (const item of val.values()) {
        items.push(encodeVal(item));
      }
      nodes[id] = ['S', items];
    } else if (Array.isArray(val)) {
      const items = new Array(val.length);
      for (let i = 0; i < val.length; i++) {
        items[i] = encodeVal(val[i]);
      }
      nodes[id] = ['A', items];
    } else {
      const props = [];
      for (const key of Object.keys(val)) {
        if (FORBIDDEN_KEYS.has(key)) continue;
        const propVal = val[key];
        if (typeof propVal === 'function' || typeof propVal === 'symbol') continue;
        props.push([key, encodeVal(propVal)]);
      }
      nodes[id] = ['O', props];
    }

    return ['REF', id];
  }

  const root = encodeVal(state);
  const body = Buffer.from(JSON.stringify({ v: 1, root, nodes }), 'utf8');
  return Buffer.concat([CODEC_MAGIC, body]);
}

function decodeStructuredState(buffer, maxNodes = DEFAULT_MAX_CODEC_NODES, maxBytes = DEFAULT_MAX_CODEC_BYTES) {
  if (buffer.length > maxBytes) {
    throw new RangeError(`Checkpoint payload exceeds maximum allowed size (${maxBytes} bytes)`);
  }
  const jsonStr = buffer.subarray(CODEC_MAGIC.length).toString('utf8');
  const envelope = JSON.parse(jsonStr, (k, v) => (FORBIDDEN_KEYS.has(k) ? undefined : v));
  if (!envelope || typeof envelope !== 'object' || envelope.v !== 1 || !Array.isArray(envelope.nodes)) {
    throw new Error('Malformed OSCP1 checkpoint payload');
  }
  const nodes = envelope.nodes;
  if (nodes.length > maxNodes) {
    throw new RangeError(`Checkpoint state exceeds maximum node count (${maxNodes})`);
  }

  // Pass 1: allocate container shells so circular references resolve cleanly
  const instances = new Array(nodes.length);
  for (let i = 0; i < nodes.length; i++) {
    const desc = nodes[i];
    if (!Array.isArray(desc) || typeof desc[0] !== 'string') {
      throw new Error(`Malformed node descriptor at index ${i}`);
    }
    const tag = desc[0];
    if (tag === 'O') {
      instances[i] = {};
    } else if (tag === 'A') {
      instances[i] = [];
    } else if (tag === 'M') {
      instances[i] = new Map();
    } else if (tag === 'S') {
      instances[i] = new Set();
    } else if (tag === 'D') {
      instances[i] = desc[1] === null ? new Date(NaN) : new Date(desc[1]);
    } else if (tag === 'R') {
      instances[i] = new RegExp(String(desc[1]), String(desc[2] || ''));
    } else if (tag === 'AB') {
      const raw = Buffer.from(String(desc[1] || ''), 'base64');
      const ab = new ArrayBuffer(raw.length);
      new Uint8Array(ab).set(raw);
      instances[i] = ab;
    } else if (tag === 'TA') {
      const ctorName = desc[1];
      if (!Object.prototype.hasOwnProperty.call(TYPED_ARRAY_CONSTRUCTORS, ctorName)) {
        throw new Error(`Unsupported TypedArray type: ${ctorName}`);
      }
      const raw = Buffer.from(String(desc[2] || ''), 'base64');
      if (ctorName === 'Buffer') {
        instances[i] = raw;
      } else if (ctorName === 'DataView') {
        const ab = new ArrayBuffer(raw.length);
        new Uint8Array(ab).set(raw);
        instances[i] = new DataView(ab);
      } else {
        const Ctor = TYPED_ARRAY_CONSTRUCTORS[ctorName];
        const ab = new ArrayBuffer(raw.length);
        new Uint8Array(ab).set(raw);
        instances[i] = new Ctor(ab);
      }
    } else {
      throw new Error(`Unknown OSCP1 node tag: ${tag}`);
    }
  }

  function resolveRef(token) {
    if (!Array.isArray(token) || typeof token[0] !== 'string') {
      throw new Error('Malformed OSCP1 value token');
    }
    switch (token[0]) {
      case 'U': return undefined;
      case 'P': return token[1];
      case 'BI': return BigInt(token[1]);
      case 'NUM':
        if (token[1] === 'NaN') return NaN;
        if (token[1] === 'Inf') return Infinity;
        if (token[1] === '-Inf') return -Infinity;
        if (token[1] === '-0') return -0;
        throw new Error(`Invalid NUM token: ${token[1]}`);
      case 'REF': {
        const idx = token[1];
        if (!Number.isSafeInteger(idx) || idx < 0 || idx >= instances.length) {
          throw new Error(`Invalid OSCP1 node reference: ${idx}`);
        }
        return instances[idx];
      }
      default:
        throw new Error(`Unknown OSCP1 value token tag: ${token[0]}`);
    }
  }

  // Pass 2: populate container references
  for (let i = 0; i < nodes.length; i++) {
    const desc = nodes[i];
    const tag = desc[0];
    const target = instances[i];
    if (tag === 'O') {
      const props = Array.isArray(desc[1]) ? desc[1] : [];
      for (const pair of props) {
        if (!Array.isArray(pair) || pair.length !== 2) continue;
        const k = String(pair[0]);
        if (FORBIDDEN_KEYS.has(k)) continue;
        Object.defineProperty(target, k, {
          value: resolveRef(pair[1]),
          enumerable: true,
          writable: true,
          configurable: true
        });
      }
    } else if (tag === 'A') {
      const items = Array.isArray(desc[1]) ? desc[1] : [];
      for (let j = 0; j < items.length; j++) {
        target.push(resolveRef(items[j]));
      }
    } else if (tag === 'M') {
      const entries = Array.isArray(desc[1]) ? desc[1] : [];
      for (const pair of entries) {
        if (!Array.isArray(pair) || pair.length !== 2) continue;
        target.set(resolveRef(pair[0]), resolveRef(pair[1]));
      }
    } else if (tag === 'S') {
      const items = Array.isArray(desc[1]) ? desc[1] : [];
      for (const item of items) {
        target.add(resolveRef(item));
      }
    }
  }

  return resolveRef(envelope.root);
}

/**
 * CheckpointManager
 *
 * Provides periodic checkpointing, safe structured state serialization (without node:v8),
 * optional AES-256-GCM encryption, (shardId, seq, stepIndex, timestamp)-bound integrity
 * validation, bounded shard eviction, and deterministic state resumption.
 */
class CheckpointManager extends EventEmitter {
  constructor(options = {}) {
    super();
    this.options = options;
    const maxCp = Number(options.maxCheckpointsPerShard);
    this.maxCheckpointsPerShard = Number.isSafeInteger(maxCp) && maxCp > 0 ? maxCp : 5;
    this.defaultIntervalMs = Number(options.defaultIntervalMs) > 0 ? Number(options.defaultIntervalMs) : 10000;
    this.digestAlgorithm = options.digestAlgorithm || 'sha256';
    const maxShards = Number(options.maxShards);
    this.maxShards = Number.isSafeInteger(maxShards) && maxShards > 0 ? maxShards : 1000;
    this.strictJson = Boolean(options.strictJson);
    this.encryptionKey = parseEncryptionKey(options.encryptionKey);
    this.maxCodecNodes = Number.isSafeInteger(options.maxCodecNodes) && options.maxCodecNodes > 0
      ? options.maxCodecNodes
      : DEFAULT_MAX_CODEC_NODES;
    this.maxCodecBytes = Number.isSafeInteger(options.maxCodecBytes) && options.maxCodecBytes > 0
      ? options.maxCodecBytes
      : DEFAULT_MAX_CODEC_BYTES;

    // shardId -> Array<CheckpointEntry>
    this.checkpoints = new Map();
    // shardId -> NodeJS.Timeout
    this.activeIntervals = new Map();
    // shardId -> number (monotonically increasing high-water sequence counter)
    this._seqByShard = new Map();
  }

  /**
   * Serializes a state value into a Buffer using the safe OSCP1 structured codec (no node:v8).
   * Handles plain objects, arrays, maps, sets, TypedArrays, Date, RegExp, BigInt, and circular refs.
   * @param {*} state
   * @returns {Buffer}
   */
  serializeState(state) {
    return encodeStructuredState(state, this.maxCodecNodes);
  }

  /**
   * Deserializes a state buffer safely without calling v8.deserialize().
   * Rejects raw V8 magic bytes (0xFF) fail-closed and hardens JSON fallback against
   * prototype pollution and blind BigInt coercion when strictJson is enabled.
   * @param {Buffer} buffer
   * @param {object} [options]
   * @returns {*}
   */
  deserializeState(buffer, options = {}) {
    if (!Buffer.isBuffer(buffer)) {
      throw new TypeError('Invalid state buffer: expected Buffer');
    }

    if (buffer.length > 0 && buffer[0] === 0xff) {
      throw new Error('Unsafe V8 serialized payload rejected: v8.deserialize() is disabled');
    }

    if (
      buffer.length >= CODEC_MAGIC.length &&
      buffer.subarray(0, CODEC_MAGIC.length).equals(CODEC_MAGIC)
    ) {
      return decodeStructuredState(buffer, this.maxCodecNodes, this.maxCodecBytes);
    }

    // Hardened JSON fallback
    if (buffer.length > this.maxCodecBytes) {
      throw new RangeError(`Checkpoint payload exceeds maximum allowed size (${this.maxCodecBytes} bytes)`);
    }

    const strictJson = options && options.strictJson !== undefined ? Boolean(options.strictJson) : this.strictJson;
    const str = buffer.toString('utf8');
    return JSON.parse(str, (k, v) => {
      if (FORBIDDEN_KEYS.has(k)) {
        return undefined;
      }
      if (!strictJson && typeof v === 'string' && /^-?\d+n$/.test(v)) {
        return BigInt(v.slice(0, -1));
      }
      return v;
    });
  }

  /**
   * Computes cryptographic digest bound to (shardId, seq, stepIndex, timestamp, stateBuffer).
   */
  computeChecksum(stateBuffer, seq, stepIndex, shardId = '', timestamp = 0) {
    const hash = crypto.createHash(this.digestAlgorithm);
    const idStr = String(shardId);
    hash.update(Buffer.from(`${idStr.length}:${idStr}:${seq}:${stepIndex}:${timestamp}:`, 'utf8'));
    hash.update(stateBuffer);
    return hash.digest('hex');
  }

  _encryptCheckpointBuffer(plainBuffer, shardId, seq, stepIndex, timestamp) {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', this.encryptionKey, iv, { authTagLength: 16 });
    const aad = Buffer.from(`open-side:v1:checkpoint:${shardId.length}:${shardId}:${seq}:${stepIndex}:${timestamp}`, 'utf8');
    cipher.setAAD(aad);
    const ciphertext = Buffer.concat([cipher.update(plainBuffer), cipher.final()]);
    const authTag = cipher.getAuthTag();
    return {
      iv,
      authTag,
      ciphertext
    };
  }

  _decryptCheckpointEntry(entry) {
    const decipher = crypto.createDecipheriv('aes-256-gcm', this.encryptionKey, entry.iv, { authTagLength: 16 });
    decipher.setAuthTag(entry.authTag);
    const aad = Buffer.from(
      `open-side:v1:checkpoint:${entry.shardId.length}:${entry.shardId}:${entry.seq}:${entry.stepIndex}:${entry.timestamp}`,
      'utf8'
    );
    decipher.setAAD(aad);
    return Buffer.concat([decipher.update(entry.stateBuffer), decipher.final()]);
  }

  _cloneEntry(entry) {
    if (!entry) return null;
    return {
      ...entry,
      stateBuffer: Buffer.from(entry.stateBuffer),
      ...(entry.iv ? { iv: Buffer.from(entry.iv) } : {}),
      ...(entry.authTag ? { authTag: Buffer.from(entry.authTag) } : {}),
      meta: clonePlainSafe(entry.meta || {})
    };
  }

  /**
   * Saves a checkpoint for a specific shard.
   * Enforces maxShards cap (evicting inactive shards first, or stopping/evicting oldest active shard).
   * @param {string} shardId
   * @param {*} state
   * @param {object} [meta]
   * @returns {object}
   */
  saveCheckpoint(shardId, state, meta = {}) {
    if (!shardId || typeof shardId !== 'string') {
      throw new TypeError('Invalid shardId: must be a non-empty string');
    }

    const safeMeta = (meta && typeof meta === 'object') ? clonePlainSafe(meta) : {};
    const plainBuffer = this.serializeState(state);

    let shardHistory = this.checkpoints.get(shardId);
    if (shardHistory) {
      // Refresh LRU order
      this.checkpoints.delete(shardId);
      this.checkpoints.set(shardId, shardHistory);
    } else {
      while (this.checkpoints.size >= this.maxShards) {
        let evictedId = null;
        for (const candidateId of this.checkpoints.keys()) {
          if (!this.activeIntervals.has(candidateId)) {
            evictedId = candidateId;
            break;
          }
        }
        if (evictedId === null) {
          evictedId = this.checkpoints.keys().next().value;
          if (evictedId !== undefined) {
            this.stopPeriodicCheckpoint(evictedId);
          }
        }
        if (evictedId === undefined || evictedId === null) break;
        this.checkpoints.delete(evictedId);
        this._seqByShard.delete(evictedId);
        this.emit('shardEvicted', { shardId: evictedId });
      }
      shardHistory = [];
      this.checkpoints.set(shardId, shardHistory);
    }

    const nextSeq = (this._seqByShard.get(shardId) || 0) + 1;
    this._seqByShard.set(shardId, nextSeq);
    const seq = nextSeq;
    const stepIndex = (typeof safeMeta.stepIndex === 'number' && Number.isFinite(safeMeta.stepIndex))
      ? safeMeta.stepIndex
      : seq;
    const timestamp = Date.now();

    let storedBuffer = plainBuffer;
    let encryptedFields = null;
    if (this.encryptionKey) {
      const enc = this._encryptCheckpointBuffer(plainBuffer, shardId, seq, stepIndex, timestamp);
      storedBuffer = enc.ciphertext;
      encryptedFields = { encrypted: true, iv: enc.iv, authTag: enc.authTag };
    }

    const checksum = this.computeChecksum(storedBuffer, seq, stepIndex, shardId, timestamp);

    const entry = {
      shardId,
      seq,
      stepIndex,
      timestamp,
      stateBuffer: storedBuffer,
      checksum,
      sizeBytes: plainBuffer.length,
      meta: safeMeta,
      ...(encryptedFields || {})
    };

    shardHistory.push(entry);

    while (shardHistory.length > this.maxCheckpointsPerShard) {
      shardHistory.shift();
    }

    const summary = {
      shardId,
      seq,
      stepIndex,
      checksum,
      timestamp,
      sizeBytes: entry.sizeBytes,
      encrypted: Boolean(this.encryptionKey)
    };
    this.emit('checkpointSaved', summary);
    return summary;
  }

  /**
   * Returns stored checkpoints for a given shard (clones entries when `options.clone` is true).
   * @param {string} shardId
   * @param {object} [options]
   * @returns {Array<object>}
   */
  getCheckpoints(shardId, options = {}) {
    const list = this.checkpoints.get(shardId);
    if (!list) return [];
    if (options && options.clone === true) {
      return list.map((e) => this._cloneEntry(e));
    }
    return list;
  }

  /**
   * Retrieves a cloned copy of the latest checkpoint for a shard.
   * @param {string} shardId
   * @returns {object|null}
   */
  getLatestCheckpoint(shardId) {
    const shardHistory = this.checkpoints.get(shardId);
    if (!shardHistory || shardHistory.length === 0) {
      return null;
    }
    return this._cloneEntry(shardHistory[shardHistory.length - 1]);
  }

  /**
   * Retrieves and verifies a checkpoint, returning the restored state.
   * @param {string} shardId
   * @param {number} [targetSeq]
   * @returns {{ state: *, stepIndex: number, seq: number, timestamp: number, meta: object }|null}
   */
  restoreCheckpoint(shardId, targetSeq = null) {
    const shardHistory = this.checkpoints.get(shardId);
    if (!shardHistory || shardHistory.length === 0) {
      return null;
    }

    let entry = null;
    if (targetSeq !== null && targetSeq !== undefined) {
      const parsedSeq = typeof targetSeq === 'number' ? targetSeq : Number(targetSeq);
      entry = shardHistory.find((e) => e.seq === parsedSeq);
    } else {
      entry = shardHistory[shardHistory.length - 1];
    }

    if (!entry) return null;

    // Verify integrity bound to (shardId, seq, stepIndex, timestamp, stateBuffer)
    const expectedChecksum = this.computeChecksum(
      entry.stateBuffer,
      entry.seq,
      entry.stepIndex,
      shardId,
      entry.timestamp
    );
    if (!constantTimeCompare(entry.checksum, expectedChecksum)) {
      const err = new Error(`Checkpoint integrity violation for shard ${shardId}: checksum mismatch`);
      this.emit('corruptedCheckpoint', { shardId, seq: entry.seq, error: err.message });
      throw err;
    }

    let plainBuffer = entry.stateBuffer;
    if (entry.encrypted) {
      if (!this.encryptionKey) {
        const keyErr = new Error(`Checkpoint integrity violation for shard ${shardId}: missing encryptionKey`);
        this.emit('corruptedCheckpoint', { shardId, seq: entry.seq, error: keyErr.message });
        throw keyErr;
      }
      try {
        plainBuffer = this._decryptCheckpointEntry(entry);
      } catch (err) {
        const decErr = new Error(`Checkpoint integrity violation for shard ${shardId}: decryption failed - ${err.message}`);
        this.emit('corruptedCheckpoint', { shardId, seq: entry.seq, error: decErr.message });
        throw decErr;
      }
    }

    let state;
    try {
      state = this.deserializeState(plainBuffer);
    } catch (err) {
      const corruptErr = new Error(`Checkpoint integrity violation for shard ${shardId}: deserialization failed - ${err.message}`);
      this.emit('corruptedCheckpoint', { shardId, seq: entry.seq, error: corruptErr.message });
      throw corruptErr;
    }

    this.emit('checkpointRestored', {
      shardId,
      seq: entry.seq,
      stepIndex: entry.stepIndex,
      timestamp: entry.timestamp
    });

    return {
      state,
      seq: entry.seq,
      stepIndex: entry.stepIndex,
      timestamp: entry.timestamp,
      meta: clonePlainSafe(entry.meta || {})
    };
  }

  /**
   * Starts periodic checkpointing for an active running task.
   * Ensures async Promise stateProviderFn holds the concurrency guard until settled.
   * @param {string} shardId
   * @param {function(): *} stateProviderFn
   * @param {number} [intervalMs]
   */
  startPeriodicCheckpoint(shardId, stateProviderFn, intervalMs = null) {
    if (!shardId || typeof shardId !== 'string') {
      throw new TypeError('Invalid shardId: must be a non-empty string');
    }
    if (typeof stateProviderFn !== 'function') {
      throw new TypeError('Invalid stateProviderFn: must be a function');
    }

    this.stopPeriodicCheckpoint(shardId);

    const parsedMs = Number(intervalMs);
    const ms = Number.isFinite(parsedMs) && parsedMs > 0 ? parsedMs : this.defaultIntervalMs;
    let isRunning = false;

    const timer = setInterval(() => {
      if (isRunning || !this.activeIntervals.has(shardId)) return;
      isRunning = true;
      let isAsync = false;
      try {
        const rawState = stateProviderFn();
        if (rawState && typeof rawState.then === 'function') {
          isAsync = true;
          Promise.resolve(rawState)
            .then((state) => {
              if (this.activeIntervals.has(shardId) && state !== undefined) {
                this.saveCheckpoint(shardId, state, { periodic: true });
              }
            })
            .catch((err) => {
              this.emit('checkpointError', { shardId, error: err && err.message ? err.message : String(err) });
            })
            .finally(() => {
              isRunning = false;
            });
          return;
        }

        if (rawState !== undefined && this.activeIntervals.has(shardId)) {
          this.saveCheckpoint(shardId, rawState, { periodic: true });
        }
      } catch (err) {
        this.emit('checkpointError', { shardId, error: err && err.message ? err.message : String(err) });
      } finally {
        if (!isAsync) {
          isRunning = false;
        }
      }
    }, ms);

    if (timer.unref) timer.unref();
    this.activeIntervals.set(shardId, timer);
  }

  stopPeriodicCheckpoint(shardId) {
    const timer = this.activeIntervals.get(shardId);
    if (timer) {
      clearInterval(timer);
      this.activeIntervals.delete(shardId);
    }
  }

  clearShard(shardId) {
    this.stopPeriodicCheckpoint(shardId);
    this.checkpoints.delete(shardId);
    this._seqByShard.delete(shardId);
  }

  clearAll() {
    for (const shardId of this.activeIntervals.keys()) {
      this.stopPeriodicCheckpoint(shardId);
    }
    this.checkpoints.clear();
    this._seqByShard.clear();
  }
}

module.exports = { CheckpointManager };
