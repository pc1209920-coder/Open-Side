const crypto = require('node:crypto');
const EventEmitter = require('node:events');
const { canonicalJson, safeJsonStringify } = require('./crypto');

const MICRO_SCALE = 1_000_000;
const MICRO_SCALE_BIGINT = 1_000_000n;
const MAX_SAFE_CREDITS_BIGINT = BigInt(Number.MAX_SAFE_INTEGER);
const MAX_SAFE_CREDITS_MICRO = MAX_SAFE_CREDITS_BIGINT * MICRO_SCALE_BIGINT;
const GENESIS_HASH = '0'.repeat(64);
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

const DEFAULT_BASE_RATE_PER_MS = 0.1;
const DEFAULT_BYTE_WEIGHT = 0.05;
const DEFAULT_MIN_COST = 1;
const DEFAULT_MAX_EXECUTION_MS = 1500;
const DEFAULT_MAX_INPUT_SIZE = 10_000_000;
const DEFAULT_MAX_COMPLEXITY_FACTOR = 100;
const DEFAULT_MAX_REPLAY_ENTRIES = 100_000;
const DEFAULT_MAX_NONCES_PER_WORKER = 10_000;
const DEFAULT_MAX_TRACKED_WORKERS = 10_000;

class DoubleSpendAttemptError extends Error {
  constructor(message) {
    super(message);
    this.name = 'DoubleSpendAttemptError';
    this.code = 'ERR_DOUBLE_SPEND';
  }
}

class InsufficientCreditBalanceError extends Error {
  constructor(message) {
    super(message);
    this.name = 'InsufficientCreditBalanceError';
    this.code = 'ERR_INSUFFICIENT_BALANCE';
  }
}

class UnknownAccountError extends Error {
  constructor(message) {
    super(message);
    this.name = 'UnknownAccountError';
    this.code = 'ERR_UNKNOWN_ACCOUNT';
  }
}

class CreditOverflowError extends RangeError {
  constructor(message) {
    super(message);
    this.name = 'CreditOverflowError';
    this.code = 'ERR_CREDIT_OVERFLOW';
  }
}

/**
 * Converts a non-negative finite number of credits into integer BigInt micro-credits
 * (scale = 1e6) via exact decimal expansion without `amount - whole` IEEE-754 precision loss.
 * @param {number} amount
 * @param {string} [label='amount']
 * @returns {bigint}
 */
function toMicroCredits(amount, label = 'amount') {
  if (typeof amount !== 'number' || Number.isNaN(amount)) {
    if (Number.isNaN(amount)) {
      throw new RangeError(`Invalid ${label}: must be a non-negative finite number (got NaN)`);
    }
    throw new TypeError(`Invalid ${label}: must be a finite number`);
  }
  if (!Number.isFinite(amount) || amount < 0) {
    throw new RangeError(`Invalid ${label}: must be a non-negative finite number`);
  }
  if (amount === 0) {
    return 0n;
  }
  if (amount > Number.MAX_SAFE_INTEGER) {
    throw new CreditOverflowError(`Invalid ${label}: exceeds Number.MAX_SAFE_INTEGER`);
  }

  const rawStr = amount.toString();
  let mantissa;
  let exponent = 0;
  const eIdx = rawStr.search(/[eE]/);
  if (eIdx !== -1) {
    mantissa = rawStr.slice(0, eIdx);
    exponent = parseInt(rawStr.slice(eIdx + 1), 10);
  } else {
    mantissa = rawStr;
  }

  const dotIdx = mantissa.indexOf('.');
  const intDigits = dotIdx === -1 ? mantissa : mantissa.slice(0, dotIdx);
  const fracDigits = dotIdx === -1 ? '' : mantissa.slice(dotIdx + 1);
  const allDigits = (intDigits + fracDigits).replace(/^0+/, '') || '0';
  const decimalPos = intDigits.length + exponent; // number of digits before decimal point

  let wholeStr;
  let fracStr;
  if (decimalPos <= 0) {
    wholeStr = '0';
    fracStr = '0'.repeat(-decimalPos) + (dotIdx === -1 ? mantissa : intDigits + fracDigits);
  } else {
    const rawCombined = dotIdx === -1 ? mantissa : intDigits + fracDigits;
    if (decimalPos >= rawCombined.length) {
      wholeStr = rawCombined + '0'.repeat(decimalPos - rawCombined.length);
      fracStr = '';
    } else {
      wholeStr = rawCombined.slice(0, decimalPos);
      fracStr = rawCombined.slice(decimalPos);
    }
  }

  // Handle leading zeros if exponent shifted
  if (allDigits === '0') {
    return 0n;
  }

  const paddedFrac = (fracStr + '0000000').slice(0, 7);
  const microPart = BigInt(paddedFrac.slice(0, 6));
  const roundUp = paddedFrac[6] >= '5' ? 1n : 0n;
  const totalMicro = BigInt(wholeStr || '0') * MICRO_SCALE_BIGINT + microPart + roundUp;

  if (totalMicro > MAX_SAFE_CREDITS_MICRO) {
    throw new CreditOverflowError(`Invalid ${label}: exceeds Number.MAX_SAFE_INTEGER`);
  }
  return totalMicro;
}

/**
 * Converts integer BigInt micro-credits back to an exact decimal Number without double-rounding.
 * @param {bigint} micro
 * @returns {number}
 */
function fromMicroCredits(micro) {
  if (typeof micro !== 'bigint' || micro < 0n) {
    throw new RangeError('Invalid micro-credit value: must be a non-negative BigInt');
  }
  const whole = micro / MICRO_SCALE_BIGINT;
  const rem = micro % MICRO_SCALE_BIGINT;
  if (rem === 0n) {
    return Number(whole);
  }
  const fracStr = rem.toString().padStart(6, '0');
  return Number(`${whole.toString()}.${fracStr}`);
}

/**
 * Canonical SHA-256 hash helper for audit chaining.
 * @param {unknown} value
 * @returns {string}
 */
function sha256Hex(value) {
  return crypto.createHash('sha256').update(String(value)).digest('hex');
}

/**
 * Encodes composite key parts without delimiter-collision ambiguity.
 * @param {...unknown} parts
 * @returns {string}
 */
function encodeCompositeKey(...parts) {
  return JSON.stringify(parts);
}

/**
 * Clones own enumerable properties while stripping `__proto__` without invoking
 * Object.prototype.__proto__ setters.
 * @param {object} obj
 * @returns {object}
 */
function clonePlainObjectSafe(obj) {
  const cloned = {};
  for (const key of Object.keys(obj)) {
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
      continue;
    }
    Object.defineProperty(cloned, key, {
      value: obj[key],
      enumerable: true,
      writable: true,
      configurable: true
    });
  }
  return cloned;
}

function addBoundedSetEntry(set, key, maxEntries) {
  if (set.has(key)) {
    set.delete(key);
  } else {
    while (set.size >= maxEntries) {
      const oldest = set.values().next().value;
      if (oldest === undefined) break;
      set.delete(oldest);
    }
  }
  set.add(key);
}

const AUDIT_BODY_KEYS = [
  'index',
  'timestamp',
  'type',
  'requesterId',
  'workerId',
  'shardId',
  'cost',
  'requesterBalance',
  'workerBalance',
  'attestationHash',
  'attestationNonce',
  'prevHash'
];
const TRANSFER_AUDIT_BODY_KEYS = [
  'index',
  'timestamp',
  'type',
  'fromId',
  'toId',
  'referenceId',
  'amount',
  'fromBalance',
  'toBalance',
  'metaHash',
  'nonce',
  'prevHash'
];
const AUDIT_BODY_KEYS_BY_TYPE = Object.freeze({
  SETTLEMENT: AUDIT_BODY_KEYS,
  TRANSFER: TRANSFER_AUDIT_BODY_KEYS,
  RELAY_SETTLEMENT: TRANSFER_AUDIT_BODY_KEYS
});
const AUDIT_ENTRY_KEY_SET = new Set([...AUDIT_BODY_KEYS, 'hash']);
const TRANSFER_AUDIT_ENTRY_KEY_SET = new Set([...TRANSFER_AUDIT_BODY_KEYS, 'hash']);

/**
 * Computes the canonical SHA-256 digest of an audit entry regardless of property insertion order.
 * @param {object} entry
 * @returns {string}
 */
function computeAuditEntryHash(entry) {
  const bodyKeys = (entry && AUDIT_BODY_KEYS_BY_TYPE[entry.type]) || AUDIT_BODY_KEYS;
  const canonicalPayload = {};
  for (const key of bodyKeys) {
    if (key === 'attestationNonce') {
      canonicalPayload[key] = entry.attestationNonce !== undefined ? entry.attestationNonce : null;
    } else if (key === 'nonce') {
      canonicalPayload[key] = entry.nonce !== undefined ? entry.nonce : null;
    } else {
      canonicalPayload[key] = entry[key];
    }
  }
  return sha256Hex(JSON.stringify(canonicalPayload));
}

/**
 * Parses a persisted non-negative integer BigInt string safely and enforces bounds.
 * @param {string|number|bigint} raw
 * @param {string} label
 * @returns {bigint}
 */
function parsePersistedMicro(raw, label) {
  if (typeof raw === 'bigint') {
    if (raw < 0n) {
      throw new RangeError(`Invalid persisted ${label}: must be a non-negative BigInt`);
    }
    if (raw > MAX_SAFE_CREDITS_MICRO) {
      throw new CreditOverflowError(`Invalid persisted ${label}: exceeds MAX_SAFE_CREDITS_MICRO`);
    }
    return raw;
  }
  if (typeof raw === 'number') {
    if (!Number.isFinite(raw) || raw < 0) {
      throw new RangeError(`Invalid persisted ${label}: must be a non-negative finite number`);
    }
    return toMicroCredits(raw, label);
  }
  if (typeof raw !== 'string' || !/^\d+$/.test(raw)) {
    throw new RangeError(`Invalid persisted ${label}: must be a non-negative integer string`);
  }
  const value = BigInt(raw);
  if (value > MAX_SAFE_CREDITS_MICRO) {
    throw new CreditOverflowError(`Invalid persisted ${label}: exceeds MAX_SAFE_CREDITS_MICRO`);
  }
  return value;
}

function isPublicKeyLikeHmacSecret(secret, workerPublicKey = null) {
  if (secret === undefined || secret === null) return true;
  if (Buffer.isBuffer(secret)) {
    if (secret.length === 0) return true;
    if (secret.length === 65 && secret[0] === 0x04) return true;
    if (typeof workerPublicKey === 'string' && /^[0-9a-fA-F]+$/.test(workerPublicKey)) {
      if (secret.equals(Buffer.from(workerPublicKey, 'hex'))) return true;
    } else if (Buffer.isBuffer(workerPublicKey) && secret.equals(workerPublicKey)) {
      return true;
    }
    return false;
  }
  if (typeof secret === 'string') {
    if (secret.trim().length === 0) return true;
    if (/^04[0-9a-fA-F]{128}$/.test(secret)) return true;
    if (secret.startsWith('-----BEGIN PUBLIC KEY')) return true;
    if (/^302a300506032b65(6e|70)032100[0-9a-fA-F]{64}$/i.test(secret)) return true;
    if (typeof workerPublicKey === 'string' && secret.toLowerCase() === workerPublicKey.toLowerCase()) return true;
    return false;
  }
  return true;
}

function parseEd25519KeyObject(keyInput) {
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
    return parseEd25519KeyObject(Buffer.from(keyInput, 'hex'));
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

function buildExportedStateBody(snapshot) {
  return {
    baseRatePerMs: snapshot.baseRatePerMs,
    byteWeight: snapshot.byteWeight,
    minCost: snapshot.minCost,
    maxExecutionMs: snapshot.maxExecutionMs,
    maxInputSize: snapshot.maxInputSize,
    maxComplexityFactor: snapshot.maxComplexityFactor,
    allowSelfSettle: snapshot.allowSelfSettle,
    privacyMode: snapshot.privacyMode,
    accounts: snapshot.accounts,
    escrows: snapshot.escrows,
    settledAttestations: snapshot.settledAttestations,
    settledShardProofs: snapshot.settledShardProofs,
    usedNonces: snapshot.usedNonces,
    auditLog: snapshot.auditLog
  };
}

/**
 * Verifies a Proof-of-Compute signature (Ed25519 asymmetric metric-bound attestation OR
 * explicit-secret HMAC-SHA256).
 * - Ed25519 (64B / 128-hex): ALWAYS requires full metric binding (shardId, resultHash,
 *   workerId, requesterId, executionTimeMs, inputSize, complexityFactor) — NO metric-less fallback.
 * - HMAC-SHA256 (32B / 64-hex): ALWAYS requires an explicit symmetric secret (never publicKey).
 * @param {string} shardId
 * @param {unknown} resultData
 * @param {string|Buffer} signature
 * @param {string|Buffer|crypto.KeyObject} secret
 * @param {object|null} [extraParams]
 * @returns {boolean}
 */
function verifyHmacProof(shardId, resultData, signature, secret, extraParams = null) {
  if (typeof shardId !== 'string' || shardId.length === 0) {
    return false;
  }
  if (resultData === undefined) {
    return false;
  }

  // 1. Ed25519 signature path (64-byte / 128-char hex)
  let isEd25519 = false;
  if (typeof signature === 'string' && signature.length === 128 && /^[0-9a-fA-F]{128}$/.test(signature)) {
    isEd25519 = true;
  } else if (Buffer.isBuffer(signature) && signature.length === 64) {
    isEd25519 = true;
  }

  if (isEd25519) {
    if (!secret || !extraParams || typeof extraParams !== 'object' || !extraParams.executionMetrics) {
      return false;
    }
    try {
      const resultHash = crypto.createHash('sha256').update(canonicalJson(resultData)).digest('hex');
      const sigBuf = Buffer.isBuffer(signature) ? signature : Buffer.from(signature, 'hex');
      const pubKeyObj = parseEd25519KeyObject(secret);

      const metrics = extraParams.executionMetrics;
      const fullPayload = {
        shardId,
        resultHash,
        workerId: extraParams.workerId,
        requesterId: extraParams.requesterId,
        executionTimeMs: metrics.executionTimeMs,
        inputSize: metrics.inputSize,
        complexityFactor: metrics.complexityFactor !== undefined ? metrics.complexityFactor : 1
      };
      if (!fullPayload.workerId || !fullPayload.requesterId) {
        return false;
      }
      const fullCanonicalBytes = Buffer.from(canonicalJson(fullPayload), 'utf8');
      if (crypto.verify(null, fullCanonicalBytes, pubKeyObj, sigBuf)) {
        return true;
      }
      // Also accept explicit undefined-complexity payload when caller omitted complexityFactor when signing
      if (metrics.complexityFactor === undefined) {
        const omitComplexityPayload = {
          shardId,
          resultHash,
          workerId: extraParams.workerId,
          requesterId: extraParams.requesterId,
          executionTimeMs: metrics.executionTimeMs,
          inputSize: metrics.inputSize
        };
        const altBytes = Buffer.from(canonicalJson(omitComplexityPayload), 'utf8');
        if (crypto.verify(null, altBytes, pubKeyObj, sigBuf)) {
          return true;
        }
      }
      return false;
    } catch {
      return false;
    }
  }

  // 2. HMAC-SHA256 path (32-byte / 64-char hex) — reject missing, empty, or public-key secrets
  const workerPublicKey = extraParams && extraParams.workerPublicKey ? extraParams.workerPublicKey : null;
  if (isPublicKeyLikeHmacSecret(secret, workerPublicKey)) {
    return false;
  }

  let sigBuf;
  if (Buffer.isBuffer(signature)) {
    if (signature.length !== 32) {
      return false;
    }
    sigBuf = signature;
  } else if (typeof signature === 'string' && signature.length === 64 && /^[0-9a-fA-F]{64}$/.test(signature)) {
    sigBuf = Buffer.from(signature, 'hex');
  } else {
    return false;
  }

  let serializedResult;
  try {
    serializedResult = safeJsonStringify(resultData);
  } catch {
    return false;
  }
  if (typeof serializedResult !== 'string') {
    return false;
  }

  try {
    const key = Buffer.isBuffer(secret) ? secret : String(secret);

    // First check full metric-bound HMAC (open-side:v1:poc-hmac)
    if (extraParams && typeof extraParams === 'object' && extraParams.executionMetrics) {
      const metrics = extraParams.executionMetrics;
      const resultHash = crypto.createHash('sha256').update(serializedResult).digest('hex');
      const fullPayload = {
        domain: 'open-side:v1:poc-hmac',
        shardId,
        resultHash,
        workerId: extraParams.workerId,
        requesterId: extraParams.requesterId,
        executionTimeMs: metrics.executionTimeMs,
        inputSize: metrics.inputSize,
        complexityFactor: metrics.complexityFactor !== undefined ? metrics.complexityFactor : 1
      };
      const expectedBoundBuf = crypto
        .createHmac('sha256', key)
        .update(canonicalJson(fullPayload))
        .digest();
      if (expectedBoundBuf.length === 32 && crypto.timingSafeEqual(sigBuf, expectedBoundBuf)) {
        return true;
      }
    }

    if (extraParams && extraParams.requireMetricBoundProof === true) {
      return false;
    }

    // Session-secret 3-arg HMAC fallback (for pairwise session keys when caller did not supply metric binding)
    const expectedBuf = crypto
      .createHmac('sha256', key)
      .update(`${shardId}:${serializedResult}`)
      .digest();
    if (sigBuf.length !== 32 || expectedBuf.length !== 32) {
      return false;
    }
    return crypto.timingSafeEqual(sigBuf, expectedBuf);
  } catch {
    return false;
  }
}

/**
 * Normalizes a Proof-of-Compute signature to lowercase 64- or 128-char hex or returns null if malformed.
 * @param {string|Buffer} proofOfCompute
 * @returns {string|null}
 */
function normalizeProofHex(proofOfCompute) {
  if (Buffer.isBuffer(proofOfCompute)) {
    return (proofOfCompute.length === 32 || proofOfCompute.length === 64) ? proofOfCompute.toString('hex').toLowerCase() : null;
  }
  if (typeof proofOfCompute === 'string' && (/^[0-9a-fA-F]{64}$/.test(proofOfCompute) || /^[0-9a-fA-F]{128}$/.test(proofOfCompute))) {
    return proofOfCompute.toLowerCase();
  }
  return null;
}

/**
 * Anti-Replay Proof-of-Compute Economic & Credit Ledger.
 * Enforces deterministic fixed-point work metering, constant-time / Ed25519 PoC verification,
 * anti-replay double-spend prevention, escrow & fail-closed balance conservation,
 * optional blinded audit privacy mode, and a hash-chained immutable audit log.
 */
class ProofOfComputeLedger extends EventEmitter {
  constructor(options = {}) {
    super();
    const opts = options && typeof options === 'object' ? options : {};

    this.baseRatePerMs = opts.baseRatePerMs !== undefined ? opts.baseRatePerMs : DEFAULT_BASE_RATE_PER_MS;
    if (typeof this.baseRatePerMs !== 'number' || !Number.isFinite(this.baseRatePerMs) || this.baseRatePerMs <= 0) {
      throw new RangeError('Invalid baseRatePerMs: must be a positive finite number');
    }

    this.byteWeight = opts.byteWeight !== undefined ? opts.byteWeight : DEFAULT_BYTE_WEIGHT;
    if (typeof this.byteWeight !== 'number' || !Number.isFinite(this.byteWeight) || this.byteWeight < 0) {
      throw new RangeError('Invalid byteWeight: must be a non-negative finite number');
    }

    this.minCost = opts.minCost !== undefined ? opts.minCost : DEFAULT_MIN_COST;
    this._minCostMicro = toMicroCredits(this.minCost, 'minCost');

    this.maxExecutionMs = opts.maxExecutionMs !== undefined ? opts.maxExecutionMs : DEFAULT_MAX_EXECUTION_MS;
    if (typeof this.maxExecutionMs !== 'number' || !Number.isFinite(this.maxExecutionMs) || this.maxExecutionMs <= 0) {
      throw new RangeError('Invalid maxExecutionMs: must be a positive finite number');
    }

    this.maxInputSize = opts.maxInputSize !== undefined ? opts.maxInputSize : DEFAULT_MAX_INPUT_SIZE;
    if (typeof this.maxInputSize !== 'number' || !Number.isFinite(this.maxInputSize) || this.maxInputSize <= 0) {
      throw new RangeError('Invalid maxInputSize: must be a positive finite number');
    }

    this.maxComplexityFactor = opts.maxComplexityFactor !== undefined ? opts.maxComplexityFactor : DEFAULT_MAX_COMPLEXITY_FACTOR;
    if (typeof this.maxComplexityFactor !== 'number' || !Number.isFinite(this.maxComplexityFactor) || this.maxComplexityFactor <= 0) {
      throw new RangeError('Invalid maxComplexityFactor: must be a positive finite number');
    }

    this.maxReplayEntries = Number.isSafeInteger(opts.maxReplayEntries) && opts.maxReplayEntries > 0
      ? opts.maxReplayEntries
      : DEFAULT_MAX_REPLAY_ENTRIES;
    this.maxNoncesPerWorker = Number.isSafeInteger(opts.maxNoncesPerWorker) && opts.maxNoncesPerWorker > 0
      ? opts.maxNoncesPerWorker
      : DEFAULT_MAX_NONCES_PER_WORKER;
    this.maxTrackedWorkers = Number.isSafeInteger(opts.maxTrackedWorkers) && opts.maxTrackedWorkers > 0
      ? opts.maxTrackedWorkers
      : DEFAULT_MAX_TRACKED_WORKERS;

    this.allowSelfSettle = Boolean(opts.allowSelfSettle);
    this.throwOnReplay = opts.throwOnReplay !== undefined ? Boolean(opts.throwOnReplay) : true;
    this.throwOnError = opts.throwOnError !== undefined ? Boolean(opts.throwOnError) : true;
    this.throwOnInvalidSignature = Boolean(opts.throwOnInvalidSignature);
    this.requireMetricBoundProof = Boolean(opts.requireMetricBoundProof);
    this.privacyMode = opts.privacyMode === 'blinded' ? 'blinded' : 'standard';
    this._auditBlindingSalt = (typeof opts.auditBlindingSalt === 'string' && opts.auditBlindingSalt.length > 0)
      ? opts.auditBlindingSalt
      : crypto.randomBytes(32).toString('hex');
    this._now = typeof opts.now === 'function' ? opts.now : () => Date.now();
    this._auditCorrupted = false;

    this.accounts = new Map();
    this._accountMicro = new Map();
    this._escrowsById = new Map();
    this._escrowIdByShardKey = new Map();

    this.settledAttestations = new Set();
    this._settledShardProofs = new Set();
    this.usedNonces = new Map();
    this.auditLog = [];

    this._hydratePersistedState(opts);
  }

  _assertNotCorrupted() {
    if (this._auditCorrupted) {
      throw new Error('Ledger locked: persisted audit log failed integrity verification');
    }
  }

  _blindParticipantId(rolePrefix, participantId) {
    if (this.privacyMode !== 'blinded') {
      return participantId;
    }
    return crypto
      .createHmac('sha256', this._auditBlindingSalt)
      .update(`${rolePrefix}:${participantId}`)
      .digest('hex')
      .slice(0, 40);
  }

  _recordUsedNonce(workerId, nonce) {
    let workerNonces = this.usedNonces.get(workerId);
    if (!workerNonces) {
      while (this.usedNonces.size >= this.maxTrackedWorkers) {
        const oldestWorker = this.usedNonces.keys().next().value;
        if (oldestWorker === undefined) break;
        this.usedNonces.delete(oldestWorker);
      }
      workerNonces = new Set();
    } else {
      this.usedNonces.delete(workerId);
    }
    this.usedNonces.set(workerId, workerNonces);
    addBoundedSetEntry(workerNonces, nonce, this.maxNoncesPerWorker);
  }

  /**
   * Reconstructs ledger state from persisted options / snapshots cleanly.
   * @private
   */
  _hydratePersistedState(opts) {
    if (opts.settledAttestations !== undefined && opts.settledAttestations !== null) {
      if (typeof opts.settledAttestations === 'string' || typeof opts.settledAttestations[Symbol.iterator] !== 'function') {
        throw new TypeError('Invalid persisted settledAttestations: must be an iterable collection');
      }
      for (const key of opts.settledAttestations) {
        if (typeof key === 'string' && key.length > 0) {
          addBoundedSetEntry(this.settledAttestations, key, this.maxReplayEntries);
        }
      }
    }

    if (opts.settledShardProofs !== undefined && opts.settledShardProofs !== null) {
      if (typeof opts.settledShardProofs === 'string' || typeof opts.settledShardProofs[Symbol.iterator] !== 'function') {
        throw new TypeError('Invalid persisted settledShardProofs: must be an iterable collection');
      }
      for (const key of opts.settledShardProofs) {
        if (typeof key === 'string' && key.length > 0) {
          addBoundedSetEntry(this._settledShardProofs, key, this.maxReplayEntries);
        }
      }
    }

    if (opts.usedNonces !== undefined && opts.usedNonces !== null) {
      const isMap = opts.usedNonces instanceof Map;
      if (!isMap && (typeof opts.usedNonces !== 'object' || Array.isArray(opts.usedNonces))) {
        throw new TypeError('Invalid persisted usedNonces: must be a Map or plain object');
      }
      const entries = isMap
        ? opts.usedNonces.entries()
        : Object.entries(opts.usedNonces);
      for (const [workerId, nonces] of entries) {
        if (workerId === '__proto__' || workerId === 'constructor' || workerId === 'prototype') {
          throw new TypeError(`Invalid persisted usedNonces key: ${workerId} is not permitted`);
        }
        if (typeof workerId !== 'string' || workerId.trim().length === 0) {
          throw new TypeError('Invalid persisted usedNonces workerId: must be a non-empty string');
        }
        if (!(Array.isArray(nonces) || nonces instanceof Set)) {
          throw new TypeError(`Invalid persisted usedNonces entry for ${workerId}: must be an Array or Set`);
        }
        const set = new Set();
        for (const n of nonces) {
          const validNonce = (
            (typeof n === 'number' && Number.isSafeInteger(n) && n >= 0) ||
            (typeof n === 'string' && n.trim().length > 0)
          );
          if (!validNonce) {
            throw new RangeError(
              `Invalid persisted nonce for ${workerId}: must be a non-empty string or non-negative safe integer`
            );
          }
          addBoundedSetEntry(set, n, this.maxNoncesPerWorker);
        }
        while (this.usedNonces.size >= this.maxTrackedWorkers) {
          const oldestW = this.usedNonces.keys().next().value;
          if (oldestW === undefined) break;
          this.usedNonces.delete(oldestW);
        }
        this.usedNonces.set(workerId, set);
      }
    }

    if (opts.accounts !== undefined && opts.accounts !== null) {
      const isMap = opts.accounts instanceof Map;
      if (!isMap && typeof opts.accounts !== 'object') {
        throw new TypeError('Invalid persisted accounts: must be a Map, Array, or plain object');
      }
      const accountIterable = isMap
        ? opts.accounts.values()
        : (Array.isArray(opts.accounts) ? opts.accounts : Object.values(opts.accounts));
      for (const acc of accountIterable) {
        if (!acc || typeof acc !== 'object') {
          throw new TypeError('Invalid persisted account entry: must be a non-null object');
        }
        this._assertValidNodeId(acc.nodeId, 'account.nodeId');
        if (this._accountMicro.has(acc.nodeId)) {
          throw new Error(`Duplicate persisted account for nodeId: ${acc.nodeId}`);
        }
        const balanceMicro = acc.balanceMicro !== undefined
          ? parsePersistedMicro(acc.balanceMicro, 'account.balanceMicro')
          : toMicroCredits(acc.balance !== undefined ? acc.balance : 0, 'account.balance');
        const reservedMicro = acc.reservedMicro !== undefined
          ? parsePersistedMicro(acc.reservedMicro, 'account.reservedMicro')
          : toMicroCredits(acc.reserved !== undefined ? acc.reserved : 0, 'account.reserved');
        const shardedReservedMicro = acc.shardedReservedMicro !== undefined
          ? parsePersistedMicro(acc.shardedReservedMicro, 'account.shardedReservedMicro')
          : 0n;
        const unshardedReservedMicro = acc.unshardedReservedMicro !== undefined
          ? parsePersistedMicro(acc.unshardedReservedMicro, 'account.unshardedReservedMicro')
          : (reservedMicro >= shardedReservedMicro ? reservedMicro - shardedReservedMicro : 0n);
        const totalEarnedMicro = acc.totalEarnedMicro !== undefined
          ? parsePersistedMicro(acc.totalEarnedMicro, 'account.totalEarnedMicro')
          : toMicroCredits(acc.totalEarned !== undefined ? acc.totalEarned : 0, 'account.totalEarned');
        const totalSpentMicro = acc.totalSpentMicro !== undefined
          ? parsePersistedMicro(acc.totalSpentMicro, 'account.totalSpentMicro')
          : toMicroCredits(acc.totalSpent !== undefined ? acc.totalSpent : 0, 'account.totalSpent');
        if (reservedMicro > balanceMicro) {
          throw new RangeError(`Invalid persisted account ${acc.nodeId}: reserved exceeds balance`);
        }
        let settledCount = 0;
        if (acc.settledCount !== undefined) {
          if (typeof acc.settledCount !== 'number') {
            throw new TypeError(`Invalid persisted settledCount for ${acc.nodeId}: must be a number`);
          }
          if (!Number.isSafeInteger(acc.settledCount) || acc.settledCount < 0) {
            throw new RangeError(
              `Invalid persisted settledCount for ${acc.nodeId}: must be a non-negative safe integer`
            );
          }
          settledCount = acc.settledCount;
        }
        this._accountMicro.set(acc.nodeId, {
          balanceMicro,
          shardedReservedMicro,
          unshardedReservedMicro,
          reservedMicro,
          totalEarnedMicro,
          totalSpentMicro,
          settledCount
        });
        this._syncAccountSnapshot(acc.nodeId);
      }
    }

    if (opts.escrows !== undefined) {
      if (!Array.isArray(opts.escrows)) {
        throw new TypeError('Invalid persisted escrows: must be an Array');
      }
      const escrowSumByRequester = new Map();
      const shardedSumByRequester = new Map();
      const unshardedSumByRequester = new Map();
      for (const esc of opts.escrows) {
        if (!esc || typeof esc !== 'object') {
          throw new TypeError('Invalid persisted escrow entry: must be a non-null object');
        }
        this._assertValidNodeId(esc.escrowId, 'escrow.escrowId');
        if (this._escrowsById.has(esc.escrowId)) {
          throw new Error(`Duplicate persisted escrowId: ${esc.escrowId}`);
        }
        this._assertValidNodeId(esc.requesterId, 'escrow.requesterId');
        if (!this._accountMicro.has(esc.requesterId)) {
          throw new UnknownAccountError(`Unknown account for persisted escrow: ${esc.requesterId}`);
        }
        let shardId = null;
        if (esc.shardId !== undefined && esc.shardId !== null) {
          this._assertValidNodeId(esc.shardId, 'escrow.shardId');
          shardId = esc.shardId;
        }
        const amountMicro = esc.amountMicro !== undefined
          ? parsePersistedMicro(esc.amountMicro, 'escrow.amountMicro')
          : toMicroCredits(esc.amount !== undefined ? esc.amount : 0, 'escrow.amount');

        if (shardId !== null) {
          const shardKey = encodeCompositeKey(esc.requesterId, shardId);
          if (this._escrowIdByShardKey.has(shardKey)) {
            throw new Error(`Duplicate persisted escrow for requester ${esc.requesterId} and shard ${shardId}`);
          }
          this._escrowIdByShardKey.set(shardKey, esc.escrowId);
          shardedSumByRequester.set(
            esc.requesterId,
            (shardedSumByRequester.get(esc.requesterId) || 0n) + amountMicro
          );
        } else {
          unshardedSumByRequester.set(
            esc.requesterId,
            (unshardedSumByRequester.get(esc.requesterId) || 0n) + amountMicro
          );
        }

        this._escrowsById.set(esc.escrowId, {
          escrowId: esc.escrowId,
          requesterId: esc.requesterId,
          shardId,
          amountMicro
        });
        escrowSumByRequester.set(
          esc.requesterId,
          (escrowSumByRequester.get(esc.requesterId) || 0n) + amountMicro
        );
      }

      for (const [nodeId, internal] of this._accountMicro.entries()) {
        const hydratedSharded = shardedSumByRequester.get(nodeId) || 0n;
        const hydratedUnsharded = unshardedSumByRequester.get(nodeId) || 0n;
        const hydratedEscrowTotal = escrowSumByRequester.get(nodeId) || 0n;
        if (internal.reservedMicro !== hydratedEscrowTotal) {
          throw new RangeError(
            `Persisted escrow parity mismatch for ${nodeId}: reservedMicro (${internal.reservedMicro}) !== escrows sum (${hydratedEscrowTotal})`
          );
        }
        internal.shardedReservedMicro = hydratedSharded;
        internal.unshardedReservedMicro = hydratedUnsharded;
      }
    }

    if (opts.auditLog !== undefined && opts.auditLog !== null) {
      if (!Array.isArray(opts.auditLog)) {
        throw new TypeError('Invalid persisted auditLog: must be an Array');
      }
      for (const entry of opts.auditLog) {
        if (entry && typeof entry === 'object') {
          this.auditLog.push(Object.freeze(clonePlainObjectSafe(entry)));
        } else {
          this.auditLog.push(entry);
        }
      }
    }
  }

  _syncAccountSnapshot(nodeId) {
    const internal = this._accountMicro.get(nodeId);
    if (!internal) return null;
    const snapshot = Object.freeze({
      nodeId,
      balance: fromMicroCredits(internal.balanceMicro),
      reserved: fromMicroCredits(internal.reservedMicro),
      totalEarned: fromMicroCredits(internal.totalEarnedMicro),
      totalSpent: fromMicroCredits(internal.totalSpentMicro),
      settledCount: internal.settledCount
    });
    this.accounts.set(nodeId, snapshot);
    return snapshot;
  }

  _cloneAccount(nodeId) {
    const internal = this._accountMicro.get(nodeId);
    if (!internal) return null;
    const balance = fromMicroCredits(internal.balanceMicro);
    const reserved = fromMicroCredits(internal.reservedMicro);
    const availableBalance = fromMicroCredits(internal.balanceMicro - internal.reservedMicro);
    return {
      nodeId,
      balance,
      reserved,
      availableBalance,
      totalEarned: fromMicroCredits(internal.totalEarnedMicro),
      totalSpent: fromMicroCredits(internal.totalSpentMicro),
      settledCount: internal.settledCount
    };
  }

  _assertValidNodeId(nodeId, role = 'nodeId') {
    if (typeof nodeId !== 'string' || nodeId.trim().length === 0) {
      throw new TypeError(`Invalid ${role}: must be a non-empty string`);
    }
  }

  createAccount(nodeId, initialBalance = 0) {
    this._assertNotCorrupted();
    this._assertValidNodeId(nodeId, 'nodeId');
    if (this.accounts.has(nodeId)) {
      throw new Error(`Account already exists for nodeId: ${nodeId}`);
    }
    const balanceMicro = toMicroCredits(initialBalance, 'initialBalance');
    this._accountMicro.set(nodeId, {
      balanceMicro,
      shardedReservedMicro: 0n,
      unshardedReservedMicro: 0n,
      reservedMicro: 0n,
      totalEarnedMicro: 0n,
      totalSpentMicro: 0n,
      settledCount: 0
    });
    this._syncAccountSnapshot(nodeId);
    const snapshot = this._cloneAccount(nodeId);
    this.emit('accountCreated', snapshot);
    return snapshot;
  }

  creditAccount(nodeId, amount) {
    this._assertNotCorrupted();
    this._assertValidNodeId(nodeId, 'nodeId');
    const amountMicro = toMicroCredits(amount, 'amount');

    let internal = this._accountMicro.get(nodeId);
    const existed = Boolean(internal);
    const currentBalance = internal ? internal.balanceMicro : 0n;
    if (currentBalance + amountMicro > MAX_SAFE_CREDITS_MICRO) {
      throw new CreditOverflowError(`Credit overflow: account ${nodeId} would exceed Number.MAX_SAFE_INTEGER`);
    }

    if (!existed) {
      internal = {
        balanceMicro: amountMicro,
        shardedReservedMicro: 0n,
        unshardedReservedMicro: 0n,
        reservedMicro: 0n,
        totalEarnedMicro: 0n,
        totalSpentMicro: 0n,
        settledCount: 0
      };
      this._accountMicro.set(nodeId, internal);
    } else {
      internal.balanceMicro += amountMicro;
    }

    this._syncAccountSnapshot(nodeId);
    const snapshot = this._cloneAccount(nodeId);
    this.emit('credited', { nodeId, amount: fromMicroCredits(amountMicro), balance: snapshot.balance });
    return snapshot;
  }

  credit(nodeId, amount) {
    return this.creditAccount(nodeId, amount);
  }

  debit(nodeId, amount) {
    return this.debitAccount(nodeId, amount);
  }

  debitAccount(nodeId, amount) {
    this._assertNotCorrupted();
    this._assertValidNodeId(nodeId, 'nodeId');
    const amountMicro = toMicroCredits(amount, 'amount');
    const internal = this._accountMicro.get(nodeId);
    if (!internal) {
      throw new UnknownAccountError(`Unknown account: ${nodeId}`);
    }
    const availableMicro = internal.balanceMicro - internal.reservedMicro;
    if (availableMicro < amountMicro || internal.balanceMicro < amountMicro) {
      throw new InsufficientCreditBalanceError(
        `Insufficient credit balance for ${nodeId}: available ${fromMicroCredits(availableMicro)}, required ${fromMicroCredits(amountMicro)}`
      );
    }
    internal.balanceMicro -= amountMicro;
    internal.totalSpentMicro += amountMicro;
    this._syncAccountSnapshot(nodeId);
    const snapshot = this._cloneAccount(nodeId);
    this.emit('debited', { nodeId, amount: fromMicroCredits(amountMicro), balance: snapshot.balance });
    return snapshot;
  }

  getBalance(nodeId) {
    if (typeof nodeId !== 'string' || nodeId.length === 0) {
      return 0;
    }
    const internal = this._accountMicro.get(nodeId);
    return internal ? fromMicroCredits(internal.balanceMicro) : 0;
  }

  getAccount(nodeId) {
    if (typeof nodeId !== 'string' || nodeId.length === 0) {
      return null;
    }
    return this._cloneAccount(nodeId);
  }

  canAfford(requesterId, cost) {
    if (typeof requesterId !== 'string' || requesterId.trim().length === 0) {
      return false;
    }
    const internal = this._accountMicro.get(requesterId);
    if (!internal) {
      return false;
    }
    let costMicro;
    try {
      costMicro = toMicroCredits(cost, 'cost');
    } catch {
      return false;
    }
    const availableMicro = internal.balanceMicro - internal.reservedMicro;
    return availableMicro >= costMicro && internal.balanceMicro >= costMicro;
  }

  checkCreditAvailable(requesterId, cost) {
    this._assertValidNodeId(requesterId, 'requesterId');
    const costMicro = toMicroCredits(cost, 'cost');
    const internal = this._accountMicro.get(requesterId);
    if (!internal) {
      throw new UnknownAccountError(`Unknown requester account: ${requesterId}`);
    }
    const availableMicro = internal.balanceMicro - internal.reservedMicro;
    if (availableMicro < costMicro || internal.balanceMicro < costMicro) {
      throw new InsufficientCreditBalanceError(
        `Insufficient credit balance for ${requesterId}: available ${fromMicroCredits(availableMicro)}, required ${fromMicroCredits(costMicro)}`
      );
    }
    return true;
  }

  reserveEscrow(requesterId, maxCost, shardId = null) {
    this._assertNotCorrupted();
    this._assertValidNodeId(requesterId, 'requesterId');
    const costMicro = toMicroCredits(maxCost, 'maxCost');
    if (shardId !== null && shardId !== undefined) {
      this._assertValidNodeId(shardId, 'shardId');
    }

    const internal = this._accountMicro.get(requesterId);
    if (!internal) {
      throw new UnknownAccountError(`Unknown requester account: ${requesterId}`);
    }

    const normalizedShardId = shardId !== null && shardId !== undefined ? shardId : null;
    if (normalizedShardId !== null) {
      const shardKey = encodeCompositeKey(requesterId, normalizedShardId);
      if (this._escrowIdByShardKey.has(shardKey)) {
        throw new Error(`Escrow already active for requester ${requesterId} and shard ${normalizedShardId}`);
      }
    }

    const availableMicro = internal.balanceMicro - internal.reservedMicro;
    if (availableMicro < costMicro) {
      throw new InsufficientCreditBalanceError(
        `Insufficient credit balance to reserve escrow for ${requesterId}: available ${fromMicroCredits(availableMicro)}, requested ${fromMicroCredits(costMicro)}`
      );
    }

    if (normalizedShardId !== null) {
      internal.shardedReservedMicro += costMicro;
    } else {
      internal.unshardedReservedMicro += costMicro;
    }
    internal.reservedMicro = internal.shardedReservedMicro + internal.unshardedReservedMicro;
    this._syncAccountSnapshot(requesterId);

    const escrowId = `escrow:${crypto.randomUUID()}`;
    this._escrowsById.set(escrowId, {
      escrowId,
      requesterId,
      shardId: normalizedShardId,
      amountMicro: costMicro
    });
    if (normalizedShardId !== null) {
      this._escrowIdByShardKey.set(encodeCompositeKey(requesterId, normalizedShardId), escrowId);
    }

    const result = {
      escrowId,
      requesterId,
      shardId: normalizedShardId,
      amount: fromMicroCredits(costMicro),
      reserved: fromMicroCredits(internal.reservedMicro),
      availableBalance: fromMicroCredits(internal.balanceMicro - internal.reservedMicro)
    };
    this.emit('escrowReserved', result);
    return result;
  }

  /**
   * Releases an escrow reservation by `{ escrowId, requesterId, amount, shardId }` or positional arguments.
   * Rejects ambiguous identifiers that collide across escrowId and nodeId maps.
   */
  releaseEscrow(requesterIdOrEscrowId, amount, shardId) {
    this._assertNotCorrupted();

    // Support unambiguous object parameter form: releaseEscrow({ escrowId, requesterId, amount, shardId })
    if (requesterIdOrEscrowId && typeof requesterIdOrEscrowId === 'object' && !Array.isArray(requesterIdOrEscrowId)) {
      const spec = requesterIdOrEscrowId;
      if (spec.escrowId !== undefined) {
        this._assertValidNodeId(spec.escrowId, 'escrowId');
        const entry = this._escrowsById.get(spec.escrowId);
        if (!entry) {
          throw new RangeError(`Unknown or already released escrowId: ${spec.escrowId}`);
        }
        if (spec.requesterId !== undefined && entry.requesterId !== spec.requesterId) {
          throw new Error(`Escrow ownership mismatch: ${spec.escrowId} does not belong to ${spec.requesterId}`);
        }
        return this._releaseTargetedEscrowEntry(entry, spec.amount);
      }
      return this.releaseEscrow(spec.requesterId, spec.amount, spec.shardId);
    }

    this._assertValidNodeId(requesterIdOrEscrowId, 'requesterIdOrEscrowId');
    const hasShardId = shardId !== undefined && shardId !== null;
    if (hasShardId) {
      this._assertValidNodeId(shardId, 'shardId');
    }

    // 1-arg call: strictly by escrowId
    if (amount === undefined && !hasShardId) {
      const entry = this._escrowsById.get(requesterIdOrEscrowId);
      if (!entry) {
        throw new RangeError(`Unknown or already released escrowId: ${requesterIdOrEscrowId}`);
      }
      return this._releaseTargetedEscrowEntry(entry, undefined);
    }

    // 2-arg call without shardId: reject if identifier collides across escrowId and account maps
    if (!hasShardId) {
      const isEscrow = this._escrowsById.has(requesterIdOrEscrowId);
      const isAccount = this._accountMicro.has(requesterIdOrEscrowId);
      if (isEscrow && isAccount) {
        throw new Error(
          `Ambiguous releaseEscrow identifier '${requesterIdOrEscrowId}': matches both an escrowId and an account; use { escrowId } or { requesterId, amount }`
        );
      }
      if (isEscrow) {
        return this._releaseTargetedEscrowEntry(this._escrowsById.get(requesterIdOrEscrowId), amount);
      }
    }

    const requesterId = requesterIdOrEscrowId;
    const internal = this._accountMicro.get(requesterId);
    if (!internal) {
      throw new UnknownAccountError(`Unknown requester account: ${requesterId}`);
    }

    if (hasShardId) {
      const escrowId = this._escrowIdByShardKey.get(encodeCompositeKey(requesterId, shardId));
      if (!escrowId) {
        throw new RangeError(`No active escrow for requester ${requesterId} and shard ${shardId}`);
      }
      const entry = this._escrowsById.get(escrowId);
      if (!entry) {
        throw new RangeError(`No active escrow for requester ${requesterId} and shard ${shardId}`);
      }
      return this._releaseTargetedEscrowEntry(entry, amount);
    }

    const releaseMicro = toMicroCredits(amount, 'amount');
    let unshardedTotalMicro = 0n;
    const unshardedEntries = [];
    for (const entry of this._escrowsById.values()) {
      if (entry.requesterId === requesterId && entry.shardId === null) {
        unshardedTotalMicro += entry.amountMicro;
        unshardedEntries.push(entry);
      }
    }
    if (releaseMicro > unshardedTotalMicro) {
      throw new RangeError(
        `Cannot release ${fromMicroCredits(releaseMicro)} from unsharded escrow: only ${fromMicroCredits(unshardedTotalMicro)} unsharded credits reserved`
      );
    }
    if (releaseMicro > internal.reservedMicro) {
      throw new RangeError(
        `Cannot release ${fromMicroCredits(releaseMicro)} from escrow: only ${fromMicroCredits(internal.reservedMicro)} reserved`
      );
    }

    internal.unshardedReservedMicro = internal.unshardedReservedMicro >= releaseMicro
      ? internal.unshardedReservedMicro - releaseMicro
      : 0n;
    internal.reservedMicro = internal.shardedReservedMicro + internal.unshardedReservedMicro;
    let remainingToConsume = releaseMicro;
    for (const entry of unshardedEntries) {
      if (remainingToConsume <= 0n) break;
      if (entry.amountMicro <= remainingToConsume) {
        remainingToConsume -= entry.amountMicro;
        this._escrowsById.delete(entry.escrowId);
      } else {
        entry.amountMicro -= remainingToConsume;
        remainingToConsume = 0n;
      }
    }
    this._syncAccountSnapshot(requesterId);

    const res = {
      released: fromMicroCredits(releaseMicro),
      requesterId,
      reserved: fromMicroCredits(internal.reservedMicro),
      availableBalance: fromMicroCredits(internal.balanceMicro - internal.reservedMicro)
    };
    this.emit('escrowReleased', res);
    return res;
  }

  _releaseTargetedEscrowEntry(entry, amount) {
    const internal = this._accountMicro.get(entry.requesterId);
    if (!internal) {
      throw new UnknownAccountError(`Unknown account for escrow: ${entry.requesterId}`);
    }
    const releaseMicro = amount !== undefined ? toMicroCredits(amount, 'amount') : entry.amountMicro;
    if (releaseMicro > entry.amountMicro) {
      throw new RangeError(
        `Cannot release ${fromMicroCredits(releaseMicro)} from escrow ${entry.escrowId}: escrow only holds ${fromMicroCredits(entry.amountMicro)}`
      );
    }
    if (internal.reservedMicro < releaseMicro) {
      throw new RangeError('Escrow release underflow: reserved balance smaller than release amount');
    }
    if (entry.shardId !== null) {
      internal.shardedReservedMicro = internal.shardedReservedMicro >= releaseMicro
        ? internal.shardedReservedMicro - releaseMicro
        : 0n;
    } else {
      internal.unshardedReservedMicro = internal.unshardedReservedMicro >= releaseMicro
        ? internal.unshardedReservedMicro - releaseMicro
        : 0n;
    }
    internal.reservedMicro = internal.shardedReservedMicro + internal.unshardedReservedMicro;
    entry.amountMicro -= releaseMicro;
    if (entry.amountMicro === 0n) {
      this._escrowsById.delete(entry.escrowId);
      if (entry.shardId !== null) {
        this._escrowIdByShardKey.delete(encodeCompositeKey(entry.requesterId, entry.shardId));
      }
    }
    this._syncAccountSnapshot(entry.requesterId);
    const res = {
      released: fromMicroCredits(releaseMicro),
      requesterId: entry.requesterId,
      reserved: fromMicroCredits(internal.reservedMicro),
      availableBalance: fromMicroCredits(internal.balanceMicro - internal.reservedMicro)
    };
    this.emit('escrowReleased', res);
    return res;
  }

  calculateCredit(executionTimeMs, inputSize, complexityFactor = 1) {
    if (typeof executionTimeMs !== 'number') {
      throw new TypeError('Invalid executionTimeMs: must be a number');
    }
    if (Number.isNaN(executionTimeMs) || !Number.isFinite(executionTimeMs) || executionTimeMs < 0) {
      throw new RangeError('Invalid executionTimeMs: must be a non-negative finite number');
    }

    if (typeof inputSize !== 'number') {
      throw new TypeError('Invalid inputSize: must be a number');
    }
    if (Number.isNaN(inputSize) || !Number.isFinite(inputSize) || inputSize < 0) {
      throw new RangeError('Invalid inputSize: must be a non-negative finite number');
    }

    if (typeof complexityFactor !== 'number') {
      throw new TypeError('Invalid complexityFactor: must be a number');
    }
    if (Number.isNaN(complexityFactor) || !Number.isFinite(complexityFactor) || complexityFactor < 0) {
      throw new RangeError('Invalid complexityFactor: must be a non-negative finite number');
    }

    const cappedTime = Math.min(executionTimeMs, this.maxExecutionMs);
    const cappedInput = Math.min(inputSize, this.maxInputSize);
    const cappedComplexity = Math.min(complexityFactor, this.maxComplexityFactor);

    if ((cappedTime === 0 && cappedInput === 0) || cappedComplexity === 0) {
      return 0;
    }

    const raw = (cappedTime * this.baseRatePerMs + cappedInput * this.byteWeight) * cappedComplexity;
    if (!Number.isFinite(raw)) {
      throw new CreditOverflowError('Calculated credit overflows finite bounds');
    }
    if (raw <= 0) {
      return 0;
    }

    let rawMicro = toMicroCredits(raw, 'calculatedCredit');
    if (rawMicro === 0n) {
      rawMicro = 1n;
    }
    const finalMicro = rawMicro < this._minCostMicro ? this._minCostMicro : rawMicro;
    return fromMicroCredits(finalMicro);
  }

  computeAttestationKey(shardId, workerId, proofOfCompute) {
    this._assertValidNodeId(shardId, 'shardId');
    this._assertValidNodeId(workerId, 'workerId');
    const normalizedProof = normalizeProofHex(proofOfCompute);
    if (!normalizedProof) {
      throw new TypeError('Invalid proofOfCompute: must be a 64- or 128-character hex string or 32/64-byte Buffer');
    }
    return sha256Hex(encodeCompositeKey(shardId, workerId, normalizedProof));
  }

  hasSettledAttestation(attestationKey) {
    if (typeof attestationKey !== 'string' || attestationKey.length === 0) {
      return false;
    }
    return this.settledAttestations.has(attestationKey);
  }

  /**
   * Verifies Proof-of-Compute attestation (Ed25519 metric-bound or explicit-secret HMAC-SHA256),
   * checks anti-replay attestation & nonce sets, validates requester credit balance,
   * and atomically settles debit/credit + hash-chained audit entry.
   */
  verifyAndSettle(params) {
    this._assertNotCorrupted();
    if (!params || typeof params !== 'object') {
      throw new TypeError('Invalid settlement params: must be a non-null object');
    }

    const {
      requesterId,
      workerId,
      shardId,
      resultData,
      proofOfCompute,
      executionMetrics,
      workerPublicKey,
      workerIdentityPublicKey,
      hmacSecret,
      attestationNonce,
      expectedInputSize,
      expectedComplexityFactor,
      inputData,
      shard,
      escrowId
    } = params;

    const allowSelf = params.allowSelfSettle !== undefined ? Boolean(params.allowSelfSettle) : this.allowSelfSettle;
    const shouldThrowOnError = params.throwOnError !== undefined ? Boolean(params.throwOnError) : this.throwOnError;
    const shouldThrowOnReplay = params.throwOnError !== undefined
      ? Boolean(params.throwOnError)
      : (params.throwOnReplay !== undefined ? Boolean(params.throwOnReplay) : this.throwOnReplay);
    const shouldThrowOnBadSig = params.throwOnInvalidSignature !== undefined
      ? Boolean(params.throwOnInvalidSignature)
      : (params.throwOnError === true ? true : this.throwOnInvalidSignature);

    this._assertValidNodeId(requesterId, 'requesterId');
    this._assertValidNodeId(workerId, 'workerId');

    if (!allowSelf && requesterId === workerId) {
      const err = new Error(`Self-settlement rejected: requesterId and workerId cannot match (${requesterId})`);
      if (shouldThrowOnError) throw err;
      return {
        settled: false,
        cost: 0,
        requesterBalance: this.getBalance(requesterId),
        workerBalance: this.getBalance(workerId),
        error: err.message
      };
    }

    if (params.aborted === true || params.status === 'FAILED' || params.status === 'ABORTED') {
      return {
        settled: false,
        cost: 0,
        requesterBalance: this.getBalance(requesterId),
        workerBalance: this.getBalance(workerId),
        error: 'Execution failed or aborted: zero credit settlement permitted'
      };
    }

    if (!executionMetrics || typeof executionMetrics !== 'object') {
      throw new TypeError('Invalid executionMetrics: must be a non-null object');
    }

    const { executionTimeMs, inputSize, complexityFactor = 1 } = executionMetrics;
    if (complexityFactor !== undefined && (typeof complexityFactor !== 'number' || !Number.isFinite(complexityFactor) || complexityFactor <= 0)) {
      throw new RangeError('Invalid complexityFactor: must be a positive finite number');
    }
    if (expectedComplexityFactor !== undefined) {
      if (typeof expectedComplexityFactor !== 'number' || !Number.isFinite(expectedComplexityFactor) || expectedComplexityFactor <= 0) {
        throw new RangeError('Invalid expectedComplexityFactor: must be a positive finite number');
      }
      if (complexityFactor > expectedComplexityFactor) {
        throw new RangeError(
          `Complexity factor mismatch: claimed ${complexityFactor} exceeds expected ${expectedComplexityFactor}`
        );
      }
    } else if (shard && typeof shard.complexityFactor === 'number' && shard.complexityFactor > 0) {
      if (complexityFactor > shard.complexityFactor) {
        throw new RangeError(
          `Complexity factor mismatch: claimed ${complexityFactor} exceeds shard complexityFactor ${shard.complexityFactor}`
        );
      }
    }
    const cost = this.calculateCredit(executionTimeMs, inputSize, complexityFactor);
    const costMicro = toMicroCredits(cost, 'cost');

    if (expectedInputSize !== undefined) {
      if (typeof expectedInputSize !== 'number' || !Number.isSafeInteger(expectedInputSize) || expectedInputSize < 0) {
        throw new RangeError('Invalid expectedInputSize: must be a non-negative safe integer');
      }
      if (inputSize !== expectedInputSize) {
        throw new RangeError(
          `Input size mismatch: claimed ${inputSize} does not match expected partition size ${expectedInputSize}`
        );
      }
    } else {
      const actualData = Array.isArray(inputData)
        ? inputData
        : (shard && Array.isArray(shard.inputData) ? shard.inputData : null);
      if (actualData !== null) {
        const actualItemCount = actualData.length;
        let actualSerialized;
        try {
          actualSerialized = safeJsonStringify(actualData);
        } catch {
          throw new TypeError('Invalid inputData: must be JSON-serializable');
        }
        const actualByteCount = Buffer.byteLength(actualSerialized || '[]', 'utf8');
        if (inputSize > Math.max(actualItemCount, actualByteCount)) {
          throw new RangeError(
            `Inflated inputSize rejected: claimed ${inputSize} exceeds actual partition count (${actualItemCount}) and byte size (${actualByteCount})`
          );
        }
      }
    }

    // 1. Validate shardId, resultData, proof format, and signature BEFORE touching replay/account state
    if (typeof shardId !== 'string' || shardId.trim().length === 0) {
      const msg = 'Invalid shardId: must be a non-empty string';
      if (shouldThrowOnBadSig) throw new TypeError(msg);
      return {
        settled: false,
        cost: 0,
        requesterBalance: this.getBalance(requesterId),
        workerBalance: this.getBalance(workerId),
        error: msg
      };
    }

    if (resultData === undefined) {
      const msg = 'Invalid resultData: must be defined';
      if (shouldThrowOnBadSig) throw new TypeError(msg);
      return {
        settled: false,
        cost: 0,
        requesterBalance: this.getBalance(requesterId),
        workerBalance: this.getBalance(workerId),
        error: msg
      };
    }

    const normalizedProof = normalizeProofHex(proofOfCompute);
    if (!normalizedProof) {
      const msg = 'Proof-of-Compute verification failed: malformed or missing signature';
      if (shouldThrowOnBadSig) throw new Error(msg);
      return {
        settled: false,
        cost: 0,
        requesterBalance: this.getBalance(requesterId),
        workerBalance: this.getBalance(workerId),
        error: msg
      };
    }

    const isEd25519Sig = normalizedProof.length === 128;
    let verificationSecret;
    if (isEd25519Sig) {
      verificationSecret = workerIdentityPublicKey || workerPublicKey;
    } else {
      // NEVER fall back to workerPublicKey for symmetric HMAC verification
      if (hmacSecret === undefined || hmacSecret === null || isPublicKeyLikeHmacSecret(hmacSecret, workerPublicKey)) {
        const msg = 'Proof-of-Compute verification failed: explicit symmetric hmacSecret required (publicKey HMAC fallback disabled)';
        if (shouldThrowOnBadSig) throw new Error(msg);
        return {
          settled: false,
          cost: 0,
          requesterBalance: this.getBalance(requesterId),
          workerBalance: this.getBalance(workerId),
          error: msg
        };
      }
      verificationSecret = hmacSecret;
    }

    const sigValid = verifyHmacProof(shardId, resultData, normalizedProof, verificationSecret, {
      workerId,
      requesterId,
      executionMetrics,
      workerPublicKey,
      requireMetricBoundProof: this.requireMetricBoundProof || Boolean(params.requireMetricBoundProof)
    });
    if (!sigValid) {
      const msg = isEd25519Sig
        ? 'Proof-of-Compute verification failed: invalid Ed25519 metric-bound attestation signature'
        : 'Proof-of-Compute verification failed: invalid HMAC-SHA256 signature';
      if (shouldThrowOnBadSig) throw new Error(msg);
      return {
        settled: false,
        cost: 0,
        requesterBalance: this.getBalance(requesterId),
        workerBalance: this.getBalance(workerId),
        error: msg
      };
    }

    // 2. Anti-Replay / Double-Spend Verification (read-only until all checks succeed)
    const attestationHash = this.computeAttestationKey(shardId, workerId, normalizedProof);
    const shardProofHash = sha256Hex(encodeCompositeKey(shardId, normalizedProof));

    if (this.settledAttestations.has(attestationHash) || this._settledShardProofs.has(shardProofHash)) {
      const err = new DoubleSpendAttemptError(
        `Attestation already settled (double-spend attempt rejected): ${attestationHash}`
      );
      if (shouldThrowOnReplay) throw err;
      return {
        settled: false,
        cost: 0,
        requesterBalance: this.getBalance(requesterId),
        workerBalance: this.getBalance(workerId),
        attestationHash,
        error: err.message
      };
    }

    if (attestationNonce !== undefined) {
      const validNonce = (
        (typeof attestationNonce === 'number' && Number.isSafeInteger(attestationNonce) && attestationNonce >= 0) ||
        (typeof attestationNonce === 'string' && attestationNonce.trim().length > 0)
      );
      if (!validNonce) {
        throw new TypeError('Invalid attestationNonce: must be a non-empty string or non-negative safe integer');
      }
      const workerNonces = this.usedNonces.get(workerId);
      if (workerNonces && workerNonces.has(attestationNonce)) {
        const err = new DoubleSpendAttemptError(
          `Attestation nonce already settled (replay rejected) for worker ${workerId}: ${attestationNonce}`
        );
        if (shouldThrowOnReplay) throw err;
        return {
          settled: false,
          cost: 0,
          requesterBalance: this.getBalance(requesterId),
          workerBalance: this.getBalance(workerId),
          attestationHash,
          error: err.message
        };
      }
    }

    // 3. Fail-Closed Balance, Escrow & Overflow Checks (read-only before commit)
    const requester = this._accountMicro.get(requesterId);
    if (!requester) {
      const err = new UnknownAccountError(`Unknown requester account: ${requesterId}`);
      if (shouldThrowOnError) throw err;
      return {
        settled: false,
        cost: 0,
        requesterBalance: 0,
        workerBalance: this.getBalance(workerId),
        error: err.message
      };
    }

    const shardEscrowKey = encodeCompositeKey(requesterId, shardId);
    let matchingEscrow = null;
    if (escrowId !== undefined && escrowId !== null) {
      if (typeof escrowId !== 'string' || escrowId.trim().length === 0) {
        throw new TypeError('Invalid escrowId: must be a non-empty string');
      }
      const esc = this._escrowsById.get(escrowId);
      if (!esc) {
        throw new Error(`Invalid or already consumed escrowId: ${escrowId}`);
      }
      if (esc.requesterId !== requesterId) {
        throw new Error(`Escrow ownership mismatch: ${escrowId} does not belong to ${requesterId}`);
      }
      if (esc.shardId !== null && esc.shardId !== shardId) {
        throw new Error(`Escrow shard mismatch: ${escrowId} is bound to ${esc.shardId}, not ${shardId}`);
      }
      matchingEscrow = esc;
    } else {
      const matchingEscrowId = this._escrowIdByShardKey.get(shardEscrowKey);
      matchingEscrow = matchingEscrowId ? this._escrowsById.get(matchingEscrowId) : null;
    }

    const escrowReliefMicro = matchingEscrow ? matchingEscrow.amountMicro : 0n;
    const effectiveReservedMicro = requester.reservedMicro >= escrowReliefMicro
      ? requester.reservedMicro - escrowReliefMicro
      : 0n;
    const effectiveAvailableMicro = requester.balanceMicro - effectiveReservedMicro;

    if (requester.balanceMicro < costMicro || effectiveAvailableMicro < costMicro) {
      const err = new InsufficientCreditBalanceError(
        `Insufficient credit balance for requester ${requesterId}: available ${fromMicroCredits(effectiveAvailableMicro)}, cost ${cost}`
      );
      if (shouldThrowOnError) throw err;
      return {
        settled: false,
        cost: 0,
        requesterBalance: fromMicroCredits(requester.balanceMicro),
        workerBalance: this.getBalance(workerId),
        error: err.message
      };
    }

    let worker = this._accountMicro.get(workerId);
    if (requesterId !== workerId) {
      const currentWorkerBalanceMicro = worker ? worker.balanceMicro : 0n;
      if (currentWorkerBalanceMicro + costMicro > MAX_SAFE_CREDITS_MICRO) {
        const err = new CreditOverflowError(
          `Credit overflow: worker ${workerId} balance would exceed Number.MAX_SAFE_INTEGER`
        );
        if (shouldThrowOnError) throw err;
        return {
          settled: false,
          cost: 0,
          requesterBalance: fromMicroCredits(requester.balanceMicro),
          workerBalance: fromMicroCredits(currentWorkerBalanceMicro),
          error: err.message
        };
      }
    }

    // 4. Atomic Commit (All cryptographic, replay, and balance checks have passed)
    if (matchingEscrow) {
      if (matchingEscrow.shardId !== null) {
        requester.shardedReservedMicro = requester.shardedReservedMicro >= matchingEscrow.amountMicro
          ? requester.shardedReservedMicro - matchingEscrow.amountMicro
          : 0n;
        requester.reservedMicro = requester.shardedReservedMicro + requester.unshardedReservedMicro;
        this._escrowsById.delete(matchingEscrow.escrowId);
        this._escrowIdByShardKey.delete(encodeCompositeKey(requesterId, matchingEscrow.shardId));
      } else {
        const consumeMicro = costMicro <= matchingEscrow.amountMicro ? costMicro : matchingEscrow.amountMicro;
        matchingEscrow.amountMicro -= consumeMicro;
        if (matchingEscrow.amountMicro === 0n) {
          this._escrowsById.delete(matchingEscrow.escrowId);
        }
        requester.unshardedReservedMicro = requester.unshardedReservedMicro >= consumeMicro
          ? requester.unshardedReservedMicro - consumeMicro
          : 0n;
        requester.reservedMicro = requester.shardedReservedMicro + requester.unshardedReservedMicro;
      }
    }

    if (requesterId === workerId) {
      requester.totalSpentMicro += costMicro;
      requester.totalEarnedMicro += costMicro;
      requester.settledCount += 1;
      this._syncAccountSnapshot(requesterId);
    } else {
      if (!worker) {
        worker = {
          balanceMicro: 0n,
          shardedReservedMicro: 0n,
          unshardedReservedMicro: 0n,
          reservedMicro: 0n,
          totalEarnedMicro: 0n,
          totalSpentMicro: 0n,
          settledCount: 0
        };
        this._accountMicro.set(workerId, worker);
      }

      requester.balanceMicro -= costMicro;
      requester.totalSpentMicro += costMicro;
      requester.settledCount += 1;

      worker.balanceMicro += costMicro;
      worker.totalEarnedMicro += costMicro;
      worker.settledCount += 1;

      this._syncAccountSnapshot(requesterId);
      this._syncAccountSnapshot(workerId);
    }

    addBoundedSetEntry(this.settledAttestations, attestationHash, this.maxReplayEntries);
    addBoundedSetEntry(this._settledShardProofs, shardProofHash, this.maxReplayEntries);

    if (attestationNonce !== undefined) {
      this._recordUsedNonce(workerId, attestationNonce);
    }

    const requesterBalance = fromMicroCredits(requester.balanceMicro);
    const workerBalance = fromMicroCredits(worker.balanceMicro);

    const prevHash = this.auditLog.length > 0
      ? this.auditLog[this.auditLog.length - 1].hash
      : GENESIS_HASH;
    const index = this.auditLog.length;
    const timestamp = this._now();

    const auditRequesterId = this._blindParticipantId('req', requesterId);
    const auditWorkerId = this._blindParticipantId('wrk', workerId);

    const auditPayload = {
      index,
      timestamp,
      type: 'SETTLEMENT',
      requesterId: auditRequesterId,
      workerId: auditWorkerId,
      shardId,
      cost,
      requesterBalance,
      workerBalance,
      attestationHash,
      attestationNonce: attestationNonce !== undefined ? attestationNonce : null,
      prevHash
    };
    const hash = computeAuditEntryHash(auditPayload);
    const auditEntry = Object.freeze({ ...auditPayload, hash });
    this.auditLog.push(auditEntry);

    const settlement = {
      settled: true,
      cost,
      requesterId,
      workerId,
      shardId,
      requesterBalance,
      workerBalance,
      attestationHash,
      auditHash: hash
    };

    this.emit('settled', settlement);
    return settlement;
  }

  /**
   * Atomically transfers micro-credits between accounts using BigInt arithmetic
   * and appends a hash-chained 'TRANSFER' or 'RELAY_SETTLEMENT' audit entry.
   * @param {string} fromId
   * @param {string} toId
   * @param {number} amount
   * @param {object} [meta]
   * @returns {object}
   */
  transfer(fromId, toId, amount, meta = {}) {
    this._assertNotCorrupted();
    this._assertValidNodeId(fromId, 'fromId');
    this._assertValidNodeId(toId, 'toId');

    if (meta !== undefined && meta !== null && (typeof meta !== 'object' || Array.isArray(meta))) {
      throw new TypeError('Invalid transfer meta: must be a plain object');
    }
    const metaObj = meta && typeof meta === 'object' ? meta : {};

    const entryType = metaObj.type !== undefined ? metaObj.type : 'TRANSFER';
    if (entryType !== 'TRANSFER' && entryType !== 'RELAY_SETTLEMENT') {
      throw new TypeError(`Invalid transfer type: expected 'TRANSFER' or 'RELAY_SETTLEMENT', got ${String(entryType)}`);
    }

    const allowSelf = metaObj.allowSelfTransfer !== undefined
      ? Boolean(metaObj.allowSelfTransfer)
      : this.allowSelfSettle;
    if (!allowSelf && fromId === toId) {
      throw new Error(`Self-transfer rejected: fromId and toId cannot match (${fromId})`);
    }

    const amountMicro = toMicroCredits(amount, 'amount');

    // Optional signed relay settlement receipt verification
    if (metaObj.receipt !== undefined && metaObj.receipt !== null) {
      if (typeof metaObj.receipt !== 'object' || Array.isArray(metaObj.receipt)) {
        throw new TypeError('Invalid transfer meta.receipt: must be an object');
      }
      const rcpt = metaObj.receipt;
      if (rcpt.signature !== undefined || metaObj.verifyReceipt === true) {
        if (typeof rcpt.signature !== 'string' || !/^[0-9a-fA-F]{128}$/.test(rcpt.signature)) {
          throw new Error('Relay settlement receipt verification failed: missing or malformed signature');
        }
        const signerKey = metaObj.relayPublicKey || rcpt.relayPublicKey;
        if (!signerKey) {
          throw new Error('Relay settlement receipt verification failed: missing relayPublicKey');
        }
        const pubObj = parseEd25519KeyObject(signerKey);
        const receiptBody = {
          receiptId: rcpt.receiptId,
          relayId: rcpt.relayId,
          relayPublicKey: rcpt.relayPublicKey,
          relayTokenHash: rcpt.relayTokenHash,
          payerId: rcpt.payerId || null,
          workerId: rcpt.workerId || null,
          streamId: rcpt.streamId !== undefined ? rcpt.streamId : null,
          bytesFromRequester: rcpt.bytesFromRequester,
          bytesFromWorker: rcpt.bytesFromWorker,
          bytesRelayed: rcpt.bytesRelayed,
          cost: rcpt.cost,
          timestamp: rcpt.timestamp
        };
        const payloadBytes = Buffer.from(`open-side:v2:relay-receipt:${canonicalJson(receiptBody)}`, 'utf8');
        if (!crypto.verify(null, payloadBytes, pubObj, Buffer.from(rcpt.signature, 'hex'))) {
          throw new Error('Relay settlement receipt verification failed: invalid Ed25519 signature');
        }
      }
      if (rcpt.cost !== undefined && toMicroCredits(rcpt.cost, 'receipt.cost') !== amountMicro) {
        throw new RangeError('Relay settlement amount mismatch: transfer amount does not match receipt.cost');
      }
    }

    const rawReplayRef = metaObj.idempotencyKey || metaObj.receiptId || (metaObj.receipt && metaObj.receipt.receiptId) || null;
    let replayKey = null;
    if (rawReplayRef !== null) {
      this._assertValidNodeId(String(rawReplayRef), 'receiptId');
      replayKey = sha256Hex(encodeCompositeKey(entryType, String(rawReplayRef)));
      if (this.settledAttestations.has(replayKey)) {
        throw new DoubleSpendAttemptError(`Transfer or relay receipt already settled: ${rawReplayRef}`);
      }
    }

    const rawNonce = metaObj.nonce !== undefined
      ? metaObj.nonce
      : (metaObj.attestationNonce !== undefined ? metaObj.attestationNonce : null);
    if (rawNonce !== null) {
      const validNonce = (
        (typeof rawNonce === 'number' && Number.isSafeInteger(rawNonce) && rawNonce >= 0) ||
        (typeof rawNonce === 'string' && rawNonce.trim().length > 0)
      );
      if (!validNonce) {
        throw new TypeError('Invalid transfer nonce: must be a non-empty string or non-negative safe integer');
      }
      const senderNonces = this.usedNonces.get(fromId);
      if (senderNonces && senderNonces.has(rawNonce)) {
        throw new DoubleSpendAttemptError(`Transfer nonce already used for ${fromId}: ${rawNonce}`);
      }
    }

    const fromAccount = this._accountMicro.get(fromId);
    if (!fromAccount) {
      throw new UnknownAccountError(`Unknown source account: ${fromId}`);
    }
    const availableMicro = fromAccount.balanceMicro - fromAccount.reservedMicro;
    if (availableMicro < amountMicro || fromAccount.balanceMicro < amountMicro) {
      throw new InsufficientCreditBalanceError(
        `Insufficient credit balance for ${fromId}: available ${fromMicroCredits(availableMicro)}, required ${fromMicroCredits(amountMicro)}`
      );
    }

    let toAccount = this._accountMicro.get(toId);
    if (fromId !== toId) {
      const currentToBalance = toAccount ? toAccount.balanceMicro : 0n;
      if (currentToBalance + amountMicro > MAX_SAFE_CREDITS_MICRO) {
        throw new CreditOverflowError(`Credit overflow: account ${toId} would exceed Number.MAX_SAFE_INTEGER`);
      }
    }

    // Atomic BigInt micro-credit debit & credit
    if (fromId === toId) {
      fromAccount.totalSpentMicro += amountMicro;
      fromAccount.totalEarnedMicro += amountMicro;
      fromAccount.settledCount += 1;
      this._syncAccountSnapshot(fromId);
      toAccount = fromAccount;
    } else {
      if (!toAccount) {
        toAccount = {
          balanceMicro: 0n,
          shardedReservedMicro: 0n,
          unshardedReservedMicro: 0n,
          reservedMicro: 0n,
          totalEarnedMicro: 0n,
          totalSpentMicro: 0n,
          settledCount: 0
        };
        this._accountMicro.set(toId, toAccount);
      }
      fromAccount.balanceMicro -= amountMicro;
      fromAccount.totalSpentMicro += amountMicro;
      fromAccount.settledCount += 1;

      toAccount.balanceMicro += amountMicro;
      toAccount.totalEarnedMicro += amountMicro;
      toAccount.settledCount += 1;

      this._syncAccountSnapshot(fromId);
      this._syncAccountSnapshot(toId);
    }

    if (replayKey) {
      addBoundedSetEntry(this.settledAttestations, replayKey, this.maxReplayEntries);
    }
    if (rawNonce !== null) {
      this._recordUsedNonce(fromId, rawNonce);
    }

    const transferredAmount = fromMicroCredits(amountMicro);
    const fromBalance = fromMicroCredits(fromAccount.balanceMicro);
    const toBalance = fromMicroCredits(toAccount.balanceMicro);

    const rawReference = metaObj.referenceId || metaObj.receiptId || (metaObj.receipt && metaObj.receipt.receiptId) || metaObj.shardId;
    const referenceId = (typeof rawReference === 'string' && rawReference.trim().length > 0)
      ? rawReference.trim()
      : `${entryType === 'RELAY_SETTLEMENT' ? 'relay' : 'transfer'}:${crypto.randomUUID()}`;

    let metaHash = GENESIS_HASH;
    if (Object.keys(metaObj).length > 0) {
      const serializedMeta = canonicalJson(metaObj);
      metaHash = serializedMeta ? sha256Hex(serializedMeta) : GENESIS_HASH;
    }

    const prevHash = this.auditLog.length > 0
      ? this.auditLog[this.auditLog.length - 1].hash
      : GENESIS_HASH;
    const index = this.auditLog.length;
    const timestamp = this._now();

    const auditPayload = {
      index,
      timestamp,
      type: entryType,
      fromId: this._blindParticipantId('req', fromId),
      toId: this._blindParticipantId('wrk', toId),
      referenceId,
      amount: transferredAmount,
      fromBalance,
      toBalance,
      metaHash,
      nonce: rawNonce,
      prevHash
    };
    const hash = computeAuditEntryHash(auditPayload);
    const auditEntry = Object.freeze({ ...auditPayload, hash });
    this.auditLog.push(auditEntry);

    const result = {
      transferred: true,
      type: entryType,
      fromId,
      toId,
      amount: transferredAmount,
      fromBalance,
      toBalance,
      referenceId,
      metaHash,
      auditHash: hash
    };
    this.emit('transferred', result);
    return result;
  }

  /**
   * Verifies the integrity of the hash-chained audit log from genesis entry.
   * Supports 'SETTLEMENT', 'TRANSFER', and 'RELAY_SETTLEMENT' entry schemas.
   * @returns {{ valid: boolean, length: number, error?: string }}
   */
  verifyAuditLog() {
    let expectedPrev = GENESIS_HASH;
    for (let i = 0; i < this.auditLog.length; i++) {
      const entry = this.auditLog[i];
      if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
        return { valid: false, length: this.auditLog.length, error: `Corrupted audit entry at index ${i}` };
      }

      const expectedKeySet = entry.type === 'SETTLEMENT'
        ? AUDIT_ENTRY_KEY_SET
        : ((entry.type === 'TRANSFER' || entry.type === 'RELAY_SETTLEMENT') ? TRANSFER_AUDIT_ENTRY_KEY_SET : null);
      if (!expectedKeySet) {
        return { valid: false, length: this.auditLog.length, error: `Invalid audit entry schema at index ${i}` };
      }

      const keys = Object.keys(entry);
      if (keys.length !== expectedKeySet.size) {
        return { valid: false, length: this.auditLog.length, error: `Invalid audit entry schema at index ${i}` };
      }
      for (const key of keys) {
        if (!expectedKeySet.has(key)) {
          return { valid: false, length: this.auditLog.length, error: `Invalid audit entry schema at index ${i}` };
        }
      }

      if (entry.index !== i) {
        return { valid: false, length: this.auditLog.length, error: `Audit index mismatch at ${i}` };
      }

      if (entry.prevHash !== expectedPrev) {
        return { valid: false, length: this.auditLog.length, error: `Audit prevHash chain broken at index ${i}` };
      }

      if (entry.type === 'SETTLEMENT') {
        const validNonce = (
          entry.attestationNonce === null ||
          (typeof entry.attestationNonce === 'number' && Number.isSafeInteger(entry.attestationNonce) && entry.attestationNonce >= 0) ||
          (typeof entry.attestationNonce === 'string' && entry.attestationNonce.trim().length > 0)
        );
        const validFields = (
          typeof entry.timestamp === 'number' && Number.isFinite(entry.timestamp) && entry.timestamp >= 0 &&
          typeof entry.requesterId === 'string' && entry.requesterId.trim().length > 0 &&
          typeof entry.workerId === 'string' && entry.workerId.trim().length > 0 &&
          typeof entry.shardId === 'string' && entry.shardId.trim().length > 0 &&
          typeof entry.cost === 'number' && Number.isFinite(entry.cost) && entry.cost >= 0 &&
          typeof entry.requesterBalance === 'number' && Number.isFinite(entry.requesterBalance) && entry.requesterBalance >= 0 &&
          typeof entry.workerBalance === 'number' && Number.isFinite(entry.workerBalance) && entry.workerBalance >= 0 &&
          typeof entry.attestationHash === 'string' && /^[0-9a-f]{64}$/i.test(entry.attestationHash) &&
          validNonce &&
          typeof entry.hash === 'string' && /^[0-9a-f]{64}$/i.test(entry.hash)
        );
        if (!validFields) {
          return { valid: false, length: this.auditLog.length, error: `Invalid audit entry schema at index ${i}` };
        }
      } else {
        const validNonce = (
          entry.nonce === null ||
          (typeof entry.nonce === 'number' && Number.isSafeInteger(entry.nonce) && entry.nonce >= 0) ||
          (typeof entry.nonce === 'string' && entry.nonce.trim().length > 0)
        );
        const validFields = (
          typeof entry.timestamp === 'number' && Number.isFinite(entry.timestamp) && entry.timestamp >= 0 &&
          typeof entry.fromId === 'string' && entry.fromId.trim().length > 0 &&
          typeof entry.toId === 'string' && entry.toId.trim().length > 0 &&
          typeof entry.referenceId === 'string' && entry.referenceId.trim().length > 0 &&
          typeof entry.amount === 'number' && Number.isFinite(entry.amount) && entry.amount >= 0 &&
          typeof entry.fromBalance === 'number' && Number.isFinite(entry.fromBalance) && entry.fromBalance >= 0 &&
          typeof entry.toBalance === 'number' && Number.isFinite(entry.toBalance) && entry.toBalance >= 0 &&
          typeof entry.metaHash === 'string' && /^[0-9a-f]{64}$/i.test(entry.metaHash) &&
          validNonce &&
          typeof entry.hash === 'string' && /^[0-9a-f]{64}$/i.test(entry.hash)
        );
        if (!validFields) {
          return { valid: false, length: this.auditLog.length, error: `Invalid audit entry schema at index ${i}` };
        }
      }

      const expectedHash = computeAuditEntryHash(entry);
      if (entry.hash !== expectedHash) {
        return { valid: false, length: this.auditLog.length, error: `Audit digest mismatch at index ${i}` };
      }
      expectedPrev = entry.hash;
    }
    return { valid: true, length: this.auditLog.length };
  }

  getTotalBalance() {
    let sumMicro = 0n;
    for (const internal of this._accountMicro.values()) {
      sumMicro += internal.balanceMicro;
    }
    return fromMicroCredits(sumMicro);
  }

  getTotalReserved() {
    let sumMicro = 0n;
    for (const internal of this._accountMicro.values()) {
      sumMicro += internal.reservedMicro;
    }
    return fromMicroCredits(sumMicro);
  }

  /**
   * Exports JSON-serializable state snapshot (preserving all policy parameters)
   * with optional Ed25519 signature over the canonical snapshot body.
   * @param {object} [options]
   * @param {crypto.KeyObject} [options.privateKey]
   * @param {string|Buffer|crypto.KeyObject} [options.publicKey]
   * @param {boolean} [options.omitBlindingSalt=false]
   * @returns {object}
   */
  exportState(options = {}) {
    const opts = options && typeof options === 'object' ? options : {};
    const accounts = [];
    for (const [nodeId, internal] of this._accountMicro.entries()) {
      accounts.push({
        nodeId,
        balance: fromMicroCredits(internal.balanceMicro),
        reserved: fromMicroCredits(internal.reservedMicro),
        totalEarned: fromMicroCredits(internal.totalEarnedMicro),
        totalSpent: fromMicroCredits(internal.totalSpentMicro),
        balanceMicro: internal.balanceMicro.toString(),
        reservedMicro: internal.reservedMicro.toString(),
        shardedReservedMicro: (internal.shardedReservedMicro || 0n).toString(),
        unshardedReservedMicro: (internal.unshardedReservedMicro || 0n).toString(),
        totalEarnedMicro: internal.totalEarnedMicro.toString(),
        totalSpentMicro: internal.totalSpentMicro.toString(),
        settledCount: internal.settledCount
      });
    }

    const escrows = [];
    for (const entry of this._escrowsById.values()) {
      escrows.push({
        escrowId: entry.escrowId,
        requesterId: entry.requesterId,
        shardId: entry.shardId,
        amount: fromMicroCredits(entry.amountMicro),
        amountMicro: entry.amountMicro.toString()
      });
    }

    const usedNonces = {};
    for (const [workerId, set] of this.usedNonces.entries()) {
      if (workerId === '__proto__' || workerId === 'constructor' || workerId === 'prototype') continue;
      Object.defineProperty(usedNonces, workerId, {
        value: Array.from(set),
        enumerable: true,
        writable: true,
        configurable: true
      });
    }

    const snapshot = {
      baseRatePerMs: this.baseRatePerMs,
      byteWeight: this.byteWeight,
      minCost: this.minCost,
      maxExecutionMs: this.maxExecutionMs,
      maxInputSize: this.maxInputSize,
      maxComplexityFactor: this.maxComplexityFactor,
      allowSelfSettle: this.allowSelfSettle,
      throwOnReplay: this.throwOnReplay,
      throwOnError: this.throwOnError,
      throwOnInvalidSignature: this.throwOnInvalidSignature,
      requireMetricBoundProof: this.requireMetricBoundProof,
      privacyMode: this.privacyMode,
      maxReplayEntries: this.maxReplayEntries,
      maxNoncesPerWorker: this.maxNoncesPerWorker,
      maxTrackedWorkers: this.maxTrackedWorkers,
      accounts,
      escrows,
      settledAttestations: Array.from(this.settledAttestations),
      settledShardProofs: Array.from(this._settledShardProofs),
      usedNonces,
      auditLog: this.auditLog.map((e) => clonePlainObjectSafe(e))
    };

    if (this.privacyMode === 'blinded' && !opts.omitBlindingSalt) {
      snapshot.auditBlindingSalt = this._auditBlindingSalt;
    }

    if (opts.privateKey) {
      const bodyBytes = Buffer.from(`open-side:v1:ledger-state:${canonicalJson(buildExportedStateBody(snapshot))}`, 'utf8');
      snapshot.stateSignature = crypto.sign(null, bodyBytes, opts.privateKey).toString('hex');
      const pubObj = opts.publicKey ? parseEd25519KeyObject(opts.publicKey) : crypto.createPublicKey(opts.privateKey);
      snapshot.stateSignerPublicKey = pubObj.export({ type: 'spki', format: 'der' }).toString('hex');
    }

    return snapshot;
  }

  /**
   * Reconstructs a ledger instance from an exported state snapshot, verifying optional
   * Ed25519 state signature and running verifyAuditLog().
   * @param {object} snapshot
   * @param {object} [options]
   * @returns {ProofOfComputeLedger}
   */
  static fromState(snapshot, options = {}) {
    if (!snapshot || typeof snapshot !== 'object') {
      throw new TypeError('Invalid ledger snapshot: must be a non-null object');
    }
    const opts = options && typeof options === 'object' ? options : {};

    if (snapshot.stateSignature !== undefined || opts.requireStateSignature === true) {
      if (typeof snapshot.stateSignature !== 'string' || !/^[0-9a-fA-F]{128}$/.test(snapshot.stateSignature)) {
        throw new Error('Invalid ledger snapshot: missing or malformed stateSignature');
      }
      const signerKey = opts.stateSignerPublicKey || snapshot.stateSignerPublicKey;
      if (!signerKey) {
        throw new Error('Invalid ledger snapshot: missing stateSignerPublicKey');
      }
      const pubObj = parseEd25519KeyObject(signerKey);
      const bodyBytes = Buffer.from(`open-side:v1:ledger-state:${canonicalJson(buildExportedStateBody(snapshot))}`, 'utf8');
      const sigBuf = Buffer.from(snapshot.stateSignature, 'hex');
      if (!crypto.verify(null, bodyBytes, pubObj, sigBuf)) {
        throw new Error('Invalid ledger snapshot: Ed25519 stateSignature verification failed');
      }
    }

    const ledger = new ProofOfComputeLedger({
      baseRatePerMs: snapshot.baseRatePerMs,
      byteWeight: snapshot.byteWeight,
      minCost: snapshot.minCost,
      maxExecutionMs: snapshot.maxExecutionMs,
      maxInputSize: snapshot.maxInputSize,
      ...(snapshot.maxComplexityFactor !== undefined ? { maxComplexityFactor: snapshot.maxComplexityFactor } : {}),
      ...(snapshot.allowSelfSettle !== undefined ? { allowSelfSettle: snapshot.allowSelfSettle } : {}),
      ...(snapshot.throwOnReplay !== undefined ? { throwOnReplay: snapshot.throwOnReplay } : {}),
      ...(snapshot.throwOnError !== undefined ? { throwOnError: snapshot.throwOnError } : {}),
      ...(snapshot.throwOnInvalidSignature !== undefined ? { throwOnInvalidSignature: snapshot.throwOnInvalidSignature } : {}),
      ...(snapshot.requireMetricBoundProof !== undefined ? { requireMetricBoundProof: snapshot.requireMetricBoundProof } : {}),
      ...(snapshot.privacyMode !== undefined ? { privacyMode: snapshot.privacyMode } : {}),
      ...(snapshot.auditBlindingSalt !== undefined ? { auditBlindingSalt: snapshot.auditBlindingSalt } : {}),
      ...(snapshot.maxReplayEntries !== undefined ? { maxReplayEntries: snapshot.maxReplayEntries } : {}),
      ...(snapshot.maxNoncesPerWorker !== undefined ? { maxNoncesPerWorker: snapshot.maxNoncesPerWorker } : {}),
      ...(snapshot.maxTrackedWorkers !== undefined ? { maxTrackedWorkers: snapshot.maxTrackedWorkers } : {}),
      accounts: snapshot.accounts,
      ...(snapshot.escrows !== undefined ? { escrows: snapshot.escrows } : {}),
      settledAttestations: snapshot.settledAttestations,
      settledShardProofs: snapshot.settledShardProofs,
      usedNonces: snapshot.usedNonces,
      auditLog: snapshot.auditLog,
      ...opts
    });

    const auditCheck = ledger.verifyAuditLog();
    if (!auditCheck.valid) {
      ledger._auditCorrupted = true;
      if (opts.strict === true || opts.throwOnInvalidAudit === true) {
        throw new Error(`Persisted auditLog integrity violation: ${auditCheck.error}`);
      }
    }

    return ledger;
  }
}

module.exports = {
  ProofOfComputeLedger,
  DoubleSpendAttemptError,
  InsufficientCreditBalanceError,
  UnknownAccountError,
  CreditOverflowError
};
