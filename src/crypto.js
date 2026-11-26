const crypto = require('node:crypto');

const DEFAULT_HKDF_SALT = 'open-side-hkdf-sha512-salt-v1';
const DEFAULT_HKDF_INFO = 'open-side:v1:aes-256-gcm:session-key';
const DEFAULT_X25519_HKDF_INFO = 'open-side:v1:x25519:session-key';
const DRIFT_TOLERANCE_MS = 60000;
const REPLAY_WINDOW_SIZE = 64;
const MAX_SLIDING_WINDOW_SIZE = 65536;
const DEFAULT_MAX_TRACKED_PEERS = 10000;
const DEFAULT_MAX_PEER_NONCE_FLOORS = 4096;
const MAX_HKDF_SHA512_KEYLEN = 255 * 64; // 16320 bytes per RFC 5869
const X25519_SPKI_PREFIX = Buffer.from('302a300506032b656e032100', 'hex');
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

function normalizeOptions(options) {
  return options && typeof options === 'object' && !Array.isArray(options) ? options : {};
}

function safeJsonReviver(key, value) {
  if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
    return undefined;
  }
  return value;
}

/**
 * Deterministic, collision-free canonical JSON serializer.
 * Sorts object keys and explicitly tags BigInt, Date, RegExp, Map, Set, ArrayBuffer, and TypedArrays.
 * Rejects circular references and non-finite numbers fail-closed with TypeError.
 * @param {any} obj
 * @param {WeakSet<object>} [seen]
 * @returns {string|undefined}
 */
function canonicalJson(obj, seen = new WeakSet()) {
  if (obj === undefined || typeof obj === 'function' || typeof obj === 'symbol') {
    return undefined;
  }
  if (obj === null || typeof obj !== 'object') {
    if (typeof obj === 'bigint') {
      return `{"$t":"BigInt","v":${JSON.stringify(obj.toString())}}`;
    }
    if (typeof obj === 'number') {
      if (!Number.isFinite(obj) || Number.isNaN(obj)) {
        throw new TypeError('Cannot serialize non-finite numbers in canonical JSON');
      }
      return Object.is(obj, -0) ? '0' : JSON.stringify(obj);
    }
    return JSON.stringify(obj);
  }

  if (seen.has(obj)) {
    throw new TypeError('Cannot serialize circular structure in canonical JSON');
  }
  seen.add(obj);

  try {
    if (obj instanceof Date) {
      const iso = Number.isNaN(obj.getTime()) ? 'Invalid Date' : obj.toISOString();
      return `{"$t":"Date","v":${JSON.stringify(iso)}}`;
    }
    if (obj instanceof RegExp) {
      return `{"$t":"RegExp","f":${JSON.stringify(obj.flags)},"s":${JSON.stringify(obj.source)}}`;
    }
    if (obj instanceof Map) {
      const entries = [];
      for (const [k, v] of obj.entries()) {
        const ck = canonicalJson(k, seen);
        const cv = canonicalJson(v, seen);
        entries.push(`[${ck === undefined ? 'null' : ck},${cv === undefined ? 'null' : cv}]`);
      }
      return `{"$t":"Map","e":[${entries.join(',')}]}`;
    }
    if (obj instanceof Set) {
      const vals = [];
      for (const v of obj.values()) {
        const cv = canonicalJson(v, seen);
        vals.push(cv === undefined ? 'null' : cv);
      }
      return `{"$t":"Set","v":[${vals.join(',')}]}`;
    }
    if (obj instanceof ArrayBuffer) {
      return `{"$t":"ArrayBuffer","v":${JSON.stringify(Buffer.from(obj).toString('hex'))}}`;
    }
    if (ArrayBuffer.isView(obj)) {
      const hex = Buffer.from(obj.buffer, obj.byteOffset, obj.byteLength).toString('hex');
      const kind = obj.constructor ? obj.constructor.name : 'TypedArray';
      return `{"$t":"Bytes","k":${JSON.stringify(kind)},"v":${JSON.stringify(hex)}}`;
    }
    if (Array.isArray(obj)) {
      return '[' + obj.map((item) => {
        const res = canonicalJson(item, seen);
        return res === undefined ? 'null' : res;
      }).join(',') + ']';
    }

    const keys = Object.keys(obj)
      .filter((k) => {
        const v = obj[k];
        return v !== undefined && typeof v !== 'function' && typeof v !== 'symbol';
      })
      .sort();

    return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalJson(obj[k], seen)).join(',') + '}';
  } finally {
    seen.delete(obj);
  }
}

function safeJsonStringify(value) {
  return canonicalJson(value);
}

function computeBoundAad(userAadBuf, timestamp, nonce, epoch) {
  const parts = [
    `ts=${timestamp}`,
    `nonce=${nonce}`,
    epoch !== undefined ? `epoch=${epoch}` : ''
  ];
  const metaStr = parts.filter(Boolean).join(';');
  const metaBuf = Buffer.from(metaStr, 'utf8');
  if (userAadBuf && userAadBuf.length > 0) {
    return Buffer.concat([metaBuf, Buffer.from(':', 'utf8'), userAadBuf]);
  }
  return metaBuf;
}

function countBigIntSetBits(n) {
  let b = n;
  let count = 0;
  while (b > 0n) {
    b &= (b - 1n);
    count += 1;
  }
  return count;
}

function normalizeHkdfInfo(infoOpt, defaultStr, epoch) {
  let infoStr = defaultStr;
  if (infoOpt !== undefined && infoOpt !== null) {
    infoStr = infoOpt;
  } else if (epoch !== undefined) {
    infoStr = `open-side-v1-session-key-epoch:${epoch}`;
  }
  let info = Buffer.isBuffer(infoStr) ? infoStr : Buffer.from(String(infoStr), 'utf8');
  // OpenSSL caps raw HKDF info at 1024 bytes; domain-separated SHA-512 digest preserves arbitrary-length info entropy.
  if (info.length > 1024) {
    info = Buffer.concat([
      Buffer.from('open-side:hkdf-info-sha512:', 'utf8'),
      crypto.createHash('sha512').update(info).digest()
    ]);
  }
  return info;
}

function parseEd25519PublicKey(publicKey) {
  if (!publicKey) {
    throw new TypeError('Invalid Ed25519 public key');
  }
  if (typeof publicKey === 'object' && typeof publicKey.export === 'function' && publicKey.type === 'public') {
    if (publicKey.asymmetricKeyType !== 'ed25519') {
      throw new TypeError(`Invalid key type: expected ed25519, got ${publicKey.asymmetricKeyType}`);
    }
    return publicKey;
  }
  if (typeof publicKey === 'string') {
    if (publicKey.startsWith('-----BEGIN')) {
      const obj = crypto.createPublicKey(publicKey);
      if (obj.asymmetricKeyType !== 'ed25519') {
        throw new TypeError(`Invalid key type: expected ed25519, got ${obj.asymmetricKeyType}`);
      }
      return obj;
    }
    if (!/^[0-9a-fA-F]+$/.test(publicKey) || publicKey.length % 2 !== 0) {
      throw new TypeError('Invalid Ed25519 public key hex');
    }
    const buf = Buffer.from(publicKey, 'hex');
    return parseEd25519PublicKey(buf);
  }
  if (Buffer.isBuffer(publicKey)) {
    if (publicKey.length === 32) {
      return crypto.createPublicKey({
        key: Buffer.concat([ED25519_SPKI_PREFIX, publicKey]),
        format: 'der',
        type: 'spki'
      });
    }
    const obj = crypto.createPublicKey({ key: publicKey, format: 'der', type: 'spki' });
    if (obj.asymmetricKeyType !== 'ed25519') {
      throw new TypeError(`Invalid key type: expected ed25519, got ${obj.asymmetricKeyType}`);
    }
    return obj;
  }
  throw new TypeError('Invalid Ed25519 public key format');
}

function parseX25519PublicKey(publicKey) {
  if (!publicKey) {
    throw new TypeError('Invalid X25519 public key');
  }
  let keyObj;
  if (typeof publicKey === 'object' && typeof publicKey.export === 'function' && publicKey.type === 'public') {
    keyObj = publicKey;
  } else if (typeof publicKey === 'string') {
    if (publicKey.startsWith('-----BEGIN')) {
      keyObj = crypto.createPublicKey(publicKey);
    } else if (/^[0-9a-fA-F]{64}$/.test(publicKey)) {
      const raw = Buffer.from(publicKey, 'hex');
      if (raw.every((b) => b === 0)) {
        throw new Error('Invalid X25519 public key: low-order all-zero point rejected');
      }
      keyObj = crypto.createPublicKey({
        key: Buffer.concat([X25519_SPKI_PREFIX, raw]),
        format: 'der',
        type: 'spki'
      });
    } else if (/^[0-9a-fA-F]{88}$/.test(publicKey)) {
      keyObj = crypto.createPublicKey({
        key: Buffer.from(publicKey, 'hex'),
        format: 'der',
        type: 'spki'
      });
    } else {
      throw new TypeError('Invalid X25519 public key hex format');
    }
  } else if (Buffer.isBuffer(publicKey)) {
    if (publicKey.length === 32) {
      if (publicKey.every((b) => b === 0)) {
        throw new Error('Invalid X25519 public key: low-order all-zero point rejected');
      }
      keyObj = crypto.createPublicKey({
        key: Buffer.concat([X25519_SPKI_PREFIX, publicKey]),
        format: 'der',
        type: 'spki'
      });
    } else {
      keyObj = crypto.createPublicKey({ key: publicKey, format: 'der', type: 'spki' });
    }
  } else {
    throw new TypeError('Invalid X25519 public key format');
  }

  if (keyObj.asymmetricKeyType !== 'x25519') {
    throw new TypeError(`Invalid key type: expected x25519, got ${keyObj.asymmetricKeyType}`);
  }
  const spki = keyObj.export({ type: 'spki', format: 'der' });
  const rawBytes = spki.subarray(-32);
  if (rawBytes.every((b) => b === 0)) {
    throw new Error('Invalid X25519 public key: low-order all-zero point rejected');
  }
  return { keyObj, rawBytes };
}

class MeshCryptoEngine {
  constructor(options = {}) {
    const opts = normalizeOptions(options);
    this.curve = opts.curve || 'prime256v1';
    this.ecdh = crypto.createECDH(this.curve);
    this.publicKey = this.ecdh.generateKeys('hex');
    this.nodeId = crypto.createHash('sha256').update(this.publicKey).digest('hex').slice(0, 40);

    // Ed25519 identity keypair
    const idKp = crypto.generateKeyPairSync('ed25519');
    this.identityPrivateKey = idKp.privateKey;
    this.identityPublicKey = idKp.publicKey;
    this.identityPublicKeyDer = idKp.publicKey.export({ type: 'spki', format: 'der' });
    this.identityPublicKeyHex = this.identityPublicKeyDer.toString('hex');

    this.outboundNonce = 1;
    this.peerOutboundNonces = new Map();

    if (opts.maxTimeDriftMs !== undefined) {
      if (typeof opts.maxTimeDriftMs !== 'number' || !Number.isFinite(opts.maxTimeDriftMs) || opts.maxTimeDriftMs <= 0) {
        throw new RangeError('Invalid maxTimeDriftMs: must be a positive finite number');
      }
      this.maxTimeDriftMs = opts.maxTimeDriftMs;
    } else {
      this.maxTimeDriftMs = DRIFT_TOLERANCE_MS;
    }

    if (opts.slidingWindowSize !== undefined) {
      if (
        !Number.isSafeInteger(opts.slidingWindowSize) ||
        opts.slidingWindowSize <= 0 ||
        opts.slidingWindowSize > MAX_SLIDING_WINDOW_SIZE
      ) {
        throw new RangeError(`Invalid slidingWindowSize: must be a positive safe integer <= ${MAX_SLIDING_WINDOW_SIZE}`);
      }
      this.slidingWindowSize = opts.slidingWindowSize;
    } else {
      this.slidingWindowSize = REPLAY_WINDOW_SIZE;
    }

    if (opts.maxTrackedPeers !== undefined) {
      if (!Number.isSafeInteger(opts.maxTrackedPeers) || opts.maxTrackedPeers <= 0) {
        throw new RangeError('Invalid maxTrackedPeers: must be a positive safe integer');
      }
      this.maxTrackedPeers = opts.maxTrackedPeers;
    } else {
      this.maxTrackedPeers = DEFAULT_MAX_TRACKED_PEERS;
    }

    if (opts.maxPeerNonceFloors !== undefined) {
      if (!Number.isSafeInteger(opts.maxPeerNonceFloors) || opts.maxPeerNonceFloors <= 0) {
        throw new RangeError('Invalid maxPeerNonceFloors: must be a positive safe integer');
      }
      this.maxPeerNonceFloors = opts.maxPeerNonceFloors;
    } else {
      this.maxPeerNonceFloors = DEFAULT_MAX_PEER_NONCE_FLOORS;
    }

    this.allowOutOfOrder = typeof opts.allowOutOfOrder === 'boolean' ? opts.allowOutOfOrder : true;
    this.peerReplayStates = new Map();
    this.peerNonceFloors = new Map();
    this.inboundNonces = this.peerReplayStates;
    this.peerReplayWindows = this.peerReplayStates;
    this.replayWindows = this.peerReplayStates;
    this.throwOnError = Boolean(opts.throwOnError);
    this._now = typeof opts.now === 'function' ? opts.now : () => Date.now();
  }

  /**
   * Generates a fresh forward-secret ephemeral X25519 keypair for a single session or rekey epoch.
   * @returns {{ publicKey: string, publicKeyBuffer: Buffer, publicKeyObject: crypto.KeyObject, privateKey: crypto.KeyObject, spkiHex: string }}
   */
  generateEphemeralX25519() {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('x25519');
    const spkiDer = publicKey.export({ type: 'spki', format: 'der' });
    const rawBuf = Buffer.from(spkiDer.subarray(-32));
    return {
      publicKey: rawBuf.toString('hex'),
      publicKeyBuffer: rawBuf,
      publicKeyObject: publicKey,
      privateKey,
      spkiHex: spkiDer.toString('hex')
    };
  }

  /**
   * Derives a forward-secret symmetric session key using ephemeral X25519 ECDH + HKDF-SHA512.
   * Rejects self-reflection and low-order all-zero contributory secrets fail-closed, and zeroizes the raw secret.
   * @param {crypto.KeyObject|Buffer|string} localPrivateKey
   * @param {crypto.KeyObject|Buffer|string} peerEphemeralPublicKey
   * @param {object} [options]
   * @returns {Buffer}
   */
  deriveX25519SessionKey(localPrivateKey, peerEphemeralPublicKey, options = {}) {
    const opts = normalizeOptions(options);
    const keylen = opts.keylen !== undefined ? opts.keylen : 32;
    if (!Number.isSafeInteger(keylen) || keylen <= 0 || keylen > MAX_HKDF_SHA512_KEYLEN) {
      throw new RangeError(`Invalid key length: must be an integer between 1 and ${MAX_HKDF_SHA512_KEYLEN}`);
    }
    if (opts.epoch !== undefined) {
      if (typeof opts.epoch !== 'number' || !Number.isSafeInteger(opts.epoch) || opts.epoch < 0) {
        throw new TypeError('Invalid epoch: must be a non-negative safe integer');
      }
    }

    let privKeyObj;
    if (
      localPrivateKey &&
      typeof localPrivateKey === 'object' &&
      typeof localPrivateKey.export === 'function' &&
      localPrivateKey.type === 'private'
    ) {
      privKeyObj = localPrivateKey;
    } else if (typeof localPrivateKey === 'string' && localPrivateKey.startsWith('-----BEGIN')) {
      privKeyObj = crypto.createPrivateKey(localPrivateKey);
    } else if (Buffer.isBuffer(localPrivateKey)) {
      privKeyObj = crypto.createPrivateKey({ key: localPrivateKey, format: 'der', type: 'pkcs8' });
    } else {
      throw new TypeError('Invalid localPrivateKey: expected X25519 private KeyObject');
    }
    if (privKeyObj.asymmetricKeyType !== 'x25519') {
      throw new TypeError(`Invalid localPrivateKey type: expected x25519, got ${privKeyObj.asymmetricKeyType}`);
    }

    const { keyObj: peerPubObj, rawBytes: peerPubRaw } = parseX25519PublicKey(peerEphemeralPublicKey);
    const localPubRaw = crypto.createPublicKey(privKeyObj).export({ type: 'spki', format: 'der' }).subarray(-32);
    if (localPubRaw.equals(peerPubRaw)) {
      throw new Error('Key derivation failed: cannot derive X25519 session key with self ephemeral key');
    }

    let rawSecret;
    try {
      rawSecret = crypto.diffieHellman({ privateKey: privKeyObj, publicKey: peerPubObj });
      if (!Buffer.isBuffer(rawSecret) || rawSecret.length !== 32 || rawSecret.every((b) => b === 0)) {
        throw new Error('X25519 shared secret is all-zero / non-contributory');
      }

      const salt = (opts.salt !== undefined && opts.salt !== null)
        ? (Buffer.isBuffer(opts.salt) ? opts.salt : Buffer.from(String(opts.salt), 'utf8'))
        : Buffer.from(DEFAULT_HKDF_SALT, 'utf8');
      const info = normalizeHkdfInfo(opts.info, DEFAULT_X25519_HKDF_INFO, opts.epoch);
      const derivedArrayBuffer = crypto.hkdfSync('sha512', rawSecret, salt, info, keylen);
      return Buffer.from(derivedArrayBuffer);
    } finally {
      if (rawSecret && Buffer.isBuffer(rawSecret)) {
        rawSecret.fill(0);
      }
    }
  }

  /**
   * Signs a handshake or channel-binding transcript using domain-separated Ed25519.
   * @param {string|Buffer|object} transcript
   * @param {crypto.KeyObject} [privateKey=this.identityPrivateKey]
   * @returns {string} 128-char hex Ed25519 signature
   */
  signTranscript(transcript, privateKey = this.identityPrivateKey) {
    if (transcript === undefined || transcript === null) {
      throw new TypeError('Invalid transcript: must be non-null');
    }
    const body = Buffer.isBuffer(transcript)
      ? transcript
      : Buffer.from(typeof transcript === 'string' ? transcript : canonicalJson(transcript), 'utf8');
    const domainPayload = Buffer.concat([Buffer.from('open-side:v1:transcript:', 'utf8'), body]);
    return crypto.sign(null, domainPayload, privateKey).toString('hex');
  }

  /**
   * Verifies a domain-separated Ed25519 transcript signature.
   * @param {string|Buffer|object} transcript
   * @param {string|Buffer} signatureHexOrBuf
   * @param {crypto.KeyObject|string|Buffer} [publicKey=this.identityPublicKey]
   * @returns {boolean}
   */
  verifyTranscript(transcript, signatureHexOrBuf, publicKey = this.identityPublicKey) {
    try {
      if (transcript === undefined || transcript === null) return false;
      const body = Buffer.isBuffer(transcript)
        ? transcript
        : Buffer.from(typeof transcript === 'string' ? transcript : canonicalJson(transcript), 'utf8');
      const domainPayload = Buffer.concat([Buffer.from('open-side:v1:transcript:', 'utf8'), body]);

      let sigBuf;
      if (Buffer.isBuffer(signatureHexOrBuf)) {
        if (signatureHexOrBuf.length !== 64) return false;
        sigBuf = signatureHexOrBuf;
      } else if (typeof signatureHexOrBuf === 'string' && /^[0-9a-fA-F]{128}$/.test(signatureHexOrBuf)) {
        sigBuf = Buffer.from(signatureHexOrBuf, 'hex');
      } else {
        return false;
      }

      const pubKeyObj = parseEd25519PublicKey(publicKey);
      return crypto.verify(null, domainPayload, pubKeyObj, sigBuf);
    } catch {
      return false;
    }
  }

  /**
   * Derives an unlinkable epoch-blinded peer ID (40-char hex) for privacy-preserving discovery/routing.
   * @param {string|Buffer} epochSalt
   * @param {number|string} [bucket=0]
   * @returns {string} 40-char hex blinded peer ID
   */
  deriveBlindedPeerId(epochSalt, bucket = 0) {
    if (
      (typeof epochSalt !== 'string' || epochSalt.length === 0) &&
      (!Buffer.isBuffer(epochSalt) || epochSalt.length === 0)
    ) {
      throw new TypeError('Invalid epochSalt: must be a non-empty string or Buffer');
    }
    const validBucket =
      (typeof bucket === 'number' && Number.isSafeInteger(bucket) && bucket >= 0) ||
      (typeof bucket === 'string' && bucket.length > 0);
    if (!validBucket) {
      throw new TypeError('Invalid bucket: must be a non-negative safe integer or non-empty string');
    }
    const key = Buffer.isBuffer(epochSalt) ? epochSalt : Buffer.from(epochSalt, 'utf8');
    const data = Buffer.concat([
      Buffer.from('open-side:v1:blinded-peer-id:', 'utf8'),
      this.identityPublicKeyDer,
      Buffer.from(`:${String(bucket)}`, 'utf8')
    ]);
    return crypto.createHmac('sha256', key).update(data).digest('hex').slice(0, 40);
  }

  /**
   * Validates EC public key hex formatting and decodes exact bytes prior to ECDH operations.
   * Rejects non-hex characters, trailing garbage, wrong lengths, and malformed prefixes.
   * @param {string} peerPublicKeyHex
   * @returns {Buffer}
   * @private
   */
  _decodePeerPublicKeyHex(peerPublicKeyHex) {
    if (typeof peerPublicKeyHex !== 'string' || !peerPublicKeyHex) {
      throw new TypeError('Invalid peer public key: must be a valid hex string');
    }

    if (peerPublicKeyHex.toLowerCase() === this.publicKey.toLowerCase()) {
      throw new Error('Key derivation failed: cannot derive key with self public key (self-reflection rejected)');
    }

    const expectedHexLen = this.publicKey.length;
    if (
      peerPublicKeyHex.length !== expectedHexLen ||
      !/^[0-9a-fA-F]+$/.test(peerPublicKeyHex) ||
      (this.publicKey.startsWith('04') && !peerPublicKeyHex.startsWith('04'))
    ) {
      throw new Error('Key derivation failed: invalid elliptic curve public key (malformed key format, prefix, or length)');
    }

    return Buffer.from(peerPublicKeyHex, 'hex');
  }

  /**
   * Strictly validates a peer EC public key against formatting rules and the active curve.
   * @param {string} peerPublicKeyHex
   * @returns {boolean}
   */
  validatePublicKey(peerPublicKeyHex) {
    const pubKeyBuf = this._decodePeerPublicKeyHex(peerPublicKeyHex);
    let secret;
    try {
      secret = this.ecdh.computeSecret(pubKeyBuf);
    } catch (err) {
      throw new Error(`Key derivation failed: invalid elliptic curve public key (${err.message})`);
    } finally {
      if (secret && Buffer.isBuffer(secret)) {
        secret.fill(0);
      }
    }
    return true;
  }

  /**
   * Baseline shared key derivation (SHA-256 digest of ECDH secret).
   * Zeroizes raw ECDH secret after hashing to prevent key retention in memory.
   * @param {string} peerPublicKeyHex
   * @returns {Buffer} 32-byte shared key buffer
   */
  deriveSharedKey(peerPublicKeyHex) {
    const pubKeyBuf = this._decodePeerPublicKeyHex(peerPublicKeyHex);
    let rawSecret;
    try {
      rawSecret = this.ecdh.computeSecret(pubKeyBuf);
      return crypto.createHash('sha256').update(rawSecret).digest();
    } catch (err) {
      throw new Error(`Key derivation failed: invalid elliptic curve public key (${err.message})`);
    } finally {
      if (rawSecret && Buffer.isBuffer(rawSecret)) {
        rawSecret.fill(0);
      }
    }
  }

  /**
   * HKDF-SHA512 session key derivation and epoch rotation.
   * Derives a fresh symmetric key from ECDH shared secret using HKDF-SHA512.
   * Zeroizes raw ECDH secret after derivation to prevent key retention in memory.
   * @param {string} peerPublicKeyHex
   * @param {object} [options]
   * @param {Buffer|string} [options.salt]
   * @param {Buffer|string} [options.info]
   * @param {number} [options.keylen=32]
   * @param {number} [options.epoch]
   * @returns {Buffer} Derived symmetric key
   */
  deriveSessionKey(peerPublicKeyHex, options = {}) {
    const pubKeyBuf = this._decodePeerPublicKeyHex(peerPublicKeyHex);
    const opts = normalizeOptions(options);
    const keylen = opts.keylen !== undefined ? opts.keylen : 32;
    if (!Number.isSafeInteger(keylen) || keylen <= 0 || keylen > MAX_HKDF_SHA512_KEYLEN) {
      throw new RangeError(`Invalid key length: must be an integer between 1 and ${MAX_HKDF_SHA512_KEYLEN}`);
    }
    if (opts.epoch !== undefined) {
      if (typeof opts.epoch !== 'number' || !Number.isSafeInteger(opts.epoch) || opts.epoch < 0) {
        throw new TypeError('Invalid epoch: must be a non-negative safe integer');
      }
    }

    let rawSecret;
    try {
      try {
        rawSecret = this.ecdh.computeSecret(pubKeyBuf);
      } catch (err) {
        throw new Error(`Key derivation failed: invalid elliptic curve public key (${err.message})`);
      }

      const salt = (opts.salt !== undefined && opts.salt !== null)
        ? (Buffer.isBuffer(opts.salt) ? opts.salt : Buffer.from(String(opts.salt), 'utf8'))
        : Buffer.from(DEFAULT_HKDF_SALT, 'utf8');

      const info = normalizeHkdfInfo(opts.info, DEFAULT_HKDF_INFO, opts.epoch);
      const derivedArrayBuffer = crypto.hkdfSync('sha512', rawSecret, salt, info, keylen);
      return Buffer.from(derivedArrayBuffer);
    } finally {
      if (rawSecret && Buffer.isBuffer(rawSecret)) {
        rawSecret.fill(0);
      }
    }
  }

  /**
   * Allocates the next monotonic outbound nonce for a specific peer (LRU-capped) or the global counter.
   * @param {string} [peerId]
   * @returns {number}
   * @private
   */
  _nextOutboundNonce(peerId) {
    if (typeof peerId === 'string' && peerId.length > 0) {
      let next = this.peerOutboundNonces.get(peerId);
      if (next === undefined) {
        while (this.peerOutboundNonces.size >= this.maxTrackedPeers) {
          const oldest = this.peerOutboundNonces.keys().next().value;
          if (oldest === undefined) break;
          this.peerOutboundNonces.delete(oldest);
        }
        next = 1;
      } else {
        this.peerOutboundNonces.delete(peerId);
      }
      if (next >= Number.MAX_SAFE_INTEGER) {
        throw new RangeError('Nonce overflow: per-peer outbound nonce counter reached maximum safe integer, key rotation required');
      }
      this.peerOutboundNonces.set(peerId, next + 1);
      return next;
    }

    if (this.outboundNonce >= Number.MAX_SAFE_INTEGER) {
      throw new RangeError('Nonce overflow: outbound nonce counter reached maximum safe integer, key rotation required');
    }
    return this.outboundNonce++;
  }

  /**
   * Authenticated AES-256-GCM encryption with 12-byte random IV, 16-byte authTag,
   * per-peer or global monotonic sequence nonces, and optional AAD binding.
   * @param {any} payloadObj
   * @param {Buffer} sharedKeyBuffer
   * @param {object} [options]
   * @returns {{ iv: string, authTag: string, ciphertext: string, timestamp: number, nonce: number, epoch?: number }}
   */
  encryptShard(payloadObj, sharedKeyBuffer, options = {}) {
    if (payloadObj === undefined) {
      throw new TypeError('Invalid payload: payloadObj must be defined');
    }
    if (!Buffer.isBuffer(sharedKeyBuffer) || sharedKeyBuffer.length !== 32) {
      throw new TypeError('Invalid key: sharedKeyBuffer must be a 32-byte Buffer');
    }

    const opts = normalizeOptions(options);
    if (opts.epoch !== undefined) {
      if (typeof opts.epoch !== 'number' || !Number.isSafeInteger(opts.epoch) || opts.epoch < 0) {
        throw new TypeError('Invalid epoch: must be a non-negative safe integer');
      }
    }
    let serialized;
    try {
      serialized = safeJsonStringify(payloadObj);
    } catch {
      throw new TypeError('Invalid payload: payloadObj must be JSON-serializable');
    }
    if (typeof serialized !== 'string') {
      throw new TypeError('Invalid payload: payloadObj must be JSON-serializable');
    }

    let nonce = opts.nonce;
    if (nonce === undefined) {
      const targetPeer = typeof opts.peerId === 'string' && opts.peerId
        ? opts.peerId
        : (typeof opts.recipientId === 'string' && opts.recipientId ? opts.recipientId : undefined);
      nonce = this._nextOutboundNonce(targetPeer);
    } else {
      if (typeof nonce !== 'number' || !Number.isSafeInteger(nonce) || nonce <= 0) {
        throw new TypeError('Invalid nonce: must be a positive safe integer');
      }
    }

    let timestamp;
    if (opts.timestamp !== undefined) {
      if (typeof opts.timestamp !== 'number' || !Number.isSafeInteger(opts.timestamp) || opts.timestamp <= 0) {
        throw new TypeError('Invalid timestamp: must be a positive safe integer');
      }
      timestamp = opts.timestamp;
    } else {
      timestamp = this._now();
    }

    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', sharedKeyBuffer, iv, { authTagLength: 16 });

    let aadBuf = null;
    if (opts.aad !== undefined && opts.aad !== null && opts.aad !== '') {
      aadBuf = Buffer.isBuffer(opts.aad) ? opts.aad : Buffer.from(String(opts.aad), 'utf8');
      if (aadBuf.length === 0) {
        aadBuf = null;
      }
    }

    const combinedAad = computeBoundAad(aadBuf, timestamp, nonce, opts.epoch);
    cipher.setAAD(combinedAad);

    let encrypted = cipher.update(serialized, 'utf8', 'hex');
    encrypted += cipher.final('hex');

    const packet = {
      iv: iv.toString('hex'),
      authTag: cipher.getAuthTag().toString('hex'),
      ciphertext: encrypted,
      timestamp,
      nonce
    };

    if (opts.epoch !== undefined) {
      packet.epoch = opts.epoch;
    }
    if (aadBuf && opts.exposeAad === true) {
      packet.aad = aadBuf.toString('hex');
    }

    return packet;
  }

  /**
   * Authenticated AES-256-GCM decryption with strict validation, fail-closed tamper detection,
   * explicit AAD enforcement (never trusts wire packet.aad implicitly), and optional anti-replay validation.
   * @param {object} encryptedPacket
   * @param {Buffer} sharedKeyBuffer
   * @param {object} [options]
   * @returns {any} Decrypted payload object
   */
  decryptShard(encryptedPacket, sharedKeyBuffer, options = {}) {
    if (!encryptedPacket || typeof encryptedPacket !== 'object' || Array.isArray(encryptedPacket)) {
      throw new TypeError('Invalid packet: encryptedPacket must be a non-null object');
    }
    if (!Buffer.isBuffer(sharedKeyBuffer) || sharedKeyBuffer.length !== 32) {
      throw new TypeError('Invalid key: sharedKeyBuffer must be a 32-byte Buffer');
    }

    const opts = normalizeOptions(options);
    if (opts.epoch !== undefined) {
      if (typeof opts.epoch !== 'number' || !Number.isSafeInteger(opts.epoch) || opts.epoch < 0) {
        throw new TypeError('Invalid epoch: must be a non-negative safe integer');
      }
      if (encryptedPacket.epoch !== undefined && encryptedPacket.epoch !== opts.epoch) {
        throw new Error(`Epoch mismatch: expected ${opts.epoch}, got ${encryptedPacket.epoch}`);
      }
    }

    // Strict validation of IV (12 bytes = 24 hex characters)
    if (typeof encryptedPacket.iv !== 'string' || !/^[0-9a-fA-F]{24}$/.test(encryptedPacket.iv)) {
      throw new Error('Invalid packet: malformed IV (must be 24-character hex string / 12 bytes)');
    }

    // Strict validation of AuthTag (16 bytes = 32 hex characters)
    if (typeof encryptedPacket.authTag !== 'string' || !/^[0-9a-fA-F]{32}$/.test(encryptedPacket.authTag)) {
      throw new Error('Invalid packet: malformed authTag (must be 32-character hex string / 16 bytes)');
    }

    // Strict validation of Ciphertext
    if (typeof encryptedPacket.ciphertext !== 'string' || encryptedPacket.ciphertext.length === 0 || !/^[0-9a-fA-F]*$/.test(encryptedPacket.ciphertext) || encryptedPacket.ciphertext.length % 2 !== 0) {
      throw new Error('Invalid packet: malformed ciphertext (must be non-empty even-length hex string)');
    }

    // Validate wire AAD formatting if present, but NEVER trust encryptedPacket.aad when opts.aad is omitted
    if (encryptedPacket.aad !== undefined) {
      if (typeof encryptedPacket.aad !== 'string' || encryptedPacket.aad.length === 0 || !/^[0-9a-fA-F]*$/.test(encryptedPacket.aad) || encryptedPacket.aad.length % 2 !== 0) {
        throw new Error('Invalid packet: malformed AAD (must be non-empty even-length hex string)');
      }
      if (opts.aad === undefined) {
        throw new Error('Decryption failed: packet carries AAD metadata but caller did not supply expected options.aad');
      }
    }

    let decipher;
    try {
      decipher = crypto.createDecipheriv(
        'aes-256-gcm',
        sharedKeyBuffer,
        Buffer.from(encryptedPacket.iv, 'hex'),
        { authTagLength: 16 }
      );
      decipher.setAuthTag(Buffer.from(encryptedPacket.authTag, 'hex'));

      let userAadBuf = null;
      if (opts.aad !== undefined && opts.aad !== null) {
        const b = Buffer.isBuffer(opts.aad) ? opts.aad : Buffer.from(String(opts.aad), 'utf8');
        if (b.length > 0) userAadBuf = b;
      }

      const packetEpoch = encryptedPacket.epoch !== undefined ? encryptedPacket.epoch : opts.epoch;
      const combinedAad = computeBoundAad(userAadBuf, encryptedPacket.timestamp, encryptedPacket.nonce, packetEpoch);
      decipher.setAAD(combinedAad);
    } catch (err) {
      throw new Error(`Decryption initialization failed: ${err.message}`);
    }

    let decrypted;
    try {
      decrypted = decipher.update(encryptedPacket.ciphertext, 'hex', 'utf8');
      decrypted += decipher.final('utf8');
    } catch {
      throw new Error('Decryption failed: authentication tag verification failed / corrupted ciphertext');
    }

    let parsed;
    try {
      parsed = JSON.parse(decrypted, safeJsonReviver);
    } catch (err) {
      throw new Error(`Decryption failed: invalid JSON payload in decrypted ciphertext (${err.message})`);
    }

    // Auth-before-replay: validate and commit anti-replay nonces ONLY after successful GCM authentication
    if (opts.validateReplay) {
      const senderId = opts.senderId;
      if (typeof senderId !== 'string' || !senderId) {
        throw new Error('Anti-replay validation failed: senderId is required for replay validation');
      }
      const replayEvaluation = this._evaluateWirePacket(encryptedPacket, senderId, opts);
      if (!replayEvaluation.ok) {
        throw new Error('Anti-replay validation failed: ' + replayEvaluation.error.message);
      }
      replayEvaluation.commit();
    }

    return parsed;
  }

  /**
   * Stores a peer nonce floor in the bounded LRU peerNonceFloors map.
   * @private
   */
  _setPeerNonceFloor(peerNodeId, floor, minEpoch = 0) {
    const existing = this.peerNonceFloors.get(peerNodeId);
    const prevFloor = existing ? existing.floor : 0;
    const prevEpoch = existing ? existing.minEpoch : 0;
    if (existing) {
      this.peerNonceFloors.delete(peerNodeId);
    } else {
      while (this.peerNonceFloors.size >= this.maxPeerNonceFloors) {
        const oldestKey = this.peerNonceFloors.keys().next().value;
        if (oldestKey === undefined) break;
        this.peerNonceFloors.delete(oldestKey);
      }
    }
    this.peerNonceFloors.set(peerNodeId, {
      floor: Math.max(prevFloor, floor),
      minEpoch: Math.max(prevEpoch, minEpoch)
    });
  }

  _getPeerFloorRecord(peerNodeId) {
    const rec = this.peerNonceFloors.get(peerNodeId);
    if (!rec) return null;
    // Refresh LRU on lookup
    this.peerNonceFloors.delete(peerNodeId);
    this.peerNonceFloors.set(peerNodeId, rec);
    return rec;
  }

  /**
   * Retrieves or creates bounded LRU peer replay state with BigInt sliding bitmask.
   * When restoring from an evicted floor, marks all nonces <= initialFloor as closed
   * so post-eviction replay below the evicted high-water mark is impossible.
   * @param {string} peerNodeId
   * @param {number} windowSize
   * @private
   */
  _getOrCreatePeerReplayState(peerNodeId, windowSize) {
    let state = this.peerReplayStates.get(peerNodeId);
    if (state) {
      this.peerReplayStates.delete(peerNodeId);
      this.peerReplayStates.set(peerNodeId, state);
      return state;
    }

    while (this.peerReplayStates.size >= this.maxTrackedPeers) {
      const oldestPeerId = this.peerReplayStates.keys().next().value;
      if (oldestPeerId === undefined) break;
      const evictedState = this.peerReplayStates.get(oldestPeerId);
      if (evictedState && (evictedState.maxNonce > 0 || evictedState.minEpoch > 0)) {
        this._setPeerNonceFloor(oldestPeerId, evictedState.maxNonce, evictedState.minEpoch);
      }
      this.peerReplayStates.delete(oldestPeerId);
    }

    const floorRec = this._getPeerFloorRecord(peerNodeId);
    const initialFloor = floorRec ? floorRec.floor : 0;
    const initialEpoch = floorRec ? floorRec.minEpoch : 0;
    // Pre-fill all window bits up to initialFloor so evicted nonces can never be replayed
    const initialBitmap = initialFloor > 0 ? ((1n << BigInt(windowSize)) - 1n) : 0n;
    state = {
      maxNonce: initialFloor,
      lastNonce: initialFloor,
      bitmap: initialBitmap,
      windowSize,
      minEpoch: initialEpoch
    };
    this.peerReplayStates.set(peerNodeId, state);
    return state;
  }

  /**
   * Advances and prunes the O(1) BigInt sliding bitmask replay window.
   * @private
   */
  _advanceAndPruneReplayWindow(state, nonce, windowSize) {
    const prevMax = state.maxNonce;
    const prevWindowSize = state.windowSize;
    state.windowSize = windowSize;

    const windowMask = (1n << BigInt(windowSize)) - 1n;

    if (nonce > prevMax) {
      const shift = nonce - prevMax;
      if (shift >= windowSize) {
        state.bitmap = 1n;
      } else {
        state.bitmap = ((state.bitmap << BigInt(shift)) | 1n) & windowMask;
      }
      state.maxNonce = nonce;
    } else {
      const offset = prevMax - nonce;
      if (offset < windowSize) {
        if (windowSize < prevWindowSize) {
          state.bitmap &= windowMask;
        }
        state.bitmap |= (1n << BigInt(offset));
      }
    }
  }

  /**
   * Pure read-only evaluation of timestamp drift, epoch binding, and anti-replay nonce state.
   * Returns a commit closure so callers can defer state mutation until authentication succeeds.
   * @private
   */
  _evaluateWirePacket(packet, peerNodeId, options = {}) {
    if (!packet || typeof packet !== 'object' || Array.isArray(packet)) {
      return { ok: false, error: new TypeError('Invalid wire packet: must be a non-null object') };
    }
    if (typeof peerNodeId !== 'string' || !peerNodeId) {
      return { ok: false, error: new TypeError('Invalid peerNodeId: must be a non-empty string') };
    }

    const opts = normalizeOptions(options);

    // 0. Epoch validation (when supplied)
    let packetEpoch;
    if (packet.epoch !== undefined) {
      if (typeof packet.epoch !== 'number' || !Number.isSafeInteger(packet.epoch) || packet.epoch < 0) {
        return { ok: false, error: new TypeError('Invalid packet epoch: must be a non-negative safe integer') };
      }
      packetEpoch = packet.epoch;
    }
    if (opts.epoch !== undefined) {
      if (typeof opts.epoch !== 'number' || !Number.isSafeInteger(opts.epoch) || opts.epoch < 0) {
        return { ok: false, error: new TypeError('Invalid epoch: must be a non-negative safe integer') };
      }
      if (packetEpoch !== undefined && packetEpoch !== opts.epoch) {
        return { ok: false, error: new Error(`Epoch mismatch: expected ${opts.epoch}, got ${packetEpoch}`) };
      }
    }

    // 1. Timestamp validation (Anti-Drift & NaN Guard)
    const timestamp = packet.timestamp;
    if (typeof timestamp !== 'number' || !Number.isFinite(timestamp) || Number.isNaN(timestamp)) {
      return { ok: false, error: new TypeError('Invalid timestamp: must be a finite number') };
    }
    if (!Number.isSafeInteger(timestamp) || timestamp <= 0) {
      return { ok: false, error: new RangeError('Invalid timestamp: must be a positive safe integer') };
    }

    let maxDrift = this.maxTimeDriftMs;
    if (opts.maxDriftMs !== undefined) {
      maxDrift = opts.maxDriftMs;
    } else if (opts.maxTimeDriftMs !== undefined) {
      maxDrift = opts.maxTimeDriftMs;
    }
    if (typeof maxDrift !== 'number' || !Number.isFinite(maxDrift) || maxDrift <= 0) {
      return { ok: false, error: new RangeError('Invalid maxDriftMs: must be a positive finite number') };
    }

    const now = this._now();
    const drift = now - timestamp;
    if (drift > maxDrift) {
      return { ok: false, error: new Error(`Timestamp expired: packet timestamp is ${drift}ms in the past (exceeds ${maxDrift}ms tolerance)`) };
    }
    if (drift < -maxDrift) {
      return { ok: false, error: new Error(`Timestamp invalid: packet timestamp is ${-drift}ms in the future (exceeds ${maxDrift}ms tolerance)`) };
    }

    // 2. Nonce validation (Required positive safe integer; Strict Monotonic or BigInt Sliding Replay Window)
    const nonce = packet.nonce;
    if (typeof nonce !== 'number' || !Number.isSafeInteger(nonce) || nonce <= 0) {
      return { ok: false, error: new TypeError('Invalid nonce: must be a positive safe integer') };
    }

    const strict = opts.strictMonotonic !== undefined
      ? Boolean(opts.strictMonotonic)
      : !this.allowOutOfOrder;

    const windowSize = opts.windowSize !== undefined
      ? opts.windowSize
      : this.slidingWindowSize;
    if (!Number.isSafeInteger(windowSize) || windowSize <= 0 || windowSize > MAX_SLIDING_WINDOW_SIZE) {
      return {
        ok: false,
        error: new RangeError(`Invalid windowSize: must be a positive safe integer <= ${MAX_SLIDING_WINDOW_SIZE}`)
      };
    }

    const existingState = this.peerReplayStates.get(peerNodeId);
    const floorRec = existingState ? null : this._getPeerFloorRecord(peerNodeId);
    const minEpoch = existingState ? existingState.minEpoch : (floorRec ? floorRec.minEpoch : 0);
    const effectiveEpoch = packetEpoch !== undefined ? packetEpoch : opts.epoch;

    if (effectiveEpoch !== undefined && effectiveEpoch < minEpoch) {
      return { ok: false, error: new Error(`Replay detected: packet epoch ${effectiveEpoch} is older than peer minimum epoch ${minEpoch}`) };
    }

    const maxNonce = existingState ? existingState.maxNonce : (floorRec ? floorRec.floor : 0);
    const lastNonce = existingState ? existingState.lastNonce : (floorRec ? floorRec.floor : 0);

    if (strict) {
      if (nonce <= lastNonce) {
        return { ok: false, error: new Error(`Replay detected: nonce ${nonce} is not strictly greater than last received nonce ${lastNonce}`) };
      }
      return {
        ok: true,
        commit: () => {
          const state = this._getOrCreatePeerReplayState(peerNodeId, windowSize);
          state.lastNonce = nonce;
          if (effectiveEpoch !== undefined && effectiveEpoch > state.minEpoch) {
            state.minEpoch = effectiveEpoch;
          }
          this._advanceAndPruneReplayWindow(state, nonce, windowSize);
        }
      };
    }

    // O(1) BigInt Sliding Window Algorithm (RFC 6479)
    if (nonce > maxNonce) {
      return {
        ok: true,
        commit: () => {
          const state = this._getOrCreatePeerReplayState(peerNodeId, windowSize);
          state.lastNonce = nonce;
          if (effectiveEpoch !== undefined && effectiveEpoch > state.minEpoch) {
            state.minEpoch = effectiveEpoch;
          }
          this._advanceAndPruneReplayWindow(state, nonce, windowSize);
        }
      };
    }

    const minAcceptable = maxNonce - windowSize;
    if (nonce <= minAcceptable) {
      return { ok: false, error: new Error(`Replay detected: packet nonce ${nonce} is too old (outside sliding window)`) };
    }

    // If state was evicted to floor, all nonces <= floor are closed
    if (!existingState && floorRec && nonce <= floorRec.floor) {
      return { ok: false, error: new Error(`Replay detected: nonce ${nonce} at or below evicted peer floor ${floorRec.floor}`) };
    }

    const offset = maxNonce - nonce;
    if (existingState && (existingState.bitmap & (1n << BigInt(offset))) !== 0n) {
      return { ok: false, error: new Error(`Replay detected: duplicate nonce ${nonce} already processed`) };
    }

    return {
      ok: true,
      commit: () => {
        const state = this._getOrCreatePeerReplayState(peerNodeId, windowSize);
        if (effectiveEpoch !== undefined && effectiveEpoch > state.minEpoch) {
          state.minEpoch = effectiveEpoch;
        }
        this._advanceAndPruneReplayWindow(state, nonce, windowSize);
      }
    };
  }

  /**
   * Anti-replay wire packet validator enforcing timestamp drift windows, epoch monotonicity,
   * and sequence nonces via O(1) sliding bitmask or strict monotonic ordering.
   * @param {{ timestamp: number, nonce: number, epoch?: number }} packet
   * @param {string} peerNodeId
   * @param {object} [options]
   * @returns {boolean}
   */
  validateWirePacket(packet, peerNodeId, options = {}) {
    const opts = normalizeOptions(options);
    if (opts.epoch !== undefined) {
      if (typeof opts.epoch !== 'number' || !Number.isSafeInteger(opts.epoch) || opts.epoch < 0) {
        throw new TypeError('Invalid epoch: must be a non-negative safe integer');
      }
    }
    const evalResult = this._evaluateWirePacket(packet, peerNodeId, opts);
    if (!evalResult.ok) {
      const shouldThrow = opts.throwOnError !== undefined
        ? Boolean(opts.throwOnError)
        : this.throwOnError;
      if (shouldThrow) {
        throw evalResult.error;
      }
      return false;
    }

    evalResult.commit();
    return true;
  }

  /**
   * Checks whether a candidate HMAC secret is missing, empty, or an exposed public key.
   * @private
   */
  _isInvalidOrPublicKeySecret(secret) {
    if (secret === undefined || secret === null) return true;
    if (Buffer.isBuffer(secret)) {
      if (secret.length === 0) return true;
      if (secret.length === 65 && secret[0] === 0x04) return true;
      if (secret.equals(Buffer.from(this.publicKey, 'hex'))) return true;
      if (secret.equals(this.identityPublicKeyDer)) return true;
      return false;
    }
    if (typeof secret === 'string') {
      if (secret.trim().length === 0) return true;
      if (/^04[0-9a-fA-F]{128}$/.test(secret)) return true;
      if (secret.toLowerCase() === this.publicKey.toLowerCase()) return true;
      if (secret.toLowerCase() === this.identityPublicKeyHex.toLowerCase()) return true;
      if (secret.startsWith('-----BEGIN PUBLIC KEY')) return true;
      if (/^302a300506032b65(6e|70)032100[0-9a-fA-F]{64}$/i.test(secret)) return true;
      return false;
    }
    return true;
  }

  _buildPocHmacPayload(shardId, resultData, metadata = null) {
    if (metadata && typeof metadata === 'object') {
      const resultHash = crypto.createHash('sha256').update(canonicalJson(resultData)).digest('hex');
      const fullPayload = {
        domain: 'open-side:v1:poc-hmac',
        shardId,
        resultHash,
        workerId: metadata.workerId,
        requesterId: metadata.requesterId,
        executionTimeMs: metadata.executionTimeMs,
        inputSize: metadata.inputSize,
        complexityFactor: metadata.complexityFactor !== undefined ? metadata.complexityFactor : 1
      };
      return canonicalJson(fullPayload);
    }
    return `${shardId}:${safeJsonStringify(resultData)}`;
  }

  /**
   * Deterministic HMAC-SHA256 Proof-of-Compute signature generation.
   * Requires an explicit symmetric secret (never falls back to publicKey).
   * @param {string} shardId
   * @param {any} resultData
   * @param {string|Buffer} secret
   * @param {object} [metadata] Optional binding metadata { workerId, requesterId, executionTimeMs, inputSize, complexityFactor }
   * @returns {string} 64-character hex signature
   */
  signProofOfCompute(shardId, resultData, secret, metadata = null) {
    if (typeof shardId !== 'string' || !shardId) {
      throw new TypeError('Invalid shardId: must be a non-empty string');
    }
    if (secret === undefined || secret === null || (typeof secret !== 'string' && !Buffer.isBuffer(secret))) {
      throw new TypeError('Invalid secret: explicit symmetric secret string or Buffer is required');
    }
    if ((typeof secret === 'string' && secret.trim().length === 0) || (Buffer.isBuffer(secret) && secret.length === 0)) {
      throw new TypeError('Invalid secret: must be a non-empty string or Buffer');
    }
    if (this._isInvalidOrPublicKeySecret(secret)) {
      throw new Error('Invalid secret: public key cannot be used as symmetric Proof-of-Compute HMAC secret');
    }
    const serializedPayload = this._buildPocHmacPayload(shardId, resultData, metadata);
    const key = Buffer.isBuffer(secret) ? secret : String(secret);
    return crypto.createHmac('sha256', key).update(serializedPayload).digest('hex');
  }

  /**
   * Constant-time Proof-of-Compute signature verification.
   * Rejects missing, empty, or public-key secrets fail-closed.
   * @param {string} shardId
   * @param {any} resultData
   * @param {string|Buffer} signature
   * @param {string|Buffer} secret
   * @param {object} [metadata]
   * @returns {boolean}
   */
  verifyProofOfCompute(shardId, resultData, signature, secret, metadata = null) {
    if (typeof shardId !== 'string' || !shardId) {
      return false;
    }
    if (this._isInvalidOrPublicKeySecret(secret)) {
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

    try {
      const serializedPayload = this._buildPocHmacPayload(shardId, resultData, metadata);
      const key = Buffer.isBuffer(secret) ? secret : String(secret);
      const expectedBuf = crypto.createHmac('sha256', key).update(serializedPayload).digest();

      if (sigBuf.length !== 32 || expectedBuf.length !== 32) {
        return false;
      }

      return crypto.timingSafeEqual(sigBuf, expectedBuf);
    } catch {
      return false;
    }
  }

  /**
   * Signs a canonical Proof-of-Compute attestation using the node's Ed25519 identity key.
   * Produces an unforgeable, publicly verifiable asymmetric signature.
   * @param {object|string} payloadOrShardId
   * @param {any} [resultData]
   * @param {crypto.KeyObject} [privateKey=this.identityPrivateKey]
   * @returns {string} Hex-encoded Ed25519 signature
   */
  signAttestation(payloadOrShardId, resultData, privateKey = this.identityPrivateKey) {
    let canonicalBytes;
    if (typeof payloadOrShardId === 'object' && payloadOrShardId !== null) {
      canonicalBytes = Buffer.from(canonicalJson(payloadOrShardId), 'utf8');
    } else if (resultData !== undefined) {
      const payload = {
        shardId: payloadOrShardId,
        resultHash: crypto.createHash('sha256').update(canonicalJson(resultData)).digest('hex')
      };
      canonicalBytes = Buffer.from(canonicalJson(payload), 'utf8');
    } else {
      canonicalBytes = Buffer.from(`open-side:v1:attestation:${String(payloadOrShardId)}`, 'utf8');
    }
    const sig = crypto.sign(null, canonicalBytes, privateKey);
    return sig.toString('hex');
  }

  /**
   * Verifies an Ed25519 Proof-of-Compute attestation against a worker's public identity key.
   * @param {object|string} payloadOrShardId
   * @param {any} resultData
   * @param {string|Buffer} signatureHexOrBuf
   * @param {crypto.KeyObject|string|Buffer} [publicKey=this.identityPublicKey]
   * @returns {boolean}
   */
  verifyAttestation(payloadOrShardId, resultData, signatureHexOrBuf, publicKey = this.identityPublicKey) {
    try {
      let canonicalBytes;
      if (typeof payloadOrShardId === 'object' && payloadOrShardId !== null) {
        canonicalBytes = Buffer.from(canonicalJson(payloadOrShardId), 'utf8');
      } else if (resultData !== undefined) {
        const payload = {
          shardId: payloadOrShardId,
          resultHash: crypto.createHash('sha256').update(canonicalJson(resultData)).digest('hex')
        };
        canonicalBytes = Buffer.from(canonicalJson(payload), 'utf8');
      } else {
        canonicalBytes = Buffer.from(`open-side:v1:attestation:${String(payloadOrShardId)}`, 'utf8');
      }

      const sigBuf = Buffer.isBuffer(signatureHexOrBuf)
        ? signatureHexOrBuf
        : Buffer.from(String(signatureHexOrBuf), 'hex');
      if (sigBuf.length !== 64) {
        return false;
      }

      const pubKeyObj = parseEd25519PublicKey(publicKey);
      return crypto.verify(null, canonicalBytes, pubKeyObj, sigBuf);
    } catch {
      return false;
    }
  }

  /**
   * Resets replay window tracking for a specific peer or all peers.
   * @param {string} [peerNodeId]
   */
  resetReplayState(peerNodeId) {
    if (typeof peerNodeId === 'string' && peerNodeId.length > 0) {
      this.peerReplayStates.delete(peerNodeId);
      this.peerNonceFloors.delete(peerNodeId);
      this.peerOutboundNonces.delete(peerNodeId);
    } else {
      this.peerReplayStates.clear();
      this.peerNonceFloors.clear();
      this.peerOutboundNonces.clear();
    }
  }

  /**
   * Inspects current replay window statistics for a peer.
   * @param {string} peerNodeId
   * @returns {{ lastNonce: number, maxNonce: number, seenCount: number, windowSize: number, minEpoch: number } | null}
   */
  getReplayStats(peerNodeId) {
    const state = this.peerReplayStates.get(peerNodeId);
    if (!state) return null;
    const windowMask = (1n << BigInt(state.windowSize)) - 1n;
    return {
      lastNonce: state.lastNonce,
      maxNonce: state.maxNonce,
      seenCount: countBigIntSetBits(state.bitmap & windowMask),
      windowSize: state.windowSize,
      minEpoch: state.minEpoch
    };
  }
}

module.exports = { MeshCryptoEngine, canonicalJson, safeJsonStringify };
