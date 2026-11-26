'use strict';

const crypto = require('node:crypto');
const { URL, URLSearchParams } = require('node:url');

const PRIVACY_PRESETS = Object.freeze(['strict', 'balanced', 'local']);
const DEFAULT_INVITE_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours
const DEFAULT_DESCRIPTOR_TTL_MS = 7 * 24 * 60 * 60 * 1000; // 7 days
const MAX_CLOCK_SKEW_MS = 60 * 1000;

function canonicalJson(val) {
  if (val === undefined) return undefined;
  if (val === null || typeof val !== 'object') {
    return JSON.stringify(val);
  }
  if (Array.isArray(val)) {
    return '[' + val.map((item) => {
      const s = canonicalJson(item);
      return s === undefined ? 'null' : s;
    }).join(',') + ']';
  }
  const keys = Object.keys(val).filter((k) => val[k] !== undefined).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalJson(val[k])).join(',') + '}';
}

function parseEd25519PublicKey(key) {
  let keyObj;
  if (key && typeof key === 'object' && key.type === 'public') {
    keyObj = key;
  } else if (typeof key === 'string') {
    const trimmed = key.trim();
    if (trimmed.startsWith('-----BEGIN')) {
      keyObj = crypto.createPublicKey(trimmed);
    } else if (/^[0-9a-fA-F]+$/.test(trimmed)) {
      keyObj = crypto.createPublicKey({ key: Buffer.from(trimmed, 'hex'), format: 'der', type: 'spki' });
    } else {
      keyObj = crypto.createPublicKey({ key: Buffer.from(trimmed, 'base64url'), format: 'der', type: 'spki' });
    }
  } else if (Buffer.isBuffer(key)) {
    keyObj = crypto.createPublicKey({ key, format: 'der', type: 'spki' });
  } else {
    throw new TypeError('Invalid Ed25519 publicKey');
  }
  if (keyObj.asymmetricKeyType !== 'ed25519') {
    throw new TypeError(`Expected ed25519 public key, got ${keyObj.asymmetricKeyType}`);
  }
  return keyObj;
}

function parseEd25519PrivateKey(key) {
  let keyObj;
  if (key && typeof key === 'object' && key.type === 'private') {
    keyObj = key;
  } else if (typeof key === 'string') {
    const trimmed = key.trim();
    if (trimmed.startsWith('-----BEGIN')) {
      keyObj = crypto.createPrivateKey(trimmed);
    } else {
      keyObj = crypto.createPrivateKey({ key: Buffer.from(trimmed, 'hex'), format: 'der', type: 'pkcs8' });
    }
  } else if (Buffer.isBuffer(key)) {
    keyObj = crypto.createPrivateKey({ key, format: 'der', type: 'pkcs8' });
  } else {
    throw new TypeError('Invalid Ed25519 privateKey');
  }
  if (keyObj.asymmetricKeyType !== 'ed25519') {
    throw new TypeError(`Expected ed25519 private key, got ${keyObj.asymmetricKeyType}`);
  }
  return keyObj;
}

function exportPublicKeyHex(key) {
  const pubObj = parseEd25519PublicKey(key);
  return pubObj.export({ type: 'spki', format: 'der' }).toString('hex');
}

function buildCanonicalInvitePayload({
  meshId,
  meshName,
  endpoints,
  dhtBootstrap,
  publicKey,
  privacyPreset,
  issuedAt,
  expiresAt,
  nonce
}) {
  return {
    v: 1,
    meshId,
    meshName: meshName || '',
    endpoints: Array.isArray(endpoints) ? endpoints : [],
    dhtBootstrap: Array.isArray(dhtBootstrap) ? dhtBootstrap : [],
    publicKey,
    privacyPreset,
    issuedAt,
    expiresAt,
    nonce
  };
}

/**
 * Creates an Ed25519-signed `openside://v1/join?...` invite URI.
 * @param {object} options
 * @returns {string}
 */
function createInviteUri(options = {}) {
  if (!options || typeof options !== 'object') {
    throw new TypeError('Options object required');
  }
  const {
    meshId,
    meshName = '',
    endpoints = [],
    dhtBootstrap = [],
    publicKey,
    privateKey,
    privacyPreset = 'balanced',
    ttlMs = DEFAULT_INVITE_TTL_MS,
    now
  } = options;

  if (typeof meshId !== 'string' || !meshId.trim()) {
    throw new TypeError('Invalid meshId: must be a non-empty string');
  }
  if (!PRIVACY_PRESETS.includes(privacyPreset)) {
    throw new TypeError(`Invalid privacyPreset '${privacyPreset}': must be one of ${PRIVACY_PRESETS.join(', ')}`);
  }
  if (typeof ttlMs !== 'number' || !Number.isFinite(ttlMs) || ttlMs <= 0) {
    throw new RangeError('Invalid ttlMs: must be a positive finite number');
  }
  if (!Array.isArray(endpoints)) {
    throw new TypeError('Invalid endpoints: must be an Array');
  }
  if (!Array.isArray(dhtBootstrap)) {
    throw new TypeError('Invalid dhtBootstrap: must be an Array');
  }

  const pubHex = exportPublicKeyHex(publicKey);
  const privKeyObj = parseEd25519PrivateKey(privateKey);
  const issuedAt = typeof now === 'number' && Number.isFinite(now) ? Math.trunc(now) : Date.now();
  const expiresAt = issuedAt + Math.trunc(ttlMs);
  const nonce = crypto.randomBytes(12).toString('hex');

  const payload = buildCanonicalInvitePayload({
    meshId: meshId.trim(),
    meshName: String(meshName || ''),
    endpoints,
    dhtBootstrap,
    publicKey: pubHex,
    privacyPreset,
    issuedAt,
    expiresAt,
    nonce
  });

  const signInput = Buffer.from(`openside-invite-v1:${canonicalJson(payload)}`, 'utf8');
  const sig = crypto.sign(null, signInput, privKeyObj).toString('base64url');

  const params = new URLSearchParams();
  params.set('xt', `urn:osmesh:${payload.meshId}`);
  if (payload.meshName) {
    params.set('dn', payload.meshName);
  }
  if (endpoints.length > 0) {
    params.set('ep', Buffer.from(JSON.stringify(endpoints), 'utf8').toString('base64url'));
  }
  if (dhtBootstrap.length > 0) {
    params.set('dht', Buffer.from(JSON.stringify(dhtBootstrap), 'utf8').toString('base64url'));
  }
  params.set('pk', pubHex);
  params.set('priv', privacyPreset);
  params.set('iat', String(issuedAt));
  params.set('exp', String(expiresAt));
  params.set('nonce', nonce);
  params.set('sig', sig);

  return `openside://v1/join?${params.toString()}`;
}

/**
 * Parses an `openside://v1/join?...` URI into structured invite fields.
 * @param {string} uri
 * @returns {object}
 */
function parseInviteUri(uri) {
  if (typeof uri !== 'string' || !uri.startsWith('openside://')) {
    throw new TypeError('Invalid invite URI: must start with openside://');
  }
  const parsed = new URL(uri);
  if (parsed.protocol !== 'openside:') {
    throw new Error(`Invalid invite URI protocol: ${parsed.protocol}`);
  }
  if (parsed.hostname !== 'v1' || parsed.pathname !== '/join') {
    throw new Error(`Unsupported invite URI route: ${parsed.hostname}${parsed.pathname}`);
  }

  const sp = parsed.searchParams;
  const xt = sp.get('xt') || '';
  if (!xt.startsWith('urn:osmesh:') || xt.length <= 'urn:osmesh:'.length) {
    throw new Error('Invalid or missing xt=urn:osmesh:<meshId> parameter');
  }
  const meshId = xt.slice('urn:osmesh:'.length);
  const meshName = sp.get('dn') || '';

  let endpoints = [];
  if (sp.has('ep')) {
    const rawEp = Buffer.from(sp.get('ep'), 'base64url').toString('utf8');
    endpoints = JSON.parse(rawEp);
    if (!Array.isArray(endpoints)) throw new Error('Invalid endpoints list in invite URI');
  }

  let dhtBootstrap = [];
  if (sp.has('dht')) {
    const rawDht = Buffer.from(sp.get('dht'), 'base64url').toString('utf8');
    dhtBootstrap = JSON.parse(rawDht);
    if (!Array.isArray(dhtBootstrap)) throw new Error('Invalid dhtBootstrap list in invite URI');
  }

  const publicKey = sp.get('pk') || '';
  if (!publicKey) {
    throw new Error('Missing pk (publicKey) in invite URI');
  }
  const privacyPreset = sp.get('priv') || 'balanced';
  if (!PRIVACY_PRESETS.includes(privacyPreset)) {
    throw new Error(`Invalid privacyPreset '${privacyPreset}' in invite URI`);
  }

  const issuedAt = Number(sp.get('iat'));
  const expiresAt = Number(sp.get('exp'));
  if (!Number.isSafeInteger(issuedAt) || !Number.isSafeInteger(expiresAt) || expiresAt <= issuedAt) {
    throw new Error('Invalid issuedAt/expiresAt timestamps in invite URI');
  }

  const nonce = sp.get('nonce') || '';
  const signature = sp.get('sig') || '';
  if (!nonce || !signature) {
    throw new Error('Missing nonce or sig in invite URI');
  }

  return {
    version: 'v1',
    meshId,
    meshName,
    endpoints,
    dhtBootstrap,
    publicKey,
    privacyPreset,
    issuedAt,
    expiresAt,
    nonce,
    signature
  };
}

/**
 * Verifies the structure, expiration, and Ed25519 signature of an `openside://v1/join` URI.
 * @param {string} uri
 * @param {{ now?: number }} [options]
 * @returns {{ valid: boolean, reason?: string, invite?: object }}
 */
function verifyInviteUri(uri, options = {}) {
  let invite;
  try {
    invite = parseInviteUri(uri);
  } catch (err) {
    return { valid: false, reason: err.message };
  }

  const now = typeof options.now === 'number' && Number.isFinite(options.now) ? options.now : Date.now();
  if (now > invite.expiresAt) {
    return { valid: false, reason: 'Invite URI has expired', invite };
  }
  if (invite.issuedAt > now + MAX_CLOCK_SKEW_MS) {
    return { valid: false, reason: 'Invite URI issuedAt is in the future', invite };
  }

  try {
    const pubKeyObj = parseEd25519PublicKey(invite.publicKey);
    const payload = buildCanonicalInvitePayload(invite);
    const signInput = Buffer.from(`openside-invite-v1:${canonicalJson(payload)}`, 'utf8');
    const sigBuf = Buffer.from(invite.signature, 'base64url');
    const ok = crypto.verify(null, signInput, pubKeyObj, sigBuf);
    if (!ok) {
      return { valid: false, reason: 'Invalid Ed25519 invite signature', invite };
    }
    return { valid: true, invite };
  } catch (err) {
    return { valid: false, reason: err.message, invite };
  }
}

/**
 * Creates a signed `.osmesh` JSON mesh descriptor.
 * @param {object} options
 * @returns {object}
 */
function createMeshDescriptor(options = {}) {
  if (!options || typeof options !== 'object') {
    throw new TypeError('Options object required');
  }
  const {
    meshId,
    name = '',
    bootstrapPeers = [],
    relayEndpoints = [],
    stunServers = [],
    privacyMinPreset = 'balanced',
    policy = {},
    organizerPublicKey,
    organizerPrivateKey,
    ttlMs = DEFAULT_DESCRIPTOR_TTL_MS,
    now
  } = options;

  if (typeof meshId !== 'string' || !meshId.trim()) {
    throw new TypeError('Invalid meshId: must be a non-empty string');
  }
  if (!PRIVACY_PRESETS.includes(privacyMinPreset)) {
    throw new TypeError(`Invalid privacyMinPreset '${privacyMinPreset}'`);
  }
  if (typeof ttlMs !== 'number' || !Number.isFinite(ttlMs) || ttlMs <= 0) {
    throw new RangeError('Invalid ttlMs: must be a positive finite number');
  }

  const pubHex = exportPublicKeyHex(organizerPublicKey);
  const privKeyObj = parseEd25519PrivateKey(organizerPrivateKey);
  const issuedAt = typeof now === 'number' && Number.isFinite(now) ? Math.trunc(now) : Date.now();
  const expiresAt = issuedAt + Math.trunc(ttlMs);

  const unsigned = {
    format: 'openside-mesh-descriptor',
    version: 1,
    meshId: meshId.trim(),
    name: String(name || meshId.trim()),
    bootstrapPeers: Array.isArray(bootstrapPeers) ? bootstrapPeers : [],
    relayEndpoints: Array.isArray(relayEndpoints) ? relayEndpoints : [],
    stunServers: Array.isArray(stunServers) ? stunServers : [],
    privacyMinPreset,
    policy: policy && typeof policy === 'object' && !Array.isArray(policy) ? policy : {},
    issuedAt,
    expiresAt,
    organizerPublicKey: pubHex
  };

  const signInput = Buffer.from(`openside-osmesh-v1:${canonicalJson(unsigned)}`, 'utf8');
  const signature = crypto.sign(null, signInput, privKeyObj).toString('hex');

  return {
    ...unsigned,
    signature
  };
}

/**
 * Verifies an `.osmesh` JSON descriptor (object or JSON string).
 * @param {object|string} input
 * @param {{ now?: number }} [options]
 * @returns {{ valid: boolean, reason?: string, descriptor?: object }}
 */
function verifyMeshDescriptor(input, options = {}) {
  let descriptor;
  try {
    descriptor = typeof input === 'string' ? JSON.parse(input) : input;
  } catch (err) {
    return { valid: false, reason: `Invalid descriptor JSON: ${err.message}` };
  }

  if (!descriptor || typeof descriptor !== 'object' || Array.isArray(descriptor)) {
    return { valid: false, reason: 'Descriptor must be a JSON object' };
  }
  if (descriptor.format !== 'openside-mesh-descriptor' || descriptor.version !== 1) {
    return { valid: false, reason: 'Unsupported descriptor format or version', descriptor };
  }
  if (typeof descriptor.meshId !== 'string' || !descriptor.meshId) {
    return { valid: false, reason: 'Missing meshId in descriptor', descriptor };
  }
  if (!PRIVACY_PRESETS.includes(descriptor.privacyMinPreset)) {
    return { valid: false, reason: `Invalid privacyMinPreset '${descriptor.privacyMinPreset}'`, descriptor };
  }
  if (!Number.isSafeInteger(descriptor.issuedAt) || !Number.isSafeInteger(descriptor.expiresAt) || descriptor.expiresAt <= descriptor.issuedAt) {
    return { valid: false, reason: 'Invalid descriptor timestamps', descriptor };
  }
  if (typeof descriptor.organizerPublicKey !== 'string' || typeof descriptor.signature !== 'string' || !descriptor.signature) {
    return { valid: false, reason: 'Missing organizerPublicKey or signature', descriptor };
  }

  const now = typeof options.now === 'number' && Number.isFinite(options.now) ? options.now : Date.now();
  if (now > descriptor.expiresAt) {
    return { valid: false, reason: 'Mesh descriptor has expired', descriptor };
  }
  if (descriptor.issuedAt > now + MAX_CLOCK_SKEW_MS) {
    return { valid: false, reason: 'Mesh descriptor issuedAt is in the future', descriptor };
  }

  try {
    const pubKeyObj = parseEd25519PublicKey(descriptor.organizerPublicKey);
    const { signature, ...unsigned } = descriptor;
    const signInput = Buffer.from(`openside-osmesh-v1:${canonicalJson(unsigned)}`, 'utf8');
    const sigBuf = Buffer.from(signature, 'hex');
    const ok = crypto.verify(null, signInput, pubKeyObj, sigBuf);
    if (!ok) {
      return { valid: false, reason: 'Invalid Ed25519 descriptor signature', descriptor };
    }
    return { valid: true, descriptor };
  } catch (err) {
    return { valid: false, reason: err.message, descriptor };
  }
}

function escapeXml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * Renders a zero-dependency, XSS-safe SVG invite card with a deterministic visual matrix.
 * @param {string} uri
 * @param {string} [label='Open-Side Mesh Invite']
 * @returns {string}
 */
function renderInviteSvgCard(uri, label = 'Open-Side Mesh Invite') {
  if (typeof uri !== 'string' || !uri) {
    throw new TypeError('Invalid uri: must be a non-empty string');
  }
  const digest = crypto.createHash('sha256').update(uri, 'utf8').digest();
  const safeLabel = escapeXml(label || 'Open-Side Mesh Invite');
  const displayUri = uri.length > 58 ? `${uri.slice(0, 55)}...` : uri;
  const safeUriText = escapeXml(displayUri);
  const fingerprint = digest.subarray(0, 8).toString('hex').toUpperCase();

  // Build 11x11 symmetric matrix with 3 corner finder patterns
  const cells = [];
  const grid = 11;
  const cellSize = 10;
  const startX = 24;
  const startY = 58;

  const isFinder = (r, c) =>
    (r < 3 && c < 3) ||
    (r < 3 && c >= grid - 3) ||
    (r >= grid - 3 && c < 3);

  for (let r = 0; r < grid; r++) {
    for (let c = 0; c < grid; c++) {
      let filled = false;
      if (isFinder(r, c)) {
        const lr = r >= grid - 3 ? r - (grid - 3) : r;
        const lc = c >= grid - 3 ? c - (grid - 3) : c;
        filled = lr === 0 || lr === 2 || lc === 0 || lc === 2 || (lr === 1 && lc === 1);
      } else {
        const mirrorC = c < Math.ceil(grid / 2) ? c : grid - 1 - c;
        const idx = (r * 6 + mirrorC) % (digest.length * 8);
        filled = ((digest[Math.floor(idx / 8)] >> (idx % 8)) & 1) === 1;
      }
      if (filled) {
        cells.push(
          `<rect x="${startX + c * cellSize}" y="${startY + r * cellSize}" width="${cellSize - 1}" height="${cellSize - 1}" rx="2" fill="#38bdf8"/>`
        );
      }
    }
  }

  return [
    `<svg xmlns="http://www.w3.org/2000/svg" width="460" height="200" viewBox="0 0 460 200" role="img" aria-label="${safeLabel}">`,
    `<rect width="460" height="200" rx="14" fill="#0f172a" stroke="#1e293b" stroke-width="2"/>`,
    `<text x="24" y="34" font-family="system-ui, -apple-system, sans-serif" font-size="16" font-weight="700" fill="#f8fafc">${safeLabel}</text>`,
    `<rect x="18" y="52" width="121" height="121" rx="8" fill="#020617" stroke="#334155" stroke-width="1"/>`,
    ...cells,
    `<text x="156" y="80" font-family="system-ui, -apple-system, sans-serif" font-size="12" font-weight="600" fill="#94a3b8">FINGERPRINT (SHA-256)</text>`,
    `<text x="156" y="100" font-family="ui-monospace, monospace" font-size="14" font-weight="700" fill="#38bdf8">${fingerprint}</text>`,
    `<text x="156" y="128" font-family="system-ui, -apple-system, sans-serif" font-size="12" font-weight="600" fill="#94a3b8">INVITE URI</text>`,
    `<text x="156" y="148" font-family="ui-monospace, monospace" font-size="10" fill="#cbd5e1">${safeUriText}</text>`,
    `<text x="156" y="172" font-family="system-ui, -apple-system, sans-serif" font-size="10" fill="#64748b">Ed25519 Signed &#x2022; Single Compute Sea</text>`,
    `</svg>`
  ].join('');
}

module.exports = {
  PRIVACY_PRESETS,
  createInviteUri,
  parseInviteUri,
  verifyInviteUri,
  createMeshDescriptor,
  verifyMeshDescriptor,
  renderInviteSvgCard
};
