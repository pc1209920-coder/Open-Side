'use strict';

const EventEmitter = require('node:events');

const DEFAULT_MAX_ENTRIES = 512;
const DEFAULT_MAX_ENTRIES_PER_SYNC = 128;
const DEFAULT_ENTRY_TTL_MS = 5 * 60 * 1000;
const DEFAULT_TOMBSTONE_TTL_MS = 10 * 60 * 1000;
const DEFAULT_MAX_FUTURE_DRIFT_MS = 60 * 1000;
const MAX_MODELS_PER_PEER = 32;
const MAX_MODEL_NAME_LENGTH = 128;

const QUANTIZED_CAPABILITY_KEYS = Object.freeze([
  'tier',
  'loadBucket',
  'memBucket',
  'thermalBucket',
  'powerBucket',
  'models',
  'relayReady'
]);

const ALLOWED_TIERS = new Set(['TIER_1', 'TIER_2', 'TIER_3', 'UNKNOWN']);
const ALLOWED_LOAD_MEM_BUCKETS = new Set(['LOW', 'MEDIUM', 'HIGH', 'UNKNOWN']);
const ALLOWED_THERMAL_BUCKETS = new Set(['COOL', 'NOMINAL', 'WARM', 'ELEVATED', 'HOT', 'THROTTLED', 'CRITICAL', 'UNKNOWN']);
const ALLOWED_POWER_BUCKETS = new Set(['AC', 'BATTERY', 'BATTERY_OK', 'BATTERY_HIGH', 'BATTERY_LOW', 'LOW', 'CRITICAL', 'UNKNOWN']);

function normalizeBucket(val, allowedSet, fallback = 'UNKNOWN') {
  if (typeof val !== 'string') return fallback;
  const upper = val.trim().toUpperCase();
  return allowedSet.has(upper) ? upper : fallback;
}

/**
 * Strictly sanitizes peer capabilities to quantized privacy-preserving buckets only.
 * Strips all raw hardware telemetry (CPU counts, memory bytes, raw loads, IPs, etc.).
 * @param {object} raw
 * @returns {{ tier: string, loadBucket: string, memBucket: string, thermalBucket: string, powerBucket: string, models: string[], relayReady: boolean }}
 */
function sanitizeCapabilities(raw) {
  const src = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {};
  const models = [];
  const seenModels = new Set();
  if (Array.isArray(src.models)) {
    for (const item of src.models) {
      if (typeof item !== 'string') continue;
      const clean = item.trim().slice(0, MAX_MODEL_NAME_LENGTH);
      if (!clean || seenModels.has(clean)) continue;
      seenModels.add(clean);
      models.push(clean);
      if (models.length >= MAX_MODELS_PER_PEER) break;
    }
  }

  return {
    tier: normalizeBucket(src.tier, ALLOWED_TIERS, 'UNKNOWN'),
    loadBucket: normalizeBucket(src.loadBucket, ALLOWED_LOAD_MEM_BUCKETS, 'UNKNOWN'),
    memBucket: normalizeBucket(src.memBucket, ALLOWED_LOAD_MEM_BUCKETS, 'UNKNOWN'),
    thermalBucket: normalizeBucket(src.thermalBucket, ALLOWED_THERMAL_BUCKETS, 'UNKNOWN'),
    powerBucket: normalizeBucket(src.powerBucket, ALLOWED_POWER_BUCKETS, 'UNKNOWN'),
    models,
    relayReady: Boolean(src.relayReady)
  };
}

/**
 * Bounded LWW-Element-Set CRDT propagating quantized capability buckets over P2PStream (STREAM_FLAG_MSG).
 * Enabled ONLY in 'balanced' privacyMode; disabled fail-closed in 'local' and 'strict'.
 */
class CapabilityGossip extends EventEmitter {
  /**
   * @param {object} [options]
   * @param {string} [options.nodeId]
   * @param {'local'|'balanced'|'strict'} [options.privacyMode='balanced']
   * @param {boolean} [options.enabled=true]
   * @param {number} [options.maxEntries=512]
   * @param {number} [options.maxEntriesPerSync=128]
   * @param {number} [options.entryTtlMs=300000]
   * @param {number} [options.tombstoneTtlMs=600000]
   * @param {function(): number} [options.now]
   */
  constructor(options = {}) {
    super();
    const opts = options && typeof options === 'object' ? options : {};
    this.nodeId = typeof opts.nodeId === 'string' && opts.nodeId ? opts.nodeId : null;
    this.privacyMode = opts.privacyMode || 'balanced';
    if (!['local', 'balanced', 'strict'].includes(this.privacyMode)) {
      throw new TypeError(`Invalid privacyMode: ${this.privacyMode}`);
    }

    this.enabled = this.privacyMode === 'balanced' && opts.enabled !== false;
    this.maxEntries = Number.isSafeInteger(opts.maxEntries) && opts.maxEntries > 0
      ? opts.maxEntries
      : DEFAULT_MAX_ENTRIES;
    this.maxEntriesPerSync = Number.isSafeInteger(opts.maxEntriesPerSync) && opts.maxEntriesPerSync > 0
      ? opts.maxEntriesPerSync
      : DEFAULT_MAX_ENTRIES_PER_SYNC;
    this.entryTtlMs = typeof opts.entryTtlMs === 'number' && Number.isFinite(opts.entryTtlMs) && opts.entryTtlMs > 0
      ? opts.entryTtlMs
      : DEFAULT_ENTRY_TTL_MS;
    this.tombstoneTtlMs = typeof opts.tombstoneTtlMs === 'number' && Number.isFinite(opts.tombstoneTtlMs) && opts.tombstoneTtlMs > 0
      ? opts.tombstoneTtlMs
      : DEFAULT_TOMBSTONE_TTL_MS;
    this.maxFutureDriftMs = typeof opts.maxFutureDriftMs === 'number' && Number.isFinite(opts.maxFutureDriftMs) && opts.maxFutureDriftMs >= 0
      ? opts.maxFutureDriftMs
      : DEFAULT_MAX_FUTURE_DRIFT_MS;
    this._now = typeof opts.now === 'function' ? opts.now : () => Date.now();

    this._adds = new Map();
    this._removes = new Map();
    this._streams = new Set();
    this._attachedNodes = new WeakSet();
    this._localSeq = 0;
  }

  isEnabled() {
    return this.privacyMode === 'balanced' && this.enabled;
  }

  getStatus() {
    return {
      enabled: this.isEnabled(),
      privacyMode: this.privacyMode,
      activePeers: this.getAllCapabilities().size,
      maxEntries: this.maxEntries,
      attachedStreams: this._streams.size
    };
  }

  _pruneExpired(now = this._now()) {
    for (const [peerId, entry] of this._adds.entries()) {
      if (now - entry.timestamp > this.entryTtlMs) {
        this._adds.delete(peerId);
      }
    }
    for (const [peerId, rem] of this._removes.entries()) {
      if (now - rem.timestamp > this.tombstoneTtlMs) {
        this._removes.delete(peerId);
      }
    }
  }

  _evictOldestIfFull(map, incomingTs) {
    if (map.size < this.maxEntries) return true;
    let oldestKey = null;
    let oldestTs = Infinity;
    for (const [k, v] of map.entries()) {
      if (v.timestamp < oldestTs) {
        oldestTs = v.timestamp;
        oldestKey = k;
      }
    }
    if (oldestKey === null || incomingTs < oldestTs) {
      return false;
    }
    map.delete(oldestKey);
    return true;
  }

  _isActiveEntry(peerId, now = this._now()) {
    const add = this._adds.get(peerId);
    if (!add) return false;
    if (now - add.timestamp > this.entryTtlMs) {
      this._adds.delete(peerId);
      return false;
    }
    const rem = this._removes.get(peerId);
    if (rem) {
      if (now - rem.timestamp > this.tombstoneTtlMs) {
        this._removes.delete(peerId);
        return true;
      }
      // Standard LWW-Set: remove wins on equal timestamp
      return add.timestamp > rem.timestamp;
    }
    return true;
  }

  _cloneCapability(cap) {
    return {
      tier: cap.tier,
      loadBucket: cap.loadBucket,
      memBucket: cap.memBucket,
      thermalBucket: cap.thermalBucket,
      powerBucket: cap.powerBucket,
      models: cap.models.slice(),
      relayReady: cap.relayReady
    };
  }

  /**
   * Publishes or updates local node's quantized capabilities in the CRDT and fans out to peers.
   * @param {object} capabilities
   * @param {number} [timestamp]
   */
  publishLocal(capabilities, timestamp) {
    if (!this.isEnabled()) {
      return { published: false, reason: 'GOSSIP_DISABLED' };
    }
    if (!this.nodeId) {
      throw new Error('CapabilityGossip requires nodeId to publish local capabilities');
    }

    const now = this._now();
    this._pruneExpired(now);
    const sanitized = sanitizeCapabilities(capabilities);
    let ts = typeof timestamp === 'number' && Number.isFinite(timestamp) ? timestamp : now;
    const prevRemove = this._removes.get(this.nodeId);
    if (prevRemove && ts <= prevRemove.timestamp) {
      ts = prevRemove.timestamp + 1;
    }
    const prevAdd = this._adds.get(this.nodeId);
    if (prevAdd && ts < prevAdd.timestamp) {
      ts = prevAdd.timestamp;
    }
    const seq = ++this._localSeq;

    if (!this._adds.has(this.nodeId)) {
      this._evictOldestIfFull(this._adds, ts);
    }
    const record = { peerId: this.nodeId, capability: sanitized, timestamp: ts, seq };
    this._adds.set(this.nodeId, record);

    const cloned = this._cloneCapability(sanitized);
    this.emit('peerUpdated', { peerId: this.nodeId, capability: cloned, timestamp: ts });
    this.emit('updated', { added: [this.nodeId], removed: [] });

    this._broadcastDelta({
      kind: 'CAP_GOSSIP_SYNC',
      version: 1,
      senderId: this.nodeId,
      adds: [{ peerId: this.nodeId, capability: cloned, timestamp: ts, seq }],
      removes: []
    });

    return { published: true, peerId: this.nodeId, capability: cloned, timestamp: ts };
  }

  /**
   * Records a LWW tombstone removing a peer from the active capability set.
   * @param {string} peerId
   * @param {number} [timestamp]
   */
  removePeer(peerId, timestamp) {
    if (!this.isEnabled()) {
      return { removed: false, reason: 'GOSSIP_DISABLED' };
    }
    if (typeof peerId !== 'string' || !peerId) {
      throw new TypeError('Invalid peerId: must be a non-empty string');
    }

    const now = this._now();
    const wasActive = this._isActiveEntry(peerId, now);
    let ts = typeof timestamp === 'number' && Number.isFinite(timestamp) ? timestamp : now;
    const prevAdd = this._adds.get(peerId);
    if (prevAdd && ts < prevAdd.timestamp) {
      ts = prevAdd.timestamp;
    }
    const prevRem = this._removes.get(peerId);
    if (prevRem && ts <= prevRem.timestamp) {
      ts = prevRem.timestamp;
    } else {
      if (!this._removes.has(peerId)) {
        this._evictOldestIfFull(this._removes, ts);
      }
      this._removes.set(peerId, { peerId, timestamp: ts });
    }

    if (wasActive && !this._isActiveEntry(peerId, now)) {
      this.emit('peerRemoved', { peerId, timestamp: ts });
      this.emit('updated', { added: [], removed: [peerId] });
    }

    this._broadcastDelta({
      kind: 'CAP_GOSSIP_SYNC',
      version: 1,
      senderId: this.nodeId,
      adds: [],
      removes: [{ peerId, timestamp: ts }]
    });

    return { removed: true, peerId, timestamp: ts };
  }

  getPeerCapabilities(peerId) {
    if (!this.isEnabled() || typeof peerId !== 'string' || !peerId) {
      return null;
    }
    const now = this._now();
    if (!this._isActiveEntry(peerId, now)) return null;
    const entry = this._adds.get(peerId);
    return {
      peerId,
      capability: this._cloneCapability(entry.capability),
      timestamp: entry.timestamp
    };
  }

  getAllCapabilities() {
    const out = new Map();
    if (!this.isEnabled()) return out;
    const now = this._now();
    this._pruneExpired(now);
    for (const [peerId, entry] of this._adds.entries()) {
      if (this._isActiveEntry(peerId, now)) {
        out.set(peerId, {
          peerId,
          capability: this._cloneCapability(entry.capability),
          timestamp: entry.timestamp
        });
      }
    }
    return out;
  }

  listPeers() {
    const out = [];
    for (const entry of this.getAllCapabilities().values()) {
      out.push({
        peerId: entry.peerId,
        ...entry.capability,
        timestamp: entry.timestamp
      });
    }
    return out;
  }

  exportState(sinceTimestamp = 0) {
    if (!this.isEnabled()) {
      return {
        kind: 'CAP_GOSSIP_SYNC',
        version: 1,
        senderId: this.nodeId,
        adds: [],
        removes: []
      };
    }
    const now = this._now();
    this._pruneExpired(now);

    const adds = [];
    for (const entry of this._adds.values()) {
      if (entry.timestamp >= sinceTimestamp) {
        adds.push({
          peerId: entry.peerId,
          capability: this._cloneCapability(entry.capability),
          timestamp: entry.timestamp,
          seq: entry.seq || 0
        });
      }
    }
    adds.sort((a, b) => b.timestamp - a.timestamp);
    if (adds.length > this.maxEntriesPerSync) {
      adds.length = this.maxEntriesPerSync;
    }

    const removes = [];
    for (const rem of this._removes.values()) {
      if (rem.timestamp >= sinceTimestamp) {
        removes.push({
          peerId: rem.peerId,
          timestamp: rem.timestamp
        });
      }
    }
    removes.sort((a, b) => b.timestamp - a.timestamp);
    if (removes.length > this.maxEntriesPerSync) {
      removes.length = this.maxEntriesPerSync;
    }

    return {
      kind: 'CAP_GOSSIP_SYNC',
      version: 1,
      senderId: this.nodeId,
      adds,
      removes
    };
  }

  /**
   * Merges an incoming LWW-Set CRDT payload associatively/idempotently.
   * @param {object} payload
   * @param {object|null} [sourceStream]
   */
  merge(payload, sourceStream = null) {
    if (!this.isEnabled()) {
      return { mergedAdds: 0, mergedRemoves: 0, changed: false, ignored: true };
    }
    if (!payload || typeof payload !== 'object') {
      return { mergedAdds: 0, mergedRemoves: 0, changed: false };
    }

    const now = this._now();
    this._pruneExpired(now);

    const incomingAdds = Array.isArray(payload.adds) ? payload.adds.slice(0, this.maxEntriesPerSync) : [];
    const incomingRemoves = Array.isArray(payload.removes) ? payload.removes.slice(0, this.maxEntriesPerSync) : [];

    const changedAdds = [];
    const changedRemoves = [];
    const updatedPeerIds = [];
    const removedPeerIds = [];

    for (const item of incomingAdds) {
      if (!item || typeof item !== 'object') continue;
      if (typeof item.peerId !== 'string' || !item.peerId.trim()) continue;
      if (typeof item.timestamp !== 'number' || !Number.isFinite(item.timestamp)) continue;
      if (item.timestamp > now + this.maxFutureDriftMs) continue;
      if (now - item.timestamp > this.entryTtlMs) continue;

      const seq = Number.isSafeInteger(item.seq) && item.seq >= 0 ? item.seq : 0;
      const existing = this._adds.get(item.peerId);
      const isNewer = !existing ||
        item.timestamp > existing.timestamp ||
        (item.timestamp === existing.timestamp && seq > (existing.seq || 0));

      if (!isNewer) continue;
      if (!existing && !this._evictOldestIfFull(this._adds, item.timestamp)) continue;

      const sanitized = sanitizeCapabilities(item.capability);
      const record = {
        peerId: item.peerId,
        capability: sanitized,
        timestamp: item.timestamp,
        seq
      };
      this._adds.set(item.peerId, record);

      const cloned = this._cloneCapability(sanitized);
      changedAdds.push({ peerId: item.peerId, capability: cloned, timestamp: item.timestamp, seq });
      if (this._isActiveEntry(item.peerId, now)) {
        updatedPeerIds.push(item.peerId);
        this.emit('peerUpdated', { peerId: item.peerId, capability: cloned, timestamp: item.timestamp });
      }
    }

    for (const rem of incomingRemoves) {
      if (!rem || typeof rem !== 'object') continue;
      if (typeof rem.peerId !== 'string' || !rem.peerId.trim()) continue;
      if (typeof rem.timestamp !== 'number' || !Number.isFinite(rem.timestamp)) continue;
      if (rem.timestamp > now + this.maxFutureDriftMs) continue;
      if (now - rem.timestamp > this.tombstoneTtlMs) continue;

      const wasActive = this._isActiveEntry(rem.peerId, now);
      const existing = this._removes.get(rem.peerId);
      if (existing && rem.timestamp <= existing.timestamp) continue;
      if (!existing && !this._evictOldestIfFull(this._removes, rem.timestamp)) continue;

      this._removes.set(rem.peerId, { peerId: rem.peerId, timestamp: rem.timestamp });
      changedRemoves.push({ peerId: rem.peerId, timestamp: rem.timestamp });

      if (wasActive && !this._isActiveEntry(rem.peerId, now)) {
        removedPeerIds.push(rem.peerId);
        this.emit('peerRemoved', { peerId: rem.peerId, timestamp: rem.timestamp });
      }
    }

    const changed = changedAdds.length > 0 || changedRemoves.length > 0;
    if (changed) {
      this.emit('updated', { added: updatedPeerIds, removed: removedPeerIds });
      this._broadcastDelta(
        {
          kind: 'CAP_GOSSIP_SYNC',
          version: 1,
          senderId: this.nodeId,
          adds: changedAdds,
          removes: changedRemoves
        },
        sourceStream
      );
    }

    return {
      mergedAdds: changedAdds.length,
      mergedRemoves: changedRemoves.length,
      changed
    };
  }

  _broadcastDelta(deltaMsg, excludeStream = null) {
    if (!this.isEnabled() || this._streams.size === 0) return;
    if ((!deltaMsg.adds || deltaMsg.adds.length === 0) && (!deltaMsg.removes || deltaMsg.removes.length === 0)) {
      return;
    }
    for (const stream of Array.from(this._streams)) {
      if (stream === excludeStream) continue;
      if (!stream || stream.destroyed || !stream.writable) {
        this._streams.delete(stream);
        continue;
      }
      stream.sendMessage(deltaMsg).catch(() => {
        this._streams.delete(stream);
      });
    }
  }

  /**
   * Attaches a P2PStream for gossip over STREAM_FLAG_MSG.
   * Disabled fail-closed in 'local' and 'strict' modes.
   * @param {object} stream
   * @param {object} [options]
   * @returns {boolean}
   */
  attachStream(stream, options = {}) {
    if (!stream || typeof stream.sendMessage !== 'function' || typeof stream.on !== 'function') {
      throw new TypeError('Invalid P2PStream: expected stream with sendMessage()');
    }
    if (!this.isEnabled()) {
      return false;
    }
    if (this._streams.has(stream)) {
      return true;
    }

    this._streams.add(stream);
    const onMessage = (msg) => {
      if (msg && typeof msg === 'object' && msg.kind === 'CAP_GOSSIP_SYNC') {
        this.merge(msg, stream);
      }
    };
    const onCleanup = () => {
      this._streams.delete(stream);
      stream.removeListener('message', onMessage);
    };

    stream.on('message', onMessage);
    stream.once('close', onCleanup);
    stream.once('error', onCleanup);

    if (options.sendInitial !== false && !stream.destroyed && stream.writable) {
      stream.sendMessage(this.exportState()).catch(() => {});
    }

    return true;
  }

  /**
   * Binds CapabilityGossip to a P2PNode's inbound multiplexed streams.
   * Only handles streams whose first STREAM_FLAG_MSG has kind === 'CAP_GOSSIP_SYNC'.
   * @param {object} p2pNode
   * @returns {CapabilityGossip}
   */
  attachNode(p2pNode) {
    if (!p2pNode || typeof p2pNode.on !== 'function') {
      throw new TypeError('Invalid P2PNode: expected EventEmitter');
    }
    if (this._attachedNodes.has(p2pNode)) {
      return this;
    }
    this._attachedNodes.add(p2pNode);

    p2pNode.on('stream', (stream) => {
      if (!stream || typeof stream.once !== 'function') return;
      const onFirstMessage = (msg) => {
        if (!msg || typeof msg !== 'object' || msg.kind !== 'CAP_GOSSIP_SYNC') {
          return;
        }
        if (!this.isEnabled()) {
          if (typeof stream.reset === 'function') stream.reset();
          else if (typeof stream.destroy === 'function') stream.destroy();
          return;
        }
        this.attachStream(stream, { sendInitial: true });
        this.merge(msg, stream);
      };
      stream.once('message', onFirstMessage);
    });

    return this;
  }

  /**
   * Opens a multiplexed P2PStream to `peerId` and sends the local CRDT state via STREAM_FLAG_MSG.
   * @param {object} p2pNode
   * @param {string} peerId
   * @param {object} [options]
   * @returns {Promise<{ sent: boolean, reason?: string, stream?: object }>}
   */
  async syncWithPeer(p2pNode, peerId, options = {}) {
    if (!this.isEnabled()) {
      return { sent: false, reason: 'GOSSIP_DISABLED' };
    }
    if (!p2pNode || typeof p2pNode.createStream !== 'function') {
      throw new TypeError('Invalid P2PNode: createStream() required');
    }
    const stream = p2pNode.createStream(peerId, options);
    this.attachStream(stream, { sendInitial: false });
    const snapshot = this.exportState(options.sinceTimestamp || 0);
    await stream.sendMessage(snapshot);
    return { sent: true, stream };
  }

  close() {
    for (const stream of Array.from(this._streams)) {
      try {
        if (!stream.destroyed) stream.destroy();
      } catch {}
    }
    this._streams.clear();
  }
}

module.exports = {
  CapabilityGossip,
  QUANTIZED_CAPABILITY_KEYS,
  sanitizeCapabilities
};
