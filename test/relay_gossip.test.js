'use strict';

const { describe, test } = require('node:test');
const assert = require('node:assert/strict');
const EventEmitter = require('node:events');
const os = require('node:os');
const path = require('node:path');
const { Duplex } = require('node:stream');

const {
  BlindedRelayServer,
  BlindedRelayClient,
  RelayTunnelStream,
  verifyRelayReceipt
} = require('../src/transport/relay');
const {
  P2PNode,
  LanDiscovery,
  BandwidthLimitError,
  DEFAULT_LAN_MULTICAST_ADDR,
  DEFAULT_LAN_MULTICAST_PORT
} = require('../src/node');
const { CapabilityGossip, QUANTIZED_CAPABILITY_KEYS } = require('../src/gossip');
const {
  ProofOfComputeLedger,
  DoubleSpendAttemptError,
  InsufficientCreditBalanceError,
  UnknownAccountError,
  CreditOverflowError
} = require('../src/ledger');
const { GridRouter } = require('../src/router');
const { MeshCryptoEngine } = require('../src/crypto');

let ipcSeq = 0;
function makeUniqueIpcPath(tag = 'rg') {
  ipcSeq += 1;
  const suffix = `${tag}-${process.pid}-${Date.now()}-${ipcSeq}`;
  if (process.platform === 'win32') {
    return `\\\\.\\pipe\\openside-rg-${suffix}`;
  }
  return path.join(os.tmpdir(), `openside-rg-${suffix}.sock`);
}

function isTcpRestrictedError(err) {
  return Boolean(err && (err.code === 'EACCES' || err.code === 'EPERM'));
}

async function listenRelayWithFallback(relay, tag = 'relay') {
  try {
    return await relay.listen({ host: '127.0.0.1', port: 0, allowIpcFallback: false });
  } catch (err) {
    if (!isTcpRestrictedError(err)) throw err;
    return await relay.listen({ ipcPath: makeUniqueIpcPath(tag) });
  }
}

async function createRelayedP2PPair(relayEp, relayToken, optsWorker = {}, optsRequester = {}) {
  const relay = new BlindedRelayServer({ ...(relayEp.ipcPath ? { ipcPath: relayEp.ipcPath } : { port: 0 }) });
  const ep = await listenRelayWithFallback(relay, 'pair');
  const workerRelayClient = new BlindedRelayClient(ep);
  const reqRelayClient = new BlindedRelayClient(ep);
  const workerNode = new P2PNode(optsWorker);
  const requesterNode = new P2PNode(optsRequester);

  workerRelayClient.on('tunnel', (duplex) => {
    workerNode.attachTransportStream(duplex, { direction: 'inbound', endpoint: { relay: true } });
  });

  await workerRelayClient.registerWorker({
    relayToken,
    workerId: workerNode.nodeId,
    ttlMs: 60_000,
    maxConcurrentStreams: 8
  });

  const tunnel = await reqRelayClient.dial({ relayToken, requesterId: requesterNode.nodeId });
  assert.ok(tunnel instanceof Duplex);
  const sock = await requesterNode.connect({ stream: tunnel });
  await requesterNode.initiateHandshake(sock, workerNode.crypto.publicKey);

  return { relay, ep, workerRelayClient, reqRelayClient, workerNode, requesterNode, tunnel };
}

describe('SCS-002 Blinded Relay Transport & P2PNode Duplex Tunneling', () => {
  test('BlindedRelay splices Duplex tunnel for unmodified P2PNode ECDH/AES-GCM handshake, shard execution & P2PStream', async () => {
    const {
      relay,
      workerRelayClient,
      reqRelayClient,
      workerNode,
      requesterNode
    } = await createRelayedP2PPair({}, 'relay-tok-e2e');

    try {
      // 1. Remote encrypted shard dispatch over blinded relay tunnel
      const secretToken = 'SECRET_SHARD_TOKEN_98765';
      const shardResult = await requesterNode.dispatchRemoteShard(workerNode.nodeId, {
        shardId: 'relayed-shard-1',
        taskCode: `return data.map(x => ({ val: x * 2, tag: "${secretToken}" }));`,
        inputData: [3, 7]
      });
      assert.deepStrictEqual(shardResult.output, [
        { val: 6, tag: secretToken },
        { val: 14, tag: secretToken }
      ]);

      // 2. Multiplexed P2PStream over relayed Duplex tunnel
      const stream = requesterNode.createStream(workerNode.nodeId);
      const recvPromise = new Promise((resolve) => {
        workerNode.on('stream', (inboundStream) => {
          const chunks = [];
          inboundStream.on('data', (c) => chunks.push(c));
          inboundStream.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
        });
      });
      await new Promise((res, rej) => stream.end(Buffer.from('tunnel-stream-ok'), (e) => (e ? rej(e) : res())));
      const received = await recvPromise;
      assert.strictEqual(received, 'tunnel-stream-ok');

      // 3. Metered accounting and signed relay settlement receipt
      const usage = relay.getUsage('relay-tok-e2e');
      assert.ok(usage);
      assert.ok(usage.totalBytes > 0);
      assert.ok(usage.bytesFromRequester > 0);
      assert.ok(usage.bytesFromWorker > 0);
      assert.strictEqual(usage.activeStreams, 1);

      const receipt = relay.createSettlementReceipt({
        relayToken: 'relay-tok-e2e',
        payerId: requesterNode.nodeId,
        costPerByte: 0.001
      });
      assert.strictEqual(verifyRelayReceipt(receipt), true);
      assert.strictEqual(receipt.bytesRelayed, usage.totalBytes);
      // Tamper fails verification
      assert.strictEqual(verifyRelayReceipt({ ...receipt, cost: receipt.cost + 99 }), false);
    } finally {
      await Promise.allSettled([
        requesterNode.close(),
        workerNode.close(),
        reqRelayClient.close(),
        workerRelayClient.close(),
        relay.close()
      ]);
    }
  });

  test('BlindedRelayServer enforces token TTL, maxConcurrentStreams, maxFrameSize, and sliding-window maxBytesPerMin', async () => {
    let nowMs = 1_700_000_000_000;
    const relay = new BlindedRelayServer({ now: () => nowMs, maxFrameSize: 65536 });
    const ep = await listenRelayWithFallback(relay, 'policy');
    const workerClient = new BlindedRelayClient(ep);
    const reqClient = new BlindedRelayClient(ep);

    const quotaEvents = [];
    relay.on('quotaExceeded', (evt) => quotaEvents.push(evt));

    try {
      // Unknown token rejected
      await assert.rejects(
        () => reqClient.dial({ relayToken: 'non-existent-token' }),
        (err) => err.code === 'ERR_INVALID_RELAY_TOKEN'
      );

      // Register token with tight limits: 1 stream max, 256B frame max, 400B/min quota, 5000ms TTL
      await workerClient.registerWorker({
        relayToken: 'strict-tok',
        ttlMs: 5000,
        maxConcurrentStreams: 1,
        maxFrameSize: 256,
        maxBytesPerMin: 400
      });

      const workerTunnels = [];
      workerClient.on('tunnel', (t) => {
        t.on('error', () => {});
        workerTunnels.push(t);
      });

      // Stream 1 opens cleanly
      const t1 = await reqClient.dial({ relayToken: 'strict-tok' });
      t1.on('error', () => {});
      assert.ok(t1 instanceof RelayTunnelStream);

      // Concurrent Stream 2 rejected (maxConcurrentStreams = 1)
      await assert.rejects(
        () => reqClient.dial({ relayToken: 'strict-tok' }),
        (err) => err.code === 'ERR_RELAY_MAX_STREAMS'
      );

      // Send 200 bytes (within 256B frame & 400B/min window)
      const echoPromise = new Promise((resolve) => {
        workerTunnels[0].once('data', (d) => resolve(d));
      });
      t1.write(Buffer.alloc(200, 0x41));
      const got200 = await echoPromise;
      assert.strictEqual(got200.length, 200);

      // Oversized frame (> 256B) rejected fail-closed
      const t1ErrorOrClose = new Promise((resolve) => {
        t1.once('error', (e) => resolve(e));
        t1.once('close', () => resolve(null));
      });
      t1.write(Buffer.alloc(300, 0x42));
      await t1ErrorOrClose;

      // Re-dial Stream 2 after Stream 1 closed; consume remaining quota (200 + 250 = 450 > 400)
      const t2 = await reqClient.dial({ relayToken: 'strict-tok' });
      const t2ErrP = new Promise((resolve) => t2.once('error', resolve));
      t2.write(Buffer.alloc(250, 0x43));
      const quotaErr = await t2ErrP;
      assert.strictEqual(quotaErr.code, 'ERR_RELAY_QUOTA_EXCEEDED');
      assert.strictEqual(quotaEvents.length, 1);

      // Slide window past 60s? First test TTL expiry at +6000ms
      nowMs += 6000;
      await assert.rejects(
        () => reqClient.dial({ relayToken: 'strict-tok' }),
        (err) => err.code === 'ERR_RELAY_TOKEN_EXPIRED'
      );
    } finally {
      await Promise.allSettled([reqClient.close(), workerClient.close(), relay.close()]);
    }
  });
});

describe('SCS-002 P2PNode Bandwidth Limiter & Opt-In LanDiscovery', () => {
  test('P2PNode enforces bandwidthLimiter (canConsumeBandwidth / consumeBandwidth) on wire traffic', async () => {
    const router = new GridRouter('limited-node', {
      maxUploadBytesPerSec: 400,
      maxDownloadBytesPerSec: 100_000
    });
    const server = new P2PNode();
    const client = new P2PNode({ bandwidthLimiter: router });
    const exceededEvents = [];
    client.on('bandwidthExceeded', (e) => exceededEvents.push(e));

    try {
      let ep;
      try {
        ep = await server.listen({ host: '127.0.0.1', port: 0, allowIpcFallback: false });
      } catch (err) {
        if (!isTcpRestrictedError(err)) throw err;
        ep = await server.listen({ ipcPath: makeUniqueIpcPath('bw-srv') });
      }
      const sock = await client.connect(ep);
      // Handshake frame exceeds 400 bytes -> rejected cleanly via BandwidthLimitError
      await assert.rejects(
        () => client.initiateHandshake(sock, server.crypto.publicKey),
        (err) => err instanceof BandwidthLimitError && err.code === 'ERR_BANDWIDTH_EXCEEDED'
      );
      assert.ok(exceededEvents.some((e) => e.direction === 'upload'));
    } finally {
      await Promise.allSettled([server.close(), client.close()]);
    }
  });

  test('LanDiscovery uses 239.255.79.83:41234, rejects port 5353, disabled in local/strict, works in balanced', async () => {
    assert.strictEqual(DEFAULT_LAN_MULTICAST_ADDR, '239.255.79.83');
    assert.strictEqual(DEFAULT_LAN_MULTICAST_PORT, 41234);

    // Rejects mDNS port 5353 fail-closed
    assert.throws(() => new LanDiscovery({ port: 5353 }), RangeError);

    // Disabled in local and strict privacy modes
    const localDisc = new LanDiscovery({ privacyMode: 'local' });
    assert.strictEqual(localDisc.isEnabled(), false);
    await assert.rejects(() => localDisc.start(), (e) => e.code === 'ERR_PRIVACY_DISCOVERY_DISABLED');

    const strictDisc = new LanDiscovery({ privacyMode: 'strict' });
    assert.strictEqual(strictDisc.isEnabled(), false);
    await assert.rejects(() => strictDisc.start(), (e) => e.code === 'ERR_PRIVACY_DISCOVERY_DISABLED');

    // Deterministic bus-backed mock dgram test in balanced mode
    const bus = new EventEmitter();
    const createMockDgram = () => ({
      createSocket() {
        const sock = new EventEmitter();
        sock.bind = (port, _addr) => {
          sock._boundPort = port || 41234;
          queueMicrotask(() => sock.emit('listening'));
        };
        sock.address = () => ({ address: '0.0.0.0', port: sock._boundPort || 41234 });
        sock.addMembership = () => {};
        sock.dropMembership = () => {};
        sock.setMulticastTTL = () => {};
        sock.setMulticastLoopback = () => {};
        const onBus = (buf, rinfo) => sock.emit('message', buf, rinfo);
        bus.on('packet', onBus);
        sock.send = (buf, offset, length, _port, _addr, cb) => {
          const slice = Buffer.from(buf.subarray(offset, offset + length));
          queueMicrotask(() => bus.emit('packet', slice, { address: '192.168.1.50', port: sock._boundPort }));
          if (cb) cb(null);
        };
        sock.close = (cb) => {
          bus.removeListener('packet', onBus);
          if (cb) cb();
        };
        return sock;
      }
    });

    const cryptoA = new MeshCryptoEngine();
    const cryptoB = new MeshCryptoEngine();
    const nodeB = new P2PNode({ crypto: cryptoB, privacyMode: 'balanced' });
    const discA = new LanDiscovery({
      privacyMode: 'balanced',
      crypto: cryptoA,
      listenPort: 45101,
      capabilities: { tier: 'TIER_1', loadBucket: 'LOW', memBucket: 'HIGH', relayReady: true },
      dgram: createMockDgram(),
      periodic: false
    });
    const discB = new LanDiscovery({
      privacyMode: 'balanced',
      crypto: cryptoB,
      listenPort: 45102,
      dgram: createMockDgram(),
      periodic: false
    });

    try {
      const discovered = new Promise((resolve) => nodeB.once('lanPeerDiscovered', resolve));
      nodeB.lanDiscovery = discB;
      discB.on('peerDiscovered', (p) => nodeB.emit('lanPeerDiscovered', p));

      await discB.start({ autoAnnounce: false, periodic: false });
      await discA.start({ autoAnnounce: true, periodic: false });

      const peer = await discovered;
      assert.strictEqual(peer.nodeId, cryptoA.nodeId);
      assert.strictEqual(peer.port, 45101);
      assert.strictEqual(peer.host, '192.168.1.50');
      assert.strictEqual(peer.capabilities.tier, 'TIER_1');
      assert.strictEqual(discA.getDiscoveredPeers().length, 0);
    } finally {
      await Promise.allSettled([discA.stop(), nodeB.close()]);
    }
  });
});

describe('SCS-002 CapabilityGossip LWW-Set CRDT', () => {
  test('Propagates strictly quantized capability buckets over P2PStream (STREAM_FLAG_MSG) and strips raw telemetry', async () => {
    const {
      relay,
      workerRelayClient,
      reqRelayClient,
      workerNode,
      requesterNode
    } = await createRelayedP2PPair({}, 'gossip-tok');

    const gossipA = new CapabilityGossip({ nodeId: requesterNode.nodeId, privacyMode: 'balanced' });
    const gossipB = new CapabilityGossip({ nodeId: workerNode.nodeId, privacyMode: 'balanced' });
    gossipA.attachNode(requesterNode);
    gossipB.attachNode(workerNode);

    try {
      // Publish with extra raw telemetry that MUST be stripped
      const pub = gossipA.publishLocal({
        tier: 'TIER_1',
        loadBucket: 'LOW',
        memBucket: 'HIGH',
        thermalBucket: 'COOL',
        powerBucket: 'AC',
        models: ['llama3.2:3b', 'nomic-embed'],
        relayReady: true,
        cpuCount: 16,
        freeMemBytes: 987654321,
        ip: '203.0.113.5'
      });
      assert.strictEqual(pub.published, true);
      assert.deepStrictEqual(Object.keys(pub.capability).sort(), [...QUANTIZED_CAPABILITY_KEYS].sort());

      const updatedOnB = new Promise((resolve) => {
        gossipB.on('peerUpdated', (evt) => {
          if (evt.peerId === requesterNode.nodeId) resolve(evt);
        });
      });

      const syncRes = await gossipA.syncWithPeer(requesterNode, workerNode.nodeId);
      assert.strictEqual(syncRes.sent, true);

      const evt = await updatedOnB;
      assert.strictEqual(evt.peerId, requesterNode.nodeId);
      assert.deepStrictEqual(Object.keys(evt.capability).sort(), [...QUANTIZED_CAPABILITY_KEYS].sort());
      assert.strictEqual(evt.capability.tier, 'TIER_1');
      assert.strictEqual(evt.capability.thermalBucket, 'COOL');
      assert.strictEqual(evt.capability.powerBucket, 'AC');
      assert.deepStrictEqual(evt.capability.models, ['llama3.2:3b', 'nomic-embed']);
      assert.strictEqual(evt.capability.relayReady, true);
      assert.strictEqual(evt.capability.cpuCount, undefined);
      assert.strictEqual(evt.capability.freeMemBytes, undefined);
      assert.strictEqual(evt.capability.ip, undefined);
    } finally {
      gossipA.close();
      gossipB.close();
      await Promise.allSettled([
        requesterNode.close(),
        workerNode.close(),
        reqRelayClient.close(),
        workerRelayClient.close(),
        relay.close()
      ]);
    }
  });

  test('LWW-Set CRDT conflict resolution, bounded maxEntries eviction, and disabled in local/strict modes', () => {
    // Disabled in local and strict
    const localGossip = new CapabilityGossip({ nodeId: 'n1', privacyMode: 'local' });
    const strictGossip = new CapabilityGossip({ nodeId: 'n1', privacyMode: 'strict' });
    assert.strictEqual(localGossip.isEnabled(), false);
    assert.strictEqual(strictGossip.isEnabled(), false);
    assert.strictEqual(localGossip.publishLocal({ tier: 'TIER_1' }).published, false);
    assert.strictEqual(strictGossip.merge({ adds: [{ peerId: 'p2', capability: { tier: 'TIER_1' }, timestamp: Date.now() }] }).ignored, true);

    // Bounded LWW-Set conflict & eviction
    let now = 1_000_000;
    const g = new CapabilityGossip({ nodeId: 'local', privacyMode: 'balanced', maxEntries: 2, now: () => now });
    g.merge({
      adds: [
        { peerId: 'p1', capability: { tier: 'TIER_2', loadBucket: 'MEDIUM' }, timestamp: now - 200 },
        { peerId: 'p2', capability: { tier: 'TIER_1', loadBucket: 'LOW' }, timestamp: now - 100 }
      ]
    });
    assert.strictEqual(g.listPeers().length, 2);

    // Adding p3 evicts oldest (p1)
    g.merge({
      adds: [{ peerId: 'p3', capability: { tier: 'TIER_3', powerBucket: 'BATTERY_LOW' }, timestamp: now - 50 }]
    });
    assert.strictEqual(g.getPeerCapabilities('p1'), null);
    assert.ok(g.getPeerCapabilities('p2'));
    assert.ok(g.getPeerCapabilities('p3'));

    // LWW tombstone remove-wins on equal timestamp, newer add resurrects
    g.merge({ removes: [{ peerId: 'p2', timestamp: now - 100 }] });
    assert.strictEqual(g.getPeerCapabilities('p2'), null);
    g.merge({ adds: [{ peerId: 'p2', capability: { tier: 'TIER_1', relayReady: true }, timestamp: now - 90 }] });
    assert.strictEqual(g.getPeerCapabilities('p2').capability.relayReady, true);
  });
});

describe('SCS-002 ProofOfComputeLedger.transfer & Audit Log Validation', () => {
  test('Atomic BigInt micro-credit transfers, escrow protection, and mixed SETTLEMENT/TRANSFER/RELAY_SETTLEMENT audit chaining', () => {
    const ledger = new ProofOfComputeLedger();
    ledger.createAccount('alice', 100);
    ledger.createAccount('bob', 0);

    // Sub-credit micro-transfer (0.1 + 0.2 = 0.3 exact)
    const t1 = ledger.transfer('alice', 'bob', 0.1, { type: 'TRANSFER', memo: 'step1' });
    const t2 = ledger.transfer('alice', 'bob', 0.2, { type: 'TRANSFER', memo: 'step2' });
    assert.strictEqual(t1.transferred, true);
    assert.strictEqual(t2.transferred, true);
    assert.strictEqual(ledger.getBalance('alice'), 99.7);
    assert.strictEqual(ledger.getBalance('bob'), 0.3);
    assert.strictEqual(ledger.getTotalBalance(), 100);

    // Escrow protection: reserve 99.6 leaving 0.1 available -> 0.2 fails fail-closed
    ledger.reserveEscrow('alice', 99.6, 'shard-hold');
    assert.throws(() => ledger.transfer('alice', 'bob', 0.2), InsufficientCreditBalanceError);
    ledger.releaseEscrow('alice', 99.6, 'shard-hold');
    assert.throws(() => ledger.transfer('unknown-user', 'bob', 1), UnknownAccountError);
    assert.throws(() => ledger.transfer('alice', 'alice', 0.05), /Self-transfer rejected/i);

    // Overflow protection (check on separate ledger or track expected total)
    const overflowLedger = new ProofOfComputeLedger();
    overflowLedger.createAccount('sender', 10);
    overflowLedger.createAccount('whale', Number.MAX_SAFE_INTEGER);
    assert.throws(() => overflowLedger.transfer('sender', 'whale', 0.05), CreditOverflowError);

    // Also include a standard 'SETTLEMENT' entry in the same auditLog alongside TRANSFER and RELAY_SETTLEMENT
    const workerCrypto = new MeshCryptoEngine();
    const hmacSecret = Buffer.alloc(32, 7);
    const shardId = 'mixed-audit-shard-1';
    const resultData = [2, 4];
    const poc = workerCrypto.signProofOfCompute(shardId, resultData, hmacSecret);
    const settled = ledger.verifyAndSettle({
      requesterId: 'alice',
      workerId: workerCrypto.nodeId,
      shardId,
      resultData,
      proofOfCompute: poc,
      executionMetrics: { executionTimeMs: 10, inputSize: 2 },
      workerPublicKey: workerCrypto.publicKey,
      hmacSecret
    });
    assert.strictEqual(settled.settled, true);
    const aliceAfterSettle = ledger.getBalance('alice');

    // Relay settlement with signed BlindedRelayServer receipt + replay prevention
    const relay = new BlindedRelayServer();
    relay._registrations.set('tok-rcpt', {
      relayToken: 'tok-rcpt',
      relayTokenHash: 'a'.repeat(64),
      workerId: 'bob',
      bytesFromRequester: 1200,
      bytesFromWorker: 800
    });
    const receipt = relay.createSettlementReceipt({
      relayToken: 'tok-rcpt',
      payerId: 'alice',
      cost: 0.05
    });

    const relRes = ledger.transfer('alice', relay.relayId, 0.05, {
      type: 'RELAY_SETTLEMENT',
      receipt
    });
    assert.strictEqual(relRes.type, 'RELAY_SETTLEMENT');
    assert.strictEqual(ledger.getBalance('alice'), Number((aliceAfterSettle - 0.05).toFixed(6)));
    assert.strictEqual(ledger.getBalance(relay.relayId), 0.05);
    assert.strictEqual(ledger.getTotalBalance(), 100);

    // Replay of same relay receipt rejected fail-closed
    assert.throws(
      () => ledger.transfer('alice', relay.relayId, 0.05, { type: 'RELAY_SETTLEMENT', receipt }),
      DoubleSpendAttemptError
    );

    // Tampered relay receipt signature rejected fail-closed
    const badReceipt = { ...receipt, receiptId: 'rcpt-tampered', bytesRelayed: 999999 };
    assert.throws(
      () => ledger.transfer('alice', relay.relayId, 0.05, { type: 'RELAY_SETTLEMENT', receipt: badReceipt }),
      /invalid Ed25519 signature/i
    );

    // Verify audit log across mixed TRANSFER + SETTLEMENT + RELAY_SETTLEMENT entries and across fromState()
    assert.deepStrictEqual(ledger.verifyAuditLog(), { valid: true, length: 4 });

    const snap = ledger.exportState();
    const rehydrated = ProofOfComputeLedger.fromState(snap);
    assert.deepStrictEqual(rehydrated.verifyAuditLog(), { valid: true, length: 4 });
    assert.strictEqual(rehydrated.getTotalBalance(), 100);

    // Tamper detection on TRANSFER entry
    const tamperedSnap = JSON.parse(JSON.stringify(snap));
    tamperedSnap.auditLog[1].amount = 999;
    const tamperedLedger = ProofOfComputeLedger.fromState(tamperedSnap);
    const badAudit = tamperedLedger.verifyAuditLog();
    assert.strictEqual(badAudit.valid, false);
    assert.match(badAudit.error, /digest mismatch/i);
  });
});
