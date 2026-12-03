'use strict';

const { describe, test } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');

const { MeshCryptoEngine, canonicalJson, safeJsonStringify } = require('../src/crypto');
const { ProofOfComputeLedger } = require('../src/ledger');
const { CheckpointManager } = require('../src/checkpoint');

describe('Crypto Hardening: X25519 Forward Secrecy, Transcripts, Blinded IDs & Replay Windows', () => {
  test('ephemeral X25519 session keys provide forward secrecy and reject low-order / self keys', () => {
    const alice = new MeshCryptoEngine();
    const bob = new MeshCryptoEngine();

    const ephA1 = alice.generateEphemeralX25519();
    const ephB1 = bob.generateEphemeralX25519();
    const kA1 = alice.deriveX25519SessionKey(ephA1.privateKey, ephB1.publicKey, { epoch: 1 });
    const kB1 = bob.deriveX25519SessionKey(ephB1.privateKey, ephA1.publicKeyBuffer, { epoch: 1 });
    assert.strictEqual(kA1.length, 32);
    assert.deepStrictEqual(kA1, kB1);

    // Fresh ephemeral keys yield independent session keys (forward secrecy)
    const ephA2 = alice.generateEphemeralX25519();
    const ephB2 = bob.generateEphemeralX25519();
    const kA2 = alice.deriveX25519SessionKey(ephA2.privateKey, ephB2.spkiHex, { epoch: 1 });
    assert.notStrictEqual(kA1.toString('hex'), kA2.toString('hex'));

    // Reject self-reflection and all-zero low-order X25519 point
    assert.throws(() => alice.deriveX25519SessionKey(ephA1.privateKey, ephA1.publicKey), /self ephemeral/i);
    assert.throws(() => alice.deriveX25519SessionKey(ephA1.privateKey, '00'.repeat(32)), /all-zero/i);
    assert.throws(() => alice.deriveX25519SessionKey(ephA1.privateKey, Buffer.alloc(32, 0)), /all-zero/i);
  });

  test('domain-separated Ed25519 transcript signing and epoch-blinded peer IDs', () => {
    const node = new MeshCryptoEngine();
    const transcript = 'handshake:nodeA:nodeB:nonce123';
    const sig = node.signTranscript(transcript);
    assert.strictEqual(sig.length, 128);
    assert.strictEqual(node.verifyTranscript(transcript, sig, node.identityPublicKeyHex), true);
    assert.strictEqual(node.verifyTranscript(transcript + '!', sig, node.identityPublicKeyHex), false);

    // Cross-domain isolation: attestation signature must not validate as transcript signature and vice versa
    const attSig = node.signAttestation(transcript);
    assert.strictEqual(node.verifyTranscript(transcript, attSig, node.identityPublicKeyHex), false);
    assert.strictEqual(node.verifyAttestation(transcript, undefined, sig, node.identityPublicKeyHex), false);

    // Epoch-blinded peer IDs are 40-char hex, deterministic per (salt, bucket), and unlinkable across epochs
    const b1 = node.deriveBlindedPeerId('epoch-salt-1', 0);
    const b1Repeat = node.deriveBlindedPeerId('epoch-salt-1', 0);
    const b2 = node.deriveBlindedPeerId('epoch-salt-2', 0);
    const bBucket = node.deriveBlindedPeerId('epoch-salt-1', 1);
    assert.match(b1, /^[0-9a-f]{40}$/);
    assert.strictEqual(b1, b1Repeat);
    assert.notStrictEqual(b1, b2);
    assert.notStrictEqual(b1, bBucket);
    assert.notStrictEqual(b1, node.nodeId);
  });

  test('removes publicKey HMAC fallback and supports metric-bound HMAC PoC', () => {
    const worker = new MeshCryptoEngine();
    const verifier = new MeshCryptoEngine();
    const secret = crypto.randomBytes(32);

    assert.throws(() => worker.signProofOfCompute('s1', [1, 2]), TypeError);
    assert.throws(() => worker.signProofOfCompute('s1', [1, 2], ''), TypeError);
    assert.throws(() => worker.signProofOfCompute('s1', [1, 2], worker.publicKey), /public key/i);
    assert.throws(() => worker.signProofOfCompute('s1', [1, 2], verifier.publicKey), /public key/i);
    assert.throws(() => worker.signProofOfCompute('s1', [1, 2], worker.identityPublicKeyHex), /public key/i);

    const meta = {
      workerId: worker.nodeId,
      requesterId: verifier.nodeId,
      executionTimeMs: 25,
      inputSize: 2,
      complexityFactor: 1
    };
    const mac = worker.signProofOfCompute('s1', [1, 2], secret, meta);
    assert.strictEqual(verifier.verifyProofOfCompute('s1', [1, 2], mac, secret, meta), true);
    assert.strictEqual(verifier.verifyProofOfCompute('s1', [1, 2], mac, worker.publicKey, meta), false);
    assert.strictEqual(
      verifier.verifyProofOfCompute('s1', [1, 2], mac, secret, { ...meta, executionTimeMs: 1500 }),
      false
    );
  });

  test('decryptShard rejects untrusted wire packet.aad fallback and epoch mismatch', () => {
    const alice = new MeshCryptoEngine();
    const bob = new MeshCryptoEngine();
    const key = alice.deriveSessionKey(bob.publicKey, { epoch: 2 });

    const pkt = alice.encryptShard({ hello: 'world' }, key, { aad: 'ctx-a', epoch: 2 });
    // packet.aad is not leaked by default
    assert.strictEqual(pkt.aad, undefined);
    assert.deepStrictEqual(bob.decryptShard(pkt, key, { aad: 'ctx-a', epoch: 2 }), { hello: 'world' });

    // Omitting options.aad fails closed even if an attacker injects packet.aad
    const injectedAadPkt = { ...pkt, aad: Buffer.from('ctx-a', 'utf8').toString('hex') };
    assert.throws(() => bob.decryptShard(injectedAadPkt, key, { epoch: 2 }), /did not supply expected options\.aad/i);
    assert.throws(() => bob.decryptShard(pkt, key, { epoch: 2 }), /authentication tag verification failed/i);

    // Epoch mismatch fails closed
    assert.throws(() => bob.decryptShard(pkt, key, { aad: 'ctx-a', epoch: 1 }), /Epoch mismatch/i);
  });

  test('per-peer outbound nonces, O(1) sliding bitmask, and bounded LRU peerNonceFloors prevent post-eviction replay', () => {
    const fixedNow = 1700000000000;
    const sender = new MeshCryptoEngine({ now: () => fixedNow, maxTrackedPeers: 2 });
    const receiver = new MeshCryptoEngine({
      now: () => fixedNow,
      slidingWindowSize: 64,
      maxTrackedPeers: 2,
      maxPeerNonceFloors: 2
    });
    const key = sender.deriveSessionKey(receiver.publicKey);

    // Per-peer outbound nonces stay isolated per peerId
    const pA1 = sender.encryptShard({ a: 1 }, key, { peerId: 'peer-A' });
    const pB1 = sender.encryptShard({ b: 1 }, key, { peerId: 'peer-B' });
    const pA2 = sender.encryptShard({ a: 2 }, key, { peerId: 'peer-A' });
    assert.strictEqual(pA1.nonce, 1);
    assert.strictEqual(pB1.nonce, 1);
    assert.strictEqual(pA2.nonce, 2);

    // Sliding window bitmask tracks out-of-order and rejects duplicates
    assert.strictEqual(receiver.validateWirePacket({ timestamp: fixedNow, nonce: 100, epoch: 1 }, 'p1', { epoch: 1 }), true);
    assert.strictEqual(receiver.validateWirePacket({ timestamp: fixedNow, nonce: 95, epoch: 1 }, 'p1', { epoch: 1 }), true);
    assert.strictEqual(receiver.validateWirePacket({ timestamp: fixedNow, nonce: 95, epoch: 1 }, 'p1', { epoch: 1 }), false);
    // Reject epoch rollback
    assert.strictEqual(receiver.validateWirePacket({ timestamp: fixedNow, nonce: 101, epoch: 0 }, 'p1', { epoch: 0 }), false);
    assert.strictEqual(receiver.getReplayStats('p1').seenCount, 2);

    // Evict 'p1' into peerNonceFloors by tracking p2 and p3
    assert.strictEqual(receiver.validateWirePacket({ timestamp: fixedNow, nonce: 10 }, 'p2'), true);
    assert.strictEqual(receiver.validateWirePacket({ timestamp: fixedNow, nonce: 10 }, 'p3'), true);
    assert.strictEqual(receiver.peerReplayStates.has('p1'), false);
    assert.strictEqual(receiver.peerNonceFloors.get('p1').floor, 100);

    // Replay of nonce 99 (< evicted floor 100, previously inside window) MUST be rejected!
    assert.strictEqual(receiver.validateWirePacket({ timestamp: fixedNow, nonce: 99 }, 'p1'), false);
    assert.strictEqual(receiver.validateWirePacket({ timestamp: fixedNow, nonce: 100 }, 'p1'), false);
    assert.strictEqual(receiver.validateWirePacket({ timestamp: fixedNow, nonce: 101 }, 'p1'), true);

    // peerNonceFloors stays bounded at maxPeerNonceFloors (2)
    assert.ok(receiver.peerNonceFloors.size <= 2);
  });

  test('canonicalJson distinguishes Map/Set/Date/RegExp/BigInt and rejects circular/non-finite values', () => {
    const outputs = new Set([
      canonicalJson({}),
      canonicalJson(new Map()),
      canonicalJson(new Set()),
      canonicalJson(new Date('2026-01-01T00:00:00.000Z')),
      canonicalJson(/abc/i),
      canonicalJson(123n),
      canonicalJson('123n')
    ]);
    assert.strictEqual(outputs.size, 7);
    assert.strictEqual(canonicalJson({ b: 2, a: 1 }), safeJsonStringify({ a: 1, b: 2 }));
    assert.throws(() => safeJsonStringify({ bad: NaN }), TypeError);
    const circ = {};
    circ.self = circ;
    assert.throws(() => safeJsonStringify(circ), TypeError);
  });
});

describe('Ledger Hardening: Metric-Bound Ed25519 PoC, Privacy Mode, Signed Snapshots & Bounds', () => {
  test('verifyAndSettle rejects publicKey HMAC fallback and enforces full metric-bound Ed25519 PoC', () => {
    const ledger = new ProofOfComputeLedger();
    const requester = new MeshCryptoEngine();
    const worker = new MeshCryptoEngine();
    ledger.createAccount(requester.nodeId, 500);

    const shardId = 'shard-ed25519-01';
    const resultData = { sum: 42 };
    const resultHash = crypto.createHash('sha256').update(canonicalJson(resultData)).digest('hex');

    // 1. Metric-less Ed25519 signature { shardId, resultHash } MUST be rejected
    const metriclessSig = worker.signAttestation(shardId, resultData);
    const metriclessRes = ledger.verifyAndSettle({
      requesterId: requester.nodeId,
      workerId: worker.nodeId,
      shardId,
      resultData,
      proofOfCompute: metriclessSig,
      executionMetrics: { executionTimeMs: 50, inputSize: 2 },
      workerIdentityPublicKey: worker.identityPublicKeyHex,
      throwOnInvalidSignature: false
    });
    assert.strictEqual(metriclessRes.settled, false);

    // 2. PublicKey passed as hmacSecret MUST be rejected
    const sharedSecret = crypto.randomBytes(32);
    const hmacSig = worker.signProofOfCompute(shardId, resultData, sharedSecret);
    const pubKeyFallbackRes = ledger.verifyAndSettle({
      requesterId: requester.nodeId,
      workerId: worker.nodeId,
      shardId,
      resultData,
      proofOfCompute: hmacSig,
      executionMetrics: { executionTimeMs: 50, inputSize: 2 },
      workerPublicKey: worker.publicKey,
      hmacSecret: worker.publicKey,
      throwOnInvalidSignature: false
    });
    assert.strictEqual(pubKeyFallbackRes.settled, false);

    // 3. Full metric-bound Ed25519 signature succeeds, and any metric inflation fails closed
    const boundPayload = {
      shardId,
      resultHash,
      workerId: worker.nodeId,
      requesterId: requester.nodeId,
      executionTimeMs: 50,
      inputSize: 2,
      complexityFactor: 1
    };
    const boundSig = worker.signAttestation(boundPayload);

    const inflatedRes = ledger.verifyAndSettle({
      requesterId: requester.nodeId,
      workerId: worker.nodeId,
      shardId,
      resultData,
      proofOfCompute: boundSig,
      executionMetrics: { executionTimeMs: 1500, inputSize: 2, complexityFactor: 1 },
      workerIdentityPublicKey: worker.identityPublicKeyHex
    });
    assert.strictEqual(inflatedRes.settled, false);
    assert.strictEqual(ledger.getBalance(requester.nodeId), 500);

    const validRes = ledger.verifyAndSettle({
      requesterId: requester.nodeId,
      workerId: worker.nodeId,
      shardId,
      resultData,
      proofOfCompute: boundSig,
      executionMetrics: { executionTimeMs: 50, inputSize: 2, complexityFactor: 1 },
      workerIdentityPublicKey: worker.identityPublicKeyHex,
      attestationNonce: 'ed-nonce-1'
    });
    assert.strictEqual(validRes.settled, true);
    assert.strictEqual(validRes.cost, 5.1);
  });

  test('blinded privacyMode, Ed25519-signed exportState, fromState verification, and bounded replay sets', () => {
    const signer = new MeshCryptoEngine();
    const ledger = new ProofOfComputeLedger({
      privacyMode: 'blinded',
      maxComplexityFactor: 25,
      allowSelfSettle: true,
      maxReplayEntries: 3,
      maxNoncesPerWorker: 2,
      maxTrackedWorkers: 2,
      requireMetricBoundProof: true
    });
    const req = new MeshCryptoEngine();
    const wrk = new MeshCryptoEngine();
    ledger.createAccount(req.nodeId, 1000);

    const hmacKey = crypto.randomBytes(32);
    for (let i = 0; i < 4; i++) {
      const shardId = `s-blind-${i}`;
      const resultData = { i };
      const metrics = { executionTimeMs: 20, inputSize: 2, complexityFactor: 2 };
      const sig = wrk.signProofOfCompute(shardId, resultData, hmacKey, {
        workerId: wrk.nodeId,
        requesterId: req.nodeId,
        ...metrics
      });
      const out = ledger.verifyAndSettle({
        requesterId: req.nodeId,
        workerId: wrk.nodeId,
        shardId,
        resultData,
        proofOfCompute: sig,
        hmacSecret: hmacKey,
        executionMetrics: metrics,
        attestationNonce: `n-${i}`
      });
      assert.strictEqual(out.settled, true);
    }

    // Blinded audit log hides raw requesterId & workerId while passing verifyAuditLog()
    assert.strictEqual(ledger.verifyAuditLog().valid, true);
    assert.notStrictEqual(ledger.auditLog[0].requesterId, req.nodeId);
    assert.notStrictEqual(ledger.auditLog[0].workerId, wrk.nodeId);

    // Bounded replay caches
    assert.ok(ledger.settledAttestations.size <= 3);
    assert.ok(ledger.usedNonces.get(wrk.nodeId).size <= 2);

    // Signed exportState & verified fromState preserves maxComplexityFactor & allowSelfSettle
    const signedSnap = ledger.exportState({ privateKey: signer.identityPrivateKey });
    assert.ok(signedSnap.stateSignature);
    const restored = ProofOfComputeLedger.fromState(signedSnap, {
      requireStateSignature: true,
      stateSignerPublicKey: signer.identityPublicKeyHex
    });
    assert.strictEqual(restored.maxComplexityFactor, 25);
    assert.strictEqual(restored.allowSelfSettle, true);
    assert.strictEqual(restored.privacyMode, 'blinded');
    assert.strictEqual(restored.requireMetricBoundProof, true);

    // Tampered signed snapshot fails closed
    const tamperedSigned = JSON.parse(JSON.stringify(signedSnap));
    tamperedSigned.accounts[0].balance += 100;
    assert.throws(() => ProofOfComputeLedger.fromState(tamperedSigned, { requireStateSignature: true }), /stateSignature/i);

    // Tampered auditLog locks ledger fail-closed and throws in strict mode
    const unsignedTampered = ledger.exportState();
    unsignedTampered.auditLog[0].cost = 9999;
    assert.throws(() => ProofOfComputeLedger.fromState(unsignedTampered, { strict: true }), /integrity violation/i);
    const locked = ProofOfComputeLedger.fromState(unsignedTampered);
    assert.strictEqual(locked.verifyAuditLog().valid, false);
    assert.throws(() => locked.creditAccount(req.nodeId, 10), /Ledger locked/i);
  });

  test('toMicroCredits precision on large decimals and unambiguous releaseEscrow', () => {
    const ledger = new ProofOfComputeLedger();
    ledger.createAccount('req-prec', 1234567890.123456);
    assert.strictEqual(ledger.getBalance('req-prec'), 1234567890.123456);

    const esc = ledger.reserveEscrow('req-prec', 10.5);
    assert.ok(esc.escrowId.startsWith('escrow:'));
    const rel = ledger.releaseEscrow({ escrowId: esc.escrowId, requesterId: 'req-prec', amount: 5.25 });
    assert.strictEqual(rel.released, 5.25);
    assert.strictEqual(rel.reserved, 5.25);
  });
});

describe('Checkpoint Hardening: Async Race, Encrypted Checkpoints, Safe Codec & Eviction', () => {
  test('startPeriodicCheckpoint holds concurrency guard across async Promises', async () => {
    const manager = new CheckpointManager();
    let activeCalls = 0;
    let maxConcurrent = 0;
    let saved = 0;
    let deadline;
    const completed = new Promise((resolve, reject) => {
      manager.on('checkpointSaved', () => { if (++saved === 2) resolve(); });
      deadline = setTimeout(() => reject(new Error('Two periodic checkpoints did not complete')), 10000);
    });

    manager.startPeriodicCheckpoint('async-shard', async () => {
      activeCalls += 1;
      maxConcurrent = Math.max(maxConcurrent, activeCalls);
      await new Promise((r) => setTimeout(r, 45));
      activeCalls -= 1;
      return { step: saved + 1 };
    }, 10);

    try {
      await completed;
      assert.strictEqual(maxConcurrent, 1, 'Async stateProviderFn must never overlap concurrently');
    } finally {
      clearTimeout(deadline);
      manager.stopPeriodicCheckpoint('async-shard');
    }
  });

  test('AES-256-GCM encrypted checkpoints, shardId/timestamp binding, and cloned returns', () => {
    const key = crypto.randomBytes(32);
    const manager = new CheckpointManager({ encryptionKey: key });
    const secretPayload = { modelSecret: 'top-secret-weights-xyz', weights: new Float32Array([1.25, -2.5]) };

    const saved = manager.saveCheckpoint('shard-enc-1', secretPayload, { stepIndex: 7, nested: { a: 1 } });
    assert.strictEqual(saved.encrypted, true);

    const clonedLatest = manager.getLatestCheckpoint('shard-enc-1');
    assert.ok(!clonedLatest.stateBuffer.toString('utf8').includes('top-secret-weights-xyz'));

    // Mutating cloned entry must not affect stored checkpoint
    clonedLatest.stateBuffer[0] ^= 0xff;
    clonedLatest.meta.nested.a = 999;

    const restored = manager.restoreCheckpoint('shard-enc-1');
    assert.strictEqual(restored.state.modelSecret, 'top-secret-weights-xyz');
    assert.strictEqual(restored.meta.nested.a, 1);

    // Cross-shard transplant fails checksum bound to shardId
    const entryA = manager.getCheckpoints('shard-enc-1', { clone: true })[0];
    manager.checkpoints.set('shard-enc-2', [entryA]);
    assert.throws(() => manager.restoreCheckpoint('shard-enc-2'), /integrity violation/i);

    // Timestamp tampering fails checksum
    const rawHistory = manager.getCheckpoints('shard-enc-1');
    rawHistory[0].timestamp += 1;
    assert.throws(() => manager.restoreCheckpoint('shard-enc-1'), /integrity violation/i);
  });

  test('safe OSCP1 codec rejects V8 0xff magic, preserves literal "42n" strings, and caps maxShards', () => {
    const manager = new CheckpointManager({ maxShards: 2, strictJson: true });

    // Reject V8 0xff magic bytes fail-closed
    assert.throws(() => manager.deserializeState(Buffer.from([0xff, 0x0f, 0x6f, 0x00])), /v8\.deserialize\(\) is disabled/i);

    // Literal strings matching /-?\d+n$/ stay strings through save/restore and strictJson JSON fallback
    const literalState = { text: '42n', negText: '-100n', realBig: 42n };
    const buf = manager.serializeState(literalState);
    const decoded = manager.deserializeState(buf);
    assert.strictEqual(decoded.text, '42n');
    assert.strictEqual(decoded.negText, '-100n');
    assert.strictEqual(decoded.realBig, 42n);

    const strictJsonOut = manager.deserializeState(Buffer.from('{"s":"42n","__proto__":{"pwn":1},"prototype":{"pwn2":1}}'));
    assert.strictEqual(strictJsonOut.s, '42n');
    assert.strictEqual(({}).pwn, undefined);
    assert.strictEqual(({}).pwn2, undefined);

    // maxShards cap enforced even when all shards have active periodic intervals
    manager.startPeriodicCheckpoint('s1', () => ({ v: 1 }), 1000);
    manager.saveCheckpoint('s1', { v: 1 });
    manager.startPeriodicCheckpoint('s2', () => ({ v: 2 }), 1000);
    manager.saveCheckpoint('s2', { v: 2 });
    manager.startPeriodicCheckpoint('s3', () => ({ v: 3 }), 1000);
    manager.saveCheckpoint('s3', { v: 3 });

    assert.strictEqual(manager.checkpoints.size, 2);
    assert.strictEqual(manager.checkpoints.has('s1'), false);
    manager.clearAll();
  });
});
