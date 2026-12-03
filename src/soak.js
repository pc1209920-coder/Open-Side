'use strict';

const assert = require('node:assert/strict');
const dgram = require('node:dgram');
const { once } = require('node:events');
const { performance } = require('node:perf_hooks');
const { setImmediate: nextTurn } = require('node:timers/promises');
const { ComputeSea } = require('./index');
const { MeshCryptoEngine } = require('./crypto');
const { ProofOfComputeLedger } = require('./ledger');
const { P2PNode } = require('./node');
const { BlindedRelayServer, BlindedRelayClient } = require('./transport/relay');
const { StunClient, encodeStunMessage, parseStunMessage, encodeXorMappedAddressAttr,
  STUN_MSG_TYPE } = require('./transport/nat');

function waitFor(emitter, event) {
  return once(emitter, event, { signal: AbortSignal.timeout(10000) });
}

async function meshRound(nodes, iteration) {
  const newcomer = new P2PNode({ enforceTelemetry: false, handshakeTimeoutMs: 5000 });
  nodes.push(newcomer);
  const endpoint = await newcomer.listen({ host: '127.0.0.1', port: 0, allowIpcFallback: false });
  await Promise.all(nodes.slice(0, -1).map(async (node) => {
    const socket = await node.connect({ host: '127.0.0.1', port: endpoint.port });
    await node.initiateHandshake(socket, newcomer.crypto.publicKey);
    const result = await node.dispatchRemoteShard(newcomer.nodeId, {
      shardId: 'soak-' + iteration, taskCode: 'return data + 1;', inputData: iteration
    }, { timeoutMs: 5000 });
    assert.equal(result.output, iteration + 1);
  }));
  if (nodes.length < 3) return 0;
  const retired = nodes.shift();
  const disconnected = nodes.map((node) => waitFor(node, 'peerDisconnected'));
  await Promise.all([retired.close(), ...disconnected]);
  for (const node of nodes) {
    assert.equal(node.peers.has(retired.nodeId), false);
    assert.equal(node.peers.size, 1);
  }
  return 1;
}

async function natRound(stun, server, iteration) {
  // Change the mapped port deterministically and lose the first request on each mapping.
  // The STUN server and client stay on loopback throughout the simulation.
  const mappedPort = 20000 + iteration;
  let dropped = false;
  const respond = (packet, remote) => {
    if (!dropped) { dropped = true; return; }
    const { transactionId } = parseStunMessage(packet);
    const value = encodeXorMappedAddressAttr(remote.address, mappedPort, transactionId);
    const response = encodeStunMessage({ type: STUN_MSG_TYPE.BINDING_RESPONSE, transactionId, attributes: [value] });
    server.send(response.buffer, remote.port, remote.address);
  };
  server.on('message', respond);
  try {
    const endpoint = await stun.discoverPublicEndpoint('127.0.0.1', server.address().port, 3000);
    assert.equal(endpoint.port, mappedPort);
    assert.ok(dropped);
  } finally {
    server.off('message', respond);
  }
}

async function relayRound(relay, endpoint, iteration) {
  const worker = new BlindedRelayClient(endpoint);
  const requester = new BlindedRelayClient(endpoint);
  const relayToken = 'soak-token-' + iteration;
  worker.on('tunnel', (tunnel) => tunnel.on('error', () => {}));
  try {
    await worker.registerWorker({ relayToken, maxFrameSize: 256, maxBytesPerMin: 400 });
    const opened = waitFor(worker, 'tunnel');
    const tunnel = await requester.dial({ relayToken });
    const [remote] = await opened;
    tunnel.on('error', () => {});
    const received = waitFor(remote, 'data');
    tunnel.write(Buffer.alloc(200));
    assert.equal((await received)[0].length, 200);
    const saturated = waitFor(tunnel, 'error');
    tunnel.write(Buffer.alloc(250));
    assert.equal((await saturated)[0].code, 'ERR_RELAY_QUOTA_EXCEEDED');
    const connected = await requester.dial({ relayToken });
    connected.on('error', () => {});
    const closed = new Promise((resolve) => connected.once('close', resolve));
    await Promise.all([closed, worker.close(), waitFor(relay, 'workerUnregistered')]);
    assert.equal(relay.getUsage(relayToken), null);
  } finally {
    await Promise.all([worker.close(), requester.close()]);
  }
}

async function consensusRound(iteration) {
  const sea = new ComputeSea({ enableP2P: false, enableLedger: true, initialBalance: 100, handleSignals: false });
  const engines = Array.from({ length: 5 }, () => new MeshCryptoEngine());
  let cancelled = false;
  try {
    for (const [rank, engine] of engines.entries()) {
      sea.registerPeer(engine.nodeId, engine.publicKey, {
        standbyReady: true,
        reputationScore: 0.8,
        executor: async ({ shard, sessionKey, signal }) => {
          if (rank === 4) {
            await new Promise((resolve, reject) => {
              const abort = () => {
                cancelled = true;
                reject(new Error('Straggler cancelled'));
              };
              if (signal.aborted) abort();
              else signal.addEventListener('abort', abort, { once: true });
            });
          }
          if (rank > 0) await nextTurn();
          const output = [rank === 0 ? -1 : iteration + 1];
          return { output, executionTimeMs: 1,
            proofOfCompute: engine.signProofOfCompute(shard.shardId, output, sessionKey), hmacSecret: sessionKey };
        }
      });
    }
    const dissenter = engines[0].nodeId;
    const initialReputation = sea.router.peerTable.get(dissenter).reputationScore;
    const result = await sea.submitWorkload('return data.map(n => n + 1);', [iteration], {
      verifyMode: 'quorum', quorumSize: 5, speculativeEndgame: true, shardTimeoutMs: 5000
    });
    assert.equal(result.status, 'COMPLETED', JSON.stringify(result));
    assert.deepEqual(result.output, [iteration + 1]);
    assert.ok(result.consensus[0].dissentingPeers.includes(dissenter));
    assert.ok(sea.router.peerTable.get(dissenter).reputationScore < initialReputation);
    assert.equal(cancelled, true);
    assert.equal(sea.ledger.getBalance(engines[4].nodeId), 0);
    assert.equal(sea.ledger.getTotalReserved(), 0);
    assert.ok(sea.ledger.verifyAuditLog().valid);
  } finally {
    await sea.close();
  }
}

async function ledgerRound(ledger, worker, iteration) {
  const secret = Buffer.alloc(32, 7);
  const shardId = 'ledger-soak-' + iteration;
  const output = [iteration];
  const proofOfCompute = worker.signProofOfCompute(shardId, output, secret);
  ledger.reserveEscrow('payer', 1, shardId);
  if (iteration % 25 === 0) {
    const before = ledger.exportState();
    const reserved = before.escrows.reduce((sum, row) => sum + BigInt(row.amountMicro), 0n);
    assert.equal(before.accounts.reduce((sum, row) => sum + BigInt(row.balanceMicro) - BigInt(row.reservedMicro), reserved), 100000000n);
  }
  const [, settled] = await Promise.all([
    nextTurn().then(() => ledger.transfer('payer', 'relay', 0.000001)),
    nextTurn().then(() => ledger.verifyAndSettle({
      requesterId: 'payer', workerId: worker.nodeId, shardId, resultData: output, proofOfCompute,
      executionMetrics: { executionTimeMs: 1, inputSize: 1 }, workerPublicKey: worker.publicKey, hmacSecret: secret
    })),
    nextTurn().then(() => ledger.transfer('relay', 'payer', 0.000001))
  ]);
  assert.equal(settled.settled, true, JSON.stringify(settled));
  // Recycle the worker's payout so that run length is independent of the seed balance.
  ledger.transfer(worker.nodeId, 'payer', settled.cost);
  assert.equal(ledger.getTotalReserved(), 0);
}

async function runSoak({ iterations = 100 } = {}) {
  if (!Number.isInteger(iterations) || iterations < 3 || iterations > 10000) {
    throw new RangeError('Soak iterations must be an integer from 3 through 10000');
  }
  const relay = new BlindedRelayServer();
  const stun = new StunClient({ privacyMode: 'balanced' });
  const server = dgram.createSocket('udp4');
  const nodes = [];
  const ledger = new ProofOfComputeLedger();
  const worker = new MeshCryptoEngine();
  ledger.createAccount('payer', 100);
  ledger.createAccount('relay', 0);
  const started = performance.now();
  const sample = () => {
    if (global.gc) global.gc();
    const { heapUsed, arrayBuffers, rss } = process.memoryUsage();
    return { retainedBytes: heapUsed + arrayBuffers, rss };
  };
  let meshChurns = 0;
  let natRebindings = 0;
  let relayDisconnects = 0;
  let quorumRounds = 0;
  let baseline;
  let memoryGrowthBytes = 0;
  let rssGrowthBytes = 0;
  try {
    const relayAddress = await relay.listen({ host: '127.0.0.1', port: 0 });
    const bound = waitFor(server, 'listening');
    server.bind(0, '127.0.0.1');
    await bound;
    for (let i = 0; i < iterations; i++) {
      meshChurns += await meshRound(nodes, i);
      if (i % 10 === 0 || i === iterations - 1) {
        await natRound(stun, server, i);
        await relayRound(relay, { host: '127.0.0.1', port: relayAddress.port }, i);
        await consensusRound(i);
        natRebindings++;
        relayDisconnects++;
        quorumRounds++;
      }
      await ledgerRound(ledger, worker, i);
      if (i === 0 || i % 25 === 0 || i === iterations - 1) {
        const memory = sample();
        baseline ??= memory;
        memoryGrowthBytes = Math.max(memoryGrowthBytes, memory.retainedBytes - baseline.retainedBytes);
        rssGrowthBytes = Math.max(rssGrowthBytes, memory.rss - baseline.rss);
      }
    }
    const final = ledger.exportState();
    const totalMicrocredits = final.accounts.reduce((sum, row) => sum + BigInt(row.balanceMicro), 0n);
    assert.equal(totalMicrocredits, 100000000n);
    assert.equal(final.escrows.length, 0);
    assert.ok(ledger.verifyAuditLog().valid);
    assert.ok(memoryGrowthBytes < 48 * 1024 ** 2, `Heap/buffer growth exceeded 48 MiB: ${memoryGrowthBytes}`);
    assert.ok(rssGrowthBytes < 128 * 1024 ** 2, `RSS growth exceeded 128 MiB: ${rssGrowthBytes}`);
    return { ok: true, iterations, meshChurns, natRebindings, relayDisconnects, quorumRounds,
      settlements: iterations, totalMicrocredits: totalMicrocredits.toString(),
      memoryGrowthBytes, rssGrowthBytes, forcedGc: Boolean(global.gc), elapsedMs: Math.round(performance.now() - started) };
  } finally {
    await Promise.all([...nodes.map((node) => node.close()), relay.close(),
      new Promise((resolve) => { try { server.close(resolve); } catch { resolve(); } })]);
  }
}

module.exports = { runSoak };
