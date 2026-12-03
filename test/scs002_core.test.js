'use strict';

const { describe, test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const {
  DEFAULT_GUARDRAILS,
  normalizeGuardrails,
  resolveStatePaths,
  loadConfig,
  saveConfig
} = require('../src/config');
const { GridRouter } = require('../src/router');
const { MeshCryptoEngine } = require('../src/crypto');
const { StandbySandbox } = require('../src/sandbox');
const { ComputeSea, createMinimalAddWasm } = require('../src/index');

function createMockOs(cpuLoad = 0.1, freeMemRatio = 0.7) {
  let totalUser = 0;
  let totalIdle = 0;
  const total = 1000;
  const free = Math.round(total * freeMemRatio);
  return {
    cpus() {
      const busy = Math.round(1000 * cpuLoad);
      const idle = 1000 - busy;
      totalUser += busy;
      totalIdle += idle;
      return [{ times: { user: totalUser, nice: 0, sys: 0, idle: totalIdle, irq: 0 } }];
    },
    freemem: () => free,
    totalmem: () => total
  };
}

describe('SCS-002 Core: Config, Router Guardrails/Probes, Ledger Persistence, Quorum, & DAG', () => {
  test('config.js extends DEFAULT_GUARDRAILS, normalizeGuardrails, and resolveStatePaths.ledgerFile', () => {
    assert.deepStrictEqual(DEFAULT_GUARDRAILS.thermal, { enabled: true, maxTempC: 80 });
    assert.deepStrictEqual(DEFAULT_GUARDRAILS.power, { pauseOnBattery: false, minBatteryPct: 25 });
    assert.deepStrictEqual(DEFAULT_GUARDRAILS.gameMode, {
      enabled: true,
      maxEventLoopDelayMs: 50,
      maxGpuUtilRatio: 0.30,
      processWatchlist: []
    });

    const norm = normalizeGuardrails({
      thermal: { enabled: true, maxTempC: 200 },
      power: { pauseOnBattery: true, minBatteryPct: 1 },
      gameMode: {
        enabled: true,
        maxEventLoopDelayMs: 2,
        maxGpuUtilRatio: 0.95,
        processWatchlist: ['  Cyberpunk2077.exe ', '', 'obs64.exe']
      }
    });
    assert.strictEqual(norm.thermal.maxTempC, 115);
    assert.strictEqual(norm.power.pauseOnBattery, true);
    assert.strictEqual(norm.power.minBatteryPct, 5);
    assert.strictEqual(norm.gameMode.maxEventLoopDelayMs, 5);
    assert.strictEqual(norm.gameMode.maxGpuUtilRatio, 0.95);
    assert.deepStrictEqual(norm.gameMode.processWatchlist, ['Cyberpunk2077.exe', 'obs64.exe']);

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'openside-scs002-cfg-'));
    try {
      const paths = resolveStatePaths({ dataDir: tmpDir });
      assert.strictEqual(paths.ledgerFile, path.join(path.resolve(tmpDir), 'ledger.json'));

      saveConfig({ guardrails: { thermal: { maxTempC: 72 }, power: { minBatteryPct: 35 } } }, { dataDir: tmpDir });
      saveConfig({ guardrails: { gameMode: { processWatchlist: ['valorant.exe'] } } }, { dataDir: tmpDir });
      const loaded = loadConfig({ dataDir: tmpDir });
      assert.strictEqual(loaded.guardrails.thermal.maxTempC, 72);
      assert.strictEqual(loaded.guardrails.power.minBatteryPct, 35);
      assert.deepStrictEqual(loaded.guardrails.gameMode.processWatchlist, ['valorant.exe']);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  test('GridRouter enforces schedule, idleOnly, thermal, power, game-mode probes, bandwidth & quantized telemetry', () => {
    let probeCalls = 0;
    let probeState = {
      tempC: 55,
      onBattery: false,
      batteryPct: 100,
      gpuUtilRatio: 0.1,
      watchlistMatch: null,
      userIdleSec: 120,
      isUserIdle: true,
      eventLoopDelayMs: 4
    };
    let nowMs = 1_000_000;

    const router = new GridRouter('router-guardrail', {
      os: createMockOs(0.1, 0.7),
      now: () => nowMs,
      hostProbeCacheTtlMs: 6000,
      probeProvider: () => {
        probeCalls += 1;
        return { ...probeState };
      },
      guardrails: {
        maxUploadKbps: 800,
        maxDownloadKbps: 1600,
        schedule: { enabled: true, startHour: 22, endHour: 7, idleOnly: true },
        thermal: { enabled: true, maxTempC: 80 },
        power: { pauseOnBattery: false, minBatteryPct: 25 },
        gameMode: { enabled: true, maxEventLoopDelayMs: 50, maxGpuUtilRatio: 0.30, processWatchlist: ['game.exe'] }
      }
    });

    try {
      // Bandwidth forwarding from guardrails (800 Kbps = 100,000 B/s)
      const bwStats = router.getBandwidthStats();
      assert.strictEqual(bwStats.upload.rateBytesPerSec, 100_000);
      assert.strictEqual(bwStats.download.rateBytesPerSec, 200_000);

      // Inside 22:00-07:00 schedule and nominal probes -> ACCEPT
      const nightDate = new Date(2026, 0, 1, 23, 0, 0);
      const okGate = router.canAcceptShard({ nowDate: nightDate });
      assert.strictEqual(okGate.accepted, true);
      assert.strictEqual(okGate.loadShedState, 'NOMINAL');
      assert.strictEqual(probeCalls, 1);

      // Cached probe hit within TTL
      const okGate2 = router.canAcceptShard({ nowDate: nightDate });
      assert.strictEqual(okGate2.accepted, true);
      assert.strictEqual(probeCalls, 1);

      // Outside schedule -> OUTSIDE_SCHEDULE
      const dayDate = new Date(2026, 0, 1, 14, 0, 0);
      assert.strictEqual(router.canAcceptShard({ nowDate: dayDate }).loadShedState, 'OUTSIDE_SCHEDULE');

      // User active -> SCHEDULE_USER_ACTIVE
      nowMs += 7000;
      probeState.isUserIdle = false;
      probeState.userIdleSec = 2;
      assert.strictEqual(router.canAcceptShard({ nowDate: nightDate }).loadShedState, 'SCHEDULE_USER_ACTIVE');
      assert.strictEqual(probeCalls, 2);

      // Thermal throttled -> THERMAL_THROTTLED
      nowMs += 7000;
      probeState.isUserIdle = true;
      probeState.userIdleSec = 120;
      probeState.tempC = 86;
      assert.strictEqual(router.canAcceptShard({ nowDate: nightDate }).loadShedState, 'THERMAL_THROTTLED');

      // Public telemetry exposes ONLY quantized thermalBucket & powerBucket
      const pubHot = router.getPublicTelemetry({ nowDate: nightDate });
      assert.strictEqual(pubHot.thermalBucket, 'HOT');
      assert.strictEqual(pubHot.powerBucket, 'AC');
      assert.strictEqual(pubHot.standbyReady, false);
      assert.strictEqual(pubHot.tempC, undefined);
      assert.strictEqual(pubHot.batteryPct, undefined);
      assert.strictEqual(pubHot.gpuUtilRatio, undefined);

      // Low battery -> BATTERY_LOW
      nowMs += 7000;
      probeState.tempC = 60;
      probeState.onBattery = true;
      probeState.batteryPct = 15;
      assert.strictEqual(router.canAcceptShard({ nowDate: nightDate }).loadShedState, 'BATTERY_LOW');
      assert.strictEqual(router.getPublicTelemetry({ nowDate: nightDate }).powerBucket, 'BATTERY_LOW');

      // Watchlist game active -> GAME_MODE_ACTIVE
      nowMs += 7000;
      probeState.onBattery = false;
      probeState.batteryPct = 100;
      probeState.watchlistMatch = 'game.exe';
      assert.strictEqual(router.canAcceptShard({ nowDate: nightDate }).loadShedState, 'GAME_MODE_ACTIVE');

      // GPU busy -> GPU_BUSY
      nowMs += 7000;
      probeState.watchlistMatch = null;
      probeState.gpuUtilRatio = 0.65;
      assert.strictEqual(router.canAcceptShard({ nowDate: nightDate }).loadShedState, 'GPU_BUSY');

      // Event loop lag -> EVENT_LOOP_LAG
      nowMs += 7000;
      probeState.gpuUtilRatio = 0.1;
      probeState.eventLoopDelayMs = 85;
      assert.strictEqual(router.canAcceptShard({ nowDate: nightDate }).loadShedState, 'EVENT_LOOP_LAG');

      // pauseOnBattery: true -> POWER_ON_BATTERY even at 90%
      router.updateGuardrails({ power: { pauseOnBattery: true } });
      nowMs += 7000;
      probeState.eventLoopDelayMs = 5;
      probeState.onBattery = true;
      probeState.batteryPct = 90;
      assert.strictEqual(router.canAcceptShard({ nowDate: nightDate }).loadShedState, 'POWER_ON_BATTERY');
    } finally {
      router.close();
    }
  });

  test('GridRouter.scoreStagePlacement scores DAG split-cost + CheckpointManager locality', () => {
    const router = new GridRouter('local-coord');
    router.checkpoints.saveCheckpoint('stage-a', { weights: [1, 2, 3] });

    const localPeer = {
      nodeId: 'local-coord',
      standbyReady: true,
      reputationScore: 0.9,
      capacityScore: 100,
      latencyMs: 5,
      activeShards: 0
    };
    const remotePeerNoCache = {
      nodeId: 'remote-1',
      standbyReady: true,
      reputationScore: 0.9,
      capacityScore: 100,
      latencyMs: 80,
      activeShards: 1
    };
    const busyPeer = {
      nodeId: 'busy-1',
      standbyReady: false,
      reputationScore: 1.0
    };

    const stage = {
      id: 'stage-b',
      dependsOn: ['stage-a'],
      estimatedBytes: 256 * 1024
    };

    const sLocal = router.scoreStagePlacement(stage, localPeer);
    const sRemote = router.scoreStagePlacement(stage, remotePeerNoCache);
    const sBusy = router.scoreStagePlacement(stage, busyPeer);

    assert.ok(sLocal > sRemote, `Expected local checkpointed peer (${sLocal}) > remote (${sRemote})`);
    assert.strictEqual(sBusy, -Infinity);
    router.close();
  });

  test('ComputeSea forwards guardrails, exposes SCS-002 capabilities, and persists ledger.json atomically', async () => {
    const caps = ComputeSea.getCapabilities();
    assert.strictEqual(typeof caps.wasi, 'boolean');
    assert.strictEqual(caps.dag, true);
    assert.strictEqual(caps.quorum, true);
    assert.strictEqual(typeof caps.relay, 'boolean');

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'openside-scs002-ledger-'));
    try {
      const sea1 = new ComputeSea({
        nodeId: 'persist-coord',
        enableP2P: false,
        persistLedger: true,
        dataDir: tmpDir,
        initialBalance: 200,
        handleSignals: false,
        guardrails: {
          thermal: { enabled: true, maxTempC: 77 },
          power: { pauseOnBattery: false, minBatteryPct: 30 }
        }
      });

      assert.strictEqual(sea1.autoDiscover, false);
      assert.strictEqual(sea1.router.guardrails.thermal.maxTempC, 77);

      const worker = await sea1.addLocalWorker({ latencyMs: 5 });
      assert.strictEqual(worker.router.guardrails.thermal.maxTempC, 77);
      sea1.updateGuardrails({ thermal: { maxTempC: 70 } });
      assert.strictEqual(worker.router.guardrails.thermal.maxTempC, 70);

      const res = await sea1.submitWorkload('return data.map(x => x + 1);', [1, 2], { chunkSize: 2 });
      assert.strictEqual(res.status, 'COMPLETED');
      const coordBalAfter = sea1.ledger.getBalance(sea1.nodeId);
      const workerBalAfter = sea1.ledger.getBalance(worker.workerId);
      assert.strictEqual(coordBalAfter + workerBalAfter, 200);

      await sea1.close();
      const expectedLedgerFile = path.join(path.resolve(tmpDir), 'ledger.json');
      assert.ok(fs.existsSync(expectedLedgerFile));

      const sea2 = new ComputeSea({
        nodeId: 'persist-coord',
        enableP2P: false,
        persistLedger: true,
        dataDir: tmpDir,
        handleSignals: false
      });
      try {
        assert.strictEqual(sea2.ledger.getBalance(sea2.nodeId), coordBalAfter);
        assert.strictEqual(sea2.ledger.getBalance(worker.workerId), workerBalAfter);
        assert.strictEqual(sea2.ledger.verifyAuditLog().valid, true);
      } finally {
        await sea2.close();
      }

      // Tampering ledger.json must fail-closed on reload
      const raw = JSON.parse(fs.readFileSync(expectedLedgerFile, 'utf8'));
      raw.accounts[0].balanceMicro = '999999999999';
      fs.writeFileSync(expectedLedgerFile, JSON.stringify(raw), 'utf8');
      assert.throws(() => new ComputeSea({
        enableP2P: false,
        persistLedger: true,
        dataDir: tmpDir,
        handleSignals: false
      }));
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  test('ComputeSea quorum 2-of-3 consensus, speculative endgame cancellation, fallback & escrow conservation', async () => {
    const sea = new ComputeSea({
      enableP2P: false,
      enableLedger: true,
      initialBalance: 300,
      handleSignals: false
    });

    try {
      // Insufficient quorum peers with quorumFallback: 'fail' rejects fail-closed
      const wFast1 = new MeshCryptoEngine();
      const wFast2 = new MeshCryptoEngine();
      const wSlow = new MeshCryptoEngine();
      const sandbox = new StandbySandbox();

      const mkHonestExecutor = (cryptoEngine) => async ({ shard, sessionKey }) => {
        const out = sandbox.executeIsolatedShard(shard);
        return {
          output: out.output,
          executionTimeMs: 5,
          proofOfCompute: cryptoEngine.signProofOfCompute(shard.shardId, out.output, sessionKey),
          hmacSecret: sessionKey
        };
      };

      sea.registerPeer(wFast1.nodeId, wFast1.publicKey, {
        standbyReady: true,
        latencyMs: 5,
        capacityScore: 200,
        executor: mkHonestExecutor(wFast1)
      });

      const failQuorum = await sea.submitWorkload('return data.map(x => x * 2);', [3, 4], {
        chunkSize: 2,
        verifyMode: 'quorum',
        quorumSize: 3,
        quorumFallback: 'fail'
      });
      assert.strictEqual(failQuorum.status, 'REJECTED');
      assert.strictEqual(failQuorum.reason, 'INSUFFICIENT_QUORUM_PEERS');

      // Best-effort fallback runs on available peer(s)
      const bestEffort = await sea.submitWorkload('return data.map(x => x * 2);', [3, 4], {
        chunkSize: 2,
        verifyMode: 'quorum',
        quorumSize: 3,
        quorumFallback: 'best-effort'
      });
      assert.strictEqual(bestEffort.status, 'COMPLETED');
      assert.deepStrictEqual(bestEffort.output, [6, 8]);

      // Now register 2nd honest fast peer and 3rd slow peer that gets cancelled via endgame
      let slowCancelled = false;
      sea.registerPeer(wFast2.nodeId, wFast2.publicKey, {
        standbyReady: true,
        latencyMs: 10,
        capacityScore: 180,
        executor: mkHonestExecutor(wFast2)
      });
      sea.registerPeer(wSlow.nodeId, wSlow.publicKey, {
        standbyReady: true,
        latencyMs: 50,
        capacityScore: 100,
        executor: async ({ shard, sessionKey, signal }) => {
          await new Promise((resolve, reject) => {
            const t = setTimeout(resolve, 400);
            if (typeof t.unref === 'function') t.unref();
            if (signal) {
              signal.addEventListener('abort', () => {
                clearTimeout(t);
                slowCancelled = true;
                reject(Object.assign(new Error('Cancelled'), { code: 'ERR_SHARD_CANCELLED' }));
              }, { once: true });
            }
          });
          const out = sandbox.executeIsolatedShard(shard);
          return {
            output: out.output,
            executionTimeMs: 10,
            proofOfCompute: wSlow.signProofOfCompute(shard.shardId, out.output, sessionKey),
            hmacSecret: sessionKey
          };
        }
      });

      const quorumRes = await sea.submitWorkload('return data.map(x => x + 10);', [1, 2], {
        chunkSize: 2,
        verifyMode: 'quorum',
        quorumSize: 3,
        speculativeEndgame: true
      });
      assert.strictEqual(quorumRes.status, 'COMPLETED');
      assert.deepStrictEqual(quorumRes.output, [11, 12]);
      assert.strictEqual(quorumRes.verifyMode, 'quorum');
      assert.strictEqual(quorumRes.consensus[0].consensusPeers.length, 2);
      assert.strictEqual(slowCancelled, true, 'Slow straggler replica must be aborted by speculative endgame');
      assert.strictEqual(sea.ledger.getBalance(wSlow.nodeId), 0, 'Cancelled straggler must receive 0 payout');
      assert.strictEqual(sea.ledger.getAccount(sea.nodeId).reserved, 0, 'All unused straggler escrow must be released');
      assert.strictEqual(sea.ledger.getTotalBalance(), 300, 'Ledger credit conservation must hold');
    } finally {
      await sea.close();
    }
  });

  test('ComputeSea.submitDAG validates cycles/depth/AST and runs JS + WASM + reduceFn diamond DAG', async () => {
    const sea = new ComputeSea({
      enableP2P: false,
      enableLedger: true,
      initialBalance: 500,
      handleSignals: false
    });

    try {
      await sea.addLocalWorker({ latencyMs: 5 });

      // 1. Cycle detection fail-closed
      const cycleRes = await sea.submitDAG({
        stages: [
          { id: 'a', dependsOn: ['b'], taskCode: 'return data;' },
          { id: 'b', dependsOn: ['a'], taskCode: 'return data;' }
        ]
      });
      assert.strictEqual(cycleRes.status, 'REJECTED');
      assert.strictEqual(cycleRes.reason, 'DAG_CYCLE_DETECTED');

      // 2. Depth check fail-closed
      const depthRes = await sea.submitDAG({
        maxDepth: 2,
        stages: [
          { id: 's1', taskCode: 'return 1;' },
          { id: 's2', dependsOn: ['s1'], taskCode: 'return data + 1;' },
          { id: 's3', dependsOn: ['s2'], taskCode: 'return data + 1;' }
        ]
      });
      assert.strictEqual(depthRes.status, 'REJECTED');
      assert.strictEqual(depthRes.reason, 'DAG_MAX_DEPTH_EXCEEDED');

      // 3. AST validation fail-closed
      const astRes = await sea.submitDAG({
        stages: [{ id: 'bad', taskCode: 'return process.env;' }]
      });
      assert.strictEqual(astRes.status, 'REJECTED');
      assert.strictEqual(astRes.reason, 'SANDBOX_VALIDATION_FAILED');

      // 4. Diamond DAG mixing JS stages + minimal WASM add stage + AST-validated string reduceFn
      const wasmBinary = createMinimalAddWasm();
      const dagRes = await sea.submitDAG({
        stages: [
          { id: 'scale', taskCode: 'return data.map(x => x * 2);', inputData: [2, 3, 4] },
          { id: 'wasmAdd', wasmBinary, exportName: 'add', args: [15, 27] },
          { id: 'sumScale', dependsOn: ['scale'], taskCode: 'return data.reduce((a, b) => a + b, 0);' },
          { id: 'join', dependsOn: ['sumScale', 'wasmAdd'], taskCode: 'return data.sumScale + data.wasmAdd;' }
        ],
        reduceFn: 'return { total: data.join, doubled: data.scale, wasm: data.wasmAdd };'
      });

      assert.strictEqual(dagRes.status, 'COMPLETED', `DAG failed: ${dagRes.reason} ${dagRes.error}`);
      // scale = [4, 6, 8] -> sumScale = 18; wasmAdd = 42; join = 60
      assert.deepStrictEqual(dagRes.output, { total: 60, doubled: [4, 6, 8], wasm: 42 });
      assert.strictEqual(sea.ledger.getTotalBalance(), 500);

      // 5. Trusted callback reduceFn
      const cbDagRes = await sea.submitDAG({
        stages: [
          { id: 'x', taskCode: 'return data + 5;', inputData: 10 }
        ],
        reduceFn: (outputs) => outputs.x * 3
      });
      assert.strictEqual(cbDagRes.status, 'COMPLETED');
      assert.strictEqual(cbDagRes.output, 45);
    } finally {
      await sea.close();
    }
  });

  test('_bindWorkerP2P handles cancelShard event and aborts active shard before sending SHARD_RESULT', async () => {
    const EventEmitter = require('node:events');
    const sea = new ComputeSea({ enableP2P: false, handleSignals: false });
    const fakeWorkerP2P = new EventEmitter();
    fakeWorkerP2P.nodeId = 'worker-cancel-test';
    const sentMessages = [];
    fakeWorkerP2P.sendEncryptedMessage = async (peerId, type, payload) => {
      sentMessages.push({ peerId, type, payload });
    };

    const workerCrypto = new MeshCryptoEngine();
    const slowSandbox = {
      validateTaskCode: () => ({ valid: true }),
      executeIsolatedShardAsync: async (shard) => {
        await new Promise((r) => setTimeout(r, 150));
        return { shardId: shard.shardId, output: [99], executionTimeMs: 150 };
      }
    };
    const workerRouter = new GridRouter(fakeWorkerP2P.nodeId);

    try {
      sea._bindWorkerP2P(fakeWorkerP2P, workerCrypto, slowSandbox, workerRouter, {});
      fakeWorkerP2P.emit('SHARD_DISPATCH', {
        dispatchId: 'disp-cancel-1',
        shard: { shardId: 'shard-cancel-1', index: 0, taskCode: 'return data;', inputData: [1] },
        requesterId: 'req-1'
      }, 'req-1');

      await new Promise((r) => setTimeout(r, 20));
      fakeWorkerP2P.emit('cancelShard', { shardId: 'shard-cancel-1', peerId: 'req-1' });
      await new Promise((r) => setTimeout(r, 180));

      assert.strictEqual(sentMessages.length, 0, 'Cancelled shard must not emit SHARD_RESULT or SHARD_ERROR');
    } finally {
      workerRouter.close();
      await sea.close();
    }
  });
});
