'use strict';

const { describe, test } = require('node:test');
const assert = require('node:assert/strict');
const { StandbySandbox, StandbyWorkerPool } = require('../src/sandbox');
const {
  WasmEngine,
  WasmWorkerPool,
  createMinimalAddWasm,
  inspectWasmMemoryLimits
} = require('../src/wasm');
const { GridRouter } = require('../src/router');

/**
 * Builds a minimal valid WASM binary exporting `add(i32, i32)->i32` with a Memory section.
 * @param {{ initial: number, maximum?: number }} memSpec
 */
function createWasmWithMemory({ initial, maximum }) {
  const hasMax = maximum !== undefined;
  const encodeVarUint = (n) => {
    const out = [];
    let v = n >>> 0;
    do {
      let b = v & 0x7f;
      v >>>= 7;
      if (v > 0) b |= 0x80;
      out.push(b);
    } while (v > 0);
    return out;
  };

  const memPayload = [
    0x01, // 1 memory
    hasMax ? 0x01 : 0x00,
    ...encodeVarUint(initial),
    ...(hasMax ? encodeVarUint(maximum) : [])
  ];

  return Buffer.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    // Type section: (i32, i32) -> i32
    0x01, 0x07, 0x01, 0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f,
    // Function section
    0x03, 0x02, 0x01, 0x00,
    // Memory section (section 5)
    0x05, memPayload.length, ...memPayload,
    // Export section: export "add" (func 0) & "memory" (mem 0)
    0x07, 0x10, 0x02,
      0x03, 0x61, 0x64, 0x64, 0x00, 0x00,
      0x06, 0x6d, 0x65, 0x6d, 0x6f, 0x72, 0x79, 0x02, 0x00,
    // Code section
    0x0a, 0x09, 0x01, 0x07, 0x00, 0x20, 0x00, 0x20, 0x01, 0x6a, 0x0b
  ]);
}

describe('Hardening: src/sandbox.js AST, VM, WorkerPool & Privacy', () => {
  test('Blocks 0x1e+identifier Number-token AST bypasses and handles ES2024 v-flag regexes', () => {
    const sandbox = new StandbySandbox();
    const bypassPayloads = [
      'return 0x1e+process.env;',
      'return 0x1e+data.__proto__;',
      'return 1e+Function("return 1")();',
      'return 0x1e+globalThis;',
      'return 1.e+eval("1");'
    ];

    for (const code of bypassPayloads) {
      const check = sandbox.validateTaskCode(code);
      assert.strictEqual(check.valid, false, `Expected Number-token bypass to fail validation: ${code}`);
      assert.throws(() => sandbox.executeIsolatedShard({ shardId: 'num-bypass', taskCode: code, inputData: [] }));
    }

    // Benign flat regexes (including `[[]`) and ES2024 v-flag nested classes still work & don't mask trailing forbidden tokens
    assert.strictEqual(sandbox.validateTaskCode('return /[[]/g.test("[");').valid, true);
    assert.strictEqual(sandbox.validateTaskCode('const r = /[[a]&&[b]]/v; return r.test("a");').valid, true);
    assert.strictEqual(sandbox.validateTaskCode('const r = /[[a]&&[/]]/v; return process;').valid, false);
  });

  test('Freezes iterator prototypes and prevents post-timeout iterator/getter hangs on host & worker', async () => {
    const sandbox = new StandbySandbox({ maxExecutionMs: 150 });

    // Mutating %MapIteratorPrototype%.next inside VM must fail in strict mode (frozen)
    assert.throws(() => {
      sandbox.executeIsolatedShard({
        shardId: 'iter-freeze',
        taskCode: 'const it = new Map([[1, 2]]).entries(); Object.getPrototypeOf(it).next = () => ({ value: [1, 2], done: false }); return new Map([[1, 2]]);',
        inputData: []
      });
    });

    // Even if returning valid Map/Set, reconstruction succeeds cleanly
    const mapRes = sandbox.executeIsolatedShard({
      shardId: 'map-ok',
      taskCode: 'return new Map([["a", 1], ["b", 2]]);',
      inputData: []
    });
    assert.ok(mapRes.output instanceof Map);
    assert.strictEqual(mapRes.output.get('b'), 2);

    // Worker toHost resists [Symbol.toStringTag] getter traps and error getter traps
    const tagRes = await sandbox.executeIsolatedShardAsync({
      shardId: 'tag-trap',
      taskCode: 'return { get [Symbol.toStringTag]() { while (true) {} }, ok: true };',
      inputData: []
    }, { timeoutMs: 250 });
    assert.deepStrictEqual(tagRes.output, { ok: true });

    await assert.rejects(
      () => sandbox.executeIsolatedShardAsync({
        shardId: 'err-getter-trap',
        taskCode: 'throw { get name() { while (true) {} }, get message() { while (true) {} } };',
        inputData: []
      }, { timeoutMs: 250 }),
      /Worker sandbox execution failed|execution/i
    );
  });

  test('Enforces cumulative output byte/node/ArrayBuffer limits and fast sparse-array handling', async () => {
    const sandbox = new StandbySandbox({ maxExecutionMs: 500 });

    // Warm up VM context before timing sparse-array fast path under parallel test load
    sandbox.executeIsolatedShard({ shardId: 'sparse-warmup', taskCode: 'return 1;', inputData: [] });

    // Sparse array of length 4,999,999 completes quickly via Object.keys rather than O(N) loop
    const started = process.cpuUsage();
    const sparseRes = sandbox.executeIsolatedShard({
      shardId: 'sparse-fast',
      taskCode: 'const a = []; a[4999999] = 42; return a;',
      inputData: []
    });
    const { user, system } = process.cpuUsage(started);
    assert.ok(user + system < 500_000, 'Sparse output must take under 500 ms of process CPU time');
    assert.strictEqual(sparseRes.output.length, 5000000);
    assert.strictEqual(sparseRes.output[4999999], 42);

    // Cumulative output > 2 MB via array of strings must reject cleanly
    assert.throws(
      () => sandbox.executeIsolatedShard({
        shardId: 'cum-bytes',
        taskCode: 'const s = "x".repeat(500000); return [s, s, s, s, s];',
        inputData: []
      }),
      /cumulative size|maximum/i
    );

    // Oversized ArrayBuffer > 2 MB rejected cleanly
    await assert.rejects(
      () => sandbox.executeIsolatedShardAsync({
        shardId: 'ab-limit',
        taskCode: 'return new ArrayBuffer(3 * 1024 * 1024);',
        inputData: []
      }),
      /cumulative size|maximum/i
    );
  });

  test('StandbyWorkerPool validates code/options and recovers queued jobs when minWarm=0', async () => {
    const pool = new StandbyWorkerPool({ minWarm: 0, maxWorkers: 1, memoryLimitMb: 32 });
    try {
      await assert.rejects(
        () => pool.execute({ shardId: 'bad-code', taskCode: 'return process.env;', inputData: [] }),
        /Forbidden identifier/i
      );
      await assert.rejects(
        () => pool.execute({ shardId: 'bad-timeout', taskCode: 'return 1;', inputData: [] }, { timeoutMs: Infinity }),
        /Invalid timeoutMs/i
      );
      await assert.rejects(
        () => pool.execute({ shardId: 'bad-mem', taskCode: 'return 1;', inputData: [] }, { memoryLimitMb: 128 }),
        /exceeds pool limit/i
      );

      // Crash the single worker with timeout while another job is queued; queue must not strand
      const pFail = pool.execute({ shardId: 'spin', taskCode: 'while(true){}', inputData: [] }, { timeoutMs: 80 });
      const pNext = pool.execute({ shardId: 'recover', taskCode: 'return 99;', inputData: [] }, { timeoutMs: 1000 });
      await assert.rejects(() => pFail, /timed out/i);
      const nextRes = await pNext;
      assert.strictEqual(nextRes.output, 99);
    } finally {
      await pool.terminateAllWorkers();
    }
  });

  test('Enforces maxTotalMemoryMb and strict privacyMode (Intl UTC virtualization, quantized timing, isolatePerRequester)', async () => {
    const strictSandbox = new StandbySandbox({
      privacyMode: 'strict',
      maxConcurrentWorkers: 2,
      maxTotalMemoryMb: 64,
      enableWorkerPool: true,
      minWarm: 1
    });
    try {
      await assert.rejects(
        () => strictSandbox.executeIsolatedShardAsync(
          { shardId: 'too-much-ram', taskCode: 'return 1;', inputData: [] },
          { memoryLimitMb: 128 }
        ),
        /maxTotalMemoryMb/i
      );

      const syncIntl = strictSandbox.executeIsolatedShard({
        shardId: 'intl-sync',
        taskCode: 'const opts = Intl.DateTimeFormat().resolvedOptions(); return { tz: opts.timeZone, loc: opts.locale, localStr: new Date(0).toLocaleString() };',
        inputData: []
      });
      assert.strictEqual(syncIntl.output.tz, 'UTC');
      assert.strictEqual(syncIntl.output.loc, 'en-US');
      assert.ok(syncIntl.output.localStr.includes('GMT'));
      assert.strictEqual(syncIntl.executionTimeMs % 10, 0);

      const asyncRes = await strictSandbox.executeIsolatedShardAsync({
        shardId: 'intl-async',
        requesterId: 'tenant-A',
        taskCode: 'return { tz: Intl.DateTimeFormat().resolvedOptions().timeZone, val: data[0] + 1 };',
        inputData: [41]
      });
      assert.deepStrictEqual(asyncRes.output, { tz: 'UTC', val: 42 });
      assert.strictEqual(asyncRes.executionTimeMs % 10, 0);
    } finally {
      await strictSandbox.terminateAllWorkers();
    }
  });
});

describe('Hardening: src/wasm.js Memory Bounds, TOCTOU & Worker Pool', () => {
  test('Rejects unbounded WASM Memory section and memory exceeding maxPages in sync and async paths', async () => {
    const engine = new WasmEngine({ initialPages: 1, maxPages: 4 });
    try {
      const unboundedWasm = createWasmWithMemory({ initial: 1 });
      const oversizedWasm = createWasmWithMemory({ initial: 1, maximum: 16 });
      const validWasm = createWasmWithMemory({ initial: 1, maximum: 4 });

      assert.strictEqual(inspectWasmMemoryLimits(unboundedWasm)[0].hasMax, false);
      assert.strictEqual(inspectWasmMemoryLimits(oversizedWasm)[0].maximum, 16);

      assert.throws(() => engine.instantiate(unboundedWasm), /explicit maximum/i);
      assert.throws(() => engine.execute(oversizedWasm, 'add', [1, 2]), /exceeds maxPages/i);

      await assert.rejects(
        () => engine.executeIsolatedWasmAsync({ shardId: 'wasm-unbounded', wasmBinary: unboundedWasm, exportName: 'add', args: [1, 2] }),
        /explicit maximum/i
      );
      await assert.rejects(
        () => engine.executeIsolatedWasmAsync({ shardId: 'wasm-oversized', wasmBinary: oversizedWasm, exportName: 'add', args: [1, 2] }),
        /exceeds maxPages/i
      );

      const okSync = engine.execute(validWasm, 'add', [10, 20]);
      assert.strictEqual(okSync.output, 30);

      const okAsync = await engine.executeIsolatedWasmAsync({
        shardId: 'wasm-valid-mem',
        wasmBinary: validWasm,
        exportName: 'add',
        args: [15, 25]
      });
      assert.strictEqual(okAsync.output, 40);
      assert.ok(okAsync.memoryBytes <= 4 * 65536);

      // Unbounded customImports.js.mem must be rejected
      const untrustedMem = new WebAssembly.Memory({ initial: 1 });
      assert.throws(() => engine.createSafeImports({ js: { mem: untrustedMem } }), /unbounded or exceeds maxPages/i);
    } finally {
      await engine.terminateAllWorkers();
    }
  });

  test('Supports DataView input, rejects Infinity timeout & non-primitive args, handles SAB copy, and uses WasmWorkerPool', async () => {
    const engine = new WasmEngine({ enableWorkerPool: true, minWarm: 1, maxWorkers: 2 });
    try {
      const addBin = createMinimalAddWasm();
      const ab = addBin.buffer.slice(addBin.byteOffset, addBin.byteOffset + addBin.byteLength);
      const dv = new DataView(ab);

      const dvRes = await engine.executeIsolatedWasmAsync({
        shardId: 'dv-async',
        wasmBinary: dv,
        exportName: 'add',
        args: [7, 8]
      });
      assert.strictEqual(dvRes.output, 15);
      assert.ok(engine.getPoolStats().totalWorkers >= 1);

      await assert.rejects(
        () => engine.executeIsolatedWasmAsync({
          shardId: 'inf-timeout',
          wasmBinary: addBin,
          exportName: 'add',
          args: [1, 2],
          timeoutMs: Infinity
        }),
        /positive finite number/i
      );

      assert.throws(
        () => engine.execute(addBin, 'add', [{ valueOf() { return 1; } }, 2]),
        /must be a number or bigint/i
      );

      // SharedArrayBuffer defensive copy compileModule
      const sab = new SharedArrayBuffer(addBin.length);
      const sabView = new Uint8Array(sab);
      sabView.set(addBin);
      const mod = engine.compileModule(sabView);
      assert.ok(mod instanceof WebAssembly.Module);
    } finally {
      await engine.terminateAllWorkers();
    }
  });
});

describe('Hardening: src/router.js Consensus, Anti-Spoofing, Heartbeat & BitTorrent Scheduler', () => {
  test('Prevents Map/Set/Date/RegExp consensus hash collisions and enforces peerId/registration rules', () => {
    const router = new GridRouter('coord');

    // Different Maps must NOT collide as "{}"
    assert.throws(
      () => router.evaluateConsensus([
        { peerId: 'p1', output: new Map([['a', 1]]) },
        { peerId: 'p2', output: new Map([['b', 2]]) },
        { peerId: 'p3', output: new Date(12345) }
      ]),
      /did not meet majority/i
    );

    // Matching Dates achieve 2-of-3 consensus
    const dCons = router.evaluateConsensus([
      { peerId: 'p1', output: new Date(1000) },
      { peerId: 'p2', output: new Date(1000) },
      { peerId: 'p3', output: new Date(2000) }
    ]);
    assert.strictEqual(dCons.consensusOutput.getTime(), 1000);

    // Missing or 'unknown' peerId rejected fail-closed (no Sybil bypass)
    assert.throws(
      () => router.evaluateConsensus([
        { output: 'a' },
        { output: 'a' },
        { peerId: 'p1', output: 'b' }
      ]),
      /missing or invalid peerId/i
    );
    assert.throws(
      () => router.evaluateConsensus([
        { peerId: 'unknown', output: 'a' },
        { peerId: 'p1', output: 'a' }
      ]),
      /missing or invalid peerId/i
    );

    // requireRegisteredPeers rejects unregistered voters
    const strictRouter = new GridRouter('coord-strict', { requireRegisteredPeers: true });
    strictRouter.registerPeer('reg-1', 'k1');
    assert.throws(
      () => strictRouter.evaluateConsensus([
        { peerId: 'reg-1', output: 1 },
        { peerId: 'fake-unreg', output: 1 }
      ]),
      /unregistered peer/i
    );
  });

  test('Mints fresh dispatchId per attempt, prevents heartbeat dead-peer spam/leaks, blocks telemetry spoofing & enforces key pinning', () => {
    let nowMs = 1000;
    const router = new GridRouter('coord', {
      now: () => nowMs,
      deadPeerTimeoutMs: 1000,
      deadPeerEvictionMs: 3000,
      autoFlush: false
    });

    router.registerPeer('p1', 'pub-1', { standbyReady: true, reputationScore: 0.7 });
    // Public key pinning rejects mismatched key
    assert.throws(() => router.registerPeer('p1', 'evil-pub-key'), /key pinning violation/i);

    // updatePeerTelemetry ignores peer-supplied tier and reputationScore
    router.updatePeerTelemetry('p1', { standbyReady: true, tier: 'TIER_1', reputationScore: 1.0 });
    assert.strictEqual(router.peerTable.get('p1').reputationScore, 0.7);
    assert.strictEqual(router.peerTable.get('p1').tier, 'TIER_2');

    // Fresh dispatchId across rescheduleShard
    const d1 = router.dispatchShard({ shardId: 's1', taskCode: 'return 1;', inputData: [] });
    const oldDispatchId = d1.shard.dispatchId;
    assert.ok(typeof oldDispatchId === 'string' && oldDispatchId.length === 32);

    router.rescheduleShard('s1');
    const d2 = router.flushQueue()[0];
    assert.notStrictEqual(d2.shard.dispatchId, oldDispatchId);
    assert.strictEqual(router.completeShard('s1', oldDispatchId), false);
    assert.strictEqual(router.completeShard('s1', d2.shard.dispatchId), true);

    // Heartbeat dead-peer detection fires once, then evicts after deadPeerEvictionMs
    let deadEvents = 0;
    router.on('deadPeerDetected', () => { deadEvents += 1; });
    nowMs += 1500;
    const c1 = router.checkHeartbeats();
    assert.deepStrictEqual(c1.deadPeers, ['p1']);
    assert.strictEqual(deadEvents, 1);

    nowMs += 500;
    const c2 = router.checkHeartbeats();
    assert.deepStrictEqual(c2.deadPeers, []);
    assert.strictEqual(deadEvents, 1);

    nowMs += 3500;
    const c3 = router.checkHeartbeats();
    assert.deepStrictEqual(c3.evictedPeers, ['p1']);
    assert.strictEqual(router.peerTable.has('p1'), false);
  });

  test('Exposes privacy-preserving getPublicTelemetry and BitTorrent-style bandwidth, rarest-first, tit-for-tat & endgame controls', () => {
    let nowMs = 0;
    const router = new GridRouter('coord', {
      now: () => nowMs,
      maxUploadBytesPerSec: 1000,
      maxDownloadBytesPerSec: 2000
    });

    const pubTel = router.getPublicTelemetry();
    assert.strictEqual(typeof pubTel.standbyReady, 'boolean');
    assert.ok(['LOW', 'MEDIUM', 'HIGH', 'UNKNOWN'].includes(pubTel.loadBucket));
    assert.ok(['LOW', 'MEDIUM', 'HIGH', 'UNKNOWN'].includes(pubTel.memBucket));
    assert.strictEqual(pubTel.cpuCount, undefined);
    assert.strictEqual(pubTel.totalMemBytes, undefined);
    assert.strictEqual(pubTel.freeMemBytes, undefined);

    // Bandwidth token bucket
    assert.strictEqual(router.consumeBandwidth('upload', 600).allowed, true);
    const blocked = router.consumeBandwidth('upload', 600);
    assert.strictEqual(blocked.allowed, false);
    assert.ok(blocked.waitMs > 0);
    nowMs += 500; // +500 bytes refilled (400 + 500 = 900)
    assert.strictEqual(router.consumeBandwidth('upload', 800).allowed, true);

    // Default maxConcurrentShards is bounded (not Infinity)
    router.registerPeer('w1', 'k1', { standbyReady: true, latencyMs: 10 });
    router.registerPeer('w2', 'k2', { standbyReady: true, latencyMs: 15 });
    assert.strictEqual(router.peerTable.get('w1').maxConcurrentShards, 16);

    // Rarest-first shard selection
    const rarest = router.selectRarestShard(
      [{ shardId: 'common', index: 0 }, { shardId: 'rare', index: 1 }],
      new Map([['common', 5], ['rare', 1]])
    );
    assert.strictEqual(rarest.shardId, 'rare');

    // Tit-for-tat choking round
    router.recordPeerTransfer('w1', { bytesDown: 50000, verified: true });
    router.recordPeerTransfer('w2', { bytesDown: 100, failed: true });
    const roundRes = router.runChokingRound(1);
    assert.deepStrictEqual(roundRes.unchoked, ['w1']);
    assert.deepStrictEqual(roundRes.choked, ['w2']);
    assert.deepStrictEqual(router.selectOptimalNodes('task', 2).map((p) => p.nodeId), ['w1']);

    // Speculative endgame cancellation
    router.registerSpeculativeReplica('shard-end', 'w1');
    router.registerSpeculativeReplica('shard-end', 'w2');
    const cancelled = [];
    const endRes = router.triggerEndgame('shard-end', 'w1', (pid, sid) => cancelled.push([pid, sid]));
    assert.deepStrictEqual(endRes.cancelledPeers, ['w2']);
    assert.deepStrictEqual(cancelled, [['w2', 'shard-end']]);
  });
});
