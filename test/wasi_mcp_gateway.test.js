'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { PassThrough } = require('node:stream');

const {
  WasmEngine,
  WasmWorkerPool,
  isWasiAvailable,
  createMinimalAddWasm,
  createInfiniteLoopWasm
} = require('../src/wasm');
const { OpenSideMcpServer } = require('../src/mcp');
const { OpenSideGateway, MAX_RESPONSE_HISTORY, validateUpstreamUrl } = require('../src/gateway');

// --- Minimal WASM / WASI Binary Builders ---

function uleb(n) {
  const out = [];
  let v = n >>> 0;
  do {
    let b = v & 0x7f;
    v >>>= 7;
    if (v) b |= 0x80;
    out.push(b);
  } while (v);
  return out;
}

function sleb(n) {
  const out = [];
  let more = true;
  let v = n | 0;
  while (more) {
    let byte = v & 0x7f;
    v >>= 7;
    if ((v === 0 && (byte & 0x40) === 0) || (v === -1 && (byte & 0x40) !== 0)) {
      more = false;
    } else {
      byte |= 0x80;
    }
    out.push(byte);
  }
  return out;
}

function sec(id, body) {
  return [id, ...uleb(body.length), ...body];
}

function wasmStr(s) {
  const b = Buffer.from(s, 'utf8');
  return [...uleb(b.length), ...b];
}

function fnBody(locals, ops) {
  const b = [locals.length, ...locals, ...ops, 0x0b];
  return [...uleb(b.length), ...b];
}

/**
 * Builds a WASI Preview 1 module whose `_start()`:
 * 1) reads up to 256 bytes from fd 0 into memory[512..]
 * 2) verifies env count == 0 (environ_sizes_get) and fd 3 is NOT preopened (fd_prestat_get(3) == EBADF/8)
 * 3) writes a static JSON prefix + echoed stdin bytes + "}" to fd 1, or exits with `exitCode`
 */
function createWasiEchoAndProbeWasm({ exitCode = 0, staticOutput = null } = {}) {
  if (staticOutput !== null) {
    const outBuf = Buffer.from(staticOutput, 'utf8');
    // iovec at 0: { ptr: 16, len: outBuf.length }, payload at 16
    return Buffer.from([
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      ...sec(1, [
        3,
        0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f, // (i32,i32,i32,i32)->i32
        0x60, 1, 0x7f, 0,                         // (i32)->()
        0x60, 0, 0                                // ()->()
      ]),
      ...sec(2, [
        2,
        ...wasmStr('wasi_snapshot_preview1'), ...wasmStr('fd_write'), 0x00, 0,
        ...wasmStr('wasi_snapshot_preview1'), ...wasmStr('proc_exit'), 0x00, 1
      ]),
      ...sec(3, [1, 2]),
      ...sec(5, [1, 0x01, 1, 2]),
      ...sec(7, [
        2,
        ...wasmStr('memory'), 0x02, 0,
        ...wasmStr('_start'), 0x00, 2
      ]),
      ...sec(10, [
        1,
        ...fnBody([], [
          // fd_write(1, 0, 1, 256)
          0x41, ...sleb(1),
          0x41, ...sleb(0),
          0x41, ...sleb(1),
          0x41, ...sleb(256),
          0x10, 0,
          0x1a,
          // proc_exit(exitCode)
          0x41, ...sleb(exitCode),
          0x10, 1
        ])
      ]),
      ...sec(11, [
        2,
        0x00, 0x41, ...sleb(0), 0x0b, 8, 16, 0, 0, 0, ...Buffer.from(new Uint32Array([outBuf.length]).buffer),
        0x00, 0x41, ...sleb(16), 0x0b, ...uleb(outBuf.length), ...outBuf
      ])
    ]);
  }

  // Full probe module:
  // Memory layout:
  // 0..7: iovec for fd_read: ptr=512, len=256
  // 16..23: iovec 0 for fd_write: ptr=1024, len=26 ('{"envCount":0,"preopen":8,') -> let's construct prefix
  // Actually simpler:
  // Read stdin into 512.. (nread at 256).
  // Call environ_sizes_get(260, 264) -> mem[260] is envCount (must be 0).
  // Call fd_prestat_get(3, 272) -> return code at local 0 (must be != 0, specifically 8 EBADF).
  // If envCount === 0 && prestatRc !== 0:
  //   write iovec[0] = '{"isolated":true,"echo":' (at 128, len=24)
  //   write iovec[1] = (ptr=512, len=mem[256]) -> stored at memory[24..31]
  //   write iovec[2] = '}' (at 160, len=1)
  //   fd_write(1, 16, 3, 280)
  //   proc_exit(0)
  // Else proc_exit(99)
  const prefix = Buffer.from('{"isolated":true,"echo":', 'utf8');
  const suffix = Buffer.from('}', 'utf8');
  return Buffer.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...sec(1, [
      4,
      0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f, // 0: fd_read / fd_write
      0x60, 2, 0x7f, 0x7f, 1, 0x7f,             // 1: environ_sizes_get / fd_prestat_get
      0x60, 1, 0x7f, 0,                         // 2: proc_exit
      0x60, 0, 0                                // 3: _start
    ]),
    ...sec(2, [
      5,
      ...wasmStr('wasi_snapshot_preview1'), ...wasmStr('fd_read'), 0x00, 0,
      ...wasmStr('wasi_snapshot_preview1'), ...wasmStr('fd_write'), 0x00, 0,
      ...wasmStr('wasi_snapshot_preview1'), ...wasmStr('environ_sizes_get'), 0x00, 1,
      ...wasmStr('wasi_snapshot_preview1'), ...wasmStr('fd_prestat_get'), 0x00, 1,
      ...wasmStr('wasi_snapshot_preview1'), ...wasmStr('proc_exit'), 0x00, 2
    ]),
    ...sec(3, [1, 3]),
    ...sec(5, [1, 0x01, 1, 2]),
    ...sec(7, [
      2,
      ...wasmStr('memory'), 0x02, 0,
      ...wasmStr('_start'), 0x00, 5
    ]),
    ...sec(10, [
      1,
      ...fnBody([], [
        // fd_read(0, 0, 1, 256)
        0x41, ...sleb(0),
        0x41, ...sleb(0),
        0x41, ...sleb(1),
        0x41, ...sleb(256),
        0x10, 0,
        0x1a,
        // store iovec[1].len = mem[256] at addr 28
        0x41, ...sleb(28),
        0x41, ...sleb(256),
        0x28, 0x02, 0x00, // i32.load
        0x36, 0x02, 0x00, // i32.store
        // environ_sizes_get(260, 264)
        0x41, ...sleb(260),
        0x41, ...sleb(264),
        0x10, 2,
        0x1a,
        // if mem[260] != 0 -> proc_exit(91)
        0x41, ...sleb(260),
        0x28, 0x02, 0x00,
        0x04, 0x40,
          0x41, ...sleb(91),
          0x10, 4,
        0x0b,
        // fd_prestat_get(3, 272) == 0 -> proc_exit(92)
        0x41, ...sleb(3),
        0x41, ...sleb(272),
        0x10, 3,
        0x45, // i32.eqz
        0x04, 0x40,
          0x41, ...sleb(92),
          0x10, 4,
        0x0b,
        // fd_write(1, 16, 3, 280)
        0x41, ...sleb(1),
        0x41, ...sleb(16),
        0x41, ...sleb(3),
        0x41, ...sleb(280),
        0x10, 1,
        0x1a,
        // proc_exit(0)
        0x41, ...sleb(0),
        0x10, 4
      ])
    ]),
    ...sec(11, [
      4,
      // read iovec at 0: ptr=512, len=256
      0x00, 0x41, ...sleb(0), 0x0b, 8, ...Buffer.from(new Uint32Array([512, 256]).buffer),
      // write iovecs at 16: [0]={128, prefix.length}, [1]={512, 0}, [2]={160, 1}
      0x00, 0x41, ...sleb(16), 0x0b, 24, ...Buffer.from(new Uint32Array([128, prefix.length, 512, 0, 160, suffix.length]).buffer),
      0x00, 0x41, ...sleb(128), 0x0b, ...uleb(prefix.length), ...prefix,
      0x00, 0x41, ...sleb(160), 0x0b, ...uleb(suffix.length), ...suffix
    ])
  ]);
}

/**
 * Builds a WASI linear-memory JSON ABI module exporting:
 * - `memory` (1..2 pages)
 * - `openside_alloc(len) -> 1024`
 * - `openside_exec(ptr, len) -> BigInt` packed `(ptr << 32) | len` echoing the input JSON!
 */
function createOpensideLinearAbiWasm() {
  return Buffer.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...sec(1, [
      2,
      0x60, 1, 0x7f, 1, 0x7f,       // 0: (i32) -> i32
      0x60, 2, 0x7f, 0x7f, 1, 0x7e  // 1: (i32, i32) -> i64
    ]),
    ...sec(3, [2, 0, 1]),
    ...sec(5, [1, 0x01, 1, 2]),
    ...sec(7, [
      3,
      ...wasmStr('memory'), 0x02, 0,
      ...wasmStr('openside_alloc'), 0x00, 0,
      ...wasmStr('openside_exec'), 0x00, 1
    ]),
    ...sec(10, [
      2,
      // openside_alloc(len): returns 1024
      ...fnBody([], [0x41, ...sleb(1024)]),
      // openside_exec(ptr, len): returns (i64(ptr) << 32) | i64(len)
      ...fnBody([], [
        0x20, 0,    // local.get 0 (ptr)
        0xad,       // i64.extend_i32_u
        0x42, 32,   // i64.const 32
        0x86,       // i64.shl
        0x20, 1,    // local.get 1 (len)
        0xad,       // i64.extend_i32_u
        0x84        // i64.or
      ])
    ])
  ]);
}

function makeUniqueIpcPath(prefix) {
  const id = `${prefix}-${process.pid}-${crypto.randomUUID()}`;
  if (process.platform === 'win32') {
    return `\\\\.\\pipe\\openside-${id}`;
  }
  return path.join(os.tmpdir(), `openside-${id}.sock`);
}

function httpRequest(target, method, reqPath, body = null, headers = {}) {
  return new Promise((resolve, reject) => {
    const isIpc = typeof target === 'string';
    const payload = body !== null && body !== undefined
      ? (typeof body === 'string' ? body : JSON.stringify(body))
      : null;

    const reqOpts = isIpc
      ? { socketPath: target, path: reqPath, method, headers: { ...headers } }
      : { hostname: target.host || '127.0.0.1', port: target.port, path: reqPath, method, headers: { ...headers } };

    if (payload !== null) {
      reqOpts.headers['Content-Type'] = reqOpts.headers['Content-Type'] || 'application/json';
      reqOpts.headers['Content-Length'] = Buffer.byteLength(payload);
    }

    const req = http.request(reqOpts, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const raw = Buffer.concat(chunks).toString('utf8');
        let parsed = raw;
        try {
          if (raw && res.headers['content-type'] && res.headers['content-type'].includes('application/json')) {
            parsed = JSON.parse(raw);
          }
        } catch {}
        resolve({ statusCode: res.statusCode, headers: res.headers, body: parsed, raw });
      });
    });
    req.on('error', reject);
    if (payload !== null) req.write(payload);
    req.end();
  });
}

// ============================================================================
// 1. WASI Preview 1, Dual ABI, and Cancellation Tests (src/wasm.js)
// ============================================================================

test('WASM - lazy node:wasi probe and mode validation', () => {
  assert.strictEqual(typeof isWasiAvailable(), 'boolean');
  if (Number(process.versions.node.split('.')[0]) >= 20) {
    assert.strictEqual(isWasiAvailable(), true);
  }
  assert.throws(() => new WasmEngine({ mode: 'invalid-mode' }), /Invalid WASM execution mode/i);
  assert.throws(() => new WasmWorkerPool({ mode: 'invalid-mode' }), /Invalid WASM execution mode/i);
  if (!isWasiAvailable()) {
    const engine = new WasmEngine({ mode: 'wasi-preview1' });
    assert.throws(
      () => engine.execute(createWasiEchoAndProbeWasm(), '_start', [], { mode: 'wasi-preview1' }),
      /node:wasi is unavailable/i
    );
  }
});

test('WASM WASI Preview 1 - _start() stdin/stdout JSON with isolated preopens={} and env={}', {
  skip: !isWasiAvailable() && 'node:wasi unavailable on this Node runtime without experimental flag'
}, async () => {
  const wasiBinary = createWasiEchoAndProbeWasm();
  const engine = new WasmEngine({ mode: 'wasi-preview1' });

  try {
    // Sync execution
    const syncRes = engine.execute(wasiBinary, '_start', [], {
      mode: 'wasi-preview1',
      stdin: { hello: 'wasi', count: 42 }
    });
    assert.strictEqual(syncRes.mode, 'wasi-preview1');
    assert.strictEqual(syncRes.abi, 'wasi-stdio-json');
    assert.deepStrictEqual(syncRes.output, { isolated: true, echo: { hello: 'wasi', count: 42 } });

    // Async WasmWorkerPool execution
    const poolRes = await engine.executeIsolatedWasmAsync({
      shardId: 'wasi-pool-1',
      wasmBinary: wasiBinary,
      mode: 'wasi-preview1',
      stdin: { pool: true },
      useWorkerPool: true
    });
    assert.strictEqual(poolRes.mode, 'wasi-preview1');
    assert.deepStrictEqual(poolRes.output, { isolated: true, echo: { pool: true } });

    // Async isolated non-pool worker execution
    const singleRes = await engine.executeIsolatedWasmAsync({
      shardId: 'wasi-single-1',
      wasmBinary: wasiBinary,
      mode: 'wasi-preview1',
      stdin: { single: 7 },
      useWorkerPool: false
    });
    assert.deepStrictEqual(singleRes.output, { isolated: true, echo: { single: 7 } });

    // Non-zero proc_exit fails closed
    const failWasm = createWasiEchoAndProbeWasm({ exitCode: 3, staticOutput: '{"err":true}' });
    assert.throws(
      () => engine.execute(failWasm, '_start', [], { mode: 'wasi-preview1' }),
      /non-zero code 3/i
    );
  } finally {
    await engine.terminateAllWorkers();
  }
});

test('WASM WASI Preview 1 - openside_alloc / openside_exec linear-memory JSON ABI', {
  skip: !isWasiAvailable() && 'node:wasi unavailable on this Node runtime without experimental flag'
}, async () => {
  const linearWasm = createOpensideLinearAbiWasm();
  const engine = new WasmEngine({ mode: 'wasi-preview1' });

  try {
    const syncRes = engine.execute(linearWasm, 'openside_exec', [], {
      mode: 'wasi-preview1',
      input: { task: 'linear-abi', values: [1, 2, 3] }
    });
    assert.strictEqual(syncRes.abi, 'openside-linear-json');
    assert.deepStrictEqual(syncRes.output, { task: 'linear-abi', values: [1, 2, 3] });

    const asyncPoolRes = await engine.executeIsolatedWasmAsync({
      shardId: 'wasi-linear-pool',
      wasmBinary: linearWasm,
      mode: 'wasi-preview1',
      input: { workerPool: 'ok' },
      useWorkerPool: true
    });
    assert.strictEqual(asyncPoolRes.abi, 'openside-linear-json');
    assert.deepStrictEqual(asyncPoolRes.output, { workerPool: 'ok' });
  } finally {
    await engine.terminateAllWorkers();
  }
});

test('WASM Cancellation - cancel(execId) and AbortSignal terminate in-flight executions', async () => {
  const spinWasm = createInfiniteLoopWasm();
  const engine = new WasmEngine({ maxExecutionMs: 5000 });

  try {
    // 1. Pre-aborted AbortSignal rejects immediately
    const preAc = new AbortController();
    preAc.abort();
    await assert.rejects(
      () => engine.executeIsolatedWasmAsync({
        shardId: 'pre-aborted',
        wasmBinary: createMinimalAddWasm(),
        exportName: 'add',
        args: [1, 2],
        signal: preAc.signal
      }),
      (err) => err.code === 'ABORT_ERR'
    );

    // 2. cancel(execId) on WasmWorkerPool
    const poolPromise = engine.executeIsolatedWasmAsync({
      shardId: 'spin-cancel-pool',
      execId: 'exec-cancel-pool',
      wasmBinary: spinWasm,
      exportName: 'spin',
      timeoutMs: 4000,
      useWorkerPool: true
    });
    setTimeout(() => {
      assert.strictEqual(engine.cancel('exec-cancel-pool', 'shard cancelled'), true);
    }, 40);
    await assert.rejects(() => poolPromise, (err) => err.code === 'ABORT_ERR');

    // 3. AbortSignal on isolated non-pool worker
    const ac = new AbortController();
    const singlePromise = engine.executeIsolatedWasmAsync({
      shardId: 'spin-cancel-signal',
      wasmBinary: spinWasm,
      exportName: 'spin',
      timeoutMs: 4000,
      useWorkerPool: false,
      signal: ac.signal
    });
    setTimeout(() => ac.abort(), 40);
    await assert.rejects(() => singlePromise, (err) => err.code === 'ABORT_ERR');
  } finally {
    await engine.terminateAllWorkers();
  }
});

// ============================================================================
// 2. OpenSideMcpServer Tests (src/mcp.js)
// ============================================================================

test('MCP Server - JSON-RPC 2.0 protocol, all 6 tools, and stdio transport', async () => {
  const mcp = new OpenSideMcpServer();
  await mcp.sea.addLocalWorker({ latencyMs: 2 });

  try {
    // initialize + ping + tools/list
    const initRes = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: { protocolVersion: '2024-11-05', clientInfo: { name: 'test-client' } }
    });
    assert.strictEqual(initRes.result.serverInfo.name, 'open-side-mcp');
    assert.ok(initRes.result.capabilities.tools);

    const notifRes = await mcp.handleMessage({ jsonrpc: '2.0', method: 'notifications/initialized' });
    assert.strictEqual(notifRes, null);

    const pingRes = await mcp.handleMessage({ jsonrpc: '2.0', id: 2, method: 'ping' });
    assert.deepStrictEqual(pingRes.result, {});

    const listRes = await mcp.handleMessage({ jsonrpc: '2.0', id: 3, method: 'tools/list' });
    const toolNames = listRes.result.tools.map((t) => t.name);
    for (const expected of [
      'openside_status',
      'openside_capabilities',
      'openside_peers',
      'openside_run',
      'openside_ledger',
      'openside_bench'
    ]) {
      assert.ok(toolNames.includes(expected), `Missing MCP tool: ${expected}`);
    }

    // Call each of the 6 tools
    const callTool = async (name, args = {}) => {
      const r = await mcp.handleMessage({
        jsonrpc: '2.0',
        id: name,
        method: 'tools/call',
        params: { name, arguments: args }
      });
      assert.strictEqual(r.result.isError, false, `${name} returned isError=true: ${r.result.content[0].text}`);
      return JSON.parse(r.result.content[0].text);
    };

    const status = await callTool('openside_status');
    assert.strictEqual(status.nodeId, mcp.sea.nodeId);

    const caps = await callTool('openside_capabilities');
    assert.strictEqual(caps.wasi, isWasiAvailable());
    assert.strictEqual(caps.mcp, true);

    const peers = await callTool('openside_peers', { readyOnly: true });
    assert.ok(peers.count >= 1);

    const runJs = await callTool('openside_run', {
      taskCode: 'return data.map(x => x + 10);',
      data: [1, 2, 3]
    });
    assert.strictEqual(runJs.status, 'COMPLETED');
    assert.deepStrictEqual(runJs.output, [11, 12, 13]);

    const runWasm = await callTool('openside_run', {
      wasmBase64: createMinimalAddWasm().toString('base64'),
      wasmMode: 'raw',
      exportName: 'add',
      args: [19, 23]
    });
    assert.strictEqual(runWasm.status, 'COMPLETED');
    assert.strictEqual(runWasm.output, 42);

    const ledger = await callTool('openside_ledger');
    assert.strictEqual(ledger.enabled, true);
    assert.strictEqual(ledger.audit.valid, true);

    const bench = await callTool('openside_bench', { iterations: 3 });
    assert.strictEqual(bench.iterations, 3);
    assert.ok(bench.wasm.opsPerSec > 0);
    assert.ok(bench.sandbox.opsPerSec > 0);

    // Unknown method / unknown tool
    const unknownMethod = await mcp.handleMessage({ jsonrpc: '2.0', id: 99, method: 'unknown/method' });
    assert.strictEqual(unknownMethod.error.code, -32601);

    const unknownTool = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 100,
      method: 'tools/call',
      params: { name: 'does_not_exist' }
    });
    assert.strictEqual(unknownTool.error.code, -32602);

    // stdio transport
    const stdin = new PassThrough();
    const stdout = new PassThrough();
    mcp.startStdio({ stdin, stdout });

    const lines = [];
    stdout.on('data', (chunk) => {
      for (const l of chunk.toString('utf8').split('\n')) {
        if (l.trim()) lines.push(JSON.parse(l));
      }
    });

    stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 's1', method: 'ping' }) + '\n');
    stdin.write('not-valid-json\n');
    stdin.end();

    await new Promise((r) => mcp.once('stdioEnd', r));
    await mcp.stopStdio();
    assert.strictEqual(lines.length, 2);
    assert.strictEqual(lines[0].id, 's1');
    assert.deepStrictEqual(lines[0].result, {});
    assert.strictEqual(lines[1].error.code, -32700);
  } finally {
    await mcp.close();
  }
});

// ============================================================================
// 3. Gateway /v1/responses, Bounded LRU, Upstream Proxy, and POST /mcp Tests
// ============================================================================

test('Gateway - POST /v1/responses (JSON, SSE, 256-entry LRU) and POST /mcp', async () => {
  const ipcPath = makeUniqueIpcPath('gateway-responses-mcp');
  let turnCounter = 0;
  const gateway = new OpenSideGateway({
    inferenceHandler: async ({ messages }) => {
      turnCounter += 1;
      return `turn-${turnCounter}-msgs=${messages.length}`;
    }
  });
  await gateway.sea.addLocalWorker({ latencyMs: 2 });
  await gateway.listen(ipcPath);

  try {
    // 1. JSON /v1/responses + previous_response_id chaining
    const r1 = await httpRequest(ipcPath, 'POST', '/v1/responses', {
      model: 'open-side-sea',
      instructions: 'Be concise.',
      input: 'First turn'
    });
    assert.strictEqual(r1.statusCode, 200);
    assert.strictEqual(r1.body.object, 'response');
    assert.ok(r1.body.id.startsWith('resp_'));
    assert.strictEqual(r1.body.status, 'completed');
    assert.strictEqual(r1.body.output_text, 'turn-1-msgs=2');

    const r2 = await httpRequest(ipcPath, 'POST', '/v1/responses', {
      model: 'open-side-sea',
      previous_response_id: r1.body.id,
      input: 'Second turn'
    });
    assert.strictEqual(r2.statusCode, 200);
    assert.strictEqual(r2.body.previous_response_id, r1.body.id);
    // Prior system + user + assistant + new user = 4 messages
    assert.strictEqual(r2.body.output_text, 'turn-2-msgs=4');

    // Unknown previous_response_id -> 404
    const missingPrev = await httpRequest(ipcPath, 'POST', '/v1/responses', {
      input: 'Hello',
      previous_response_id: 'resp_does_not_exist'
    });
    assert.strictEqual(missingPrev.statusCode, 404);
    assert.strictEqual(missingPrev.body.error.code, 'previous_response_not_found');

    // 2. SSE streaming /v1/responses + follow-up chaining
    const rStream = await httpRequest(ipcPath, 'POST', '/v1/responses', {
      model: 'open-side-sea',
      input: 'Stream me',
      stream: true
    });
    assert.strictEqual(rStream.statusCode, 200);
    assert.ok(rStream.headers['content-type'].includes('text/event-stream'));
    assert.ok(rStream.raw.includes('event: response.created'));
    assert.ok(rStream.raw.includes('event: response.output_text.delta'));
    assert.ok(rStream.raw.includes('event: response.completed'));
    assert.ok(rStream.raw.includes('data: [DONE]'));

    // 3. Bounded 256-entry LRU eviction
    // Fill LRU cleanly via _storeResponseHistory and verify capacity bound + LRU recency
    gateway._responseStore.clear();
    for (let i = 0; i < MAX_RESPONSE_HISTORY; i++) {
      gateway._storeResponseHistory(`resp_lru_${i}`, {
        id: `resp_lru_${i}`,
        messages: [{ role: 'user', content: `m${i}` }]
      });
    }
    assert.strictEqual(gateway.getResponseHistorySize(), 256);
    // Touch resp_lru_0 so resp_lru_1 becomes the oldest unreferenced entry
    assert.ok(gateway._getResponseHistory('resp_lru_0'));
    // Insert 257th entry via real HTTP /v1/responses
    const r257 = await httpRequest(ipcPath, 'POST', '/v1/responses', {
      input: 'Evict oldest'
    });
    assert.strictEqual(r257.statusCode, 200);
    assert.strictEqual(gateway.getResponseHistorySize(), 256);
    assert.strictEqual(gateway._getResponseHistory('resp_lru_1'), null);
    assert.ok(gateway._getResponseHistory('resp_lru_0'));

    // 4. POST /mcp wired to OpenSideMcpServer (single + batch)
    const mcpInit = await httpRequest(ipcPath, 'POST', '/mcp', {
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: { protocolVersion: '2024-11-05' }
    });
    assert.strictEqual(mcpInit.statusCode, 200);
    assert.strictEqual(mcpInit.body.result.serverInfo.name, 'open-side-mcp');

    const mcpBatch = await httpRequest(ipcPath, 'POST', '/mcp', JSON.stringify([
      { jsonrpc: '2.0', method: 'notifications/initialized' },
      { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'openside_capabilities', arguments: {} } }
    ]));
    assert.strictEqual(mcpBatch.statusCode, 200);
    assert.ok(Array.isArray(mcpBatch.body));
    assert.strictEqual(mcpBatch.body.length, 1);
    const capsJson = JSON.parse(mcpBatch.body[0].result.content[0].text);
    assert.strictEqual(capsJson.wasi, isWasiAvailable());
  } finally {
    await gateway.close();
  }
});

test('Gateway - upstreamUrls loopback validation and streaming proxy bypasses 1500ms VM timeout', async () => {
  // Reject non-loopback and credentialed upstream URLs fail-closed
  assert.throws(() => validateUpstreamUrl('http://example.com:11434'), /non-loopback/i);
  assert.throws(() => validateUpstreamUrl('http://169.254.169.254/latest'), /non-loopback/i);
  assert.throws(() => validateUpstreamUrl('http://user:pass@127.0.0.1:11434'), /credentials/i);
  assert.throws(() => validateUpstreamUrl('ftp://127.0.0.1:21'), /protocol/i);

  // Explicit allowlisted host is accepted
  const allowlisted = validateUpstreamUrl('http://ollama.local:11434', ['ollama.local']);
  assert.strictEqual(allowlisted.hostname, 'ollama.local');

  // Start mock local loopback LLM server (simulating Ollama/vLLM/llama.cpp)
  const upstreamCalls = [];
  const upstreamServer = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      upstreamCalls.push({ method: req.method, url: req.url, body });

      if (req.url === '/v1/chat/completions' && body.stream) {
        res.writeHead(200, {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache'
        });
        res.write('data: {"choices":[{"delta":{"content":"chunk-1 "}}]}\n\n');
        // Delay 1650ms (> 1500ms StandbySandbox timeout) to prove LLM streams are not killed at 1500ms
        setTimeout(() => {
          res.write('data: {"choices":[{"delta":{"content":"chunk-2"}}]}\n\n');
          res.write('data: [DONE]\n\n');
          res.end();
        }, 1650);
        return;
      }

      if (req.url === '/v1/responses') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          id: 'resp_upstream_1',
          object: 'response',
          status: 'completed',
          output_text: `proxied:${body.input}`
        }));
        return;
      }

      res.writeHead(404);
      res.end();
    });
  });

  await new Promise((resolve) => upstreamServer.listen(0, '127.0.0.1', resolve));
  const upstreamPort = upstreamServer.address().port;

  const gateway = new OpenSideGateway({
    port: 0,
    upstreamUrls: [`http://127.0.0.1:${upstreamPort}`],
    upstreamTimeoutMs: 10000
  });
  const addr = await gateway.listen(0, '127.0.0.1');

  try {
    // 1. Streaming /v1/chat/completions through upstream proxy survives > 1500ms
    const streamRes = await httpRequest(addr, 'POST', '/v1/chat/completions', {
      model: 'llama3.2',
      stream: true,
      messages: [{ role: 'user', content: 'Stream slowly' }]
    });
    assert.strictEqual(streamRes.statusCode, 200);
    assert.ok(streamRes.raw.includes('chunk-1 '));
    assert.ok(streamRes.raw.includes('chunk-2'));
    assert.ok(streamRes.raw.includes('data: [DONE]'));

    // 2. Non-streaming /v1/responses proxied to upstream
    const respRes = await httpRequest(addr, 'POST', '/v1/responses', {
      model: 'llama3.2',
      input: 'hello-upstream'
    });
    assert.strictEqual(respRes.statusCode, 200);
    assert.strictEqual(respRes.body.output_text, 'proxied:hello-upstream');
    assert.strictEqual(upstreamCalls.length, 2);
  } finally {
    await gateway.close();
    await new Promise((resolve) => upstreamServer.close(resolve));
  }
});
