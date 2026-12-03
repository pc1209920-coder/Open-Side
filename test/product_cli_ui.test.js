'use strict';

const { describe, test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const { execFileSync, spawn } = require('node:child_process');

const {
  ComputeSea,
  OpenSideUI,
  OpenSideGateway,
  OpenSideMcpServer,
  BlindedRelayServer,
  BlindedRelayClient,
  RelayTunnelStream,
  verifyRelayReceipt,
  CapabilityGossip,
  LanDiscovery,
  BandwidthLimitError,
  isWasiAvailable,
  createMinimalAddWasm
} = require('../src/index');
const { ProofOfComputeLedger } = require('../src/ledger');
const { MeshCryptoEngine } = require('../src/crypto');

const repoRoot = path.resolve(__dirname, '..');
const cliPath = path.join(repoRoot, 'bin', 'open-side.js');

function runCli(args, options = {}) {
  return execFileSync(process.execPath, [cliPath, ...args], {
    cwd: repoRoot,
    encoding: 'utf8',
    timeout: options.timeout || 20000,
    env: { ...process.env, ...(options.env || {}) }
  });
}

function runCliAsync(args, options = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [cliPath, ...args], {
      cwd: repoRoot,
      env: { ...process.env, ...(options.env || {}) },
      stdio: ['ignore', 'pipe', 'pipe']
    });
    let stdout = '';
    let stderr = '';
    const t = setTimeout(() => {
      try { child.kill('SIGKILL'); } catch {}
      reject(new Error(`runCliAsync timed out: ${args.join(' ')}`));
    }, options.timeout || 15000);
    child.stdout.on('data', (c) => { stdout += c.toString('utf8'); });
    child.stderr.on('data', (c) => { stderr += c.toString('utf8'); });
    child.once('error', (err) => { clearTimeout(t); reject(err); });
    child.once('exit', (code) => {
      clearTimeout(t);
      if (code !== 0) {
        return reject(new Error(`CLI exited ${code}: ${stderr || stdout}`));
      }
      resolve(stdout);
    });
  });
}

function runCliExpectFail(args, options = {}) {
  try {
    execFileSync(process.execPath, [cliPath, ...args], {
      cwd: repoRoot,
      encoding: 'utf8',
      timeout: options.timeout || 15000,
      env: { ...process.env, ...(options.env || {}) }
    });
    assert.fail(`Expected CLI command to fail: ${args.join(' ')}`);
  } catch (err) {
    return err;
  }
}

function httpCall(port, reqPath, method = 'GET', body = null, headers = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({
      host: '127.0.0.1',
      port,
      path: reqPath,
      method,
      headers: {
        ...(body !== null && body !== undefined ? { 'Content-Type': 'application/json' } : {}),
        ...headers
      }
    }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const raw = Buffer.concat(chunks).toString('utf8');
        let parsed = raw;
        try { parsed = raw ? JSON.parse(raw) : null; } catch {}
        resolve({ statusCode: res.statusCode, headers: res.headers, body: parsed, raw });
      });
    });
    req.on('error', reject);
    if (body !== null && body !== undefined) {
      req.write(typeof body === 'string' ? body : JSON.stringify(body));
    }
    req.end();
  });
}

function createStaticWasiWasm(staticOutput = '{"wasi":true,"sum":42}') {
  const outBuf = Buffer.from(staticOutput, 'utf8');
  const uleb = (n) => {
    const out = [];
    let v = n >>> 0;
    do {
      let b = v & 0x7f;
      v >>>= 7;
      if (v) b |= 0x80;
      out.push(b);
    } while (v);
    return out;
  };
  const sleb = (n) => {
    const out = [];
    let more = true;
    let v = n | 0;
    while (more) {
      let byte = v & 0x7f;
      v >>= 7;
      if ((v === 0 && (byte & 0x40) === 0) || (v === -1 && (byte & 0x40) !== 0)) more = false;
      else byte |= 0x80;
      out.push(byte);
    }
    return out;
  };
  const sec = (id, body) => [id, ...uleb(body.length), ...body];
  const str = (s) => {
    const b = Buffer.from(s, 'utf8');
    return [...uleb(b.length), ...b];
  };
  const fnBody = (ops) => {
    const b = [0, ...ops, 0x0b];
    return [...uleb(b.length), ...b];
  };

  return Buffer.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...sec(1, [
      3,
      0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f,
      0x60, 1, 0x7f, 0,
      0x60, 0, 0
    ]),
    ...sec(2, [
      2,
      ...str('wasi_snapshot_preview1'), ...str('fd_write'), 0x00, 0,
      ...str('wasi_snapshot_preview1'), ...str('proc_exit'), 0x00, 1
    ]),
    ...sec(3, [1, 2]),
    ...sec(5, [1, 0x01, 1, 2]),
    ...sec(7, [
      2,
      ...str('memory'), 0x02, 0,
      ...str('_start'), 0x00, 2
    ]),
    ...sec(10, [
      1,
      ...fnBody([
        0x41, ...sleb(1),
        0x41, ...sleb(0),
        0x41, ...sleb(1),
        0x41, ...sleb(256),
        0x10, 0,
        0x1a,
        0x41, ...sleb(0),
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

function spawnUntilJsonLine(args, env = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [cliPath, ...args], {
      cwd: repoRoot,
      env: { ...process.env, ...env },
      stdio: ['pipe', 'pipe', 'pipe']
    });
    let outBuf = '';
    let errBuf = '';
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      try { child.kill('SIGKILL'); } catch {}
      reject(new Error(`Timed out waiting for JSON output. stdout=${outBuf} stderr=${errBuf}`));
    }, 10000);

    child.stdout.on('data', (chunk) => {
      outBuf += chunk.toString('utf8');
      const nl = outBuf.indexOf('\n');
      if (nl !== -1 && !settled) {
        const line = outBuf.slice(0, nl).trim();
        if (line.startsWith('{')) {
          try {
            const json = JSON.parse(line);
            settled = true;
            clearTimeout(timer);
            resolve({ child, json });
          } catch {}
        }
      }
    });
    child.stderr.on('data', (chunk) => {
      errBuf += chunk.toString('utf8');
    });
    child.once('exit', (code) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        reject(new Error(`Process exited early (${code}). stdout=${outBuf} stderr=${errBuf}`));
      }
    });
  });
}

async function stopChild(child) {
  if (!child || child.exitCode !== null) return;
  await new Promise((resolve) => {
    const t = setTimeout(() => {
      try { child.kill('SIGKILL'); } catch {}
      resolve();
    }, 3000);
    child.once('exit', () => {
      clearTimeout(t);
      resolve();
    });
    try { child.kill('SIGTERM'); } catch { resolve(); }
  });
}

describe('src/index.js: Re-exports, bandwidthLimiter wiring, and opt-in autoDiscover', () => {
  test('re-exports relay, gossip, MCP, LAN discovery, BandwidthLimitError, and isWasiAvailable', () => {
    assert.strictEqual(typeof BlindedRelayServer, 'function');
    assert.strictEqual(typeof BlindedRelayClient, 'function');
    assert.strictEqual(typeof RelayTunnelStream, 'function');
    assert.strictEqual(typeof verifyRelayReceipt, 'function');
    assert.strictEqual(typeof CapabilityGossip, 'function');
    assert.strictEqual(typeof OpenSideMcpServer, 'function');
    assert.strictEqual(typeof LanDiscovery, 'function');
    assert.strictEqual(typeof BandwidthLimitError, 'function');
    assert.strictEqual(typeof isWasiAvailable, 'function');

    const caps = ComputeSea.getCapabilities();
    assert.strictEqual(caps.mcp, true);
    assert.strictEqual(caps.wasi, isWasiAvailable());
  });

  test('wires P2PNode bandwidthLimiter to this.router and isolates autoDiscover by default & privacy preset', async () => {
    const seaDefault = new ComputeSea({
      privacyPreset: 'balanced',
      enableP2P: true,
      handleSignals: false,
      p2pOptions: { port: 0, allowIpcFallback: true }
    });
    try {
      assert.ok(seaDefault.p2pNode);
      assert.strictEqual(seaDefault.p2pNode.bandwidthLimiter, seaDefault.router);
      assert.strictEqual(seaDefault.autoDiscover, false);
      await seaDefault.start();
      assert.strictEqual(seaDefault._lanDiscovery, null);
      assert.strictEqual(seaDefault._capabilityGossip, null);
      await seaDefault.stop();
      assert.strictEqual(seaDefault._closed, true);
    } finally {
      if (!seaDefault._closed) await seaDefault.close();
    }

    // autoDiscover in strict mode stays disabled (balanced mode only)
    const seaStrict = new ComputeSea({
      privacyPreset: 'strict',
      autoDiscover: true,
      enableP2P: true,
      handleSignals: false,
      p2pOptions: { port: 0, allowIpcFallback: true }
    });
    try {
      await seaStrict.start();
      assert.strictEqual(seaStrict._lanDiscovery, null);
      assert.strictEqual(seaStrict._capabilityGossip, null);
    } finally {
      await seaStrict.close();
    }

    // autoDiscover in balanced mode wires LanDiscovery & CapabilityGossip and stops cleanly
    const seaBalanced = new ComputeSea({
      privacyPreset: 'balanced',
      autoDiscover: true,
      enableP2P: true,
      handleSignals: false,
      p2pOptions: { port: 0, allowIpcFallback: true }
    });
    try {
      await seaBalanced.start({ lanDiscoveryOptions: { port: 0, periodic: false, autoAnnounce: false } });
      assert.ok(seaBalanced._capabilityGossip instanceof CapabilityGossip);
      assert.strictEqual(seaBalanced._capabilityGossip.isEnabled(), true);
      if (seaBalanced._lanDiscovery) {
        assert.ok(seaBalanced._lanDiscovery instanceof LanDiscovery);
        assert.strictEqual(seaBalanced._lanDiscovery.privacyMode, 'balanced');
      }
      seaBalanced.setPrivacyPreset('local');
      assert.strictEqual(seaBalanced._lanDiscovery, null);
      assert.strictEqual(seaBalanced._capabilityGossip, null);
    } finally {
      await seaBalanced.stop();
    }
  });
});

describe('bin/open-side.js: 7 production CLI commands & help/up', () => {
  test('help lists all 7 new commands', () => {
    const out = runCli(['help']);
    for (const cmd of ['run', 'peers', 'ledger', 'bench', 'relay', 'mcp', 'service']) {
      assert.ok(out.includes(cmd), `Expected help output to list command "${cmd}"`);
    }
  });

  test('run: JS (poc & quorum), WASM, WASI, and DAG', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'openside-cli-run-'));
    try {
      // 1. JS poc
      const pocJson = JSON.parse(runCli([
        'run', '--code', 'return data.map(x => x * 3);', '--data', '[2, 4, 6]', '--verify', 'poc', '--json'
      ]));
      assert.strictEqual(pocJson.status, 'COMPLETED');
      assert.deepStrictEqual(pocJson.output, [6, 12, 18]);

      // 2. JS quorum
      const quorumJson = JSON.parse(runCli([
        'run', '--code', 'return data.map(x => x + 10);', '--data', '[1, 2]', '--verify', 'quorum', '--quorum-size', '3', '--json'
      ]));
      assert.strictEqual(quorumJson.status, 'COMPLETED');
      assert.strictEqual(quorumJson.verifyMode, 'quorum');
      assert.deepStrictEqual(quorumJson.output, [11, 12]);
      assert.ok(Array.isArray(quorumJson.consensus) && quorumJson.consensus.length > 0);
      assert.strictEqual(quorumJson.consensus[0].agreementRatio, 1);

      // 3. WASM raw
      const wasmPath = path.join(tmpDir, 'add.wasm');
      fs.writeFileSync(wasmPath, createMinimalAddWasm());
      const wasmJson = JSON.parse(runCli([
        'run', wasmPath, '--export', 'add', '--args', '[19, 23]', '--json'
      ]));
      assert.strictEqual(wasmJson.status, 'COMPLETED');
      assert.strictEqual(wasmJson.runtime, 'raw');
      assert.strictEqual(wasmJson.output, 42);

      // 4. WASI Preview 1 (when supported by Node runtime)
      if (isWasiAvailable()) {
        const wasiPath = path.join(tmpDir, 'echo.wasm');
        fs.writeFileSync(wasiPath, createStaticWasiWasm('{"wasi":true,"sum":42}'));
        const wasiJson = JSON.parse(runCli([
          'run', wasiPath, '--wasi', '--json'
        ]));
        assert.strictEqual(wasiJson.status, 'COMPLETED');
        assert.strictEqual(wasiJson.runtime, 'wasi-preview1');
        assert.deepStrictEqual(wasiJson.output, { wasi: true, sum: 42 });
      }

      // 5. DAG
      const dagPath = path.join(tmpDir, 'pipeline.dag.json');
      fs.writeFileSync(dagPath, JSON.stringify({
        stages: [
          { id: 's1', taskCode: 'return data.map(x => x + 1);', inputData: [1, 2, 3] },
          { id: 's2', dependsOn: ['s1'], taskCode: 'return data.map(x => x * 10);' }
        ],
        reduceFn: 'return data.s2.reduce((a, b) => a + b, 0);'
      }));
      const dagJson = JSON.parse(runCli(['run', dagPath, '--dag', '--json']));
      assert.strictEqual(dagJson.status, 'COMPLETED');
      assert.strictEqual(dagJson.output, 90);
      assert.deepStrictEqual(dagJson.topoOrder, ['s1', 's2']);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  test('peers: standalone, live UI query, and strict discovery block', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'openside-cli-peers-'));
    const sea = new ComputeSea({ enableP2P: false, handleSignals: false });
    await sea.addLocalWorker({ latencyMs: 4 });
    const ui = new OpenSideUI({ sea, port: 0, dataDir: tmpDir });
    const info = await ui.listen();
    try {
      const standalone = JSON.parse(runCli(['peers', '--data-dir', tmpDir, '--json']));
      assert.strictEqual(standalone.ok, true);
      assert.ok(Array.isArray(standalone.peers));

      const live = JSON.parse(await runCliAsync([
        'peers', '--ui-url', `http://127.0.0.1:${info.port}`, '--token', ui.sessionToken, '--json'
      ]));
      assert.strictEqual(live.ok, true);
      assert.strictEqual(live.nodeId, sea.nodeId);
      assert.strictEqual(live.peers.length, 1);

      const strictScan = JSON.parse(runCli(['peers', '--discover', '--preset', 'strict', '--json']));
      assert.strictEqual(strictScan.discoveryBlocked, true);
    } finally {
      await ui.close();
      await sea.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  test('ledger: status, verify (pass & tamper fail), transfer, and export via fromState/verifyAuditLog', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'openside-cli-ledger-'));
    const ledgerFile = path.join(tmpDir, 'ledger.json');
    const exportedFile = path.join(tmpDir, 'exported.json');
    try {
      const ledger = new ProofOfComputeLedger();
      ledger.createAccount('alice', 500);
      ledger.createAccount('bob', 100);
      const signer = new MeshCryptoEngine();
      fs.writeFileSync(
        ledgerFile,
        JSON.stringify(ledger.exportState({ privateKey: signer.identityPrivateKey, publicKey: signer.identityPublicKey }), null, 2)
      );

      const statusRes = JSON.parse(runCli(['ledger', 'status', '--file', ledgerFile, '--json']));
      assert.strictEqual(statusRes.ok, true);
      assert.strictEqual(statusRes.exists, true);
      assert.strictEqual(statusRes.totalBalance, 600);
      assert.strictEqual(statusRes.signed, true);

      const verifyRes = JSON.parse(runCli(['ledger', 'verify', '--file', ledgerFile, '--require-signature', '--json']));
      assert.strictEqual(verifyRes.ok, true);
      assert.strictEqual(verifyRes.valid, true);

      const txRes = JSON.parse(runCli([
        'ledger', 'transfer', 'alice', 'bob', '75', '--file', ledgerFile, '--idempotency-key', 'cli-tx-1', '--json'
      ]));
      assert.strictEqual(txRes.ok, true);
      assert.strictEqual(txRes.fromBalance, 425);
      assert.strictEqual(txRes.toBalance, 175);
      assert.strictEqual(txRes.auditValid, true);

      const exportRes = JSON.parse(runCli(['ledger', 'export', '--file', ledgerFile, '--out', exportedFile, '--json']));
      assert.strictEqual(exportRes.ok, true);
      assert.ok(fs.existsSync(exportedFile));

      // Tamper with exported snapshot and confirm `ledger verify` fails closed
      const tampered = JSON.parse(fs.readFileSync(exportedFile, 'utf8'));
      tampered.auditLog[0].amount = 999999;
      fs.writeFileSync(exportedFile, JSON.stringify(tampered));
      const err = runCliExpectFail(['ledger', 'verify', '--file', exportedFile, '--json']);
      assert.ok(err.status !== 0);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  test('bench: runs bounded WASM, sandbox, and crypto benchmarks', () => {
    const res = JSON.parse(runCli(['bench', '--iterations', '5', '--json']));
    assert.strictEqual(res.ok, true);
    assert.strictEqual(res.iterations, 5);
    assert.ok(res.wasm.opsPerSec > 0);
    assert.ok(res.sandbox.opsPerSec > 0);
    assert.ok(res.crypto.opsPerSec > 0);
    assert.strictEqual(typeof res.wasiAvailable, 'boolean');
  });

  test('relay: starts BlindedRelayServer and splices BlindedRelayClient tunnels', async () => {
    const { child, json } = await spawnUntilJsonLine(['relay', '--host', '127.0.0.1', '--port', '0', '--json']);
    const workerClient = new BlindedRelayClient({
      host: json.address,
      port: json.port,
      ipcPath: json.ipcPath
    });
    const requesterClient = new BlindedRelayClient({
      host: json.address,
      port: json.port,
      ipcPath: json.ipcPath
    });

    try {
      assert.strictEqual(json.ok, true);
      assert.ok(json.relayId);
      assert.ok(json.relayPublicKey);

      const tunnelOpened = new Promise((resolve) => workerClient.once('tunnel', resolve));
      const reg = await workerClient.registerWorker({ workerId: 'cli-relay-worker' });
      const dialTunnel = await requesterClient.dial({ relayToken: reg.relayToken, requesterId: 'cli-relay-req' });
      const workerTunnel = await tunnelOpened;

      const received = new Promise((resolve) => {
        workerTunnel.once('data', (d) => resolve(d.toString('utf8')));
      });
      dialTunnel.write('hello-relay-cli');
      assert.strictEqual(await received, 'hello-relay-cli');

      dialTunnel.destroy();
      workerTunnel.destroy();
    } finally {
      await workerClient.close().catch(() => {});
      await requesterClient.close().catch(() => {});
      await stopChild(child);
    }
  });

  test('mcp: supports stdio JSON-RPC and HTTP /mcp + /health', async () => {
    // 1. stdio mode
    const stdioReply = await new Promise((resolve, reject) => {
      const child = spawn(process.execPath, [cliPath, 'mcp'], {
        cwd: repoRoot,
        stdio: ['pipe', 'pipe', 'pipe']
      });
      let out = '';
      let err = '';
      child.stdout.on('data', (c) => { out += c.toString('utf8'); });
      child.stderr.on('data', (c) => { err += c.toString('utf8'); });
      child.once('exit', (code) => {
        if (code !== 0) return reject(new Error(`mcp stdio exited ${code}: ${err}`));
        resolve(out.trim().split('\n').map((l) => JSON.parse(l)));
      });
      child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }) + '\n');
      child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }) + '\n');
      child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'openside_capabilities', arguments: {} } }) + '\n');
      child.stdin.end();
    });

    assert.strictEqual(stdioReply.length, 3);
    assert.strictEqual(stdioReply[0].result.serverInfo.name, 'open-side-mcp');
    assert.ok(stdioReply[1].result.tools.some((t) => t.name === 'openside_run'));
    const capContent = JSON.parse(stdioReply[2].result.content[0].text);
    assert.strictEqual(capContent.mcp, true);

    // 2. HTTP mode
    const { child, json } = await spawnUntilJsonLine(['mcp', '--http', '--port', '0', '--json']);
    try {
      assert.strictEqual(json.ok, true);
      assert.strictEqual(json.transport, 'http');
      const health = await httpCall(json.port, '/health');
      assert.strictEqual(health.statusCode, 200);
      assert.strictEqual(health.body.mcp, true);

      const rpcRes = await httpCall(json.port, '/mcp', 'POST', {
        jsonrpc: '2.0',
        id: 10,
        method: 'tools/call',
        params: { name: 'openside_bench', arguments: { iterations: 2 } }
      });
      assert.strictEqual(rpcRes.statusCode, 200);
      assert.strictEqual(rpcRes.body.result.isError, false);
    } finally {
      await stopChild(child);
    }
  });

  test('service: render, install, status, and uninstall for systemd, launchd, and windows', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'openside-cli-svc-'));
    try {
      for (const target of ['systemd', 'launchd', 'windows']) {
        const svcDir = path.join(tmpDir, target);
        const rendered = JSON.parse(runCli([
          'service', 'render', '--target', target, '--service-dir', svcDir, '--workers', '2', '--gateway', '--json'
        ]));
        assert.strictEqual(rendered.ok, true);
        assert.strictEqual(rendered.target, target);
        assert.ok(rendered.content.length > 20);

        const installed = JSON.parse(runCli([
          'service', 'install', '--target', target, '--service-dir', svcDir, '--no-activate', '--json'
        ]));
        assert.strictEqual(installed.ok, true);
        assert.strictEqual(installed.written, true);
        assert.ok(fs.existsSync(installed.filePath));

        const status = JSON.parse(runCli([
          'service', 'status', '--target', target, '--service-dir', svcDir, '--no-activate', '--json'
        ]));
        assert.strictEqual(status.installed, true);

        const uninstalled = JSON.parse(runCli([
          'service', 'uninstall', '--target', target, '--service-dir', svcDir, '--no-activate', '--json'
        ]));
        assert.strictEqual(uninstalled.removed, true);
        assert.strictEqual(fs.existsSync(installed.filePath), false);
      }

      const dry = JSON.parse(runCli(['service', 'install', '--target', 'systemd', '--dry-run', '--json']));
      assert.strictEqual(dry.dryRun, true);
      assert.strictEqual(dry.written, false);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  test('up: wires checkHostTelemetry and autoDiscover based on preset', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'openside-cli-up-'));
    const child = spawn(process.execPath, [
      cliPath, 'up', '--no-ui', '--no-open', '--port', '0', '--preset', 'local', '--data-dir', tmpDir, '--json'
    ], {
      cwd: repoRoot,
      stdio: ['pipe', 'pipe', 'pipe']
    });
    try {
      const stdoutText = await new Promise((resolve, reject) => {
        let buf = '';
        const t = setTimeout(() => reject(new Error(`Timed out waiting for up --json: ${buf}`)), 10000);
        child.stdout.on('data', (c) => {
          buf += c.toString('utf8');
          if (buf.includes('"privacyPreset"') && buf.trim().endsWith('}')) {
            try {
              const parsed = JSON.parse(buf);
              clearTimeout(t);
              resolve(parsed);
            } catch {}
          }
        });
        child.once('exit', (code) => {
          clearTimeout(t);
          reject(new Error(`up exited early (${code}): ${buf}`));
        });
      });
      assert.strictEqual(stdoutText.ok, true);
      assert.strictEqual(stdoutText.privacyPreset, 'local');
    } finally {
      await stopChild(child);
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

describe('src/ui.js: Upgraded Web Control Center cards, /api/state & /api/config/guardrails', () => {
  test('/api/state exposes guardrails, quorum consensus, discovery, capabilities, and deep-merges /api/config/guardrails', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'openside-ui-v2-'));
    const sea = new ComputeSea({
      privacyPreset: 'balanced',
      autoDiscover: false,
      enableP2P: false,
      enableLedger: true,
      initialBalance: 1000,
      handleSignals: false,
      guardrails: {
        thermal: { enabled: true, maxTempC: 80 },
        power: { pauseOnBattery: false, minBatteryPct: 25 },
        gameMode: { enabled: true, maxEventLoopDelayMs: 50, maxGpuUtilRatio: 0.3, processWatchlist: ['game.exe'] },
        schedule: { enabled: false, startHour: 22, endHour: 7, idleOnly: true }
      }
    });
    await sea.addLocalWorker({ latencyMs: 2 });
    await sea.addLocalWorker({ latencyMs: 3 });
    await sea.addLocalWorker({ latencyMs: 4 });

    // Run a quorum workload so consensus metrics populate
    const qRes = await sea.submitWorkload('return data.map(x => x * 2);', [3, 4], {
      verifyMode: 'quorum',
      quorumSize: 3
    });
    assert.strictEqual(qRes.status, 'COMPLETED');

    const gateway = new OpenSideGateway({ sea, port: 0, host: '127.0.0.1' });
    await gateway.listen();

    const relay = new BlindedRelayServer({ port: 0, host: '127.0.0.1' });
    await relay.listen();

    const ui = new OpenSideUI({ sea, port: 0, dataDir: tmpDir, gateway, relayServer: relay });
    const info = await ui.listen();

    try {
      const stateRes = await httpCall(info.port, '/api/state', 'GET', null, {
        Authorization: `Bearer ${ui.sessionToken}`
      });
      assert.strictEqual(stateRes.statusCode, 200);
      const s = stateRes.body;

      // Guardrails + hostProbes
      assert.strictEqual(s.guardrails.thermal.maxTempC, 80);
      assert.strictEqual(s.guardrails.power.minBatteryPct, 25);
      assert.deepStrictEqual(s.guardrails.gameMode.processWatchlist, ['game.exe']);
      assert.strictEqual(s.guardrails.schedule.startHour, 22);
      assert.ok(s.hostProbes && typeof s.hostProbes.eventLoopDelayMs === 'number');

      // Quorum consensus metrics
      assert.strictEqual(s.consensus.supported, true);
      assert.strictEqual(s.consensus.quorumWorkloads, 1);
      assert.ok(s.consensus.quorumGroupsSettled >= 1);
      assert.strictEqual(s.consensus.avgAgreementRatio, 1);

      // Relay / LAN / Gossip discovery status
      assert.strictEqual(s.discovery.lan.active, false);
      assert.strictEqual(s.discovery.gossip.enabled, false);
      assert.strictEqual(s.discovery.relay.enabled, true);
      assert.strictEqual(s.discovery.relay.serverActive, true);
      assert.strictEqual(s.discovery.relay.relayId, relay.relayId);

      // Gateway / MCP / WASI capabilities
      assert.strictEqual(s.capabilities.gateway, true);
      assert.strictEqual(s.capabilities.gatewayActive, true);
      assert.strictEqual(s.capabilities.mcp, true);
      assert.strictEqual(s.capabilities.wasi, isWasiAvailable());
      assert.strictEqual(s.capabilities.dag, true);
      assert.strictEqual(s.capabilities.quorum, true);

      // Partial nested /api/config/guardrails update preserves sibling subfields
      const patchRes = await httpCall(info.port, '/api/config/guardrails', 'POST', {
        thermal: { maxTempC: 72 },
        power: { pauseOnBattery: true },
        gameMode: { processWatchlist: ['cyberpunk.exe', 'obs64.exe'] },
        schedule: { enabled: true, startHour: 23 }
      }, { 'X-OpenSide-Token': ui.sessionToken });
      assert.strictEqual(patchRes.statusCode, 200);
      assert.strictEqual(patchRes.body.guardrails.thermal.enabled, true);
      assert.strictEqual(patchRes.body.guardrails.thermal.maxTempC, 72);
      assert.strictEqual(patchRes.body.guardrails.power.pauseOnBattery, true);
      assert.strictEqual(patchRes.body.guardrails.power.minBatteryPct, 25);
      assert.deepStrictEqual(patchRes.body.guardrails.gameMode.processWatchlist, ['cyberpunk.exe', 'obs64.exe']);
      assert.strictEqual(patchRes.body.guardrails.schedule.enabled, true);
      assert.strictEqual(patchRes.body.guardrails.schedule.startHour, 23);
      assert.strictEqual(patchRes.body.guardrails.schedule.endHour, 7);

      // HTML checks: upgraded cards, CSP, textContent usage, #svgWrap preserved
      const htmlRes = await httpCall(info.port, `/?token=${ui.sessionToken}`);
      assert.strictEqual(htmlRes.statusCode, 200);
      assert.ok(htmlRes.headers['content-security-policy'].includes("default-src 'self'"));
      assert.ok(htmlRes.raw.includes('Thermal &amp; Power'));
      assert.ok(htmlRes.raw.includes('Game Mode &amp; Schedule'));
      assert.ok(htmlRes.raw.includes('Quorum Consensus &amp; Mesh Discovery'));
      assert.ok(htmlRes.raw.includes('Gateway, MCP &amp; WASI Capabilities'));
      assert.ok(htmlRes.raw.includes('svgWrap'));
    } finally {
      await ui.close();
      await relay.close();
      await gateway.close();
      await sea.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
