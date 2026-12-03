'use strict';

const test = require('node:test');
const assert = require('node:assert');
const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const {
  ComputeSea,
  OpenSideUI,
  PRIVACY_PRESETS,
  getPrivacyPreset,
  resolveStatePaths,
  loadConfig,
  saveConfig
} = require('../src/index');
const { OpenSideDaemon } = require('../src/daemon');
const { normalizeGuardrails, isWithinSchedule } = require('../src/config');

function httpCall(port, reqPath, method = 'GET', body = null, headers = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({
      host: '127.0.0.1',
      port,
      path: reqPath,
      method,
      headers: {
        ...(body ? { 'Content-Type': 'application/json' } : {}),
        ...headers
      }
    }, (res) => {
      const chunks = [];
      res.on('data', (d) => chunks.push(d));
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

test('Config: Privacy Shield presets, OS AppData paths, guardrails & persistence', () => {
  const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), 'openside-cfg-'));
  try {
    assert.ok(PRIVACY_PRESETS.local && PRIVACY_PRESETS.balanced && PRIVACY_PRESETS.strict);
    assert.strictEqual(getPrivacyPreset('local-only').id, 'local');
    assert.strictEqual(getPrivacyPreset('STRICT').id, 'strict');
    assert.throws(() => getPrivacyPreset('nonexistent'), RangeError);

    const paths = resolveStatePaths({ dataDir: tmpHome });
    assert.strictEqual(paths.dataDir, path.resolve(tmpHome));
    assert.ok(paths.configPath.endsWith('config.json'));
    assert.ok(paths.pidFile.endsWith('daemon.pid'));

    const saved = saveConfig({
      privacyPreset: 'strict',
      guardrails: { maxCpuThreshold: 0.40, maxUploadKbps: 2048 }
    }, { dataDir: tmpHome });
    assert.strictEqual(saved.privacyPreset, 'strict');
    assert.strictEqual(saved.guardrails.maxCpuThreshold, 0.40);
    assert.strictEqual(saved.guardrails.maxUploadKbps, 2048);

    const loaded = loadConfig({ dataDir: tmpHome });
    assert.strictEqual(loaded.privacyPreset, 'strict');
    assert.strictEqual(loaded.guardrails.maxCpuThreshold, 0.40);

    const norm = normalizeGuardrails({ maxCpuThreshold: 5, minFreeMemRatio: 0.001 });
    assert.strictEqual(norm.maxCpuThreshold, 0.95);
    assert.strictEqual(norm.minFreeMemRatio, 0.05);

    assert.strictEqual(isWithinSchedule({ enabled: false }, new Date(2026, 0, 1, 12)), true);
    assert.strictEqual(isWithinSchedule({ enabled: true, startHour: 22, endHour: 7 }, new Date(2026, 0, 1, 23)), true);
    assert.strictEqual(isWithinSchedule({ enabled: true, startHour: 22, endHour: 7 }, new Date(2026, 0, 1, 14)), false);
  } finally {
    fs.rmSync(tmpHome, { recursive: true, force: true });
  }
});

test('ComputeSea: option forwarding, isolated cancelWorkload, pause/resume & invites', async () => {
  const sea = new ComputeSea({
    nodeId: 'custom-sea-node',
    privacyPreset: 'balanced',
    maxCpuThreshold: 0.35,
    minFreeMemRatio: 0.12,
    enableP2P: false,
    enableLedger: true,
    initialBalance: 500,
    handleSignals: false
  });

  try {
    assert.strictEqual(sea.nodeId, 'custom-sea-node');
    assert.strictEqual(sea.router.maxCpuThreshold, 0.35);
    assert.strictEqual(sea.router.minFreeMemRatio, 0.12);
    assert.strictEqual(sea.privacyPreset, 'balanced');

    const caps = ComputeSea.getCapabilities();
    assert.strictEqual(caps.ui, true);
    assert.strictEqual(caps.config, true);
    assert.strictEqual(caps.version, require('../package.json').version);

    const pubTel = sea.getPublicTelemetry();
    assert.ok(pubTel.tier && pubTel.loadBucket && pubTel.memBucket);
    assert.strictEqual(pubTel.cpuModel, undefined);

    await sea.addLocalWorker({ latencyMs: 2 });

    // Pause blocks new workload submissions fail-closed; resume restores
    sea.pause();
    assert.strictEqual(sea.isPaused(), true);
    const pausedRes = await sea.submitWorkload('return data;', [1, 2]);
    assert.strictEqual(pausedRes.status, 'REJECTED');
    assert.strictEqual(pausedRes.reason, 'COMPUTE_SEA_PAUSED');
    sea.resume();
    assert.strictEqual(sea.isPaused(), false);

    // Concurrent workloads: cancelling one queued workload does not kill worker pool for active workload
    const activePromise = sea.submitWorkload('return data.map(x => x + 1);', [1, 2], { chunkSize: 2 });
    const queuedHandle = await sea.submitWorkload('return data.map(x => x * 2);', [3, 4], { returnOnQueue: true });
    if (queuedHandle.status === 'QUEUED') {
      assert.strictEqual(sea.cancelWorkload(queuedHandle.workloadId), true);
    }
    const activeRes = await activePromise;
    assert.strictEqual(activeRes.status, 'COMPLETED');
    assert.deepStrictEqual(activeRes.output, [2, 3]);

    // Invite creation & joinMesh round-trip
    const invite = sea.createInvite({ meshName: 'Test Lab Mesh', endpoints: ['127.0.0.1:9001'] });
    assert.ok(invite.uri.startsWith('openside://'));
    const joined = await sea.joinMesh(invite.descriptor || invite.uri);
    assert.strictEqual(joined.meshName, 'Test Lab Mesh');
  } finally {
    await sea.close();
  }
});

test('OpenSideUI: loopback binding, token/Origin/Host security, SSE & controls', async () => {
  assert.throws(() => new OpenSideUI({ host: '0.0.0.0' }), RangeError);
  const badListenUi = new OpenSideUI({ sea: new ComputeSea({ enableP2P: false, handleSignals: false }) });
  await assert.rejects(() => badListenUi.listen(0, '0.0.0.0'), RangeError);
  await badListenUi.close();

  const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), 'openside-ui-'));
  const sea = new ComputeSea({
    enableP2P: false,
    enableLedger: true,
    initialBalance: 250,
    handleSignals: false
  });
  await sea.addLocalWorker({ latencyMs: 2 });

  const ui = new OpenSideUI({ sea, port: 0, dataDir: tmpHome });
  const info = await ui.listen();

  try {
    assert.strictEqual(info.address, '127.0.0.1');
    assert.ok(info.port > 0);
    assert.ok(info.url.includes(`token=${ui.sessionToken}`));

    // Unauthorized API request rejected (401)
    const unauth = await httpCall(info.port, '/api/state');
    assert.strictEqual(unauth.statusCode, 401);
    assert.strictEqual(unauth.headers['access-control-allow-origin'], undefined);

    // Cross-origin request rejected (403)
    const badOrigin = await httpCall(info.port, '/api/state', 'GET', null, {
      Origin: 'https://attacker.example',
      Authorization: `Bearer ${ui.sessionToken}`
    });
    assert.strictEqual(badOrigin.statusCode, 403);

    // Spoofed Host header rejected (403)
    const badHost = await httpCall(info.port, '/api/state', 'GET', null, {
      Host: '127.0.0.1.attacker.com',
      Authorization: `Bearer ${ui.sessionToken}`
    });
    assert.strictEqual(badHost.statusCode, 403);

    // Authorized state read
    const stateRes = await httpCall(info.port, '/api/state', 'GET', null, {
      Authorization: `Bearer ${ui.sessionToken}`
    });
    assert.strictEqual(stateRes.statusCode, 200);
    assert.strictEqual(stateRes.body.nodeId, sea.nodeId);
    assert.strictEqual(stateRes.body.sandboxGuarantees.diskAccess, 'BLOCKED');

    // Dashboard HTML unlock with ?token= sets SameSite=Strict cookie
    const htmlRes = await httpCall(info.port, `/?token=${ui.sessionToken}`);
    assert.strictEqual(htmlRes.statusCode, 200);
    assert.ok(htmlRes.raw.includes('Open-Side Control Center'));
    assert.ok(String(htmlRes.headers['set-cookie'] || '').includes('SameSite=Strict'));

    // Pause / Resume / Preset / Guardrails / Invite / Join / Kill controls
    const pauseRes = await httpCall(info.port, '/api/control/pause', 'POST', {}, {
      'X-OpenSide-Token': ui.sessionToken
    });
    assert.strictEqual(pauseRes.statusCode, 200);
    assert.strictEqual(pauseRes.body.paused, true);

    const resumeRes = await httpCall(info.port, '/api/control/resume', 'POST', {}, {
      'X-OpenSide-Token': ui.sessionToken
    });
    assert.strictEqual(resumeRes.statusCode, 200);
    assert.strictEqual(resumeRes.body.paused, false);

    const presetRes = await httpCall(info.port, '/api/config/preset', 'POST', { preset: 'strict' }, {
      'X-OpenSide-Token': ui.sessionToken
    });
    assert.strictEqual(presetRes.statusCode, 200);
    assert.strictEqual(presetRes.body.preset, 'strict');

    const inviteRes = await httpCall(info.port, '/api/mesh/invite', 'POST', { meshName: 'UI Mesh' }, {
      'X-OpenSide-Token': ui.sessionToken
    });
    assert.strictEqual(inviteRes.statusCode, 200);
    assert.ok(inviteRes.body.invite.uri.startsWith('openside://'));

    const joinRes = await httpCall(info.port, '/api/mesh/join', 'POST', { uri: inviteRes.body.invite.uri }, {
      'X-OpenSide-Token': ui.sessionToken
    });
    assert.strictEqual(joinRes.statusCode, 200);

    const killRes = await httpCall(info.port, '/api/control/kill', 'POST', {}, {
      'X-OpenSide-Token': ui.sessionToken
    });
    assert.strictEqual(killRes.statusCode, 200);
    assert.strictEqual(killRes.body.killed, true);
    assert.strictEqual(sea.isPaused(), true);
  } finally {
    await ui.close();
    await sea.close();
    fs.rmSync(tmpHome, { recursive: true, force: true });
  }
});

test('OpenSideDaemon: cross-process IPC queryStatus & stopRunning + CLI doctor/info/invite', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'openside-ipc-'));
  const pidFile = path.join(tmpDir, 'daemon.pid');
  const daemon = new OpenSideDaemon({
    numWorkers: 1,
    pidFile,
    silent: true
  });

  try {
    await daemon.start();
    const status = await OpenSideDaemon.queryStatus({ pidFile });
    assert.strictEqual(status.running, true);
    assert.strictEqual(status.pid, process.pid);
    assert.strictEqual(status.numWorkers, 1);

    const stopRes = await OpenSideDaemon.stopRunning({ pidFile });
    assert.strictEqual(stopRes.stopped, true);
    assert.strictEqual(stopRes.method, 'ipc');
    for (let i = 0; i < 40 && daemon.running; i++) {
      await new Promise((r) => setTimeout(r, 50));
    }
    assert.strictEqual(daemon.running, false);
  } finally {
    if (daemon.running) await daemon.stop('TEST_CLEANUP');
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  const repoRoot = path.resolve(__dirname, '..');
  const cliPath = path.join(repoRoot, 'bin', 'open-side.js');

  const infoOut = execFileSync(process.execPath, [cliPath, 'info', '--json'], { cwd: repoRoot, encoding: 'utf8' });
  const infoJson = JSON.parse(infoOut);
  assert.strictEqual(infoJson.version, require('../package.json').version);
  assert.strictEqual(infoJson.hardwareTelemetry, undefined);
  assert.ok(infoJson.telemetry && infoJson.telemetry.tier);

  const doctorOut = execFileSync(process.execPath, [cliPath, 'doctor', '--json'], {
    cwd: repoRoot,
    encoding: 'utf8',
    env: { ...process.env, OPENSIDE_HOME: path.join(os.tmpdir(), `openside-doc-${process.pid}`) }
  });
  const doctorJson = JSON.parse(doctorOut);
  assert.strictEqual(doctorJson.ok, true);

  const inviteOut = execFileSync(process.execPath, [cliPath, 'invite', '--name', 'CLI Mesh', '--json'], { cwd: repoRoot, encoding: 'utf8' });
  const inviteJson = JSON.parse(inviteOut);
  assert.ok(inviteJson.uri.startsWith('openside://'));
});
