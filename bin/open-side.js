#!/usr/bin/env node

/**
 * Open-Side Protocol — Universal CLI Binary
 * Single Compute Sea universal zero-dependency command line interface.
 * Built exclusively using native Node.js core libraries.
 */

'use strict';

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { execFileSync, spawn } = require('node:child_process');

const pkgPath = path.resolve(__dirname, '..', 'package.json');
const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));

const args = process.argv.slice(2);
const command = args[0] || 'help';

function printHelp() {
  console.log(`
Open-Side Protocol CLI — v${pkg.version}
Single Compute Sea universal decentralized compute backbone.

Usage:
  open-side <command> [options]

Commands:
  up                  1-command launch: node + local Web Control Center + Privacy Shield
  join <uri|file>     Verify and join a mesh via openside:// URI or .osmesh descriptor
  invite              Create a signed openside:// invite URI and optional .osmesh / SVG card
  ui                  Launch the local Web Control Center UI (127.0.0.1)
  start               Start a local Single Compute Sea node or simulation (--sim)
  daemon <action>     Manage headless cluster daemon (start, stop, status)
  gateway             Start the OpenAI/Anthropic compatible AI HTTP Gateway
  info                Inspect quantized hardware telemetry, node ID, and capabilities
  doctor              Verify runtime environment, AppData storage, sandbox, and loopback
  test                Run the internal protocol verification test suite
  version, --version  Print Open-Side protocol version
  help, --help        Display this help message

Options:
  --preset <name>     Privacy Shield preset: local | balanced (default) | strict
  --port, -p <num>    TCP port number (0 for ephemeral)
  --ui-port <num>     Web Control Center port (default: 0 ephemeral)
  --ipc [path]        Use local IPC pipe/socket transport
  --gateway           Also start AI HTTP Gateway alongside 'up' or 'daemon start'
  --gateway-port <n>  Gateway port (default: 8080)
  --join <uri|file>   Join an invite URI or .osmesh file during 'open-side up'
  --workers, -w <num> Number of worker processes for daemon cluster
  --apiKey <string>   Set Bearer authorization key for gateway
  --allow-origin <o>  Explicit CORS origin allowed by gateway (disabled by default)
  --no-ui             Disable Web Control Center during 'open-side up'
  --no-open           Do not auto-open browser for Web Control Center
  --sim               Run full end-to-end Single Compute Sea protocol simulation
  --raw               Include raw hardware model & exact RAM in 'open-side info'
  --json              Output structured JSON

Examples:
  npx open-side up
  npx open-side up --preset strict --join "openside://v1/join?..."
  npx open-side invite --name "Lab Mesh" --out lab.osmesh
  npx open-side daemon start --workers 4 --gateway
  npx open-side daemon status
  npx open-side doctor --json
`);
}

function parseFlags(rawArgs) {
  const flags = { _: [] };
  for (let i = 0; i < rawArgs.length; i++) {
    const arg = rawArgs[i];
    if (arg.startsWith('--')) {
      const eqIdx = arg.indexOf('=');
      if (eqIdx !== -1) {
        flags[arg.slice(2, eqIdx)] = arg.slice(eqIdx + 1);
      } else {
        const key = arg.slice(2);
        if (key.startsWith('no-') && (rawArgs[i + 1] === undefined || rawArgs[i + 1].startsWith('-'))) {
          flags[key.slice(3)] = false;
          flags[key] = true;
        } else {
          const next = rawArgs[i + 1];
          const val = next !== undefined && !next.startsWith('-') ? rawArgs[++i] : true;
          flags[key] = val;
        }
      }
    } else if (arg.startsWith('-') && arg.length > 1) {
      const key = arg.slice(1);
      const next = rawArgs[i + 1];
      const val = next !== undefined && !next.startsWith('-') ? rawArgs[++i] : true;
      flags[key] = val;
    } else {
      flags._.push(arg);
    }
  }
  return flags;
}

function parseTtlMs(rawTtl) {
  if (rawTtl === undefined || rawTtl === true) return 86400000;
  if (typeof rawTtl === 'number') return rawTtl;
  const s = String(rawTtl).trim();
  const match = /^(\d+(?:\.\d+)?)(ms|s|m|h|d)?$/i.exec(s);
  if (!match) return 86400000;
  const val = Number(match[1]);
  const unit = (match[2] || 'ms').toLowerCase();
  const mult = { ms: 1, s: 1000, m: 60000, h: 3600000, d: 86400000 }[unit] || 1;
  return Math.round(val * mult);
}

function openBrowserUrl(url) {
  try {
    if (process.platform === 'win32') {
      const child = spawn('cmd', ['/c', 'start', '', url], { detached: true, stdio: 'ignore' });
      child.unref();
    } else if (process.platform === 'darwin') {
      const child = spawn('open', [url], { detached: true, stdio: 'ignore' });
      child.unref();
    } else {
      const child = spawn('xdg-open', [url], { detached: true, stdio: 'ignore' });
      child.unref();
    }
  } catch {
    // Non-fatal if headless environment has no browser
  }
}

function resolveJoinInput(target) {
  if (!target || typeof target !== 'string') {
    throw new Error('Provide an openside:// URI or path to a .osmesh file');
  }
  const trimmed = target.trim();
  if (trimmed.startsWith('openside://')) {
    return trimmed;
  }
  const absPath = path.resolve(trimmed);
  if (!fs.existsSync(absPath)) {
    throw new Error(`Invite file not found: ${absPath}`);
  }
  return JSON.parse(fs.readFileSync(absPath, 'utf8'));
}

const flags = parseFlags(args.slice(1));

async function main() {
  switch (command) {
    case 'version':
    case '--version':
    case '-v': {
      console.log(`v${pkg.version}`);
      break;
    }

    case 'help':
    case '--help':
    case '-h': {
      printHelp();
      break;
    }

    case 'info': {
      const { ComputeSea } = require('../src/index');
      const { loadConfig } = require('../src/config');
      const cfg = loadConfig({ dataDir: flags['data-dir'] });
      const sea = new ComputeSea({
        enableP2P: false,
        handleSignals: false,
        privacyPreset: flags.preset || cfg.privacyPreset
      });

      const pubTel = sea.getPublicTelemetry();
      const caps = ComputeSea.getCapabilities();
      const infoData = {
        name: pkg.name,
        version: pkg.version,
        nodeVersion: process.version,
        platform: `${process.platform} (${process.arch})`,
        privacyPreset: sea.privacyPreset,
        localNodeId: sea.nodeId,
        publicKeyPrefix: sea.crypto.publicKey.slice(0, 24) + '...',
        telemetry: pubTel,
        stateDir: cfg.paths.dataDir,
        protocolCapabilities: caps
      };

      if (flags.raw) {
        const rawTel = sea.getTelemetry();
        const totalMem = os.totalmem();
        const freeMem = os.freemem();
        infoData.hardwareTelemetry = {
          cpuCores: os.cpus().length,
          cpuModel: os.cpus()[0] ? os.cpus()[0].model : 'Unknown',
          cpuLoadEstimate: `${((rawTel.cpuLoad || 0) * 100).toFixed(1)}%`,
          freeMemoryMb: Math.round(freeMem / (1024 * 1024)),
          totalMemoryMb: Math.round(totalMem / (1024 * 1024)),
          freeMemoryRatio: `${((rawTel.freeMemRatio || 0) * 100).toFixed(1)}%`,
          standbyReady: Boolean(rawTel.standbyReady)
        };
      }

      await sea.close();

      if (flags.json) {
        console.log(JSON.stringify(infoData, null, 2));
      } else {
        console.log(`\nOpen-Side Protocol v${pkg.version} (Privacy Shield: ${sea.privacyPreset})`);
        console.log(`Node.js: ${process.version} | Platform: ${process.platform} (${process.arch})`);
        console.log(`Local Node ID: ${infoData.localNodeId}`);
        console.log(`Telemetry (Quantized): Tier=${pubTel.tier} | CPU=${pubTel.loadBucket} | FreeRAM=${pubTel.memBucket} | Ready=${pubTel.standbyReady ? 'YES' : 'NO'}`);
        if (infoData.hardwareTelemetry) {
          const hw = infoData.hardwareTelemetry;
          console.log(`Raw Hardware (--raw): ${hw.cpuCores} cores (${hw.cpuModel}) | ${hw.freeMemoryMb}/${hw.totalMemoryMb} MB free`);
        }
        console.log(`State Dir: ${cfg.paths.dataDir}`);
        console.log(`Capabilities: P2P=${caps.p2p ? 'on' : 'off'} | WASM=${caps.wasm ? 'on' : 'off'} | DHT=${caps.dht ? 'on' : 'off'} | NAT=${caps.nat ? 'on' : 'off'} | UI=${caps.ui ? 'on' : 'off'}\n`);
      }
      break;
    }

    case 'doctor': {
      const { ComputeSea } = require('../src/index');
      const { loadConfig, ensureStateDir } = require('../src/config');
      const { StandbySandbox } = require('../src/sandbox');
      const checks = [];

      const majorNode = Number(process.versions.node.split('.')[0]);
      checks.push({
        name: 'node_version',
        ok: majorNode >= 18,
        detail: process.version
      });

      const cfg = loadConfig({ dataDir: flags['data-dir'] });
      let dirWritable = false;
      try {
        ensureStateDir(cfg.paths.dataDir);
        const probe = path.join(cfg.paths.dataDir, `.doctor-${process.pid}.tmp`);
        fs.writeFileSync(probe, 'ok', 'utf8');
        fs.unlinkSync(probe);
        dirWritable = true;
      } catch {}
      checks.push({
        name: 'appdata_state_dir',
        ok: dirWritable,
        detail: cfg.paths.dataDir
      });

      const caps = ComputeSea.getCapabilities();
      checks.push({
        name: 'zero_dep_modules',
        ok: Boolean(caps.crypto && caps.router && caps.sandbox && caps.p2p && caps.ledger && caps.ui),
        detail: Object.keys(caps).filter((k) => caps[k] === true).join(', ')
      });

      let sandboxOk = false;
      try {
        const sb = new StandbySandbox();
        const out = sb.executeIsolatedShard({ shardId: 'doctor-probe', taskCode: 'return data + 1;', inputData: 41 });
        sandboxOk = out && out.output === 42;
      } catch {}
      checks.push({
        name: 'sandbox_vm_isolation',
        ok: sandboxOk,
        detail: sandboxOk ? 'V8 null-prototype VM OK' : 'Sandbox check failed'
      });

      const allOk = checks.every((c) => c.ok);
      if (flags.json) {
        console.log(JSON.stringify({ ok: allOk, version: pkg.version, checks }, null, 2));
      } else {
        console.log(`\nOpen-Side Doctor — v${pkg.version}`);
        for (const c of checks) {
          console.log(`  [${c.ok ? 'PASS' : 'FAIL'}] ${c.name}: ${c.detail}`);
        }
        console.log('');
      }
      if (!allOk) process.exit(1);
      break;
    }

    case 'invite': {
      const { ComputeSea } = require('../src/index');
      const sea = new ComputeSea({
        enableP2P: false,
        handleSignals: false,
        privacyPreset: flags.preset || 'balanced'
      });
      const ttlMs = parseTtlMs(flags.ttl);
      const meshName = typeof flags.name === 'string' ? flags.name : 'Open-Side Mesh';
      const endpoints = typeof flags.endpoint === 'string' ? [flags.endpoint] : [];
      const invite = sea.createInvite({
        meshName,
        ttlMs,
        endpoints,
        privacyPreset: sea.privacyPreset
      });

      if (typeof flags.out === 'string' && invite.descriptor) {
        fs.writeFileSync(path.resolve(flags.out), JSON.stringify(invite.descriptor, null, 2) + '\n', 'utf8');
      }
      if (typeof flags.svg === 'string' && invite.svg) {
        fs.writeFileSync(path.resolve(flags.svg), invite.svg, 'utf8');
      }

      await sea.close();

      if (flags.json) {
        console.log(JSON.stringify(invite, null, 2));
      } else {
        console.log(`\nSigned Open-Side Invite Created`);
        console.log(`Mesh: ${invite.meshName} (${invite.meshId})`);
        console.log(`URI:  ${invite.uri}`);
        if (typeof flags.out === 'string') console.log(`Saved .osmesh: ${path.resolve(flags.out)}`);
        if (typeof flags.svg === 'string') console.log(`Saved SVG Card: ${path.resolve(flags.svg)}`);
        console.log('');
      }
      break;
    }

    case 'join': {
      const target = flags._[0] || flags.uri || flags.file;
      const input = resolveJoinInput(target);
      const { ComputeSea } = require('../src/index');
      const { saveConfig } = require('../src/config');
      const sea = new ComputeSea({
        enableP2P: !flags['verify-only'],
        handleSignals: false,
        privacyPreset: flags.preset || 'balanced'
      });
      const joined = await sea.joinMesh(input);
      if (flags.save !== false) {
        saveConfig({ privacyPreset: sea.privacyPreset }, { dataDir: flags['data-dir'] });
      }
      if (flags['verify-only']) {
        await sea.close();
        if (flags.json) console.log(JSON.stringify({ ok: true, joined }, null, 2));
        else console.log(`Verified invite for mesh "${joined.meshName}" (${joined.meshId}) [${joined.privacyPreset}]`);
        break;
      }
      await sea.start();
      if (flags.json) {
        console.log(JSON.stringify({ ok: true, nodeId: sea.nodeId, joined }, null, 2));
      } else {
        console.log(`Joined mesh "${joined.meshName}" (${joined.meshId}) as ${sea.nodeId}`);
        console.log('Press Ctrl+C to disconnect cleanly.');
      }
      const shutdown = async () => {
        await sea.gracefulTeardown();
        process.exit(0);
      };
      process.once('SIGINT', shutdown);
      process.once('SIGTERM', shutdown);
      break;
    }

    case 'ui':
    case 'up': {
      const { ComputeSea, OpenSideGateway, OpenSideUI } = require('../src/index');
      const { loadConfig } = require('../src/config');
      const cfg = loadConfig({ dataDir: flags['data-dir'], privacyPreset: flags.preset });
      const p2pPort = flags.port !== undefined || flags.p !== undefined ? Number(flags.port || flags.p) : 0;
      const uiPort = flags['ui-port'] !== undefined ? Number(flags['ui-port']) : (command === 'ui' && flags.port !== undefined ? Number(flags.port) : 0);

      const sea = new ComputeSea({
        privacyPreset: flags.preset || cfg.privacyPreset,
        guardrails: cfg.guardrails,
        enableLedger: true,
        initialBalance: 1000,
        handleSignals: false,
        p2pOptions: flags.ipc ? { ipcPath: typeof flags.ipc === 'string' ? flags.ipc : undefined } : { port: p2pPort }
      });

      await sea.addLocalWorker({ latencyMs: 5 });
      const listenInfo = await sea.start();

      let joined = null;
      if (typeof flags.join === 'string' || typeof flags.mesh === 'string') {
        const joinTarget = resolveJoinInput(flags.join || flags.mesh);
        joined = await sea.joinMesh(joinTarget);
      }

      let gateway = null;
      if (flags.gateway) {
        const gwPort = Number(flags['gateway-port'] || 8080);
        gateway = new OpenSideGateway({
          sea,
          port: gwPort,
          apiKey: flags.apiKey || process.env.OPENSIDE_API_KEY
        });
        await gateway.listen();
      }

      let ui = null;
      let uiInfo = null;
      if (command === 'ui' || !flags['no-ui']) {
        ui = new OpenSideUI({
          sea,
          port: uiPort,
          dataDir: cfg.paths.dataDir
        });
        uiInfo = await ui.listen();
        if (!flags['no-open'] && flags.open !== false && uiInfo.url && uiInfo.url.startsWith('http://')) {
          openBrowserUrl(uiInfo.url);
        }
      }

      if (flags.json) {
        console.log(JSON.stringify({
          ok: true,
          version: pkg.version,
          nodeId: sea.nodeId,
          privacyPreset: sea.privacyPreset,
          p2p: listenInfo,
          ui: uiInfo,
          gateway: gateway ? { host: gateway.host, port: gateway.port } : null,
          joined
        }, null, 2));
      } else {
        console.log(`\nOpen-Side v${pkg.version} — Single Compute Sea Active`);
        console.log(`  Node ID:        ${sea.nodeId}`);
        console.log(`  Privacy Shield: ${sea.privacyPreset.toUpperCase()}`);
        if (listenInfo) {
          const ep = listenInfo.ipcPath ? listenInfo.ipcPath : `${listenInfo.address}:${listenInfo.port}`;
          console.log(`  P2P Endpoint:   ${ep}`);
        }
        if (uiInfo) console.log(`  Control Center: ${uiInfo.url}`);
        if (gateway) console.log(`  AI Gateway:     http://${gateway.host}:${gateway.port}`);
        if (joined) console.log(`  Joined Mesh:    ${joined.meshName} (${joined.meshId})`);
        console.log('Press Ctrl+C to shut down gracefully.\n');
      }

      const shutdown = async () => {
        if (ui) await ui.close().catch(() => {});
        if (gateway) await gateway.close().catch(() => {});
        await sea.gracefulTeardown();
        process.exit(0);
      };
      process.once('SIGINT', shutdown);
      process.once('SIGTERM', shutdown);
      break;
    }

    case 'start': {
      if (flags.sim) {
        console.log('Launching Single Compute Sea Protocol Simulation...\n');
        const { runProtocolSimulation, runFullSeaSimulation } = require('../src/index');
        runProtocolSimulation();
        await runFullSeaSimulation();
      } else {
        const { ComputeSea } = require('../src/index');
        const p2pOptions = {};
        if (flags.ipc) {
          p2pOptions.ipcPath = typeof flags.ipc === 'string' ? flags.ipc : undefined;
        }
        if (flags.port !== undefined || flags.p !== undefined) {
          p2pOptions.port = Number(flags.port !== undefined ? flags.port : flags.p);
        }
        const sea = new ComputeSea({
          privacyPreset: flags.preset || 'balanced',
          handleSignals: false,
          p2pOptions
        });
        const info = await sea.start();
        const endpoint = info && info.ipcPath
          ? info.ipcPath
          : (info ? `${info.address}:${info.port}` : 'loopback');
        console.log(`Single Compute Sea node active: ${sea.nodeId} (${endpoint})`);
        console.log('Listening for peer connections and dispatch requests. Press Ctrl+C to terminate.');
        const shutdown = async () => {
          console.log('\nGracefully terminating node...');
          await sea.gracefulTeardown();
          process.exit(0);
        };
        process.once('SIGINT', shutdown);
        process.once('SIGTERM', shutdown);
      }
      break;
    }

    case 'gateway': {
      const { OpenSideGateway } = require('../src/index');
      const port = Number(flags.port !== undefined ? flags.port : (flags.p !== undefined ? flags.p : 8080));
      const host = typeof flags.host === 'string' ? flags.host : '127.0.0.1';
      const apiKey = flags.apiKey || process.env.OPENSIDE_API_KEY;
      const allowedOrigins = typeof flags['allow-origin'] === 'string' ? [flags['allow-origin']] : undefined;
      const gateway = new OpenSideGateway({ port, host, apiKey, allowedOrigins });
      const bound = await gateway.start();
      console.log(`Open-Side AI Gateway listening on http://${bound.address}:${bound.port}`);
      console.log(`Endpoints: /v1/chat/completions (OpenAI), /v1/messages (Anthropic), /v1/embeddings, /health`);
      if (apiKey) console.log('Authentication: Bearer key required.');
      const shutdown = async () => {
        console.log('\nShutting down AI Gateway...');
        await gateway.close();
        process.exit(0);
      };
      process.once('SIGINT', shutdown);
      process.once('SIGTERM', shutdown);
      break;
    }

    case 'daemon': {
      const { OpenSideDaemon } = require('../src/daemon');
      const { resolveStatePaths } = require('../src/config');
      const action = flags._[0] || 'status';
      const numWorkers = flags.workers || flags.w ? Number(flags.workers || flags.w) : undefined;
      const statePaths = resolveStatePaths({ dataDir: flags['data-dir'] });

      if (action === 'start') {
        const daemon = new OpenSideDaemon({
          numWorkers,
          pidFile: statePaths.pidFile,
          logFile: statePaths.logFile,
          ctlSocketPath: statePaths.ctlSocketPath,
          enableGateway: Boolean(flags.gateway),
          gatewayPort: flags.port || flags.p ? Number(flags.port || flags.p) : 8080,
          privacyPreset: flags.preset || 'balanced',
          exitOnSignal: true
        });
        console.log(`Starting Open-Side cluster daemon (PID file: ${statePaths.pidFile})...`);
        await daemon.start();
      } else if (action === 'stop') {
        const res = await OpenSideDaemon.stopRunning({
          pidFile: statePaths.pidFile,
          ctlSocketPath: statePaths.ctlSocketPath
        });
        if (flags.json) {
          console.log(JSON.stringify(res, null, 2));
        } else if (res.stopped) {
          console.log(`Daemon stopped (PID: ${res.pid || 'unknown'}, via ${res.method}).`);
        } else {
          console.log('Daemon Status: STOPPED (no active daemon found).');
        }
      } else if (action === 'status') {
        const status = await OpenSideDaemon.queryStatus({
          pidFile: statePaths.pidFile,
          ctlSocketPath: statePaths.ctlSocketPath
        });
        if (flags.json) {
          console.log(JSON.stringify(status, null, 2));
        } else if (status.running) {
          console.log(`Daemon Status: RUNNING (PID: ${status.pid}, Workers: ${status.numWorkers ?? 'unknown'}, Queued: ${status.queuedTasks}, Active: ${status.activeTasks})`);
        } else {
          console.log('Daemon Status: STOPPED');
        }
      } else {
        console.error(`Unknown daemon action: "${action}". Valid actions: start, stop, status.`);
        process.exit(1);
      }
      break;
    }

    case 'test': {
      console.log('Running internal protocol test suite with node:test...\n');
      const repoRoot = path.resolve(__dirname, '..');
      execFileSync(process.execPath, ['--test'], {
        cwd: repoRoot,
        stdio: 'inherit'
      });
      break;
    }

    default: {
      console.error(`Unknown command: "${command}"\n`);
      printHelp();
      process.exit(2);
    }
  }
}

main().catch((err) => {
  console.error('\nExecution error:', err.message || err);
  process.exit(1);
});
