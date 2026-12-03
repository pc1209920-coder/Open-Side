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
const http = require('node:http');
const crypto = require('node:crypto');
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
  run [file|code]     Execute JS, WASM, WASI, or DAG workload (--verify poc|quorum)
  peers               Inspect active mesh peers, daemon status, or scan LAN (--discover)
  ledger <action>     Manage PoC ledger: status | verify | export | transfer
  bench               Run local micro-benchmarks or --soak [--iterations N]
  relay               Start a zero-knowledge BlindedRelayServer
  mcp                 Start the Model Context Protocol (MCP) server (stdio or --http)
  service <action>    Manage OS service (render|install|uninstall|status) for systemd/launchd/windows
  join <uri|file>     Verify and join a mesh via openside:// URI or .osmesh descriptor
  invite              Create a signed openside:// invite URI and optional .osmesh / SVG card
  ui                  Launch the local Web Control Center UI (127.0.0.1)
  start               Start a local Single Compute Sea node or simulation (--sim)
  daemon <action>     Manage headless cluster daemon (start, stop, status)
  gateway             Start the OpenAI/Anthropic compatible AI HTTP Gateway
  info                Inspect quantized hardware telemetry, node ID, and capabilities
  doctor              Verify runtime environment or --release [--out PATH]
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
  --workers, -w <num> Number of worker processes / local workers
  --verify <mode>     Verification mode for 'run': poc (default) | quorum
  --quorum-size <n>   Quorum replica count when --verify quorum (default: 3)
  --code <js>         Inline JS shard body for 'run'
  --data <json|file>  JSON input array or file for 'run'
  --wasm <file>       WebAssembly binary file for 'run'
  --wasi              Run WebAssembly module in WASI Preview 1 mode
  --dag [file]        Execute JSON DAG specification for 'run'
  --export <name>     Exported WASM function name for 'run'
  --args <json>       JSON argument array for WASM/WASI 'run'
  --stdin <val>       Stdin payload for WASI 'run'
  --http              Run 'mcp' over loopback HTTP (/mcp) instead of stdio
  --target <os>       Service manager target: systemd | launchd | windows
  --dry-run           Preview 'service install|uninstall' without side effects
  --apiKey <string>   Set Bearer authorization key for gateway or MCP HTTP
  --allow-origin <o>  Explicit CORS origin allowed by gateway (disabled by default)
  --no-ui             Disable Web Control Center during 'open-side up'
  --no-open           Do not auto-open browser for Web Control Center
  --sim               Run full end-to-end Single Compute Sea protocol simulation
  --raw               Include raw hardware model & exact RAM in 'open-side info'
  --json              Output structured JSON

Examples:
  npx open-side up
  npx open-side run --code "return data.map(x => x * 2);" --data "[1,2,3]" --verify quorum --json
  npx open-side run ./task.wasm --wasi --stdin '{"hello":"world"}' --json
  npx open-side run ./workflow.json --dag --json
  npx open-side peers --discover --json
  npx open-side ledger verify --file ./ledger.json --json
  npx open-side bench --iterations 25 --json
  npx open-side relay --port 0 --json
  npx open-side mcp --http --port 0 --json
  npx open-side service render --target systemd --json
  npx open-side daemon start --workers 4 --gateway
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

function parseJsonOrFile(rawValue, fallback = undefined) {
  if (rawValue === undefined || rawValue === true) return fallback;
  const s = String(rawValue).trim();
  if (!s) return fallback;
  const maybePath = path.resolve(s);
  if (fs.existsSync(maybePath) && fs.statSync(maybePath).isFile()) {
    return JSON.parse(fs.readFileSync(maybePath, 'utf8'));
  }
  return JSON.parse(s);
}

function writeFileAtomic(targetPath, content) {
  const dir = path.dirname(targetPath);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  }
  const tmpPath = `${targetPath}.${process.pid}.${Date.now()}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  fs.writeFileSync(tmpPath, content, { encoding: 'utf8', mode: 0o600 });
  try {
    fs.renameSync(tmpPath, targetPath);
  } catch {
    fs.writeFileSync(targetPath, content, { encoding: 'utf8', mode: 0o600 });
    try { fs.unlinkSync(tmpPath); } catch {}
  }
}

function isLoopbackHost(host) {
  const h = String(host || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  return h === '127.0.0.1' || h === 'localhost' || h === '::1';
}

function httpGetJson(rawUrl, headers = {}) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(rawUrl);
    if (!isLoopbackHost(parsed.hostname)) {
      return reject(new Error(`Refusing non-loopback UI URL: ${parsed.hostname}`));
    }
    const req = http.request({
      host: parsed.hostname,
      port: parsed.port || 80,
      path: parsed.pathname + parsed.search,
      method: 'GET',
      headers
    }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        try {
          const parsedBody = text ? JSON.parse(text) : {};
          if (res.statusCode >= 400) {
            return reject(new Error(parsedBody.error || `HTTP ${res.statusCode}`));
          }
          resolve(parsedBody);
        } catch (err) {
          reject(err);
        }
      });
    });
    req.on('error', reject);
    req.end();
  });
}

function escapeXml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function resolveServiceTarget(rawTarget) {
  if (rawTarget && typeof rawTarget === 'string') {
    const t = rawTarget.trim().toLowerCase();
    if (t === 'systemd' || t === 'linux') return 'systemd';
    if (t === 'launchd' || t === 'darwin' || t === 'macos') return 'launchd';
    if (t === 'windows' || t === 'win32' || t === 'schtasks' || t === 'task') return 'windows';
    throw new RangeError(`Unsupported service target "${rawTarget}". Expected systemd, launchd, or windows.`);
  }
  if (process.platform === 'win32') return 'windows';
  if (process.platform === 'darwin') return 'launchd';
  return 'systemd';
}

function sanitizeServiceName(rawName) {
  const cleaned = String(rawName || 'open-side').trim().replace(/[^a-zA-Z0-9._-]/g, '-');
  return cleaned || 'open-side';
}

function buildServiceDefinition(target, options = {}) {
  const serviceName = sanitizeServiceName(options.serviceName);
  const cliScript = path.resolve(__filename);
  const nodeExec = process.execPath;
  const preset = options.preset || 'balanced';
  const daemonArgs = [cliScript, 'daemon', 'start', '--preset', preset];
  if (options.workers) daemonArgs.push('--workers', String(options.workers));
  if (options.gateway) daemonArgs.push('--gateway');
  if (options.dataDir) daemonArgs.push('--data-dir', path.resolve(options.dataDir));

  const home = os.homedir();
  const statePaths = options.statePaths;

  if (target === 'systemd') {
    const unitDir = options.serviceDir
      ? path.resolve(options.serviceDir)
      : path.join(process.env.XDG_CONFIG_HOME || path.join(home, '.config'), 'systemd', 'user');
    const unitName = serviceName.endsWith('.service') ? serviceName : `${serviceName}.service`;
    const filePath = path.join(unitDir, unitName);
    const stripCtl = (s) => String(s).replace(/[\r\n]+/g, ' ').trim();
    const quoteArg = (a) => {
      const clean = stripCtl(a);
      return /\s/.test(clean) ? `"${clean.replace(/"/g, '\\"')}"` : clean;
    };
    const execStart = [nodeExec, ...daemonArgs].map(quoteArg).join(' ');
    const content = [
      '[Unit]',
      `Description=Open-Side Single Compute Sea (${stripCtl(serviceName)})`,
      'After=network-online.target',
      '',
      '[Service]',
      'Type=simple',
      `ExecStart=${execStart}`,
      `WorkingDirectory=${stripCtl(path.resolve(__dirname, '..'))}`,
      `Environment=OPENSIDE_HOME=${stripCtl(statePaths.dataDir)}`,
      'Restart=on-failure',
      'RestartSec=5',
      '',
      '[Install]',
      'WantedBy=default.target',
      ''
    ].join('\n');
    return { target, serviceName: unitName, filePath, content, nativePlatform: 'linux' };
  }

  if (target === 'launchd') {
    const label = serviceName.startsWith('io.openside.') ? serviceName : `io.openside.${serviceName}`;
    const agentsDir = options.serviceDir
      ? path.resolve(options.serviceDir)
      : path.join(home, 'Library', 'LaunchAgents');
    const filePath = path.join(agentsDir, `${label}.plist`);
    const argsXml = [nodeExec, ...daemonArgs].map((a) => `    <string>${escapeXml(a)}</string>`).join('\n');
    const content = [
      '<?xml version="1.0" encoding="UTF-8"?>',
      '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
      '<plist version="1.0">',
      '<dict>',
      '  <key>Label</key>',
      `  <string>${escapeXml(label)}</string>`,
      '  <key>ProgramArguments</key>',
      '  <array>',
      argsXml,
      '  </array>',
      '  <key>RunAtLoad</key>',
      '  <true/>',
      '  <key>KeepAlive</key>',
      '  <true/>',
      '  <key>EnvironmentVariables</key>',
      '  <dict>',
      '    <key>OPENSIDE_HOME</key>',
      `    <string>${escapeXml(statePaths.dataDir)}</string>`,
      '  </dict>',
      '  <key>StandardOutPath</key>',
      `  <string>${escapeXml(statePaths.logFile)}</string>`,
      '  <key>StandardErrorPath</key>',
      `  <string>${escapeXml(statePaths.logFile)}</string>`,
      '</dict>',
      '</plist>',
      ''
    ].join('\n');
    return { target, serviceName: label, filePath, content, nativePlatform: 'darwin' };
  }

  // windows (schtasks XML)
  const taskDir = options.serviceDir
    ? path.resolve(options.serviceDir)
    : statePaths.dataDir;
  const filePath = path.join(taskDir, `${serviceName}.task.xml`);
  const quoteWin = (a) => (/\s|"/.test(a) ? `"${a.replace(/"/g, '\\"')}"` : a);
  const winArgs = daemonArgs.map(quoteWin).join(' ');
  const content = [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">',
    '  <RegistrationInfo>',
    `    <Description>Open-Side Single Compute Sea (${escapeXml(serviceName)})</Description>`,
    '  </RegistrationInfo>',
    '  <Triggers>',
    '    <LogonTrigger><Enabled>true</Enabled></LogonTrigger>',
    '  </Triggers>',
    '  <Settings>',
    '    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>',
    '    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>',
    '    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>',
    '    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>',
    '    <RestartOnFailure><Interval>PT1M</Interval><Count>3</Count></RestartOnFailure>',
    '  </Settings>',
    '  <Actions Context="Author">',
    '    <Exec>',
    `      <Command>${escapeXml(nodeExec)}</Command>`,
    `      <Arguments>${escapeXml(winArgs)}</Arguments>`,
    `      <WorkingDirectory>${escapeXml(path.resolve(__dirname, '..'))}</WorkingDirectory>`,
    '    </Exec>',
    '  </Actions>',
    '</Task>',
    ''
  ].join('\n');
  return { target, serviceName, filePath, content, nativePlatform: 'win32' };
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
      if (flags.release) {
        const { verifyRelease } = require('../scripts/verify-release');
        const result = verifyRelease({ out: flags.out, dataDir: flags['data-dir'] });
        if (flags.json) console.log(JSON.stringify(result, null, 2));
        else console.log(`Release verified (${result.files} files, ${result.nativeModules} native modules)\nManifest: ${result.manifestPath}\nSHA-256: ${result.manifestSha256}`);
        break;
      }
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
      let dirDetail = cfg.paths.dataDir;
      try {
        ensureStateDir(cfg.paths.dataDir);
        const probe = path.join(cfg.paths.dataDir, `.doctor-${process.pid}.tmp`);
        fs.writeFileSync(probe, 'ok', 'utf8');
        fs.unlinkSync(probe);
        dirWritable = true;
      } catch (err) {
        if (!flags['data-dir'] && !process.env.OPENSIDE_HOME && err && (err.code === 'EPERM' || err.code === 'EACCES')) {
          try {
            const fallbackDir = path.join(os.tmpdir(), 'open-side');
            ensureStateDir(fallbackDir);
            const probe = path.join(fallbackDir, `.doctor-${process.pid}.tmp`);
            fs.writeFileSync(probe, 'ok', 'utf8');
            fs.unlinkSync(probe);
            dirWritable = true;
            dirDetail = `${cfg.paths.dataDir} (restricted env; tmpdir fallback ${fallbackDir} writable)`;
          } catch {}
        }
      }
      checks.push({
        name: 'appdata_state_dir',
        ok: dirWritable,
        detail: dirDetail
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
      const { ComputeSea, OpenSideGateway, OpenSideUI, getPrivacyPreset } = require('../src/index');
      const { loadConfig } = require('../src/config');
      const cfg = loadConfig({ dataDir: flags['data-dir'], privacyPreset: flags.preset });
      const activePreset = getPrivacyPreset(flags.preset || cfg.privacyPreset).id;
      const p2pPort = flags.port !== undefined || flags.p !== undefined ? Number(flags.port || flags.p) : 0;
      const uiPort = flags['ui-port'] !== undefined ? Number(flags['ui-port']) : (command === 'ui' && flags.port !== undefined ? Number(flags.port) : 0);

      const sea = new ComputeSea({
        privacyPreset: activePreset,
        guardrails: cfg.guardrails,
        autoDiscover: activePreset === 'balanced',
        enableLedger: true,
        initialBalance: 1000,
        handleSignals: false,
        p2pOptions: flags.ipc ? { ipcPath: typeof flags.ipc === 'string' ? flags.ipc : undefined } : { port: p2pPort }
      });

      await sea.addLocalWorker({ latencyMs: 5, checkHostTelemetry: true });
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
          dataDir: cfg.paths.dataDir,
          gateway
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

    case 'run': {
      const { ComputeSea, WasmEngine, isWasiAvailable } = require('../src/index');
      const { loadConfig } = require('../src/config');
      const cfg = loadConfig({ dataDir: flags['data-dir'], privacyPreset: flags.preset });

      const verifyMode = flags.verify ? String(flags.verify).toLowerCase() : 'poc';
      if (verifyMode !== 'poc' && verifyMode !== 'quorum') {
        throw new RangeError(`Invalid --verify mode "${verifyMode}": expected poc or quorum`);
      }
      const quorumSize = flags['quorum-size'] !== undefined ? Number(flags['quorum-size']) : 3;
      const quorumFallback = flags['quorum-fallback'] ? String(flags['quorum-fallback']) : 'fail';
      const timeoutMs = flags.timeout !== undefined ? Number(flags.timeout) : undefined;
      const chunkSize = flags['chunk-size'] !== undefined ? Number(flags['chunk-size']) : undefined;
      const workerCount = flags.workers !== undefined || flags.w !== undefined
        ? Math.max(1, Number(flags.workers || flags.w))
        : (verifyMode === 'quorum' ? quorumSize : 1);

      const targetArg = flags._[0];
      const isDag = Boolean(flags.dag || flags['dag-json'] || (typeof targetArg === 'string' && targetArg.toLowerCase().endsWith('.dag.json')));
      const wasmPathFlag = typeof flags.wasm === 'string' ? flags.wasm : (typeof targetArg === 'string' && targetArg.toLowerCase().endsWith('.wasm') ? targetArg : null);
      const isWasi = Boolean(flags.wasi || flags.mode === 'wasi-preview1' || flags.runtime === 'wasi');

      const sea = new ComputeSea({
        privacyPreset: flags.preset || cfg.privacyPreset,
        guardrails: cfg.guardrails,
        enableP2P: Boolean(flags.p2p),
        enableLedger: true,
        initialBalance: 10000,
        handleSignals: false
      });

      try {
        for (let i = 0; i < workerCount; i++) {
          await sea.addLocalWorker({ latencyMs: 2 + i, useP2P: Boolean(flags.p2p) });
        }

        let result;
        if (isDag) {
          let dagSpec;
          if (typeof flags['dag-json'] === 'string') {
            dagSpec = JSON.parse(flags['dag-json']);
          } else {
            const dagSource = typeof flags.dag === 'string' ? flags.dag : targetArg;
            if (!dagSource) throw new Error('Provide a DAG JSON file path or --dag-json');
            dagSpec = parseJsonOrFile(dagSource);
          }
          if (dagSpec && Array.isArray(dagSpec.stages)) {
            for (const st of dagSpec.stages) {
              if (st && typeof st.wasmPath === 'string' && !st.wasmBinary) {
                st.wasmBinary = fs.readFileSync(path.resolve(st.wasmPath));
              } else if (st && typeof st.wasmBase64 === 'string' && !st.wasmBinary) {
                st.wasmBinary = Buffer.from(st.wasmBase64, 'base64');
              }
            }
          }
          result = await sea.submitDAG(dagSpec, {
            ...(timeoutMs ? { shardTimeoutMs: timeoutMs } : {})
          });
        } else if (wasmPathFlag || flags['wasm-base64']) {
          const wasmBinary = wasmPathFlag
            ? fs.readFileSync(path.resolve(wasmPathFlag))
            : Buffer.from(String(flags['wasm-base64']), 'base64');
          const mode = isWasi ? 'wasi-preview1' : 'raw';
          if (mode === 'wasi-preview1' && !isWasiAvailable()) {
            throw new Error('WASI Preview 1 requested, but node:wasi is unavailable in this Node.js runtime');
          }
          const wasmArgs = flags.args !== undefined ? parseJsonOrFile(flags.args, []) : [];
          let stdinVal = flags.stdin;
          if (typeof stdinVal === 'string') {
            const maybeFile = path.resolve(stdinVal);
            if (fs.existsSync(maybeFile) && fs.statSync(maybeFile).isFile()) {
              stdinVal = fs.readFileSync(maybeFile, 'utf8');
            } else {
              try { stdinVal = JSON.parse(stdinVal); } catch {}
            }
          }
          const exportName = typeof flags.export === 'string' ? flags.export : undefined;
          const engine = new WasmEngine({
            mode,
            maxExecutionMs: timeoutMs || 5000
          });
          try {
            if (verifyMode === 'quorum') {
              const readyPeers = sea.router.selectOptimalNodes('wasm-quorum', quorumSize);
              if (readyPeers.length < quorumSize && quorumFallback === 'fail') {
                result = {
                  status: 'REJECTED',
                  reason: 'INSUFFICIENT_QUORUM_PEERS',
                  error: `Quorum (${quorumSize}) requires ${quorumSize} ready peers, found ${readyPeers.length}`,
                  verifyMode: 'quorum'
                };
              } else {
                const count = Math.min(quorumSize, readyPeers.length);
                const execs = await Promise.all(readyPeers.slice(0, count).map(async (peer, idx) => {
                  const out = await engine.executeIsolatedWasmAsync({
                    shardId: `cli-wasm-${crypto.randomUUID()}#r${idx}`,
                    wasmBinary,
                    mode,
                    exportName,
                    args: Array.isArray(wasmArgs) ? wasmArgs : [wasmArgs],
                    stdin: stdinVal,
                    timeoutMs
                  });
                  return {
                    peerId: peer.nodeId,
                    output: out.output,
                    executionTimeMs: out.executionTimeMs,
                    stdout: out.stdout,
                    stderr: out.stderr,
                    exitCode: out.exitCode
                  };
                }));
                const consensus = sea.router.evaluateConsensus(execs, { requireRegisteredPeers: false });
                result = {
                  status: 'COMPLETED',
                  runtime: mode,
                  verifyMode: 'quorum',
                  quorumSize: count,
                  output: consensus.consensusOutput,
                  consensus: {
                    agreementRatio: consensus.agreementRatio,
                    consensusPeers: consensus.consensusPeers,
                    dissentingPeers: consensus.dissentingPeers
                  },
                  stdout: execs[0]?.stdout,
                  stderr: execs[0]?.stderr,
                  exitCode: execs[0]?.exitCode
                };
              }
            } else {
              const out = await engine.executeIsolatedWasmAsync({
                shardId: `cli-wasm-${crypto.randomUUID()}`,
                wasmBinary,
                mode,
                exportName,
                args: Array.isArray(wasmArgs) ? wasmArgs : [wasmArgs],
                stdin: stdinVal,
                timeoutMs
              });
              result = {
                status: 'COMPLETED',
                runtime: mode,
                verifyMode: 'poc',
                ...out
              };
            }
          } finally {
            await engine.terminateAllWorkers().catch(() => {});
          }
        } else {
          let taskCode = typeof flags.code === 'string' ? flags.code : '';
          if (!taskCode && typeof targetArg === 'string') {
            const candidate = path.resolve(targetArg);
            if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
              taskCode = fs.readFileSync(candidate, 'utf8');
            } else {
              taskCode = targetArg;
            }
          }
          if (!taskCode.trim()) {
            throw new Error('Provide --code "<js>", a .js/.wasm/.dag.json file path, or --dag <file>');
          }
          let inputData = [null];
          const rawData = flags.data !== undefined ? flags.data : flags.input;
          if (rawData !== undefined && rawData !== true) {
            const parsed = parseJsonOrFile(rawData, [null]);
            inputData = Array.isArray(parsed) ? parsed : [parsed];
          }
          result = await sea.submitWorkload(taskCode, inputData, {
            verifyMode,
            quorumSize,
            quorumFallback,
            ...(chunkSize ? { chunkSize } : {}),
            ...(timeoutMs ? { shardTimeoutMs: timeoutMs } : {})
          });
        }

        if (flags.json) {
          console.log(JSON.stringify(result, null, 2));
        } else if (result && result.status === 'COMPLETED') {
          console.log(`Status: ${result.status} | Output: ${JSON.stringify(result.output)}`);
          if (result.durationMs !== undefined) {
            console.log(`Duration: ${result.durationMs}ms | Cost: ${result.totalCost || 0}`);
          }
        } else {
          console.error(`Run failed (${result?.status || 'ERROR'}): ${result?.error || result?.reason || 'Unknown error'}`);
        }

        if (!result || result.status !== 'COMPLETED') {
          process.exitCode = 1;
        }
      } finally {
        await sea.close();
      }
      break;
    }

    case 'peers': {
      const { ComputeSea, LanDiscovery, getPrivacyPreset } = require('../src/index');
      const { OpenSideDaemon } = require('../src/daemon');
      const { loadConfig, resolveStatePaths } = require('../src/config');
      const cfg = loadConfig({ dataDir: flags['data-dir'], privacyPreset: flags.preset });
      const activePreset = getPrivacyPreset(flags.preset || cfg.privacyPreset).id;
      const statePaths = resolveStatePaths({ dataDir: flags['data-dir'] });

      let daemonStatus = null;
      try {
        daemonStatus = await OpenSideDaemon.queryStatus({
          pidFile: statePaths.pidFile,
          ctlSocketPath: statePaths.ctlSocketPath
        });
      } catch {
        daemonStatus = { running: false };
      }

      let uiState = null;
      const uiUrlArg = typeof flags['ui-url'] === 'string'
        ? flags['ui-url']
        : (flags['ui-port'] !== undefined ? `http://127.0.0.1:${Number(flags['ui-port'])}/api/state` : null);
      if (uiUrlArg) {
        const targetUrl = uiUrlArg.endsWith('/api/state') ? uiUrlArg : `${uiUrlArg.replace(/\/+$/, '')}/api/state`;
        const headers = {};
        if (typeof flags.token === 'string') {
          headers.Authorization = `Bearer ${flags.token}`;
        }
        uiState = await httpGetJson(targetUrl, headers);
      }

      const discoveredPeers = [];
      let discoveryBlocked = false;
      let discoveryError = null;
      if (flags.discover || flags.lan) {
        if (activePreset !== 'balanced') {
          discoveryBlocked = true;
        } else {
          const timeoutMs = flags.timeout !== undefined ? Math.max(50, Math.min(10000, Number(flags.timeout))) : 350;
          const lan = new LanDiscovery({
            privacyMode: activePreset,
            multicastAddress: typeof flags.multicast === 'string' ? flags.multicast : '239.255.79.83',
            port: flags['multicast-port'] !== undefined ? Number(flags['multicast-port']) : 41234
          });
          lan.on('warn', () => {});
          try {
            await lan.start({ autoAnnounce: false, periodic: false });
            await new Promise((r) => setTimeout(r, timeoutMs));
            for (const p of lan.getDiscoveredPeers()) {
              discoveredPeers.push(p);
            }
          } catch (err) {
            discoveryError = err && err.message ? err.message : String(err);
          } finally {
            await lan.stop().catch(() => {});
          }
        }
      }

      const sea = new ComputeSea({
        enableP2P: false,
        handleSignals: false,
        privacyPreset: activePreset
      });
      const localNodeId = uiState?.nodeId || sea.nodeId;
      await sea.close();

      let peers = uiState && Array.isArray(uiState.peers) ? uiState.peers : [];
      if (flags['ready-only']) {
        peers = peers.filter((p) => p && p.standbyReady);
      }

      const out = {
        ok: true,
        nodeId: localNodeId,
        privacyPreset: activePreset,
        daemonRunning: Boolean(daemonStatus && daemonStatus.running),
        daemon: daemonStatus,
        peers,
        discoveredPeers,
        discoveryBlocked,
        ...(discoveryError ? { discoveryError } : {}),
        trustedMeshes: cfg.trustedMeshes || []
      };

      if (flags.json) {
        console.log(JSON.stringify(out, null, 2));
      } else {
        console.log(`\nOpen-Side Peers (${activePreset} shield) — Local: ${localNodeId}`);
        console.log(`  Daemon: ${out.daemonRunning ? `RUNNING (PID ${daemonStatus.pid})` : 'STOPPED'}`);
        console.log(`  Active Peers: ${peers.length}`);
        for (const p of peers) {
          console.log(`    - ${p.nodeId} | tier=${p.tier} | ready=${p.standbyReady ? 'yes' : 'no'} | lat=${p.latencyMs ?? '--'}ms`);
        }
        if (flags.discover || flags.lan) {
          if (discoveryBlocked) {
            console.log(`  LAN Discovery: BLOCKED by '${activePreset}' Privacy Shield (balanced mode only)`);
          } else {
            console.log(`  LAN Discovered: ${discoveredPeers.length}`);
            for (const d of discoveredPeers) {
              console.log(`    - ${d.nodeId} (${d.host}:${d.port})`);
            }
          }
        }
        console.log('');
      }
      break;
    }

    case 'ledger': {
      const { ProofOfComputeLedger } = require('../src/ledger');
      const { resolveStatePaths } = require('../src/config');
      const action = (flags._[0] || 'status').toLowerCase();
      const statePaths = resolveStatePaths({ dataDir: flags['data-dir'] });
      const explicitFile = flags.file || flags.ledger;
      const targetPath = typeof explicitFile === 'string' && explicitFile.trim()
        ? path.resolve(explicitFile.trim())
        : statePaths.ledgerFile;

      const loadSnapshotAndLedger = (strictMode) => {
        if (!fs.existsSync(targetPath)) {
          throw new Error(`Ledger file not found: ${targetPath}`);
        }
        const raw = fs.readFileSync(targetPath, 'utf8');
        const snapshot = JSON.parse(raw);
        const ledger = ProofOfComputeLedger.fromState(snapshot, {
          strict: strictMode,
          throwOnInvalidAudit: strictMode,
          requireStateSignature: Boolean(flags['require-signature'])
        });
        const audit = ledger.verifyAuditLog();
        return { snapshot, ledger, audit };
      };

      if (action === 'status') {
        if (!fs.existsSync(targetPath)) {
          if (explicitFile) {
            throw new Error(`Ledger file not found: ${targetPath}`);
          }
          const emptyOut = {
            ok: true,
            exists: false,
            filePath: targetPath,
            totalBalance: 0,
            totalReserved: 0,
            auditLength: 0,
            accounts: []
          };
          if (flags.json) console.log(JSON.stringify(emptyOut, null, 2));
          else console.log(`Ledger Status: NOT INITIALIZED (${targetPath})`);
          break;
        }
        const { snapshot, ledger, audit } = loadSnapshotAndLedger(false);
        const accounts = [];
        for (const id of ledger.accounts.keys()) {
          accounts.push(ledger.getAccount(id));
        }
        const out = {
          ok: true,
          exists: true,
          filePath: targetPath,
          totalBalance: ledger.getTotalBalance(),
          totalReserved: ledger.getTotalReserved(),
          auditLength: ledger.auditLog.length,
          auditValid: Boolean(audit && audit.valid),
          ...(audit && !audit.valid ? { auditError: audit.error } : {}),
          signed: Boolean(snapshot.stateSignature),
          accountCount: accounts.length,
          accounts: typeof flags.node === 'string' ? [ledger.getAccount(flags.node)].filter(Boolean) : accounts
        };
        if (flags.json) {
          console.log(JSON.stringify(out, null, 2));
        } else {
          console.log(`\nLedger Status (${targetPath})`);
          console.log(`  Total Balance: ${out.totalBalance} | Reserved: ${out.totalReserved} | Accounts: ${out.accountCount}`);
          console.log(`  Audit Entries: ${out.auditLength} | Audit Valid: ${out.auditValid ? 'YES' : 'NO'} | Signed: ${out.signed ? 'YES' : 'NO'}\n`);
        }
      } else if (action === 'verify') {
        let verified;
        try {
          verified = loadSnapshotAndLedger(true);
        } catch (err) {
          const failOut = {
            ok: false,
            valid: false,
            filePath: targetPath,
            error: err && err.message ? err.message : String(err)
          };
          if (flags.json) console.log(JSON.stringify(failOut, null, 2));
          else console.error(`Ledger Verification FAILED: ${failOut.error}`);
          process.exit(1);
        }
        const { snapshot, ledger, audit } = verified;
        if (!audit || audit.valid !== true) {
          const failOut = {
            ok: false,
            valid: false,
            filePath: targetPath,
            error: (audit && audit.error) || 'Audit log verification failed'
          };
          if (flags.json) console.log(JSON.stringify(failOut, null, 2));
          else console.error(`Ledger Verification FAILED: ${failOut.error}`);
          process.exit(1);
        }
        const okOut = {
          ok: true,
          valid: true,
          filePath: targetPath,
          totalBalance: ledger.getTotalBalance(),
          auditLength: ledger.auditLog.length,
          signed: Boolean(snapshot.stateSignature)
        };
        if (flags.json) console.log(JSON.stringify(okOut, null, 2));
        else console.log(`Ledger Verified OK: ${okOut.auditLength} audit entries, totalBalance=${okOut.totalBalance}`);
      } else if (action === 'export') {
        const { ledger } = loadSnapshotAndLedger(true);
        const exported = ledger.exportState();
        const serialized = JSON.stringify(exported, null, 2) + '\n';
        if (typeof flags.out === 'string' && flags.out.trim()) {
          const outPath = path.resolve(flags.out.trim());
          writeFileAtomic(outPath, serialized);
          if (flags.json) {
            console.log(JSON.stringify({ ok: true, filePath: targetPath, outPath, auditLength: exported.auditLog.length }, null, 2));
          } else {
            console.log(`Exported verified ledger (${exported.auditLog.length} entries) to ${outPath}`);
          }
        } else {
          console.log(serialized.trimEnd());
        }
      } else if (action === 'transfer') {
        const fromId = flags.from || flags._[1];
        const toId = flags.to || flags._[2];
        const rawAmt = flags.amount !== undefined ? flags.amount : flags._[3];
        const amount = Number(rawAmt);
        if (!fromId || !toId || !Number.isFinite(amount) || amount <= 0) {
          throw new Error('Usage: open-side ledger transfer <fromId> <toId> <amount> [--file <ledger.json>]');
        }
        const { ledger } = loadSnapshotAndLedger(true);
        const meta = {};
        if (flags.type) meta.type = String(flags.type);
        if (flags['idempotency-key']) meta.idempotencyKey = String(flags['idempotency-key']);
        if (flags.nonce !== undefined) {
          meta.nonce = /^\d+$/.test(String(flags.nonce)) ? Number(flags.nonce) : String(flags.nonce);
        }
        if (flags.receipt) {
          meta.receipt = parseJsonOrFile(flags.receipt);
          meta.verifyReceipt = Boolean(flags['verify-receipt'] !== false);
        }
        const entry = ledger.transfer(String(fromId), String(toId), amount, meta);
        const postAudit = ledger.verifyAuditLog();
        if (!postAudit || postAudit.valid !== true) {
          throw new Error(`Post-transfer audit verification failed: ${postAudit?.error || 'INVALID'}`);
        }
        const updatedSnapshot = ledger.exportState();
        writeFileAtomic(targetPath, JSON.stringify(updatedSnapshot, null, 2) + '\n');
        const out = {
          ok: true,
          filePath: targetPath,
          transfer: entry,
          fromBalance: ledger.getBalance(String(fromId)),
          toBalance: ledger.getBalance(String(toId)),
          totalBalance: ledger.getTotalBalance(),
          auditLength: ledger.auditLog.length,
          auditValid: true
        };
        if (flags.json) {
          console.log(JSON.stringify(out, null, 2));
        } else {
          console.log(`Transferred ${amount} credits: ${fromId} -> ${toId} (balances: ${out.fromBalance} / ${out.toBalance})`);
        }
      } else {
        console.error(`Unknown ledger action: "${action}". Valid actions: status, verify, export, transfer.`);
        process.exit(1);
      }
      break;
    }

    case 'bench': {
      if (flags.soak) {
        if (!global.gc) {
          execFileSync(process.execPath, ['--expose-gc', __filename, ...args], { stdio: 'inherit', windowsHide: true });
          break;
        }
        const { runSoak } = require('../src/soak');
        const requested = flags.iterations ?? flags.n;
        const report = await runSoak({ iterations: requested === undefined ? undefined : Number(requested) });
        if (flags.json) console.log(JSON.stringify(report, null, 2));
        else {
          console.log(`Soak passed after ${report.iterations} iterations in ${report.elapsedMs} ms`);
          console.log(`Mesh churns ${report.meshChurns}, NAT rebindings ${report.natRebindings}, relay disconnects ${report.relayDisconnects}, quorum rounds ${report.quorumRounds}`);
          console.log(`Settlements ${report.settlements}, conserved microcredits ${report.totalMicrocredits}, retained growth ${report.memoryGrowthBytes} bytes, RSS growth ${report.rssGrowthBytes} bytes`);
        }
        break;
      }
      const { WasmEngine, createMinimalAddWasm, isWasiAvailable } = require('../src/wasm');
      const { StandbySandbox } = require('../src/sandbox');
      const { MeshCryptoEngine } = require('../src/crypto');

      const rawIter = flags.iterations !== undefined ? Number(flags.iterations) : (flags.n !== undefined ? Number(flags.n) : 20);
      const iterations = Number.isInteger(rawIter) ? Math.max(1, Math.min(1000, rawIter)) : 20;

      const summarize = (times, totalMs) => {
        const sum = times.reduce((a, b) => a + b, 0);
        return {
          avgMs: Number((sum / times.length).toFixed(4)),
          minMs: Number(Math.min(...times).toFixed(4)),
          maxMs: Number(Math.max(...times).toFixed(4)),
          totalMs: Number(totalMs.toFixed(4)),
          opsPerSec: totalMs > 0 ? Number(((times.length / totalMs) * 1000).toFixed(2)) : null
        };
      };

      const wasmEngine = new WasmEngine({ useWorkerPool: false });
      const addWasm = createMinimalAddWasm();
      const wasmTimes = [];
      const wasmStart = performance.now();
      for (let i = 0; i < iterations; i++) {
        const t0 = performance.now();
        const res = wasmEngine.execute(addWasm, 'add', [i, i + 1]);
        if (res.output !== i + i + 1) throw new Error('WASM benchmark verification mismatch');
        wasmTimes.push(performance.now() - t0);
      }
      const wasmTotalMs = performance.now() - wasmStart;

      const sandbox = new StandbySandbox();
      const jsTimes = [];
      const jsStart = performance.now();
      for (let i = 0; i < iterations; i++) {
        const t0 = performance.now();
        const res = sandbox.executeIsolatedShard({
          shardId: `cli-bench-${i}`,
          taskCode: 'return data.map(x => x * 2);',
          inputData: [i, i + 1]
        });
        if (!Array.isArray(res.output) || res.output[0] !== i * 2) {
          throw new Error('Sandbox benchmark verification mismatch');
        }
        jsTimes.push(performance.now() - t0);
      }
      const jsTotalMs = performance.now() - jsStart;

      const alice = new MeshCryptoEngine();
      const bob = new MeshCryptoEngine();
      const aliceKey = alice.deriveSessionKey(bob.publicKey, { epoch: 1 });
      const bobKey = bob.deriveSessionKey(alice.publicKey, { epoch: 1 });
      const cryptoTimes = [];
      const cryptoStart = performance.now();
      for (let i = 0; i < iterations; i++) {
        const t0 = performance.now();
        const pkt = alice.encryptShard({ shardId: `c-${i}`, data: [i, i + 1] }, aliceKey, { epoch: 1 });
        const dec = bob.decryptShard(pkt, bobKey);
        const sig = bob.signProofOfCompute(dec.shardId, dec.data, bobKey);
        if (!alice.verifyProofOfCompute(dec.shardId, dec.data, sig, aliceKey)) {
          throw new Error('Crypto benchmark verification mismatch');
        }
        cryptoTimes.push(performance.now() - t0);
      }
      const cryptoTotalMs = performance.now() - cryptoStart;

      const report = {
        ok: true,
        iterations,
        nodeVersion: process.version,
        wasiAvailable: isWasiAvailable(),
        wasm: summarize(wasmTimes, wasmTotalMs),
        sandbox: summarize(jsTimes, jsTotalMs),
        crypto: summarize(cryptoTimes, cryptoTotalMs)
      };

      if (flags.json) {
        console.log(JSON.stringify(report, null, 2));
      } else {
        console.log(`\nOpen-Side Benchmark (${iterations} iterations, Node ${process.version})`);
        console.log(`  WASM (raw):    ${report.wasm.opsPerSec} ops/s (avg ${report.wasm.avgMs}ms)`);
        console.log(`  JS Sandbox:    ${report.sandbox.opsPerSec} ops/s (avg ${report.sandbox.avgMs}ms)`);
        console.log(`  Crypto + PoC:  ${report.crypto.opsPerSec} ops/s (avg ${report.crypto.avgMs}ms)`);
        console.log(`  WASI Preview1: ${report.wasiAvailable ? 'AVAILABLE' : 'UNAVAILABLE'}\n`);
      }
      break;
    }

    case 'relay': {
      const { BlindedRelayServer } = require('../src/transport/relay');
      const host = typeof flags.host === 'string' ? flags.host : '127.0.0.1';
      const port = flags.port !== undefined || flags.p !== undefined ? Number(flags.port !== undefined ? flags.port : flags.p) : 0;
      const ipcPath = typeof flags.ipc === 'string' ? flags.ipc : undefined;
      const relayOpts = {
        host,
        port,
        ...(ipcPath ? { ipcPath } : {}),
        ...(flags['max-streams'] !== undefined ? { defaultMaxConcurrentStreams: Number(flags['max-streams']) } : {}),
        ...(flags['max-bytes-per-min'] !== undefined ? { defaultMaxBytesPerMin: Number(flags['max-bytes-per-min']) } : {}),
        ...(flags.ttl !== undefined ? { defaultTtlMs: parseTtlMs(flags.ttl) } : {}),
        ...(flags['cost-per-byte'] !== undefined ? { costPerByte: Number(flags['cost-per-byte']) } : {})
      };

      const relay = new BlindedRelayServer(relayOpts);
      const bound = await relay.listen();
      const info = {
        ok: true,
        relayId: relay.relayId,
        relayPublicKey: relay.identityPublicKeyHex,
        address: bound.address,
        port: bound.port,
        ...(bound.ipcPath ? { ipcPath: bound.ipcPath } : {})
      };

      if (flags.json) {
        console.log(JSON.stringify(info));
      } else {
        const ep = bound.ipcPath ? bound.ipcPath : `${bound.address}:${bound.port}`;
        console.log(`\nOpen-Side BlindedRelayServer Active`);
        console.log(`  Endpoint:  ${ep}`);
        console.log(`  Relay ID:  ${relay.relayId}`);
        console.log(`  PubKey:    ${relay.identityPublicKeyHex.slice(0, 32)}...`);
        console.log('Press Ctrl+C to stop relay.\n');
      }

      const shutdown = async () => {
        await relay.close().catch(() => {});
        process.exit(0);
      };
      process.once('SIGINT', shutdown);
      process.once('SIGTERM', shutdown);

      if (flags.duration !== undefined) {
        const dur = parseTtlMs(flags.duration);
        setTimeout(() => { shutdown(); }, dur);
      }
      break;
    }

    case 'mcp': {
      const { ComputeSea, OpenSideMcpServer } = require('../src/index');
      const { loadConfig } = require('../src/config');
      const cfg = loadConfig({ dataDir: flags['data-dir'], privacyPreset: flags.preset });
      const useHttp = Boolean(flags.http || flags.transport === 'http' || flags.port !== undefined || flags.p !== undefined);

      const sea = new ComputeSea({
        privacyPreset: flags.preset || cfg.privacyPreset,
        guardrails: cfg.guardrails,
        enableP2P: Boolean(flags.p2p),
        enableLedger: true,
        initialBalance: 10000,
        handleSignals: false
      });
      await sea.addLocalWorker({ latencyMs: 2, checkHostTelemetry: true, useP2P: Boolean(flags.p2p) });

      const mcpServer = new OpenSideMcpServer({ sea });

      if (!useHttp) {
        mcpServer.startStdio();
        const shutdownStdio = async () => {
          await mcpServer.close().catch(() => {});
          await sea.close().catch(() => {});
          process.exit(0);
        };
        mcpServer.once('stdioEnd', shutdownStdio);
        process.once('SIGINT', shutdownStdio);
        process.once('SIGTERM', shutdownStdio);
        break;
      }

      const host = typeof flags.host === 'string' ? flags.host : '127.0.0.1';
      if (!isLoopbackHost(host)) {
        await mcpServer.close().catch(() => {});
        await sea.close().catch(() => {});
        throw new RangeError(`MCP HTTP server must bind to a loopback host (got ${host})`);
      }
      const port = flags.port !== undefined || flags.p !== undefined ? Number(flags.port !== undefined ? flags.port : flags.p) : 0;
      const apiKey = flags.apiKey || process.env.OPENSIDE_API_KEY || null;

      const srv = http.createServer((req, res) => {
        const hostHdr = String((req.headers && req.headers.host) || '');
        if (hostHdr) {
          const isBracketedV6 = /^\[::1\](?::\d{1,5})?$/.test(hostHdr);
          const hostname = hostHdr.split(':')[0];
          if (!isBracketedV6 && !isLoopbackHost(hostname)) {
            res.writeHead(403, { 'Content-Type': 'application/json' });
            return res.end(JSON.stringify({ error: 'Forbidden Host header' }));
          }
        }
        if (apiKey) {
          const auth = String((req.headers && req.headers.authorization) || '');
          const token = auth.replace(/^bearer\s+/i, '').trim();
          const a = crypto.createHash('sha256').update(token).digest();
          const b = crypto.createHash('sha256').update(String(apiKey)).digest();
          if (!token || !crypto.timingSafeEqual(a, b)) {
            res.writeHead(401, { 'Content-Type': 'application/json' });
            return res.end(JSON.stringify({ error: 'Unauthorized' }));
          }
        }
        const pathname = String(req.url || '/').split('?')[0];
        if (req.method === 'GET' && pathname === '/health') {
          const body = Buffer.from(JSON.stringify({ ok: true, mcp: true, tools: mcpServer.listTools().length }), 'utf8');
          res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': body.length });
          return res.end(body);
        }
        if (pathname === '/mcp') {
          return mcpServer.handleHttpRequest(req, res).catch((err) => {
            if (!res.headersSent && !res.writableEnded) {
              res.writeHead(500, { 'Content-Type': 'application/json' });
              res.end(JSON.stringify({ error: err?.message || 'Internal server error' }));
            }
          });
        }
        res.writeHead(404, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Not Found' }));
      });

      const bound = await new Promise((resolve, reject) => {
        srv.once('error', reject);
        srv.listen(port, host, () => {
          srv.removeListener('error', reject);
          const addr = srv.address();
          resolve({ host: addr.address, port: addr.port });
        });
      });

      const mcpUrl = `http://${bound.host === '::1' ? '[::1]' : bound.host}:${bound.port}/mcp`;
      if (flags.json) {
        console.log(JSON.stringify({
          ok: true,
          transport: 'http',
          host: bound.host,
          port: bound.port,
          url: mcpUrl,
          tools: mcpServer.listTools().map((t) => t.name)
        }));
      } else {
        console.log(`Open-Side MCP HTTP Server listening on ${mcpUrl}`);
      }

      const shutdownHttp = async () => {
        if (typeof srv.closeAllConnections === 'function') srv.closeAllConnections();
        await new Promise((r) => srv.close(() => r()));
        await mcpServer.close().catch(() => {});
        await sea.close().catch(() => {});
        process.exit(0);
      };
      process.once('SIGINT', shutdownHttp);
      process.once('SIGTERM', shutdownHttp);
      break;
    }

    case 'service': {
      const { resolveStatePaths } = require('../src/config');
      const action = (flags._[0] || 'status').toLowerCase();
      const target = resolveServiceTarget(flags.target || flags.platform || flags.manager);
      const statePaths = resolveStatePaths({ dataDir: flags['data-dir'] });
      const def = buildServiceDefinition(target, {
        serviceName: flags.name || 'open-side',
        preset: flags.preset || 'balanced',
        workers: flags.workers || flags.w,
        gateway: Boolean(flags.gateway),
        dataDir: flags['data-dir'],
        serviceDir: flags['service-dir'],
        statePaths
      });
      const dryRun = Boolean(flags['dry-run']);
      const shouldActivate = !dryRun && !flags['no-activate'] && !flags['service-dir'] && process.platform === def.nativePlatform;

      if (action === 'render') {
        if (typeof flags.out === 'string' && flags.out.trim()) {
          writeFileAtomic(path.resolve(flags.out.trim()), def.content);
        }
        if (flags.json) {
          console.log(JSON.stringify({
            ok: true,
            action: 'render',
            target: def.target,
            serviceName: def.serviceName,
            filePath: def.filePath,
            content: def.content
          }, null, 2));
        } else {
          console.log(def.content);
        }
      } else if (action === 'install') {
        let activated = false;
        let warning = null;
        if (!dryRun) {
          writeFileAtomic(def.filePath, def.content);
          if (shouldActivate) {
            try {
              if (def.target === 'systemd') {
                execFileSync('systemctl', ['--user', 'daemon-reload'], { stdio: 'pipe' });
                execFileSync('systemctl', ['--user', 'enable', def.serviceName], { stdio: 'pipe' });
                activated = true;
              } else if (def.target === 'launchd') {
                execFileSync('launchctl', ['load', '-w', def.filePath], { stdio: 'pipe' });
                activated = true;
              } else if (def.target === 'windows') {
                execFileSync('schtasks', ['/Create', '/TN', def.serviceName, '/XML', def.filePath, '/F'], { stdio: 'pipe' });
                activated = true;
              }
            } catch (err) {
              warning = err && err.message ? err.message : String(err);
            }
          }
        }
        const out = {
          ok: true,
          action: 'install',
          dryRun,
          target: def.target,
          serviceName: def.serviceName,
          filePath: def.filePath,
          written: !dryRun,
          activated,
          ...(warning ? { warning } : {})
        };
        if (flags.json) console.log(JSON.stringify(out, null, 2));
        else console.log(`${dryRun ? '[DRY-RUN] ' : ''}Service ${def.serviceName} (${def.target}) -> ${def.filePath} [activated=${activated}]`);
      } else if (action === 'uninstall') {
        let deactivated = false;
        let removed = false;
        let warning = null;
        if (!dryRun) {
          if (shouldActivate) {
            try {
              if (def.target === 'systemd') {
                execFileSync('systemctl', ['--user', 'disable', '--now', def.serviceName], { stdio: 'pipe' });
                deactivated = true;
              } else if (def.target === 'launchd') {
                execFileSync('launchctl', ['unload', '-w', def.filePath], { stdio: 'pipe' });
                deactivated = true;
              } else if (def.target === 'windows') {
                execFileSync('schtasks', ['/Delete', '/TN', def.serviceName, '/F'], { stdio: 'pipe' });
                deactivated = true;
              }
            } catch (err) {
              warning = err && err.message ? err.message : String(err);
            }
          }
          if (fs.existsSync(def.filePath)) {
            fs.unlinkSync(def.filePath);
            removed = true;
          }
        }
        const out = {
          ok: true,
          action: 'uninstall',
          dryRun,
          target: def.target,
          serviceName: def.serviceName,
          filePath: def.filePath,
          removed,
          deactivated,
          ...(warning ? { warning } : {})
        };
        if (flags.json) console.log(JSON.stringify(out, null, 2));
        else console.log(`${dryRun ? '[DRY-RUN] ' : ''}Service ${def.serviceName} (${def.target}) uninstalled [removed=${removed}, deactivated=${deactivated}]`);
      } else if (action === 'status') {
        const installed = fs.existsSync(def.filePath);
        let active = false;
        let managerDetail = null;
        if (shouldActivate) {
          try {
            if (def.target === 'systemd') {
              const res = execFileSync('systemctl', ['--user', 'is-active', def.serviceName], { encoding: 'utf8', stdio: 'pipe' }).trim();
              active = res === 'active';
              managerDetail = res;
            } else if (def.target === 'launchd') {
              const res = execFileSync('launchctl', ['list'], { encoding: 'utf8', stdio: 'pipe' });
              active = res.includes(def.serviceName);
              managerDetail = active ? 'loaded' : 'not-loaded';
            } else if (def.target === 'windows') {
              const res = execFileSync('schtasks', ['/Query', '/TN', def.serviceName], { encoding: 'utf8', stdio: 'pipe' });
              active = Boolean(res);
              managerDetail = 'registered';
            }
          } catch {
            active = false;
          }
        }
        const out = {
          ok: true,
          action: 'status',
          target: def.target,
          serviceName: def.serviceName,
          filePath: def.filePath,
          installed,
          active,
          ...(managerDetail ? { managerDetail } : {})
        };
        if (flags.json) console.log(JSON.stringify(out, null, 2));
        else console.log(`Service ${def.serviceName} (${def.target}): installed=${installed}, active=${active} (${def.filePath})`);
      } else {
        console.error(`Unknown service action: "${action}". Valid actions: render, install, uninstall, status.`);
        process.exit(1);
      }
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
