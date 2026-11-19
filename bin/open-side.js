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
const { execFileSync } = require('node:child_process');

const pkgPath = path.resolve(__dirname, '..', 'package.json');
const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));

const args = process.argv.slice(2);
const command = args[0] || 'help';

function printHelp() {
  console.log(`
🌐 Open-Side Protocol CLI — v${pkg.version}
Single Compute Sea universal decentralized compute backbone.

Usage:
  open-side <command> [options]

Commands:
  start               Start a local Single Compute Sea node or simulation
  daemon <action>     Manage headless cluster daemon (start, stop, status)
  gateway             Start the OpenAI/Anthropic compatible AI HTTP Gateway
  test                Run the internal protocol verification test suite
  info                Inspect local hardware telemetry, node ID, and capabilities
  version, --version  Print Open-Side protocol version
  help, --help        Display this help message

Options:
  --port, -p <number> Specify port number (e.g. gateway: 8080)
  --sim               Run full end-to-end Single Compute Sea protocol simulation
  --json              Output info and telemetry in JSON format
  --workers, -w <num> Number of worker processes for daemon cluster
  --apiKey <string>   Set Bearer authorization key for gateway

Examples:
  npx open-side info
  npx open-side start --sim
  npx open-side gateway --port 8080
  npx open-side daemon start --workers 4
  npx open-side test
`);
}

function parseFlags(rawArgs) {
  const flags = { _: [] };
  for (let i = 0; i < rawArgs.length; i++) {
    const arg = rawArgs[i];
    if (arg.startsWith('--')) {
      const parts = arg.slice(2).split('=');
      const key = parts[0];
      const val = parts.length > 1 ? parts[1] : (rawArgs[i + 1] && !rawArgs[i + 1].startsWith('-') ? rawArgs[++i] : true);
      flags[key] = val;
    } else if (arg.startsWith('-')) {
      const key = arg.slice(1);
      const val = rawArgs[i + 1] && !rawArgs[i + 1].startsWith('-') ? rawArgs[++i] : true;
      flags[key] = val;
    } else {
      flags._.push(arg);
    }
  }
  return flags;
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
      const { StandbySandbox } = require('../src/sandbox');
      const { MeshCryptoEngine } = require('../src/crypto');

      const sandbox = new StandbySandbox();
      const crypto = new MeshCryptoEngine();
      const standbyInfo = sandbox.isDeviceInStandby();
      const caps = ComputeSea.getCapabilities();

      const totalMem = os.totalmem();
      const freeMem = os.freemem();
      const freeRatio = totalMem > 0 ? freeMem / totalMem : 0;
      const cpuLoad = standbyInfo.metrics ? standbyInfo.metrics.normalizedLoad : 0;
      const inStandby = Boolean(standbyInfo.standbyReady);

      const infoData = {
        name: pkg.name,
        version: pkg.version,
        nodeVersion: process.version,
        platform: `${process.platform} (${process.arch})`,
        localNodeId: crypto.nodeId,
        publicKeyPrefix: crypto.publicKey.slice(0, 24) + '...',
        hardwareTelemetry: {
          cpuCores: os.cpus().length,
          cpuModel: os.cpus()[0] ? os.cpus()[0].model : 'Unknown',
          cpuLoadEstimate: `${(cpuLoad * 100).toFixed(1)}%`,
          freeMemoryMb: Math.round(freeMem / (1024 * 1024)),
          totalMemoryMb: Math.round(totalMem / (1024 * 1024)),
          freeMemoryRatio: `${(freeRatio * 100).toFixed(1)}%`,
          inStandby
        },
        protocolCapabilities: caps
      };

      if (flags.json) {
        console.log(JSON.stringify(infoData, null, 2));
      } else {
        console.log(`\n🌐 Open-Side Protocol v${pkg.version}`);
        console.log(`Node.js: ${process.version} | Platform: ${process.platform} (${process.arch})`);
        console.log(`Local Node ID: ${crypto.nodeId}`);
        console.log(`CPU Cores: ${os.cpus().length} (${os.cpus()[0] ? os.cpus()[0].model : 'Unknown'})`);
        console.log(`CPU Load: ${(cpuLoad * 100).toFixed(1)}% | Free RAM: ${(freeRatio * 100).toFixed(1)}% (${Math.round(freeMem / (1024 * 1024))} MB free / ${Math.round(totalMem / (1024 * 1024))} MB total)`);
        console.log(`Device Standby Eligible: ${inStandby ? 'YES (Idle, ready to pool)' : 'NO (Load > 25% or Mem < 10%)'}`);
        console.log(`P2P Network: ${caps.p2p ? 'Enabled' : 'Disabled'} | Ledger: ${caps.ledger ? 'Active' : 'Optional'}`);
        console.log(`WASM Sandbox: ${caps.wasm ? 'Active' : 'Disabled'} | NAT Traversal: ${caps.nat ? 'Active' : 'Disabled'}\n`);
      }
      break;
    }

    case 'start': {
      if (flags.sim) {
        console.log('🚀 Launching Single Compute Sea Protocol Simulation...\n');
        const { runProtocolSimulation, runFullSeaSimulation } = require('../src/index');
        runProtocolSimulation();
        await runFullSeaSimulation();
      } else {
        const { ComputeSea } = require('../src/index');
        const sea = new ComputeSea();
        await sea.start();
        console.log(`🌊 Single Compute Sea node active: ${sea.nodeId}`);
        console.log('Listening for peer connections and dispatch requests. Press Ctrl+C to terminate.');
        process.on('SIGINT', async () => {
          console.log('\nGracefully terminating node...');
          await sea.close();
          process.exit(0);
        });
      }
      break;
    }

    case 'gateway': {
      const { OpenSideGateway } = require('../src/index');
      const port = Number(flags.port || flags.p || 8080);
      const apiKey = flags.apiKey || process.env.OPENSIDE_API_KEY;
      const gateway = new OpenSideGateway({ port, apiKey });
      await gateway.start();
      console.log(`🤖 Open-Side AI Gateway listening on http://127.0.0.1:${port}`);
      console.log(`Endpoints: /v1/chat/completions (OpenAI), /v1/messages (Anthropic), /health`);
      if (apiKey) console.log(`Authentication: Bearer key required.`);
      process.on('SIGINT', async () => {
        console.log('\nShutting down AI Gateway...');
        await gateway.close();
        process.exit(0);
      });
      break;
    }

    case 'daemon': {
      const { OpenSideDaemon } = require('../src/daemon');
      const action = flags._[0] || 'status';
      const workers = flags.workers || flags.w ? Number(flags.workers || flags.w) : undefined;
      const daemon = new OpenSideDaemon({ workers });

      if (action === 'start') {
        console.log('Starting Open-Side headless cluster daemon...');
        await daemon.start();
      } else if (action === 'stop') {
        console.log('Stopping Open-Side headless daemon...');
        await daemon.stop();
        console.log('Daemon stopped.');
      } else if (action === 'status') {
        const status = await daemon.getStatus();
        if (status.running) {
          console.log(`Daemon Status: RUNNING (PID: ${status.pid}, Workers: ${status.workers || 'auto'})`);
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
  console.error('\n❌ Execution error:', err.message || err);
  process.exit(1);
});
