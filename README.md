# Open-Side: Single Compute Sea Protocol

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Node.js](https://img.shields.io/badge/Node.js-%3E%3D18.0.0-green.svg)](https://nodejs.org/)
[![Dependencies: 0 Zero](https://img.shields.io/badge/Dependencies-0%20Zero-brightgreen.svg)](./package.json)
[![TypeScript: Ready](https://img.shields.io/badge/TypeScript-Types%20Included-3178c6.svg)](./types/index.d.ts)
[![Protocol Spec: SCS-002](https://img.shields.io/badge/Spec-SCS--002-purple.svg)](./docs/specs/SCS-002-protocol.md)
[![Security](https://img.shields.io/badge/Crypto-ECDH%20%2B%20HKDF--SHA512%20%2B%20AES--256--GCM-red.svg)](./SECURITY.md)

**Open-Side** implements the **Single Compute Sea (SCS-001 / SCS-002)** standard: a hardware-agnostic, **zero-dependency** decentralized peer-to-peer compute mesh that pools idle standby hardware with a 1-command launch, a local Web Control Center, `openside://` invite links, `.osmesh` descriptors, multi-stage DAG scheduling, 2-of-3 quorum consensus with speculative endgame, blinded `Duplex` relays, dual-ABI WASI Preview 1 execution, an OpenAI/Anthropic/MCP HTTP gateway, and strict fail-closed Privacy Shield presets—built exclusively on native Node.js core APIs.

---

## 1-Command Quickstart

```sh
# Launch node + local Web Control Center UI (127.0.0.1) + Privacy Shield
npx open-side up

# Join a friend's or team's mesh via signed invite link or .osmesh descriptor
npx open-side up --preset strict --join "openside://v1/join?..."
npx open-side join team.osmesh

# Create a signed invite link + portable .osmesh descriptor + SVG invite card
npx open-side invite --name "Lab Mesh" --out lab.osmesh --svg lab.svg

# Verify your system environment, AppData storage, and sandbox readiness
npx open-side doctor
```

Open the printed `http://127.0.0.1:<port>/?token=...` URL in your browser to access the **Open-Side Control Center** (Pause/Resume, Emergency Kill Switch, CPU/RAM/Bandwidth guardrails, Privacy Shield switcher, and live peer/shard activity).

---

## Privacy Shield Presets

| Preset | Network Scope | Discovery (DHT/STUN) | Telemetry Exposed | Sandbox Isolation | Best For |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`local`** (Local-Only) | Loopback / IPC only | Disabled | Quantized buckets | Per-requester isolate | Solo multi-core pooling & air-gapped testing |
| **`balanced`** *(Default)* | Encrypted TCP / WSS / IPC | Enabled | Quantized buckets | AST + null-proto VM + worker pool | Everyday consumer & team compute sharing |
| **`strict`** (Max Privacy) | Invite / Relay / WSS only | Disabled | Quantized buckets | Per-requester isolate | Zero-IP-leak & high-sensitivity workloads |

- **Zero Disk / Network / Env Access**: Shards execute in null-prototype `node:vm` contexts with frozen intrinsics, AST forbidden-token pre-validation, microtask loop traps, and bounded `worker_threads` / `WebAssembly.Memory` / WASI Preview 1 (`preopens: {}`, `env: {}`) limits.
- **Host Responsiveness First**: Automatically pauses/sheds compute when CPU exceeds `25%` (`maxCpuThreshold = 0.25`), free RAM drops below `10%` (`minFreeMemRatio = 0.10`), or thermal (`80°C`), battery (`minBatteryPct = 25`), schedule (`idleOnly`), bandwidth, or game-mode (`maxEventLoopDelayMs = 50`, `maxGpuUtilRatio = 0.30`, `processWatchlist`) guardrails trigger.

---

## International Protocol Comparison (BitTorrent-Grade Ergonomics)

| Capability | Traditional Grids (BOINC / Ray / K8s) | Open-Side SCS-002 |
| :--- | :--- | :--- |
| **Runtime Dependencies** | Heavy runtimes, C compilers, hundreds of packages | **0 external dependencies** (pure `node:*` core) |
| **Join / Share Flow** | Manual IP/port/YAML/PKI setup | **`openside://` URI + `.osmesh` signed descriptor** |
| **Control Surface** | Complex external dashboards or raw CLI logs | **Built-in `127.0.0.1` Web Control Center + Kill Switch** |
| **Privacy Controls** | Exposed hostnames/hardware/IPs | **Strict / Balanced / Local-Only Privacy Shield + Quantized Gossip** |
| **NAT & Firewalls** | Manual port forwarding | **RFC 5389 STUN + UDP Hole Punching + Blinded `Duplex` Relay + WSS** |
| **Compute & AI Plane** | Fixed batch workers | **DAG scheduler, 2-of-3 Quorum + Endgame Cancel, WASI Preview 1, OpenAI `/v1/responses` & MCP** |

---

## Architecture

```mermaid
graph TD
    UI["Local Web Control Center (src/ui.js)"] --> CS["ComputeSea Facade (src/index.js)"]
    CLI["Universal CLI (bin/open-side.js)"] --> CS
    GW["AI Gateway & MCP (src/gateway.js, src/mcp.js)"] --> CS
    CS --> CFG["Privacy Shield & Guardrails (src/config.js)"]
    CS --> R["GridRouter, DAG & Quorum (src/router.js)"]
    R --> N["P2PNode, LAN Discovery & Gossip (src/node.js, src/gossip.js)"]
    N <--> REL["BlindedRelay & NAT/WS (src/transport/*)"]
    N <--> C["MeshCryptoEngine ECDH/HKDF/AES-GCM (src/crypto.js)"]
    N --> S["StandbySandbox VM & WASI/WasmEngine (src/sandbox.js, src/wasm.js)"]
    S --> L["ProofOfComputeLedger (src/ledger.js)"]
```

---

## CLI & Daemon Reference

```sh
open-side up [--preset local|balanced|strict] [--join <uri|file>] [--gateway]
open-side run [file|code] [--code <js>] [--data <json|file>] [--wasm <file> [--wasi]] [--dag <file>] [--verify poc|quorum] [--json]
open-side peers [--discover] [--ready-only] [--ui-port <port>] [--json]
open-side ledger <status|verify|export|transfer> [--file <ledger.json>] [--json]
open-side bench [--iterations 20] [--json]
open-side relay [--host 127.0.0.1] [--port 0] [--max-bytes-per-min <n>] [--json]
open-side mcp [--http --port 0 --apiKey <key>] [--json]
open-side service <render|install|uninstall|status> [--target systemd|launchd|windows] [--dry-run] [--json]
open-side ui [--port 0] [--no-open]
open-side invite [--name "Mesh"] [--ttl 24h] [--out mesh.osmesh] [--svg card.svg]
open-side join <openside://...|file.osmesh> [--verify-only]
open-side daemon start --workers 4 [--gateway]
open-side daemon status
open-side daemon stop
open-side gateway --port 8080 [--apiKey <key>] [--allow-origin <origin>]
open-side info [--json] [--raw]
open-side doctor [--json]
open-side test
```

Runtime state (`config.json`, `ledger.json`, `daemon.pid`, `daemon.log`, control sockets) is stored in your OS AppData folder (`%APPDATA%\open-side`, `~/.config/open-side`, or `~/Library/Application Support/open-side`).

---

## TypeScript SDK Example

```typescript
import { ComputeSea, OpenSideUI } from 'open-side-protocol';

const sea = new ComputeSea({
  privacyPreset: 'balanced',
  enableLedger: true,
  initialBalance: 1000,
  maxCpuThreshold: 0.25,
  minFreeMemRatio: 0.10
});

await sea.addLocalWorker({ latencyMs: 5 });
await sea.start();

const ui = new OpenSideUI({ sea, port: 0 });
const { url } = await ui.listen();
console.log('Control Center:', url);

const result = await sea.submitWorkload('return data.map(x => x * x + 42);', [10, 20, 30, 40], { chunkSize: 2 });
console.log(result.output); // [142, 442, 942, 1642]

await ui.close();
await sea.close();
```

---

## Documentation & Verification

- **[SCS-002 Protocol Standard (v1.1)](./docs/specs/SCS-002-protocol.md)** | **[SCS-001 Baseline](./docs/specs/SCS-001-protocol.md)**
- **[EGM Architecture & CLI Specs](./docs/designs/SITEMAP.md)**
- **[Changelog](./CHANGELOG.md)** | **[Security Policy](./SECURITY.md)** | **[Contributing](./CONTRIBUTING.md)**

```sh
npm run check         # Syntax check across src/ and bin/
npm run verify:deps   # Enforce zero runtime/dev dependencies
npm run test:types    # Verify TypeScript declarations against runtime exports
npm test              # Run native node:test verification suite
```

## License

MIT — see [`LICENSE`](./LICENSE).
