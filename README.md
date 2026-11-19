# 🌐 Open-Side: Single Compute Sea Protocol

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)
[![Node.js](https://img.shields.io/badge/Node.js-%3E%3D18.0.0-green.svg)](https://nodejs.org/)
[![Tests: 466 Passing](https://img.shields.io/badge/Tests-466%20Passing%20(42%20Suites)-brightgreen.svg)](./test/README.md)
[![Dependencies: 0 Zero](https://img.shields.io/badge/Dependencies-0%20Zero-brightgreen.svg)](./package.json)
[![TypeScript: Ready](https://img.shields.io/badge/TypeScript-Types%20Included-3178c6.svg)](./types/index.d.ts)
[![Architecture: EGM Spec](https://img.shields.io/badge/EGM-Spec--Driven%20Architecture-purple.svg)](./docs/designs/architecture.md)
[![Security](https://img.shields.io/badge/Crypto-ECDH%20%2B%20HKDF--SHA512%20%2B%20AES--256--GCM-red.svg)](./SECURITY.md)

**Open-Side** implements the **Single Compute Sea** universal protocol standard: a hardware-agnostic, zero-dependency decentralized peer-to-peer (P2P) compute backbone that pools idle standby hardware into a zero-trust, encrypted execution mesh built exclusively on native Node.js core APIs (`node:crypto`, `node:vm`, `node:worker_threads`, `node:net`, `node:os`, `node:events`, `node:v8`, `node:http`, `node:dgram`, `node:cluster`, `node:test`, `node:assert`).

👉 **[Formal EGM Architecture Specification (docs/designs/architecture.md)](./docs/designs/architecture.md)**  
👉 **[Protocol Development Roadmap (ROADMAP.md)](./ROADMAP.md)**  
👉 **[Component Contracts & Source Blueprint (src/README.md)](./src/README.md)**

---

## 🧠 Single Compute Sea Architecture

```mermaid
graph TD
    API[Unified ComputeSea API - src/index.js] -->|Partition & Route| R[GridRouter & OS Telemetry - src/router.js]
    R -->|Fail-Closed Peer Selection| N[P2PNode Binary / IPC Transport - src/node.js]
    N <-->|ECDH prime256v1 + HKDF-SHA512 + AES-256-GCM| C[MeshCryptoEngine - src/crypto.js]
    N -->|Authenticated Shard Stream| S[StandbySandbox VM & WorkerThreads - src/sandbox.js]
    S -->|Deterministic Result + HMAC-SHA256 PoC| N
    N -->|Verified PoC Attestation| L[ProofOfComputeLedger - src/ledger.js]
    L -->|Balance Check & Credit Settlement| API
```

### Core Protocol Invariants

1. **Zero External Dependencies**: Implemented strictly against native Node.js core modules. Eliminates supply-chain attack vectors and ensures instant deployment on any Node.js `>= 18.0.0` environment.
2. **Fail-Closed OS Hardware Telemetry**: Automatically sheds or queues workloads whenever host CPU exceeds **25%** (`maxCpuThreshold = 0.25`) or free RAM drops below **10%** (`minFreeMemRatio = 0.10`). Protects host responsiveness with Schmitt-trigger hysteresis.
3. **Multi-Layered Zero-Trust Sandbox**: Shards execute inside unprivileged V8 VM contexts with null prototypes, frozen intrinsics, AST token pre-validation, microtask loop traps, and elastic `worker_threads` with strict V8 heap memory caps.
4. **End-to-End Cryptographic Wire Protocol**: Ephemeral NIST `prime256v1` ECDH key exchange, RFC 5869 HKDF-SHA512 session key rotation, AES-256-GCM encryption with AAD binding, and RFC 6479 anti-replay sliding window.
5. **Deterministic Micro-Credit Ledger**: Micro-credit metering ($10^{-6}$ precision using native `BigInt`), HMAC-SHA256 Proof-of-Compute (PoC) attestation, double-spend prevention, escrow reservation, and a SHA-256 hash-chained immutable audit log.
6. **Decentralized Network Primitives**: 160-bit Kademlia DHT (`src/dht.js`), RFC 5389 STUN NAT traversal (`src/transport/nat.js`), and RFC 6455 WebSockets (`src/transport/websocket.js`).

---

## 💻 Universal Command Line Interface (CLI)

Open-Side includes an executable CLI binary (`bin/open-side.js`) runnable via `npx` or npm scripts with zero external dependencies:

```sh
# Inspect local hardware telemetry, CPU load, and standby readiness
npx open-side info

# Output machine-readable telemetry JSON
npx open-side info --json

# Launch the full Single Compute Sea end-to-end protocol simulation
npx open-side start --sim

# Start a standalone Single Compute Sea mesh node
npx open-side start --port 9000

# Start the drop-in OpenAI / Anthropic compatible AI HTTP Gateway on port 8080
npx open-side gateway --port 8080

# Manage headless multi-process cluster daemon
npx open-side daemon start --workers 4
npx open-side daemon status
npx open-side daemon stop

# Run internal protocol verification test suite
npx open-side test
```

---

## 🔷 TypeScript & Enterprise Adoption

Complete, strongly-typed TypeScript definitions are bundled directly in [`types/index.d.ts`](./types/index.d.ts) and exported in `package.json`:

```typescript
import { ComputeSea, OpenSideGateway } from 'open-side-protocol';

// Initialize Single Compute Sea orchestrator with fail-closed telemetry
const sea = new ComputeSea({
  enableLedger: true,
  initialBalance: 1000,
  maxCpuThreshold: 0.25,
  minFreeMemRatio: 0.10
});

await sea.start();

// Submit distributed task partition with automatic HKDF encryption & PoC
const result = await sea.submitWorkload(
  'return data.map(x => x * x + 42);',
  [10, 20, 30, 40],
  { chunkSize: 2, failClosed: true }
);

console.log('Aggregated Output:', result.output); // [142, 442, 942, 1642]
console.log('Total Cost:', result.totalCost);

await sea.close();
```

---

## 📁 Repository Layout & Contract Architecture

Open-Side follows the **Elephant-Goldfish Model (EGM)** specification standards with explicit contracts at every level:

```text
Open-Side/
├── bin/
│   └── open-side.js               # Universal zero-dependency CLI executable
├── docs/
│   └── designs/
│       ├── SITEMAP.md             # EGM design index and contract map
│       ├── architecture.md        # Single Compute Sea formal EGM design spec
│       └── cli-and-types.md       # CLI and TypeScript type system design spec
├── src/
│   ├── README.md                  # Hay Blueprint: Subsystem contract rollup
│   ├── index.js                   # Unified ComputeSea API & orchestration facade
│   ├── crypto.js                  # ECDH prime256v1, HKDF-SHA512, AES-256-GCM, PoC
│   ├── router.js                  # OS telemetry deltas, 25% CPU / 10% mem load shedding, consensus
│   ├── sandbox.js                 # Elastic worker pool, AST token scan, V8 VM sandbox
│   ├── node.js                    # Native node:net P2P transport, v8 binary framing & streams
│   ├── ledger.js                  # Anti-replay Proof-of-Compute micro-credit ledger
│   ├── gateway.js                 # Drop-in AI/Agent HTTP Gateway (/v1/chat/completions)
│   ├── checkpoint.js              # State resumption engine with SHA-256 digests
│   ├── dht.js                     # 160-bit Kademlia distributed hash table
│   ├── wasm.js                    # Sandboxed WebAssembly compute engine
│   ├── daemon.js                  # Multi-process cluster orchestrator & headless daemon
│   └── transport/
│       ├── README.md              # Peanuts Contract: Leaf transport contracts
│       ├── nat.js                 # RFC 5389 STUN client, NAT detection & UDP hole punching
│       └── websocket.js           # Native RFC 6455 WebSocket transport client & server
├── test/
│   ├── README.md                  # Test Harness Blueprint & coverage matrix
│   └── *.test.js                  # 16 test files covering 466 protocol assertions
├── types/
│   └── index.d.ts                 # Production TypeScript type declarations
├── _agents/
│   └── skills/
│       └── open-side-elephant/    # Project context skill for AI agents and harnesses
├── .github/
│   └── workflows/ci.yml           # Cross-platform CI (Ubuntu, Windows, macOS / Node 18, 20, 22)
├── CONTRIBUTING.md                # Comprehensive contributor guidelines & workflow
├── CODE_OF_CONDUCT.md            # Contributor Covenant Code of Conduct
├── LICENSE                        # MIT License
├── package.json                   # Zero dependencies, CLI bin, types export
├── ROADMAP.md                     # Universal protocol development roadmap
└── SECURITY.md                    # Zero-trust security policy & vulnerability disclosure
```

---

## 🚀 Quickstart & Verification Commands

```sh
# 1. Run local protocol simulation
npm start

# 2. Run full protocol test suite (466 tests across 42 suites in ~25s)
npm test

# 3. Check syntax across all source and CLI modules
npm run check

# 4. Verify zero external dependencies
npm run verify:deps

# 5. Verify TypeScript type definitions
npm run test:types
```

---

## 📜 License & Governance

Distributed under the **MIT License**. See [`LICENSE`](./LICENSE) for details.  
Built with pride for high-performance, decentralized, zero-trust distributed computing.
