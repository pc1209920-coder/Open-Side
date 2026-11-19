# Contributing to Open-Side Protocol 🌐

Thank you for your interest in contributing to **Open-Side**! We are building the **Single Compute Sea** universal protocol standard: a hardware-agnostic, zero-dependency decentralized peer-to-peer compute backbone that pools idle standby hardware into a zero-trust, encrypted execution mesh.

---

## 🧭 Core Architectural Philosophy

Before contributing code, please review our foundational design invariants:

1. **Zero External Dependencies (Strict Invariant)**:
   - The repository maintains zero runtime and development dependencies (`dependencies: {}`, `devDependencies: {}`).
   - All capabilities are implemented strictly using native Node.js core modules (`node:crypto`, `node:vm`, `node:worker_threads`, `node:net`, `node:os`, `node:events`, `node:v8`, `node:http`, `node:dgram`, `node:cluster`, `node:test`, `node:assert`).
   - PRs introducing third-party npm packages will be rejected.
2. **Fail-Closed Security Gating**:
   - Host CPU load above 25% or free memory below 10% must shed or queue execution. Compute must never degrade workstation usability.
   - Any cryptographic verification failure (GCM tag, replay sequence, timestamp drift > 60s) must fail-closed.
3. **Elephant-Goldfish Model (EGM) Compliance**:
   - All modules and directories maintain explicit contract specifications (`interfaces`, `invariants`, `side effects`, `verification commands`).
   - See [`docs/designs/architecture.md`](docs/designs/architecture.md) for the complete protocol design specification.
4. **First-Class Developer Ergonomics**:
   - Changes to exported APIs must be mirrored in TypeScript definitions (`types/index.d.ts`).

---

## 🛠️ Developer Setup & Commands

### 1. Prerequisites
- **Node.js**: `>= 18.0.0` (LTS versions 18, 20, or 22 recommended).
- **Git**

### 2. Getting Started
```sh
# Clone the repository
git clone https://github.com/pc1209920-coder/Open-Side.git
cd Open-Side

# Inspect local device telemetry and node identity via CLI
npm run cli -- info

# Run the end-to-end Single Compute Sea protocol simulation
npm start

# Run the full test suite (466 tests across 42 suites)
npm test

# Run syntax check across all source files and CLI binary
npm run check

# Verify zero external dependencies
npm run verify:deps

# Verify TypeScript type definitions
npm run test:types
```

---

## 📂 Repository Layout

```
REPO/
├── bin/
│   └── open-side.js               # Universal zero-dependency CLI executable
├── docs/
│   └── designs/
│       ├── SITEMAP.md             # EGM design artifacts index
│       ├── architecture.md        # Single Compute Sea formal EGM specification
│       └── cli-and-types.md       # CLI and TypeScript type system design spec
├── src/
│   ├── README.md                  # Hay Blueprint (contract rollup across all modules)
│   ├── index.js                   # ComputeSea facade, protocol orchestrator
│   ├── crypto.js                  # MeshCryptoEngine (ECDH, HKDF-SHA512, AES-256-GCM)
│   ├── router.js                  # GridRouter (telemetry gating, 2-of-3 consensus, tiering)
│   ├── sandbox.js                 # StandbySandbox (V8 VM, worker pool, AST token scanner)
│   ├── node.js                    # P2PNode (TCP/IPC binary wire transport, streams)
│   ├── ledger.js                  # ProofOfComputeLedger (micro-credits, double-spend guards)
│   ├── checkpoint.js              # CheckpointManager (V8 structured state snapshots)
│   ├── dht.js                     # KademliaDHT (160-bit XOR metric, routing table)
│   ├── wasm.js                    # WasmEngine (sandboxed WebAssembly execution)
│   ├── daemon.js                  # OpenSideDaemon (multi-process cluster orchestrator)
│   ├── gateway.js                 # OpenSideGateway (OpenAI & Anthropic HTTP API gateway)
│   └── transport/
│       ├── README.md              # Peanuts Contract (leaf transport documentation)
│       ├── nat.js                 # RFC 5389 STUN client and UDP hole puncher
│       └── websocket.js           # RFC 6455 WebSocket client/server framing
├── test/
│   ├── README.md                  # Test Harness Blueprint & coverage matrix
│   └── *.test.js                  # 16 test files covering 466 protocol assertions
├── types/
│   └── index.d.ts                 # Full TypeScript declarations
└── _agents/
    └── skills/
        └── open-side-elephant/    # EGM project context skill for AI agents
```

---

## 🧪 Testing Guidelines

1. **Test Runner**: We use the native Node.js test runner (`node:test`, `node:assert`).
2. **Deterministic & Isolated**:
   - Tests must bind ephemeral ports (`port: 0`) or mock sockets.
   - Clean up all sockets, listeners, timers, and workers in `t.after()` or `finally` blocks.
3. **Adversarial & Edge Cases**:
   - When adding features, include edge cases: malformed packets, corrupted MAC tags, duplicate nonces, infinite loop timeouts, and prototype pollution attempts.

---

## 📋 Pull Request Checklist

Before submitting a Pull Request, please ensure:

- [ ] All 466+ tests pass cleanly: `npm test`.
- [ ] Syntax check passes across all `src` and `bin` files: `npm run check`.
- [ ] Zero external dependencies verified: `npm run verify:deps`.
- [ ] TypeScript declarations updated and verified: `npm run test:types`.
- [ ] Code adheres to the fail-closed security invariants and clean Node.js coding style.
- [ ] Any architectural changes are documented in `src/README.md` and `docs/designs/`.
