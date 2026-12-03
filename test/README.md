# Test Harness & Verification Suite (Hay Blueprint)

High-altitude verification index and test harness documentation for the Open-Side Single Compute Sea protocol.

## Test Suite Overview

- **Test Framework**: Native Node.js test runner (`node:test`, `node:assert`).
- **Dependencies**: **Zero** (no external frameworks like Jest, Mocha, or Chai required).
- **Total Assertions**: **307 passing tests** across **40 test suites**.
- **Execution Speed**: ~40 seconds parallel (`npm test`), ~52 seconds sequential (`npm run test:ci`).
- **Engines Supported**: Node.js `>= 18.0.0` (verified on Node `v26.13.1`; CI matrix covers Node `18`, `20`, `22`, `24`).

---

## Test Manifest & Coverage Map

| Test Suite File | Primary Target Module | Test Areas & Verification Boundaries |
| :--- | :--- | :--- |
| `mesh.test.js` | `src/crypto.js`, `src/router.js` | ECDH key exchange, HKDF-SHA512 derivation, AES-256-GCM authenticated encryption, anti-replay sliding window, timestamp drift bounds, CPU telemetry deltas. |
| `m4_sandbox.test.js` | `src/sandbox.js` | V8 VM context isolation, null prototypes, frozen intrinsics, forbidden AST tokens, microtask timeout traps, elastic worker pool lifecycle, heap caps. |
| `m5_node.test.js` | `src/node.js`, `websocket.js` | P2P binary wire framing, TCP loopback/network sockets, IPC named pipes, WebSocket RFC 6455 framing, fragmentation, and handshake replays. |
| `m6_ledger_e2e.test.js` | `src/ledger.js` | Micro-credit fixed-point arithmetic (`1e-6`), double-spend attestation detection, cross-requester replay prevention, escrow reservations, SHA-256 audit log. |
| `consensus_tiering.test.js`| `src/router.js` | 2-of-3 Byzantine majority consensus voting, tie-breaking, non-finite payload immunity, peer reputation rewards/slashing, Tier 1/2/3 categorization. |
| `checkpoint.test.js` | `src/checkpoint.js` | Structured state serialization (`node:v8`), SHA-256 state digests, corruption detection, LRU checkpoint eviction, and router resume-on-failure. |
| `dht.test.js` | `src/dht.js` | 160-bit XOR distance metric, triangle inequality, 160 $k$-buckets ($k=20$), LRU eviction, iterative network lookup, and RPC store/find operations. |
| `wasm.test.js` | `src/wasm.js` | WebAssembly magic byte validation, module compilation cache, isolated memory allocation bounds, capability restrictions, and timeout interruption. |
| `daemon_audit.test.js` | `src/daemon.js` | Multi-process cluster orchestrator, atomic PID lockfiles, crash self-healing, sliding crash window, worker resurrection, and OS signal handling. |
| `nat.test.js` | `src/transport/nat.js` | RFC 5389 STUN protocol encoding/decoding, XOR-MAPPED-ADDRESS attributes, multi-server NAT classification, and UDP hole punching. |
| `multiplex.test.js` | `src/node.js` | Bidirectional stream multiplexing over single TCP connection, frame interleaving, chunk pipelining, and flow control. |
| `milestone2.test.js` | Protocol Integration | Phase 2 milestone end-to-end integration: wire encryption, telemetry gating, sandbox dispatch, and PoC delivery. |
| `milestone3.test.js` | Cluster Integration | Phase 3 milestone integration: multi-core process clustering, worker failover, and telemetry hysteresis. |
| `phase1_refinements.test.js`| Core Subsystems | Hardened edge cases across crypto, routing, sandbox, and ledger modules. |
| `phase2_features.test.js` | Protocol Extensions | Elastic worker pooling (<5ms dispatch), binary framing, and drop-in AI HTTP gateway endpoints. |
| `regression_a1_microtask.test.js`| `src/sandbox.js` | Regression verification: microtask promises (`Promise.resolve().then(...)`) cannot escape VM timeouts or hang the host process. |
| `crypto_hardening.test.js` | `src/crypto.js` | Adversarial cryptographic hardening: ECDH/X25519 key checks, PoC signature verification, and anti-replay bounds. |
| `net_hardening.test.js` | `src/node.js`, `src/dht.js`, `src/transport/*` | Transport hardening: pre-auth frame limits, CSWSH Origin checks, STUN/NAT fail-closed bounds, and invite verification. |
| `sandbox_hardening.test.js`| `src/sandbox.js`, `src/wasm.js`, `src/router.js` | AST bypass defenses, frozen iterator prototypes, WASM memory section limits, and consensus key collision defenses. |
| `product_ui_invite.test.js`| `src/ui.js`, `src/daemon.js`, `src/config.js` | Privacy Shield presets, OS AppData paths, loopback UI security, daemon IPC, and CLI `doctor`/`info`/`invite`. |
| `scs002_core.test.js` | `src/index.js`, `src/router.js`, `src/config.js` | SCS-002 thermal/power/game-mode/schedule probes, `ledger.json` persistence, 2-of-3 quorum + endgame cancel, and `submitDAG()`. |
| `relay_gossip.test.js` | `src/transport/relay.js`, `src/gossip.js`, `src/node.js`, `src/ledger.js` | Blinded `Duplex` relay tunneling, bandwidth limits, `LanDiscovery` (`239.255.79.83:41234`), `CapabilityGossip`, and `ledger.transfer()`. |
| `wasi_mcp_gateway.test.js` | `src/wasm.js`, `src/mcp.js`, `src/gateway.js` | Lazy WASI Preview 1 (`_start()` + `openside_alloc`/`openside_exec`), cancellation, MCP JSON-RPC 2.0 (`stdio` + HTTP), `/v1/responses`, and loopback `--upstream`. |
| `product_cli_ui.test.js` | `bin/open-side.js`, `src/ui.js`, `src/index.js` | All 7 SCS-002 CLI commands (`run`, `peers`, `ledger`, `bench`, `relay`, `mcp`, `service`), `up` wiring, and upgraded Control Center UI. |

---

## Test Execution Commands

```sh
# Run all 307 tests across 40 suites
npm test

# Run all tests sequentially with concurrency=1 (useful for CI and resource-constrained environments)
npm run test:ci

# Run individual test suites
node --test test/mesh.test.js
node --test test/m4_sandbox.test.js
node --test test/m5_node.test.js
node --test test/m6_ledger_e2e.test.js
node --test test/consensus_tiering.test.js
node --test test/checkpoint.test.js
node --test test/dht.test.js
node --test test/wasm.test.js
node --test test/daemon_audit.test.js
node --test test/nat.test.js
node --test test/multiplex.test.js
```

---

## Testing Principles & Conventions

1. **Isolation & Clean Teardown**:
   - Tests spin up ephemeral network ports (`port: 0`), mock sockets, or IPC named pipes.
   - All server listeners, worker threads, and timers are explicitly closed in `t.after()` or `finally` blocks to prevent dangling handles.
2. **Deterministic Clocks & Mocking**:
   - Timers and long waits use short millisecond windows (e.g. 10-50ms) to ensure the 466 tests execute in under 30 seconds.
   - Host telemetry delta calculations test real OS samples as well as synthetic tick arrays.
3. **Byzantine & Adversarial Test Scenarios**:
   - Every module contains adversarial test cases: corrupted ciphertext, tampered MAC tags, replay packets, poisoned AST tokens, infinite loops, and un-serializable JSON payloads.
