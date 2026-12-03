# SCS-002 (v1.1): Opportunistic DAG Compute, Blinded Relay, and AI/WASI Mesh

* **Author:** pc1209920-coder
* **Date:** 2026-12-02

## Overview

Open-Side (`v1.0.0`, [docs/specs/SCS-001-protocol.md](./docs/specs/SCS-001-protocol.md)) is a zero-dependency (`node:*` core modules only) peer-to-peer compute mesh supporting Node.js `>= 18.0.0`, Privacy Shield presets (`local`, `balanced`, `strict`), `node:vm` and WebAssembly sandboxes, ECDH/HKDF-SHA512/AES-256-GCM wire encryption, HMAC-SHA256 Proof-of-Compute (`PoC`), a `BigInt` micro-credit ledger, an OpenAI/Anthropic HTTP gateway, and a loopback-pinned local Web Control Center (`OpenSideUI`).

To surpass centralized corporate designs (Microsoft `US 2026/0349820 A1` / `US 12,792,414 B2`, Foundry Local / Azure Local) and open-source inference meshes (Exo, Petals, Mesh-LLM / Iroh, OpenTela), SCS-002 (`v1.1`) closes six verified gaps in the current codebase:

1. **Unverified parallel failure in `npm test`:** `npm run test:ci` passes 274/274 tests (32 suites), while default parallel `npm test` fails 1 test (`F32.02` in `test/m6_ledger_e2e.test.js:1235`) with `status: 'FAILED'` inside `_failWorkload()`. The exact thrown error must be diagnosed before landing new protocol changes.
2. **Unwired scheduler, schedule, bandwidth, and consensus primitives:** `GridRouter` (`src/router.js`) already implements `evaluateConsensus()`, `triggerEndgame()`, `runChokingRound()`, and `consumeBandwidth()`, and `src/config.js` already stores `guardrails.schedule`, `maxUploadKbps`, and `maxDownloadKbps`. However, `ComputeSea` (`src/index.js`) forwards only `maxCpuThreshold` and `minFreeMemRatio` to `GridRouter`, skips forwarding to `addLocalWorker()`, never calls `consumeBandwidth()` in `P2PNode`, and `submitWorkload()` dispatches single-replica flat arrays without quorum voting, `'cancelShard'` sandbox abortion, or DAG stage dependencies.
3. **Missing host-protection dimensions:** `GridRouter.canAcceptShard()` checks host CPU (`0.25`) and free memory (`0.10`), but ignores `isWithinSchedule()`, `schedule.idleOnly`, battery/AC power, thermal limits, foreground responsiveness ("game mode"), and GPU/VRAM utilization.
4. **Metadata-only relay and un-wired discovery:** `PRIVACY_PRESETS.strict` (`src/config.js`) sets `enableRelay: true` and `.osmesh` descriptors include `relayEndpoints`, yet no blinded relay transport exists for symmetric NATs, and LAN discovery, `StunClient`, and `KademliaDHT` are not wired into `ComputeSea.start()`.
5. **Stubbed AI gateway and scalar-only WASM:** Without a custom `inferenceHandler`, `OpenSideGateway` (`src/gateway.js`) returns word-count/checksum strings and 16-dimension toy vectors, and lacks OpenAI `/v1/responses` and Model Context Protocol (MCP) endpoints. `WasmEngine` and `WasmWorkerPool` (`src/wasm.js`) accept only scalar `number | bigint` arguments and do not support `node:wasi`.
6. **Incomplete CLI and ephemeral ledger state:** `bin/open-side.js` exposes 12 commands (`up`, `join`, `invite`, `ui`, `start`, `daemon`, `gateway`, `info`, `doctor`, `test`, `version`, `help`), missing `run`, `peers`, `ledger`, `bench`, `relay`, `mcp`, and `service`. `ProofOfComputeLedger` (`src/ledger.js`) implements `exportState()` and `static fromState(snapshot, options)`, but snapshots are not persisted automatically to OS AppData.

SCS-002 (`v1.1`) delivers these fixes and upgrades using strictly `node:*` core modules (`dependencies: {}` and `devDependencies: {}` in `package.json`), preserving `engines.node >= 18.0.0`, Privacy Shield guarantees, and backward compatibility with `SCS-001` peers.

---

## Analysis

### What Is Broken or Risky Today (Critique First)

1. **Parallel test failure (`F32.02`) is undiagnosed:** `F32.02` in `test/m6_ledger_e2e.test.js:1235` fails under default `npm test` with `status: 'FAILED'` (which originates from `_failWorkload()` in `src/index.js`, not `deadlineTimer` `'TIMEOUT'`). Attempting to mask it with wider timeouts without inspecting the exact failure reason risks hiding a real sandbox timeout or epoch-rotation PoC race.
2. **Node.js `>= 18.0.0` constrains `node:wasi` and `node:quic`:** On Node 18, `node:wasi` requires `--experimental-wasi-unstable-preview1` (it is unflagged in Node 20+), and Node core implements WASI Preview 1 (`version: 'preview1'`), not WASI 0.2 components. Unconditional `require('node:wasi')` at module load in `src/wasm.js` would crash `ComputeSea.getCapabilities()` and `npm run test:types` on Node 18. Likewise, `node:quic` is `--experimental-quic` on Node >= 25 and absent on Node 18/20/22/24.
3. **Unique `shardId` invariants and missing `'cancelShard'` abort path:** `GridRouter.dispatchShard()` (`src/router.js:1574`) and `ProofOfComputeLedger` (`src/ledger.js:1536,1650`) reject duplicate in-flight `shardId`s and track one escrow reservation per `(requesterId, shardId)`. Furthermore, `P2PNode` emits `'cancelShard'` (`src/node.js:2380`), but neither `_bindWorkerP2P()` (`src/index.js:928`) nor `_handleShardDispatch()` (`src/node.js:2437`) handles `'cancelShard'` to terminate running sandboxes.
4. **TypeScript declaration gate (`npm run test:types`) is global:** `package.json:41` checks every export and class prototype method in `src/index.js`, `src/daemon.js`, `src/ui.js`, and `src/config.js` against `types/index.d.ts`. Any work package adding public symbols without updating `types/index.d.ts` breaks `npm run test:types`.

### Inventive Contradictions & Resolution Patterns

| Conflict | Competitor Compromise | SCS-002 Resolution & Mechanism |
| :--- | :--- | :--- |
| **Locality-aware DAG placement vs. Zero central coordinator / Zero raw telemetry** | Microsoft `US 2026/0349820 A1` relies on a central coordinator holding full dependency graphs and exact device telemetry; Exo and Petals share raw hardware specs or plaintext activations across peers. | **Requester-local decomposition + quantized LWW-Set gossip:** `ComputeSea.submitDAG()` decomposes DAG stages on the requester. In `balanced` mode only (`disabled` in `local` and `strict`), `CapabilityGossip` (`src/gossip.js`, proposed) propagates only quantized capability buckets (`tier`, `loadBucket`, `memBucket`, `models[]`, `relayReady`) over `P2PStream` (`STREAM_FLAG_MSG`). Placement scores candidate peers using transfer byte estimates, shard memory estimates, `CheckpointManager` content-hash cache affinity, and RTT. |
| **Symmetric-NAT reachability vs. Zero-IP-leak `strict` Privacy Shield & `P2PNode` sockets** | Direct STUN/UDP hole-punching (`src/transport/nat.js`) fails on symmetric NATs and exposes public IPs; Mesh-LLM / Iroh depends on a Rust binary and external relay fleet. | **`Duplex`-spliced blinded relay (`src/transport/relay.js`, proposed):** Workers register an Ed25519-signed/opaque `relayToken` (with TTL, `maxConcurrentStreams`, and `maxBytesPerMin`) on `BlindedRelayServer`. Requesters dial the relay with `{ relayToken }` to obtain a `node:stream.Duplex` tunnel spliced to the worker, attached via `P2PNode.attachTransportStream(duplex, opts)` / `connect({ stream })`. `P2PNode` runs unmodified ECDH/HKDF-SHA512/AES-256-GCM end-to-end encryption inside the `Duplex` tunnel, so the relay cannot inspect payloads or learn end-to-end session keys, while enforcing per-token TTL, max frame size, sliding-window byte caps, and optional periodic settlement via a new `ProofOfComputeLedger.transfer()` method (`src/ledger.js`, `WP-2`). |
| **Byzantine quorum & straggler cancellation vs. Unique `shardId` & ledger conservation** | Running 3x redundancy on every task triples compute cost; canceling slow replicas mid-flight risks dangling worker compute or broken escrow math. | **Replica-qualified IDs + `'cancelShard'` abort + escrow release:** `submitWorkload()` uses replica-qualified IDs (`${shardId}#r${index}`) per redundant dispatch so `GridRouter` and `ProofOfComputeLedger` isolate escrow per replica. When `evaluateConsensus()` reaches majority (`2-of-3`), `triggerEndgame()` sends `CANCEL` to remaining peers; `_bindWorkerP2P()` and `_handleShardDispatch()` handle `'cancelShard'` to abort active `StandbySandbox`/`WasmEngine` executions; consensus peers settle payout, dissenters lose `reputationScore`, and canceled/late replicas receive zero payout with escrow released back to the requester ($B_{\text{total}} = \sum B_i + E$ conserved). |
| **Zero-impact host guardrails vs. Zero-dep `node:*` & laptop developer workflows** | Native GPU/thermal sensors pull C++ N-API addons; defaulting `pauseOnBattery` to `true` blocks laptop tests and developer runs. | **Event-loop proxy + cached local-only probes + safe defaults:** Forward full `guardrails` into `GridRouter` and `addLocalWorker()`. Use `node:perf_hooks.monitorEventLoopDelay()` for sub-100ms foreground lag shedding and cached (5–10s TTL, 500ms timeout, fail-open if absent) `node:child_process.execFile` OS probes for battery, thermal, optional `nvidia-smi`, process watchlist, and `idleOnly` user idle. Default `power: { pauseOnBattery: false, minBatteryPct: 25 }` sheds below 25% battery (or whenever `pauseOnBattery: true` is configured). Raw metrics stay local; `getPublicTelemetry()` emits only `thermalBucket` and `powerBucket`. |
| **WASI ecosystem compatibility vs. Structured data & Node 18** | Requiring custom `openside_alloc` exports breaks standard WASI `_start()` binaries; unconditional `require('node:wasi')` breaks Node 18. | **Lazy `node:wasi` probe + dual ABI in `WasmEngine` & `WasmWorkerPool`:** Load `node:wasi` lazily via `try/catch`, expose `caps.wasi` in `ComputeSea.getCapabilities()`, and fail closed with an actionable error on unflagged Node 18 when `mode: 'wasi-preview1'` is requested. Support both standard WASI Preview 1 `_start()` (`stdin` JSON -> `stdout` JSON via numeric pipe/temp FDs cleaned up in `finally` or wrapped `wasiImport.fd_read`/`fd_write`, with `preopens: {}`, `env: {}`) and optional `openside_alloc(len)` / `openside_exec(ptr, len)` linear-memory calls. |

### Secondary Trade-Offs & Mitigations

* **Gateway AI inference vs. `StandbySandbox` 1500ms/10s timeouts:** Real LLM HTTP inference cannot run inside a 1500ms JS `node:vm` sandbox. `OpenSideGateway` routes explicit opt-in `--upstream <url>` loopback HTTP inference (`node:http`) through dedicated streaming upstream timeouts while keeping `allowedOrigins`, Bearer/API-key auth, and payload size bounds enforced, and keeps JS/WASM shards inside `StandbySandbox` / `WasmEngine`.
* **LAN discovery vs. OS mDNS collisions & offline tests:** Binding UDP port `5353` on `224.0.0.251` collides with OS mDNS daemons (Bonjour, Avahi, Windows mDNSResponder), and unconditional socket discovery in `ComputeSea.start()` breaks isolated unit tests. SCS-002 uses site-local multicast `239.255.79.83:41234` (configurable) in `balanced` mode only, and defaults `autoDiscover: false` in `ComputeSea` (`true` in `open-side up` under `balanced` preset).

### Ideal Final Result (IFR)

Running `npx open-side up` on Windows, macOS, or Linux (`Node >= 18`, zero external packages) launches a host-safe compute node that enforces schedule, battery, thermal, bandwidth, and foreground responsiveness limits; discovers LAN or private-mesh peers opt-in under `local`, `balanced`, or `strict` Privacy Shield; traverses symmetric NATs via blinded `Duplex` relays; executes JS, WASI Preview 1 binaries, multi-stage DAGs, and opt-in local LLM/MCP workflows with cryptographic PoC and optional 2-of-3 quorum verification; and persists signed ledger state across restarts without exposing raw hardware specs, unencrypted payloads, or `strict` peer IPs.

---

## Goals vs. Non-Goals

* **In-Scope Goals:**
  * Diagnose and fix the root cause of `F32.02` (`test/m6_ledger_e2e.test.js:1235`) so both `npm test` and `npm run test:ci` pass 100%.
  * Preserve `dependencies: {}` and `devDependencies: {}` (`npm run verify:deps`) and `engines.node >= 18.0.0`.
  * Update `types/index.d.ts` inside every work package so `npm run test:types` passes continuously.
  * Forward full `guardrails` (`schedule`, `maxUploadKbps`, `maxDownloadKbps`, `thermal`, `power`, `gameMode`) into `GridRouter` and `addLocalWorker()`, wire `GridRouter.consumeBandwidth()` in `P2PNode`, and enforce `isWithinSchedule()` + `idleOnly` + thermal/power/event-loop gating in `canAcceptShard()`.
  * Wire replica-qualified (`${shardId}#r${index}`) 2-of-3 `evaluateConsensus()`, `triggerEndgame()`, `'cancelShard'` sandbox abortion, `quorumFallback: 'fail' | 'best-effort'`, and straggler escrow release.
  * Persist and reload `ProofOfComputeLedger` state automatically in OS AppData (`ledger.json`) using `exportState()` and `ProofOfComputeLedger.fromState()`.
  * Implement `ComputeSea.submitDAG()` (supporting JS `taskCode`, `wasmBinary` stages, and sandboxed-string or trusted-callback `reduceFn`), `BlindedRelayServer`/`BlindedRelayClient` (`src/transport/relay.js`), `CapabilityGossip` (`src/gossip.js`), and opt-in `balanced` LAN multicast (`239.255.79.83:41234`) + STUN/DHT wiring.
  * Support lazy `node:wasi` Preview 1 (`_start()` `stdin`/`stdout` JSON and `openside_alloc`/`openside_exec`) in both `WasmEngine` and `WasmWorkerPool` (`caps.wasi`).
  * Upgrade `OpenSideGateway` with `POST /v1/responses` (bounded 256-entry LRU `previous_response_id`), explicit opt-in loopback `--upstream <url>` inference proxy, and `OpenSideMcpServer` (`src/mcp.js`, `stdio` + `POST /mcp`).
  * Deliver CLI commands (`run`, `peers`, `ledger`, `bench`, `relay`, `mcp`, `service`), `OpenSideUI` updates, and `docs/specs/SCS-002-protocol.md` within this swarm's immediate execution (`WP-1` through `WP-4`).
* **Out-of-Scope Non-Goals:**
  * Requiring external npm dependencies, native C++/Rust binaries, or WASI 0.2 WIT transpilers.
  * Requiring `node:quic` on Node 18–24 (deferred to Wave-2 optional Node `>= 25` adapter).
  * Implementing pure-JS tensor weight sharding over RDMA/CUDA or launching an on-chain blockchain token.
  * Adding redundant top-level `capabilities` or `config` CLI commands (`open-side info` and `open-side up`/`ui` already cover them).
  * Shipping browser WebRTC DataChannel peers or multi-node chaos/soak suites in v1.1 (staged in Wave-2 for GPT/Codex).

---

## Alternatives Weighed

1. **Require WASI 0.2 (`jco`) and `node:quic` in v1.1:**
   * *Rejected by architect:* Violates zero external dependencies (`verify:deps`) and `engines.node >= 18.0.0`. Lazy `node:wasi` (`preview1`) plus `net.Socket`/WSS/`Duplex` preserves Node 18 compatibility while supporting Node 20+ WASI out of the box.
2. **Use `224.0.0.251:5353` for custom LAN discovery frames:**
   * *Rejected by architect:* Collides with OS mDNS services on Windows, macOS, and Linux unless speaking full RFC 6762 DNS-SD. Site-local `239.255.79.83:41234` avoids port conflicts completely.
3. **Anonymous bearer-cash vouchers in `ProofOfComputeLedger` for blinded relays:**
   * *Rejected by architect:* `ProofOfComputeLedger.verifyAndSettle()` requires funded accounts (`requesterId`, `workerId`, `shardId`, `proofOfCompute`), and relays do not hold requester-worker ECDH session keys. Token-scoped `Duplex` splicing with rate limits and periodic atomic settlement via a new `ProofOfComputeLedger.transfer()` method (`src/ledger.js`) avoids inventing unverified e-cash cryptography while keeping balance conservation intact.
4. **Support only custom `openside_alloc`/`openside_exec` exports in WASI:**
   * *Rejected by architect:* Breaks unmodified WASI Preview 1 binaries compiled to `_start()`. Supporting `_start()` (`stdin`/`stdout` JSON) alongside optional `openside_alloc`/`openside_exec` keeps ecosystem compatibility and low-overhead reuse.

---

## Key Decisions & Staging for Next Steps

### Resolved Architecture Decisions

1. **Ledger Persistence & Quorum Consensus (`src/ledger.js`, `src/index.js`, `src/router.js`, `src/node.js`):**
   * `resolveStatePaths()` (`src/config.js`) adds `ledgerFile` (`ledger.json`). On startup/teardown, `ComputeSea` loads and persists state via `ProofOfComputeLedger.exportState()` and `ProofOfComputeLedger.fromState()` (verifying signatures and `verifyAuditLog()`).
   * `submitWorkload()` supports `verifyMode: 'poc' | 'quorum'` (`quorumSize = 3`, `quorumFallback: 'fail' | 'best-effort'`) and `speculativeEndgame`. Replicas carry `${shardId}#r${index}` IDs; `triggerEndgame()` emits `CANCEL`; `_bindWorkerP2P()` and `_handleShardDispatch()` handle `'cancelShard'` to abort active sandbox/WASM jobs and release unused straggler escrow.
2. **Guardrails & Bandwidth Enforcement (`src/config.js`, `src/router.js`, `src/node.js`, `bin/open-side.js`):**
   * `ComputeSea` and `addLocalWorker()` forward full `guardrails` (`schedule`, `maxUploadKbps`, `maxDownloadKbps`, `thermal`, `power`, `gameMode`) into `GridRouter`; `open-side up` enables `checkHostTelemetry: true` on its local worker.
   * `power` defaults to `{ pauseOnBattery: false, minBatteryPct: 25 }`; `schedule.idleOnly` uses a cached best-effort OS idle/event-loop/CPU heuristic; `canAcceptShard()` gates on `isWithinSchedule()` plus cached (5–10s TTL, 500ms timeout) thermal, power, GPU, and `monitorEventLoopDelay()` probes; `P2PNode` enforces `GridRouter.consumeBandwidth()` / `canConsumeBandwidth()`.
3. **Blinded Relay, Gossip & Opt-In Discovery (`src/transport/relay.js`, `src/gossip.js`, `src/node.js`, `src/ledger.js`, `src/index.js`):**
   * `BlindedRelayServer` / `BlindedRelayClient` splice worker and requester streams via signed/opaque `relayToken`s into a `node:stream.Duplex` attached via `P2PNode.attachTransportStream(duplex, opts)` / `connect({ stream })` so `P2PNode` runs standard ECDH/HKDF/AES-GCM unmodified, enforcing TTL, max frame size, sliding-window `maxBytesPerMin`, and optional settlement via `ProofOfComputeLedger.transfer(fromId, toId, amount, meta)` (atomic `BigInt` debit+credit with `verifyAuditLog()` schema support in `src/ledger.js`).
   * `CapabilityGossip` (`src/gossip.js`) uses LWW-Set over `P2PStream` in `balanced` mode only. `ComputeSea` accepts `autoDiscover` (default `false` in constructor, `true` in `open-side up` when `balanced`), using site-local `239.255.79.83:41234` multicast alongside `StunClient` and `KademliaDHT`.
4. **DAG Scheduler, Dual-ABI WASI & Gateway/MCP (`src/index.js`, `src/router.js`, `src/wasm.js`, `src/gateway.js`, `src/mcp.js`):**
   * `ComputeSea.submitDAG(dagSpec, options)` validates DAG topology fail-closed, scores peers via `scoreStagePlacement()`, supports both JS `taskCode` and `wasmBinary` stages, and runs `reduceFn` either as an AST-validated sandboxed string or an explicit trusted in-process callback.
   * `WasmEngine` and `WasmWorkerPool` probe `node:wasi` lazily (`caps.wasi` in `ComputeSea.getCapabilities()`, fail-closed on unflagged Node 18) and support both `_start()` (`stdin`/`stdout` JSON via numeric pipe/temp FDs cleaned up in `finally` or wrapped `wasiImport.fd_read`/`fd_write`, `preopens: {}`, `env: {}`) and `openside_alloc`/`openside_exec`.
   * `OpenSideGateway` adds `POST /v1/responses` (with a bounded 256-entry LRU `previous_response_id` store), explicit opt-in `--upstream <url>` loopback proxy (`node:http`), and `OpenSideMcpServer` (`src/mcp.js`, `stdio` + `POST /mcp`).
5. **CLI, UI & `SCS-001` Compatibility (`bin/open-side.js`, `src/ui.js`, `types/index.d.ts`, `docs/specs/SCS-002-protocol.md`):**
   * `bin/open-side.js` adds `run`, `peers`, `ledger`, `bench`, `relay`, `mcp`, and `service` (`systemd`, `launchd`, Windows Task/Service wrapper).
   * `OpenSideUI` adds guardrail, quorum, relay, and Gateway/MCP status cards using `textContent`/DOM node creation for dynamic data while preserving XML-escaped `renderInviteSvgCard()` for `#svgWrap`, strict loopback binding, Host/Origin pinning, and CSP.
   * Existing `config.json` (`version: 1`), `.osmesh` (`version: 1`), and `SCS-001` peers remain interoperable via `normalizeGuardrails()` defaults and flat-PoC fallback when capabilities omit `dag`/`wasi`.

### Staged Work Packages

#### Immediate Execution in This Swarm (WP-1 through WP-4)
Every work package below must update `types/index.d.ts` for any added public symbols so `npm run test:types` stays green alongside `npm run check`, `npm run verify:deps`, `npm test`, and `npm run test:ci`.

* **WP-1 — Root-Cause Fix (`F32.02`), Guardrail Forwarding, Consensus & Ledger Persistence:**
  * Inspect the exact failure reason in `test/m6_ledger_e2e.test.js:1235` (`F32.02`) under parallel `npm test` and fix the root cause.
  * Forward full `guardrails` to `GridRouter` and `addLocalWorker()`, wire `isWithinSchedule()`, `GridRouter.consumeBandwidth()` in `P2PNode`, `ProofOfComputeLedger.fromState()` AppData persistence (`ledger.json`), replica-qualified quorum consensus (`${shardId}#r${index}`, `quorumFallback`), and `'cancelShard'` sandbox/WASM abort handling.
* **WP-2 — Host Guardrail Probes, Blinded Relay, Gossip & Opt-In Discovery:**
  * Implement cached thermal, `power` (`pauseOnBattery: false, minBatteryPct: 25`), GPU, `idleOnly`, and `monitorEventLoopDelay()` probes in `src/router.js` / `src/config.js`.
  * Implement `src/transport/relay.js` (`Duplex` tunnel + token/rate limits), `P2PNode.attachTransportStream()` / `connect({ stream })` in `src/node.js`, `ProofOfComputeLedger.transfer()` + `verifyAuditLog()` schema update in `src/ledger.js`, `src/gossip.js` (`balanced` only), and opt-in (`autoDiscover`) `239.255.79.83:41234` multicast + STUN/DHT wiring in `src/index.js` / `src/node.js`.
* **WP-3 — DAG Scheduler, Lazy WASI Preview 1 & AI/MCP Gateway:**
  * Implement `ComputeSea.submitDAG()` (JS + `wasmBinary` stages, sandboxed or trusted `reduceFn`) in `src/index.js` / `src/router.js`.
  * Implement lazy `node:wasi` (`caps.wasi`, `_start()` + `openside_alloc`/`openside_exec`) in `WasmEngine` and `WasmWorkerPool` (`src/wasm.js`).
  * Implement `POST /v1/responses` (256-entry LRU), opt-in `--upstream <url>` loopback proxy, and `src/mcp.js` (`stdio` + `POST /mcp`) in `src/gateway.js`.
* **WP-4 — CLI Expansion, UI Upgrade, `SCS-002` Spec & Final Verification:**
  * Add `run`, `peers`, `ledger`, `bench`, `relay`, `mcp`, and `service` to `bin/open-side.js` (`checkHostTelemetry: true` and `autoDiscover: true` in `up`).
  * Update `OpenSideUI` (`src/ui.js`) cards and author `docs/specs/SCS-002-protocol.md` + `docs/designs/SITEMAP.md`.
  * Run full `npm run check`, `npm run verify:deps`, `npm run test:types`, `npm test`, and `npm run test:ci`.

#### Wave-2 Follow-On Tasks (GPT / Codex Agent Handoff)
Once WP-1 through WP-4 pass all verification gates, hand off Wave-2 extensions to a GPT/Codex agent:
1. **Browser WebRTC DataChannel Bridge (`src/transport/webrtc.js`):** Zero-dependency DTLS/ICE signaling and DataChannel transport adapter so browser tabs can join `balanced`/`strict` meshes as constrained WASM workers.
2. **Optional Node `>= 25` QUIC Adapter (`src/transport/quic.js`):** Feature-detected `--experimental-quic` transport fallback behind capability flags without breaking Node 18–24.
3. **Multi-Node Chaos, Soak & Latency Benchmark Suite:** Automated packet-loss, NAT-churn, adversarial dissenter, and long-running memory-leak soak benchmarks extending `open-side bench`.
4. **Release & Zero-Dependency SBOM Packaging:** Deterministic npm tarball verification, cross-OS service smoke validation, and native `node:*` provenance manifest generation.
