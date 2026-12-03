# SCS-002: Opportunistic DAG Compute, Blinded Relay, and AI/WASI Mesh

**Status:** Standard Track (v1.1) — Backward-compatible extension to [SCS-001](./SCS-001-protocol.md)  
**Dependency Policy:** Zero external runtime or dev dependencies (`node:*` core modules only; `Node.js >= 18.0.0`)

---

## 1. Scope & Subsystem Additions

SCS-002 extends the Single Compute Sea (`SCS-001`) architecture with opportunistic host protection, multi-stage DAG execution, Byzantine quorum verification with speculative endgame cancellation, blinded `Duplex` relay tunneling, privacy-preserving capability gossip, opt-in site-local LAN discovery, dual-ABI WASI Preview 1 execution, persistent hash-chained ledger accounting, and OpenAI Responses / Model Context Protocol (MCP) surfaces.

### New & Extended Subsystems
1. **Opportunistic Guardrails & Scheduling**: `src/config.js` (`DEFAULT_GUARDRAILS`, `normalizeGuardrails`, `resolveStatePaths`), `src/router.js` (`GridRouter`), `src/index.js` (`ComputeSea.submitDAG`, `ComputeSea.submitWorkload`).
2. **Blinded Relay, Gossip & LAN Discovery**: `src/transport/relay.js` (`BlindedRelayServer`, `BlindedRelayClient`, `RelayTunnelStream`, `verifyRelayReceipt`), `src/gossip.js` (`CapabilityGossip`), `src/node.js` (`P2PNode.attachTransportStream`, `LanDiscovery`, `BandwidthLimitError`).
3. **Ledger Persistence & Transfers**: `src/ledger.js` (`ProofOfComputeLedger.transfer`, `RELAY_SETTLEMENT` / `TRANSFER` audit chaining), `src/index.js` (`ComputeSea.loadLedger`, `ComputeSea.saveLedger`).
4. **Dual-ABI WASI Preview 1 & Cancellation**: `src/wasm.js` (`isWasiAvailable`, `WasmEngine`, `WasmWorkerPool`).
5. **AI Gateway & MCP Server**: `src/gateway.js` (`OpenSideGateway` `/v1/responses`, `upstreamUrls`, `/mcp`), `src/mcp.js` (`OpenSideMcpServer`).
6. **CLI & Control Center**: `bin/open-side.js` (`run`, `peers`, `ledger`, `bench`, `relay`, `mcp`, `service`), `src/ui.js` (`OpenSideUI`).

---

## 2. Host Guardrails & Privacy-Preserving Telemetry

### 2.1 Extended Guardrail Schema (`src/config.js`)
`DEFAULT_GUARDRAILS` and `normalizeGuardrails()` extend the SCS-001 baseline with:
- **Schedule**: `schedule: { enabled: false, startHour: 22, endHour: 7, idleOnly: true }` (checked via `isWithinSchedule()` and cached idle probes / event-loop heuristic).
- **Thermal**: `thermal: { enabled: true, maxTempC: 80 }` (clamped `30..115` °C).
- **Power**: `power: { pauseOnBattery: false, minBatteryPct: 25 }` (clamped `5..95` %).
- **Game / Foreground Mode**: `gameMode: { enabled: true, maxEventLoopDelayMs: 50, maxGpuUtilRatio: 0.30, processWatchlist: [] }` (`processWatchlist` capped at 64 sanitized entries).
- **Bandwidth Caps**: `maxUploadKbps` and `maxDownloadKbps` (default `0` = uncapped; enforced in `GridRouter` token buckets and `P2PNode.bandwidthLimiter`, throwing `BandwidthLimitError`).

### 2.2 Non-Blocking Cached Probes & Quantized Public Telemetry (`src/router.js`)
- `GridRouter.refreshHostProbes()` runs cached (7.5s default TTL, 500ms timeout, fail-open when OS tools are absent) OS probes for thermal sensors, battery/AC state, GPU utilization, `processWatchlist` matches, and user idle seconds, paired with `node:perf_hooks.monitorEventLoopDelay()`.
- `GridRouter.canAcceptShard()` evaluates CPU/memory ceilings plus schedule (`OUTSIDE_SCHEDULE`, `SCHEDULE_USER_ACTIVE`), power (`POWER_ON_BATTERY`, `BATTERY_LOW`), thermal (`THERMAL_THROTTLED`), and game-mode (`GAME_MODE_ACTIVE`, `GPU_BUSY`, `EVENT_LOOP_LAG`) gates.
- Raw sensor values MUST NOT leave the host. `GridRouter.getPublicTelemetry()` exposes ONLY quantized buckets:
  - `tier`: `'TIER_1' | 'TIER_2' | 'TIER_3'`
  - `loadBucket`: `'LOW' | 'MEDIUM' | 'HIGH' | 'UNKNOWN'`
  - `memBucket`: `'LOW' | 'MEDIUM' | 'HIGH' | 'UNKNOWN'`
  - `thermalBucket`: `'COOL' | 'WARM' | 'HOT' | 'UNKNOWN'`
  - `powerBucket`: `'AC' | 'BATTERY_OK' | 'BATTERY_LOW' | 'UNKNOWN'`
  - `standbyReady` (`boolean`), `loadShedState` (`string`)

---

## 3. Quorum Consensus, Speculative Endgame & DAG Scheduling

### 3.1 Replica-Qualified Quorum (`ComputeSea.submitWorkload`)
- `submitWorkload(code, data, options)` accepts `verifyMode: 'poc' | 'quorum'` (default `'poc'`), `quorumSize` (default `3`), `quorumFallback: 'fail' | 'best-effort'` (default `'fail'`), and `speculativeEndgame` (defaults to `true` when `verifyMode === 'quorum'`).
- Each redundant replica uses a replica-qualified shard ID (`${shardId}#r${index}`) so `GridRouter` and `ProofOfComputeLedger` isolate dispatch tracking and escrow reservations per replica.
- Once `GridRouter.evaluateConsensus()` reaches majority agreement, `GridRouter.triggerEndgame()` identifies straggler peers and `ComputeSea` dispatches `CANCEL` (`P2PNode.sendCancelShard()`). Worker nodes handle `'cancelShard'` / `'CANCEL'` via `AbortController` to abort active `StandbySandbox` / `WasmEngine` executions and release unused straggler escrow.

### 3.2 Multi-Stage DAG Execution (`ComputeSea.submitDAG`)
- `submitDAG(dagSpec, options)` validates stage IDs, dependencies, cycle freedom, and depth bounds (`maxDepth` default `32`, `maxStages` default `256`) fail-closed before execution.
- Stages support JavaScript `taskCode` (pre-validated via `StandbySandbox.validateTaskCode`) and WebAssembly `wasmBinary` (`mode: 'raw' | 'wasi-preview1'`).
- `GridRouter.scoreStagePlacement(stage, peer)` ranks eligible peers by reputation, capacity, estimated split transfer cost (`RTT` + payload bytes), and `CheckpointManager` / model locality affinity.
- Optional `reduceFn` runs either as an AST-validated sandboxed string or an explicit in-process callback.

---

## 4. Blinded Relay, Capability Gossip & LAN Discovery

### 4.1 Blinded `Duplex` Relay (`src/transport/relay.js` & `src/node.js`)
- `BlindedRelayServer` binds TCP or IPC and exposes a binary frame protocol (`RELAY_FRAME_TYPES`: `CTRL_REGISTER`, `CTRL_REGISTER_ACK`, `CTRL_DIAL`, `CTRL_DIAL_ACK`, `CTRL_OPEN`, `DATA`, `FIN`, `RST`, `CTRL_UNREGISTER`, `CTRL_ERROR`).
- Workers register an opaque `relayToken` via `BlindedRelayClient.registerWorker()` with bounded TTL (`defaultTtlMs`, capped by `maxTtlMs`), `maxConcurrentStreams`, `maxFrameSize`, and sliding-window `maxBytesPerMin`.
- Requesters call `BlindedRelayClient.dial({ relayToken })` to obtain a `RelayTunnelStream` (`node:stream.Duplex`) spliced directly to the worker.
- Both sides pass the `Duplex` into `P2PNode.attachTransportStream(duplex, opts)` / `P2PNode.connect({ stream })`. `P2PNode` runs unmodified ECDH/X25519 + Ed25519 + HKDF-SHA512 + AES-256-GCM end-to-end inside the tunnel; the relay never sees inner plaintext or session keys.
- `BlindedRelayServer.createSettlementReceipt()` issues Ed25519-signed byte-metered receipts verified with `verifyRelayReceipt(receipt, publicKey?)`.

### 4.2 Capability Gossip (`src/gossip.js`)
- `CapabilityGossip` implements a bounded LWW-Element-Set CRDT over `P2PStream` (`STREAM_FLAG_MSG`, message kind `'CAP_GOSSIP_SYNC'`).
- **Privacy Shield Gate:** Active ONLY when `privacyMode === 'balanced'`. Disabled fail-closed in `'local'` and `'strict'`.
- `sanitizeCapabilities()` strips all raw hardware fields and permits only `QUANTIZED_CAPABILITY_KEYS`: `tier`, `loadBucket`, `memBucket`, `thermalBucket`, `powerBucket`, `models`, and `relayReady`.

### 4.3 Opt-In Site-Local LAN Discovery (`src/node.js`)
- `LanDiscovery` uses UDP multicast on `239.255.79.83:41234` by default (`DEFAULT_LAN_MULTICAST_ADDR`, `DEFAULT_LAN_MULTICAST_PORT`). Port `5353` (OS mDNS) is explicitly rejected with a `RangeError`.
- Active ONLY in `'balanced'` mode and ONLY when opted in (`autoDiscover: true` in `ComputeSea`, enabled automatically by `open-side up` when the active preset is `'balanced'`).

---

## 5. Ledger Persistence & Atomic Transfers (`src/ledger.js`, `src/index.js`)

- `resolveStatePaths()` adds `ledgerFile` (`ledger.json`) in OS AppData.
- `ComputeSea.loadLedger()` and `ComputeSea.saveLedger()` persist and reload signed snapshots atomically via `ProofOfComputeLedger.exportState()` and `ProofOfComputeLedger.fromState()`, verifying `verifyAuditLog()` fail-closed (enabled automatically when `persistLedger: true`).
- `ProofOfComputeLedger.transfer(fromId, toId, amount, meta)` executes atomic `BigInt` micro-credit transfers (`scale = 1e6`) supporting `'TRANSFER'` and `'RELAY_SETTLEMENT'` hash-chained entries (with optional Ed25519 `receipt` verification and idempotency/nonce replay protection), validated by `verifyAuditLog()`.

---

## 6. Dual-ABI WASI Preview 1 & Cancellation (`src/wasm.js`)

- `isWasiAvailable()` lazily probes `require('node:wasi')` inside `try/catch` so Node 18 without `--experimental-wasi-unstable-preview1` never crashes on load (`ComputeSea.getCapabilities().wasi` reflects availability).
- Both `WasmEngine` and `WasmWorkerPool` accept `mode: 'raw' | 'wasi-preview1'`.
- WASI Preview 1 enforces `preopens: {}` and `env: {}` (no host filesystem or environment exposure) and wraps `wasiImport.fd_read`, `fd_write`, and `fd_fdstat_get` in memory with bounded 4 MB stdout/stderr limits.
- Supports two ABIs:
  1. **Standard WASI `_start()` (`wasi-stdio-json`)**: Passes JSON `stdin` via fd `0` and parses JSON `stdout` from fd `1`.
  2. **Linear-memory JSON ABI (`openside-linear-json`)**: Calls `openside_alloc(len)` and `openside_exec(ptr, len)` (with optional `openside_result_len()` and `openside_free(ptr, len)`).
- Supports cooperative/preemptive cancellation via `cancel(execId, reason)` and `AbortSignal`.

---

## 7. AI Gateway (`/v1/responses`, Upstream Proxy) & MCP (`src/gateway.js`, `src/mcp.js`)

- **`POST /v1/responses`**: OpenAI Responses API endpoint supporting JSON and SSE streaming, plus stateful `previous_response_id` chaining via a bounded 256-entry LRU store (`MAX_RESPONSE_HISTORY`, `OpenSideGateway.getResponseHistorySize()`).
- **Opt-In Local LLM Upstream Proxy**: `OpenSideGateway` accepts `upstreamUrls` / `upstream` / `upstreamUrl`, validated via `validateUpstreamUrl()` to allow loopback hosts (`isLoopbackHost`) or explicitly `allowedUpstreamHosts` without embedded credentials. Upstream HTTP calls use `node:http`/`node:https` with `upstreamTimeoutMs` (default `120000ms`), bypassing the short VM shard timeout.
- **Model Context Protocol (`OpenSideMcpServer`)**: Zero-dependency JSON-RPC 2.0 server (`MCP_PROTOCOL_VERSION = '2024-11-05'`) supporting `initialize`, `notifications/initialized`, `ping`, `tools/list`, and `tools/call` over both `stdio` (`startStdio`) and HTTP (`POST /mcp` via `handleHttpRequest`), exposing 6 tools: `openside_status`, `openside_capabilities`, `openside_peers`, `openside_run`, `openside_ledger`, and `openside_bench`.

---

## 8. SCS-001 Interoperability

- Existing `config.json` (`version: 1`) and `.osmesh` (`version: 1`) manifests remain valid; `normalizeGuardrails()` fills missing SCS-002 nested blocks (`thermal`, `power`, `gameMode`) with safe defaults.
- Peers without `dag`, `quorum`, `wasi`, `relay`, or `mcp` capability flags remain compatible with standard `SCS-001` `submitWorkload(..., { verifyMode: 'poc' })` PoC dispatch.
