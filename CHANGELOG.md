# Changelog

All notable changes to **Open-Side (Single Compute Sea Protocol)** are documented in this file.

## [1.1.0] - 2026-12-03

### Added
- **SCS-002 Protocol Specification (`docs/specs/SCS-002-protocol.md`)**: Backward-compatible v1.1 extension defining opportunistic host protection, multi-stage DAG scheduling, Byzantine quorum + speculative endgame, blinded `Duplex` relay tunneling, `CapabilityGossip`, opt-in LAN discovery, dual-ABI WASI Preview 1, persistent ledger accounting, `/v1/responses`, and MCP.
- **7 Production CLI Commands (`bin/open-side.js`)**: Added `run` (JS/WASM/WASI/DAG with `--verify poc|quorum`), `peers` (`--discover`, `--ready-only`), `ledger` (`status`, `verify`, `export`, `transfer`), `bench`, `relay`, `mcp` (`stdio` & loopback HTTP `/mcp`), and `service` (`render`, `install`, `uninstall`, `status` for `systemd`, `launchd`, and `windows`).
- **Opportunistic Host Guardrails (`src/config.js`, `src/router.js`)**: Added `thermal`, `power` (`pauseOnBattery: false, minBatteryPct: 25`), `gameMode` (`maxEventLoopDelayMs`, `maxGpuUtilRatio`, `processWatchlist`), `schedule.idleOnly`, and cached non-blocking OS probes (`refreshHostProbes()`), exposing only quantized `thermalBucket` and `powerBucket` in public telemetry.
- **Multi-Stage DAG & 2-of-3 Speculative Endgame (`src/index.js`, `src/router.js`)**: Added `ComputeSea.submitDAG()` with cycle/depth validation and `scoreStagePlacement()` locality scoring, plus replica-qualified quorum consensus (`${shardId}#r${index}`, `quorumFallback: 'fail' | 'best-effort'`) and `CANCEL` / `'cancelShard'` straggler abort with escrow release.
- **Blinded Relay, LWW Gossip & Opt-In LAN Discovery (`src/transport/relay.js`, `src/gossip.js`, `src/node.js`)**: Added `BlindedRelayServer`, `BlindedRelayClient`, `RelayTunnelStream`, `verifyRelayReceipt`, `P2PNode.attachTransportStream(duplex)`, `CapabilityGossip` (`balanced` mode only), and `LanDiscovery` (`239.255.79.83:41234`, explicitly rejecting OS mDNS port `5353`).
- **Persistent Ledger & Atomic Transfers (`src/ledger.js`, `src/index.js`, `src/config.js`)**: Added `resolveStatePaths().ledgerFile`, `ComputeSea.loadLedger()` / `saveLedger()` (`exportState()` / `fromState()` + `verifyAuditLog()`), and `ProofOfComputeLedger.transfer()` supporting `'TRANSFER'` and `'RELAY_SETTLEMENT'` hash-chained entries.
- **Dual-ABI WASI Preview 1 (`src/wasm.js`)**: Added lazy `node:wasi` (`isWasiAvailable()`, safe on unflagged Node 18), isolated `preopens: {}` & `env: {}` across `WasmEngine` and `WasmWorkerPool` for both `_start()` (`stdin`/`stdout` JSON) and `openside_alloc`/`openside_exec` linear-memory ABI, plus `cancel()` / `AbortSignal`.
- **AI Gateway `/v1/responses`, Upstream Proxy & Native MCP (`src/gateway.js`, `src/mcp.js`)**: Added OpenAI `POST /v1/responses` (with bounded 256-entry LRU `previous_response_id`), opt-in loopback `--upstream` proxy (`validateUpstreamUrl()`), and `OpenSideMcpServer` (`stdio` + `POST /mcp` exposing 6 MCP tools).
- **Upgraded Control Center (`src/ui.js`)**: Added host guardrail/probe cards, quorum consensus metrics, relay/discovery status, and Gateway/MCP/WASI capability telemetry with deep-merged `/api/config/guardrails`.
- **Competitive Benchmark & EGM Artifacts**: Added `docs/reports/competitive-benchmark-2026.md`, `concepts_brief.md`, and `docs/reports/scs-002-goldfish-review.md`.

### Changed & Fixed
- **Parallel Test Stability (`F32.02`)**: Forwarded `defaultShardTimeoutMs` (`10000ms`) into `StandbySandbox` instances in `ComputeSea` and `addLocalWorker()`, fixed `dispatchEpoch` capture across epoch rotation, and synchronized `P2PNode` bandwidth limiting (`BandwidthLimitError`) with `GridRouter`.
- **Hardened Transport, UI & Daemon Boundaries**: Enforced `requireEphemeralKey` in `strict` mode (`src/node.js`), tightened loopback `Host`/`Origin` pinning and `textContent` DOM updates (`src/ui.js`), eliminated unsigned invite fallback, sanitized `systemd` unit fields, and verified full `types/index.d.ts` parity (`npm run test:types`).
- **GitHub Automation**: Added tag-driven release workflow (`.github/workflows/release.yml`), expanded CI smoke tests, and tailored issue/PR templates.

## [1.0.0] - 2026-11-26

### Added
- **1-Command Launch & Control (`bin/open-side.js`)**: Added `open-side up`, `open-side ui`, `open-side join`, `open-side invite`, and `open-side doctor` commands for instant zero-config onboarding.
- **Local Web Control Center (`src/ui.js`)**: Zero-dependency `node:http` + SSE (`/api/events`) dashboard bound strictly to loopback (`127.0.0.1`), protected by `Host`/`Origin` pinning and a per-session CSPRNG token with Pause/Resume, Emergency Kill Switch, CPU/RAM/Bandwidth sliders, Privacy Shield switcher, sandbox guarantee badges, and `openside://` / `.osmesh` invite tools.
- **Privacy Shield Presets & OS AppData Config (`src/config.js`)**: Added `local`, `balanced`, and `strict` presets, normalized resource/bandwidth/schedule guardrails, and OS-native state storage (`%APPDATA%/open-side`, `~/.config/open-side`, `~/Library/Application Support/open-side`).
- **SCS-001 Protocol Specification (`docs/specs/SCS-001-protocol.md`)**: Formal international specification covering wire framing, cryptographic handshakes, privacy presets, `openside://` invite URIs, `.osmesh` descriptors, and sandbox isolation.

### Changed
- **ComputeSea Orchestrator (`src/index.js`)**: Forwarded `nodeId`, `maxCpuThreshold`, `minFreeMemRatio`, and `privacyPreset`; eliminated throwaway `MeshCryptoEngine` allocation; removed `getCapabilities()` dead checks and duplicate `unref()`; isolated `cancelWorkload()` to target workloads; coalesced `gracefulTeardown()` signals; enforced explicit session HMAC secrets for local/simulation PoC signing (never `publicKey`); added `pause()`, `resume()`, `emergencyKill()`, `createInvite()`, `joinMesh()`, and `getPublicTelemetry()`.
- **Cluster Daemon (`src/daemon.js`)**: Moved default PID/log paths to OS AppData; added cross-process local IPC control server (`queryStatus()` / `stopRunning()`); wired `enableGateway` with `enableLedger: true` and cluster-backed execution; fixed multi-SIGINT force-exit handler.
- **AI HTTP Gateway (`src/gateway.js`)**: Dynamic version from `package.json`; removed wildcard `*` CORS default (requires `allowedOrigins` or `apiKey`); added `req.destroy()` on `413` and abort/close guards across all endpoints; upgraded chat/messages formatting from real `ComputeSea` execution results.
- **TypeScript Definitions (`types/index.d.ts`) & Verification (`package.json`)**: Aligned declarations across all modules and replaced the `test:types` existence stub with runtime export/method signature checks.
- **Repository Hygiene**: Removed duplicate `verified_release/` snapshot (eliminating double-counted test runs) and archived `v0.9.0` audit report under `docs/reports/v0.9.0-audit.md`.

## [0.9.1-beta] - 2026-11-18
- Added CLI binary (`bin/open-side.js`), TypeScript definitions (`types/index.d.ts`), and EGM design specifications (`docs/designs/`).

## [0.9.0-beta] - 2026-11-14
- Initial public beta featuring `ComputeSea`, `GridRouter`, `MeshCryptoEngine`, `StandbySandbox`, `P2PNode`, `ProofOfComputeLedger`, `CheckpointManager`, `KademliaDHT`, `WasmEngine`, `OpenSideDaemon`, `OpenSideGateway`, `StunClient`, and `WebSocketServer`.
