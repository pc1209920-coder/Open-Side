# Design Specification: CLI, Web Control Center & TypeScript Type System

## 1. Objectives

Provide instant zero-configuration onboarding (`open-side up`), secure local visual control (`OpenSideUI`), portable mesh invitations (`openside://` & `.osmesh`), full SCS-002 CLI execution/operations (`run`, `peers`, `ledger`, `bench`, `relay`, `mcp`, `service`), and verified TypeScript coverage (`types/index.d.ts`).

## 2. CLI Commands (`bin/open-side.js`)

| Command | Purpose & Key Flags |
| :--- | :--- |
| `open-side up` | Starts `ComputeSea` (with `autoDiscover` enabled in `balanced` mode and `checkHostTelemetry: true` on local worker), optional `OpenSideGateway`, and `OpenSideUI` (`--preset`, `--join`, `--gateway`, `--gateway-port`, `--port`, `--ui-port`, `--ipc`, `--no-ui`, `--no-open`, `--json`) |
| `open-side run [file\|code]` | Executes JS (`--code`), raw WASM (`--wasm`, `--wasm-base64`, `--export`, `--args`), WASI Preview 1 (`--wasi` / `--mode wasi-preview1` / `--runtime wasi`, `--stdin`), or DAG (`--dag`, `--dag-json`) workloads with `--verify poc\|quorum` (`--quorum-size`, `--quorum-fallback`, `--workers`, `--chunk-size`, `--timeout`, `--p2p`, `--json`) |
| `open-side peers` | Inspects daemon status and active mesh peers (`--ui-url`, `--ui-port`, `--token`, `--ready-only`), or performs opt-in `balanced` LAN discovery (`--discover`/`--lan`, `--multicast`, `--multicast-port`, `--timeout`, `--json`) |
| `open-side ledger <action>` | Manages persisted `ledger.json`: `status`, `verify` (`--require-signature`), `export` (`--out`), and `transfer` (`--from`, `--to`, `--amount`, `--type`, `--idempotency-key`, `--nonce`, `--receipt`, `--verify-receipt`) with `--file`/`--ledger`, `--data-dir`, `--json` |
| `open-side bench` | Runs local WASM (raw), JS Sandbox, and Crypto + PoC micro-benchmarks and checks WASI Preview 1 availability (`--iterations`/`-n`, `--json`) |
| `open-side relay` | Launches a `BlindedRelayServer` (`--host`, `--port`/`-p`, `--ipc`, `--max-streams`, `--max-bytes-per-min`, `--ttl`, `--cost-per-byte`, `--duration`, `--json`) |
| `open-side mcp` | Starts `OpenSideMcpServer` over `stdio` (default) or loopback HTTP (`--http`/`--transport http`, `--host`, `--port`/`-p`, `--apiKey`, `--preset`, `--p2p`, `--json`) |
| `open-side service <action>` | Renders, installs, uninstalls, or queries OS service definitions (`render\|install\|uninstall\|status`) for `systemd`, `launchd`, or `windows` (`--target`/`--platform`/`--manager`, `--name`, `--preset`, `--workers`/`-w`, `--gateway`, `--data-dir`, `--service-dir`, `--dry-run`, `--no-activate`, `--out`, `--json`) |
| `open-side ui` | Launches the loopback-pinned Web Control Center (`127.0.0.1`) |
| `open-side invite` | Generates signed `openside://` URI, `.osmesh` descriptor, and SVG invite card |
| `open-side join <target>` | Verifies and joins an `openside://` URI or `.osmesh` file |
| `open-side start` | Starts a standalone node (`--port`, `--ipc`, `--preset`) or runs simulation (`--sim`) |
| `open-side daemon <action>` | Starts, queries (`status`), or stops (`stop`) the cluster daemon via local IPC & PID file |
| `open-side gateway` | Starts the OpenAI/Anthropic/MCP HTTP gateway (`--port`, `--host`, `--apiKey`, `--allow-origin`) |
| `open-side info` | Displays quantized telemetry (`--raw` for hardware details, `--json` for scripts) |
| `open-side doctor` | Checks Node `>=18`, OS AppData writability, modules, and VM sandbox health (`--json`) |
| `open-side test` | Runs the native `node --test` suite |

## 3. Web Control Center (`src/ui.js`)

- Binds strictly to loopback (`127.0.0.1`, `::1`, or `localhost`) with Host/Origin pinning, CSP, and timing-safe CSPRNG session tokens.
- `OpenSideUI` accepts optional `gateway` and `relayServer` references alongside `sea`.
- `buildStateSnapshot()` / `GET /api/state` exposes `hostProbes`, `consensus`, `discovery` (`autoDiscover`, `lan`, `gossip`, `relay`), `capabilities` (`wasi`, `mcp`, `gateway`, `gatewayActive`, `dag`, `quorum`, `relay`), and quantized `telemetry` (`thermalBucket`, `powerBucket`, `loadShedState`, `eventLoopDelayMs`).
- `POST /api/config/guardrails` deep-merges nested `schedule`, `thermal`, `power`, and `gameMode` guardrails before `normalizeGuardrails()` and persists them atomically.

## 4. TypeScript Declarations (`types/index.d.ts`)

- Exported via `package.json` (`types` and `exports["."].types`).
- Covers all core and SCS-002 classes (`ComputeSea`, `OpenSideUI`, `OpenSideGateway`, `OpenSideMcpServer`, `OpenSideDaemon`, `GridRouter`, `MeshCryptoEngine`, `StandbySandbox`, `StandbyWorkerPool`, `WasmEngine`, `WasmWorkerPool`, `P2PNode`, `P2PStream`, `LanDiscovery`, `CapabilityGossip`, `BlindedRelayServer`, `BlindedRelayClient`, `RelayTunnelStream`, `ProofOfComputeLedger`, `CheckpointManager`, `KademliaDHT`, `StunClient`, `NatTraversal`, `UdpHolePuncher`, `WebSocketServer`, `WebSocketClient`, `WebSocketConnection`), `isWasiAvailable()`, `verifyRelayReceipt()`, config presets/guardrails, invite APIs, and error hierarchy (`BandwidthLimitError`, `RelayError`, etc.).
- Verified by `npm run test:types` against runtime exports and class prototype methods.
## Wave 2 verification commands

`open-side bench --soak --iterations 150 --json` runs loopback mesh churn,
simulated NAT remapping with dropped STUN requests, relay disconnects and
rate-limit saturation, quorum slashing and cancellation, and ledger settlement
with exact balance checks. The CLI runs the benchmark with exposed garbage
collection and reports sampled retained heap, buffer, and RSS growth.

`open-side doctor --release --out ./release-provenance.json --json` checks the
publish allowlist, hashes the npm tarball and its source files, inventories
native Node imports, and checks service rendering for systemd, launchd, and
Windows. Omitting `--out` saves `release-provenance.json` in the platform's
Open-Side AppData directory. A repository checkout can also run
`node scripts/verify-release.js --out ./release-provenance.json`.
