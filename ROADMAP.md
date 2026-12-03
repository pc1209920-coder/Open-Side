# Open-Side Protocol — Roadmap

## Current Milestone: SCS-002 (Opportunistic DAG Compute, Blinded Relay & AI/WASI Mesh)

- **Zero-Dependency Runtime**: Pure Node.js `>=18.0.0` core modules (`dependencies: {}`, `devDependencies: {}`).
- **Consumer & Ops UX**: `open-side up` 1-command launch (`autoDiscover` in `balanced` mode + host telemetry), `run` (JS/WASM/WASI/DAG + `--verify poc|quorum`), `peers`, `ledger`, `bench`, `relay`, `mcp`, `service` (`systemd`/`launchd`/`windows`), and upgraded Web Control Center (`OpenSideUI`).
- **Privacy Shield Presets**: `local`, `balanced`, and `strict` modes with quantized public telemetry (`thermalBucket`, `powerBucket`), loopback-pinned control surfaces, `CapabilityGossip` (`balanced` only), and site-local `LanDiscovery` (`239.255.79.83:41234`, rejecting port `5353`).
- **Hardened Core & Relay**: Ephemeral X25519/ECDH + Ed25519 auth, secret-bound Proof-of-Compute, `BlindedRelayServer`/`BlindedRelayClient` `Duplex` tunnels, `ProofOfComputeLedger.transfer()` & `ledger.json` persistence, 2-of-3 quorum consensus + speculative endgame `cancelShard`, DAG scheduler (`submitDAG`), dual-ABI WASI Preview 1, and `/v1/responses` + `OpenSideMcpServer`.

---

## Completed Phases

| Phase | Scope | Status |
| :--- | :--- | :--- |
| **Phase 1 — Stability & Bug Remediation** | Router, crypto, ledger, sandbox, checkpoint, and orchestrator fixes | Completed |
| **Phase 2 — Performance & WASM** | Elastic `StandbyWorkerPool`, `node:v8` wire framing, `P2PStream` multiplexing, `WasmEngine` | Completed |
| **Phase 3 — Daemon & Cluster Mode** | `OpenSideDaemon`, atomic PID locks, cross-process IPC control, OS AppData state paths | Completed |
| **Phase 4 — Global P2P Transport** | RFC 5389 STUN / NAT traversal, Kademlia DHT, RFC 6455 WebSockets, `openside://` invites | Completed |
| **Phase 5 — Fault Tolerance & Consensus** | Heartbeats, resumable SHA-256 checkpoints, 2-of-3 Byzantine majority consensus | Completed |
| **Phase 6 — AI Gateway & Control UX** | OpenAI/Anthropic HTTP gateway (`src/gateway.js`), Web Control Center (`src/ui.js`), Privacy Shield (`src/config.js`) | Completed |
| **Phase 7 — SCS-002 (WP-1..WP-4)** | Parallel `F32.02` fix, thermal/power/game-mode/schedule guardrails, 2-of-3 quorum + endgame cancel, `submitDAG`, `BlindedRelayServer`/`Client`, `CapabilityGossip`, `LanDiscovery`, `ledger.transfer` + persistence, lazy WASI Preview 1, `/v1/responses` + `--upstream` + `OpenSideMcpServer`, 7 new CLI commands & UI upgrade | Completed |

---

## Upcoming Releases (Wave-2)

### Wave-2 — Browser WebRTC, Optional QUIC & Multi-Node Soak Verification
- Browser WebRTC DataChannel bridge (`src/transport/webrtc.js`) for zero-install browser WASM compute peers.
- Optional feature-detected `node:quic` adapter (`src/transport/quic.js`) for Node `>= 25` without breaking Node 18–24.
- Multi-node chaos, NAT-churn, and memory-leak soak benchmark suite extending `open-side bench`.
- Deterministic zero-dependency release tarball / SBOM provenance verification.
