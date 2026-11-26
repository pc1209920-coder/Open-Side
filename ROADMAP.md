# Open-Side Protocol — Roadmap

## Current Milestone: v1.0.0 (Single Compute Sea SCS-001)

- **Zero-Dependency Runtime**: Pure Node.js `>=18.0.0` core modules (`dependencies: {}`, `devDependencies: {}`).
- **Consumer-Grade UX**: `open-side up` 1-command launch, zero-dep local Web Control Center (`OpenSideUI`), `openside://` invite links, `.osmesh` signed descriptors, and `open-side doctor`.
- **Privacy Shield Presets**: `local`, `balanced`, and `strict` modes with quantized public telemetry, loopback-pinned control surfaces, and per-requester isolation options.
- **Hardened Core**: Ephemeral X25519/ECDH + Ed25519 auth, secret-bound Proof-of-Compute, encrypted multiplexed P2P streams, AST/WASM/VM isolation, Kademlia DHT, STUN/NAT traversal, and cross-process cluster daemon IPC.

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

---

## Upcoming Releases

### v1.1 — Native OS Packaging & Background Services
- Native OS service installers (`systemd` unit generator, Windows Service wrapper, macOS `launchd` plist) built from `open-side daemon`.
- Browser WebRTC DataChannel bridge for zero-install browser compute peers.

### v1.2 — Volunteer Relay & Distributed Model Sharding
- Blinded credit-metered relay hops for `strict` preset peers behind symmetric NATs.
- Pluggable WASI/ONNX-WASM inference adapters for local AI model execution inside `OpenSideGateway`.
