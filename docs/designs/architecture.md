# Architecture Specification: Single Compute Sea (v1.0.0)

> Formal wire and privacy rules are specified in [`docs/specs/SCS-001-protocol.md`](../specs/SCS-001-protocol.md).

## 1. Executive Summary

Open-Side implements the **Single Compute Sea** protocol (`SCS-001`) using strictly native Node.js core modules (`>=18.0.0`) with zero third-party dependencies. It combines a fail-closed OS telemetry scheduler, multi-layered V8/WASM sandboxing, end-to-end encrypted P2P networking, a Proof-of-Compute ledger, a local Web Control Center (`OpenSideUI`), and Privacy Shield presets (`local`, `balanced`, `strict`).

## 2. Subsystem Architecture

```mermaid
graph TD
    UI["OpenSideUI (src/ui.js)"] --> CS["ComputeSea (src/index.js)"]
    CLI["CLI (bin/open-side.js)"] --> CS
    GW["OpenSideGateway (src/gateway.js)"] --> CS
    DM["OpenSideDaemon (src/daemon.js)"] --> CS
    CS --> CFG["Config & Privacy Shield (src/config.js)"]
    CS --> GR["GridRouter & Telemetry (src/router.js)"]
    GR --> P2P["P2PNode & Streams (src/node.js)"]
    P2P <--> CE["MeshCryptoEngine (src/crypto.js)"]
    P2P --> INV["Invite & .osmesh (src/transport/invite.js)"]
    P2P --> NAT["STUN/NAT & WebSocket (src/transport/)"]
    CS --> SB["StandbySandbox & WasmEngine (src/sandbox.js, src/wasm.js)"]
    CS --> CP["CheckpointManager (src/checkpoint.js)"]
    CS --> LED["ProofOfComputeLedger (src/ledger.js)"]
```

## 3. Key Architectural Guarantees

1. **Zero External Dependencies**: `package.json` enforces empty `dependencies` and `devDependencies`.
2. **Privacy Shield & Quantized Telemetry**: `src/config.js` configures `local`, `balanced`, and `strict` presets; `getPublicTelemetry()` exposes coarse tiers and buckets without leaking exact hardware serials or byte counts.
3. **Loopback-Pinned Local Control Plane**: `OpenSideUI` binds exclusively to loopback (`127.0.0.1`), validates `Host` and `Origin`, and uses per-session CSPRNG tokens with `SameSite=Strict` cookies.
4. **Hardened Gateway & Daemon**: `OpenSideGateway` eliminates wildcard `*` CORS defaults and validates payload bounds fail-closed; `OpenSideDaemon` stores runtime PID/log/socket state in OS AppData and exposes a local IPC control server.
5. **Secret-Bound Proof-of-Compute**: Shard PoC verification uses explicit session/HMAC secrets or Ed25519 attestations—never public keys.
