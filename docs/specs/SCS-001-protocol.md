# SCS-001: Open-Side Single Compute Sea Protocol Standard

**Status:** Standard Track (v1.0.0)  
**Dependency Policy:** Zero external runtime dependencies (Node.js `>=18.0.0` core modules only)

## 1. Scope & Architecture

SCS-001 defines a zero-trust, privacy-preserving peer-to-peer compute mesh protocol allowing heterogeneous devices to pool idle CPU and WebAssembly capacity without degrading host interactivity or exposing host data.

### Subsystem Stack
1. **Control & UX Plane**: `OpenSideUI` (`src/ui.js`), `OpenSideDaemon` (`src/daemon.js`), `OpenSideGateway` (`src/gateway.js`), `Config` (`src/config.js`).
2. **Orchestration & Scheduling**: `ComputeSea` (`src/index.js`), `GridRouter` (`src/router.js`), `CheckpointManager` (`src/checkpoint.js`).
3. **Execution Sandbox**: `StandbySandbox` & `StandbyWorkerPool` (`src/sandbox.js`), `WasmEngine` (`src/wasm.js`).
4. **Security & Accounting**: `MeshCryptoEngine` (`src/crypto.js`), `ProofOfComputeLedger` (`src/ledger.js`).
5. **Transport & Discovery**: `P2PNode` (`src/node.js`), `KademliaDHT` (`src/dht.js`), `StunClient` / `NatTraversal` (`src/transport/nat.js`), `WebSocketServer` / `WebSocketClient` (`src/transport/websocket.js`), `Invite` (`src/transport/invite.js`).

---

## 2. Privacy Shield Presets

Nodes MUST operate under one of three explicit Privacy Shield presets:

| Capability / Exposure | `local` (Local-Only) | `balanced` (Default) | `strict` (Maximum Privacy) |
| :--- | :--- | :--- | :--- |
| **Network Bindings** | Loopback / IPC only | Encrypted TCP / WSS / IPC | Invite / Relay / WSS only |
| **Kademlia DHT** | Disabled | Enabled (quantized metadata) | Disabled |
| **STUN / Public IP Probing** | Disabled | Enabled | Disabled unless explicit |
| **Peer Exchange (PEX)** | Disabled | Enabled | Disabled |
| **Peer Telemetry Shared** | Quantized tier & buckets | Quantized tier & buckets | Quantized tier & buckets |
| **Identity Linkability** | Ephemeral per session | Session-rotated / blinded | Blinded per connection |
| **Worker Tenant Isolation** | Per-requester isolate | Pooled (AST + VM isolated) | Per-requester isolate |
| **Mutual Auth Signatures** | Required | Required | Required (fail-closed) |

### Quantized Public Telemetry
Nodes MUST NOT advertise exact CPU models, serials, exact `totalmem()`/`freemem()` byte counts, or raw hostnames to untrusted peers. Public telemetry MUST be quantized into coarse buckets (`tier`, `loadBucket`, `memBucket`, `standbyReady`).

---

## 3. Invite URIs (`openside://`) & `.osmesh` Descriptors

### 3.1 URI Format (`openside://v1/join`)
```text
openside://v1/join?mesh=<meshId>&name=<urlEncodedName>&ep=<host:port|wss://...>&priv=<local|balanced|strict>&exp=<unixMs>&pk=<ed25519Hex>&sig=<ed25519SigHex>
```
- **Authentication**: Signatures cover canonical sorted query parameters using the organizer's Ed25519 private key.
- **Expiration**: Clients MUST reject URIs whose `exp` timestamp is in the past (`fail-closed`).

### 3.2 `.osmesh` Descriptor Schema
Portable JSON manifest signed with Ed25519:
```json
{
  "version": 1,
  "meshId": "hex-32",
  "name": "Lab Compute Mesh",
  "createdAt": 1764115200000,
  "expiresAt": 1764201600000,
  "privacyMinPreset": "balanced",
  "bootstrapPeers": ["wss://mesh.example.org:9443"],
  "relayEndpoints": [],
  "stunServers": [],
  "policy": { "maxMemoryMb": 64, "allowWasm": true },
  "organizerPublicKey": "302a...",
  "signature": "..."
}
```

---

## 4. Wire Protocol & Cryptographic Guarantees

1. **Key Exchange & Session Keys**: Ephemeral ECDH / X25519 combined with persistent Ed25519 identity authentication (`requireHandshakeSignature: true`) and RFC 5869 HKDF-SHA512 key derivation.
2. **Authenticated Encryption**: AES-256-GCM with 12-byte random IVs, 16-byte authentication tags, bound AAD, and RFC 6479 sliding-window anti-replay protection.
3. **Proof-of-Compute (PoC)**: Workers MUST sign shard results with a secret session key or Ed25519 private key; public keys MUST NEVER be accepted as HMAC secrets.
4. **Local Control Plane Security**: `OpenSideUI` MUST bind exclusively to loopback (`127.0.0.1` / `::1` / `localhost`), validate `Host` and `Origin` headers, prohibit wildcard `*` CORS, and enforce constant-time comparison on CSPRNG session tokens.

---

## 5. Host Guardrails & Zero-Trust Sandbox

- **CPU & Memory Shedding**: Default fail-closed ceilings of `maxCpuThreshold = 0.25` (25%) and `minFreeMemRatio = 0.10` (10% free RAM) with Schmitt-trigger hysteresis.
- **Sandbox Isolation**: Null-prototype `node:vm` realms, frozen intrinsics, AST forbidden-token scanning, microtask loop traps, and bounded `worker_threads` / `WebAssembly.Memory` page limits.
