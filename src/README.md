# Core Source Subsystem (Hay Repository Blueprint)

High-altitude architectural blueprint and contract rollup for the Open-Side Single Compute Sea protocol implementation.

## Architectural Rollup & Subsystems

```
                                  +---------------------------------------+
                                  |     ComputeSea (src/index.js)         |
                                  +-------------------+-------------------+
                                                      |
                   +----------------------------------+----------------------------------+
                   |                                                                     |
                   v                                                                     v
+--------------------------------------+                              +--------------------------------------+
|    GridRouter (src/router.js)        |                              |   MeshCryptoEngine (src/crypto.js)   |
| - OS multi-core CPU tick delta       |                              | - ECDH prime256v1 key exchange       |
| - Fail-closed load shedding (<25% CPU|                              | - RFC 5869 HKDF-SHA512 key rotation  |
| - Bounded task queue (FIFO, max 1000)|                              | - AES-256-GCM authenticated payload  |
| - 3-tier dynamic peer reputation     |                              | - Monotonic anti-replay sliding win  |
| - 2-of-3 majority consensus quorum   |                              | - HMAC-SHA256 Proof-of-Compute (PoC) |
+------------------+-------------------+                              +------------------+-------------------+
                   |                                                                     |
                   +----------------------------------+----------------------------------+
                                                      |
                                                      v
                                  +---------------------------------------+
                                  |    P2P Node & Transport Layer         |
                                  | - P2PNode TCP/IPC (src/node.js)       |
                                  | - RFC 6455 WebSockets (websocket.js)  |
                                  | - RFC 5389 NAT / STUN (nat.js)        |
                                  | - 160-bit Kademlia DHT (src/dht.js)   |
                                  +-------------------+-------------------+
                                                      |
                   +----------------------------------+----------------------------------+
                   |                                                                     |
                   v                                                                     v
+--------------------------------------+                              +--------------------------------------+
| StandbySandbox VM (src/sandbox.js)   |                              | ProofOfComputeLedger (src/ledger.js) |
| - Zero-privilege isolated node:vm    |                              | - Micro-credit metering (BigInt math)|
| - Forbidden token/escape sanitization|                              | - Settled nonces & attestation dedupe|
| - Elastic Worker Pool (<5ms dispatch)|                              | - Pre-dispatch escrow reservation    |
| - Sandboxed WasmEngine (src/wasm.js) |                              | - SHA-256 hash-chained immutable log |
| - CheckpointManager (src/checkpoint) |                              | - Zero-sum balance conservation      |
+--------------------------------------+                              +--------------------------------------+
```

---

## Component Contract Index

| Subsystem Module | Key Exported Symbols | Architectural Role & Responsibilities |
| :--- | :--- | :--- |
| `index.js` | `ComputeSea`, `OpenSideProtocol`, `OpenSideGateway` | Protocol orchestration facade managing lifecycle, local workers, key rotation, workload submission, queue draining, and consensus aggregation. |
| `crypto.js` | `MeshCryptoEngine` | Cryptographic identity generation, key exchange, session key derivation, authenticated shard encryption/decryption, anti-replay drift checks, and PoC signing. |
| `router.js` | `GridRouter`, `QueueFullError` | Hardware telemetry sampling (`os.cpus()`, `os.freemem()`), load shedding, peer selection, task queueing, dynamic tiering, and 2-of-3 Byzantine majority consensus. |
| `sandbox.js` | `StandbySandbox`, `StandbyWorkerPool` | Hardened zero-trust execution sandbox: isolated `node:vm` contexts, AST forbidden-token scanning, microtask loop interception, and pooled `worker_threads` with heap caps. |
| `node.js` | `P2PNode`, `P2PStream`, `FrameTooLargeError`, `HandshakeTimeoutError`, `SocketDestroyedError` | Zero-dependency P2P transport daemon over TCP/IPC, binary wire framing (`node:v8`), multiplexed bidirectional streams, and encrypted wire sessions. |
| `ledger.js` | `ProofOfComputeLedger`, `DoubleSpendAttemptError`, `InsufficientCreditBalanceError` | Anti-replay micro-credit economic ledger: deterministic PoC verification, escrow management, double-spend prevention, and SHA-256 hash-chained audit logging. |
| `checkpoint.js`| `CheckpointManager` | Periodic state snapshotting and restoration using structured `node:v8` serialization with constant-time SHA-256 integrity digests and LRU eviction. |
| `dht.js` | `KademliaDHT`, `RoutingTable`, `KBucket`, `xorDistance` | Distributed hash table with 160-bit XOR metric, 160 $k$-buckets ($k=20, \alpha=3$), RPC handling (`PING`, `STORE`, `FIND_NODE`, `FIND_VALUE`), and routing table maintenance. |
| `wasm.js` | `WasmEngine`, `isValidWasmHeader`, `createMinimalAddWasm` | High-performance WebAssembly sandboxed runtime with strict memory limits, import restrictions, and execution timeout protection. |
| `daemon.js` | `OpenSideDaemon` | Production multi-process cluster orchestrator (`node:cluster`), sliding crash window with self-healing, atomic PID lockfiles, and rotating log streams. |
| `gateway.js` | `OpenSideGateway` | Drop-in AI HTTP gateway compatible with OpenAI (`/v1/chat/completions`) and Anthropic (`/v1/messages`), streaming SSE chunks directly from mesh shards. |
| `transport/` | `nat.js`, `websocket.js` | RFC 5389 STUN NAT traversal, UDP hole-punching coordinator, and RFC 6455 WebSocket client/server engine. See [`src/transport/README.md`](./transport/README.md). |

---

## System-Wide Invariants

1. **Zero External Dependencies**:
   - Zero runtime `dependencies`, zero `devDependencies` in `package.json`.
   - Built exclusively using native Node.js core libraries (`node:crypto`, `node:vm`, `node:worker_threads`, `node:net`, `node:os`, `node:events`, `node:v8`, `node:http`, `node:dgram`, `node:cluster`, `node:test`, `node:assert`).
2. **Fail-Closed Security Gating**:
   - If CPU > 25% or free memory < 10%, work is shed or queued; no execution runs in an overloaded state.
   - If zero nodes qualify, workloads reject immediately under `failClosed: true`.
   - Any cryptographic tag failure, replay sequence violation, timestamp drift (> 60s), or AST sanitization violation rejects fail-closed.
3. **Cryptographic Rigor**:
   - All ephemeral identities use NIST `prime256v1` ECDH.
   - Session keys use RFC 5869 HKDF-SHA512 with per-epoch salts and domain-separated info strings.
   - Shards are encrypted via AES-256-GCM with unique 12-byte IVs and monotonic counter bounds.
   - Proof-of-Compute uses HMAC-SHA256 with constant-time `crypto.timingSafeEqual` comparison.
4. **Deterministic Accounting**:
   - Ledger calculations use exact `BigInt` fixed-point arithmetic (`1e-6` micro-credit precision).
   - Total balance across accounts and escrow is strictly conserved ($B_{\text{total}} = \sum B_i + E$).
   - Immutable audit log maintains continuous SHA-256 hash chaining.
5. **Memory and Process Safety**:
   - V8 VM contexts run with null prototypes, frozen intrinsics, and zero ambient globals (`fs`, `net`, `child_process`, `process`, `require`).
   - Worker threads enforce strict `resourceLimits` (max old generation size) to prevent OOM termination of the host process.
   - Microtask loop traps terminate runaway promises within millisecond timeout boundaries.

---

## Subsystem Verification Matrix

```sh
# 1. Run complete unified test suite (466 tests, 42 suites)
npm test

# 2. Run specific subsystem test suites
node --test test/mesh.test.js              # Cryptographic wire and routing mesh
node --test test/m4_sandbox.test.js        # VM isolation, tokens, and worker pool
node --test test/m5_node.test.js           # P2P TCP/IPC daemon and framing
node --test test/m6_ledger_e2e.test.js     # PoC ledger, double-spend, audit log
node --test test/consensus_tiering.test.js # Byzantine consensus and peer reputation
node --test test/checkpoint.test.js        # State serialization and restoration
node --test test/dht.test.js               # Kademlia 160-bit DHT
node --test test/wasm.test.js              # WebAssembly sandbox
node --test test/daemon_audit.test.js      # Headless daemon, PID lock, IPC
node --test test/nat.test.js               # STUN and UDP hole punching
node --test test/multiplex.test.js         # Multiplexed P2P streams
```
