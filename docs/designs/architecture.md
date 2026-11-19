# EGM Design Specification: Single Compute Sea Protocol

## 1. Heilmeier Catechism & Executive Summary

### 1.1 Objectives (Jargon-Free)
Open-Side pools compute power from idle computers across the internet or local networks so that people and AI agents can run tasks across many machines together. It achieves this with zero external software packages installed: running directly on native Node.js core libraries.

### 1.2 State of the Art & Current Limits
Today, distributed compute grids rely on complex, heavyweight infrastructures:
- **Heavy Orchestrators**: Kubernetes, Slurm, Ray, or Celery require root privileges, external daemons, C-compiler dependencies, and high administrative overhead.
- **Dependency Bloat & Supply Chain Risk**: Modern npm distributed tools pull hundreds of transitive dependencies, exposing systems to supply-chain injection attacks and version drift.
- **Intrusive Resource Hogging**: Existing volunteer grids (e.g. BOINC, crypto miners) often degrade host responsiveness, ignoring real-time user activity.
- **Network Boundaries**: Establishing peer-to-peer connections across residential firewalls and enterprise NATs usually demands centralized relay servers or proprietary third-party libraries.

### 1.3 New Approach & Core Inventions
Open-Side implements the **Single Compute Sea** standard:
1. **Zero External Dependencies**: Built 100% on native Node.js core APIs (`node:crypto`, `node:vm`, `node:worker_threads`, `node:net`, `node:os`, `node:events`, `node:v8`, `node:http`, `node:dgram`, `node:cluster`, `node:test`, `node:assert`).
2. **Fail-Closed OS Hardware Telemetry**: Work is only accepted when the machine is genuinely idle (CPU < 25%, free memory > 10%). If host load rises, work is shed immediately with Schmitt-trigger hysteresis.
3. **Multi-Layer Zero-Trust Sandbox**: Executes shards inside unprivileged V8 VM contexts with null prototypes, frozen intrinsics, and AST-level forbidden-token rejection, backed by elastic worker threads with V8 heap caps (`DEFAULT_MAX_MEMORY_MB = 64`).
4. **End-to-End Cryptographic Wire Protocol**: Dual identity key architecture (persistent Ed25519 identity + ephemeral NIST `prime256v1` ECDH), RFC 5869 HKDF-SHA512 session key rotation, and AES-256-GCM encryption with mandatory envelope AAD binding and anti-replay sliding windows.
5. **Deterministic Micro-Credit Ledger**: Proof-of-Compute (PoC) attestation with HMAC-SHA256 and Ed25519 signatures, double-spend replay guards, and a canonical SHA-256 hash-chained immutable audit log.
6. **Zero-Dependency P2P Transport & NAT Traversal**: RFC 5389 STUN protocol client, UDP hole puncher, and RFC 6455 WebSockets over native sockets.

### 1.4 Impact
If successful, any developer or device running Node.js can instantly participate in or orchestrate an encrypted compute grid with zero installation friction, no supply chain risk, and guaranteed zero impact on host workstation usability.

### 1.5 Risks & Payoffs
- **Payoff**: Universal, zero-trust compute mesh for local AI orchestration, data processing, and distributed micro-benchmarks.
- **Risk**: Sandboxed JavaScript execution cannot achieve bare-metal C++ speed for compute-intensive kernels.
- **Mitigation**: Integrated sandboxed WebAssembly engine (`WasmEngine`) with memory page boundaries and timeout interruption.

### 1.6 Cost
- **Runtime Footprint**: Zero external disk footprint (0 dependencies). Memory baseline < 40MB for the orchestrator daemon; worker thread heaps capped at 64MB old generation and 16MB young generation.
- **Network Overhead**: 4-byte wire framing; compact binary serialized headers.

### 1.7 Metrics & Verification "Exams"
- **Mid-term Exam**: 100% test pass rate across all unit and cryptographic modules with zero dependencies. Passed: 466 tests across 42 suites in ~25 seconds.
- **Final Exam**: Full end-to-end Single Compute Sea execution: fail-closed zero-node rejection, automated queue draining on peer join, load-shedding and recovery under simulated CPU spikes, encrypted shard execution, PoC signature verification, and ledger credit conservation.

---

## 2. Goals & Non-Goals

### 2.1 Goals
- Deliver a production-grade, zero-dependency P2P compute protocol on Node.js `>= 18.0.0`.
- Enforce strict fail-closed security: any memory overflow, timeout, AST violation, replay packet, or load spike rejects execution safely without host crash.
- Provide seamless drop-in AI Gateway compatible with OpenAI and Anthropic HTTP API formats.
- Support resumable computations via structured state checkpointing and Byzantine consensus (2-of-3 quorum).
- Deliver complete TypeScript type definitions and a zero-dependency CLI.

### 2.2 Non-Goals
- **Replacing GPU Cluster Schedulers (e.g. Slurm/Kubernetes)**: Open-Side is designed for CPU and WASM workloads across distributed and edge nodes, not bare-metal multi-node InfiniBand GPU training.
- **Global Public Cryptocurrency / Blockchain**: Open-Side uses an internal micro-credit fixed-point ledger with hash-chained audit trails, not a proof-of-work blockchain or token speculation mechanism.

---

## 3. Detailed Architecture & Subsystems

```mermaid
graph TD
    UserApp[User Application / AI Agent / CLI] -->|Workload / HTTP / CLI| CS[ComputeSea Facade - src/index.js]
    CS --> GR[GridRouter & Telemetry Gating - src/router.js]
    GR -->|Telemetry Gating CPU < 25%| HW[Hardware Telemetry - os.cpus BigInt]
    GR -->|Peer Selection & Queueing| P2P[P2PNode Transport - src/node.js]
    P2P <-->|ECDH + HKDF-SHA512 + AES-GCM| CE[MeshCryptoEngine - src/crypto.js]
    P2P -->|NAT Traversal| NAT[StunClient & UDP Punch - src/transport/nat.js]
    P2P -->|WebSocket Transport| WS[WebSocketServer & Client - src/transport/websocket.js]
    CS -->|JS Workload Execution| SB[StandbySandbox - src/sandbox.js]
    SB -->|Synchronous Shard| VM[V8 VM Null-Proto Context]
    SB -->|Asynchronous Task| WP[Elastic StandbyWorkerPool - 64MB Cap]
    CS -->|Binary Bytecode Execution| WE[WasmEngine - src/wasm.js]
    CS -->|Periodic Snapshot & Resume| CP[CheckpointManager - src/checkpoint.js]
    SB -->|Verified Result + PoC Sign| CS
    CS -->|Signed Attestation Claim| LED[ProofOfComputeLedger - src/ledger.js]
    LED -->|Audit Hash Chain & Balance Settlement| CS
```

### 3.1 Subsystem Specifications

#### 3.1.1 Cryptographic Wire Engine (`src/crypto.js`)
- **Dual Identity Keys**:
  - **Ephemeral ECDH Keypair**: NIST `prime256v1` (`secp256r1`) key exchange. 130-char uncompressed hex public keys (`04...`).
  - **Persistent Ed25519 Keypair**: Asymmetric identity keypair used by `signAttestation()` and `verifyAttestation()` for unforgeable Proof-of-Compute signatures.
- **Node Identification**: `nodeId = SHA256(publicKey).substring(0, 40)`.
- **Key Derivation (RFC 5869 HKDF-SHA512)**:
  $$\text{PRK} = \text{HMAC-SHA512}(\text{salt}, \text{IKM})$$
  $$\text{OKM} = \text{HKDF-Expand}(\text{PRK}, \text{info}, L)$$
  Information strings exceeding 1024 bytes are safely compressed via SHA-512 to avoid OpenSSL buffer truncation.
- **Authenticated Encryption**: AES-256-GCM with 12-byte CSPRNG IV and 16-byte authentication tag.
- **Mandatory Envelope AAD Binding**: Every packet generates a bound AAD string `ts=${timestamp};nonce=${nonce};epoch=${epoch}` (prepended to any user AAD) ensuring headers and replay nonces cannot be spliced or swapped.
- **Anti-Replay Mechanism**: RFC 6479 sliding window tracking 64 discrete sequence numbers in a bounded set (safely integer-bounded up to $2^{53}-1$) combined with maximum timestamp drift tolerance ($\pm 60,000 \text{ ms}$). State only commits after GCM tag verification succeeds.

#### 3.1.2 Hardware Telemetry & Routing (`src/router.js`)
- **Multi-Core Telemetry**: Samples CPU ticks across all cores using `BigInt` delta math:
  $$\Delta_{\text{total}} = \sum (\Delta_{\text{user}} + \Delta_{\text{nice}} + \Delta_{\text{sys}} + \Delta_{\text{idle}} + \Delta_{\text{irq}})$$
  $$\text{load} = 1.0 - \frac{\Delta_{\text{idle}}}{\Delta_{\text{total}}}$$
- **Fail-Closed Thresholds**: Rejects or sheds work when `cpuLoad > 0.25` or `freeMemRatio < 0.10`.
- **Hysteresis**: Requires load to drop below `0.22` for 2 consecutive samples before clearing the load-shed condition.
- **Byzantine Majority Consensus**: 2-of-3 quorum voting on redundant shard outputs with canonical serialization. Dissenting nodes are slashed; agreeing nodes receive reputation bonuses.

#### 3.1.3 Zero-Trust Sandbox (`src/sandbox.js` & `src/wasm.js`)
- **Context Isolation**: Sandboxed JavaScript code executes inside `vm.createContext(Object.create(null))` with `codeGeneration: { strings: false, wasm: false }`.
- **Frozen Intrinsics**: Core prototype methods (`Object.prototype`, `Array.prototype`, `Function.prototype`) are deep frozen to prevent prototype pollution.
- **AST Pre-Scan**: Rejects source code containing forbidden identifiers (`process`, `require`, `import`, `eval`, `Function`, `__proto__`, `constructor`, `prototype`, `WebAssembly`).
- **Worker Thread Resource Caps**: Worker threads enforce `DEFAULT_MAX_MEMORY_MB = 64` (`maxOldGenerationSizeMb: 64`, `maxYoungGenerationSizeMb: 16`) to guarantee OOM termination without crashing the host process.
- **Microtask Queue Timeout Guard**: Microtask drain loops are intercepted with millisecond execution timeout traps.
- **WasmEngine (`src/wasm.js`)**: Independent sandboxed WebAssembly execution with `WebAssembly.Memory` page limits, import restrictions, and timeout interruption.

#### 3.1.4 Economic Ledger & Settlement (`src/ledger.js`)
- **Cost Function (`calculateCredit()`)**:
  $$\text{cappedTime} = \min(\text{executionTimeMs}, \text{maxExecutionMs})$$
  $$\text{cappedInput} = \min(\text{inputSize}, \text{maxInputSize})$$
  $$\text{cappedComplexity} = \min(\text{complexityFactor}, \text{maxComplexityFactor})$$
  If work is zero ($\text{cappedTime} = 0 \land \text{cappedInput} = 0$) or $\text{cappedComplexity} = 0$, $\text{Cost} = 0$. Otherwise:
  $$\text{raw} = (\text{cappedTime} \times \text{baseRatePerMs} + \text{cappedInput} \times \text{byteWeight}) \times \text{cappedComplexity}$$
  Scaled to integer micro-credits via `toMicroCredits(raw)` ($10^{-6}$ precision) and clamped at `_minCostMicro` (default 1 micro-credit).
- **Conservation Law**:
  $$\sum \text{account balances} + \text{escrow} = \text{Initial Total Balance}$$
- **Canonical Audit Hash Chain**: Each settlement appends to a cryptographically linked SHA-256 hash chain over 12 canonical fields (`AUDIT_BODY_KEYS`):
  $$H_k = \text{SHA256}(\text{JSON.stringify}(\text{canonicalPayload}))$$
  where `prevHash` ($H_{k-1}$) is explicitly embedded in the entry, and genesis $H_0$ uses `'0'.repeat(64)`.

#### 3.1.5 Native P2P Wire Transport & Multiplexing (`src/node.js`)
- **Binary Wire Framing**: Native `node:net` and local IPC (`\\.\pipe\...` / Unix domain sockets) use a 4-byte big-endian unsigned length prefix.
- **Format Tags**: Standard JSON (`0x01`), Native V8 Binary Serialization (`0x02`), Multiplexed Stream Frame (`0x03`).
- **Oversized Frame Rejection**: Bounded by `maxFrameSize` (default 16 MB), throwing `FrameTooLargeError` fail-closed before buffering.
- **Bidirectional Multiplexed Streams (`P2PStream`)**: Multiplexes concurrent shard streams over a single TCP connection with 2-byte stream IDs and control flags (`FLAG_DATA`, `FLAG_FIN`, `FLAG_RST`, `FLAG_MSG`), eliminating head-of-line blocking.

#### 3.1.6 160-Bit Kademlia Distributed Hash Table (`src/dht.js`)
- **XOR Distance Metric**: Calculates 160-bit bitwise distance across 20-byte Node IDs, strictly verifying identity, symmetry, and the triangle inequality ($d(x, y) \le d(x, z) \oplus d(z, y)$).
- **Routing Table & K-Buckets**: 160 $k$-buckets ($k=20, \alpha=3$) with LRU replacement caches and duplicate update handling.
- **Distributed Key-Value RPC**: Implements `PING`, `STORE`, `FIND_NODE`, and `FIND_VALUE` with TTL expiration.

#### 3.1.7 Drop-in AI/Agent HTTP Gateway (`src/gateway.js`)
- **API Formats**: Native HTTP server implementing OpenAI-compatible `POST /v1/chat/completions` and Anthropic-compatible `POST /v1/messages`.
- **Streaming Chunks**: Server-Sent Events (SSE) streaming output directly as mesh shards complete.
- **Security**: Optional Bearer API key validation and CORS preflight handling.

#### 3.1.8 Headless Cluster Daemon (`src/daemon.js`)
- **Atomic PID Lockfiles**: Singleton daemon state managed via atomic file creation with PID collision detection.
- **Multi-Process Cluster Orchestrator**: Leverages `node:cluster` to utilize 100% of available CPU cores while isolating crashes.
- **Crash Recovery & Sliding Window**: Self-healing worker replacement restarts terminated workers; prevents infinite restart loops via sliding time-window crash counters.

#### 3.1.9 Resumable State Checkpoint Manager (`src/checkpoint.js`)
- **Structured Serialization**: Fast, native `node:v8` serialization preserving BigInt, TypedArrays, Date, RegExp, and circular references.
- **SHA-256 Tamper Detection**: Computes cryptographic digest over serialized buffers; corrupted payloads throw `IntegrityViolationError` fail-closed.
- **Per-Shard LRU Bounding**: Restricts stored checkpoints per shard (`maxCheckpointsPerShard`, default 5) to prevent heap exhaustion.

#### 3.1.10 NAT Traversal & WebSocket Transport (`src/transport/`)
- **RFC 5389 STUN Client (`nat.js`)**: Encodes and decodes STUN messages with 4-byte boundary padding, transaction ID verification, and `XOR-MAPPED-ADDRESS` unmasking.
- **NAT Classifier**: Discovers public IP/port mapping and categorizes NAT behavior (`OPEN_INTERNET`, `FULL_CONE`, `RESTRICTED_CONE`, `PORT_RESTRICTED_CONE`, `SYMMETRIC`).
- **UDP Hole Punching**: Coordinates simultaneous bidirectional UDP punching for peer rendezvous behind consumer firewalls.
- **RFC 6455 WebSockets (`websocket.js`)**: Zero-dependency WebSocket server and client with mandatory client-frame masking, CONTINUATION frame reassembly, and UTF-8 verification.

---

## 4. Evaluation of Alternatives Considered

| Dimension | Chosen Solution | Alternative Considered | Technical Reason for Rejection |
| :--- | :--- | :--- | :--- |
| **Dependencies** | Pure native Node.js core modules (`node:*`) | External npm packages (`ws`, `libp2p`, `tweetnacl`, `express`) | External dependencies introduce supply chain attack vectors, version deprecations, and install friction. Pure native core guarantees zero-dependency immutability and instant deployment. |
| **P2P Transport** | Native TCP/IPC framing + RFC 5389 STUN client | libp2p framework | libp2p brings hundreds of dependencies, heavy asynchronous overhead, and frequent breaking changes. Native binary framing over `node:net` and `node:v8` achieves sub-millisecond dispatch with 0 dependencies. |
| **VM Isolation** | V8 VM null-prototype + Worker Threads | Docker / Container runtime | Docker requires host daemon privileges, root access, container image distribution, and high spin-up latency (~1-3 seconds). V8 VM + worker pool achieves < 5ms warm dispatch without host dependencies. |
| **Economic Ledger** | Local hash-chained micro-credit ledger | Blockchain smart contracts (Ethereum/Solana) | Blockchains introduce transaction gas fees, 2-15 second block latencies, and wallet management complexity. A deterministic SHA-256 hash-chained ledger satisfies zero-trust verification instantly. |

---

## 5. Security & Failure Mode Analysis

| Failure Mode / Threat | Mitigation Mechanism in Open-Side |
| :--- | :--- |
| **Host Resource Exhaustion** | Strict fail-closed telemetry sheds work whenever CPU load exceeds 25% or memory drops below 10%. |
| **Malicious Shard Code Execution** | V8 VM context isolation, null prototypes, frozen intrinsics, and AST token scanning block access to host system APIs. |
| **Runaway Infinite Loops** | Microtask timeouts and worker thread termination destroy stalled workers after timeout expiration. |
| **Wire Eavesdropping & Tampering** | AES-256-GCM authenticated encryption with 16-byte authentication tag; tampered packets fail decryption fail-closed. |
| **Replay Attacks** | 64-element sliding window sequence tracking bounded up to $2^{53}-1$ combined with $\pm 60\text{s}$ timestamp drift validation. |
| **Double-Spend Settlement** | Settled attestation signatures and nonces are recorded in `settledAttestations` and `usedNonces`; duplicate attempts throw `DoubleSpendAttemptError`. |
| **Byzantine Malicious Workers** | Redundant shard dispatch with 2-of-3 majority consensus quorum; dissenting peers have reputation slashed. |
