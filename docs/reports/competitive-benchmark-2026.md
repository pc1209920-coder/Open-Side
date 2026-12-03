# Open-Side Competitive & Protocol Intelligence Benchmark (2025–2026)

**Author:** Competitive & Protocol Intelligence Researcher (`@intel`)  
**Date:** 2026-12-02  
**Target Codebase:** Open-Side Protocol (`open-side-protocol` v1.0.0, SCS-001)  
**Runtime Baseline:** Node.js `>=18.0.0` (verified on `v26.13.1`), **0 external runtime/dev dependencies** (`node:*` core only)

---

## 1. Executive Summary

Between 2025 and 2026, decentralized and edge AI compute split into four competing paradigms: (1) corporate opportunistic edge-training patents (**Microsoft US 2026/0349820 A1 / US 12,792,414 B2**), (2) single-device or Kubernetes-bound enterprise runtimes (**Microsoft Foundry Local / Azure Local**), (3) peer-to-peer distributed LLM inference meshes (**Exo**, **Petals**, **Mesh-LLM / Iroh**, **OpenTela**), and (4) crypto-incentivized / institutional training & rental networks (**Prime Intellect**, **Gensyn**, **Akash**), alongside foundational 2025–2026 interoperability standards (**WASI 0.2**, **MCP**, **OpenAI Responses API**).

**Key Finding:** Open-Side (`v1.0.0`, SCS-001) already possesses a **stronger cryptographic, privacy, and zero-trust sandboxing core** than every OSS peer (`Exo`, `Petals`, `Mesh-LLM`, `OpenTela`, `BOINC`)—and achieves this with **zero external dependencies** and a 1-command local Web Control Center (`open-side up`). However, Open-Side currently trails competitors in **five concrete areas**:
1. **Real AI inference & standard agent APIs:** `OpenSideGateway` (`src/gateway.js`) currently runs deterministic text-checksum / toy 16-dim embedding stubs unless a custom `inferenceHandler` is injected, and lacks OpenAI `/v1/responses` and MCP server endpoints.
2. **WASI & structured WASM ABI:** `WasmEngine` (`src/wasm.js`) supports raw `WebAssembly.Module` scalar arguments only—it does not yet leverage Node's built-in `node:wasi` (`preview1`) or a linear-memory JSON/buffer ABI.
3. **Thermal, battery, GPU, & "Game Mode" guardrails:** `GridRouter` (`src/router.js`) enforces CPU (`25%`) and free RAM (`10%`) ceilings, and `src/config.js` defines `schedule` windows, but `schedule` is not enforced in admission gating and there is no battery, thermal, foreground-app ("game mode"), or GPU/VRAM awareness.
4. **DAG / pipeline scheduling, consensus wiring, & blinded relay:** `GridRouter` already implements `evaluateConsensus()`, `triggerEndgame()`, and `runChokingRound()`, and `src/config.js` enables `enableRelay` in `balanced`/`strict` presets—but `ComputeSea.submitWorkload()` (`src/index.js`) does not wire 2-of-3 consensus or speculative endgame, `createTaskPartitions()` is flat array-chunking only (no DAG/pipeline stages), and no blinded relay transport exists yet.
5. **CLI & zero-config LAN/NAT wiring:** `bin/open-side.js` lacks `run`, `peers`, `ledger`, `bench`, `relay`, `mcp`, and `service` commands, and `ComputeSea.start()` does not auto-wire LAN mDNS (`node:dgram`), STUN, and DHT discovery.

By executing targeted **`node:*`-only upgrades** (detailed in Section 5), Open-Side can surpass Microsoft's patent architecture, Foundry Local, Exo, Petals, and Mesh-LLM simultaneously—delivering **open, privacy-preserving, Byzantine-verified, hardware-safe P2P compute and AI inference** with zero external packages.

---

## 2. Audit of Open-Side's Exact Current Capabilities (`v1.0.0` / SCS-001)

Verified directly against `package.json`, `README.md`, `ROADMAP.md`, `docs/specs/SCS-001-protocol.md`, `bin/open-side.js`, `src/index.js`, `src/router.js`, `src/gateway.js`, `src/sandbox.js`, `src/wasm.js`, `src/config.js`, `src/ledger.js`, `src/node.js`, `src/ui.js`, `src/daemon.js`, `src/dht.js`, `src/transport/nat.js`, and `src/transport/websocket.js`.

### 2.1 Implemented & Verified Strengths
| Subsystem | Modules & Key Symbols | Verified Current Capabilities |
| :--- | :--- | :--- |
| **Zero-Dep Policy** | `package.json` | `dependencies: {}`, `devDependencies: {}`; enforces pure `node:*` core APIs via `npm run verify:deps` (`engines.node: ">=18.0.0"`). |
| **UX & Invites** | `bin/open-side.js`, `src/ui.js`, `src/index.js` | `open-side up` launches node + loopback Web Control Center (`OpenSideUI` with Host/Origin pinning, CSP, timing-safe CSPRNG token, SSE `/api/events`, Pause/Resume/Emergency Kill, Privacy Shield & Guardrail controls). Signed `openside://v1/join?...` URIs, `.osmesh` JSON descriptors, and SVG invite cards with fail-closed expiration. |
| **CLI Surface** | `bin/open-side.js` | Implemented commands: `up`, `join`, `invite`, `ui`, `start` (`--sim`), `daemon` (`start`, `stop`, `status`), `gateway`, `info` (`--json`, `--raw`), `doctor` (`--json`), `test`, `version`, `help`. |
| **Privacy Shield** | `src/config.js`, `src/router.js` | 3 presets (`local`, `balanced`, `strict`). `GridRouter.getPublicTelemetry()` quantizes host metrics into coarse buckets (`tier`, `loadBucket`, `memBucket`, `standbyReady`), hiding CPU model, exact core count, RAM bytes, and hostname. `strict` enables `strictTransport`, disables DHT/STUN/PEX, and forces `isolatePerRequester`. |
| **Cryptography & PoC** | `src/crypto.js`, `src/node.js` | Ephemeral ECDH (`prime256v1`) / X25519 + Ed25519 mutual handshake auth (`requireHandshakeSignature`), RFC 5869 HKDF-SHA512 epoch-rotated session keys, AES-256-GCM (12B IV, 16B tag, bound AAD), RFC 6479 sliding-window anti-replay, constant-time HMAC-SHA256 Proof-of-Compute (`signProofOfCompute` / `verifyProofOfCompute`). |
| **Zero-Trust Sandbox** | `src/sandbox.js` (`StandbySandbox`, `StandbyWorkerPool`) | Escape-decoding & invisible-char-stripping `normalizeTaskCode()` + `validateTaskCode()` AST/token guard; null-prototype `node:vm` realms (`codeGeneration: { strings: false, wasm: false }`, `microtaskMode: 'afterEvaluate'`); frozen intrinsics; deterministic virtual time & PRNG seeds; `worker_threads` with V8 `resourceLimits` and concurrency/memory slot queue. |
| **WASM Sandbox** | `src/wasm.js` (`WasmEngine`, `WasmWorkerPool`) | Magic/version header validation, LEB128 Memory/Import section pre-inspection (`inspectWasmMemoryLimits`), mandatory `maxPages` bounds (default 256 pages = 16 MB), SharedArrayBuffer TOCTOU copy defense, SHA-256 LRU compiled module cache, `allowEnvImports: false` default, VM timeout watchdog + worker termination. |
| **Transport & DHT** | `src/node.js`, `src/dht.js`, `src/transport/` | `P2PNode` over TCP/IPC with `node:v8` framing, `P2PStream` multiplexed flow-controlled bidirectional streams, 256B padding buckets, `dispatchPipelinedBatch()`. `KademliaDHT` (160-bit XOR, k=20, alpha=3), RFC 5389 `StunClient` + `UdpHolePuncher`, RFC 6455 `WebSocketServer`/`WebSocketClient`. |
| **Routing, Consensus & Ledger** | `src/router.js`, `src/ledger.js`, `src/checkpoint.js`, `src/daemon.js` | CPU (`0.25`) / free RAM (`0.10`) load shedding with Schmitt-trigger hysteresis, BitTorrent token-bucket bandwidth caps, `runChokingRound()` tit-for-tat + optimistic unchoke, `selectRarestShard()`, `triggerEndgame()`, `CheckpointManager` SHA-256 snapshots, `evaluateConsensus()` (Byzantine majority + reputation updates), `BigInt` micro-credit (`1e-6`) `ProofOfComputeLedger` with escrow & hash-chained audit log, `node:cluster` `OpenSideDaemon`. |
| **AI HTTP Gateway** | `src/gateway.js` (`OpenSideGateway`) | OpenAI (`/v1/models`, `/v1/models/:id`, `/v1/chat/completions` + SSE, `/v1/embeddings`), Anthropic (`/v1/messages` + SSE), `/health`, Bearer/`x-api-key` constant-time auth, explicit `allowedOrigins` CORS, `inferenceHandler` extension hook. |

### 2.2 Verified Gaps & Production Limitations in Current Code
1. **Gateway Inference Stub (`src/gateway.js`):** Without `options.inferenceHandler`, `/v1/chat/completions` and `/v1/messages` execute a message-word-count/checksum shard and return a summary string (`[Open-Side ComputeSea] Executed ...`), and `/v1/embeddings` returns a 16-dim charCode toy vector. No local inference upstream (Ollama/llama.cpp/vLLM/Foundry Local), no `/v1/responses`, and no MCP server endpoint exist.
2. **No WASI or Linear-Memory Data ABI (`src/wasm.js`):** `validateWasmArgs()` restricts WASM arguments to scalar `number | bigint`. Built-in `node:wasi` (`preview1`) is not wired, preventing polyglot Rust/C/Zig/TinyGo WASI workloads and WASM-based AI/tool execution.
3. **Missing Guardrail Dimensions (`src/router.js`, `src/config.js`):** `config.js` defines `schedule` (`startHour`, `endHour`, `idleOnly`), but `GridRouter.canAcceptShard()` does not check `isWithinSchedule()`. There are no thermal, battery/AC power, GPU/VRAM, or foreground-app ("Game Mode" / event-loop burst) guardrails.
4. **Unwired Resilience & Flat Scheduling (`src/index.js`, `src/router.js`):** `ComputeSea.submitWorkload()` dispatches single-replica shards (`selectOptimalNodes(..., 1)`) and does not wire `evaluateConsensus()` or `triggerEndgame()`. `createTaskPartitions()` handles flat map-arrays only—no DAG/pipeline stages or split-cost routing.
5. **Unimplemented Blinded Relay & Auto-Discovery (`src/node.js`, `src/config.js`):** `strict` preset specifies `enableRelay: true` and `.osmesh` includes `relayEndpoints`, but no blinded relay forwarding exists for symmetric NATs. `KademliaDHT`, `StunClient`, and LAN multicast discovery are not auto-wired into `ComputeSea.start()` / `joinMesh()`.
6. **Missing CLI Commands & Ledger Persistence (`bin/open-side.js`, `src/ledger.js`):** No CLI commands for `run`, `peers`, `ledger`, `bench`, `relay`, `mcp`, or `service`. Ledger state is ephemeral in memory unless callers invoke `exportState()` manually.

---

## 3. Competitive & Standards Analysis (2025–2026)

### 3.1 Microsoft Edge/Peer Compute Patent (`US 2026/0349820 A1` / `US 12,792,414 B2`)
- **Identity & Status:** *"Opportunistic Micro-training on Edge Devices Using Spare GPU Utilization"*, assigned to Microsoft Technology Licensing, LLC (filed April 2025, published/granted November 2026). **Patent filing only**—no announced consumer product or SDK as of late 2026.
- **Technical Mechanics:**
  - **Dependency-Graph Task Decomposition:** Central coordinator maps ML model dependency graphs, identifies candidate split points, and scores splits using a weighted formula combining **communication cost**, **memory overhead**, and **data locality**.
  - **Zero-Impact Host Guardrails:** Continuously monitors CPU/GPU utilization, RAM/VRAM, thermal output, power draw, memory bandwidth, and compute queue depths; dynamically scales micro-tasks and throttles/pauses/cancels when heavy foreground workloads (e.g., gaming) launch.
  - **Byzantine Validation & Weighted Aggregation:** Cross-checks results across multiple edge devices and aggregates asynchronous updates weighted by trustworthiness, data staleness, and historical reliability.
  - **Incentives:** Opt-in compute tracking for credits (cash, store credits, or priority model access).
- **Blind Spots Open-Side Exploits:**
  1. **Centralized Coordinator & Corporate Lock-In:** Requires trusting Microsoft's central coordinator with workload dependency graphs, device identity, and granular hardware/activity telemetry.
  2. **No Consumer Privacy Shield:** Telemetry collection leaks detailed hardware profiles and usage patterns (gaming/work hours) upstream; no quantized telemetry or blinded/ephemeral peer IDs.
  3. **Zero User Federation:** Users cannot spin up private lab/team meshes (`openside://`) or share credits peer-to-peer without Microsoft acting as clearinghouse.
  4. **Training-Only / Vaporware:** No shipping code, no local control center, no OpenAI/Anthropic/MCP API surface.

### 3.2 Microsoft Foundry Local & Azure Local (2025–2026)
- **Architecture:** Split into **Foundry Local (Client)** (on-device SDKs in Python, JS, C#, C++, Rust using ONNX-GenAI without an Azure subscription) and **Foundry Local on Azure Local (Enterprise)** (Azure Arc-enabled Kubernetes clusters with `Model` and `ModelDeployment` CRDs, ONNX-GenAI + vLLM runtimes, OpenAI-compatible `/v1/chat/completions` & `/v1/predict`, Entra ID / API key / K8s auth).
- **Blind Spots:** Client Foundry Local is strictly **single-device** (cannot pool idle LAN/WAN peers), while Azure Local requires **full Kubernetes + Azure Arc** enterprise infrastructure—inaccessible to ad-hoc developer meshes, home labs, or lightweight edge pools.

### 3.3 OSS Peer-to-Peer AI & Compute Projects (2025–2026)
- **Exo (`exo-explore/exo`):** Python (3.12+) + Rust (`exo_rs`) P2P local LLM cluster using **mDNS** auto-discovery (+ `--bootstrap-peers`), ring-memory-weighted layer partitioning, **Apple MLX / Tinygrad** backends, and **Thunderbolt RDMA**, exposing OpenAI/Claude/Ollama APIs. *Blind spots:* Heavy multi-runtime dependencies; **zero untrusted-code sandbox**; no cryptographic per-shard PoC or Byzantine consensus; no CPU/thermal/game-mode idle guardrails; no anti-freerider credit ledger.
- **Petals:** BitTorrent-style pipeline parallelism for 70B–405B LLMs over `libp2p` Kademlia DHT with 4-bit/8-bit quantization and LoRA tuning. *Blind spots:* **Plaintext prompt/activation exposure across anonymous volunteer nodes**; no integrity/Byzantine verification of hidden states; no economic incentives (high churn); "slowest link" public-internet latency collapse; Python/PyTorch/CUDA heavy.
- **Mesh-LLM & Iroh:** Rust distributed LLM inference built on **iroh** (QUIC P2P). Uses dial-by-public-key, automatic QUIC NAT hole-punching, stateless E2EE regional iroh relays, and QUIC ALPN multiplexing (`mesh-llm/1` gossip/HTTP, `mesh-llm-control/1`, `skippy-stage/2` activation streaming) with Local, Peer-Routed, and Split ("Skippy") modes at `localhost:9337/v1`. *Blind spots:* **No zero-trust sandbox** for arbitrary workloads; LLM-only; no host CPU/thermal/battery guardrails or credit ledger; depends on Rust/iroh binary & external relay fleet.
- **OpenTela (formerly OpenFabric):** User-space overlay unifying sovereign/institutional HPC clusters (e.g., SwissAI on *Alps*) over `libp2p` with **CRDT gossip** for partition-tolerant service discovery, bridging Slurm with vLLM/SGLang behind an OpenAI API. *Blind spots:* HPC-datacenter centric; no consumer privacy shield/quantized telemetry; no VM/WASM sandbox or micro-credit accounting.
- **Prime Intellect / Gensyn / Akash / BOINC:**
  - *Prime Intellect:* Compute Exchange + **OpenDiLoCo** (2-level low-communication outer-optimizer SGD weight sync across continents) + RL post-training. Heavy ML/cloud stack.
  - *Gensyn:* Trustless ML compute verification (probabilistic proof-of-learning) + **RL Swarm** (P2P gossip RL rollouts). Blockchain/ML-specific, no lightweight consumer sandbox or privacy shield.
  - *Akash Network:* Permissionless decentralized cloud marketplace leasing containers/GPUs. Coarse-grained rental, not opportunistic standby compute or sub-second sandboxed shards.
  - *BOINC:* Legacy volunteer grid for science. Centralized project servers, weak synchronous/interactive UX, no zero-trust P2P mesh or AI/MCP gateway.

### 3.4 2025–2026 Protocol & Runtime Standards
- **WASI 0.2 (Preview 2) & Node.js Reality:** WASI 0.2 stabilized the Component Model (WIT interfaces + capability-based deny-by-default sandboxing), with Preview 3 introducing async streams/futures. **Critical Node.js constraint:** Node's built-in `node:wasi` natively implements **WASI Preview 1 (`version: 'preview1'`) only** (`uvwasi`); WASI 0.2 components require external transpilers like Bytecode Alliance `jco` + `preview2-shim`. Therefore, a zero-dependency Open-Side runtime must target **`node:wasi` Preview 1** (with empty `preopens: {}` and strict memory/timeout caps) plus a lightweight **JSON-over-linear-memory ABI**, keeping WIT/Component adapters optional.
- **Model Context Protocol (MCP):** Industry-standard client-server protocol for AI tools, resources, and prompts (stdio + Streamable HTTP/SSE), increasingly paired with **WASM-sandboxed MCP tool execution** (`wasmcp`).
- **OpenAI Responses API (`/v1/responses`):** Replaced raw completions as the primary 2025–2026 agentic primitive—supporting stateful multi-turn item lists, background execution, reasoning outputs, and **native remote MCP tool invocation**.
- **Node.js `node:quic` Reality:** As of Node 25/26, `node:quic` (backed by `ngtcp2`/`nghttp3`) is **experimental** (`--experimental-quic`, stability `1.0`) and absent in Node 18/22/24. Open-Side must keep `node:net` + `node:dgram` + RFC 6455 WSS as its universal zero-dep transport, treating `node:quic` strictly as an optional progressive upgrade when `--experimental-quic` is enabled.

---

## 4. Verified Feature Matrix

| Capability | Open-Side (`v1.0.0`) | MS Patent `2026/0349820` | MS Foundry / Azure Local | Exo (`exo-explore/exo`) | Petals | Mesh-LLM / Iroh | OpenTela | Prime Intellect / Gensyn | Akash / BOINC |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Runtime Dependencies** | **0** (`node:*` only) | N/A (Patent only) | Heavy (ONNX / vLLM / K8s Arc) | Heavy (Py 3.12, Rust, MLX/Tinygrad) | Heavy (PyTorch, CUDA, libp2p) | Rust binary + iroh relays | Heavy (libp2p, Slurm, vLLM) | Heavy (PyTorch, DePIN stack) | Container/OS or C++ client |
| **Setup & Onboarding** | **1-cmd `up` + `openside://` + `.osmesh` + Web UI** | Concept (Opt-in agent) | SDK or Azure Arc cluster | Auto mDNS (LAN) | CLI + public/private swarm | Rust CLI + public key dial | User-space HPC setup | Cloud UI / Python node | Wallet/CLI or project URL |
| **P2P NAT Traversal & Relay** | STUN + UDP hole-punch + WSS (**Relay missing**) | Central coordinator | N/A (LAN/Cluster) | mDNS + `--bootstrap-peers` | libp2p DHT | **Iroh QUIC hole-punch + E2EE relay** | libp2p | Cluster / P2P gossip | Public IP / Central server |
| **Privacy & Telemetry Shield** | **3 Presets + Quantized buckets + Blinded IDs** | Central telemetry (no privacy shield) | Single-device or Enterprise tenant | LAN trust (raw HW shared) | **Leaks prompts to untrusted peers** | E2EE QUIC, raw GPU specs | Institutional trust | Public / semi-trusted | Public specs / Central |
| **Zero-Trust Execution Sandbox** | **AST + null-proto VM + worker limits + WasmEngine** | Concept (OS/GPU isolation) | OS / K8s container | **None** (trusted peers) | **None** (model weights only) | **None** (model inference only) | **None** (vLLM worker) | Container / Probabilistic PoL | Container / Native binary |
| **Byzantine Consensus & PoC** | **HMAC PoC + 2-of-3 `evaluateConsensus` (unwired in `submitWorkload`)** | Byzantine cross-check + weighted agg. | Single trusted runtime | **None** | **None** | **None** | **None** | **Gensyn PoL / OpenDiLoCo** | BOINC quorum redundancy |
| **Economic / Credit Ledger** | **BigInt micro-credit escrow + SHA-256 audit log** | Corporate store/cash credits | Azure billing / Free SDK | **None** | **None** | **None** | **None** | Token / Exchange market | AKT tokens / Non-monetary |
| **Idle / Host Guardrails** | **CPU 25% + RAM 10% hysteresis** (no thermal/battery/game) | **CPU/GPU/RAM/VRAM/Thermal/Power/Game** | None (dedicated runtime) | None | None | None | Slurm preemption | Dedicated nodes | BOINC idle/battery prefs |
| **DAG / Pipeline Split Compute** | Flat array sharding only | **Dependency-graph split-cost scoring** | Single/K8s replica | **Ring layer split + RDMA** | **Pipeline layer split** | **Skippy pipeline split** | Hetero cluster routing | **OpenDiLoCo / RL Swarm** | Container / Independent WU |
| **AI Gateway & Agent Standards** | OpenAI Chat/Emb + Anthropic (**stubbed inference**) | Training-focused | **ONNX-GenAI / vLLM OpenAI API** | **OpenAI / Claude / Ollama** | Custom Python client | **OpenAI API (`:9337/v1`)** | **OpenAI API** | Training / Inference API | Raw compute / Science |

---

## 5. Concrete Zero-Dependency (`node:*` Only) Upgrade Plan to Surpass All Competitors

Every upgrade below uses **exclusively `node:*` core modules** (`dependencies: {}`, `devDependencies: {}`), preserving Open-Side's security invariants and Privacy Shield.

### 5.1 Protocol, Transport & Scheduling Upgrades (SCS-002 / v1.1–v1.2)
1. **Dependency-Graph DAG & Split-Cost Scheduler (`src/router.js`, `src/index.js`):**
   - *Goal:* Surpass Microsoft `US 2026/0349820 A1` without a central coordinator.
   - *Design:* Add `submitDAG(dagSpec)` / stage dependencies (`dependsOn`, `reduceFn`) to `ComputeSea` and `GridRouter`. Score peer placement with a weighted cost function matching Microsoft's triad—`score = w_comm * estimatedTransferBytes + w_mem * shardMemOverhead - w_loc * localityBonus + latencyPenalty`—using `node:crypto` content hashes for data locality (`CheckpointManager` cache affinity).
2. **Wire Byzantine Consensus & Speculative Endgame into `ComputeSea.submitWorkload()` (`src/index.js`):**
   - *Goal:* Turn `GridRouter.evaluateConsensus()` and `triggerEndgame()` from library primitives into live execution guarantees.
   - *Design:* Add `options.verifyMode = 'poc' | 'quorum'` (`quorumSize = 3`) and `options.speculativeEndgame = true` to `submitWorkload()`. Dispatches redundant replicas to distinct `peerTable` nodes, cancels slow stragglers on majority agreement (`2-of-3`), slashes dissenting peer `reputationScore`, and settles rewards via `ProofOfComputeLedger`.
3. **CRDT Gossip Mesh Overlay (`src/gossip.js` over `P2PNode` / `P2PStream`):**
   - *Goal:* Match OpenTela's partition-tolerant service discovery without `libp2p`.
   - *Design:* Implement a compact Last-Writer-Wins Element-Set (LWW-Set) + Lamport-clock gossip protocol over `P2PStream` (`MSG` frames) propagating *only* quantized peer capabilities (`tier`, `loadBucket`, `memBucket`, `models[]`, `relayReady`) in `balanced` mode (disabled in `local`/`strict`).
4. **Blinded Credit-Metered Relay Transport (`src/transport/relay.js`, `src/node.js`):**
   - *Goal:* Match Mesh-LLM/Iroh's symmetric-NAT reachability while strictly preserving `strict` Privacy Shield zero-IP-leak.
   - *Design:* Relay nodes forward opaque, already-encrypted `P2PNode` AES-256-GCM envelopes keyed by ephemeral `routingToken = HKDF(sharedSecret, "relay-route")` over `net.Socket` or RFC 6455 `WebSocket`. Relays verify tiny per-KB/per-frame `ProofOfComputeLedger` micro-vouchers without seeing plaintext, payload metadata, or requester/worker identities.
5. **LAN mDNS / Multicast Auto-Discovery & Auto-Wired STUN/DHT (`node:dgram`):**
   - *Goal:* Match Exo's zero-config LAN clustering.
   - *Design:* Add opt-in UDP multicast (`224.0.0.251:5353` / mesh beacon) in `balanced` mode only (`disabled` in `local`/`strict`) and wire `StunClient` + `KademliaDHT` into `ComputeSea.start()` and `joinMesh()`. Keep TCP/WSS/UDP hole-punching universal; guard `node:quic` behind feature detection (`--experimental-quic` on Node >=25).

### 5.2 Host Guardrails: Thermal, Battery, GPU & "Game Mode" (`src/router.js`, `src/config.js`)
1. **Enforce `schedule` Windows (`src/config.js` -> `GridRouter.canAcceptShard()`):**
   - Wire existing `isWithinSchedule(guardrails.schedule)` directly into `GridRouter.canAcceptShard()` and `ComputeSea` admission so scheduled windows (`22:00–07:00`) actually gate shard acceptance.
2. **Zero-Dep Thermal, Battery, Foreground-Burst ("Game Mode") & GPU Probe:**
   - Use `node:perf_hooks.monitorEventLoopDelay()` for instant (<100ms) foreground CPU/responsiveness burst detection alongside bounded `node:child_process.execFile` probes (cached every 5–10s, fail-open/graceful fallback if OS tool absent, never blocking event loop):
     - **Battery/AC:** `pmset -g batt` (macOS), `/sys/class/power_supply/*/status` (Linux), PowerShell/CIM `Win32_Battery` (Windows) — auto-pause when on battery below `minBatteryPct` (default `30%`).
     - **Thermal:** `/sys/class/thermal/thermal_zone*/temp` (Linux), optional `nvidia-smi --query-gpu=temperature.gpu,utilization.gpu,memory.free --format=csv,noheader,nounits` — shed shards above thermal ceiling (e.g. `80°C`).
     - **Game / Focus Mode:** Configurable process watchlist (e.g. fullscreen/game binaries) + GPU utilization > `30%` triggers immediate shard pause/eviction.
     - **Privacy Invariant:** Raw sensor numbers stay strictly local; only quantized `thermalBucket` (`COOL`/`WARM`/`HOT`) and `powerBucket` (`AC`/`BATTERY`) ever appear in `getPublicTelemetry()`.

### 5.3 WASI Preview 1, Real AI Inference Gateway & MCP Server
1. **`node:wasi` Preview 1 + Linear-Memory JSON ABI (`src/wasm.js`):**
   - Integrate built-in `node:wasi` (`new WASI({ version: 'preview1', preopens: {}, args, env: {} })`) inside `WasmWorkerPool` so polyglot Rust/C/Zig `.wasm` binaries execute safely with **zero filesystem/env access** and strict `maxPages` + worker termination timeouts.
   - Define a zero-dep **SCS-WASM JSON ABI** (`openside_alloc(len)` + `openside_exec(ptr, len) -> outPtrLen`) so WASM modules can process arbitrary JSON/tensor payloads rather than just `(i32, i32)`.
2. **Real AI Execution in `OpenSideGateway` (`src/gateway.js`):**
   - **OpenAI Responses API (`POST /v1/responses`):** Add stateful response items + tool-call loop support alongside `/v1/chat/completions`, `/v1/messages`, and `/v1/embeddings`.
   - **Zero-Dep Local Inference Upstream Discovery & Mesh Routing:** Probe loopback/configured inference engines (`node:http` to Ollama `:11434`, llama.cpp `:8080`, vLLM, or Foundry Local) and advertise loaded model IDs via quantized gossip. `OpenSideGateway` routes requests across peers hosting the target model (or splits pipeline stages via DAG shards), falling back cleanly to sandboxed JS/WASM compute when `body.compute` is used.
3. **Native MCP Server Surface (`src/mcp.js`, `open-side mcp`, `POST /mcp`):**
   - Implement JSON-RPC 2.0 Model Context Protocol over `stdio` and Streamable HTTP/SSE (`node:http`), exposing mesh tools (`mesh_status`, `submit_shard`, `run_wasm`, `list_peers`, `verify_ledger`) so AI agents (Claude, Codex, OpenAI Responses API) can dispatch sandboxed WASM/JS tools directly across the user's mesh.

### 5.4 CLI, Ledger Persistence, UI & OS Packaging (`bin/open-side.js`, `src/ledger.js`, `src/ui.js`)
- **7 New CLI Subcommands:**
  - `open-side run <file.js|file.wasm> [--input <json>] [--quorum 3]` — run ad-hoc JS/WASM/DAG workloads from CLI.
  - `open-side peers [list|choke|reputation]` — inspect peer tiers, RTT, and tit-for-tat status.
  - `open-side ledger [balance|audit|export|verify]` — inspect micro-credits, verify SHA-256 hash chain, and export/import Ed25519-signed snapshots (auto-persisted in AppData `ledger.json`).
  - `open-side bench [--shards 32] [--wasm]` — measure local sandbox latency, worker pool throughput, and mesh RTT.
  - `open-side relay [--port 9443]` — launch a dedicated blinded credit-metered relay node.
  - `open-side mcp [--stdio|--port 8090]` — run the MCP server bridge.
  - `open-side service <install|uninstall|status>` — generate native `systemd` unit (Linux), `launchd` plist (macOS), or Windows Scheduled Task / Service wrapper around `open-side daemon`.
- **UI Control Center Upgrades (`src/ui.js`):** Display thermal/battery/schedule guardrail state, active consensus/quorum verification stats, connected MCP/Gateway models, and one-click relay toggle—retaining loopback pinning and zero external frontend assets.
