# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `1.1.x` | Supported |
| `1.0.x` | Supported |
| `< 1.0.0` | End of life |

## Zero-Trust & Fail-Closed Guarantees

Open-Side (**SCS-001 / SCS-002**) enforces fail-closed boundaries across cryptography, host telemetry, sandbox execution, blinded relaying, local control/AI surfaces, and economic settlement using exclusively native Node.js core modules (`node:*`).

### 1. Transport, Session Cryptography, Relay & PoC Integrity (`src/crypto.js`, `src/node.js`, `src/transport/relay.js`)
- **Mutual Identity & Key Exchange**: Ephemeral ECDH / X25519 (`requireEphemeralKey` enforced in `strict` mode) paired with Ed25519 identity authentication (`requireHandshakeSignature: true`) and RFC 5869 HKDF-SHA512 key derivation.
- **Authenticated Encryption**: AES-256-GCM with 12-byte CSPRNG IVs, 16-byte authentication tags, bound AAD, and RFC 6479 sliding-window anti-replay protection.
- **Zero-Knowledge Blinded Relay**: `BlindedRelayServer` splices `RelayTunnelStream` (`Duplex`) connections by opaque `relayToken` with bounded TTL, `maxConcurrentStreams`, `maxFrameSize`, `maxPreAuthBytes`, and sliding-window `maxBytesPerMin` limits without decrypting inner `P2PNode` payloads or session keys.
- **Secret-Bound Proof-of-Compute**: HMAC-SHA256 PoC attestations require an explicit session or HMAC secret (never a public key) or an Ed25519 signature over canonical metrics.

### 2. Local Web Control Center, AI Gateway & MCP Security (`src/ui.js`, `src/gateway.js`, `src/mcp.js`)
- **Loopback Pinning (`OpenSideUI`, `open-side mcp --http`)**: Binds strictly to `127.0.0.1`, `::1`, or `localhost`; rejects mismatched `Host` or cross-origin `Origin` headers with HTTP `403`.
- **CSPRNG Session Auth**: Requires a per-session 24-byte CSPRNG token validated with `crypto.timingSafeEqual`; sets `HttpOnly; SameSite=Strict` cookies when unlocked.
- **No Wildcard CORS & Loopback Upstream Pinning (`OpenSideGateway`)**: Omits `Access-Control-Allow-Origin: *` by default; `validateUpstreamUrl()` restricts `--upstream` inference bridges to loopback hosts (`127.0.0.1` / `::1` / `localhost`) or explicit `allowedUpstreamHosts` without embedded credentials, and `/v1/responses` caps response history at 256 entries.

### 3. Host Telemetry, Gossip & Sandbox Isolation (`src/router.js`, `src/gossip.js`, `src/sandbox.js`, `src/wasm.js`)
- **Privacy Shield Presets (`src/config.js`)**: `local`, `balanced`, and `strict` presets restrict network discovery (`CapabilityGossip` and `LanDiscovery` fail closed outside `balanced`; port `5353` mDNS collision rejected), quantize public telemetry (`tier`, `loadBucket`, `memBucket`, `thermalBucket`, `powerBucket`), and support per-requester worker isolation.
- **Resource & Escape Guardrails**: CPU (`<= 25%`), free-RAM (`>= 10%`), thermal, battery, schedule, bandwidth, and event-loop/game-mode thresholds shed load fail-closed; untrusted JS runs in null-prototype `node:vm` contexts with AST token validation, microtask loop traps, and bounded `worker_threads` / `WebAssembly.Memory` / WASI Preview 1 (`preopens: {}`, `env: {}`) limits.

### 4. Supply-Chain Invariant
- `package.json` enforces `dependencies: {}` and `devDependencies: {}` (`npm run verify:deps`).

## Reporting a Vulnerability
Please report security issues privately via GitHub Security Advisories or email `pc1209920@gmail.com` with affected module, minimal reproduction, Node.js version, and expected fail-closed behavior.
- **Initial Response SLA**: Within 48 hours.
- **Triage & Fix Target**: Coordinated advisory within 30 days.
