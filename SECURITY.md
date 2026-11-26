# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `1.0.x` | Supported |
| `< 1.0.0` | End of life |

## Zero-Trust & Fail-Closed Guarantees

Open-Side (**SCS-001**) enforces fail-closed boundaries across cryptography, host telemetry, sandbox execution, local control surfaces, and economic settlement using exclusively native Node.js core modules (`node:*`).

### 1. Transport, Session Cryptography & PoC Integrity (`src/crypto.js`, `src/node.js`)
- **Mutual Identity & Key Exchange**: Ephemeral ECDH / X25519 key exchange paired with Ed25519 identity authentication (`requireHandshakeSignature: true`) and RFC 5869 HKDF-SHA512 key derivation.
- **Authenticated Encryption**: AES-256-GCM with 12-byte CSPRNG IVs, 16-byte authentication tags, bound AAD, and RFC 6479 sliding-window anti-replay protection.
- **Secret-Bound Proof-of-Compute**: HMAC-SHA256 PoC attestations require an explicit session or HMAC secret (never a public key) or an Ed25519 signature over canonical metrics.

### 2. Local Web Control Center & AI Gateway Security (`src/ui.js`, `src/gateway.js`)
- **Loopback Pinning (`OpenSideUI`)**: Binds strictly to `127.0.0.1`, `::1`, or `localhost`; rejects mismatched `Host` or cross-origin `Origin` headers with HTTP `403`.
- **CSPRNG Session Auth**: Requires a per-session 24-byte CSPRNG token validated with `crypto.timingSafeEqual`; sets `HttpOnly; SameSite=Strict` cookies when unlocked.
- **No Wildcard CORS on Gateway**: `OpenSideGateway` omits `Access-Control-Allow-Origin: *` by default; cross-origin requests require explicit `allowedOrigins` or `apiKey` authentication.

### 3. Host Telemetry & Sandbox Isolation (`src/router.js`, `src/sandbox.js`, `src/wasm.js`)
- **Privacy Shield Presets (`src/config.js`)**: `local`, `balanced`, and `strict` presets restrict network discovery, quantize public telemetry, and support per-requester worker isolation.
- **Resource & Escape Guardrails**: CPU (`<= 25%` default) and free-RAM (`>= 10%` default) thresholds shed load fail-closed; untrusted JS runs in null-prototype `node:vm` contexts with AST token validation, microtask loop traps, and bounded `worker_threads` / `WebAssembly.Memory` limits.

### 4. Supply-Chain Invariant
- `package.json` enforces `dependencies: {}` and `devDependencies: {}` (`npm run verify:deps`).

## Reporting a Vulnerability
Please report security issues privately via GitHub Security Advisories or email `pc1209920@gmail.com` with affected module, minimal reproduction, Node.js version, and expected fail-closed behavior.
- **Initial Response SLA**: Within 48 hours.
- **Triage & Fix Target**: Coordinated advisory within 30 days.
