# Contributing to Open-Side Protocol

Thank you for contributing to **Open-Side** (`open-side-protocol`), implementing the **Single Compute Sea (SCS-001)** decentralized compute standard.

## Core Engineering Invariants

1. **Zero External Dependencies**: Both `dependencies` and `devDependencies` in `package.json` MUST remain empty (`{}`). Use only native `node:*` core modules.
2. **Fail-Closed Security & Privacy**: Never accept public keys as HMAC secrets, never expose wildcard `*` CORS by default on local HTTP surfaces, and always quantize public peer telemetry.
3. **TypeScript Parity**: Every exported symbol and public class method must stay synchronized with `types/index.d.ts` (`npm run test:types` verifies this automatically).
4. **Clean State Paths**: Store runtime state, PID files, and logs in the OS AppData directory (`src/config.js` `resolveStatePaths()`), never in `process.cwd()`.

## Developer Setup & Verification

```sh
git clone https://github.com/pc1209920-coder/Open-Side.git
cd Open-Side

npm run verify:deps   # Confirm 0 external packages
npm run check         # Syntax check across src/ and bin/
npm run test:types    # Verify runtime exports match types/index.d.ts
npm test              # Run native node:test suite
npm run doctor        # Verify environment and sandbox health
```

## Repository Structure

```text
Open-Side/
├── bin/open-side.js             # Zero-dep CLI (up, ui, invite, join, daemon, gateway, doctor)
├── src/
│   ├── index.js                 # ComputeSea orchestrator & public exports
│   ├── config.js                # Privacy Shield presets, guardrails, OS AppData paths
│   ├── ui.js                    # Local Web Control Center (127.0.0.1 HTTP + SSE)
│   ├── daemon.js                # Multi-process cluster daemon & local IPC control
│   ├── gateway.js               # OpenAI / Anthropic compatible HTTP gateway
│   ├── crypto.js                # ECDH/X25519, Ed25519, HKDF-SHA512, AES-256-GCM, PoC
│   ├── router.js                # Telemetry load shedding, tiering, consensus
│   ├── sandbox.js               # V8 VM isolation, AST validator, StandbyWorkerPool
│   ├── wasm.js                  # Bounded WebAssembly sandbox engine
│   ├── ledger.js                # Micro-credit Proof-of-Compute ledger
│   ├── checkpoint.js            # Resumable state snapshots
│   ├── dht.js                   # 160-bit Kademlia DHT
│   ├── node.js                  # Binary framing & multiplexed P2P transport
│   └── transport/
│       ├── nat.js               # RFC 5389 STUN & UDP hole punching
│       ├── websocket.js         # RFC 6455 WebSocket transport
│       └── invite.js            # Signed openside:// URIs & .osmesh descriptors
├── test/                        # Native node:test suites
├── types/index.d.ts             # TypeScript declarations
└── docs/
    ├── specs/SCS-001-protocol.md
    ├── designs/
    └── reports/
```

## Pull Request Checklist
- [ ] `npm run check`, `npm run verify:deps`, `npm run test:types`, and `npm test` all pass.
- [ ] No external dependencies introduced.
- [ ] New CLI flags, config presets, or API surfaces are reflected in `types/index.d.ts` and `docs/`.
