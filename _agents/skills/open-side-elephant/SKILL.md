---
name: open-side-elephant
description: Project context and architectural blueprint for the Open-Side Single Compute Sea protocol.
license: Apache-2.0
---

# Open-Side Protocol Elephant Skill

Project context and architectural guidelines for Open-Side: a hardware-agnostic, zero-dependency decentralized P2P compute protocol pooling idle hardware into an encrypted execution mesh.

## Repository Blueprints & Key Context

- **Source Hay Blueprint**: [`src/README.md`](../../src/README.md) — Comprehensive contract rollup of all 14 core modules, topology, and invariants.
- **Transport Peanuts Contract**: [`src/transport/README.md`](../../src/transport/README.md) — Leaf contract for RFC 5389 STUN NAT traversal and RFC 6455 WebSockets.
- **Test Harness Blueprint**: [`test/README.md`](../../test/README.md) — Test map covering 466 passing tests across 42 suites.
- **Formal EGM Architecture Spec**: [`docs/designs/architecture.md`](../../docs/designs/architecture.md) — Complete Heilmeier Catechism, threat model, cryptographic wire protocol, and sandbox boundaries.
- **CLI & Types Spec**: [`docs/designs/cli-and-types.md`](../../docs/designs/cli-and-types.md) — Specifications for the CLI binary and TypeScript declarations.

---

## Core Invariants (MUST ALWAYS RESPECT)

1. **Zero External Dependencies**: Zero `dependencies` or `devDependencies` in `package.json`. Use only native Node.js core modules (`node:*`).
2. **Fail-Closed Hardware Gating**:
   - Host CPU > 25% or free memory < 10% MUST shed or queue execution.
   - Zero available compute nodes under `failClosed: true` MUST immediately reject without silent hang.
3. **Cryptographic Rigor**:
   - Identity: NIST `prime256v1` ECDH.
   - Session Derivation: RFC 5869 HKDF-SHA512.
   - Shard Encryption: AES-256-GCM with 16-byte tag, monotonic sequence counter, and anti-replay sliding window.
   - Attestation: HMAC-SHA256 constant-time verification.
4. **Zero-Trust Sandbox Boundary**:
   - V8 VM contexts MUST execute with null prototype dictionaries and frozen globals.
   - Never expose `process`, `require`, `fs`, `child_process`, or ambient network inside the sandbox.
5. **Deterministic Ledger Conservation**:
   - Fixed-point micro-credit arithmetic (`1e-6`) using `BigInt`. Total system balance is conserved ($B_{\text{total}} = \sum B_i + E$).

---

## Verification Commands

```sh
# Run full test suite (466 tests)
npm test

# Run syntax check across all source files
npm run check

# Verify zero external dependencies
npm run verify:deps

# Run protocol simulation
npm start
```
