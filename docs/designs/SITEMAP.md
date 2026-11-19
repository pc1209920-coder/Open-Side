# EGM Architecture & Design Sitemap

Index of architectural blueprints, formal design specifications, and contract audits for the Open-Side Single Compute Sea protocol.

## Design Specifications

| Document | Status | Scope & Key Focus Areas |
| :--- | :--- | :--- |
| [`architecture.md`](./architecture.md) | **Approved (v0.9.1)** | Core Single Compute Sea protocol architecture: zero-dependency runtime, cryptographic session wire protocol (ECDH + HKDF-SHA512 + AES-256-GCM), fail-closed OS telemetry gating, zero-trust V8 sandbox, Byzantine consensus, Kademlia DHT, and Proof-of-Compute ledger. |
| [`cli-and-types.md`](./cli-and-types.md) | **Approved (v0.9.1)** | Developer ergonomics specification: native zero-dependency CLI binary (`bin/open-side.js`) and comprehensive TypeScript definitions (`types/index.d.ts`). |

---

## Contract Blueprints

| Blueprint | Level | Description |
| :--- | :--- | :--- |
| [`src/README.md`](../../src/README.md) | **Hay (Parent)** | Subsystem-wide architectural contracts, topology, module exports, and system invariants. |
| [`src/transport/README.md`](../../src/transport/README.md) | **Peanuts (Leaf)** | Transport package contract: STUN NAT traversal (`nat.js`) and WebSockets (`websocket.js`). |
| [`test/README.md`](../../test/README.md) | **Hay (Parent)** | Test harness blueprint: test suite map, coverage areas, mocking rules, and execution matrix. |

---

## Maintenance & Audit Rituals

- **Drift Detection**: Run `/egm-drift-report` weekly to compare design contracts with active source code.
- **Verification Gate**: Any PR must pass all 466 test assertions across Node 18, 20, and 22 with zero external dependencies.
