# Architecture & Design Sitemap

Index of specifications, design documents, and audit reports for **Open-Side (Single Compute Sea Protocol — SCS-001 / SCS-002)**.

## Protocol & Design Specifications

| Document | Status | Scope |
| :--- | :--- | :--- |
| [`docs/specs/SCS-001-protocol.md`](../specs/SCS-001-protocol.md) | **Active (v1.0.0)** | Baseline standard specification: wire framing, Privacy Shield presets, `openside://` & `.osmesh` invites, PoC, and host guardrails. |
| [`docs/specs/SCS-002-protocol.md`](../specs/SCS-002-protocol.md) | **Active (v1.1)** | Extension specification: opportunistic thermal/power/game-mode guardrails, DAG scheduling, 2-of-3 quorum & speculative endgame, blinded `Duplex` relay, `CapabilityGossip`, LAN discovery, dual-ABI WASI Preview 1, `/v1/responses`, and MCP server. |
| [`docs/designs/architecture.md`](./architecture.md) | **Active** | System architecture, subsystem boundaries, and security guarantees. |
| [`docs/designs/cli-and-types.md`](./cli-and-types.md) | **Active (SCS-002)** | CLI command reference (`up`, `run`, `peers`, `ledger`, `bench`, `relay`, `mcp`, `service`, etc.), Web Control Center, and TypeScript declaration verification. |
| [`concepts_brief.md`](../../concepts_brief.md) | **Design Brief (SCS-002)** | Architectural problem framing, inventive contradiction resolutions, and v1.1 / Wave-2 staging. |

## Subsystem Contracts & Reports

| Document | Scope |
| :--- | :--- |
| [`src/README.md`](../../src/README.md) | Core source subsystem contracts |
| [`src/transport/README.md`](../../src/transport/README.md) | Transport subsystem contracts (NAT, WebSocket, Invite, Blinded Relay) |
| [`test/README.md`](../../test/README.md) | Test harness map and execution commands |
| [`docs/reports/competitive-benchmark-2026.md`](../reports/competitive-benchmark-2026.md) | Competitive & protocol benchmark analysis (SCS-002 design input) |
| [`docs/reports/scs-002-goldfish-review.md`](../reports/scs-002-goldfish-review.md) | EGM adversarial Goldfish audit & Elephant resolution report for SCS-002 |
| [`docs/reports/v0.9.0-audit.md`](../reports/v0.9.0-audit.md) | Historical v0.9.0-beta audit & release verification report |
