# Architecture & Design Sitemap

Index of specifications, design documents, and audit reports for **Open-Side (Single Compute Sea Protocol v1.0.0)**.

## Protocol & Design Specifications

| Document | Status | Scope |
| :--- | :--- | :--- |
| [`docs/specs/SCS-001-protocol.md`](../specs/SCS-001-protocol.md) | **Active (v1.0.0)** | International standard specification: wire framing, Privacy Shield presets, `openside://` & `.osmesh` invites, PoC, and host guardrails. |
| [`docs/designs/architecture.md`](./architecture.md) | **Active (v1.0.0)** | System architecture, subsystem boundaries, and security guarantees. |
| [`docs/designs/cli-and-types.md`](./cli-and-types.md) | **Active (v1.0.0)** | CLI command reference, Web Control Center, and TypeScript declaration verification. |

## Subsystem Contracts & Reports

| Document | Scope |
| :--- | :--- |
| [`src/README.md`](../../src/README.md) | Core source subsystem contracts |
| [`src/transport/README.md`](../../src/transport/README.md) | Transport subsystem contracts (NAT, WebSocket, Invite) |
| [`test/README.md`](../../test/README.md) | Test harness map and execution commands |
| [`docs/reports/v0.9.0-audit.md`](../reports/v0.9.0-audit.md) | Historical v0.9.0-beta audit & release verification report |
