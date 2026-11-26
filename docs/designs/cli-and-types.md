# Design Specification: CLI, Web Control Center & TypeScript Type System

## 1. Objectives

Provide instant zero-configuration onboarding (`open-side up`), secure local visual control (`OpenSideUI`), portable mesh invitations (`openside://` & `.osmesh`), and verified TypeScript coverage (`types/index.d.ts`).

## 2. CLI Commands (`bin/open-side.js`)

| Command | Purpose |
| :--- | :--- |
| `open-side up` | Starts `ComputeSea`, local worker, optional `OpenSideGateway`, and `OpenSideUI` with chosen `--preset` and `--join` |
| `open-side ui` | Launches the loopback-pinned Web Control Center (`127.0.0.1`) |
| `open-side invite` | Generates signed `openside://` URI, `.osmesh` descriptor, and SVG invite card |
| `open-side join <target>` | Verifies and joins an `openside://` URI or `.osmesh` file |
| `open-side start` | Starts a standalone node (`--port`, `--ipc`, `--preset`) or runs simulation (`--sim`) |
| `open-side daemon <action>` | Starts, queries (`status`), or stops (`stop`) the cluster daemon via local IPC & PID file |
| `open-side gateway` | Starts the OpenAI/Anthropic HTTP gateway (`--port`, `--apiKey`, `--allow-origin`) |
| `open-side info` | Displays quantized telemetry (`--raw` for hardware details, `--json` for scripts) |
| `open-side doctor` | Checks Node `>=18`, OS AppData writability, modules, and VM sandbox health |
| `open-side test` | Runs the native `node --test` suite |

## 3. TypeScript Declarations (`types/index.d.ts`)

- Exported via `package.json` (`types` and `exports["."].types`).
- Covers all core classes (`ComputeSea`, `OpenSideUI`, `OpenSideGateway`, `OpenSideDaemon`, `GridRouter`, `MeshCryptoEngine`, `StandbySandbox`, `StandbyWorkerPool`, `WasmEngine`, `P2PNode`, `P2PStream`, `ProofOfComputeLedger`, `CheckpointManager`, `KademliaDHT`, `StunClient`, `NatTraversal`, `UdpHolePuncher`, `WebSocketServer`, `WebSocketClient`, `WebSocketConnection`), config presets, invite APIs, and error hierarchy.
- Verified by `npm run test:types` against runtime exports and class prototype methods.
