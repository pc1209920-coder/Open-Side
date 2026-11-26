# Changelog

All notable changes to **Open-Side (Single Compute Sea Protocol)** are documented in this file.

## [1.0.0] - 2026-11-26

### Added
- **1-Command Launch & Control (`bin/open-side.js`)**: Added `open-side up`, `open-side ui`, `open-side join`, `open-side invite`, and `open-side doctor` commands for instant zero-config onboarding.
- **Local Web Control Center (`src/ui.js`)**: Zero-dependency `node:http` + SSE (`/api/events`) dashboard bound strictly to loopback (`127.0.0.1`), protected by `Host`/`Origin` pinning and a per-session CSPRNG token with Pause/Resume, Emergency Kill Switch, CPU/RAM/Bandwidth sliders, Privacy Shield switcher, sandbox guarantee badges, and `openside://` / `.osmesh` invite tools.
- **Privacy Shield Presets & OS AppData Config (`src/config.js`)**: Added `local`, `balanced`, and `strict` presets, normalized resource/bandwidth/schedule guardrails, and OS-native state storage (`%APPDATA%/open-side`, `~/.config/open-side`, `~/Library/Application Support/open-side`).
- **SCS-001 Protocol Specification (`docs/specs/SCS-001-protocol.md`)**: Formal international specification covering wire framing, cryptographic handshakes, privacy presets, `openside://` invite URIs, `.osmesh` descriptors, and sandbox isolation.

### Changed
- **ComputeSea Orchestrator (`src/index.js`)**: Forwarded `nodeId`, `maxCpuThreshold`, `minFreeMemRatio`, and `privacyPreset`; eliminated throwaway `MeshCryptoEngine` allocation; removed `getCapabilities()` dead checks and duplicate `unref()`; isolated `cancelWorkload()` to target workloads; coalesced `gracefulTeardown()` signals; enforced explicit session HMAC secrets for local/simulation PoC signing (never `publicKey`); added `pause()`, `resume()`, `emergencyKill()`, `createInvite()`, `joinMesh()`, and `getPublicTelemetry()`.
- **Cluster Daemon (`src/daemon.js`)**: Moved default PID/log paths to OS AppData; added cross-process local IPC control server (`queryStatus()` / `stopRunning()`); wired `enableGateway` with `enableLedger: true` and cluster-backed execution; fixed multi-SIGINT force-exit handler.
- **AI HTTP Gateway (`src/gateway.js`)**: Dynamic version from `package.json`; removed wildcard `*` CORS default (requires `allowedOrigins` or `apiKey`); added `req.destroy()` on `413` and abort/close guards across all endpoints; upgraded chat/messages formatting from real `ComputeSea` execution results.
- **TypeScript Definitions (`types/index.d.ts`) & Verification (`package.json`)**: Aligned declarations across all modules and replaced the `test:types` existence stub with runtime export/method signature checks.
- **Repository Hygiene**: Removed duplicate `verified_release/` snapshot (eliminating double-counted test runs) and archived `v0.9.0` audit report under `docs/reports/v0.9.0-audit.md`.

## [0.9.1-beta] - 2026-11-18
- Added CLI binary (`bin/open-side.js`), TypeScript definitions (`types/index.d.ts`), and EGM design specifications (`docs/designs/`).

## [0.9.0-beta] - 2026-11-14
- Initial public beta featuring `ComputeSea`, `GridRouter`, `MeshCryptoEngine`, `StandbySandbox`, `P2PNode`, `ProofOfComputeLedger`, `CheckpointManager`, `KademliaDHT`, `WasmEngine`, `OpenSideDaemon`, `OpenSideGateway`, `StunClient`, and `WebSocketServer`.
