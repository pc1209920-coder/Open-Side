# Goldfish Annotated Review Report

**Target:** `concepts_brief.md` (`full file`)  
**Status:** resolved (Round 1 Elephant triage completed; Round 2 updates assigned to `architect` and `goldfish`)

## Summary of Resolution
- **Accepted & Proposed Fixes (`PROPOSE FIX`):** 11 items (3 Blockers, 6 Majors, 2 Nits)
- **Contested (`CONTEST`):** 0
- **Escalated (`ESCALATE`):** 0

---

## Prioritized Findings & Elephant Resolutions

### [Issue 1] [`goldfish`] - Severity: Blocker
* **Affected Scope:** [concepts_brief.md](file:///c:/Users/pc120/Documents/REPO/concepts_brief.md#L17) (and L61, L107)
* **Discrepancy Description:** Non-existent `ProofOfComputeLedger.importState()` cited as existing API; `src/ledger.js` implements `exportState()` and `static fromState(snapshot, options)`.
* **AI Suggestion:** `PROPOSE FIX`
* **Justification:** Verified in codebase; using `fromState()` avoids duplicate state-import APIs and reuses existing signature/audit-log checks.
* **Proposed Edit:** Replace all references to `ProofOfComputeLedger.importState()` with `ProofOfComputeLedger.fromState()`.

### [Issue 2] [`goldfish`] - Severity: Blocker
* **Affected Scope:** [concepts_brief.md](file:///c:/Users/pc120/Documents/REPO/concepts_brief.md#L30) (and L52, L59, L104)
* **Discrepancy Description:** `node:wasi` requires `--experimental-wasi-unstable-preview1` on Node 18 (`engines.node >= 18.0.0`), so unconditional `require('node:wasi')` would crash `getCapabilities()` and `npm run test:types` on Node 18.
* **AI Suggestion:** `PROPOSE FIX`
* **Justification:** Zero-dependency and Node `>=18` compatibility require lazy `try { require('node:wasi') } catch {}` probing.
* **Proposed Edit:** Specify lazy `node:wasi` loading in `src/wasm.js`, add `caps.wasi` boolean in `ComputeSea.getCapabilities()`, and fail closed with an actionable error when `mode: 'wasi-preview1'` is requested without `node:wasi`.

### [Issue 3] [`goldfish`] - Severity: Blocker
* **Affected Scope:** [concepts_brief.md](file:///c:/Users/pc120/Documents/REPO/concepts_brief.md#L40) (and L101)
* **Discrepancy Description:** Blinded relay crypto (`HKDF(sessionSecret, "relay-route")`), anonymous `ProofOfComputeLedger` micro-vouchers, and `P2PNode` socket integration are underspecified and incompatible with existing `net.Socket` binding and `ProofOfComputeLedger.verifyAndSettle()`.
* **AI Suggestion:** `PROPOSE FIX`
* **Justification:** A third-party relay does not hold the end-to-end requester-worker `sessionSecret`, and `P2PNode` binds directly to `net.Socket`.
* **Proposed Edit:** Define concrete blinded relay architecture:
  1. Worker registers a signed/opaque `relayToken` (with TTL and max concurrent streams) on `BlindedRelayServer`.
  2. Requester dials the relay with `{ relayToken }` and receives a `node:stream.Duplex` tunnel spliced to the worker, running standard `P2PNode` ECDH/HKDF/AES-256-GCM end-to-end encryption unmodified inside the tunnel.
  3. Relay enforces per-token TTL, max frame size, and sliding-window byte/frame quotas (`maxBytesPerMin`), with optional signed relay settlement receipts via existing `ProofOfComputeLedger.transfer()` rather than unimplemented bearer cash.

### [Issue 4] [`goldfish`] - Severity: Major
* **Affected Scope:** [concepts_brief.md](file:///c:/Users/pc120/Documents/REPO/concepts_brief.md#L42) (and L46, L95)
* **Discrepancy Description:** `GridRouter.dispatchShard()` and `ProofOfComputeLedger` require unique `shardId`s; `'cancelShard'` event in `P2PNode` has no abort handler in worker sandboxes; `<3` peer fallback and straggler payout conflict.
* **AI Suggestion:** `PROPOSE FIX`
* **Justification:** Necessary for deterministic consensus and exact ledger conservation ($B_{\text{total}} = \sum B_i + E$).
* **Proposed Edit:** Specify replica-qualified IDs (`${shardId}#r${index}`), wire `'cancelShard'` to abort active local `StandbySandbox`/`WasmEngine` executions, add `quorumFallback: 'fail' | 'best-effort'` (default `'fail'` for strict quorum, `'best-effort'` when fewer than `quorumSize` peers exist), and release canceled straggler escrow back to requester (no payout for incomplete/late replicas).

### [Issue 5] [`goldfish`] - Severity: Major
* **Affected Scope:** [concepts_brief.md](file:///c:/Users/pc120/Documents/REPO/concepts_brief.md#L13) (and L41, L61, L98-L99)
* **Discrepancy Description:** `ComputeSea` does not forward `schedule` or bandwidth limits to `GridRouter` or `addLocalWorker`; `pauseOnBattery: true` default makes `minBatteryPct` dead and threatens laptop tests; `idleOnly` lacks a defined probe.
* **AI Suggestion:** `PROPOSE FIX`
* **Justification:** Ensures guardrails actually gate execution without breaking laptop developer workflows.
* **Proposed Edit:** Forward full `guardrails` to `GridRouter` and `addLocalWorker` (with `checkHostTelemetry: true` in `open-side up`); change default to `power: { pauseOnBattery: false, minBatteryPct: 25 }` (shed when on battery below 25%, or always if user sets `pauseOnBattery: true`); define `idleOnly` via cached best-effort OS idle/event-loop/CPU heuristic.

### [Issue 6] [`goldfish`] - Severity: Major
* **Affected Scope:** [concepts_brief.md](file:///c:/Users/pc120/Documents/REPO/concepts_brief.md#L47) (and L64, L102)
* **Discrepancy Description:** `GridRouter.consumeBandwidth()` is never wired; `224.0.0.251:5353` collides with OS mDNS daemons; unconditional discovery in `ComputeSea.start()` risks breaking offline unit tests.
* **AI Suggestion:** `PROPOSE FIX`
* **Justification:** Prevents port collisions with Bonjour/Avahi/mDNSResponder and preserves deterministic unit tests.
* **Proposed Edit:** Wire `consumeBandwidth()` in `P2PNode`; switch LAN multicast to site-local `239.255.79.83:41234` (configurable); make `autoDiscover` opt-in on `ComputeSea` (default `false` in constructor, `true` in `open-side up` under `balanced` preset).

### [Issue 7] [`goldfish`] - Severity: Major
* **Affected Scope:** [concepts_brief.md](file:///c:/Users/pc120/Documents/REPO/concepts_brief.md#L67) (and L116-L132)
* **Discrepancy Description:** Deferring `types/index.d.ts` updates to the end breaks `npm run test:types` after earlier work packages.
* **AI Suggestion:** `PROPOSE FIX`
* **Justification:** Every work package must leave `npm run test:types` green.
* **Proposed Edit:** Require each work package to update `types/index.d.ts` for any public exports or class methods it adds.

### [Issue 8] [`goldfish`] - Severity: Major
* **Affected Scope:** [concepts_brief.md](file:///c:/Users/pc120/Documents/REPO/concepts_brief.md#L12) (and L29, L60, L117)
* **Discrepancy Description:** `F32.02` failure (`status: 'FAILED'`) was assumed to be a queue timer race without verifying the exact error from `test/m6_ledger_e2e.test.js:1235`.
* **AI Suggestion:** `PROPOSE FIX`
* **Justification:** Must diagnose the actual failure reason before patching.
* **Proposed Edit:** Require root-cause inspection of `F32.02` (`status: 'FAILED'`) in `WP-1` prior to fixing.

### [Issue 9] [`goldfish`] - Severity: Major
* **Affected Scope:** [concepts_brief.md](file:///c:/Users/pc120/Documents/REPO/concepts_brief.md#L42) (and L71, L96, L104-L105, L127-L132)
* **Discrepancy Description:** Unspecified Gateway upstream/MCP/`/v1/responses` contracts, `submitDAG` `reduceFn` trust boundary, WASI `_start()` compatibility contradiction, and misplacement of CLI/UI into Codex follow-on rather than delivering production CLI/UI now.
* **AI Suggestion:** `PROPOSE FIX`
* **Justification:** All core SCS-002 features plus CLI commands (`run`, `peers`, `ledger`, `bench`, `relay`, `mcp`, `service`) and UI updates must ship production-ready now, while Codex receives clean Wave-2 extensions.
* **Proposed Edit:**
  1. Gateway: `POST /v1/responses` (stateless + bounded 256-entry LRU `previous_response_id`), explicit opt-in `--upstream <url>` loopback HTTP proxy (`node:http`, bypassing 1500ms VM timeout), and `src/mcp.js` (`stdio` + `POST /mcp`).
  2. DAG: `reduceFn` supports AST-validated sandboxed JS string OR trusted in-process callback, plus `wasmBinary` stage execution.
  3. WASI: Support BOTH standard WASI Preview 1 `_start()` (`stdin` JSON -> `stdout` JSON) AND optional `openside_alloc`/`openside_exec` ABI.
  4. Staging: Move CLI (`run`, `peers`, `ledger`, `bench`, `relay`, `mcp`, `service`), UI updates, `types/index.d.ts`, and `docs/specs/SCS-002-protocol.md` into the immediate parallel swarm (`WP-1`..`WP-4`), and define Wave-2 extensions (WebRTC browser bridge, multi-node chaos/soak suite, Node >= 25 QUIC probe, release/SBOM packaging) as the GPT/Codex handoff.

### [Issue 10] [`goldfish`] - Severity: Nit
* **Affected Scope:** [concepts_brief.md](file:///c:/Users/pc120/Documents/REPO/concepts_brief.md#L42) (and L104, L109)
* **Discrepancy Description:** `WasmEngine` is the primary API alongside `WasmWorkerPool`; `src/ui.js` uses safe escaped SVG `innerHTML` for `#svgWrap`.
* **AI Suggestion:** `PROPOSE FIX`
* **Proposed Edit:** Specify WASI support in both `WasmEngine` and `WasmWorkerPool`; note `#svgWrap` uses XML-escaped `renderInviteSvgCard()` while all dynamic text uses `textContent`.

### [Issue 11] [`goldfish`] - Severity: Nit
* **Affected Scope:** [concepts_brief.md](file:///c:/Users/pc120/Documents/REPO/concepts_brief.md#L60) (and L98, L128)
* **Discrepancy Description:** Minor filler phrasing ("cleanly", "quiet, responsive node") and stray `--experimental-quic` note without a task.
* **AI Suggestion:** `PROPOSE FIX`
* **Proposed Edit:** Tighten wording to plain technical prose and move optional Node >= 25 QUIC adapter cleanly to Wave-2.
