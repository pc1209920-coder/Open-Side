---
name: Bug report
about: Report a bug in Open-Side CLI, protocol mesh, sandbox, relay, or AI/MCP gateway
title: '[Bug]: '
labels: bug
assignees: ''

---

**Describe the bug**
A clear and concise description of what went wrong and what fail-closed behavior you expected.

**To Reproduce**
Steps or CLI command to reproduce:
1. Command run (e.g. `npx open-side up --preset balanced` or `npx open-side run ...`)
2. Configuration / Privacy Shield preset (`local`, `balanced`, `strict`)
3. Observed error or output

**Environment & Diagnostics**
- OS: [e.g. Windows 11, Ubuntu 24.04, macOS 15]
- Node.js version (`node -v`): [must be `>= 18.0.0`]
- Open-Side version (`npx open-side --version`): [e.g. `1.1.0`]
- Output of `npx open-side doctor --json` (redact any local paths if needed):
```json

```

**Relevant Subsystem**
- [ ] CLI (`bin/open-side.js`)
- [ ] Core Grid / DAG / Consensus (`src/index.js`, `src/router.js`)
- [ ] Sandbox / WASI (`src/sandbox.js`, `src/wasm.js`)
- [ ] Transport / Relay / Gossip (`src/node.js`, `src/transport/relay.js`, `src/gossip.js`)
- [ ] Ledger (`src/ledger.js`)
- [ ] Web Control Center (`src/ui.js`)
- [ ] AI Gateway / MCP (`src/gateway.js`, `src/mcp.js`)

**Additional context**
Add logs, failing test output (`npm test`), or screenshots here.
