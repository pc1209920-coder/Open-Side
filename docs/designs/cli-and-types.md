# EGM Design Specification: CLI & TypeScript Type System

## 1. Objectives & Executive Summary

To make Open-Side accessible to every developer, cloud platform, AI agent, and enterprise environment, this specification introduces:
1. **Universal Zero-Dependency CLI Binary (`bin/open-side.js`)**: An executable tool runnable via `npx open-side` or global installation without adding any external dependencies.
2. **First-Class TypeScript Declarations (`types/index.d.ts`)**: Comprehensive, strongly-typed interface definitions exported directly via `package.json` for full IDE autocompletion, type safety, and IntelliSense.

---

## 2. CLI Architecture & Commands

### 2.1 Design Invariants
- **Zero External Dependencies**: Implemented strictly with Node.js built-in modules (`node:util`, `node:process`, `node:path`, `node:fs`).
- **Standard Exit Codes**: Exits with code `0` on success, `1` on error, and `2` on usage / argument errors.
- **Composable Output**: Supports structured JSON output (`--json`) for automated piping to other CLI tools or AI agents.

### 2.2 Command Index

```sh
open-side <command> [options]

Commands:
  start               Start a standalone Single Compute Sea node or simulation
  daemon <action>     Manage headless cluster daemon (start, stop, status)
  gateway             Start the OpenAI/Anthropic compatible AI HTTP Gateway
  test                Run the internal protocol verification test suite
  info                Inspect local hardware telemetry, node ID, and capabilities
  version, --version  Print Open-Side protocol version
  help, --help        Display command usage and options
```

### 2.3 Options & Arguments
- `start`:
  - `--port, -p <number>`: TCP port to bind (default: ephemeral `0`).
  - `--ipc`: Prefer local IPC named pipe / Unix domain socket.
  - `--sim`: Run the end-to-end Single Compute Sea protocol simulation.
- `daemon`:
  - `<action>`: `start`, `stop`, or `status`.
  - `--workers, -w <number>`: Number of cluster worker processes to fork (default: `os.cpus().length`).
- `gateway`:
  - `--port, -p <number>`: HTTP port for gateway (default: `8080`).
  - `--apiKey <string>`: Require Bearer API key authentication.
- `info`:
  - `--json`: Output raw telemetry and capabilities as machine-readable JSON.

---

## 3. TypeScript Type System Architecture

### 3.1 Type Export Invariant
- `types/index.d.ts` provides complete typings for all 12 modules and transport classes.
- Exported via `package.json` with `"types": "types/index.d.ts"` and `"exports": { ".": { "types": "./types/index.d.ts", "default": "./src/index.js" } }`.

### 3.2 Coverage
- Strongly-typed class constructors and options dictionaries.
- Event listener signatures with exact event payload types.
- Error hierarchy types (`QueueFullError`, `FrameTooLargeError`, `DoubleSpendAttemptError`, etc.).
- Telemetry snapshot and hardware metric interfaces.
