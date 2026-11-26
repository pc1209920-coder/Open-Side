'use strict';

const EventEmitter = require('node:events');
const crypto = require('node:crypto');
const vm = require('node:vm');
const os = require('node:os');
const { Worker } = require('node:worker_threads');

const WASM_PAGE_SIZE = 65536; // 64 KB per WebAssembly page
const DEFAULT_INITIAL_PAGES = 1; // 64 KB
const DEFAULT_MAX_PAGES = 256; // 16 MB max default memory
const MAX_ALLOWED_PAGES = 65536; // 4 GB spec ceiling for 32-bit WebAssembly
const DEFAULT_MAX_EXECUTION_MS = 2000;
const DEFAULT_MAX_CACHE_ENTRIES = 100;

// WASM binary magic header \0asm (0x00, 0x61, 0x73, 0x6d)
const WASM_MAGIC = Buffer.from([0x00, 0x61, 0x73, 0x6d]);
// WASM binary version 1 header (0x01, 0x00, 0x00, 0x00)
const WASM_VERSION_1 = Buffer.from([0x01, 0x00, 0x00, 0x00]);
const MAX_WASM_BINARY_BYTES = 16 * 1024 * 1024; // 16 MB

const MODULE_MEMORY_LIMITS = new WeakMap();
const MEMORY_MAX_PAGES = new WeakMap();

/**
 * Normalizes any BufferSource into a standalone Uint8Array copy, guarding against
 * SharedArrayBuffer TOCTOU races and supporting DataView/ArrayBuffer/Buffer/Uint8Array.
 * @param {Buffer|Uint8Array|ArrayBuffer|ArrayBufferView} binary
 * @returns {Uint8Array|null}
 */
function normalizeWasmBytes(binary) {
  if (!binary) {
    return null;
  }
  let view;
  if (binary instanceof ArrayBuffer) {
    view = new Uint8Array(binary);
  } else if (typeof SharedArrayBuffer !== 'undefined' && binary instanceof SharedArrayBuffer) {
    view = new Uint8Array(binary);
  } else if (ArrayBuffer.isView(binary)) {
    view = new Uint8Array(binary.buffer, binary.byteOffset, binary.byteLength);
  } else {
    return null;
  }

  if (view.byteLength < 8 || view.byteLength > MAX_WASM_BINARY_BYTES) {
    return null;
  }

  // Always copy into a dedicated private Uint8Array to eliminate SharedArrayBuffer or caller mutation TOCTOU
  return view.slice();
}

function hasValidWasmMagicAndVersion(bytes) {
  if (!bytes || bytes.byteLength < 8 || bytes.byteLength > MAX_WASM_BINARY_BYTES) {
    return false;
  }
  return (
    bytes[0] === WASM_MAGIC[0] &&
    bytes[1] === WASM_MAGIC[1] &&
    bytes[2] === WASM_MAGIC[2] &&
    bytes[3] === WASM_MAGIC[3] &&
    bytes[4] === WASM_VERSION_1[0] &&
    bytes[5] === WASM_VERSION_1[1] &&
    bytes[6] === WASM_VERSION_1[2] &&
    bytes[7] === WASM_VERSION_1[3]
  );
}

/**
 * Validates whether a buffer starts with standard WebAssembly magic bytes and version 1 header.
 * Accepts Buffer, Uint8Array, ArrayBuffer, and ArrayBufferViews (DataView).
 * Defensively copies SharedArrayBuffer views to prevent TOCTOU race tampering.
 * @param {Buffer|Uint8Array|ArrayBuffer|ArrayBufferView} binary
 * @returns {boolean}
 */
function isValidWasmHeader(binary) {
  if (!binary) {
    return false;
  }
  let bytes;
  if (Buffer.isBuffer(binary) || binary instanceof Uint8Array) {
    if (typeof SharedArrayBuffer !== 'undefined' && binary.buffer instanceof SharedArrayBuffer) {
      bytes = new Uint8Array(binary.slice(0, 8));
      const len = binary.byteLength;
      if (len < 8 || len > MAX_WASM_BINARY_BYTES) return false;
      return (
        bytes[0] === WASM_MAGIC[0] &&
        bytes[1] === WASM_MAGIC[1] &&
        bytes[2] === WASM_MAGIC[2] &&
        bytes[3] === WASM_MAGIC[3] &&
        bytes[4] === WASM_VERSION_1[0] &&
        bytes[5] === WASM_VERSION_1[1] &&
        bytes[6] === WASM_VERSION_1[2] &&
        bytes[7] === WASM_VERSION_1[3]
      );
    }
    bytes = binary;
  } else if (binary instanceof ArrayBuffer) {
    bytes = new Uint8Array(binary);
  } else if (ArrayBuffer.isView(binary)) {
    bytes = new Uint8Array(binary.buffer, binary.byteOffset, binary.byteLength);
  } else {
    return false;
  }

  return hasValidWasmMagicAndVersion(bytes);
}

function readVarUint32(bytes, state) {
  let result = 0;
  let shift = 0;
  for (let i = 0; i < 5; i++) {
    if (state.offset >= bytes.byteLength) {
      throw new RangeError('Unexpected EOF while reading WASM LEB128');
    }
    const byte = bytes[state.offset++];
    result |= (byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) {
      return result >>> 0;
    }
    shift += 7;
  }
  throw new RangeError('Malformed WASM LEB128 integer');
}

function readWasmLimits(bytes, state) {
  if (state.offset >= bytes.byteLength) {
    throw new RangeError('Unexpected EOF while reading WASM limits');
  }
  const flags = bytes[state.offset++];
  const hasMax = (flags & 0x01) !== 0;
  const isShared = (flags & 0x02) !== 0;
  const initial = readVarUint32(bytes, state);
  const maximum = hasMax ? readVarUint32(bytes, state) : undefined;
  return { hasMax, isShared, initial, maximum };
}

/**
 * Inspects a WebAssembly binary's Import (section 2) and Memory (section 5) declarations
 * to extract declared memory page limits before compilation/instantiation.
 * @param {Uint8Array} bytes
 * @returns {Array<{ source: 'import'|'internal', hasMax: boolean, isShared: boolean, initial: number, maximum?: number }>}
 */
function inspectWasmMemoryLimits(bytes) {
  if (!hasValidWasmMagicAndVersion(bytes)) {
    return [];
  }
  const memories = [];
  const state = { offset: 8 };

  try {
    while (state.offset < bytes.byteLength) {
      const sectionId = bytes[state.offset++];
      const sectionLen = readVarUint32(bytes, state);
      const sectionEnd = state.offset + sectionLen;
      if (sectionEnd > bytes.byteLength) {
        break;
      }

      if (sectionId === 2) {
        // Import section
        const count = readVarUint32(bytes, state);
        for (let i = 0; i < count && state.offset < sectionEnd; i++) {
          const modLen = readVarUint32(bytes, state);
          state.offset += modLen;
          const fieldLen = readVarUint32(bytes, state);
          state.offset += fieldLen;
          if (state.offset >= sectionEnd) break;
          const kind = bytes[state.offset++];
          if (kind === 0) {
            readVarUint32(bytes, state);
          } else if (kind === 1) {
            state.offset += 1; // elemtype
            readWasmLimits(bytes, state);
          } else if (kind === 2) {
            const limits = readWasmLimits(bytes, state);
            memories.push({ source: 'import', ...limits });
          } else if (kind === 3) {
            state.offset += 2; // valtype + mut
          } else {
            break;
          }
        }
      } else if (sectionId === 5) {
        // Memory section
        const count = readVarUint32(bytes, state);
        for (let i = 0; i < count && state.offset < sectionEnd; i++) {
          const limits = readWasmLimits(bytes, state);
          memories.push({ source: 'internal', ...limits });
        }
      }

      state.offset = sectionEnd;
    }
  } catch {
    // Malformed sections will be rejected by WebAssembly.Module compilation
  }

  return memories;
}

function validateMemoryLimitsAgainstMax(memories, maxPages) {
  for (const mem of memories) {
    if (mem.initial > maxPages) {
      throw new RangeError(`WASM memory initial pages (${mem.initial}) exceeds maxPages limit (${maxPages})`);
    }
    if (mem.source === 'internal') {
      if (!mem.hasMax) {
        throw new RangeError('WASM module internal memory must declare an explicit maximum page limit');
      }
      if (mem.maximum > maxPages) {
        throw new RangeError(`WASM module memory maximum (${mem.maximum} pages) exceeds maxPages limit (${maxPages})`);
      }
      if (mem.initial > mem.maximum) {
        throw new RangeError(`WASM module memory initial (${mem.initial}) exceeds declared maximum (${mem.maximum})`);
      }
    } else if (mem.source === 'import') {
      if (mem.hasMax && mem.maximum > maxPages) {
        throw new RangeError(`WASM imported memory maximum (${mem.maximum} pages) exceeds maxPages limit (${maxPages})`);
      }
      if (mem.hasMax && mem.initial > mem.maximum) {
        throw new RangeError(`WASM imported memory initial (${mem.initial}) exceeds declared maximum (${mem.maximum})`);
      }
    }
  }
}

function validateWasmArgs(args) {
  if (!Array.isArray(args)) {
    throw new TypeError('Invalid args: must be an array');
  }
  const cleanArgs = new Array(args.length);
  for (let i = 0; i < args.length; i++) {
    const v = args[i];
    if (typeof v !== 'number' && typeof v !== 'bigint') {
      throw new TypeError(`Invalid WASM arg at index ${i}: must be a number or bigint`);
    }
    cleanArgs[i] = v;
  }
  return cleanArgs;
}

/**
 * Generates a minimal valid WebAssembly binary exporting an 'add(i32, i32) -> i32' function.
 * Used for synthetic tests, health checks, and micro-benchmarking without any external compiler.
 * @returns {Buffer}
 */
function createMinimalAddWasm() {
  return Buffer.from([
    0x00, 0x61, 0x73, 0x6d, // \0asm (magic)
    0x01, 0x00, 0x00, 0x00, // version 1
    // Type section: 1 type (func (i32, i32) -> i32)
    0x01, 0x07, 0x01, 0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f,
    // Function section: 1 func with type 0
    0x03, 0x02, 0x01, 0x00,
    // Export section: export "add" as func 0
    0x07, 0x07, 0x01, 0x03, 0x61, 0x64, 0x64, 0x00, 0x00,
    // Code section: func 0 body (local.get 0, local.get 1, i32.add, end)
    0x0a, 0x09, 0x01, 0x07, 0x00, 0x20, 0x00, 0x20, 0x01, 0x6a, 0x0b
  ]);
}

/**
 * Generates a minimal valid WebAssembly binary with an infinite loop 'spin() -> void'.
 * Used for timeout interruption tests.
 * @returns {Buffer}
 */
function createInfiniteLoopWasm() {
  return Buffer.from([
    0x00, 0x61, 0x73, 0x6d, // \0asm
    0x01, 0x00, 0x00, 0x00, // version 1
    // Type section: 1 type, () -> ()
    0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
    // Function section: 1 func, type 0
    0x03, 0x02, 0x01, 0x00,
    // Export section: 1 export "spin" -> func 0
    0x07, 0x08, 0x01, 0x04, 0x73, 0x70, 0x69, 0x6e, 0x00, 0x00,
    // Code section: 1 func, body (loop void, br 0, end loop, end func)
    0x0a, 0x09, 0x01, 0x07, 0x00, 0x03, 0x40, 0x0c, 0x00, 0x0b, 0x0b
  ]);
}

const WASM_WORKER_SCRIPT = `
'use strict';
const { parentPort, workerData } = require('node:worker_threads');
const crypto = require('node:crypto');

const WASM_PAGE_SIZE = ${WASM_PAGE_SIZE};
const MAX_CACHE = 64;
const modCache = new Map();

function readVarUint32(bytes, state) {
  let result = 0;
  let shift = 0;
  for (let i = 0; i < 5; i++) {
    if (state.offset >= bytes.byteLength) throw new RangeError('Unexpected EOF');
    const byte = bytes[state.offset++];
    result |= (byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) return result >>> 0;
    shift += 7;
  }
  throw new RangeError('Malformed LEB128');
}

function readWasmLimits(bytes, state) {
  if (state.offset >= bytes.byteLength) throw new RangeError('Unexpected EOF');
  const flags = bytes[state.offset++];
  const hasMax = (flags & 0x01) !== 0;
  const initial = readVarUint32(bytes, state);
  const maximum = hasMax ? readVarUint32(bytes, state) : undefined;
  return { hasMax, initial, maximum };
}

function inspectMemoryLimits(bytes) {
  const memories = [];
  const state = { offset: 8 };
  try {
    while (state.offset < bytes.byteLength) {
      const sectionId = bytes[state.offset++];
      const sectionLen = readVarUint32(bytes, state);
      const sectionEnd = state.offset + sectionLen;
      if (sectionEnd > bytes.byteLength) break;
      if (sectionId === 2) {
        const count = readVarUint32(bytes, state);
        for (let i = 0; i < count && state.offset < sectionEnd; i++) {
          const ml = readVarUint32(bytes, state); state.offset += ml;
          const fl = readVarUint32(bytes, state); state.offset += fl;
          if (state.offset >= sectionEnd) break;
          const kind = bytes[state.offset++];
          if (kind === 0) readVarUint32(bytes, state);
          else if (kind === 1) { state.offset += 1; readWasmLimits(bytes, state); }
          else if (kind === 2) memories.push({ source: 'import', ...readWasmLimits(bytes, state) });
          else if (kind === 3) state.offset += 2;
          else break;
        }
      } else if (sectionId === 5) {
        const count = readVarUint32(bytes, state);
        for (let i = 0; i < count && state.offset < sectionEnd; i++) {
          memories.push({ source: 'internal', ...readWasmLimits(bytes, state) });
        }
      }
      state.offset = sectionEnd;
    }
  } catch {}
  return memories;
}

function executeJob(job) {
  const { binaryBytes, exportName, args, initialPages, maxPages, allowEnvImports } = job;
  const bytes = binaryBytes instanceof Uint8Array ? binaryBytes : new Uint8Array(binaryBytes);

  const limits = inspectMemoryLimits(bytes);
  for (const mem of limits) {
    if (mem.initial > maxPages) {
      throw new RangeError('WASM memory initial pages exceeds maxPages limit');
    }
    if (mem.source === 'internal') {
      if (!mem.hasMax) throw new RangeError('WASM module internal memory must declare an explicit maximum page limit');
      if (mem.maximum > maxPages) throw new RangeError('WASM module memory maximum exceeds maxPages limit');
      if (mem.initial > mem.maximum) throw new RangeError('WASM module memory initial exceeds declared maximum');
    } else if (mem.source === 'import' && mem.hasMax && mem.maximum > maxPages) {
      throw new RangeError('WASM imported memory maximum exceeds maxPages limit');
    }
  }

  const hash = crypto.createHash('sha256').update(bytes).digest('hex');
  let mod = modCache.get(hash);
  if (mod) {
    modCache.delete(hash);
    modCache.set(hash, mod);
  } else {
    mod = new WebAssembly.Module(bytes);
    if (modCache.size >= MAX_CACHE) {
      const oldest = modCache.keys().next().value;
      modCache.delete(oldest);
    }
    modCache.set(hash, mod);
  }

  const sandboxedMem = new WebAssembly.Memory({
    initial: initialPages,
    maximum: maxPages
  });
  const imports = Object.create(null);
  const jsNs = Object.create(null);
  jsNs.mem = sandboxedMem;
  imports.js = jsNs;
  if (allowEnvImports && job.envImports && typeof job.envImports === 'object') {
    imports.env = job.envImports;
  }

  const instance = new WebAssembly.Instance(mod, imports);
  let activeMem = sandboxedMem;
  if (instance.exports.memory && instance.exports.memory instanceof WebAssembly.Memory) {
    activeMem = instance.exports.memory;
    if (activeMem.buffer.byteLength > maxPages * WASM_PAGE_SIZE) {
      throw new RangeError('Module internal memory exceeds maxPages limit');
    }
  }

  const fn = instance.exports[exportName];
  if (typeof fn !== 'function') {
    throw new Error("Export '" + exportName + "' is not a function in WASM module");
  }

  const start = performance.now();
  const output = fn(...args);
  const executionTimeMs = performance.now() - start;

  if (activeMem.buffer.byteLength > maxPages * WASM_PAGE_SIZE) {
    throw new RangeError('Module memory growth exceeded maxPages limit');
  }

  return { output, executionTimeMs, memoryBytes: activeMem.buffer.byteLength };
}

if (workerData && workerData.isPoolWorker) {
  parentPort.on('message', (msg) => {
    if (!msg || typeof msg !== 'object') return;
    if (msg.type === 'SHUTDOWN') {
      process.exit(0);
      return;
    }
    if (msg.type === 'EXECUTE') {
      try {
        const res = executeJob(msg);
        parentPort.postMessage({ id: msg.id, success: true, ...res });
      } catch (err) {
        parentPort.postMessage({ id: msg.id, success: false, error: err && err.message ? err.message : String(err) });
      } finally {
        msg.binaryBytes = null;
      }
    }
  });
  parentPort.postMessage({ type: 'READY' });
} else {
  try {
    const res = executeJob(workerData);
    parentPort.postMessage({ success: true, ...res });
  } catch (err) {
    parentPort.postMessage({ success: false, error: err && err.message ? err.message : String(err) });
  }
}
`;

/**
 * Pre-warmed Worker Pool for low-latency (<5ms warm) isolated WebAssembly execution.
 * Idle workers are unref()'d so they do not hold the Node.js event loop open on exit.
 */
class WasmWorkerPool {
  constructor(options = {}) {
    const opts = options && typeof options === 'object' ? options : {};
    this.minWarm = Number.isSafeInteger(opts.minWarm) && opts.minWarm >= 0 ? opts.minWarm : 1;
    this.maxWorkers = Number.isSafeInteger(opts.maxWorkers) && opts.maxWorkers >= 1
      ? opts.maxWorkers
      : Math.max(1, (os.cpus()?.length || 4) - 1);
    if (this.maxWorkers < this.minWarm) {
      this.maxWorkers = this.minWarm;
    }
    this.idleTimeoutMs = typeof opts.idleTimeoutMs === 'number' && opts.idleTimeoutMs > 0 ? opts.idleTimeoutMs : 5000;
    this.maxExecutionMs = typeof opts.maxExecutionMs === 'number' && Number.isFinite(opts.maxExecutionMs) && opts.maxExecutionMs > 0
      ? opts.maxExecutionMs
      : DEFAULT_MAX_EXECUTION_MS;

    this._workers = new Set();
    this._idleWorkers = [];
    this._activeJobs = new Map();
    this._jobQueue = [];
    this._closed = false;

    if (opts.prewarm) {
      for (let i = 0; i < this.minWarm; i++) {
        this._spawnWorker();
      }
    }
  }

  _spawnWorker() {
    if (this._closed) return null;
    const worker = new Worker(WASM_WORKER_SCRIPT, {
      eval: true,
      workerData: { isPoolWorker: true },
      resourceLimits: {
        maxOldGenerationSizeMb: 64,
        maxYoungGenerationSizeMb: 16
      }
    });
    if (typeof worker.unref === 'function') {
      worker.unref();
    }

    const entry = {
      worker,
      ready: false,
      idleTimer: null,
      currentJobId: null
    };
    this._workers.add(entry);

    worker.on('message', (msg) => {
      if (!msg || typeof msg !== 'object') return;
      if (msg.type === 'READY') {
        entry.ready = true;
        this._returnToIdle(entry);
        return;
      }
      if (msg.id && this._activeJobs.has(entry)) {
        const active = this._activeJobs.get(entry);
        if (active && active.jobId === msg.id) {
          this._activeJobs.delete(entry);
          entry.currentJobId = null;
          if (active.timer) clearTimeout(active.timer);
          if (msg.success) {
            active.resolve({
              shardId: active.shardId,
              output: msg.output,
              executionTimeMs: msg.executionTimeMs,
              memoryBytes: msg.memoryBytes
            });
          } else {
            active.reject(new Error(msg.error || 'WASM worker execution failed'));
          }
          this._returnToIdle(entry);
        }
      }
    });

    worker.on('error', (err) => {
      this._handleWorkerFailure(entry, err);
    });

    worker.on('exit', (code) => {
      this._handleWorkerFailure(entry, new Error(`WASM worker stopped unexpectedly with exit code ${code}`));
    });

    return entry;
  }

  _returnToIdle(entry) {
    if (this._closed || !this._workers.has(entry)) return;
    if (this._jobQueue.length > 0) {
      const next = this._jobQueue.shift();
      this._dispatch(entry, next.job, next.resolve, next.reject, next.timeoutMs);
      return;
    }

    if (typeof entry.worker.unref === 'function') {
      entry.worker.unref();
    }
    if (!this._idleWorkers.includes(entry)) {
      this._idleWorkers.push(entry);
    }

    if (this._workers.size > this.minWarm) {
      if (entry.idleTimer) clearTimeout(entry.idleTimer);
      entry.idleTimer = setTimeout(() => {
        this._retireWorker(entry);
      }, this.idleTimeoutMs);
      if (typeof entry.idleTimer.unref === 'function') entry.idleTimer.unref();
    }
  }

  _retireWorker(entry) {
    if (this._closed || this._workers.size <= this.minWarm || this._activeJobs.has(entry)) return;
    const idx = this._idleWorkers.indexOf(entry);
    if (idx !== -1) this._idleWorkers.splice(idx, 1);
    this._workers.delete(entry);
    if (entry.idleTimer) {
      clearTimeout(entry.idleTimer);
      entry.idleTimer = null;
    }
    entry.worker.terminate().catch(() => {});
  }

  _handleWorkerFailure(entry, err) {
    if (!this._workers.has(entry)) return;
    if (entry.idleTimer) {
      clearTimeout(entry.idleTimer);
      entry.idleTimer = null;
    }
    const idx = this._idleWorkers.indexOf(entry);
    if (idx !== -1) this._idleWorkers.splice(idx, 1);

    const active = this._activeJobs.get(entry);
    if (active) {
      this._activeJobs.delete(entry);
      entry.currentJobId = null;
      if (active.timer) clearTimeout(active.timer);
      active.reject(err instanceof Error ? err : new Error(String(err)));
    }

    this._workers.delete(entry);
    entry.worker.terminate().catch(() => {});

    if (!this._closed && (this._workers.size < this.minWarm || (this._jobQueue.length > 0 && this._workers.size < this.maxWorkers))) {
      this._spawnWorker();
    }
  }

  _dispatch(entry, job, resolve, reject, timeoutMs) {
    if (entry.idleTimer) {
      clearTimeout(entry.idleTimer);
      entry.idleTimer = null;
    }
    if (typeof entry.worker.ref === 'function') {
      entry.worker.ref();
    }
    const timer = setTimeout(() => {
      this._handleWorkerFailure(entry, new Error(`WASM execution timeout: exceeded ${timeoutMs}ms`));
    }, timeoutMs);
    if (typeof timer.unref === 'function') timer.unref();

    this._activeJobs.set(entry, {
      jobId: job.id,
      shardId: job.shardId,
      resolve,
      reject,
      timer
    });
    entry.currentJobId = job.id;
    entry.worker.postMessage(job);
  }

  execute(job, timeoutMs) {
    if (this._closed) {
      return Promise.reject(new Error('WasmWorkerPool is closed'));
    }
    return new Promise((resolve, reject) => {
      const idx = this._idleWorkers.findIndex((w) => w.ready);
      if (idx !== -1) {
        const entry = this._idleWorkers.splice(idx, 1)[0];
        this._dispatch(entry, job, resolve, reject, timeoutMs);
        return;
      }
      if (this._workers.size < this.maxWorkers) {
        this._spawnWorker();
      }
      this._jobQueue.push({ job, resolve, reject, timeoutMs });
    });
  }

  getPoolStats() {
    return {
      totalWorkers: this._workers.size,
      idleWorkers: this._idleWorkers.filter((w) => w.ready).length,
      busyWorkers: this._activeJobs.size,
      queuedJobs: this._jobQueue.length,
      minWarm: this.minWarm,
      maxWorkers: this.maxWorkers
    };
  }

  async terminateAllWorkers() {
    this._closed = true;
    for (const q of this._jobQueue) {
      q.reject(new Error('WasmWorkerPool terminated'));
    }
    this._jobQueue = [];
    const terminations = [];
    for (const entry of this._workers) {
      if (entry.idleTimer) clearTimeout(entry.idleTimer);
      const active = this._activeJobs.get(entry);
      if (active) {
        if (active.timer) clearTimeout(active.timer);
        active.reject(new Error('WasmWorkerPool terminated'));
      }
      terminations.push(entry.worker.terminate().catch(() => {}));
    }
    this._workers.clear();
    this._idleWorkers = [];
    this._activeJobs.clear();
    await Promise.allSettled(terminations);
  }
}

/**
 * WasmEngine provides safe, bounded execution of WebAssembly compute shards.
 * Enforces memory upper bounds, execution timeouts, LRU module compilation caching,
 * and strict capability sandboxing with zero external dependencies.
 */
class WasmEngine extends EventEmitter {
  constructor(options = {}) {
    super();
    this.options = options;
    this.maxExecutionMs =
      typeof options.maxExecutionMs === 'number' && Number.isFinite(options.maxExecutionMs) && options.maxExecutionMs > 0
        ? options.maxExecutionMs
        : DEFAULT_MAX_EXECUTION_MS;

    this.initialPages =
      Number.isInteger(options.initialPages) && options.initialPages >= 0
        ? options.initialPages
        : DEFAULT_INITIAL_PAGES;

    this.maxPages =
      Number.isInteger(options.maxPages) && options.maxPages >= 0
        ? options.maxPages
        : DEFAULT_MAX_PAGES;

    if (this.maxPages > MAX_ALLOWED_PAGES) {
      throw new RangeError(`maxPages (${this.maxPages}) cannot exceed specification ceiling (${MAX_ALLOWED_PAGES})`);
    }

    this.allowEnvImports = Boolean(options.allowEnvImports);

    this.maxCacheEntries =
      Number.isInteger(options.maxCacheEntries) && options.maxCacheEntries > 0
        ? options.maxCacheEntries
        : DEFAULT_MAX_CACHE_ENTRIES;

    this.useWorkerPool = options.useWorkerPool !== undefined ? Boolean(options.useWorkerPool) : true;
    this._wasmPool = options.enableWorkerPool === true
      ? new WasmWorkerPool({
          minWarm: options.minWarm,
          maxWorkers: options.maxWorkers,
          idleTimeoutMs: options.idleTimeoutMs,
          maxExecutionMs: this.maxExecutionMs,
          prewarm: true
        })
      : null;

    // Cryptographically keyed LRU cache for compiled WebAssembly.Module instances
    this._moduleCache = new Map();

    if (typeof WebAssembly === 'undefined') {
      throw new Error('WebAssembly is not supported in this Node environment');
    }
  }

  _getOrCreatePool() {
    if (!this._wasmPool) {
      this._wasmPool = new WasmWorkerPool({
        minWarm: this.options.minWarm !== undefined ? this.options.minWarm : 1,
        maxWorkers: this.options.maxWorkers,
        idleTimeoutMs: this.options.idleTimeoutMs,
        maxExecutionMs: this.maxExecutionMs,
        prewarm: false
      });
    }
    return this._wasmPool;
  }

  getPoolStats() {
    return this._wasmPool ? this._wasmPool.getPoolStats() : null;
  }

  async terminateAllWorkers() {
    if (this._wasmPool) {
      await this._wasmPool.terminateAllWorkers();
      this._wasmPool = null;
    }
  }

  /**
   * Compiles and validates a WebAssembly module from binary bytes.
   * Uses a full defensive copy to eliminate SharedArrayBuffer TOCTOU races and
   * validates WASM Memory section bounds before caching via SHA-256 LRU.
   * @param {Buffer|Uint8Array|ArrayBuffer|ArrayBufferView} binary
   * @returns {WebAssembly.Module}
   */
  compileModule(binary) {
    const bytes = normalizeWasmBytes(binary);
    if (!hasValidWasmMagicAndVersion(bytes)) {
      throw new Error('Invalid WebAssembly binary: missing or invalid magic header');
    }

    const memoryLimits = inspectWasmMemoryLimits(bytes);
    validateMemoryLimitsAgainstMax(memoryLimits, this.maxPages);

    const hash = crypto.createHash('sha256').update(bytes).digest('hex');
    if (this._moduleCache.has(hash)) {
      const cached = this._moduleCache.get(hash);
      this._moduleCache.delete(hash);
      this._moduleCache.set(hash, cached);
      return cached;
    }

    try {
      const mod = new WebAssembly.Module(bytes);
      MODULE_MEMORY_LIMITS.set(mod, memoryLimits);
      if (this._moduleCache.size >= this.maxCacheEntries) {
        const oldestKey = this._moduleCache.keys().next().value;
        this._moduleCache.delete(oldestKey);
      }
      this._moduleCache.set(hash, mod);
      return mod;
    } catch (err) {
      throw new Error(`WebAssembly compilation failed: ${err.message}`);
    }
  }

  /**
   * Clears the compiled module cache.
   */
  clearCache() {
    this._moduleCache.clear();
  }

  /**
   * Returns current cache statistics.
   * @returns {{ size: number, maxCacheEntries: number }}
   */
  getCacheStats() {
    return {
      size: this._moduleCache.size,
      maxCacheEntries: this.maxCacheEntries
    };
  }

  /**
   * Creates a bounded sandboxed memory instance for WebAssembly execution.
   * @param {number} [initialPages]
   * @param {number} [maxPages]
   * @returns {WebAssembly.Memory}
   */
  createSandboxedMemory(initialPages = this.initialPages, maxPages = this.maxPages) {
    if (!Number.isInteger(initialPages) || initialPages < 0) {
      throw new RangeError(`initialPages (${initialPages}) must be a non-negative integer`);
    }
    if (!Number.isInteger(maxPages) || maxPages < 0) {
      throw new RangeError(`maxPages (${maxPages}) must be a non-negative integer`);
    }
    if (initialPages > maxPages) {
      throw new RangeError(`initialPages (${initialPages}) cannot exceed maxPages (${maxPages})`);
    }
    if (maxPages > MAX_ALLOWED_PAGES) {
      throw new RangeError(`maxPages (${maxPages}) cannot exceed specification ceiling (${MAX_ALLOWED_PAGES})`);
    }

    const mem = new WebAssembly.Memory({
      initial: initialPages,
      maximum: maxPages
    });
    MEMORY_MAX_PAGES.set(mem, maxPages);
    return mem;
  }

  /**
   * Builds safe import object restricting host access.
   * Deeply merges `js` imports to preserve `js.mem`, validates custom memory bounds,
   * and strips ambient `env` unless explicitly enabled.
   * @param {object} customImports
   * @param {WebAssembly.Memory} memory
   * @returns {object}
   */
  createSafeImports(customImports = {}, memory = null) {
    const sandboxedMem = memory || this.createSandboxedMemory();
    const imports = Object.create(null);

    if (customImports && typeof customImports === 'object') {
      for (const ns of Object.keys(customImports)) {
        if (ns === '__proto__' || ns === 'constructor' || ns === 'prototype') continue;
        if (ns === 'js') continue;
        imports[ns] = customImports[ns];
      }
    }

    const customJs =
      customImports && typeof customImports.js === 'object' && customImports.js !== null
        ? customImports.js
        : null;

    const jsNs = Object.create(null);
    jsNs.mem = sandboxedMem;
    if (customJs) {
      for (const k of Object.keys(customJs)) {
        if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
        if (k === 'mem' && customJs.mem) {
          if (!(customJs.mem instanceof WebAssembly.Memory)) {
            throw new TypeError('Invalid customImports.js.mem: must be a WebAssembly.Memory');
          }
          if (typeof SharedArrayBuffer !== 'undefined' && customJs.mem.buffer instanceof SharedArrayBuffer) {
            throw new TypeError('Shared WebAssembly.Memory is forbidden in sandboxed imports');
          }
          if (customJs.mem.buffer.byteLength > this.maxPages * WASM_PAGE_SIZE) {
            throw new RangeError(`customImports.js.mem (${customJs.mem.buffer.byteLength} bytes) exceeds maxPages limit`);
          }
          const trackedMax = MEMORY_MAX_PAGES.get(customJs.mem);
          if (trackedMax === undefined || trackedMax > this.maxPages) {
            throw new RangeError(`customImports.js.mem maximum pages is unbounded or exceeds maxPages (${this.maxPages})`);
          }
          jsNs.mem = customJs.mem;
        } else if (k !== 'mem') {
          jsNs[k] = customJs[k];
        }
      }
    }
    imports.js = jsNs;

    if (!this.allowEnvImports) {
      delete imports.env;
    }

    return imports;
  }

  /**
   * Instantiates a WebAssembly module with sandboxed memory and import boundaries.
   * Validates internal module memory declarations against maxPages upper limits.
   * @param {Buffer|Uint8Array|WebAssembly.Module} moduleOrBinary
   * @param {object} [customImports]
   * @returns {{ instance: WebAssembly.Instance, memory: WebAssembly.Memory }}
   */
  instantiate(moduleOrBinary, customImports = {}) {
    const mod =
      moduleOrBinary instanceof WebAssembly.Module
        ? moduleOrBinary
        : this.compileModule(moduleOrBinary);

    const trackedLimits = MODULE_MEMORY_LIMITS.get(mod);
    if (trackedLimits) {
      validateMemoryLimitsAgainstMax(trackedLimits, this.maxPages);
    }

    const initialPages = Math.min(this.initialPages, this.maxPages);
    const memory = this.createSandboxedMemory(initialPages, this.maxPages);
    const imports = this.createSafeImports(customImports, memory);

    try {
      const instance = new WebAssembly.Instance(mod, imports);

      let activeMemory = imports.js.mem || memory;
      if (instance.exports.memory && instance.exports.memory instanceof WebAssembly.Memory) {
        activeMemory = instance.exports.memory;
        if (activeMemory.buffer.byteLength > this.maxPages * WASM_PAGE_SIZE) {
          throw new RangeError(
            `Module internal memory (${activeMemory.buffer.byteLength} bytes) exceeds maxPages limit (${this.maxPages * WASM_PAGE_SIZE} bytes)`
          );
        }
      }

      return { instance, memory: activeMemory };
    } catch (err) {
      throw new Error(`WebAssembly instantiation failed: ${err.message}`);
    }
  }

  /**
   * Executes an exported WebAssembly function synchronously with timeout and memory tracking.
   * Traps synchronous runaway infinite loops fail-closed using hardened V8 VM watchdog timeouts.
   * @param {Buffer|Uint8Array|WebAssembly.Module} moduleOrBinary
   * @param {string} exportName
   * @param {Array<number|bigint>} [args]
   * @param {object} [options]
   * @returns {{ output: any, executionTimeMs: number, memoryBytes: number }}
   */
  execute(moduleOrBinary, exportName, args = [], options = {}) {
    if (typeof exportName !== 'string' || !exportName.trim()) {
      throw new TypeError("Invalid exportName: must be a non-empty string");
    }
    const cleanArgs = validateWasmArgs(args);

    const { instance, memory } = this.instantiate(moduleOrBinary, options.imports);
    const fn = instance.exports[exportName];

    if (typeof fn !== 'function') {
      throw new Error(`Export '${exportName}' is not a callable function in WebAssembly module`);
    }

    const maxMs =
      options && typeof options.maxExecutionMs === 'number' && Number.isFinite(options.maxExecutionMs) && options.maxExecutionMs > 0
        ? options.maxExecutionMs
        : this.maxExecutionMs;

    const startTime = performance.now();
    let output;

    // Execute within a hardened null-prototype VM context
    const sandbox = Object.create(null);
    sandbox.fn = fn;
    sandbox.args = cleanArgs;
    sandbox.output = undefined;
    const context = vm.createContext(sandbox, {
      name: 'openside-wasm-exec',
      codeGeneration: { strings: false, wasm: false },
      microtaskMode: 'afterEvaluate'
    });

    try {
      vm.runInContext('output = fn(...args);', context, { timeout: maxMs, displayErrors: false });
      output = sandbox.output;
    } catch (err) {
      if (err.code === 'ERR_SCRIPT_EXECUTION_TIMEOUT' || /timed out/i.test(err.message)) {
        throw new Error(`WebAssembly execution timeout: exceeded ${maxMs}ms`);
      }
      throw new Error(`WebAssembly execution error in '${exportName}': ${err.message}`);
    }

    const executionTimeMs = performance.now() - startTime;
    const memoryBytes = memory ? memory.buffer.byteLength : 0;
    if (memoryBytes > this.maxPages * WASM_PAGE_SIZE) {
      throw new RangeError(
        `Module memory growth (${memoryBytes} bytes) exceeded maxPages limit (${this.maxPages * WASM_PAGE_SIZE} bytes)`
      );
    }

    return {
      output,
      executionTimeMs,
      memoryBytes
    };
  }

  /**
   * Executes a WebAssembly compute shard asynchronously in a pre-warmed or isolated worker thread.
   * Enforces maxPages, safe imports, header/memory section validation, and finite millisecond timeouts.
   * @param {object} shard { shardId, wasmBinary, exportName, args, timeoutMs, useWorkerPool }
   * @returns {Promise<{ shardId: string, output: any, executionTimeMs: number, memoryBytes: number }>}
   */
  async executeIsolatedWasmAsync(shard) {
    if (!shard || typeof shard !== 'object') {
      throw new TypeError('Invalid shard: must be an object');
    }
    const { shardId, wasmBinary, exportName = 'main', args = [], timeoutMs } = shard;
    if (!shardId || typeof shardId !== 'string') {
      throw new TypeError('Invalid shard: missing shardId');
    }
    if (typeof exportName !== 'string' || !exportName.trim()) {
      throw new TypeError('Invalid shard: exportName must be a non-empty string');
    }
    const cleanArgs = validateWasmArgs(args);

    if (
      timeoutMs !== undefined &&
      (typeof timeoutMs !== 'number' || !Number.isFinite(timeoutMs) || timeoutMs <= 0)
    ) {
      throw new TypeError('Invalid shard: timeoutMs must be a positive finite number');
    }

    const bytes = normalizeWasmBytes(wasmBinary);
    if (!hasValidWasmMagicAndVersion(bytes)) {
      throw new Error('Invalid WebAssembly binary: missing magic header');
    }

    // Validate binary memory bounds and compile/cache check fail-closed on host before worker dispatch
    const memoryLimits = inspectWasmMemoryLimits(bytes);
    validateMemoryLimitsAgainstMax(memoryLimits, this.maxPages);
    this.compileModule(bytes);

    const maxMs = timeoutMs || this.maxExecutionMs;
    const initialPages = Math.min(this.initialPages, this.maxPages);
    const envImports = this.allowEnvImports && shard.imports && typeof shard.imports.env === 'object'
      ? shard.imports.env
      : null;

    const job = {
      type: 'EXECUTE',
      id: crypto.randomUUID(),
      shardId,
      binaryBytes: bytes,
      exportName,
      args: cleanArgs,
      initialPages,
      maxPages: this.maxPages,
      allowEnvImports: this.allowEnvImports,
      envImports
    };

    const usePool = shard.useWorkerPool !== undefined ? Boolean(shard.useWorkerPool) : this.useWorkerPool;
    if (usePool) {
      const pool = this._getOrCreatePool();
      return pool.execute(job, maxMs);
    }

    return new Promise((resolve, reject) => {
      let timer = null;
      let settled = false;

      const worker = new Worker(WASM_WORKER_SCRIPT, {
        eval: true,
        resourceLimits: {
          maxOldGenerationSizeMb: 64,
          maxYoungGenerationSizeMb: 16
        },
        workerData: {
          isPoolWorker: false,
          ...job
        }
      });

      const cleanup = () => {
        if (timer) clearTimeout(timer);
        settled = true;
      };

      timer = setTimeout(async () => {
        if (settled) return;
        cleanup();
        try {
          await worker.terminate();
        } catch {
          // ignore
        }
        reject(new Error(`WASM execution timeout: exceeded ${maxMs}ms`));
      }, maxMs);

      if (timer.unref) timer.unref();

      worker.on('message', async (msg) => {
        if (settled) return;
        cleanup();
        try {
          await worker.terminate();
        } catch {
          // ignore
        }
        if (msg.success) {
          resolve({
            shardId,
            output: msg.output,
            executionTimeMs: msg.executionTimeMs,
            memoryBytes: msg.memoryBytes
          });
        } else {
          reject(new Error(msg.error));
        }
      });

      worker.on('error', (err) => {
        if (settled) return;
        cleanup();
        reject(err);
      });

      worker.on('exit', (code) => {
        if (settled) return;
        cleanup();
        reject(new Error(`WASM worker stopped unexpectedly with exit code ${code}`));
      });
    });
  }
}

module.exports = {
  WasmEngine,
  WasmWorkerPool,
  isValidWasmHeader,
  inspectWasmMemoryLimits,
  createMinimalAddWasm,
  createInfiniteLoopWasm,
  WASM_PAGE_SIZE,
  DEFAULT_INITIAL_PAGES,
  DEFAULT_MAX_PAGES,
  MAX_ALLOWED_PAGES,
  DEFAULT_MAX_EXECUTION_MS,
  DEFAULT_MAX_CACHE_ENTRIES
};
