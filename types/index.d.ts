/// <reference types="node" />

import { EventEmitter } from 'node:events';
import * as net from 'node:net';
import { Duplex } from 'node:stream';
import { KeyObject } from 'node:crypto';

export type PrivacyPresetId = 'local' | 'balanced' | 'strict';

export interface PrivacyPreset {
  id: PrivacyPresetId;
  label: string;
  summary: string;
  enableP2P: boolean;
  allowLocalLoopback: boolean;
  strictTransport: boolean;
  failClosed: boolean;
  enableDht: boolean;
  enableStun: boolean;
  enableRelay: boolean;
  allowPex: boolean;
  bindHost: string;
  advertiseHardwareModel: boolean;
  quantizeTelemetry: boolean;
  ephemeralIdentity: boolean;
  requireHandshakeSignature: boolean;
  isolatePerRequester: boolean;
  sandboxPrivacyMode: string;
}

export interface PrivacyGuardrails {
  maxCpuThreshold: number;
  minFreeMemRatio: number;
  maxMemoryMb: number;
  maxConcurrentShards: number;
  maxUploadKbps: number;
  maxDownloadKbps: number;
  schedule: {
    enabled: boolean;
    startHour: number;
    endHour: number;
    idleOnly: boolean;
  };
  thermal: {
    enabled: boolean;
    maxTempC: number;
  };
  power: {
    pauseOnBattery: boolean;
    minBatteryPct: number;
  };
  gameMode: {
    enabled: boolean;
    maxEventLoopDelayMs: number;
    maxGpuUtilRatio: number;
    processWatchlist: string[];
  };
}

export type DeepPartialGuardrails = Partial<Omit<PrivacyGuardrails, 'schedule' | 'thermal' | 'power' | 'gameMode'>> & {
  schedule?: Partial<PrivacyGuardrails['schedule']>;
  thermal?: Partial<PrivacyGuardrails['thermal']>;
  power?: Partial<PrivacyGuardrails['power']>;
  gameMode?: Partial<PrivacyGuardrails['gameMode']>;
};

export interface StatePaths {
  dataDir: string;
  logsDir: string;
  meshesDir: string;
  configPath: string;
  ledgerFile: string;
  pidFile: string;
  logFile: string;
  ctlSocketPath: string;
}

export const PRIVACY_PRESETS: Record<PrivacyPresetId, PrivacyPreset>;
export const DEFAULT_PRIVACY_PRESET: PrivacyPresetId;
export const DEFAULT_GUARDRAILS: PrivacyGuardrails;
export function getAppDataDir(options?: { dataDir?: string }): string;
export function ensureStateDir(dirPath: string): string;
export function normalizeGuardrails(input?: DeepPartialGuardrails): PrivacyGuardrails;
export function isWithinSchedule(schedule: PrivacyGuardrails['schedule'], nowDate?: Date): boolean;
export function getPrivacyPreset(presetName?: PrivacyPresetId | string): PrivacyPreset;
export function resolveStatePaths(options?: { dataDir?: string }): StatePaths;
export function loadConfig(options?: { dataDir?: string; privacyPreset?: PrivacyPresetId; guardrails?: DeepPartialGuardrails }): {
  version: number;
  privacyPreset: PrivacyPresetId;
  preset: PrivacyPreset;
  guardrails: PrivacyGuardrails;
  trustedMeshes: any[];
  paths: StatePaths;
};
export function saveConfig(
  configData: { privacyPreset?: PrivacyPresetId; guardrails?: DeepPartialGuardrails; trustedMeshes?: any[] },
  options?: { dataDir?: string }
): any;

export interface InviteCreateOptions {
  meshId?: string;
  meshName?: string;
  name?: string;
  endpoints?: string[];
  dhtBootstrap?: string[];
  relayEndpoints?: string[];
  stunServers?: Array<{ host: string; port: number }>;
  privacyPreset?: PrivacyPresetId;
  ttlMs?: number;
  policy?: Record<string, any>;
}

export interface InviteBundle {
  meshId: string;
  meshName: string;
  uri: string;
  descriptor: Record<string, any> | null;
  svg: string;
}

export function createInviteUri(options: Record<string, any>): string;
export function parseInviteUri(uri: string): Record<string, any>;
export function verifyInviteUri(uri: string, options?: { now?: number }): { valid: boolean; data?: Record<string, any>; error?: string };
export function createMeshDescriptor(options: Record<string, any>): Record<string, any>;
export function verifyMeshDescriptor(descriptor: Record<string, any>, options?: { now?: number }): { valid: boolean; error?: string };
export function renderInviteSvgCard(uri: string, label?: string): string;

export interface ComputeSeaOptions {
  nodeId?: string;
  privacyPreset?: PrivacyPresetId;
  guardrails?: DeepPartialGuardrails;
  autoDiscover?: boolean;
  persistLedger?: boolean;
  dataDir?: string;
  ledgerFile?: string;
  enableP2P?: boolean;
  enableLedger?: boolean;
  initialBalance?: number;
  failClosed?: boolean;
  strictTransport?: boolean;
  allowLocalLoopback?: boolean;
  chunkSize?: number;
  queueTimeoutMs?: number;
  queueWaitTimeoutMs?: number;
  deadlineMs?: number;
  shardTimeoutMs?: number;
  telemetryPollIntervalMs?: number;
  sessionEpoch?: number;
  rotateAfterShards?: number;
  maxCpuThreshold?: number;
  minFreeMemRatio?: number;
  handleSignals?: boolean;
  teardownGracePeriodMs?: number;
  crypto?: MeshCryptoEngine;
  cryptoOptions?: Record<string, any>;
  p2pNode?: P2PNode;
  p2pOptions?: Record<string, any>;
  router?: GridRouter;
  routerOptions?: Record<string, any>;
  sandbox?: StandbySandbox;
  sandboxOptions?: Record<string, any>;
  ledger?: ProofOfComputeLedger;
  ledgerOptions?: Record<string, any>;
}

export interface WorkloadOptions {
  chunkSize?: number;
  deadlineMs?: number;
  queueTimeoutMs?: number;
  queueWaitTimeoutMs?: number;
  shardTimeoutMs?: number;
  timeoutMs?: number;
  memoryLimitMb?: number;
  failClosed?: boolean;
  returnOnQueue?: boolean;
  waitForDrain?: boolean;
  throwOnError?: boolean;
  requesterId?: string;
  estimatedCost?: number;
  estimatedExecutionMs?: number;
  syncSandbox?: boolean;
  verifyMode?: 'poc' | 'quorum';
  quorumSize?: number;
  quorumFallback?: 'fail' | 'best-effort';
  speculativeEndgame?: boolean;
}

export interface DagStageSpec {
  id: string;
  dependsOn?: string[];
  taskCode?: string;
  wasmBinary?: BufferSource;
  mode?: 'raw' | 'wasi-preview1';
  runtime?: 'js' | 'wasm' | 'wasi';
  wasi?: boolean;
  exportName?: string;
  args?: any[];
  stdin?: any;
  input?: any;
  inputData?: any;
  chunkSize?: number;
  timeoutMs?: number;
  checkpointId?: string;
  checkpointIds?: string[];
  model?: string;
  estimatedBytes?: number;
}

export interface DagSpec {
  stages: DagStageSpec[];
  reduceFn?: string | ((stages: Record<string, any>, context: { stageResults: Record<string, any>; workloadId: string }) => any);
  maxDepth?: number;
}

export interface DagOptions extends WorkloadOptions {
  maxStages?: number;
  maxDepth?: number;
  checkpointStages?: boolean;
}

export interface DagResult {
  status: 'COMPLETED' | 'REJECTED' | 'FAILED' | 'TIMEOUT' | 'CANCELLED';
  workloadId: string | null;
  output?: any;
  stages?: Record<string, any>;
  stageResults?: Record<string, any>;
  topoOrder?: string[];
  totalCost?: number;
  durationMs?: number;
  failedStageId?: string;
  reason?: string;
  error?: string;
}

export interface WorkloadResult {
  status: 'COMPLETED' | 'REJECTED' | 'FAILED' | 'TIMEOUT' | 'CANCELLED';
  workloadId: string | null;
  verifyMode?: 'poc' | 'quorum';
  output?: any[];
  shardCount?: number;
  shards?: Array<{
    shardId: string;
    index: number;
    output: any;
    executionTimeMs: number;
    proofOfCompute: string;
    workerId: string;
    settlement: any;
  }>;
  proofs?: Array<{ shardId: string; workerId: string; proofOfCompute: string }>;
  settlements?: any[];
  totalCost?: number;
  reason?: string;
  error?: string;
  durationMs?: number;
}

export interface WorkloadHandle {
  status: 'QUEUED';
  reason: string;
  workloadId: string;
  shardCount: number;
  queuedCount: number;
  queueLength: number;
  queuedShards: string[];
  completion: Promise<WorkloadResult>;
}

export interface LocalWorkerOptions {
  port?: number;
  host?: string;
  ipcPath?: string;
  useP2P?: boolean;
  latencyMs?: number;
  capacityScore?: number;
  cpuLoad?: number;
  freeMemRatio?: number;
  maxConcurrentShards?: number;
  standbyReady?: boolean;
  checkHostTelemetry?: boolean;
  os?: Record<string, any>;
  crypto?: MeshCryptoEngine;
  sandbox?: StandbySandbox;
  router?: GridRouter;
  p2pNode?: P2PNode;
  p2pOptions?: Record<string, any>;
}

export interface Capabilities {
  version: string;
  crypto: boolean;
  router: boolean;
  sandbox: boolean;
  sandboxHardened: boolean;
  p2p: boolean;
  ledger: boolean;
  wasm: boolean;
  wasi: boolean;
  dag: boolean;
  quorum: boolean;
  relay: boolean;
  quic: boolean;
  dht: boolean;
  nat: boolean;
  websocket: boolean;
  gateway: boolean;
  mcp: boolean;
  checkpoint: boolean;
  daemon: boolean;
  ui: boolean;
  invite: boolean;
  config: boolean;
}

export interface ListeningInfo {
  address: string;
  port: number;
  ipcPath?: string;
}

export interface PublicTelemetry {
  standbyReady: boolean;
  paused?: boolean;
  tier: string;
  loadBucket: string;
  memBucket: string;
  thermalBucket?: string;
  powerBucket?: string;
  loadShedState?: string;
}

export class ComputeSea extends EventEmitter {
  constructor(options?: ComputeSeaOptions);
  readonly nodeId: string;
  sessionEpoch: number;
  privacyPreset: PrivacyPresetId;
  guardrails: PrivacyGuardrails;
  autoDiscover: boolean;
  persistLedger: boolean;
  ledgerFile: string | null;
  crypto: MeshCryptoEngine;
  router: GridRouter;
  sandbox: StandbySandbox;
  p2pNode: P2PNode | null;
  ledger: ProofOfComputeLedger | null;
  static getCapabilities(): Capabilities;
  start(startOptions?: {
    autoDiscover?: boolean;
    multicastAddress?: string;
    multicastPort?: number;
    lanDiscoveryOptions?: Record<string, any>;
  }): Promise<ListeningInfo | null>;
  listen(): Promise<ListeningInfo | null>;
  stop(): Promise<void>;
  close(): Promise<void>;
  gracefulTeardown(gracePeriodMs?: number, signal?: string): Promise<{ drained: boolean; remainingShards: number }>;
  pause(): boolean;
  resume(): boolean;
  isPaused(): boolean;
  emergencyKill(): Promise<boolean>;
  setPrivacyPreset(presetName: PrivacyPresetId | string): PrivacyPreset;
  updateGuardrails(nextGuardrails: DeepPartialGuardrails): PrivacyGuardrails;
  getTelemetry(): Record<string, any>;
  getPublicTelemetry(options?: { forceRefresh?: boolean }): PublicTelemetry;
  getStatusSnapshot(): Record<string, any>;
  createInvite(options?: InviteCreateOptions): InviteBundle;
  joinMesh(uriOrDescriptor: string | Record<string, any>, options?: { now?: number }): Promise<Record<string, any>>;
  addLocalWorker(options?: LocalWorkerOptions): Promise<any>;
  registerPeer(nodeId: string, publicKey: string, metadata?: Record<string, any>): void;
  updatePeerTelemetry(peerNodeId: string, telemetry?: Record<string, any>): any;
  unregisterPeer(peerNodeId: string, options?: { remove?: boolean }): any;
  rotateSessionKeys(nextEpoch?: number): number;
  getSessionKey(peerId: string, peerPublicKey?: string, epoch?: number): Buffer;
  attachLedger(ledger: ProofOfComputeLedger, options?: { initialBalance?: number }): ProofOfComputeLedger | null;
  loadLedger(filePath?: string, ledgerOptions?: Record<string, any>): ProofOfComputeLedger;
  saveLedger(filePath?: string): { filePath: string; totalBalance: number; auditLength: number };
  fundAccount(nodeId: string, amount: number): number;
  submitWorkload(code: string, data: any[], options?: WorkloadOptions): Promise<WorkloadResult | WorkloadHandle>;
  submitDAG(dagSpec: DagSpec, options?: DagOptions): Promise<DagResult>;
  getWorkloadStatus(workloadId: string): { workloadId: string; settled: boolean; completedShards: number; totalShards: number; totalCost: number } | null;
  cancelWorkload(workloadId: string, reason?: string): boolean;
}

export const OpenSideProtocol: typeof ComputeSea;

export interface GatewayOptions {
  port?: number;
  host?: string;
  apiKey?: string;
  allowedOrigins?: string[] | string;
  upstreamUrls?: string[] | string;
  upstream?: string;
  upstreamUrl?: string;
  allowedUpstreamHosts?: string[];
  upstreamTimeoutMs?: number;
  mcpServer?: OpenSideMcpServer;
  sea?: ComputeSea;
  computeSea?: ComputeSea;
  inferenceHandler?: (ctx: Record<string, any>) => Promise<string | null> | string | null;
}

export class OpenSideGateway {
  constructor(options?: GatewayOptions);
  readonly port: number;
  readonly host: string;
  readonly sea: ComputeSea;
  readonly mcpServer: OpenSideMcpServer;
  readonly maxResponseHistory: number;
  getResponseHistorySize(): number;
  listen(target?: number | string, host?: string): Promise<ListeningInfo>;
  start(target?: number | string, host?: string): Promise<ListeningInfo>;
  close(): Promise<void>;
  stop(): Promise<void>;
}

export interface McpToolDefinition {
  name: string;
  description: string;
  inputSchema: Record<string, any>;
}

export class OpenSideMcpServer extends EventEmitter {
  constructor(options?: {
    sea?: ComputeSea;
    computeSea?: ComputeSea;
    name?: string;
    version?: string;
    protocolVersion?: string;
    seaOptions?: ComputeSeaOptions;
    stdin?: NodeJS.ReadableStream;
    stdout?: NodeJS.WritableStream;
  });
  readonly name: string;
  readonly version: string;
  readonly protocolVersion: string;
  readonly sea: ComputeSea;
  listTools(): McpToolDefinition[];
  handleMessage(message: Record<string, any> | Array<Record<string, any>>): Promise<Record<string, any> | Array<Record<string, any>> | null>;
  handleHttpRequest(req: any, res: any, parsedBody?: any, options?: { headers?: Record<string, string> }): Promise<void>;
  startStdio(options?: { stdin?: NodeJS.ReadableStream; stdout?: NodeJS.WritableStream }): void;
  stopStdio(): Promise<void>;
  close(): Promise<void>;
}

export interface UIOptions {
  sea?: ComputeSea;
  port?: number;
  host?: string;
  sessionToken?: string;
  dataDir?: string;
  gateway?: OpenSideGateway;
  relayServer?: BlindedRelayServer;
  privacyPreset?: PrivacyPresetId;
  sseIntervalMs?: number;
}

export class OpenSideUI {
  constructor(options?: UIOptions);
  readonly host: string;
  readonly port: number;
  readonly sessionToken: string;
  readonly sea: ComputeSea;
  readonly gateway: OpenSideGateway | null;
  readonly relayServer: BlindedRelayServer | null;
  getUrl(includeToken?: boolean): string;
  buildStateSnapshot(): Record<string, any>;
  listen(target?: number | string, host?: string): Promise<ListeningInfo & { url: string }>;
  start(target?: number | string, host?: string): Promise<ListeningInfo & { url: string }>;
  close(): Promise<void>;
  stop(): Promise<void>;
}

export interface CheckpointEntry {
  shardId: string;
  seq: number;
  stepIndex: number;
  timestamp: number;
  checksum: string;
  stateBuffer: Buffer;
  meta: Record<string, any>;
}

export interface RestoredCheckpoint<T = any> {
  state: T;
  seq: number;
  stepIndex: number;
  timestamp: number;
  meta: Record<string, any>;
}

export class CheckpointManager extends EventEmitter {
  constructor(options?: { maxCheckpointsPerShard?: number; maxShards?: number; defaultIntervalMs?: number; encryptionKey?: Buffer });
  serializeState(state: any): Buffer;
  deserializeState(buffer: Buffer): any;
  computeChecksum(stateBuffer: Buffer, seq: number, stepIndex: number, shardId?: string, timestamp?: number): string;
  saveCheckpoint(shardId: string, state: any, meta?: Record<string, any>): CheckpointEntry;
  restoreCheckpoint(shardId: string, targetSeq?: number | null): RestoredCheckpoint | null;
  getLatestCheckpoint(shardId: string): CheckpointEntry | null;
  getCheckpoints(shardId: string): CheckpointEntry[];
  startPeriodicCheckpoint(shardId: string, stateProviderFn: () => any, intervalMs?: number | null): void;
  stopPeriodicCheckpoint(shardId: string): void;
  clearShard(shardId: string): void;
  clearAll(): void;
}

export class KBucket {
  constructor(index: number, k?: number);
  readonly index: number;
  readonly k: number;
  readonly length: number;
  getContact(nodeId: string | Buffer): any;
  add(contact: { id: string | Buffer; address?: string; port?: number; [key: string]: any }): { status: string; [key: string]: any };
  remove(nodeId: string | Buffer): boolean;
}

export class RoutingTable extends EventEmitter {
  constructor(localId: string | Buffer, options?: { k?: number });
  readonly localIdBuffer: Buffer;
  readonly size: number;
  getContact(nodeId: string | Buffer): any;
  addContact(contact: { id: string | Buffer; address?: string; port?: number; [key: string]: any }): { status: string; [key: string]: any };
  removeContact(nodeId: string | Buffer): boolean;
  findClosestNodes(targetId: string | Buffer, count?: number): any[];
  getAllContacts(): any[];
}

export function xorDistance(idA: string | Buffer, idB: string | Buffer): Buffer;

export class KademliaDHT extends EventEmitter {
  constructor(localId?: string | Buffer, options?: { k?: number; alpha?: number; storageTtlMs?: number; maxFailures?: number; rpcHandler?: Function; autoSweepIntervalMs?: number });
  readonly localId: string;
  readonly localIdBuffer: Buffer;
  readonly routingTable: RoutingTable;
  setRpcHandler(fn: Function): void;
  pingAndEvict(staleContact: any, candidateContact: any): Promise<boolean>;
  bootstrap(seedNodes: any[]): Promise<any>;
  rebootstrap(): Promise<any>;
  refreshBuckets(): Promise<void>;
  storeLocal(key: string, value: any, options?: { ttlMs?: number; publisher?: string }): void;
  getLocal(key: string): any;
  hasLocal(key: string): boolean;
  purgeExpired(): number;
  startPeriodicSweep(intervalMs?: number): void;
  stopPeriodicSweep(): void;
  handleRpc(rpcType: string, senderContact: any, payload?: Record<string, any>): any;
  lookupNode(targetId: string | Buffer): Promise<any[]>;
  lookupValue(key: string): Promise<{ found: boolean; value?: any; provider?: string | null; closestNodes?: any[] }>;
  storeValue(key: string, value: any, options?: { ttlMs?: number }): Promise<{ storedNodes: number; targetNodes: number }>;
  destroy(): void;
}

export function isWasiAvailable(): boolean;
export function isValidWasmHeader(binary: BufferSource): boolean;
export function inspectWasmMemoryLimits(binary: BufferSource): { hasMemorySection: boolean; initialPages: number; maximumPages: number | null };
export function createMinimalAddWasm(): Buffer;
export function createInfiniteLoopWasm(): Buffer;

export type WasmExecutionMode = 'raw' | 'wasi-preview1';

export interface WasmOptions {
  mode?: WasmExecutionMode;
  maxExecutionMs?: number;
  initialPages?: number;
  maxPages?: number;
  allowEnvImports?: boolean;
  maxCacheEntries?: number;
  useWorkerPool?: boolean;
  minWarm?: number;
  maxWorkers?: number;
  idleTimeoutMs?: number;
}

export interface WasmExecutionResult {
  shardId?: string;
  execId?: string;
  output: any;
  executionTimeMs: number;
  memoryBytes?: number;
  mode?: WasmExecutionMode;
  abi?: string;
  stdout?: string;
  stderr?: string;
  exitCode?: number;
}

export class WasmWorkerPool {
  constructor(options?: {
    mode?: WasmExecutionMode;
    minWarm?: number;
    maxWorkers?: number;
    idleTimeoutMs?: number;
    maxExecutionMs?: number;
    prewarm?: boolean;
  });
  readonly mode: WasmExecutionMode;
  execute(
    job: Record<string, any>,
    timeoutMs?: number,
    options?: { signal?: AbortSignal }
  ): Promise<WasmExecutionResult>;
  cancel(execId: string, reason?: string): boolean;
  getPoolStats(): {
    totalWorkers: number;
    idleWorkers: number;
    busyWorkers: number;
    queuedJobs: number;
    minWarm: number;
    maxWorkers: number;
    mode: WasmExecutionMode;
  };
  terminateAllWorkers(): Promise<void>;
}

export class WasmEngine extends EventEmitter {
  constructor(options?: WasmOptions);
  readonly mode: WasmExecutionMode;
  getPoolStats(): Record<string, any> | null;
  cancel(execId: string, reason?: string): boolean;
  terminateAllWorkers(): Promise<void>;
  compileModule(binary: BufferSource): WebAssembly.Module;
  clearCache(): void;
  getCacheStats(): { entries: number; maxEntries: number };
  createSandboxedMemory(initialPages?: number, maxPages?: number): WebAssembly.Memory;
  createSafeImports(customImports?: Record<string, any>, memory?: WebAssembly.Memory | null): Record<string, any>;
  instantiate(moduleOrBinary: WebAssembly.Module | BufferSource, customImports?: Record<string, any>): Promise<WebAssembly.Instance>;
  execute(
    moduleOrBinary: WebAssembly.Module | BufferSource,
    exportName?: string,
    args?: any[],
    options?: {
      mode?: WasmExecutionMode;
      maxExecutionMs?: number;
      stdin?: any;
      input?: any;
      wasiArgs?: string[];
      imports?: Record<string, any>;
      signal?: AbortSignal;
    }
  ): WasmExecutionResult;
  executeIsolatedWasmAsync(
    shard: {
      shardId?: string;
      execId?: string;
      wasmBinary: BufferSource;
      mode?: WasmExecutionMode;
      exportName?: string;
      args?: any[];
      stdin?: any;
      input?: any;
      wasiArgs?: string[];
      timeoutMs?: number;
      maxPages?: number;
      useWorkerPool?: boolean;
      imports?: Record<string, any>;
      signal?: AbortSignal;
    },
    options?: { mode?: WasmExecutionMode; signal?: AbortSignal }
  ): Promise<WasmExecutionResult>;
}

export class CapabilityGossip extends EventEmitter {
  constructor(options?: {
    nodeId?: string;
    privacyMode?: PrivacyPresetId;
    enabled?: boolean;
    maxEntries?: number;
    maxEntriesPerSync?: number;
    entryTtlMs?: number;
    tombstoneTtlMs?: number;
    maxFutureDriftMs?: number;
    now?: () => number;
  });
  readonly nodeId: string | null;
  readonly privacyMode: PrivacyPresetId;
  readonly enabled: boolean;
  isEnabled(): boolean;
  getStatus(): {
    enabled: boolean;
    privacyMode: PrivacyPresetId;
    activePeers: number;
    maxEntries: number;
    attachedStreams: number;
  };
  publishLocal(
    capabilities: Record<string, any>,
    timestamp?: number
  ): { published: boolean; reason?: string; peerId?: string; capability?: Record<string, any>; timestamp?: number };
  removePeer(
    peerId: string,
    timestamp?: number
  ): { removed: boolean; reason?: string; peerId?: string; timestamp?: number };
  getPeerCapabilities(peerId: string): { peerId: string; capability: Record<string, any>; timestamp: number } | null;
  getAllCapabilities(): Map<string, { peerId: string; capability: Record<string, any>; timestamp: number }>;
  listPeers(): Array<Record<string, any>>;
  exportState(sinceTimestamp?: number): {
    kind: string;
    version: number;
    senderId: string | null;
    adds: any[];
    removes: any[];
  };
  merge(
    payload: Record<string, any>,
    sourceStream?: any
  ): { mergedAdds: number; mergedRemoves: number; changed: boolean; ignored?: boolean };
  attachStream(stream: P2PStream | Record<string, any>, options?: { sendInitial?: boolean }): boolean;
  attachNode(p2pNode: P2PNode): this;
  syncWithPeer(
    p2pNode: P2PNode,
    peerId: string,
    options?: { sinceTimestamp?: number; [key: string]: any }
  ): Promise<{ sent: boolean; reason?: string; stream?: any }>;
  close(): void;
}

export function verifyRelayReceipt(receipt: Record<string, any>, publicKey?: string | Buffer | KeyObject | null): boolean;

export class RelayError extends Error {
  readonly code: string;
}

export class RelayTunnelStream extends Duplex {
  constructor(options?: { streamId?: number; socket?: net.Socket; relayMeta?: Record<string, any>; onLocalClose?: (streamId: number) => void });
  readonly streamId: number;
  readonly relayMeta: Record<string, any>;
  readonly remoteAddress: string;
  readonly remotePort: number;
}

export class BlindedRelayServer extends EventEmitter {
  constructor(options?: {
    host?: string;
    port?: number;
    ipcPath?: string | null;
    allowIpcFallback?: boolean;
    maxFrameSize?: number;
    maxPreAuthBytes?: number;
    defaultTtlMs?: number;
    maxTtlMs?: number;
    defaultMaxConcurrentStreams?: number;
    defaultMaxBytesPerMin?: number;
    costPerByte?: number;
    now?: () => number;
  });
  readonly relayId: string;
  readonly identityPublicKeyHex: string;
  readonly address: string | null;
  readonly port: number | null;
  readonly ipcPath: string | null;
  listen(listenOptions?: { host?: string; port?: number; ipcPath?: string; allowIpcFallback?: boolean }): Promise<ListeningInfo>;
  unregisterWorker(relayToken: string): boolean;
  getUsage(relayToken: string): Record<string, any> | null;
  getStats(): {
    relayId: string;
    relayPublicKey: string;
    activeTokens: number;
    activeStreams: number;
    totalBytesRelayed: number;
    totalFramesRelayed: number;
  };
  createSettlementReceipt(params: {
    relayToken: string;
    payerId?: string;
    workerId?: string;
    streamId?: number;
    cost?: number;
    costPerByte?: number;
    receiptId?: string;
  }): Record<string, any>;
  close(): Promise<void>;
}

export class BlindedRelayClient extends EventEmitter {
  constructor(options?: {
    host?: string;
    port?: number;
    ipcPath?: string | null;
    connectTimeoutMs?: number;
    maxFrameSize?: number;
    workerId?: string;
    requesterId?: string;
    crypto?: MeshCryptoEngine;
  });
  registerWorker(options?: {
    relayToken?: string;
    workerId?: string;
    host?: string;
    port?: number;
    ipcPath?: string;
    ttlMs?: number;
    maxConcurrentStreams?: number;
    maxFrameSize?: number;
    maxBytesPerMin?: number;
    connectTimeoutMs?: number;
  }): Promise<Record<string, any>>;
  dial(optionsOrToken: string | Record<string, any>, extraOpts?: Record<string, any>): Promise<RelayTunnelStream>;
  static dial(options: Record<string, any>): Promise<RelayTunnelStream>;
  unregister(): Promise<void>;
  close(): Promise<void>;
}

export type WebRtcPrivacyMode = 'balanced' | 'strict';

export interface WebRtcChannel {
  readonly label: string;
  readonly ordered: boolean;
  readonly maxRetransmits: number | null;
  readonly maxPacketLifeTime: number | null;
  readonly readyState: string;
  readonly bufferedAmount: number;
  bufferedAmountLowThreshold: number;
  binaryType: string;
  send(data: string | Uint8Array): void;
  close(): void;
  addEventListener(type: string, listener: (event: any) => void): void;
  removeEventListener(type: string, listener: (event: any) => void): void;
}

export interface IceLiteDescription {
  type: 'offer' | 'answer';
  sdp: string;
  iceUfrag: string;
  icePwd: string;
}

export function createIceLiteDescription(options: {
  privacyMode: WebRtcPrivacyMode;
  address: string;
  port: number;
  fingerprint: string;
  mid?: string;
  type?: 'offer' | 'answer';
  setup?: 'actpass' | 'active' | 'passive';
  iceUfrag?: string;
  icePwd?: string;
  maxMessageSize?: number;
}): IceLiteDescription;

export class WebRtcDataChannelStream extends Duplex {
  constructor(channel: WebRtcChannel, options: {
    privacyMode: WebRtcPrivacyMode;
    maxMessageSize?: number;
    maxBufferedBytes?: number;
  });
  readonly privacyMode: WebRtcPrivacyMode;
}

export class BrowserWasmWorker {
  constructor(channel: WebRtcChannel, options: {
    privacyMode: WebRtcPrivacyMode;
    kernels?: readonly string[];
    timeoutMs?: number;
  });
  readonly privacyMode: WebRtcPrivacyMode;
  execute(kernel: string, args: readonly number[], options?: { signal?: AbortSignal; timeoutMs?: number }):
    Promise<{ output: number; executionTimeMs: number }>;
  close(): void;
}

export interface WebRtcBridge<T> {
  readonly url: string;
  readonly connected: Promise<T>;
  close(): Promise<void>;
}

export function listenWebRtcBridge(options: {
  origin: string; privacyMode: WebRtcPrivacyMode; kind?: 'stream'; timeoutMs?: number;
}): Promise<WebRtcBridge<WebRtcDataChannelStream>>;
export function listenWebRtcBridge(options: {
  origin: string; privacyMode: WebRtcPrivacyMode; kind: 'wasm'; timeoutMs?: number;
}): Promise<WebRtcBridge<BrowserWasmWorker>>;

export type NativeQuicStream = Duplex | {
  readable: import('node:stream/web').ReadableStream<Uint8Array>;
  writable: import('node:stream/web').WritableStream<Uint8Array>;
} | (AsyncIterable<Uint8Array> & {
  readonly direction?: 'bidi' | 'uni' | 'bidirectional' | 'unidirectional';
  readonly closed?: Promise<unknown>;
  readonly destroyed?: boolean;
  readonly writer: {
    write(chunk: Uint8Array): Promise<unknown> | void;
    end(): Promise<unknown> | void;
  };
  destroy(error?: Error): unknown;
});

export function isQuicAvailable(): boolean;
export function createQuicDuplex(stream: NativeQuicStream): Duplex;
export function openQuicDuplex(session: {
  createBidirectionalStream(): Promise<NativeQuicStream>;
}): Promise<Duplex>;

export class WebSocketConnection extends EventEmitter {
  constructor(socket: net.Socket, isServer?: boolean, options?: Record<string, any>);
  send(data: string | Buffer, options?: Record<string, any>, cb?: (err?: Error) => void): void;
  ping(data?: Buffer): void;
  pong(data?: Buffer): void;
  close(code?: number, reason?: string): void;
}

export class WebSocketServer extends EventEmitter {
  constructor(options?: { port?: number; host?: string; server?: any; maxPayload?: number; path?: string; allowedOrigins?: string[] });
  listen(port?: number, host?: string, cb?: () => void): Promise<{ port: number; address: string; family: string }>;
  close(): Promise<void>;
}

export class WebSocketClient extends EventEmitter {
  constructor(url: string, options?: { headers?: Record<string, string>; handshakeTimeout?: number });
  send(data: string | Buffer, options?: Record<string, any>, cb?: (err?: Error) => void): void;
  ping(data?: Buffer): void;
  pong(data?: Buffer): void;
  close(code?: number, reason?: string): void;
}

export const NAT_TYPE: {
  OPEN_INTERNET: 'OPEN_INTERNET';
  FULL_CONE: 'FULL_CONE';
  RESTRICTED_CONE: 'RESTRICTED_CONE';
  PORT_RESTRICTED_CONE: 'PORT_RESTRICTED_CONE';
  SYMMETRIC: 'SYMMETRIC';
  UDP_BLOCKED: 'UDP_BLOCKED';
  UNKNOWN: 'UNKNOWN';
};

export const STUN_MAGIC_COOKIE: number;
export const STUN_MSG_TYPE: Record<string, number>;
export const STUN_ATTR_TYPE: Record<string, number>;

export function encodeStunMessage(options?: Record<string, any>): { buffer: Buffer; transactionId: Buffer };
export function parseStunMessage(buffer: Buffer): { type: number; length: number; transactionId: Buffer; attributes: any[]; endpoint?: any; errorCode?: any };
export function encodeXorMappedAddressAttr(ip: string, port: number, transactionId: Buffer): Buffer;
export function encodeMappedAddressAttr(ip: string, port: number): Buffer;
export function decodeXorMappedAddress(valueBuf: Buffer, transactionId: Buffer): { family: 'IPv4' | 'IPv6'; port: number; ip: string };
export function decodeMappedAddress(valueBuf: Buffer): { family: 'IPv4' | 'IPv6'; port: number; ip: string };

export class StunClient extends EventEmitter {
  constructor(options?: { defaultTimeoutMs?: number; servers?: Array<{ host: string; port: number }> });
  discoverPublicEndpoint(
    stunHost?: string,
    stunPort?: number | Record<string, any>,
    timeoutMs?: number | Record<string, any>,
    options?: Record<string, any>
  ): Promise<{ ip: string; port: number; family: 'IPv4' | 'IPv6'; rttMs: number; server: { host: string; port: number } }>;
}

export class NatTraversal extends EventEmitter {
  constructor(options?: { stunClient?: StunClient; stunServers?: Array<{ host: string; port: number }>; privacyMode?: PrivacyPresetId });
  detectNatType(options?: { timeoutMs?: number; servers?: Array<{ host: string; port: number }> }): Promise<{
    natType: string;
    publicIp: string | null;
    localEndpoint?: any;
    mappings: Array<{ server: string; endpoint: any }>;
  }>;
  createHolePuncher(options?: Record<string, any>): UdpHolePuncher;
}

export class UdpHolePuncher extends EventEmitter {
  constructor(options?: { stunClient?: StunClient; socket?: any; punchIntervalMs?: number; maxAttempts?: number });
  initialize(options?: { stunHost?: string; stunPort?: number; bindPort?: number; timeoutMs?: number }): Promise<{ local: any; public: any }>;
  getCoordinates(): { local: any; public: any };
  punch(peerEndpoint: { ip?: string; host?: string; port: number }, options?: Record<string, any>): Promise<any>;
  close(): Promise<void>;
}

export interface EncryptedPacket {
  iv: string;
  tag: string;
  ciphertext: string;
  aad?: string;
  nonce?: number;
  timestamp?: number;
  epoch?: number;
}

export class MeshCryptoEngine {
  constructor(options?: { curve?: string; maxTimeDriftMs?: number; slidingWindowSize?: number; maxTrackedPeers?: number; allowOutOfOrder?: boolean; throwOnError?: boolean; now?: () => number });
  readonly nodeId: string;
  readonly publicKey: string;
  readonly identityPublicKey: KeyObject;
  readonly identityPublicKeyHex: string;
  readonly identityPrivateKey: KeyObject;
  validatePublicKey(peerPublicKeyHex: string): boolean;
  deriveSharedKey(peerPublicKeyHex: string): Buffer;
  deriveSessionKey(peerPublicKeyHex: string, options?: { salt?: Buffer | string; info?: string; epoch?: number; keyLength?: number }): Buffer;
  encryptShard(payloadObj: any, sharedKeyBuffer: Buffer, options?: { aad?: string; nonce?: number; epoch?: number }): EncryptedPacket;
  decryptShard(encryptedPacket: EncryptedPacket, sharedKeyBuffer: Buffer, options?: { validateReplay?: boolean; senderId?: string; peerId?: string; aad?: string }): any;
  validateWirePacket(packet: EncryptedPacket, peerNodeId: string, options?: Record<string, any>): boolean;
  signProofOfCompute(shardId: string, resultData: any, secret: string | Buffer): string;
  verifyProofOfCompute(shardId: string, resultData: any, signature: string | Buffer, secret: string | Buffer): boolean;
  signAttestation(payloadOrShardId: object | string, resultData?: any, privateKey?: KeyObject): string;
  verifyAttestation(payloadOrShardId: object | string, resultData: any, signatureHexOrBuf: string | Buffer, publicKey?: KeyObject | string | Buffer): boolean;
  resetReplayState(peerNodeId?: string): void;
  getReplayStats(peerNodeId: string): { lastNonce: number; maxNonce: number; seenCount: number; windowSize: number } | null;
}

export class QueueFullError extends Error {}
export class FrameTooLargeError extends Error {}
export class HandshakeTimeoutError extends Error {}
export class SocketDestroyedError extends Error {}
export class AlreadyListeningError extends Error {}
export class SecurityError extends Error {}
export class MultiplexError extends Error {}
export class BandwidthLimitError extends Error {
  readonly code: string;
  readonly direction: string | null;
  readonly bytes: number;
  readonly waitMs: number;
}
export class DoubleSpendAttemptError extends Error {}
export class InsufficientCreditBalanceError extends Error {}
export class UnknownAccountError extends Error {}
export class CreditOverflowError extends RangeError {}

export class LanDiscovery extends EventEmitter {
  constructor(options?: {
    privacyMode?: PrivacyPresetId;
    multicastAddress?: string;
    address?: string;
    port?: number;
    bindAddress?: string;
    multicastTtl?: number;
    multicastLoopback?: boolean;
    announceIntervalMs?: number;
    peerTtlMs?: number;
    maxPeers?: number;
    maxDriftMs?: number;
    requireSignature?: boolean;
    nodeId?: string;
    publicKey?: string;
    identityPublicKey?: string;
    listenPort?: number;
    capabilities?: Record<string, any>;
    crypto?: MeshCryptoEngine;
    now?: () => number;
  });
  readonly privacyMode: PrivacyPresetId;
  readonly multicastAddress: string;
  readonly port: number;
  readonly boundPort: number | null;
  readonly started: boolean;
  isEnabled(): boolean;
  start(options?: { autoAnnounce?: boolean; periodic?: boolean }): Promise<{ address: string; port: number } | { enabled: boolean; reason: string }>;
  announce(overrides?: Record<string, any>): boolean;
  getDiscoveredPeers(): Array<Record<string, any>>;
  stop(): Promise<void>;
  close(): Promise<void>;
}

export class GridRouter extends EventEmitter {
  constructor(localNodeId: string, options?: Record<string, any>);
  maxCpuThreshold: number;
  minFreeMemRatio: number;
  guardrails: PrivacyGuardrails;
  readonly peerTable: Map<string, any>;
  readonly taskQueue: any[];
  readonly inFlightShards: Map<string, any>;
  setDispatchHandler(fn: ((shard: any, peer: any) => void) | null): void;
  evaluateTelemetry(metrics: { cpuLoad?: number; freeMemRatio?: number; freeMemBytes?: number } | null): {
    standbyReady: boolean;
    cpuOverload: boolean;
    memLow: boolean;
    loadShedState: string;
    valid: boolean;
  };
  getHardwareTelemetry(options?: Record<string, any>): Record<string, any>;
  updateGuardrails(nextGuardrails?: DeepPartialGuardrails): PrivacyGuardrails;
  getEventLoopDelayMs(): number;
  refreshHostProbes(options?: { forceRefresh?: boolean }): Promise<Record<string, any>>;
  getHostProbeTelemetry(options?: { forceRefresh?: boolean }): Record<string, any>;
  getPublicTelemetry(options?: { forceRefresh?: boolean }): PublicTelemetry;
  isMemoryAvailable(): boolean;
  canAcceptShard(options?: { forceRefresh?: boolean; nowDate?: Date; minIdleSec?: number }): {
    accepted: boolean;
    action?: string;
    loadShedState: string;
    telemetry: any;
  };
  registerPeer(peerNodeId: string, publicKey: string, telemetry?: Record<string, any>): void;
  updatePeerTelemetry(peerNodeId: string, telemetry?: Record<string, any>): any;
  updatePeerReputation(peerNodeId: string, deltaOrScore: any): number;
  setHeartbeatPingHandler(fn: ((peerId: string, payload?: any) => void) | null): void;
  startHeartbeatMonitor(intervalMs?: number): void;
  stopHeartbeatMonitor(): void;
  recordHeartbeatPong(peerNodeId: string, rttMs?: number): void;
  checkHeartbeats(): string[];
  handlePeerDisconnect(peerNodeId: string, options?: { remove?: boolean }): any;
  createTaskPartitions(taskCode: string, datasetArray: any[], chunkSize?: number): any[];
  selectOptimalNodes(
    taskHash: string,
    count?: number,
    options?: { excludedPeerIds?: Set<string> | string[]; targetPeerId?: string }
  ): any[];
  scoreStagePlacement(stage: Record<string, any>, peer: Record<string, any>): number;
  consumeBandwidth(direction: 'upload' | 'download', bytes: number): { allowed: boolean; waitMs: number; remainingBytes: number };
  canConsumeBandwidth(direction: 'upload' | 'download', bytes: number): boolean;
  getBandwidthStats(): {
    upload: { rateBytesPerSec: number; availableBytes: number };
    download: { rateBytesPerSec: number; availableBytes: number };
  };
  recordPeerTransfer(peerNodeId: string, stats?: { bytesUp?: number; bytesDown?: number; verified?: boolean; failed?: boolean }): any;
  runChokingRound(maxUnchoked?: number): { round: number; unchoked: string[]; choked: string[]; optimisticPeerId: string | null };
  selectRarestShard(shards: any[], availabilityMap: Map<string, number | Set<string>> | Record<string, any>): any;
  registerSpeculativeReplica(shardId: string, peerId: string): void;
  triggerEndgame(shardId: string, winnerPeerId?: string): string[];
  enqueueTask(shard: any): any;
  removeQueuedShard(shardId: string): boolean;
  dequeueTask(): any;
  pruneExpiredQueue(): number;
  dispatchShard(shard: any, options?: { failClosed?: boolean; excludedPeerIds?: Set<string> | string[]; targetPeerId?: string; onDispatch?: Function }): any;
  routeShard(shard: any, options?: Record<string, any>): any;
  rescheduleShard(shardId: string, options?: { preserveAttempts?: boolean }): any;
  completeShard(shardId: string, expectedDispatchId?: string): boolean;
  flushQueue(dispatchCallback?: Function): any;
  aggregateResults(results: any[], expectedCount?: number): any[];
  evaluateConsensus(
    executions: Array<{ peerId?: string; workerId?: string; output: any }>,
    options?: { requireRegisteredPeers?: boolean; minimumVotes?: number }
  ): {
    consensusOutput: any;
    agreementRatio: number;
    consensusPeers: string[];
    dissentingPeers: string[];
  };
  close(): void;
}

export class StandbySandbox {
  constructor(config?: {
    maxExecutionMs?: number;
    maxMemoryMb?: number;
    maxCpuLoadThreshold?: number;
    deterministic?: boolean;
    maxCodeLength?: number;
    virtualTimestamp?: number;
    enableWorkerPool?: boolean;
    minWarm?: number;
    maxWorkers?: number;
    idleTimeoutMs?: number;
    privacyMode?: string;
    os?: Record<string, any>;
  });
  readonly workerPool: StandbyWorkerPool | null;
  getPoolStats(): Record<string, any> | null;
  static normalizeTaskCode(code: string): string;
  normalizeTaskCode(code: string): string;
  static validateTaskCode(taskCode: string, options?: { maxCodeLength?: number }): { valid: boolean; error?: string };
  validateTaskCode(taskCode: string, options?: { maxCodeLength?: number }): { valid: boolean; error?: string };
  static canonicalize(obj: any): any;
  canonicalize(obj: any): any;
  isDeviceInStandby(): { standbyReady: boolean; metrics: { cpuCount: number; normalizedLoad: number; freeMemoryMB: number } };
  executeIsolatedShard(shard: { shardId?: string; taskCode: string; inputData: any; timeoutMs?: number }): { output: any; executionTimeMs: number; shardId?: string };
  executeIsolatedShardAsync(
    shard: { shardId?: string; taskCode: string; inputData: any },
    options?: { timeoutMs?: number; memoryLimitMb?: number }
  ): Promise<{ output: any; executionTimeMs: number; shardId?: string }>;
  terminateAllWorkers(): Promise<void> | void;
}

export class StandbyWorkerPool extends EventEmitter {
  constructor(options?: { minWarm?: number; maxWorkers?: number; idleTimeoutMs?: number; memoryLimitMb?: number; maxExecutionMs?: number });
  execute(
    shard: { shardId?: string; taskCode: string; inputData: any },
    options?: { timeoutMs?: number; memoryLimitMb?: number }
  ): Promise<{ output: any; executionTimeMs: number; shardId?: string }>;
  getPoolStats(): { totalWorkers: number; busyWorkers: number; queuedJobs: number; minWarm: number; maxWorkers: number };
  terminateAllWorkers(): Promise<void>;
}

export class P2PStream extends Duplex {
  constructor(options?: { streamId: number; node: P2PNode; socket: net.Socket; peerId?: string });
  readonly streamId: number;
  readonly peerId: string | null;
  sendMessage(message: any): Promise<void>;
  reset(err?: Error): void;
}

export class P2PNode extends EventEmitter {
  constructor(options?: {
    host?: string;
    port?: number;
    ipcPath?: string | null;
    maxFrameSize?: number;
    handshakeTimeoutMs?: number;
    shardTimeoutMs?: number;
    allowIpcFallback?: boolean;
    destroyOnTamper?: boolean;
    useV8Serialization?: boolean;
    requireHandshakeSignature?: boolean;
    requireEphemeralKey?: boolean;
    privacyMode?: PrivacyPresetId;
    browserWasmWorker?: BrowserWasmWorker;
    crypto?: MeshCryptoEngine;
    sandbox?: StandbySandbox;
    router?: GridRouter;
    bandwidthLimiter?: GridRouter | Record<string, any> | null;
    enforceTelemetry?: boolean;
  });
  readonly nodeId: string;
  readonly crypto: MeshCryptoEngine;
  readonly port: number | null;
  readonly address: string | null;
  readonly ipcPath: string | null;
  readonly peers: Map<string, any>;
  bandwidthLimiter: GridRouter | Record<string, any> | null;
  static encodeFrame(payload: any, maxFrameSize?: number, format?: string): Buffer;
  static encodeStreamFrame(streamId: number, data?: Buffer | string | any, flags?: number, maxFrameSize?: number, format?: string): Buffer;
  encodeFrame(payload: any, format?: string): Buffer;
  encodeStreamFrame(streamId: number, data?: Buffer | string | any, flags?: number, format?: string): Buffer;
  listen(listenOptions?: { host?: string; port?: number; ipcPath?: string; allowIpcFallback?: boolean }): Promise<ListeningInfo>;
  attachTransportStream(
    duplex: Duplex,
    opts?: { direction?: 'inbound' | 'outbound'; endpoint?: Record<string, any>; handshakeTimeoutMs?: number }
  ): Duplex;
  connect(
    endpoint: { host?: string; port?: number; ipcPath?: string; stream?: Duplex; relayToken?: string; connectTimeoutMs?: number; [key: string]: any } | string,
    options?: { stream?: Duplex; [key: string]: any }
  ): Promise<net.Socket | Duplex>;
  initiateHandshake(socket: net.Socket | Duplex, expectedPeerPublicKey: string, options?: { epoch?: number }): Promise<Buffer>;
  getSessionKey(peerId: string): Buffer | null;
  getPeer(peerId: string): any;
  createStream(peerIdOrSocket: string | net.Socket | Duplex, options?: Record<string, any>): P2PStream;
  sendEncryptedMessage(peerIdOrSocket: string | net.Socket | Duplex, type: string, payload?: any): Promise<void>;
  rotateSessionKey(peerIdOrSocket: string | net.Socket | Duplex, nextEpoch?: number): Promise<void>;
  sendPexSync(peerIdOrSocket: string | net.Socket | Duplex, peers?: any[]): Promise<void>;
  sendChoke(peerIdOrSocket: string | net.Socket | Duplex): Promise<void>;
  sendUnchoke(peerIdOrSocket: string | net.Socket | Duplex): Promise<void>;
  sendInterested(peerIdOrSocket: string | net.Socket | Duplex): Promise<void>;
  sendNotInterested(peerIdOrSocket: string | net.Socket | Duplex): Promise<void>;
  sendHaveShard(peerIdOrSocket: string | net.Socket | Duplex, shardId: string): Promise<void>;
  sendBitfield(peerIdOrSocket: string | net.Socket | Duplex, bitfield: any): Promise<void>;
  sendCancelShard(peerIdOrSocket: string | net.Socket | Duplex, shardId: string, reason?: string): Promise<void>;
  dispatchRemoteShard(peerIdOrSocket: string | net.Socket | Duplex, shard: Record<string, any>, options?: Record<string, any>): Promise<any>;
  dispatchPipelinedBatch(peerIdOrSocket: string | net.Socket | Duplex, shards: Array<Record<string, any>>, options?: Record<string, any>): Promise<any[]>;
  startLanDiscovery(options?: Record<string, any>): Promise<{ address: string; port: number } | { enabled: boolean; reason: string }>;
  stopLanDiscovery(): Promise<void>;
  close(): Promise<void>;
}

export class ProofOfComputeLedger extends EventEmitter {
  constructor(options?: Record<string, any>);
  createAccount(nodeId: string, initialBalance?: number): any;
  creditAccount(nodeId: string, amount: number): any;
  credit(nodeId: string, amount: number): any;
  debitAccount(nodeId: string, amount: number): any;
  debit(nodeId: string, amount: number): any;
  getBalance(nodeId: string): number;
  getAccount(nodeId: string): any;
  canAfford(requesterId: string, cost: number): boolean;
  checkCreditAvailable(requesterId: string, cost: number): boolean;
  getTotalBalance(): number;
  getTotalReserved(): number;
  reserveEscrow(requesterId: string, maxCost: number, shardId?: string | null): { escrowId: string; amount: number };
  releaseEscrow(requesterIdOrEscrowId: string, amount?: number, shardId?: string): any;
  calculateCredit(executionTimeMs: number, inputSize: number, complexityFactor?: number): number;
  computeAttestationKey(...args: any[]): string;
  hasSettledAttestation(...args: any[]): boolean;
  verifyAndSettle(claim: {
    requesterId: string;
    workerId: string;
    shardId: string;
    resultData: any;
    proofOfCompute: string;
    executionMetrics: { executionTimeMs: number; inputSize: number; complexityFactor?: number };
    attestationNonce?: string | number;
    workerPublicKey?: string;
    hmacSecret?: string | Buffer;
    allowSelfSettle?: boolean;
  }): { settled: boolean; cost: number; [key: string]: any };
  transfer(
    fromId: string,
    toId: string,
    amount: number,
    meta?: {
      type?: 'TRANSFER' | 'RELAY_SETTLEMENT';
      receipt?: Record<string, any>;
      verifyReceipt?: boolean;
      relayPublicKey?: string | Buffer | KeyObject;
      idempotencyKey?: string;
      receiptId?: string;
      referenceId?: string;
      nonce?: number | string;
      attestationNonce?: number | string;
      shardId?: string;
      allowSelfTransfer?: boolean;
    }
  ): Record<string, any>;
  verifyAuditLog(): { valid: boolean; length: number; error?: string };
  exportState(options?: { privateKey?: KeyObject; publicKey?: KeyObject }): Record<string, any>;
  static fromState(snapshot: Record<string, any>, options?: Record<string, any>): ProofOfComputeLedger;
}

export interface DaemonStatus {
  running: boolean;
  pid: number | null;
  isMaster: boolean;
  numWorkers: number | null;
  queuedTasks: number;
  activeTasks: number;
  gatewayPort: number | null;
  workers: Array<{ id: number; pid: number | null; busy: boolean; tasksCompleted: number }>;
}

export class OpenSideDaemon extends EventEmitter {
  constructor(options?: {
    pidFile?: string;
    logFile?: string;
    ctlSocketPath?: string;
    dataDir?: string;
    numWorkers?: number;
    workers?: number;
    enableGateway?: boolean;
    gatewayPort?: number;
    gatewayHost?: string;
    apiKey?: string;
    allowedOrigins?: string[];
    privacyPreset?: PrivacyPresetId;
    silent?: boolean;
    maxTaskRetries?: number;
    maxQueueSize?: number;
    enableControlServer?: boolean;
    exitOnSignal?: boolean;
  });
  log(level: string, message: string, meta?: any): void;
  writePid(): void;
  removePid(): void;
  start(): Promise<OpenSideDaemon>;
  stop(reason?: string): Promise<void>;
  dispatchClusterTask(taskCode: string, inputData: any, options?: { timeoutMs?: number; memoryLimitMb?: number }): Promise<{ output: any; executionTimeMs: number; workerId: number }>;
  getStatus(): DaemonStatus;
  static queryStatus(options?: { pidFile?: string; ctlSocketPath?: string; dataDir?: string }): Promise<DaemonStatus>;
  static stopRunning(options?: { pidFile?: string; ctlSocketPath?: string; dataDir?: string }): Promise<{ stopped: boolean; pid: number | null; method: string }>;
}

export function runProtocolSimulation(): { ok: boolean; telemetry: any; shardCount: number };
export function runFullSeaSimulation(options?: { silent?: boolean; queueTimeoutMs?: number }): Promise<any>;
