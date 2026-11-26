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
}

export interface StatePaths {
  dataDir: string;
  logsDir: string;
  meshesDir: string;
  configPath: string;
  pidFile: string;
  logFile: string;
  ctlSocketPath: string;
}

export const PRIVACY_PRESETS: Record<PrivacyPresetId, PrivacyPreset>;
export const DEFAULT_PRIVACY_PRESET: PrivacyPresetId;
export const DEFAULT_GUARDRAILS: PrivacyGuardrails;
export function getAppDataDir(options?: { dataDir?: string }): string;
export function ensureStateDir(dirPath: string): string;
export function normalizeGuardrails(input?: Partial<PrivacyGuardrails>): PrivacyGuardrails;
export function isWithinSchedule(schedule: PrivacyGuardrails['schedule'], nowDate?: Date): boolean;
export function getPrivacyPreset(presetName?: PrivacyPresetId | string): PrivacyPreset;
export function resolveStatePaths(options?: { dataDir?: string }): StatePaths;
export function loadConfig(options?: { dataDir?: string; privacyPreset?: PrivacyPresetId }): {
  version: number;
  privacyPreset: PrivacyPresetId;
  preset: PrivacyPreset;
  guardrails: PrivacyGuardrails;
  trustedMeshes: any[];
  paths: StatePaths;
};
export function saveConfig(
  configData: { privacyPreset?: PrivacyPresetId; guardrails?: Partial<PrivacyGuardrails>; trustedMeshes?: any[] },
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
  guardrails?: Partial<PrivacyGuardrails>;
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
}

export interface WorkloadResult {
  status: 'COMPLETED' | 'REJECTED' | 'FAILED' | 'TIMEOUT' | 'CANCELLED';
  workloadId: string | null;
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
  dht: boolean;
  nat: boolean;
  websocket: boolean;
  gateway: boolean;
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
}

export class ComputeSea extends EventEmitter {
  constructor(options?: ComputeSeaOptions);
  readonly nodeId: string;
  sessionEpoch: number;
  privacyPreset: PrivacyPresetId;
  guardrails: PrivacyGuardrails;
  crypto: MeshCryptoEngine;
  router: GridRouter;
  sandbox: StandbySandbox;
  p2pNode: P2PNode | null;
  ledger: ProofOfComputeLedger | null;
  static getCapabilities(): Capabilities;
  start(): Promise<ListeningInfo | null>;
  listen(): Promise<ListeningInfo | null>;
  close(): Promise<void>;
  gracefulTeardown(gracePeriodMs?: number, signal?: string): Promise<{ drained: boolean; remainingShards: number }>;
  pause(): boolean;
  resume(): boolean;
  isPaused(): boolean;
  emergencyKill(): Promise<boolean>;
  setPrivacyPreset(presetName: PrivacyPresetId | string): PrivacyPreset;
  updateGuardrails(nextGuardrails: Partial<PrivacyGuardrails>): PrivacyGuardrails;
  getTelemetry(): Record<string, any>;
  getPublicTelemetry(): PublicTelemetry;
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
  fundAccount(nodeId: string, amount: number): number;
  submitWorkload(code: string, data: any[], options?: WorkloadOptions): Promise<WorkloadResult | WorkloadHandle>;
  getWorkloadStatus(workloadId: string): { workloadId: string; settled: boolean; completedShards: number; totalShards: number; totalCost: number } | null;
  cancelWorkload(workloadId: string, reason?: string): boolean;
}

export const OpenSideProtocol: typeof ComputeSea;

export interface GatewayOptions {
  port?: number;
  host?: string;
  apiKey?: string;
  allowedOrigins?: string[] | string;
  sea?: ComputeSea;
  computeSea?: ComputeSea;
  inferenceHandler?: (ctx: Record<string, any>) => Promise<string | null> | string | null;
}

export class OpenSideGateway {
  constructor(options?: GatewayOptions);
  readonly port: number;
  readonly host: string;
  readonly sea: ComputeSea;
  listen(target?: number | string, host?: string): Promise<ListeningInfo>;
  start(target?: number | string, host?: string): Promise<ListeningInfo>;
  close(): Promise<void>;
  stop(): Promise<void>;
}

export interface UIOptions {
  sea?: ComputeSea;
  port?: number;
  host?: string;
  sessionToken?: string;
  dataDir?: string;
  privacyPreset?: PrivacyPresetId;
  sseIntervalMs?: number;
}

export class OpenSideUI {
  constructor(options?: UIOptions);
  readonly host: string;
  readonly port: number;
  readonly sessionToken: string;
  readonly sea: ComputeSea;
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

export function isValidWasmHeader(binary: BufferSource): boolean;
export function createMinimalAddWasm(): Buffer;

export interface WasmOptions {
  maxExecutionMs?: number;
  initialPages?: number;
  maxPages?: number;
  allowEnvImports?: boolean;
  maxCacheEntries?: number;
}

export interface WasmExecutionResult {
  output: any;
  executionTimeMs: number;
}

export class WasmEngine extends EventEmitter {
  constructor(options?: WasmOptions);
  compileModule(binary: BufferSource): WebAssembly.Module;
  clearCache(): void;
  getCacheStats(): { entries: number; maxEntries: number };
  createSandboxedMemory(initialPages?: number, maxPages?: number): WebAssembly.Memory;
  createSafeImports(customImports?: Record<string, any>, memory?: WebAssembly.Memory | null): Record<string, any>;
  instantiate(moduleOrBinary: WebAssembly.Module | BufferSource, customImports?: Record<string, any>): Promise<WebAssembly.Instance>;
  execute(moduleOrBinary: WebAssembly.Module | BufferSource, exportName: string, args?: any[], options?: Record<string, any>): Promise<WasmExecutionResult>;
  executeIsolatedWasmAsync(shard: { shardId?: string; wasmBinary: BufferSource; exportName?: string; args?: any[]; timeoutMs?: number; maxPages?: number }): Promise<WasmExecutionResult>;
}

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
export class DoubleSpendAttemptError extends Error {}
export class InsufficientCreditBalanceError extends Error {}
export class UnknownAccountError extends Error {}
export class CreditOverflowError extends RangeError {}

export class GridRouter extends EventEmitter {
  constructor(localNodeId: string, options?: Record<string, any>);
  maxCpuThreshold: number;
  minFreeMemRatio: number;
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
  getPublicTelemetry?(): PublicTelemetry;
  isMemoryAvailable(): boolean;
  canAcceptShard(options?: Record<string, any>): { accepted: boolean; loadShedState: string; telemetry: any };
  registerPeer(peerNodeId: string, publicKey: string, telemetry?: Record<string, any>): void;
  updatePeerTelemetry(peerNodeId: string, telemetry?: Record<string, any>): any;
  updatePeerReputation(peerNodeId: string, deltaOrScore: any): number;
  handlePeerDisconnect(peerNodeId: string, options?: { remove?: boolean }): any;
  createTaskPartitions(taskCode: string, datasetArray: any[], chunkSize?: number): any[];
  selectOptimalNodes(taskHash: string, count?: number): any[];
  dispatchShard(shard: any, options?: { failClosed?: boolean }): any;
  rescheduleShard(shardId: string, options?: { preserveAttempts?: boolean }): any;
  completeShard(shardId: string, expectedDispatchId?: string): boolean;
  flushQueue(dispatchCallback?: Function): any;
  aggregateResults(results: any[], expectedCount?: number): any[];
  evaluateConsensus(executions: Array<{ peerId?: string; workerId?: string; output: any }>): {
    consensusOutput: any;
    agreementRatio: number;
    consensusPeers: string[];
    dissentingPeers: string[];
  };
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
    crypto?: MeshCryptoEngine;
    sandbox?: StandbySandbox;
    router?: GridRouter;
    enforceTelemetry?: boolean;
  });
  readonly nodeId: string;
  readonly crypto: MeshCryptoEngine;
  readonly port: number | null;
  readonly address: string | null;
  readonly ipcPath: string | null;
  readonly peers: Map<string, any>;
  listen(listenOptions?: { host?: string; port?: number; ipcPath?: string; allowIpcFallback?: boolean }): Promise<ListeningInfo>;
  connect(endpoint: { host?: string; port?: number; ipcPath?: string } | string): Promise<net.Socket>;
  initiateHandshake(socket: net.Socket, expectedPeerPublicKey: string, options?: { epoch?: number }): Promise<Buffer>;
  getSessionKey(peerId: string): Buffer | null;
  getPeer(peerId: string): any;
  createStream(peerIdOrSocket: string | net.Socket, options?: Record<string, any>): P2PStream;
  sendEncryptedMessage(peerIdOrSocket: string | net.Socket, type: string, payload?: any): Promise<void>;
  dispatchRemoteShard(peerIdOrSocket: string | net.Socket, shard: Record<string, any>, options?: Record<string, any>): Promise<any>;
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
  verifyAuditLog(): { valid: boolean; length: number; error?: string };
  exportState(): Record<string, any>;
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
