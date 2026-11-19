/// <reference types="node" />

import { EventEmitter } from 'node:events';
import * as net from 'node:net';

export interface ComputeSeaOptions {
  nodeId?: string;
  enableLedger?: boolean;
  initialBalance?: number;
  queueTimeoutMs?: number;
  maxCpuThreshold?: number;
  minFreeMemRatio?: number;
}

export interface WorkloadOptions {
  chunkSize?: number;
  deadlineMs?: number;
  failClosed?: boolean;
  priority?: number;
}

export interface WorkloadResult {
  status: 'COMPLETED' | 'REJECTED' | 'FAILED' | 'TIMEOUT';
  output?: any[];
  shardCount?: number;
  totalCost?: number;
  reason?: string;
  durationMs?: number;
}

export interface WorkloadHandle {
  status: 'QUEUED' | 'IN_FLIGHT';
  workloadId: string;
  completion: Promise<WorkloadResult>;
}

export interface LocalWorkerOptions {
  latencyMs?: number;
  capacityScore?: number;
  maxConcurrentShards?: number;
}

export interface Capabilities {
  p2p: boolean;
  ledger: boolean;
  sandbox: boolean;
  dht: boolean;
  wasm: boolean;
  nat: boolean;
  websocket: boolean;
  version: string;
}

export class ComputeSea extends EventEmitter {
  constructor(options?: ComputeSeaOptions);
  readonly nodeId: string;
  readonly sessionEpoch: number;
  readonly ledger?: ProofOfComputeLedger;
  static getCapabilities(): Capabilities;
  start(): Promise<void>;
  close(): Promise<void>;
  addLocalWorker(options?: LocalWorkerOptions): Promise<any>;
  registerPeer(nodeId: string, publicKey: string, metadata?: Record<string, any>): void;
  rotateSessionKeys(): void;
  attachLedger(ledger: ProofOfComputeLedger): void;
  fundAccount(accountId: string, amount: number): void;
  submitWorkload(code: string, data: any[], options?: WorkloadOptions): Promise<WorkloadResult | WorkloadHandle>;
  getWorkloadStatus(workloadId: string): any;
  cancelWorkload(workloadId: string): boolean;
}

export const OpenSideProtocol: typeof ComputeSea;

export interface GatewayOptions {
  port?: number;
  host?: string;
  apiKey?: string;
  computeSea?: ComputeSea;
}

export class OpenSideGateway {
  constructor(options?: GatewayOptions);
  start(): Promise<void>;
  close(): Promise<void>;
}

export interface CheckpointMetadata {
  shardId: string;
  sequenceIndex: number;
  timestamp: number;
  payloadDigest: string;
}

export interface SerializedCheckpoint {
  metadata: CheckpointMetadata;
  stateBuffer: Buffer;
}

export class CheckpointManager extends EventEmitter {
  constructor(options?: { maxCheckpointsPerShard?: number; digestAlgorithm?: string });
  saveCheckpoint(shardId: string, state: any, metadata?: Partial<CheckpointMetadata>): SerializedCheckpoint;
  restoreCheckpoint(shardId: string, sequenceIndex?: number): any;
  getLatestCheckpoint(shardId: string): SerializedCheckpoint | null;
  getCheckpoints(shardId: string): SerializedCheckpoint[];
  clearShard(shardId: string): void;
  clearAll(): void;
}

export class KBucket {
  constructor(options?: { k?: number });
  readonly count: number;
  add(node: { id: string | Buffer; endpoint: any }): boolean;
  get(id: string | Buffer): any;
  remove(id: string | Buffer): boolean;
  toArray(): any[];
}

export class RoutingTable {
  constructor(localNodeId: string | Buffer, options?: { k?: number });
  readonly localNodeId: Buffer;
  addNode(node: { id: string | Buffer; endpoint: any }): boolean;
  removeNode(id: string | Buffer): boolean;
  findClosestNodes(targetId: string | Buffer, count?: number): any[];
}

export function xorDistance(id1: string | Buffer, id2: string | Buffer): Buffer;

export class KademliaDHT extends EventEmitter {
  constructor(nodeId?: string | Buffer, options?: { k?: number; alpha?: number });
  readonly nodeId: string;
  readonly routingTable: RoutingTable;
  ping(peerEndpoint: any): Promise<boolean>;
  store(key: string | Buffer, value: any, ttlMs?: number): Promise<void>;
  findValue(key: string | Buffer): Promise<any>;
  findNode(targetId: string | Buffer): Promise<any[]>;
  close(): Promise<void>;
}

export function isValidWasmHeader(buffer: BufferSource): boolean;
export function createMinimalAddWasm(): Buffer;

export interface WasmOptions {
  maxPages?: number;
  timeoutMs?: number;
}

export interface WasmExecutionResult {
  output: any;
  executionMs: number;
}

export class WasmEngine {
  constructor(options?: WasmOptions);
  compile(bytecode: BufferSource): Promise<WebAssembly.Module>;
  execute(bytecode: BufferSource, exportName: string, args?: any[]): Promise<WasmExecutionResult>;
  executeIsolatedWasmAsync(bytecode: BufferSource, exportName: string, args?: any[]): Promise<WasmExecutionResult>;
}

export class WebSocketConnection extends EventEmitter {
  send(data: string | Buffer): void;
  ping(data?: Buffer): void;
  pong(data?: Buffer): void;
  close(code?: number, reason?: string): void;
}

export class WebSocketServer extends EventEmitter {
  constructor(options?: { port?: number; host?: string; server?: net.Server; maxPayload?: number; path?: string });
  listen(port?: number, host?: string): Promise<{ port: number; host: string }>;
  close(): Promise<void>;
}

export class WebSocketClient extends EventEmitter {
  constructor(url: string, options?: { headers?: Record<string, string>; timeoutMs?: number });
  connect(): Promise<void>;
  send(data: string | Buffer): void;
  close(code?: number, reason?: string): void;
}

export const NAT_TYPE: {
  OPEN_INTERNET: 'OPEN_INTERNET';
  FULL_CONE: 'FULL_CONE';
  RESTRICTED_CONE: 'RESTRICTED_CONE';
  PORT_RESTRICTED_CONE: 'PORT_RESTRICTED_CONE';
  SYMMETRIC: 'SYMMETRIC';
  UDP_BLOCKED: 'UDP_BLOCKED';
};

export const STUN_MAGIC_COOKIE: number;
export const STUN_MSG_TYPE: Record<string, number>;
export const STUN_ATTR_TYPE: Record<string, number>;

export function encodeStunMessage(msgType: number, transactionId: Buffer, attributes?: Buffer[]): Buffer;
export function parseStunMessage(buffer: Buffer): { msgType: number; msgLength: number; magicCookie: number; transactionId: Buffer; attributes: any[] };
export function encodeXorMappedAddressAttr(address: string, port: number, transactionId: Buffer): Buffer;
export function encodeMappedAddressAttr(address: string, port: number): Buffer;
export function decodeXorMappedAddress(buffer: Buffer, transactionId: Buffer): { family: 'IPv4' | 'IPv6'; port: number; address: string };
export function decodeMappedAddress(buffer: Buffer): { family: 'IPv4' | 'IPv6'; port: number; address: string };

export class StunClient {
  constructor(options?: { timeoutMs?: number; stunServers?: Array<{ host: string; port: number }> });
  discoverPublicEndpoint(serverHost?: string, serverPort?: number): Promise<{ address: string; port: number; family: 'IPv4' | 'IPv6' }>;
  close(): Promise<void>;
}

export class NatTraversal {
  constructor(options?: { servers?: Array<{ host: string; port: number }>; timeoutMs?: number });
  classifyNat(): Promise<{ natType: keyof typeof NAT_TYPE; externalEndpoints: Array<{ address: string; port: number }> }>;
  close(): Promise<void>;
}

export class UdpHolePuncher extends EventEmitter {
  constructor(options?: { bindPort?: number; timeoutMs?: number; punchIntervalMs?: number; maxPunchAttempts?: number });
  punchHole(peerEndpoint: { host: string; port: number }, sessionToken?: string): Promise<{ connected: boolean; peer: { host: string; port: number } }>;
  send(buffer: Buffer, peer: { host: string; port: number }): Promise<void>;
  close(): Promise<void>;
}

export interface EncryptedPacket {
  iv: string;
  tag: string;
  ciphertext: string;
  aad?: string;
  seq?: number;
  timestamp?: number;
}

export class MeshCryptoEngine {
  constructor();
  readonly nodeId: string;
  readonly publicKey: string;
  deriveSharedKey(peerPublicKey: string): Buffer;
  deriveSessionKey(peerPublicKey: string, options?: { salt?: Buffer | string; info?: string; keyLength?: number }): Buffer;
  encryptShard(payload: any, key: Buffer, options?: { aad?: string; seq?: number }): EncryptedPacket;
  decryptShard(packet: EncryptedPacket, key: Buffer, options?: { validateReplay?: boolean; peerId?: string }): any;
  signProofOfCompute(shardId: string, output: any): string;
  verifyProofOfCompute(shardId: string, output: any, signature: string): boolean;
}

export class QueueFullError extends Error {}
export class FrameTooLargeError extends Error {}
export class HandshakeTimeoutError extends Error {}
export class SocketDestroyedError extends Error {}
export class DoubleSpendAttemptError extends Error {}
export class InsufficientCreditBalanceError extends Error {}

export class GridRouter extends EventEmitter {
  constructor(localNodeId: string, options?: any);
  registerPeer(nodeId: string, publicKey: string, metadata?: any): void;
  unregisterPeer(nodeId: string): void;
  createTaskPartitions(code: string, data: any[], partitions?: number): any[];
  selectOptimalNodes(count?: number): any[];
  evaluateConsensus(executions: Array<{ peerId: string; output: any }>): { consensusReached: boolean; canonicalOutput: any; participatingPeers: string[]; dissentingPeers: string[] };
}

export class StandbySandbox {
  constructor(options?: any);
  isDeviceInStandby(): { inStandby: boolean; cpuLoad: number; freeMemRatio: number };
  executeIsolatedShard(shard: { code: string; input: any; timeoutMs?: number }): { output: any; executionMs: number };
}

export class StandbyWorkerPool extends EventEmitter {
  constructor(options?: { minWorkers?: number; maxWorkers?: number; idleTimeoutMs?: number });
  dispatch(task: any): Promise<any>;
  close(): Promise<void>;
}

export class P2PNode extends EventEmitter {
  constructor(cryptoEngine: MeshCryptoEngine, options?: any);
  listen(port?: number, host?: string): Promise<{ port: number; host: string }>;
  connectToPeer(host: string, port: number, peerPublicKey?: string): Promise<any>;
  close(): Promise<void>;
}

export class ProofOfComputeLedger extends EventEmitter {
  constructor(options?: any);
  registerAccount(accountId: string, initialBalance?: number): void;
  getBalance(accountId: string): number;
  getTotalBalance(): number;
  reserveEscrow(accountId: string, amount: number): string;
  releaseEscrow(escrowId: string): void;
  verifyAndSettle(claim: { requesterId: string; workerId: string; shardId: string; output: any; signature: string; durationMs: number; inputSize: number }): { settled: boolean; cost: number };
  verifyAuditLog(): { valid: boolean; entryCount: number; error?: string };
  exportState(): any;
  fromState(snapshot: any): void;
}

export class OpenSideDaemon {
  constructor(options?: { pidFile?: string; logFile?: string; workers?: number });
  start(): Promise<void>;
  stop(): Promise<void>;
  getStatus(): Promise<{ running: boolean; pid?: number; workers?: number }>;
}

export function runProtocolSimulation(): { ok: boolean; telemetry: any; shardCount: number };
export function runFullSeaSimulation(options?: { silent?: boolean; queueTimeoutMs?: number }): Promise<any>;
