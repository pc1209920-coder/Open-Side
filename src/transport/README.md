# Transport Subsystem (Peanuts Package Contract)

Leaf-level component package contract for the decentralized transport primitives: RFC 5389 STUN NAT Traversal (`nat.js`), RFC 6455 WebSocket framing (`websocket.js`), signed `openside://`/`.osmesh` invitations (`invite.js`), and zero-knowledge `Duplex` relay tunneling (`relay.js`).

## Component Manifest

| File | Primary Exports | Purpose |
| :--- | :--- | :--- |
| `nat.js` | `StunClient`, `NatTraversal`, `UdpHolePuncher`, STUN encoders/decoders | Discovers public IP/port coordinates, classifies NAT behavior, and coordinates UDP hole-punching between firewalled peers using zero external dependencies. |
| `websocket.js` | `WebSocketConnection`, `WebSocketServer`, `WebSocketClient`, `encodeFrame`, `FrameParser` | Native RFC 6455 WebSocket client/server implementation over `node:net` and `node:crypto` supporting encrypted shard streaming and CONTINUATION frame fragmentation. |
| `webrtc.js` | `createIceLiteDescription`, `WebRtcDataChannelStream`, `BrowserWasmWorker`, `listenWebRtcBridge` | Reliable DataChannel byte transport, explicit ICE-lite signaling, and an opt-in browser WASM proxy. |
| `quic.js` | `isQuicAvailable`, `createQuicDuplex`, `openQuicDuplex` | Optional native QUIC bidirectional streams with the existing encrypted mesh handshake. |

## Wave 2 transports

For WebRTC, `createIceLiteDescription` creates SDP for a caller-owned ICE-lite
endpoint. Give it the bound UDP address and the SHA-256 fingerprint from the
actual DTLS certificate, and configure the endpoint to use the returned ICE
credentials. Exchange SDP through a trusted signaling channel.

The stock Node distribution can use a trusted local gateway tab as its WebRTC
endpoint. Serve `webrtc-browser.mjs` from the gateway's loopback HTTP origin and
pass that exact origin to `listenWebRtcBridge({ origin, privacyMode, kind })`.
Create the browser peer connections with `createWebRtcPeer`. Exchange their
offer and answer SDP out of band after ICE gathering completes, then call
`forwardDataChannel(channel, bridge.url)` in the gateway tab. Each bridge URL
is a single-use capability. Share it only with the gateway tab. In `strict`,
both browser peers need operator-provided TURN URLs and use relay-only ICE.
`local` rejects WebRTC.

- For a byte transport, use `kind: 'stream'` and attach
  `await bridge.connected` to the Node mesh with `attachTransportStream` or
  `connect({ stream })`. Run the normal SCS peer handshake afterward. An
  embedded runtime with a DataChannel can construct `WebRtcDataChannelStream`
  directly using its negotiated message-size limit.
- For a compute worker, use `kind: 'wasm'` and a reliable, ordered channel
  labeled `openside-wasm-v1`. Call `serveBrowserWasm(channel)` in the remote
  worker tab, then pass `await bridge.connected` as `browserWasmWorker` when
  constructing the Node worker with the same preset. After its SCS handshake,
  call `dispatchRemoteShard(peerId, { shardId, wasmKernel: 'add', args: [2, 3] })`.
  The worker tab supplies the default `add` kernel and uses a fresh dedicated
  Worker for each job. Use a directly wrapped `BrowserWasmWorker` with a
  matching kernel allowlist for deployments with additional locally trusted
  kernels. The browser receives job IDs, kernel names, and finite numeric
  arguments. The Node proxy owns the mesh identity and signs returned values.
  Use quorum or application-level result validation when correctness matters.

For QUIC, create and authenticate a native session using a QUIC-enabled Node
build with `--experimental-quic`. Check `isQuicAvailable()` before selecting
the transport. Use `openQuicDuplex(session)` on the initiating side and
`createQuicDuplex(stream)` on the receiving side. The caller owns the QUIC
session and TLS configuration. If the feature probe returns false, select an
existing transport.
| `invite.js` | `createInviteUri`, `parseInviteUri`, `verifyInviteUri`, `createMeshDescriptor`, `verifyMeshDescriptor`, `renderInviteSvgCard` | Generates and verifies Ed25519-signed `openside://` invite URIs, `.osmesh` JSON descriptors, and XML-escaped SVG invite cards. |
| `relay.js` | `BlindedRelayServer`, `BlindedRelayClient`, `RelayTunnelStream`, `RelayError`, `verifyRelayReceipt` | Zero-knowledge `Duplex` stream splicing for symmetric-NAT peers with token TTL, max concurrent streams, max frame size, sliding-window byte caps, and Ed25519 settlement receipts. |

---

## Architectural Contracts & Interfaces

### 1. NAT Traversal & STUN Engine (`nat.js`)

```typescript
class StunClient {
  constructor(options?: { timeoutMs?: number; stunServers?: Array<{ host: string; port: number }> });
  discoverPublicEndpoint(serverHost?: string, serverPort?: number): Promise<{ address: string; port: number; family: 'IPv4' | 'IPv6' }>;
  close(): Promise<void>;
}

class NatTraversal {
  constructor(options?: { servers?: Array<{ host: string; port: number }>; timeoutMs?: number });
  classifyNat(): Promise<{ natType: 'OPEN_INTERNET' | 'FULL_CONE' | 'RESTRICTED_CONE' | 'PORT_RESTRICTED_CONE' | 'SYMMETRIC' | 'UDP_BLOCKED'; externalEndpoints: Array<{ address: string; port: number }> }>;
  close(): Promise<void>;
}

class UdpHolePuncher extends EventEmitter {
  constructor(options?: { bindPort?: number; timeoutMs?: number; punchIntervalMs?: number; maxPunchAttempts?: number });
  punchHole(peerEndpoint: { host: string; port: number }, sessionToken?: string): Promise<{ connected: boolean; peer: { host: string; port: number } }>;
  send(buffer: Buffer, peer: { host: string; port: number }): Promise<void>;
  close(): Promise<void>;
}
```

### 2. WebSocket Protocol Engine (`websocket.js`)

```typescript
class WebSocketServer extends EventEmitter {
  constructor(options?: { port?: number; host?: string; server?: net.Server; maxPayload?: number; path?: string });
  listen(port?: number, host?: string): Promise<{ port: number; host: string }>;
  close(): Promise<void>;
}

class WebSocketClient extends EventEmitter {
  constructor(url: string, options?: { headers?: Record<string, string>; timeoutMs?: number });
  connect(): Promise<void>;
  send(data: string | Buffer): void;
  close(code?: number, reason?: string): void;
}

class WebSocketConnection extends EventEmitter {
  send(data: string | Buffer): void;
  ping(data?: Buffer): void;
  pong(data?: Buffer): void;
  close(code?: number, reason?: string): void;
}
```

---

## Invariants & Guarantees

1. **Zero External Dependencies**: Implemented strictly against native Node.js core modules (`node:dgram`, `node:net`, `node:crypto`, `node:events`).
2. **RFC 5389 Wire Alignment**:
   - Every STUN header begins with a 2-byte message type, 2-byte payload length, 4-byte `0x2112A442` magic cookie, and 12-byte random transaction ID.
   - All attribute payloads are padded to 4-byte boundaries.
   - `XOR-MAPPED-ADDRESS` correctly unmasks IPv4 (XOR with magic cookie) and IPv6 (XOR with cookie + transaction ID).
3. **Fail-Closed Packet Parsing**: Malformed, truncated, or unknown attribute lengths immediately reject without buffer over-read or uncaught exceptions.
4. **RFC 6455 Frame Masking**: All client-to-server frames MUST be masked with a 4-byte cryptographically random masking key; unmasked client frames are rejected with status code 1002 (protocol error).
5. **Frame Continuation & Fragmentation**: Handled deterministically across TCP stream chunks with bounds checks preventing unbounded buffer accumulation.
6. **Socket Lifetime & Resource Leak Prevention**: Explicit `.close()` cleanly destroys sockets, unbinds ports, and clears active timers and uncompleted promises.

---

## Side Effects

- **Network I/O**: Binds UDP ports via `node:dgram` for STUN discovery/hole punching; binds TCP ports via `node:net` for WebSocket servers.
- **Timer Management**: Creates unref-capable keepalive intervals and timeout timers for discovery and hole-punching coordination.

---

## Verification Commands

```sh
# Run STUN and NAT Traversal test suite
node --test test/nat.test.js

# Run P2P transport and WebSocket integration tests
node --test test/m5_node.test.js
```
