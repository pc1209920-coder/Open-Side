# Transport Subsystem (Peanuts Package Contract)

Leaf-level component package contract for the decentralized transport primitives: RFC 5389 STUN NAT Traversal (`nat.js`) and RFC 6455 WebSocket framing (`websocket.js`).

## Component Manifest

| File | Primary Exports | Purpose |
| :--- | :--- | :--- |
| `nat.js` | `StunClient`, `NatTraversal`, `UdpHolePuncher`, STUN encoders/decoders | Discovers public IP/port coordinates, classifies NAT behavior, and coordinates UDP hole-punching between firewalled peers using zero external dependencies. |
| `websocket.js` | `WebSocketConnection`, `WebSocketServer`, `WebSocketClient`, `encodeFrame`, `FrameParser` | Native RFC 6455 WebSocket client/server implementation over `node:net` and `node:crypto` supporting encrypted shard streaming and CONTINUATION frame fragmentation. |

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
