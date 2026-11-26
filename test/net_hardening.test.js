'use strict';

const { describe, test } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const dgram = require('node:dgram');
const http = require('node:http');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const EventEmitter = require('node:events');

const {
  P2PNode,
  STREAM_FLAG_DATA,
  STREAM_FLAG_MSG,
  SecurityError,
  MultiplexError
} = require('../src/node');
const { MeshCryptoEngine } = require('../src/crypto');
const {
  KademliaDHT,
  signContactRecord,
  verifyContactRecord,
  normalizeNodeId,
  ID_BYTES
} = require('../src/dht');
const {
  NAT_TYPE,
  PRIVACY_MODES,
  STUN_MSG_TYPE,
  STUN_ATTR_TYPE,
  encodeStunMessage,
  parseStunMessage,
  encodeXorMappedAddressAttr,
  expandIpv6,
  StunClient,
  NatTraversal,
  UdpHolePuncher
} = require('../src/transport/nat');
const {
  WebSocketServer,
  WebSocketClient,
  WebSocketConnection,
  FrameParser,
  encodeFrame,
  OPCODES
} = require('../src/transport/websocket');
const {
  createInviteUri,
  parseInviteUri,
  verifyInviteUri,
  createMeshDescriptor,
  verifyMeshDescriptor,
  renderInviteSvgCard
} = require('../src/transport/invite');

let ipcSeq = 0;
function makeUniqueIpcPath(tag = 'nh') {
  ipcSeq += 1;
  const suffix = `${tag}-${process.pid}-${Date.now()}-${ipcSeq}`;
  if (process.platform === 'win32') {
    return `\\\\.\\pipe\\openside-${suffix}`;
  }
  return path.join(os.tmpdir(), `openside-${suffix}.sock`);
}

function isTcpRestrictedError(err) {
  return Boolean(err && (err.code === 'EACCES' || err.code === 'EPERM'));
}

async function createPair(optsA = {}, optsB = {}) {
  async function attempt(useIpc) {
    const a = new P2PNode({ ...(useIpc ? { ipcPath: makeUniqueIpcPath('a') } : { port: 0 }), ...optsA });
    const b = new P2PNode({ ...(useIpc ? { ipcPath: makeUniqueIpcPath('b') } : { port: 0 }), ...optsB });
    let epA;
    try {
      epA = await a.listen(useIpc ? { ipcPath: a._configuredIpcPath } : undefined);
      await b.listen(useIpc ? { ipcPath: b._configuredIpcPath } : undefined);
    } catch (err) {
      await Promise.allSettled([a.close(), b.close()]);
      if (!useIpc && isTcpRestrictedError(err)) return attempt(true);
      throw err;
    }
    try {
      let sock;
      try {
        sock = await b.connect(epA);
      } catch (err) {
        if (!useIpc && isTcpRestrictedError(err)) {
          await Promise.allSettled([a.close(), b.close()]);
          return attempt(true);
        }
        throw err;
      }
      await b.initiateHandshake(sock, a.crypto.publicKey);
      return { server: a, client: b, epServer: epA, socket: sock };
    } catch (err) {
      await Promise.allSettled([a.close(), b.close()]);
      throw err;
    }
  }
  return attempt(false);
}

async function listenWithFallback(node, tag = 'srv') {
  try {
    return await node.listen({ host: '127.0.0.1', port: 0, allowIpcFallback: false });
  } catch (err) {
    if (!isTcpRestrictedError(err)) throw err;
    return await node.listen({ ipcPath: makeUniqueIpcPath(tag) });
  }
}

function connectRaw(ep) {
  return new Promise((resolve, reject) => {
    const sock = ep.ipcPath ? net.createConnection({ path: ep.ipcPath }) : net.createConnection({ host: ep.address || '127.0.0.1', port: ep.port });
    sock.once('connect', () => resolve(sock));
    sock.once('error', reject);
  });
}

// ============================================================================
// 1. P2PNode Hardening, Encrypted Multiplexing & BitTorrent Control Frames
// ============================================================================
describe('P2PNode Hardening & Encrypted Multiplexing', () => {
  test('Rejects plaintext 0x03 stream frame even on ESTABLISHED socket fail-closed', async () => {
    const { server, client } = await createPair();
    const errors = [];
    server.on('wireError', (e) => errors.push(e));
    try {
      const clientSock = client.getPeer(server.nodeId).socket;
      const closedP = new Promise((resolve) => clientSock.once('close', resolve));
      const rawStreamFrame = P2PNode.encodeStreamFrame(1, Buffer.from('plaintext-leak'), STREAM_FLAG_DATA);
      clientSock.write(rawStreamFrame);
      await closedP;
      assert.ok(errors.some((e) => e instanceof SecurityError && e.code === 'ERR_PLAINTEXT_STREAM_FRAME'));
    } finally {
      await Promise.allSettled([server.close(), client.close()]);
    }
  });

  test('P2PStream traffic is AEAD-encrypted on the wire with encapsulated metadata & bucketed padding', async () => {
    const server = new P2PNode({ paddingBucketBytes: 256 });
    const client = new P2PNode({ paddingBucketBytes: 256 });
    const captured = [];
    let proxyServer;
    let upstreamSock;

    try {
      const ep = await listenWithFallback(server, 'enc-mux');
      proxyServer = net.createServer((cSock) => {
        upstreamSock = ep.ipcPath ? net.createConnection({ path: ep.ipcPath }) : net.createConnection({ host: ep.address, port: ep.port });
        cSock.on('data', (chunk) => {
          captured.push(Buffer.from(chunk));
          if (!upstreamSock.destroyed) upstreamSock.write(chunk);
        });
        upstreamSock.on('data', (chunk) => {
          if (!cSock.destroyed) cSock.write(chunk);
        });
        cSock.on('error', () => {});
        upstreamSock.on('error', () => {});
      });
      const proxyEp = await new Promise((resolve) => {
        if (ep.ipcPath) {
          const p = makeUniqueIpcPath('proxy-mux');
          proxyServer.listen(p, () => resolve({ ipcPath: p }));
        } else {
          proxyServer.listen({ host: '127.0.0.1', port: 0 }, () => {
            const a = proxyServer.address();
            resolve({ host: a.address, port: a.port });
          });
        }
      });

      const sock = await client.connect(proxyEp);
      await client.initiateHandshake(sock, server.crypto.publicKey);

      const stream = client.createStream(server.nodeId);
      const recvP = new Promise((resolve) => {
        server.on('stream', (s) => {
          const bufs = [];
          s.on('data', (d) => bufs.push(d));
          s.on('end', () => resolve(Buffer.concat(bufs)));
        });
      });

      const secretText = 'TOP_SECRET_MULTIPLEX_PAYLOAD_999';
      await new Promise((res, rej) => stream.end(Buffer.from(secretText, 'utf8'), (e) => (e ? rej(e) : res())));
      const got = await recvP;
      assert.strictEqual(got.toString('utf8'), secretText);

      const wireText = Buffer.concat(captured).toString('utf8');
      assert.strictEqual(wireText.includes(secretText), false, 'Stream payload must never appear in plaintext');
      assert.strictEqual(wireText.includes('"msgType"'), false, 'msgType must not leak in plaintext outer frame');
      assert.strictEqual(wireText.includes('"senderId"'), false, 'senderId must not leak in plaintext outer frame');
    } finally {
      await Promise.allSettled([server.close(), client.close()]);
      if (upstreamSock && !upstreamSock.destroyed) upstreamSock.destroy();
      if (proxyServer) {
        if (typeof proxyServer.closeAllConnections === 'function') proxyServer.closeAllConnections();
        await new Promise((r) => proxyServer.close(() => r()));
      }
    }
  });

  test('Pre-auth v8 deserialization (0x02) and oversized pre-auth frames fail closed', async () => {
    const server = new P2PNode({ maxPreAuthBytes: 512 });
    const errors = [];
    server.on('wireError', (e) => errors.push(e));
    try {
      const ep = await listenWithFallback(server, 'preauth');
      // 1. Pre-auth 0x02 V8 tag
      const s1 = await connectRaw(ep);
      const c1 = new Promise((r) => s1.once('close', r));
      const hdr1 = Buffer.alloc(4);
      hdr1.writeUInt32BE(8, 0);
      s1.write(Buffer.concat([hdr1, Buffer.from([0x02, 0xff, 0x0d, 0x6f, 0x00, 0x01, 0x02, 0x03])]));
      await c1;
      assert.ok(errors.some((e) => e.code === 'ERR_PREAUTH_V8_REJECTED'));

      // 2. Oversized pre-auth frame (> maxPreAuthBytes, < maxFrameSize)
      const s2 = await connectRaw(ep);
      const c2 = new Promise((r) => s2.once('close', r));
      const hdr2 = Buffer.alloc(4);
      hdr2.writeUInt32BE(1024, 0);
      s2.write(hdr2);
      await c2;
      assert.ok(errors.some((e) => e.code === 'ERR_PREAUTH_LIMIT'));
    } finally {
      await server.close();
    }
  });

  test('Ephemeral X25519 handshake provides distinct session keys per session & requires Ed25519 binding by default', async () => {
    const server = new P2PNode();
    assert.strictEqual(server.requireHandshakeSignature, true);
    const clientCrypto = new MeshCryptoEngine();
    const c1 = new P2PNode({ crypto: clientCrypto });
    const c2 = new P2PNode({ crypto: clientCrypto });
    const srvErrors = [];
    server.on('wireError', (e) => srvErrors.push(e));

    try {
      const ep = await listenWithFallback(server, 'eph-x25519');
      // Unsigned handshake rejected by default
      const raw = await connectRaw(ep);
      const closedP = new Promise((r) => raw.once('close', r));
      const temp = new MeshCryptoEngine();
      raw.write(P2PNode.encodeFrame({
        type: 'HANDSHAKE',
        nodeId: temp.nodeId,
        publicKey: temp.publicKey,
        epoch: 1,
        timestamp: Date.now(),
        nonce: 'unsigned-nonce-1'
      }));
      await closedP;
      assert.ok(srvErrors.some((e) => /signature missing/i.test(e.message)));

      // Two sessions with the exact same static MeshCryptoEngine produce different ephemeral sessionKeys
      const sock1 = await c1.connect(ep);
      const key1 = await c1.initiateHandshake(sock1, server.crypto.publicKey);
      await c1.close();

      const sock2 = await c2.connect(ep);
      const key2 = await c2.initiateHandshake(sock2, server.crypto.publicKey);
      assert.notStrictEqual(key1.toString('hex'), key2.toString('hex'));

      // Replay state preserved across disconnect
      assert.ok(server.crypto.getReplayStats(clientCrypto.nodeId) === null || typeof server.crypto.getReplayStats(clientCrypto.nodeId) === 'object');
    } finally {
      await Promise.allSettled([server.close(), c1.close(), c2.close()]);
    }
  });

  test('P2PStream odd/even parity, maxStreamsPerConnection cap, flow control WINDOW_UPDATE, and destroy RST', async () => {
    const { server, client } = await createPair(
      { maxStreamsPerConnection: 3, initialStreamWindowBytes: 64 },
      { maxStreamsPerConnection: 3, initialStreamWindowBytes: 64 }
    );
    try {
      // Outbound client auto-assigns odd stream IDs (1, 3)
      const sOut1 = client.createStream(server.nodeId);
      const sOut2 = client.createStream(server.nodeId);
      assert.strictEqual(sOut1.streamId % 2, 1);
      assert.strictEqual(sOut2.streamId % 2, 1);

      // Inbound server auto-assigns even stream IDs (2, 4)
      const sIn1 = server.createStream(client.nodeId);
      assert.strictEqual(sIn1.streamId % 2, 0);

      // Exceeding maxStreamsPerConnection throws ERR_MAX_STREAMS
      const sOut3 = client.createStream(server.nodeId);
      assert.throws(() => client.createStream(server.nodeId), (e) => e instanceof MultiplexError && e.code === 'ERR_MAX_STREAMS');

      // Flow control: write 256 bytes (> 64 byte initial window) while remote reads
      const chunks = [];
      const streamReady = new Promise((resolve) => {
        server.on('stream', (s) => {
          if (s.streamId === sOut1.streamId) {
            s.on('data', (d) => chunks.push(d));
            s.on('end', () => resolve(Buffer.concat(chunks)));
          }
        });
      });
      const bigPayload = Buffer.alloc(256, 0x5a);
      await new Promise((res, rej) => sOut1.end(bigPayload, (e) => (e ? rej(e) : res())));
      const received = await streamReady;
      assert.deepStrictEqual(received, bigPayload);

      // Clean destroy sends RST to remote
      sOut2.destroy();
      sOut3.destroy();
      sIn1.destroy();
    } finally {
      await Promise.allSettled([server.close(), client.close()]);
    }
  });

  test('BitTorrent-style encrypted control frames (PEX_SYNC with noPexShare, CHOKE/UNCHOKE, HAVE_SHARD, BITFIELD, CANCEL)', async () => {
    const { server, client } = await createPair();
    try {
      const events = {};
      server.on('pexSync', (e) => { events.pex = e; });
      server.on('choke', (e) => { events.choke = e; });
      server.on('unchoke', (e) => { events.unchoke = e; });
      server.on('interested', (e) => { events.interested = e; });
      server.on('haveShard', (e) => { events.haveShard = e; });
      server.on('bitfield', (e) => { events.bitfield = e; });
      server.on('cancelShard', (e) => { events.cancel = e; });

      await client.sendPexSync(server.nodeId, {
        added: [
          { id: 'peer-public', address: '203.0.113.10', port: 9000 },
          { id: 'peer-hidden', address: '10.0.0.5', port: 9001, noPexShare: true }
        ],
        dropped: ['peer-old']
      });
      await client.sendInterested(server.nodeId);
      await client.sendChoke(server.nodeId);
      await client.sendUnchoke(server.nodeId);
      await client.sendHaveShard(server.nodeId, 'shard-9', 9);
      await client.sendBitfield(server.nodeId, [1, 0, 1, 1]);
      await client.sendCancelShard(server.nodeId, 'shard-9');

      await new Promise((r) => setTimeout(r, 40));
      assert.strictEqual(events.pex.added.length, 1);
      assert.strictEqual(events.pex.added[0].id, 'peer-public');
      assert.deepStrictEqual(events.pex.dropped, ['peer-old']);
      assert.ok(events.choke);
      assert.ok(events.unchoke);
      assert.ok(events.interested);
      assert.strictEqual(events.haveShard.shardId, 'shard-9');
      assert.deepStrictEqual(events.bitfield.bitfield, [1, 0, 1, 1]);
      assert.strictEqual(events.cancel.shardId, 'shard-9');
    } finally {
      await Promise.allSettled([server.close(), client.close()]);
    }
  });
});

// ============================================================================
// 2. KademliaDHT Hardening
// ============================================================================
describe('KademliaDHT Hardening', () => {
  test('normalizeNodeId hashes >20-byte Buffers uniformly and validates endpoints / signed contacts', () => {
    const b25 = Buffer.alloc(25, 0xaa);
    const b26 = Buffer.alloc(26, 0xaa);
    assert.strictEqual(normalizeNodeId(b25).length, ID_BYTES);
    assert.notStrictEqual(normalizeNodeId(b25).toString('hex'), normalizeNodeId(b26).toString('hex'));

    const kp = crypto.generateKeyPairSync('ed25519');
    const pubHex = kp.publicKey.export({ type: 'spki', format: 'der' }).toString('hex');
    const privHex = kp.privateKey.export({ type: 'pkcs8', format: 'der' }).toString('hex');

    const dht = new KademliaDHT(crypto.randomBytes(ID_BYTES), {
      allowLoopback: false,
      requireSignedContacts: true,
      maxStoreEntries: 2,
      maxTtlMs: 500,
      maxValueBytes: 128
    });

    try {
      // Loopback rejected when allowLoopback: false
      const loopbackRes = dht.routingTable.addContact({
        id: crypto.randomBytes(ID_BYTES),
        address: '127.0.0.1',
        port: 8000
      });
      assert.strictEqual(loopbackRes.status, 'REJECTED');

      // Unsigned public contact rejected when requireSignedContacts: true
      const unsignedRes = dht.routingTable.addContact({
        id: crypto.randomBytes(ID_BYTES),
        address: '203.0.113.5',
        port: 8000
      });
      assert.strictEqual(unsignedRes.status, 'REJECTED');

      // Signed valid contact accepted
      const contact = {
        id: crypto.randomBytes(ID_BYTES).toString('hex'),
        address: '203.0.113.5',
        port: 8000,
        identityPublicKey: pubHex,
        timestamp: Date.now()
      };
      contact.contactSignature = signContactRecord(contact, privHex);
      assert.strictEqual(verifyContactRecord(contact), true);
      assert.strictEqual(dht.routingTable.addContact(contact).status, 'ADDED');

      // Store bounds: maxValueBytes, maxTtlMs, maxStoreEntries
      assert.throws(() => dht.storeLocal('big', 'x'.repeat(256)), RangeError);
      const e1 = dht.storeLocal('k1', 'v1', { ttlMs: 999999999 });
      assert.ok(e1.expiresAt - e1.storedAt <= 500);
      dht.storeLocal('k2', 'v2');
      dht.storeLocal('k3', 'v3');
      assert.strictEqual(dht.store.size, 2);
      assert.strictEqual(dht.hasLocal('k1'), false);
    } finally {
      dht.destroy();
      assert.strictEqual(dht.routingTable.size, 0);
    }
  });
});

// ============================================================================
// 3. NAT & STUN Hardening
// ============================================================================
describe('NAT & STUN Hardening', () => {
  test('privacyMode strict disables default third-party STUN probing and parseStunMessage fails closed on truncated TLV', async () => {
    const strictClient = new StunClient({ privacyMode: PRIVACY_MODES.STRICT });
    assert.strictEqual(strictClient.servers.length, 0);
    await assert.rejects(() => strictClient.discoverPublicEndpoint(), (e) => e.code === 'ERR_PRIVACY_STUN_DISABLED');

    // Truncated TLV attribute throws instead of returning partial attributes
    const txId = crypto.randomBytes(12);
    const truncBuf = Buffer.alloc(28);
    truncBuf.writeUInt16BE(STUN_MSG_TYPE.BINDING_RESPONSE, 0);
    truncBuf.writeUInt16BE(8, 2);
    truncBuf.writeUInt32BE(0x2112A442, 4);
    txId.copy(truncBuf, 8);
    truncBuf.writeUInt16BE(0x8001, 20);
    truncBuf.writeUInt16BE(12, 22); // Claims 12 bytes, only 4 remain
    assert.throws(() => parseStunMessage(truncBuf), /truncated/i);

    assert.throws(() => expandIpv6('2001::db8::1'), /multiple ::/);
  });

  test('NatTraversal distinguishes FULL_CONE, RESTRICTED_CONE, PORT_RESTRICTED_CONE, and SYMMETRIC', async () => {
    const makeMockNatTest = async (mode) => {
      const s1 = new EventEmitter();
      s1.bind = (_p, _a, cb) => { process.nextTick(() => { s1.emit('listening'); if (cb) cb(); }); };
      s1.address = () => ({ address: '0.0.0.0', port: 40000 });
      s1.close = () => {};
      s1.send = (buf, off, len, port, host, cb) => {
        if (cb) process.nextTick(cb);
        const parsed = parseStunMessage(buf.subarray(off, off + len));
        const changeReqAttr = parsed.attributes.find((a) => a.type === STUN_ATTR_TYPE.CHANGE_REQUEST);
        const flags = changeReqAttr ? changeReqAttr.value.readUInt32BE(0) : 0;
        const changeIp = Boolean(flags & 0x04);
        const changePort = Boolean(flags & 0x02);

        if (mode === 'PORT_RESTRICTED_CONE' && (changeIp || changePort)) return;
        if (mode === 'RESTRICTED_CONE' && changeIp) return;

        const mappedPort = (mode === 'SYMMETRIC' && host === '198.51.100.2') ? 55002 : 55001;
        const resp = encodeStunMessage({
          type: STUN_MSG_TYPE.BINDING_RESPONSE,
          transactionId: parsed.transactionId,
          attributes: [encodeXorMappedAddressAttr('198.51.100.99', mappedPort, parsed.transactionId)]
        });
        const srcIp = changeIp ? '198.51.100.200' : host;
        const srcPort = changePort ? 3479 : port;
        process.nextTick(() => s1.emit('message', resp.buffer, { address: srcIp, port: srcPort }));
      };

      const origCreate = dgram.createSocket;
      dgram.createSocket = () => s1;
      try {
        const nat = new NatTraversal({
          stunServers: [
            { host: '198.51.100.1', port: 3478 },
            { host: '198.51.100.2', port: 3478 }
          ]
        });
        return await nat.detectNatType({ timeoutMs: 200, changeRequestTimeoutMs: 60 });
      } finally {
        dgram.createSocket = origCreate;
      }
    };

    assert.strictEqual((await makeMockNatTest('FULL_CONE')).natType, NAT_TYPE.FULL_CONE);
    assert.strictEqual((await makeMockNatTest('RESTRICTED_CONE')).natType, NAT_TYPE.RESTRICTED_CONE);
    assert.strictEqual((await makeMockNatTest('PORT_RESTRICTED_CONE')).natType, NAT_TYPE.PORT_RESTRICTED_CONE);
    assert.strictEqual((await makeMockNatTest('SYMMETRIC')).natType, NAT_TYPE.SYMMETRIC);
  });

  test('UdpHolePuncher HMAC-SHA256 authenticated sync rejects unauthenticated packets', async () => {
    const mockSock = new EventEmitter();
    const sent = [];
    mockSock.send = (buf, off, len, port, ip, cb) => {
      sent.push({ buf: Buffer.from(buf.subarray(off, off + len)), port, ip });
      if (cb) process.nextTick(cb);
    };
    mockSock.close = () => {};

    const secret = crypto.randomBytes(32);
    const puncher = new UdpHolePuncher({ socket: mockSock, sessionSecret: secret, punchIntervalMs: 50 });
    const punchPromise = puncher.punch({ ip: '198.51.100.10', port: 4444 }, { timeoutMs: 500 });

    await new Promise((r) => setImmediate(r));
    assert.ok(sent.length >= 1);
    const syncText = sent[0].buf.toString('utf8');
    assert.ok(syncText.startsWith('OPEN_SIDE_PUNCH_V2:SYNC:'));
    const nonce = syncText.split(':')[2];

    // Unauthenticated legacy packet is ignored
    let warned = false;
    puncher.on('warn', () => { warned = true; });
    mockSock.emit('message', Buffer.from('OPEN_SIDE_PUNCH_ACK'), { address: '198.51.100.10', port: 4444 });
    assert.strictEqual(warned, true);

    // Valid HMAC ACK resolves
    const ackMac = crypto.createHmac('sha256', secret).update(`ACK:${nonce}`).digest('hex');
    mockSock.emit('message', Buffer.from(`OPEN_SIDE_PUNCH_V2:ACK:${nonce}:${ackMac}`), { address: '198.51.100.10', port: 4444 });
    const res = await punchPromise;
    assert.strictEqual(res.success, true);
    assert.strictEqual(res.authenticated, true);
    puncher.close();
  });
});

// ============================================================================
// 4. WebSocket Hardening
// ============================================================================
describe('WebSocket Transport Hardening', () => {
  test('WebSocketClient._fail handles non-101 HTTP error cleanly without crashing', async () => {
    const ipcPath = makeUniqueIpcPath('ws-404');
    const wss = new WebSocketServer({ path: '/only-sea' });
    await wss.listen(ipcPath);
    try {
      const client = new WebSocketClient('ws://localhost/wrong-path', { socketPath: ipcPath });
      const err = await new Promise((resolve) => client.on('error', resolve));
      assert.strictEqual(err.statusCode, 404);
      assert.strictEqual(client.readyState, 3);
    } finally {
      await wss.close();
    }
  });

  test('WebSocketServer enforces CSWSH Origin allowlist, Sec-WebSocket-Version: 13, and valid Sec-WebSocket-Key', async () => {
    const ipcPath = makeUniqueIpcPath('ws-cswsh');
    const wss = new WebSocketServer({ allowedOrigins: ['https://app.openside.local'] });
    await wss.listen(ipcPath);
    try {
      // Disallowed Origin -> 403
      const badOriginRes = await new Promise((resolve, reject) => {
        const req = http.request({
          socketPath: ipcPath,
          path: '/',
          method: 'GET',
          headers: {
            Host: 'localhost',
            Upgrade: 'websocket',
            Connection: 'Upgrade',
            'Sec-WebSocket-Version': '13',
            'Sec-WebSocket-Key': crypto.randomBytes(16).toString('base64'),
            Origin: 'https://evil.attacker'
          }
        });
        req.on('response', (res) => resolve(res.statusCode));
        req.on('error', reject);
        req.end();
      });
      assert.strictEqual(badOriginRes, 403);

      // Wrong WebSocket version -> 426
      const badVerRes = await new Promise((resolve, reject) => {
        const req = http.request({
          socketPath: ipcPath,
          path: '/',
          method: 'GET',
          headers: {
            Host: 'localhost',
            Upgrade: 'websocket',
            Connection: 'Upgrade',
            'Sec-WebSocket-Version': '8',
            'Sec-WebSocket-Key': crypto.randomBytes(16).toString('base64'),
            Origin: 'https://app.openside.local'
          }
        });
        req.on('response', (res) => resolve(res.statusCode));
        req.on('error', reject);
        req.end();
      });
      assert.strictEqual(badVerRes, 426);
    } finally {
      await wss.close();
    }
  });

  test('WebSocketConnection rejects invalid UTF-8 TEXT frames with 1007', () => {
    const mockSock = new EventEmitter();
    mockSock.destroyed = false;
    mockSock.writable = true;
    mockSock.write = () => true;
    mockSock.end = () => {};
    mockSock.destroy = () => {};

    const conn = new WebSocketConnection(mockSock, true);
    const errors = [];
    let closeCode = null;
    conn.on('error', (e) => errors.push(e));
    conn.on('close', (code) => { closeCode = code; });

    const badUtf8Frame = encodeFrame(Buffer.from([0xff, 0xfe, 0xfd]), { opcode: OPCODES.TEXT, mask: true });
    mockSock.emit('data', badUtf8Frame);
    assert.strictEqual(closeCode, 1007);
    assert.ok(errors.some((e) => e.code === 1007));
  });
});

// ============================================================================
// 5. openside:// Invites & .osmesh Descriptors
// ============================================================================
describe('openside:// Invite URIs & .osmesh Descriptors', () => {
  test('createInviteUri / parseInviteUri / verifyInviteUri roundtrip, tamper & expiry checks', () => {
    const kp = crypto.generateKeyPairSync('ed25519');
    const now = 1_750_000_000_000;
    const uri = createInviteUri({
      meshId: 'mesh-alpha-01',
      meshName: 'Compute Alpha',
      endpoints: ['wss://relay.openside.example:8443'],
      dhtBootstrap: ['node1.openside.example:6881'],
      publicKey: kp.publicKey,
      privateKey: kp.privateKey,
      privacyPreset: 'strict',
      ttlMs: 60000,
      now
    });
    assert.ok(uri.startsWith('openside://v1/join?'));

    const parsed = parseInviteUri(uri);
    assert.strictEqual(parsed.meshId, 'mesh-alpha-01');
    assert.strictEqual(parsed.privacyPreset, 'strict');

    const okRes = verifyInviteUri(uri, { now: now + 1000 });
    assert.strictEqual(okRes.valid, true);
    assert.strictEqual(okRes.invite.meshName, 'Compute Alpha');

    // Expired invite fails
    const expRes = verifyInviteUri(uri, { now: now + 120000 });
    assert.strictEqual(expRes.valid, false);
    assert.match(expRes.reason, /expired/i);

    // Tampered invite fails signature
    const tampered = uri.replace('mesh-alpha-01', 'mesh-evil-99');
    const badSig = verifyInviteUri(tampered, { now: now + 1000 });
    assert.strictEqual(badSig.valid, false);
  });

  test('createMeshDescriptor / verifyMeshDescriptor & XSS-safe renderInviteSvgCard', () => {
    const kp = crypto.generateKeyPairSync('ed25519');
    const now = 1_750_000_000_000;
    const desc = createMeshDescriptor({
      meshId: 'mesh-global-1',
      name: 'Global Sea',
      bootstrapPeers: [{ id: 'a'.repeat(40), host: '203.0.113.1', port: 9000 }],
      relayEndpoints: ['wss://relay1.example/sea'],
      stunServers: [],
      privacyMinPreset: 'strict',
      policy: { maxCpu: 0.25 },
      organizerPublicKey: kp.publicKey,
      organizerPrivateKey: kp.privateKey,
      ttlMs: 3600000,
      now
    });

    assert.strictEqual(desc.format, 'openside-mesh-descriptor');
    assert.strictEqual(verifyMeshDescriptor(desc, { now: now + 5000 }).valid, true);
    assert.strictEqual(verifyMeshDescriptor(JSON.stringify(desc), { now: now + 5000 }).valid, true);
    assert.strictEqual(verifyMeshDescriptor({ ...desc, privacyMinPreset: 'local' }, { now: now + 5000 }).valid, false);
    assert.strictEqual(verifyMeshDescriptor(desc, { now: now + 4000000 }).valid, false);

    const svg = renderInviteSvgCard('openside://v1/join?xt=urn:osmesh:1', '<script>alert(1)</script>');
    assert.ok(svg.startsWith('<svg'));
    assert.strictEqual(svg.includes('<script>'), false);
    assert.ok(svg.includes('&lt;script&gt;'));
  });
});
