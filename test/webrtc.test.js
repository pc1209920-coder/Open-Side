'use strict';

const assert = require('node:assert/strict');
const { once } = require('node:events');
const { test } = require('node:test');
const { Worker } = require('node:worker_threads');
const { WebRtcDataChannelStream, createIceLiteDescription, listenWebRtcBridge,
  WebSocketClient } = require('../src/index');
const { P2PNode } = require('../src/node');

const createMessageEvent = (data) => (
  typeof MessageEvent === 'function'
    ? new MessageEvent('message', { data })
    : Object.assign(new Event('message'), { data })
);

class Channel extends EventTarget {
  ordered = true;
  maxRetransmits = null;
  maxPacketLifeTime = null;
  readyState = 'open';
  bufferedAmount = 0;
  frames = [];
  send(data) {
    this.frames.push(Buffer.from(data));
    this.bufferedAmount += data.length;
  }
  close() {
    this.readyState = 'closed';
    this.dispatchEvent(new Event('close'));
  }
}

test('ICE-lite signal describes only the application and rejects injected SDP fields', () => {
  const options = { privacyMode: 'balanced', address: '192.0.2.1', port: 3478,
    fingerprint: '01:'.repeat(31) + '01' };
  const signal = createIceLiteDescription(options);
  assert.equal(signal.type, 'answer');
  assert.match(signal.sdp, /a=ice-lite\r\n/);
  assert.match(signal.sdp, /m=application 3478 UDP\/DTLS\/SCTP webrtc-datachannel\r\n/);
  assert.ok(signal.sdp.includes('a=ice-pwd:' + signal.icePwd));
  assert.throws(() => createIceLiteDescription({ ...options, privacyMode: 'local' }), /Privacy Shield/);
  assert.throws(() => createIceLiteDescription({ ...options, mid: '0\r\nm=audio' }), /Invalid ICE/);
  assert.throws(() => createIceLiteDescription({ ...options, type: 'answer', setup: 'actpass' }), /Invalid ICE/);
});

test('DataChannel adapter chunks, applies backpressure and rejects text', async () => {
  const channel = new Channel();
  const stream = new WebRtcDataChannelStream(channel, { privacyMode: 'balanced', maxMessageSize: 4, maxBufferedBytes: 8 });
  let completed = false;
  const written = new Promise((resolve, reject) => {
    stream.write(Buffer.from('abcdefghij'), (err) => {
      completed = true;
      if (err) reject(err);
      else resolve();
    });
  });
  assert.deepEqual(channel.frames.map(String), ['abcd', 'efgh']);
  assert.equal(completed, false);
  channel.bufferedAmount = 0;
  channel.dispatchEvent(new Event('bufferedamountlow'));
  await written;
  assert.deepEqual(channel.frames.map(String), ['abcd', 'efgh', 'ij']);
  const error = once(stream, 'error');
  channel.dispatchEvent(createMessageEvent('text'));
  assert.match((await error)[0].message, /only binary/);

  assert.throws(() => new WebRtcDataChannelStream(new Channel(), { privacyMode: 'local' }), /Privacy Shield/);
  const unordered = new Channel();
  unordered.ordered = false;
  assert.throws(() => new WebRtcDataChannelStream(unordered, { privacyMode: 'balanced' }), /reliable, ordered/);
});

test('loopback gateway pins Host and Origin, and proxies a strict browser WASM worker into encrypted mesh jobs',
  { timeout: 15000 }, async () => {
    const { createWebRtcPeer, serveBrowserWasm } = await import('open-side-protocol/browser');
    assert.throws(() => createWebRtcPeer({ privacyMode: 'strict', iceServers: [{ urls: 'stun:example.invalid' }] }), /TURN/);
    const originalWorker = global.Worker;
    // Emulate the browser's DedicatedWorker API with a real worker thread so the
    // shipped browser worker code runs even on CI hosts without a browser.
    global.Worker = class extends Worker {
      constructor(url) {
        super(`
          const { parentPort, workerData } = require('node:worker_threads');
          global.DedicatedWorkerGlobalScope = class {
            postMessage(data) { parentPort.postMessage(data); }
          };
          global.self = new DedicatedWorkerGlobalScope();
          import(workerData).then(() => parentPort.on('message', (data) => self.onmessage({ data })));
        `, { eval: true, workerData: url.href });
        this.on('message', (data) => this.onmessage?.({ data }));
        this.on('error', (error) => this.onerror?.(error));
      }
    };
    const origin = 'http://127.0.0.1:61999';
    const privacyMode = 'strict';
    const [streamBridge, wasmBridge] = await Promise.all([
      listenWebRtcBridge({ origin, privacyMode }),
      listenWebRtcBridge({ origin, privacyMode, kind: 'wasm' })
    ]);
    const client = (url, headers) => {
      const ws = new WebSocketClient(url, { headers, handshakeTimeout: 3000 });
      ws.on('error', () => {});
      return ws;
    };
    const requester = new P2PNode({ privacyMode });
    let browserTransport;
    let browserWasm;
    let worker;
    let stopWasm;
    let browserExecutions = 0;
    try {
      await assert.rejects(once(client(streamBridge.url, { Origin: 'https://example.invalid' }), 'open'), /403/);
      await assert.rejects(once(client(streamBridge.url, { Origin: origin, Host: 'other.invalid' }), 'open'), /403/);
      await assert.rejects(once(client(streamBridge.url, {}), 'open'), /403/);
      browserTransport = client(streamBridge.url, { Origin: origin });
      browserWasm = client(wasmBridge.url, { Origin: origin });
      await Promise.all([once(browserTransport, 'open'), once(browserWasm, 'open')]);
      const bridgeWorker = await wasmBridge.connected;
      const browserWorkerChannel = new Channel();
      browserWorkerChannel.label = 'openside-wasm-v1';
      browserWorkerChannel.send = (data) => browserWasm.send(data);
      stopWasm = serveBrowserWasm(browserWorkerChannel);
      browserWasm.on('message', (data) => {
        const request = JSON.parse(data);
        browserExecutions++;
        assert.deepEqual(Object.keys(request).sort(), ['args', 'id', 'kernel']);
        browserWorkerChannel.dispatchEvent(createMessageEvent(data));
      });
      worker = new P2PNode({ privacyMode, browserWasmWorker: bridgeWorker,
        router: { canAcceptShard: () => ({ accepted: true }) } });
      const stream = await streamBridge.connected;
      worker.attachTransportStream(stream);
      // Emulate the gateway tab forwarding binary RTCDataChannel messages to a WebSocket.
      const gatewayChannel = new Channel();
      gatewayChannel.send = (bytes) => browserTransport.send(Buffer.from(bytes));
      gatewayChannel.close = () => browserTransport.close();
      browserTransport.on('message', (data) => gatewayChannel.dispatchEvent(createMessageEvent(data)));
      const outbound = await requester.connect({
        stream: new WebRtcDataChannelStream(gatewayChannel, { privacyMode })
      });
      await requester.initiateHandshake(outbound, worker.crypto.publicKey);
      const result = await requester.dispatchRemoteShard(worker.nodeId, { shardId: 'raw', wasmKernel: 'add', args: [7, 8] });
      assert.equal(result.output, 15);
      assert.equal(browserExecutions, 1);
      await assert.rejects(requester.dispatchRemoteShard(worker.nodeId, { shardId: 'js', taskCode: 'return 9;' }), /WASM kernel/);
      await assert.rejects(requester.dispatchRemoteShard(worker.nodeId, { shardId: 'unknown', wasmKernel: 'unknown', args: [] }), /WASM job/);
      assert.equal(browserExecutions, 1);
    } finally {
      stopWasm?.();
      global.Worker = originalWorker;
      browserTransport?.close();
      browserWasm?.close();
      await Promise.all([requester.close(), worker?.close(), streamBridge.close(), wasmBridge.close()]);
    }
  });
