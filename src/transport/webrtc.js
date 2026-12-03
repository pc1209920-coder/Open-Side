'use strict';

const { randomBytes } = require('node:crypto');
const { isIP } = require('node:net');
const { Duplex } = require('node:stream');
const { performance } = require('node:perf_hooks');
const { WebSocketServer } = require('./websocket');

function checkPrivacy(privacyMode) {
  if (privacyMode !== 'balanced' && privacyMode !== 'strict') {
    throw new Error('WebRTC requires an explicitly selected balanced or strict Privacy Shield preset');
  }
}

function integer(value, min, max, name) {
  if (!Number.isInteger(value) || value < min || value > max) throw new RangeError(`Invalid ${name}`);
  return value;
}

// Describe a caller-owned ICE-lite endpoint. The endpoint must use these exact
// credentials and own the certificate, UDP socket and DTLS/SCTP association.
function createIceLiteDescription(options) {
  const {
    privacyMode, address, port, fingerprint, mid = '0', type = 'answer',
    setup = type === 'offer' ? 'actpass' : 'passive',
    iceUfrag = randomBytes(9).toString('base64'),
    icePwd = randomBytes(24).toString('base64'),
    maxMessageSize = 16384
  } = options;
  checkPrivacy(privacyMode);
  const family = isIP(address);
  if (!family || address.includes('%') || ['0.0.0.0', '::'].includes(address)) throw new TypeError('Expected a concrete ICE candidate IP address');
  integer(port, 1, 65535, 'ICE candidate port');
  integer(maxMessageSize, 1024, 65536, 'DataChannel message size');
  if (!/^([a-f\d]{2}:){31}[a-f\d]{2}$/i.test(fingerprint) ||
      !/^[a-zA-Z0-9+/]{4,256}$/.test(iceUfrag) ||
      !/^[a-zA-Z0-9+/]{22,256}$/.test(icePwd) || !/^[\w-]{1,64}$/.test(mid) ||
      !(type === 'offer' ? setup === 'actpass' : type === 'answer' && ['active', 'passive'].includes(setup))) {
    throw new TypeError('Invalid ICE/DTLS signaling parameters');
  }
  const ip = `IN IP${family}`;
  const sdp = [
    'v=0', `o=- ${randomBytes(7).readUIntBE(0, 6)} 1 ${ip} ${family === 4 ? '0.0.0.0' : '::'}`,
    's=-', 't=0 0', `a=group:BUNDLE ${mid}`, 'a=ice-lite',
    `m=application ${port} UDP/DTLS/SCTP webrtc-datachannel`, `c=${ip} ${address}`,
    `a=mid:${mid}`, `a=ice-ufrag:${iceUfrag}`, `a=ice-pwd:${icePwd}`,
    `a=fingerprint:sha-256 ${fingerprint.toUpperCase()}`, `a=setup:${setup}`,
    'a=sctp-port:5000', `a=max-message-size:${maxMessageSize}`,
    `a=candidate:1 1 UDP 2130706431 ${address} ${port} typ host`, 'a=end-of-candidates', ''
  ].join('\r\n');
  return { type, sdp, iceUfrag, icePwd };
}

class WebRtcDataChannelStream extends Duplex {
  constructor(channel, options = {}) {
    super();
    checkPrivacy(options.privacyMode);
    Object.defineProperty(this, 'privacyMode', { value: options.privacyMode, enumerable: true });
    if (!channel || typeof channel.send !== 'function' || typeof channel.close !== 'function' ||
        typeof channel.addEventListener !== 'function' || channel.ordered !== true ||
        channel.maxRetransmits != null || channel.maxPacketLifeTime != null ||
        !['connecting', 'open'].includes(channel.readyState)) {
      throw new TypeError('Expected a live, reliable, ordered RTCDataChannel');
    }
    this._chunkSize = integer(options.maxMessageSize ?? 16384, 1, 65536, 'DataChannel message size');
    this._bufferLimit = integer(options.maxBufferedBytes ?? 1024 * 1024,
      this._chunkSize, 16 * 1024 * 1024, 'DataChannel buffer limit');
    this._channel = channel;
    channel.binaryType = 'arraybuffer';
    channel.bufferedAmountLowThreshold = this._bufferLimit - this._chunkSize;
    this._listeners = {
      open: () => this._flush(),
      bufferedamountlow: () => this._flush(),
      message: ({ data }) => {
        if (!(data instanceof ArrayBuffer) && !ArrayBuffer.isView(data)) {
          this.destroy(new TypeError('WebRTC transport accepts only binary messages'));
          return;
        }
        if (data.byteLength > this._chunkSize || this.readableLength + data.byteLength > this._bufferLimit) {
          this.destroy(new RangeError('WebRTC receive buffer limit exceeded'));
          return;
        }
        this.push(Buffer.from(data instanceof ArrayBuffer ? new Uint8Array(data) :
          new Uint8Array(data.buffer, data.byteOffset, data.byteLength)));
      },
      close: () => { this.push(null); this.destroy(); },
      error: () => this.destroy(new Error('WebRTC DataChannel error'))
    };
    for (const [event, handler] of Object.entries(this._listeners)) channel.addEventListener(event, handler);
  }

  _read() {}

  _write(chunk, encoding, callback) {
    this._pending = { chunk, offset: 0, callback };
    this._flush();
  }

  _flush() {
    const channel = this._channel;
    const pending = this._pending;
    if (this.destroyed || !pending || channel.readyState !== 'open') return;
    try {
      while (pending.offset < pending.chunk.length) {
        const end = Math.min(pending.offset + this._chunkSize, pending.chunk.length);
        if (channel.bufferedAmount > channel.bufferedAmountLowThreshold) return;
        channel.send(pending.chunk.subarray(pending.offset, end));
        pending.offset = end;
      }
      this._pending = null;
      pending.callback();
    } catch (err) {
      this.destroy(err);
    }
  }

  _final(callback) {
    // DataChannel close drains queued messages and closes both directions.
    this.push(null);
    callback();
    this.destroy();
  }

  _destroy(err, callback) {
    const channel = this._channel;
    for (const [event, handler] of Object.entries(this._listeners)) channel.removeEventListener(event, handler);
    const pending = this._pending;
    this._pending = null;
    if (pending) pending.callback(err || new Error('WebRTC DataChannel closed during write'));
    try {
      channel.close();
      callback(err);
    } catch (closeError) {
      callback(err || closeError);
    }
  }
}

// A dedicated channel accepts one job at a time and carries only a kernel name
// and numeric arguments. The browser has no access to mesh session keys.
class BrowserWasmWorker {
  constructor(channel, { privacyMode, kernels = ['add'], timeoutMs = 1000 } = {}) {
    checkPrivacy(privacyMode);
    Object.defineProperty(this, 'privacyMode', { value: privacyMode, enumerable: true });
    if (!channel || channel.label !== 'openside-wasm-v1' || channel.ordered !== true ||
        channel.maxRetransmits != null || channel.maxPacketLifeTime != null) {
      throw new TypeError('Expected a reliable openside-wasm-v1 DataChannel');
    }
    if (!Array.isArray(kernels) || kernels.length === 0 || kernels.length > 32 ||
        kernels.some((kernel) => typeof kernel !== 'string' || !/^[\w-]{1,64}$/.test(kernel))) {
      throw new TypeError('Invalid browser WASM kernel allowlist');
    }
    this._channel = channel;
    this._kernels = new Set(kernels);
    this._timeoutMs = integer(timeoutMs, 1, 30000, 'browser WASM timeout');
  }

  execute(kernel, args, { signal, timeoutMs = this._timeoutMs } = {}) {
    return new Promise((resolve, reject) => {
      const channel = this._channel;
      if (this._busy || channel.readyState !== 'open') throw new Error('Browser WASM worker is unavailable');
      if (!this._kernels.has(kernel) || !Array.isArray(args) || args.length > 32 ||
          [...args].some((arg) => !Number.isFinite(arg))) throw new TypeError('Invalid browser WASM job');
      signal?.throwIfAborted();
      const limit = Math.min(this._timeoutMs, integer(timeoutMs, 1, 30000, 'browser WASM timeout'));
      const id = randomBytes(16).toString('hex');
      const start = performance.now();
      this._busy = true;
      const finish = (err, output) => {
        clearTimeout(timer);
        signal?.removeEventListener('abort', abort);
        channel.removeEventListener('message', message);
        channel.removeEventListener('close', disconnect);
        channel.removeEventListener('error', disconnect);
        this._busy = false;
        if (err) reject(err);
        else resolve({ output, executionTimeMs: performance.now() - start });
      };
      const abort = () => {
        try { channel.send(JSON.stringify({ cancel: id })); } catch {}
        finish(new Error('Browser WASM job cancelled'));
      };
      const disconnect = () => finish(new Error('Browser WASM worker disconnected'));
      const message = ({ data }) => {
        if (typeof data !== 'string' || data.length > 256) return;
        let result;
        try { result = JSON.parse(data); } catch { return; }
        if (result?.id !== id) return;
        if (!Number.isFinite(result.output)) finish(new Error('Browser WASM execution failed'));
        else finish(null, result.output);
      };
      const timer = setTimeout(abort, limit);
      channel.addEventListener('message', message);
      channel.addEventListener('close', disconnect);
      channel.addEventListener('error', disconnect);
      signal?.addEventListener('abort', abort, { once: true });
      try { channel.send(JSON.stringify({ id, kernel, args })); } catch (err) { finish(err); }
    });
  }

  close() {
    this._channel.close();
  }
}

// One-shot, loopback-only handoff to a trusted browser running the WebRTC stack.
async function listenWebRtcBridge({ privacyMode, origin, kind = 'stream', timeoutMs = 60000 } = {}) {
  checkPrivacy(privacyMode);
  const page = new URL(origin);
  if (page.origin !== origin || !['http:', 'https:'].includes(page.protocol) ||
      !['127.0.0.1', '[::1]', 'localhost'].includes(page.hostname) || !['stream', 'wasm'].includes(kind)) {
    throw new TypeError('Expected an exact loopback browser Origin and a stream or wasm bridge');
  }
  integer(timeoutMs, 1, 300000, 'bridge timeout');
  const pathname = '/openside-webrtc/' + randomBytes(32).toString('hex');
  let host;
  let consumed = false;
  const server = new WebSocketServer({
    path: pathname,
    maxPayloadLength: kind === 'wasm' ? 4096 : 65536,
    requireOrigin: true,
    allowedOrigins: (value, req) => Boolean(host && !consumed && req.url === pathname &&
      req.headers.host === host && req.socket.remoteAddress === '127.0.0.1' && value === origin)
  });
  let close;
  const connected = new Promise((resolve, reject) => {
    const rejectPending = () => {
      if (!consumed) reject(new Error('WebRTC bridge closed before a browser connected'));
    };
    const timer = setTimeout(() => { void close(); }, timeoutMs);
    timer.unref();
    let websocket;
    close = async () => {
      clearTimeout(timer);
      rejectPending();
      websocket?.socket.destroy();
      await server.close();
    };
    server.once('connection', (ws) => {
      websocket = ws;
      consumed = true;
      clearTimeout(timer);
      const channel = new EventTarget();
      channel.label = kind === 'wasm' ? 'openside-wasm-v1' : 'openside-stream-v1';
      channel.ordered = true;
      Object.defineProperties(channel, {
        readyState: { get: () => ws.socket.destroyed ? 'closed' : 'open' },
        bufferedAmount: { get: () => ws.socket.writableLength }
      });
      channel.send = (data) => {
        if (ws.readyState !== 1) throw new Error('Loopback WebRTC relay socket closed');
        ws.send(data);
      };
      channel.close = () => ws.close();
      ws.socket.on('drain', () => channel.dispatchEvent(new Event('bufferedamountlow')));
      ws.on('close', () => {
        channel.dispatchEvent(new Event('close'));
        void close();
      });
      ws.on('error', () => channel.dispatchEvent(new Event('error')));
      ws.on('message', (data, binary) => {
        if (binary !== (kind === 'stream')) {
          channel.dispatchEvent(new Event('error'));
          ws.socket.destroy();
          return;
        }
        const event = new Event('message');
        Object.defineProperty(event, 'data', { value: data });
        channel.dispatchEvent(event);
      });
      resolve(kind === 'stream' ? new WebRtcDataChannelStream(channel, { privacyMode }) :
        new BrowserWasmWorker(channel, { privacyMode }));
    });
  });
  connected.catch(() => {});
  try {
    const address = await server.listen(0, '127.0.0.1');
    host = `127.0.0.1:${address.port}`;
    return { url: `ws://${host}${pathname}`, connected, close };
  } catch (err) {
    await close();
    throw err;
  }
}

module.exports = { createIceLiteDescription, WebRtcDataChannelStream, BrowserWasmWorker, listenWebRtcBridge };
