const WASM_LABEL = 'openside-wasm-v1';
const BUFFER_LIMIT = 1024 * 1024;
const add = new Uint8Array([
  0, 97, 115, 109, 1, 0, 0, 0, 1, 7, 1, 96, 2, 127, 127, 1, 127,
  3, 2, 1, 0, 7, 7, 1, 3, 97, 100, 100, 0, 0,
  10, 9, 1, 7, 0, 32, 0, 32, 1, 106, 11
]);

export function createWebRtcPeer({ privacyMode, iceServers = [] }) {
  if (privacyMode !== 'balanced' && privacyMode !== 'strict') throw new Error('WebRTC is disabled by Privacy Shield');
  if (privacyMode === 'strict' && (!iceServers.length || iceServers.some(({ urls }) => {
    const entries = [urls].flat();
    return !entries.length || entries.some((url) => typeof url !== 'string' || !/^turns?:/i.test(url));
  }))) {
    throw new Error('Strict WebRTC requires explicitly configured TURN relay URLs');
  }
  return new RTCPeerConnection({ iceServers, iceTransportPolicy: privacyMode === 'strict' ? 'relay' : 'all' });
}

// The gateway tab terminates WebRTC and connects only to an explicit local
// bridge URL. Binary transport frames and WASM text messages stay distinct.
export function forwardDataChannel(channel, bridgeUrl) {
  const url = new URL(bridgeUrl);
  if (url.protocol !== 'ws:' || url.hostname !== '127.0.0.1' || !url.port ||
      !/^\/openside-webrtc\/[a-f0-9]{64}$/.test(url.pathname) || url.username || url.password ||
      url.search || url.hash || channel.ordered !== true ||
      channel.maxRetransmits != null || channel.maxPacketLifeTime != null) {
    throw new TypeError('Expected a reliable DataChannel and a loopback bridge URL');
  }
  const socket = new WebSocket(url);
  channel.binaryType = socket.binaryType = 'arraybuffer';
  let queuedBytes = 0;
  const pending = new Map([[channel, []], [socket, []]]);
  const isOpen = (target) => target === channel ? target.readyState === 'open' : target.readyState === 1;
  const close = () => {
    clearTimeout(timer);
    socket.removeEventListener('message', toChannel);
    socket.removeEventListener('open', openSocket);
    channel.removeEventListener('message', toSocket);
    channel.removeEventListener('open', openChannel);
    for (const target of pending.keys()) {
      target.removeEventListener('close', close);
      target.removeEventListener('error', close);
      target.close();
    }
    pending.clear();
  };
  const send = (target, data) => {
    const size = typeof data === 'string' ? data.length * 3 : data.byteLength;
    if (size + target.bufferedAmount + queuedBytes > BUFFER_LIMIT) { close(); return; }
    if (isOpen(target)) {
      try { target.send(data); } catch { close(); }
    } else {
      pending.get(target).push({ data, size });
      queuedBytes += size;
    }
  };
  const flush = (target) => {
    const queue = pending.get(target);
    if (!queue) return;
    for (const { data, size } of queue.splice(0)) {
      queuedBytes -= size;
      if (!pending.size) break;
      send(target, data);
    }
    if (isOpen(channel) && isOpen(socket)) clearTimeout(timer);
  };
  const toChannel = ({ data }) => send(channel, data);
  const toSocket = ({ data }) => send(socket, data);
  const openSocket = () => flush(socket);
  const openChannel = () => flush(channel);
  const timer = setTimeout(close, 15000);
  for (const target of pending.keys()) {
    target.addEventListener('close', close);
    target.addEventListener('error', close);
  }
  socket.addEventListener('open', openSocket);
  socket.addEventListener('message', toChannel);
  channel.addEventListener('open', openChannel);
  channel.addEventListener('message', toSocket);
  return close;
}

// Configure only operator-trusted local kernels. No Wasm bytes, source code,
// imports, URLs, or environment values are accepted from a mesh requester.
export function serveBrowserWasm(channel, { kernels = { add }, timeoutMs = 1000 } = {}) {
  if (channel.label !== WASM_LABEL || channel.ordered !== true ||
      channel.maxRetransmits != null || channel.maxPacketLifeTime != null ||
      !Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 30000) {
    throw new TypeError('Invalid browser WASM worker configuration');
  }
  const localKernels = new Map(Object.entries(kernels));
  if (localKernels.size > 32 || [...localKernels.values()].some((module) =>
    !(module instanceof Uint8Array) || module.byteLength > 64 * 1024)) {
    throw new TypeError('Invalid local WASM kernel set');
  }
  let job;
  const send = (result) => {
    if (channel.readyState === 'open' && channel.bufferedAmount < 4096) {
      try { channel.send(JSON.stringify(result)); } catch { channel.close(); }
    }
  };
  const stop = () => {
    if (!job) return;
    clearTimeout(job.timer);
    job.worker.terminate();
    job = undefined;
  };
  const message = ({ data }) => {
    if (typeof data !== 'string' || data.length > 2048) return;
    let request;
    try { request = JSON.parse(data); } catch { return; }
    if (job && request?.cancel === job.id) { stop(); return; }
    if (!request || typeof request.id !== 'string' || !/^[a-f0-9]{32}$/.test(request.id)) return;
    const { id, kernel, args } = request;
    const bytes = localKernels.get(kernel);
    if (job || !bytes || !Array.isArray(args) || args.length > 32 || args.some((arg) => !Number.isFinite(arg))) {
      send({ id, error: true });
      return;
    }
    try {
      const worker = new Worker(new URL(import.meta.url), { type: 'module' });
      const finish = (output) => {
        if (job?.worker !== worker) return;
        stop();
        send(Number.isFinite(output) ? { id, output } : { id, error: true });
      };
      job = { id, worker, timer: setTimeout(() => finish(), timeoutMs) };
      worker.onmessage = (event) => finish(event.data);
      worker.onerror = () => finish();
      worker.postMessage({ kernel, bytes, args });
    } catch {
      stop();
      send({ id, error: true });
    }
  };
  const close = () => {
    stop();
    channel.removeEventListener('message', message);
    channel.removeEventListener('close', close);
    channel.removeEventListener('error', close);
  };
  channel.addEventListener('message', message);
  channel.addEventListener('close', close);
  channel.addEventListener('error', close);
  return close;
}

if (typeof DedicatedWorkerGlobalScope !== 'undefined' && self instanceof DedicatedWorkerGlobalScope) {
  self.onmessage = async ({ data: { kernel, bytes, args } }) => {
    try {
      const module = await WebAssembly.compile(bytes);
      if (WebAssembly.Module.imports(module).length) throw new Error('WASM imports are disabled');
      const instance = await WebAssembly.instantiate(module, {});
      const execute = instance.exports[kernel];
      if (typeof execute !== 'function' || execute.length !== args.length) throw new Error('Invalid WASM export');
      self.postMessage(execute(...args));
    } catch {
      self.postMessage(null);
    }
  };
}
