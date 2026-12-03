'use strict';

const { Duplex } = require('node:stream');

let nativeQuic;
const quicStreams = new WeakSet();

function isQuicAvailable() {
  if (nativeQuic === undefined) {
    nativeQuic = null;
    if (Number(process.versions.node.split('.')[0]) >= 25) {
      try {
        const quic = require('node:quic');
        if (typeof quic.connect === 'function' && typeof quic.listen === 'function') nativeQuic = quic;
      } catch (err) {
        if (err.code !== 'ERR_UNKNOWN_BUILTIN_MODULE' && err.code !== 'MODULE_NOT_FOUND') throw err;
      }
    }
  }
  return nativeQuic !== null;
}

// Adapt one established, bidirectional QUIC stream. Its session remains caller-owned.
function adaptStream(stream) {
  if (!stream || stream.destroyed || stream.direction === 'uni' || stream.direction === 'unidirectional') {
    throw new TypeError('Expected a live bidirectional QUIC stream');
  }
  if (stream instanceof Duplex && stream.readable && stream.writable) return stream;
  if (stream.readable && stream.writable) {
    return Duplex.fromWeb({ readable: stream.readable, writable: stream.writable });
  }
  if (typeof stream[Symbol.asyncIterator] !== 'function' ||
      typeof stream.writer?.write !== 'function' || typeof stream.writer.end !== 'function' ||
      typeof stream.destroy !== 'function') {
    throw new TypeError('Unsupported bidirectional QUIC stream interface');
  }
  const writer = stream.writer;
  const source = stream[Symbol.asyncIterator]();
  const adapter = new Duplex({
    read() {
      Promise.resolve().then(() => source.next()).then(
        ({ value, done }) => { if (!this.destroyed) this.push(done ? null : Buffer.from(value)); }
      ).catch((err) => this.destroy(err));
    },
    write(chunk, encoding, callback) {
      Promise.resolve().then(() => writer.write(chunk)).then(() => callback(), callback);
    },
    final(callback) {
      Promise.resolve().then(() => writer.end()).then(() => callback(), callback);
    },
    destroy(err, callback) {
      try {
        if (!stream.destroyed && (err || !this.readableEnded || !this.writableFinished)) stream.destroy(err);
        callback(err);
      } catch (closeError) {
        callback(err || closeError);
      }
    }
  });
  Promise.resolve(stream.closed).catch((err) => adapter.destroy(err));
  return adapter;
}

function createQuicDuplex(stream) {
  const adapter = adaptStream(stream);
  quicStreams.add(adapter);
  return adapter;
}

function isQuicDuplex(stream) {
  return quicStreams.has(stream);
}

async function openQuicDuplex(session) {
  if (!isQuicAvailable()) {
    const err = new Error('Native QUIC is unavailable. A QUIC-enabled Node.js >=25 build and --experimental-quic are required.');
    err.code = 'ERR_QUIC_UNAVAILABLE';
    throw err;
  }
  if (typeof session?.createBidirectionalStream !== 'function') {
    throw new TypeError('Expected a native QUIC session');
  }
  const stream = await session.createBidirectionalStream();
  try {
    return createQuicDuplex(stream);
  } catch (err) {
    stream.destroy?.();
    throw err;
  }
}

module.exports = { isQuicAvailable, createQuicDuplex, openQuicDuplex, isQuicDuplex };
