const EventEmitter = require('node:events');
const http = require('node:http');
const https = require('node:https');
const crypto = require('node:crypto');
const { URL } = require('node:url');
const { isUtf8 } = require('node:buffer');

const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

/**
 * Validates whether a buffer represents valid UTF-8 data according to RFC 3629.
 * @param {Buffer} buf
 * @returns {boolean}
 */
function isValidUTF8(buf) {
  if (typeof isUtf8 === 'function') {
    return isUtf8(buf);
  }
  try {
    new TextDecoder('utf-8', { fatal: true }).decode(buf);
    return true;
  } catch {
    return false;
  }
}

/**
 * Truncates a UTF-8 buffer to maxBytes without cutting a multibyte sequence in half.
 * @param {Buffer} buf
 * @param {number} [maxBytes] default 123
 * @returns {Buffer}
 */
function truncateUtf8(buf, maxBytes = 123) {
  if (buf.length <= maxBytes) return buf;
  let end = maxBytes;
  while (end > 0 && (buf[end] & 0xC0) === 0x80) {
    end--;
  }
  if (end > 0 && (buf[end] & 0x80) !== 0) {
    const b = buf[end];
    let seqLen = 1;
    if ((b & 0xE0) === 0xC0) seqLen = 2;
    else if ((b & 0xF0) === 0xE0) seqLen = 3;
    else if ((b & 0xF8) === 0xF0) seqLen = 4;
    if (end + seqLen > maxBytes) {
      return buf.subarray(0, end);
    }
  }
  return buf.subarray(0, end);
}

/**
 * Validates whether a close status code is valid to appear on the wire per RFC 6455 7.4.
 * @param {number} code
 * @returns {boolean}
 */
function isValidCloseCode(code) {
  if (typeof code !== 'number' || !Number.isInteger(code)) return false;
  if ((code >= 1000 && code <= 1003) || (code >= 1007 && code <= 1014)) return true;
  if (code >= 3000 && code <= 4999) return true;
  return false;
}

const OPCODES = {
  CONTINUATION: 0x0,
  TEXT: 0x1,
  BINARY: 0x2,
  CLOSE: 0x8,
  PING: 0x9,
  PONG: 0xA
};

/**
 * Encodes a WebSocket frame into a Buffer.
 * @param {Buffer|string} data
 * @param {object} options
 * @param {number} [options.opcode] default 0x1 (TEXT) or 0x2 (BINARY)
 * @param {boolean} [options.mask] default false (client must mask, server must not)
 * @param {boolean} [options.fin] default true
 * @returns {Buffer}
 */
function encodeFrame(data, options = {}) {
  let payloadBuf;
  let defaultOpcode = OPCODES.TEXT;
  if (Buffer.isBuffer(data)) {
    payloadBuf = data;
    defaultOpcode = OPCODES.BINARY;
  } else if (typeof data === 'string') {
    payloadBuf = Buffer.from(data, 'utf8');
    defaultOpcode = OPCODES.TEXT;
  } else {
    throw new TypeError('WebSocket payload must be a Buffer or string');
  }

  const opcode = options.opcode !== undefined ? options.opcode : defaultOpcode;
  const fin = options.fin !== undefined ? Boolean(options.fin) : true;
  const mask = Boolean(options.mask);
  const isControl = (opcode & 0x08) !== 0;

  if (isControl) {
    if (!fin) {
      throw new RangeError('WebSocket control frames cannot be fragmented (FIN must be true)');
    }
    if (payloadBuf.length > 125) {
      throw new RangeError('WebSocket control frame payload cannot exceed 125 bytes');
    }
  }

  const payloadLength = payloadBuf.length;
  let headerLength = 2;
  let lengthField = payloadLength;

  if (payloadLength > 65535) {
    headerLength += 8;
    lengthField = 127;
  } else if (payloadLength > 125) {
    headerLength += 2;
    lengthField = 126;
  }

  if (mask) {
    headerLength += 4;
  }

  const frame = Buffer.allocUnsafe(headerLength + payloadLength);

  // Byte 0: FIN (1 bit) + RSV (3 bits) + Opcode (4 bits)
  frame[0] = (fin ? 0x80 : 0x00) | (opcode & 0x0F);

  // Byte 1: MASK (1 bit) + Payload len (7 bits)
  frame[1] = (mask ? 0x80 : 0x00) | (lengthField & 0x7F);

  let offset = 2;
  if (lengthField === 126) {
    frame.writeUInt16BE(payloadLength, offset);
    offset += 2;
  } else if (lengthField === 127) {
    frame.writeBigUInt64BE(BigInt(payloadLength), offset);
    offset += 8;
  }

  if (mask) {
    const maskKey = crypto.randomBytes(4);
    maskKey.copy(frame, offset);
    offset += 4;

    for (let i = 0; i < payloadLength; i++) {
      frame[offset + i] = payloadBuf[i] ^ maskKey[i % 4];
    }
  } else {
    payloadBuf.copy(frame, offset);
  }

  return frame;
}

/**
 * Streaming parser for RFC 6455 WebSocket frames over a raw duplex stream/socket.
 */
class FrameParser {
  constructor(options = {}) {
    this.maxPayloadLength = options.maxPayloadLength || 64 * 1024 * 1024; // 64MB default
    this._chunks = [];
    this._totalBytes = 0;
    this.state = 0; // 0: header (2 bytes), 1: extended len / mask key, 2: payload
    this.currentFrame = null;
    this.headerSize = 0;
  }

  _resetParser() {
    this._chunks.length = 0;
    this._totalBytes = 0;
    this.state = 0;
    this.currentFrame = null;
    this.headerSize = 0;
  }

  _peekExact(n) {
    if (this._chunks.length === 1 || this._chunks[0].length >= n) {
      return this._chunks[0].subarray(0, n);
    }
    const out = Buffer.allocUnsafe(n);
    let offset = 0;
    for (let i = 0; i < this._chunks.length && offset < n; i++) {
      const c = this._chunks[i];
      const take = Math.min(c.length, n - offset);
      c.copy(out, offset, 0, take);
      offset += take;
    }
    return out;
  }

  _consumeBytes(n) {
    let remaining = n;
    this._totalBytes -= n;
    while (remaining > 0 && this._chunks.length > 0) {
      const head = this._chunks[0];
      if (head.length <= remaining) {
        remaining -= head.length;
        this._chunks.shift();
      } else {
        const rem = head.subarray(remaining);
        this._chunks[0] = (head.buffer.byteLength > 65536 && rem.length * 4 < head.buffer.byteLength)
          ? Buffer.from(rem)
          : rem;
        remaining = 0;
      }
    }
  }

  _takeExact(n) {
    if (n === 0) return Buffer.allocUnsafe(0);
    if (this._chunks.length === 1 && this._chunks[0].length === n) {
      const exact = this._chunks.shift();
      this._totalBytes -= n;
      return exact;
    }
    if (this._chunks[0].length >= n) {
      const head = this._chunks[0];
      const slice = Buffer.from(head.subarray(0, n));
      if (head.length === n) {
        this._chunks.shift();
      } else {
        const rem = head.subarray(n);
        this._chunks[0] = (head.buffer.byteLength > 65536 && rem.length * 4 < head.buffer.byteLength)
          ? Buffer.from(rem)
          : rem;
      }
      this._totalBytes -= n;
      return slice;
    }
    const out = Buffer.allocUnsafe(n);
    let offset = 0;
    while (offset < n) {
      const head = this._chunks[0];
      const needed = n - offset;
      if (head.length <= needed) {
        head.copy(out, offset);
        offset += head.length;
        this._chunks.shift();
      } else {
        head.copy(out, offset, 0, needed);
        const rem = head.subarray(needed);
        this._chunks[0] = (head.buffer.byteLength > 65536 && rem.length * 4 < head.buffer.byteLength)
          ? Buffer.from(rem)
          : rem;
        offset += needed;
      }
    }
    this._totalBytes -= n;
    return out;
  }

  push(chunk) {
    if (chunk && chunk.length > 0) {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      this._chunks.push(buf);
      this._totalBytes += buf.length;
    }
    const frames = [];

    while (true) {
      if (this.state === 0) {
        if (this._totalBytes < 2) break;
        const hdr = this._peekExact(2);
        const b0 = hdr[0];
        const b1 = hdr[1];

        // RFC 6455 5.2: RSV1, RSV2, RSV3 MUST be 0 unless negotiated via an extension
        if ((b0 & 0x70) !== 0) {
          this._resetParser();
          const err = new Error('WebSocket RSV bits must be 0');
          err.code = 1002;
          throw err;
        }

        const fin = (b0 & 0x80) !== 0;
        const opcode = b0 & 0x0F;

        // RFC 6455 5.2: Validate opcode
        const isControl = (opcode & 0x08) !== 0;
        const validOpcodes = [
          OPCODES.CONTINUATION,
          OPCODES.TEXT,
          OPCODES.BINARY,
          OPCODES.CLOSE,
          OPCODES.PING,
          OPCODES.PONG
        ];
        if (!validOpcodes.includes(opcode)) {
          this._resetParser();
          const err = new Error(`WebSocket reserved/unknown opcode: 0x${opcode.toString(16)}`);
          err.code = 1002;
          throw err;
        }

        // RFC 6455 5.5: Control frames MUST NOT be fragmented
        if (isControl && !fin) {
          this._resetParser();
          const err = new Error('WebSocket control frames cannot be fragmented (FIN must be 1)');
          err.code = 1002;
          throw err;
        }

        const masked = (b1 & 0x80) !== 0;
        const basicLen = b1 & 0x7F;

        // RFC 6455 5.5: Control frames MUST have a payload length of 125 bytes or less
        if (isControl && basicLen > 125) {
          this._resetParser();
          const err = new Error('WebSocket control frame payload cannot exceed 125 bytes');
          err.code = 1002;
          throw err;
        }

        let extraBytesNeeded = 0;
        if (basicLen === 126) extraBytesNeeded += 2;
        else if (basicLen === 127) extraBytesNeeded += 8;
        if (masked) extraBytesNeeded += 4;

        this.currentFrame = {
          fin,
          opcode,
          isControl,
          masked,
          basicLen,
          extraBytesNeeded,
          payloadLength: basicLen,
          maskKey: null
        };
        this.state = 1;
      }

      if (this.state === 1) {
        const needed = 2 + this.currentFrame.extraBytesNeeded;
        if (this._totalBytes < needed) break;

        const hdrBuf = this._takeExact(needed);
        let offset = 2;
        if (this.currentFrame.basicLen === 126) {
          this.currentFrame.payloadLength = hdrBuf.readUInt16BE(offset);
          // RFC 6455 5.2: Minimal length representation check
          if (this.currentFrame.payloadLength < 126) {
            this._resetParser();
            const err = new Error('WebSocket non-minimal 16-bit payload length representation');
            err.code = 1002;
            throw err;
          }
          offset += 2;
        } else if (this.currentFrame.basicLen === 127) {
          // RFC 6455 5.2: Most significant bit MUST be 0
          if ((hdrBuf[offset] & 0x80) !== 0) {
            this._resetParser();
            const err = new RangeError('WebSocket 64-bit payload length MSB cannot be 1');
            err.code = 1002;
            throw err;
          }
          const bigLen = hdrBuf.readBigUInt64BE(offset);
          if (bigLen < 65536n) {
            this._resetParser();
            const err = new Error('WebSocket non-minimal 64-bit payload length representation');
            err.code = 1002;
            throw err;
          }
          if (bigLen > BigInt(Number.MAX_SAFE_INTEGER) || Number(bigLen) > this.maxPayloadLength) {
            this._resetParser();
            const err = new RangeError('WebSocket payload exceeds maximum allowed size');
            err.code = 1009;
            throw err;
          }
          this.currentFrame.payloadLength = Number(bigLen);
          offset += 8;
        }

        if (this.currentFrame.payloadLength > this.maxPayloadLength) {
          const payloadLen = this.currentFrame.payloadLength;
          this._resetParser();
          const err = new RangeError(`WebSocket payload size ${payloadLen} exceeds limit ${this.maxPayloadLength}`);
          err.code = 1009;
          throw err;
        }

        if (this.currentFrame.masked) {
          this.currentFrame.maskKey = Buffer.from(hdrBuf.subarray(offset, offset + 4));
        }

        this.state = 2;
      }

      if (this.state === 2) {
        const payloadLen = this.currentFrame.payloadLength;
        if (this._totalBytes < payloadLen) break;

        const payload = this._takeExact(payloadLen);

        if (this.currentFrame.masked && this.currentFrame.maskKey) {
          const key = this.currentFrame.maskKey;
          for (let i = 0; i < payload.length; i++) {
            payload[i] ^= key[i % 4];
          }
        }

        // RFC 6455 5.5.1: Close frame payload validation
        if (this.currentFrame.opcode === OPCODES.CLOSE) {
          if (payload.length === 1) {
            this._resetParser();
            const err = new Error('WebSocket close frame payload cannot be 1 byte (must be 0 or >= 2 bytes)');
            err.code = 1002;
            throw err;
          }
        }

        frames.push({
          fin: this.currentFrame.fin,
          opcode: this.currentFrame.opcode,
          masked: this.currentFrame.masked,
          payload
        });

        this.currentFrame = null;
        this.state = 0;
        this.headerSize = 0;
      }
    }

    return frames;
  }
}

/**
 * Zero-dependency RFC 6455 WebSocket peer socket wrapper around a duplex net.Socket.
 */
class WebSocketConnection extends EventEmitter {
  /**
   * @param {import('node:net').Socket} socket
   * @param {boolean} isServer
   * @param {object} [options]
   */
  constructor(socket, isServer = false, options = {}) {
    super();
    this.socket = socket;
    this.isServer = Boolean(isServer);
    this.maskOutgoing = !this.isServer; // RFC 6455: client MUST mask, server MUST NOT mask
    this.maxPayloadLength = options.maxPayloadLength || 64 * 1024 * 1024;
    this.parser = new FrameParser({ maxPayloadLength: this.maxPayloadLength });
    this.readyState = 1; // 1 = OPEN
    this.closed = false;

    this._fragments = [];
    this._fragmentOpcode = 0;
    this._fragmentedBytes = 0;
    this._closeTimer = null;
    this._pingTimer = null;
    this._pongTimer = null;
    this._pingIntervalMs = options.pingIntervalMs || 0;
    this._pongTimeoutMs = options.pongTimeoutMs || 10000;

    this._setupSocket();
    this._startIdleHeartbeat();
  }

  _startIdleHeartbeat() {
    if (!this._pingIntervalMs || this._pingIntervalMs <= 0) return;
    this._pingTimer = setInterval(() => {
      if (this.readyState !== 1 || this.closed || this.socket.destroyed) return;
      this.ping(Buffer.from('hb'));
      if (this._pongTimer) clearTimeout(this._pongTimer);
      this._pongTimer = setTimeout(() => {
        if (this.readyState === 1 && !this.closed) {
          this._fail(new Error('WebSocket idle pong timeout'));
          this.close(1001, 'Idle pong timeout');
        }
      }, this._pongTimeoutMs);
      if (typeof this._pongTimer.unref === 'function') this._pongTimer.unref();
    }, this._pingIntervalMs);
    if (typeof this._pingTimer.unref === 'function') this._pingTimer.unref();
  }

  _clearTimers() {
    if (this._closeTimer) {
      clearTimeout(this._closeTimer);
      this._closeTimer = null;
    }
    if (this._pingTimer) {
      clearInterval(this._pingTimer);
      this._pingTimer = null;
    }
    if (this._pongTimer) {
      clearTimeout(this._pongTimer);
      this._pongTimer = null;
    }
  }

  _fail(err) {
    if (this.listenerCount('error') > 0) {
      this.emit('error', err);
    }
  }

  _setupSocket() {
    this.socket.on('data', (chunk) => {
      try {
        const frames = this.parser.push(chunk);
        for (const frame of frames) {
          this._handleFrame(frame);
        }
      } catch (err) {
        this._fail(err);
        const code = typeof err.code === 'number' ? err.code : 1002;
        this.close(code, err.message);
      }
    });

    this.socket.on('error', (err) => {
      this._fail(err);
    });

    this.socket.on('close', (hadError) => {
      this._onSocketClosed(hadError);
    });

    this.socket.on('end', () => {
      if (this.readyState === 1) {
        this.readyState = 2; // CLOSING
      }
    });
  }

  _handleFrame(frame) {
    if (this.closed) return;

    // RFC 6455 5.1: The server MUST close the connection upon receiving a frame that is not masked.
    // In this case, the server MUST send a Close frame with status code 1002 (protocol error).
    if (this.isServer && !frame.masked) {
      const err = new Error('Client frame must be masked');
      this._fail(err);
      this.close(1002, 'Protocol Error: unmasked client frame');
      return;
    }

    // RFC 6455 5.1: A client MUST close a connection if it detects a masked frame from server (code 1002).
    if (!this.isServer && frame.masked) {
      const err = new Error('Server frame must not be masked');
      this._fail(err);
      this.close(1002, 'Protocol Error: masked server frame');
      return;
    }

    // Control frames (CLOSE, PING, PONG)
    if (frame.opcode === OPCODES.CLOSE) {
      const alreadyClosing = this.readyState >= 2;
      this.readyState = 2; // CLOSING
      let emitCode = 1005;
      let replyCode = 1000;
      let reason = '';

      if (frame.payload && frame.payload.length >= 2) {
        emitCode = frame.payload.readUInt16BE(0);
        replyCode = emitCode;
        if (!isValidCloseCode(emitCode)) {
          const err = new Error(`Invalid WebSocket close status code: ${emitCode}`);
          err.code = 1002;
          this._fail(err);
          this.close(1002, 'Protocol Error: invalid close code');
          return;
        }
        if (frame.payload.length > 2) {
          const reasonBuf = frame.payload.subarray(2);
          if (!isValidUTF8(reasonBuf)) {
            const err = new Error('Invalid UTF-8 in close reason payload');
            err.code = 1007;
            this._fail(err);
            this.close(1007, 'Protocol Error: invalid UTF-8 in close reason');
            return;
          }
          reason = reasonBuf.toString('utf8');
        }
      }

      if (!alreadyClosing) {
        this._sendCloseFrame(replyCode, reason);
      }
      this.readyState = 3; // CLOSED
      this.closed = true;
      this.socket.end();
      this.emit('close', emitCode, reason);
      return;
    }

    if (frame.opcode === OPCODES.PING) {
      this.pong(frame.payload);
      this.emit('ping', frame.payload);
      return;
    }

    if (frame.opcode === OPCODES.PONG) {
      if (this._pongTimer) {
        clearTimeout(this._pongTimer);
        this._pongTimer = null;
      }
      this.emit('pong', frame.payload);
      return;
    }

    // Fragmentation handling
    if (frame.opcode === OPCODES.CONTINUATION) {
      if (this._fragments.length === 0) {
        // Unexpected continuation without initial data frame
        const err = new Error('Unexpected continuation frame');
        this._fail(err);
        this.close(1002, 'Protocol Error: unexpected continuation');
        return;
      }
      this._fragmentedBytes += frame.payload.length;
      if (this._fragmentedBytes > this.maxPayloadLength) {
        this._fragments = [];
        this._fragmentedBytes = 0;
        this._fragmentOpcode = 0;
        const err = new Error('Message payload exceeds maximum allowed size across fragments');
        err.code = 1009;
        this._fail(err);
        this.close(1009, 'Message Too Big');
        return;
      }
      this._fragments.push(frame.payload);
      if (frame.fin) {
        const fullPayload = Buffer.concat(this._fragments);
        const op = this._fragmentOpcode;
        this._fragments = [];
        this._fragmentOpcode = 0;
        this._fragmentedBytes = 0;
        this._emitMessage(op, fullPayload);
      }
      return;
    }

    if (!frame.fin) {
      if (this._fragments.length > 0) {
        // Cannot start a new fragment sequence while one is already in progress
        const err = new Error('Cannot start new fragment before previous fragmented message completed');
        this._fail(err);
        this.close(1002, 'Protocol Error: unfinished fragment sequence');
        return;
      }
      this._fragmentOpcode = frame.opcode;
      this._fragmentedBytes = frame.payload.length;
      if (this._fragmentedBytes > this.maxPayloadLength) {
        this._fragments = [];
        this._fragmentedBytes = 0;
        this._fragmentOpcode = 0;
        const err = new Error('Message payload exceeds maximum allowed size');
        err.code = 1009;
        this._fail(err);
        this.close(1009, 'Message Too Big');
        return;
      }
      this._fragments = [frame.payload];
      return;
    }

    if (this._fragments.length > 0) {
      // Received unfragmented data frame while fragment sequence was pending
      const err = new Error('Expected continuation frame during fragmented message');
      this._fail(err);
      this.close(1002, 'Protocol Error: expected continuation frame');
      return;
    }

    this._emitMessage(frame.opcode, frame.payload);
  }

  _emitMessage(opcode, payload) {
    if (opcode === OPCODES.TEXT) {
      if (!isValidUTF8(payload)) {
        const err = new Error('Invalid UTF-8 in WebSocket text frame');
        err.code = 1007;
        this._fail(err);
        this.close(1007, 'Invalid UTF-8');
        return;
      }
      this.emit('message', payload.toString('utf8'), false);
    } else if (opcode === OPCODES.BINARY) {
      this.emit('message', payload, true);
    }
  }

  /**
   * Sends data (string or Buffer) over the WebSocket.
   * @param {string|Buffer} data
   * @param {object} [options]
   * @param {boolean} [options.binary]
   * @param {function} [cb]
   */
  send(data, options, cb) {
    if (typeof options === 'function') {
      cb = options;
      options = {};
    }
    options = options || {};

    if (this.readyState !== 1 || this.socket.destroyed) {
      const err = new Error('WebSocket is not open (readyState=' + this.readyState + ')');
      if (cb) cb(err);
      else if (this.listenerCount('error') > 0) this.emit('error', err);
      return;
    }

    let isBinary = options.binary;
    if (isBinary === undefined) {
      isBinary = Buffer.isBuffer(data);
    }
    const opcode = isBinary ? OPCODES.BINARY : OPCODES.TEXT;

    const frame = encodeFrame(data, {
      opcode,
      mask: this.maskOutgoing,
      fin: true
    });

    this.socket.write(frame, cb);
  }

  ping(data = Buffer.alloc(0)) {
    if (this.readyState !== 1 || this.socket.destroyed) return;
    const frame = encodeFrame(data, {
      opcode: OPCODES.PING,
      mask: this.maskOutgoing,
      fin: true
    });
    this.socket.write(frame);
  }

  pong(data = Buffer.alloc(0)) {
    if (this.readyState !== 1 || this.socket.destroyed) return;
    const frame = encodeFrame(data, {
      opcode: OPCODES.PONG,
      mask: this.maskOutgoing,
      fin: true
    });
    this.socket.write(frame);
  }

  _sendCloseFrame(code = 1000, reason = '') {
    if (this.socket.destroyed || !this.socket.writable) return;
    let validCode = typeof code === 'number' && Number.isInteger(code) ? code : 1000;
    if (validCode < 1000 || validCode > 4999 || (validCode >= 1004 && validCode <= 1006) || (validCode >= 1014 && validCode <= 2999)) {
      validCode = 1002;
    }
    let reasonBuf = truncateUtf8(Buffer.from(String(reason), 'utf8'), 123);
    const payload = Buffer.allocUnsafe(2 + reasonBuf.length);
    payload.writeUInt16BE(validCode, 0);
    reasonBuf.copy(payload, 2);

    try {
      const frame = encodeFrame(payload, {
        opcode: OPCODES.CLOSE,
        mask: this.maskOutgoing,
        fin: true
      });
      this.socket.write(frame);
    } catch {
      // socket might be closed already
    }
  }

  close(code = 1000, reason = '') {
    if (this.readyState >= 2) return;
    this.readyState = 2; // CLOSING
    this._clearTimers();
    this._sendCloseFrame(code, reason);
    this.readyState = 3; // CLOSED
    this.closed = true;
    try {
      if (this.socket && !this.socket.destroyed && typeof this.socket.end === 'function') {
        this.socket.end();
      }
    } catch {}
    this._closeTimer = setTimeout(() => {
      this._closeTimer = null;
      if (this.socket && !this.socket.destroyed) {
        this.socket.destroy();
      }
    }, 200);
    if (typeof this._closeTimer.unref === 'function') {
      this._closeTimer.unref();
    }
    this.emit('close', code, reason);
  }

  _onSocketClosed(hadError) {
    this._clearTimers();
    if (this.readyState !== 3) {
      this.readyState = 3;
      this.closed = true;
      this.emit('close', 1006, 'Abnormal Closure');
    }
  }
}

/**
 * WebSocket Server attaching to an existing http.Server or running standalone.
 * Emits 'connection' (ws, request) on successful upgrade.
 */
class WebSocketServer extends EventEmitter {
  /**
   * @param {object} options
   * @param {import('node:http').Server} [options.server]
   * @param {number} [options.port]
   * @param {string} [options.host]
   * @param {string} [options.path] WebSocket path prefix to accept (e.g. '/sea')
   * @param {Array<string>|Set<string>|Function} [options.allowedOrigins] CSWSH origin allowlist
   * @param {boolean} [options.requireOrigin=false] Require Origin header on upgrade
   */
  constructor(options = {}) {
    super();
    this.options = options;
    this.server = options.server || null;
    this.path = options.path || null;
    this.allowedOrigins = options.allowedOrigins || null;
    this.requireOrigin = Boolean(options.requireOrigin);
    this.clients = new Set();
    this._isOwnedServer = false;

    if (this.server) {
      this._bindUpgrade(this.server);
    }
  }

  _isOriginAllowed(req) {
    const origin = req.headers['origin'];
    if (!origin) {
      return !this.requireOrigin;
    }
    if (typeof this.allowedOrigins === 'function') {
      return Boolean(this.allowedOrigins(origin, req));
    }
    if (this.allowedOrigins instanceof Set) {
      return this.allowedOrigins.has(origin) || this.allowedOrigins.has(origin.toLowerCase());
    }
    if (Array.isArray(this.allowedOrigins)) {
      const lower = origin.toLowerCase();
      return this.allowedOrigins.some((o) => String(o).toLowerCase() === lower);
    }
    // Default CSWSH guard when browser Origin header is present: allow only same-host or loopback origins
    try {
      const parsedOrigin = new URL(origin);
      const hostname = parsedOrigin.hostname.toLowerCase();
      if (hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '[::1]' || hostname === '::1') {
        return true;
      }
      if (req.headers['host'] && parsedOrigin.host.toLowerCase() === String(req.headers['host']).toLowerCase()) {
        return true;
      }
      return false;
    } catch {
      return false;
    }
  }

  _bindUpgrade(server) {
    this._onUpgrade = (req, socket, head) => {
      if (req.method !== 'GET') {
        socket.write('HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n');
        socket.destroy();
        return;
      }

      let reqPath;
      try {
        reqPath = new URL(req.url, 'http://localhost').pathname;
      } catch {
        socket.destroy();
        return;
      }

      if (this.path) {
        const expectedPath = this.path.endsWith('/') ? this.path.slice(0, -1) : this.path;
        const actualPath = reqPath.endsWith('/') && reqPath !== '/' ? reqPath.slice(0, -1) : reqPath;
        if (actualPath !== expectedPath && !actualPath.startsWith(expectedPath + '/')) {
          socket.write('HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n');
          socket.destroy();
          return;
        }
      }

      if (!this._isOriginAllowed(req)) {
        socket.write('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n');
        socket.destroy();
        return;
      }

      const upgradeHeader = req.headers['upgrade'];
      if (!upgradeHeader || upgradeHeader.toLowerCase() !== 'websocket') {
        socket.write('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
        socket.destroy();
        return;
      }

      const connectionHeader = req.headers['connection'];
      const connectionTokens = String(connectionHeader || '')
        .toLowerCase()
        .split(',')
        .map((t) => t.trim());
      if (!connectionTokens.includes('upgrade')) {
        socket.write('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
        socket.destroy();
        return;
      }

      const wsVersion = req.headers['sec-websocket-version'];
      if (wsVersion !== '13') {
        socket.write('HTTP/1.1 426 Upgrade Required\r\nSec-WebSocket-Version: 13\r\nConnection: close\r\n\r\n');
        socket.destroy();
        return;
      }

      const key = req.headers['sec-websocket-key'];
      let keyValid = false;
      if (typeof key === 'string') {
        const trimmedKey = key.trim();
        if (/^[A-Za-z0-9+/]{22}==$/.test(trimmedKey)) {
          keyValid = Buffer.from(trimmedKey, 'base64').length === 16;
        }
      }
      if (!keyValid) {
        socket.write('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
        socket.destroy();
        return;
      }

      // Compute Sec-WebSocket-Accept
      const acceptValue = crypto
        .createHash('sha1')
        .update(key.trim() + WS_GUID)
        .digest('base64');

      const headers = [
        'HTTP/1.1 101 Switching Protocols',
        'Upgrade: websocket',
        'Connection: Upgrade',
        `Sec-WebSocket-Accept: ${acceptValue}`
      ];

      if (typeof socket.setNoDelay === 'function') {
        socket.setNoDelay(true);
      }
      socket.write(headers.join('\r\n') + '\r\n\r\n');

      const ws = new WebSocketConnection(socket, true, this.options);
      this.clients.add(ws);

      ws.on('close', () => {
        this.clients.delete(ws);
      });

      if (head && head.length > 0) {
        socket.unshift(head);
      }

      this.emit('connection', ws, req);
    };

    server.on('upgrade', this._onUpgrade);
  }

  listen(port, host, cb) {
    if (typeof host === 'function') {
      cb = host;
      host = '127.0.0.1';
    }
    host = host || '127.0.0.1';

    return new Promise((resolve, reject) => {
      this._isOwnedServer = true;
      this.server = http.createServer((_req, res) => {
        res.writeHead(426, { 'Content-Type': 'text/plain' });
        res.end('Upgrade Required');
      });

      this._bindUpgrade(this.server);

      this.server.on('error', reject);
      this.server.listen(port, host, () => {
        const addr = this.server.address();
        if (cb) cb();
        resolve(addr);
      });
    });
  }

  close() {
    return new Promise((resolve) => {
      for (const client of this.clients) {
        client.close(1001, 'Server shutting down');
      }
      this.clients.clear();

      if (this._isOwnedServer && this.server) {
        this.server.close(() => resolve());
        if (typeof this.server.closeAllConnections === 'function') {
          this.server.closeAllConnections();
        }
      } else {
        if (this.server && this._onUpgrade) {
          this.server.removeListener('upgrade', this._onUpgrade);
        }
        resolve();
      }
    });
  }
}

/**
 * Zero-dependency RFC 6455 WebSocket Client.
 * Connects to ws:// or wss:// endpoints.
 */
class WebSocketClient extends EventEmitter {
  /**
   * @param {string} url
   * @param {object} [options]
   * @param {object} [options.headers]
   * @param {number} [options.handshakeTimeout]
   */
  constructor(url, options = {}) {
    super();
    this.url = url;
    this.options = options;
    this.readyState = 0; // 0: CONNECTING, 1: OPEN, 2: CLOSING, 3: CLOSED
    this._connection = null;
    this._req = null;

    this._connect();
  }

  _fail(err) {
    this.readyState = 3;
    if (this._req && !this._req.destroyed) {
      try {
        this._req.destroy();
      } catch {}
    }
    if (this.listenerCount('error') > 0) {
      this.emit('error', err);
    }
  }

  _connect() {
    let parsed;
    try {
      parsed = new URL(this.url);
    } catch (err) {
      process.nextTick(() => this.emit('error', err));
      return;
    }

    const isSecure = parsed.protocol === 'wss:';
    const httpMod = isSecure ? https : http;
    const defaultPort = isSecure ? 443 : 80;
    const port = parsed.port ? parseInt(parsed.port, 10) : defaultPort;
    const key = crypto.randomBytes(16).toString('base64');
    const expectedAccept = crypto
      .createHash('sha1')
      .update(key + WS_GUID)
      .digest('base64');

    const reqHeaders = {
      Host: parsed.host,
      Upgrade: 'websocket',
      Connection: 'Upgrade',
      'Sec-WebSocket-Key': key,
      'Sec-WebSocket-Version': '13',
      ...(this.options.headers || {})
    };

    const handshakeTimeout = this.options.handshakeTimeout || 10000;
    const reqOptions = {
      protocol: isSecure ? 'https:' : 'http:',
      hostname: parsed.hostname,
      port,
      path: parsed.pathname + (parsed.search || ''),
      headers: reqHeaders,
      timeout: handshakeTimeout
    };
    if (this.options.socketPath) {
      reqOptions.socketPath = this.options.socketPath;
    }

    const req = httpMod.request(reqOptions);
    this._req = req;

    req.on('timeout', () => {
      req.destroy(new Error(`WebSocket handshake timed out after ${handshakeTimeout}ms`));
    });

    req.on('response', (res) => {
      // If we receive a regular HTTP response instead of an upgrade (e.g. 400, 404, 426)
      if (res.statusCode !== 101) {
        this.readyState = 3; // CLOSED
        const err = new Error(`Unexpected server response: ${res.statusCode} ${res.statusMessage || ''}`);
        err.statusCode = res.statusCode;
        req.destroy();
        this._fail(err);
      }
    });

    req.on('upgrade', (res, socket, head) => {
      const accept = res.headers['sec-websocket-accept'];
      if (accept !== expectedAccept) {
        const err = new Error('Invalid Sec-WebSocket-Accept header from server');
        socket.destroy();
        this._fail(err);
        return;
      }

      this.readyState = 1; // OPEN
      const ws = new WebSocketConnection(socket, false, this.options);
      this._connection = ws;

      ws.on('message', (data, isBinary) => this.emit('message', data, isBinary));
      ws.on('ping', (data) => this.emit('ping', data));
      ws.on('pong', (data) => this.emit('pong', data));
      ws.on('error', (err) => this.emit('error', err));
      ws.on('close', (code, reason) => {
        this.readyState = 3;
        this.emit('close', code, reason);
      });

      if (head && head.length > 0) {
        socket.unshift(head);
      }

      this.emit('open');
    });

    req.on('error', (err) => {
      this.readyState = 3;
      this.emit('error', err);
    });

    req.end();
  }

  send(data, options, cb) {
    if (this._connection) {
      this._connection.send(data, options, cb);
    } else {
      const err = new Error('WebSocket is not connected');
      if (typeof options === 'function') options(err);
      else if (cb) cb(err);
      else if (this.listenerCount('error') > 0) this.emit('error', err);
    }
  }

  ping(data) {
    if (this._connection) {
      this._connection.ping(data);
    }
  }

  pong(data) {
    if (this._connection) {
      this._connection.pong(data);
    }
  }

  close(code, reason) {
    if (this.readyState >= 2) return;
    this.readyState = 2; // CLOSING
    if (this._connection) {
      this._connection.close(code, reason);
    } else {
      if (this._req) {
        this._req.destroy();
      }
      this.readyState = 3;
      this.emit('close', code !== undefined ? code : 1000, reason || '');
    }
  }
}

module.exports = {
  WebSocketConnection,
  WebSocketServer,
  WebSocketClient,
  encodeFrame,
  FrameParser,
  OPCODES,
  WS_GUID
};
