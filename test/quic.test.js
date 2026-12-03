'use strict';

const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const { once } = require('node:events');
const { Duplex, PassThrough } = require('node:stream');
const { test } = require('node:test');
const { createQuicDuplex, isQuicAvailable, openQuicDuplex } = require('../src/index');
const { P2PNode } = require('../src/node');

test('QUIC support is safe to probe in a runtime without the experimental flag', async () => {
  const script = "console.log(require('./src/transport/quic').isQuicAvailable())";
  const execution = spawnSync(process.execPath, [ '-e', script ], {
    cwd: require('node:path').join(__dirname, '..'), encoding: 'utf8', env: { ...process.env, NODE_OPTIONS: '' }
  });
  assert.equal(execution.status, 0, execution.stderr);
  assert.match(execution.stdout.trim(), /^(true|false)$/);
  if (!isQuicAvailable()) await assert.rejects(openQuicDuplex({}), { code: 'ERR_QUIC_UNAVAILABLE' });
});

function duplexPair() {
  const left = new PassThrough();
  const right = new PassThrough();
  const make = (input, output) => ({
    direction: 'bidi', [Symbol.asyncIterator]: () => input[Symbol.asyncIterator](),
    writer: { write: (data) => output.write(data), end: () => output.end() },
    destroy: () => { input.destroy(); output.destroy(); }
  });
  return [createQuicDuplex(make(left, right)), createQuicDuplex(make(right, left))];
}

test('QUIC byte stream adapter runs encrypted peer framing and shard dispatch', { timeout: 12000 }, async () => {
  const [inbound, outbound] = duplexPair();
  assert.ok(inbound instanceof Duplex);
  const requester = new P2PNode();
  const worker = new P2PNode();
  try {
    worker.attachTransportStream(inbound);
    await requester.connect({ stream: outbound });
    await requester.initiateHandshake(outbound, worker.crypto.publicKey);
    const result = await requester.dispatchRemoteShard(worker.nodeId, {
      shardId: 'quic', taskCode: 'return data + 1;', inputData: 4
    });
    assert.equal(result.output, 5);
  } finally {
    await Promise.all([worker.close(), requester.close()]);
  }
});

test('QUIC adapter preserves FIN and rejects unidirectional streams', async () => {
  const [input, output] = duplexPair();
  input.resume();
  const ended = once(input, 'end');
  output.end();
  await ended;
  input.destroy();
  output.destroy();
  assert.throws(() => createQuicDuplex({ direction: 'uni' }), /bidirectional/);

  const local = new P2PNode({ privacyMode: 'local' });
  const [blocked, otherEnd] = duplexPair();
  assert.throws(() => local.attachTransportStream(blocked), /Privacy Shield/);
  assert.equal(blocked.destroyed, true);
  otherEnd.destroy();
  await local.close();
});
