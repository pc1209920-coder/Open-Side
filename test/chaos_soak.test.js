'use strict';

const assert = require('node:assert/strict');
const { test } = require('node:test');
const { runSoak } = require('../src/soak');

test('loopback chaos covers mesh churn, STUN retransmission/rebinding, relay saturation, quorum and exact settlement',
  { timeout: 60000 }, async () => {
    const report = await runSoak({ iterations: 4 });
    assert.equal(report.meshChurns, 2);
    assert.equal(report.natRebindings, 2);
    assert.equal(report.relayDisconnects, 2);
    assert.equal(report.quorumRounds, 2);
    assert.equal(report.settlements, 4);
    assert.equal(report.totalMicrocredits, '100000000');
  });
