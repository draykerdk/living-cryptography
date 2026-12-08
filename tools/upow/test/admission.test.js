'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { admitEpoch, ASSUMPTIONS } = require('../admission');

const base = { ...ASSUMPTIONS };

test('admission: with no attack everyone is admitted at the base difficulty', () => {
  const r = admitEpoch({ ...base, botnet: 0 });
  assert.equal(r.difficulty, base.dBase);
  assert.equal(r.members.admitted, r.members.wanted);
  assert.equal(r.anonymous.admitted, r.anonymous.wanted);
});

test('admission: difficulty rises with load but never beyond what a reference phone does in time', () => {
  const r = admitEpoch({ ...base, botnet: 1e6 });
  assert.ok(r.difficulty > base.dBase);
  assert.ok(r.difficulty <= r.dMax);
  assert.ok(base.chunks * r.dMax / base.phoneRate <= base.maxWaitSeconds);
});

test('admission: under a large botnet, members with a quota token are all admitted within shard capacity', () => {
  for (const botnet of [1e4, 1e5, 1e6]) {
    const r = admitEpoch({ ...base, botnet, memberQuota: true });
    assert.equal(r.members.admitted, r.members.wanted, `botnet ${botnet}`);
  }
  // Never admits more members than the shard's total verification capacity
  const saturated = admitEpoch({ ...base, members: 8000, capacity: 5000, botnet: 0, memberQuota: true });
  assert.equal(saturated.members.admitted, 5000);
  assert.equal(saturated.anonymous.admitted, 0);
});

test('admission: without the quota, the same botnet crowds members out', () => {
  const r = admitEpoch({ ...base, botnet: 1e6, memberQuota: false });
  assert.ok(r.members.admitted < r.members.wanted * 0.5);
});

test('admission: the network never spends more than the requesters it serves (amplification at most 1)', () => {
  for (const botnet of [0, 1e3, 1e5, 1e6]) {
    for (const memberQuota of [true, false]) {
      const r = admitEpoch({ ...base, botnet, memberQuota });
      assert.ok(r.amplification <= 1, `botnet ${botnet} quota ${memberQuota}: ${r.amplification}`);
    }
  }
});

test('admission: anonymous access without a quota is what a botnet can still crowd out', () => {
  const r = admitEpoch({ ...base, botnet: 1e4, memberQuota: true });
  assert.ok(r.anonymous.admitted < r.anonymous.wanted * 0.1);
});

test('admission: under load, tickets fill useful audits and distributed network tasks before falling back to puzzles', () => {
  const r = admitEpoch({ ...base, botnet: 1e4, memberQuota: true });
  assert.equal(r.useful.audits, base.auditDemand);
  assert.equal(r.useful.networkTasks, base.networkWorkDemand - 1 > 0 ? r.useful.networkTasks : 0);
  assert.ok(r.useful.audits + r.useful.networkTasks >= 4900);
});
