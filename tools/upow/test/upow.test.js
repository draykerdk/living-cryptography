'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const U = require('../upow');

const SEED = 'test';
const key = U.requesterKey(SEED, 'alice');
const other = U.requesterKey(SEED, 'bob');
const unregistered = U.requesterKey(SEED, 'grinder');
const beacon = U.beacon(SEED, 7);
const reg = U.buildRegistration([key.id, other.id]);
const regProof = reg.prove(key.id);

function nodes(n) {
  return Array.from({ length: n }, (_, i) => ({ ...U.nodeKey(SEED, 'node ' + i), operator: 'operator-' + i }));
}

test('registration: pre-epoch commitment binds requester before beacon and rejects unregistered grinders', () => {
  assert.equal(U.verifyRegistration(key.id, reg.root, regProof), true);
  assert.equal(U.verifyRegistration(unregistered.id, reg.root, regProof), false);
  assert.equal(U.verifyRegistration(key.id, U.beacon(SEED, 99), regProof), false);
});

test('assignment: the task comes from beacon, pre-epoch registration root and requester key', () => {
  const a = U.assignTask(beacon, reg.root, key.id, 1000);
  assert.equal(a, U.assignTask(beacon, reg.root, key.id, 1000));
  assert.ok(a >= 0 && a < 1000);
  assert.notEqual(U.assignTask(U.beacon(SEED, 8), reg.root, key.id, 1000), a);
  const spread = new Set(Array.from({ length: 50 }, (_, i) => U.assignTask(beacon, reg.root, U.requesterKey(SEED, 'r' + i).id, 1000)));
  assert.ok(spread.size > 40);
});

test('fragment: deterministic, chunked, and committed to by a plain Merkle root published at storage time', () => {
  const f = U.fragment(SEED, 'task-1', 16, 64);
  assert.equal(f.length, 16);
  assert.equal(f[0].length, 64);
  assert.deepEqual(U.fragment(SEED, 'task-1', 16, 64), f);
  assert.match(U.commitment(f), /^[0-9a-f]{64}$/);
});

test('solve and verify: sequentially chained leaves pass honest verification at a small fraction of requester work', () => {
  const chunks = U.fragment(SEED, 'task-1', 256, 64);
  const C = U.commitment(chunks);
  const work = U.solve(beacon, key.id, chunks, 16);
  const positions = U.challenge(U.rng(1), chunks.length, 8);
  const response = U.respond(work, chunks, positions);
  const v = U.verify({ beacon, regRoot: reg.root, regProof, requester: key.id, commitment: C, root: work.root, positions, response, d: 16 });
  assert.equal(v.ok, true);
  assert.equal(work.hashes, 256 * 16 + 255 + 511);
  assert.ok(v.hashes < work.hashes / 8, `verify ${v.hashes} vs work ${work.hashes}`);
});

test('verify: unregistered requester key cannot pass verification after beacon reveal', () => {
  const chunks = U.fragment(SEED, 'task-1', 32, 64);
  const work = U.solve(beacon, unregistered.id, chunks, 4);
  const positions = U.challenge(U.rng(2), chunks.length, 8);
  const response = U.respond(work, chunks, positions);
  const v = U.verify({ beacon, regRoot: reg.root, regProof, requester: unregistered.id, commitment: U.commitment(chunks), root: work.root, positions, response, d: 4 });
  assert.equal(v.ok, false);
  assert.equal(v.reason, 'unregistered');
});

test('verify: cross-chunk sequential dependency breaks if a preceding leaf is altered', () => {
  const chunks = U.fragment(SEED, 'task-1', 32, 64);
  const C = U.commitment(chunks);
  const work = U.solve(beacon, key.id, chunks, 4);
  const positions = [5];
  const response = U.respond(work, chunks, positions);
  response[0].prevLeaf = '00'.repeat(32);
  const v = U.verify({ beacon, requester: key.id, commitment: C, root: work.root, positions, response, d: 4 });
  assert.equal(v.ok, false);
  assert.equal(v.reason, 'work');
});

test('verify: the work is bound to the requester key and beacon and cannot be reused', () => {
  const chunks = U.fragment(SEED, 'task-1', 32, 64);
  const work = U.solve(beacon, key.id, chunks, 4);
  const positions = U.challenge(U.rng(2), chunks.length, 8);
  const response = U.respond(work, chunks, positions);
  assert.equal(U.verify({ beacon, requester: other.id, commitment: U.commitment(chunks), root: work.root, positions, response, d: 4 }).ok, false);
  assert.equal(U.verify({ beacon: U.beacon(SEED, 8), requester: key.id, commitment: U.commitment(chunks), root: work.root, positions, response, d: 4 }).ok, false);
});

test('verify: storage mismatch requires a signed storage receipt to prove fault against a storage node', () => {
  const chunks = U.fragment(SEED, 'task-1', 32, 64);
  const C = U.commitment(chunks);
  const storage = U.nodeKey(SEED, 'storage-bad');
  const tampered = chunks.map((c, i) => (i === 5 ? Buffer.alloc(64, 1) : c));
  const work = U.solve(beacon, key.id, tampered, 4);
  const positions = [5, 9];

  // Without a signed storage receipt, mismatch cannot blame a storage node
  const unprov = U.verify({ beacon, requester: key.id, taskId: 'task-1', commitment: C, root: work.root, positions, response: U.respond(work, tampered, positions), d: 4 });
  assert.equal(unprov.ok, false);
  assert.equal(unprov.reason, 'unproven-mismatch');
  assert.equal(unprov.provableFault, false);

  // With the storage node's signature over the bad chunk, fault is cryptographically provable
  const receipts = tampered.map((c, i) => U.signStorageChunk(storage, 'task-1', i, c));
  const prov = U.verify({ beacon, requester: key.id, taskId: 'task-1', commitment: C, root: work.root, positions, response: U.respond(work, tampered, positions, receipts), d: 4 });
  assert.equal(prov.ok, false);
  assert.equal(prov.reason, 'fragment-mismatch');
  assert.equal(prov.provableFault, true);
  assert.equal(prov.storageNode, storage.id);
});

test('cheating: computing only part of the leaves is caught at the rate f^s', () => {
  const chunks = U.fragment(SEED, 'task-1', 64, 16);
  const C = U.commitment(chunks);
  const rand = U.rng(3);
  let passed = 0;
  const trials = 400;
  for (let t = 0; t < trials; t++) {
    const work = U.cheatSolve(beacon, key.id, chunks, 1, 0.9, rand);
    const positions = U.challenge(rand, chunks.length, 8);
    if (U.verify({ beacon, requester: key.id, commitment: C, root: work.root, positions, response: U.respond(work, chunks, positions), d: 1 }).ok) passed++;
  }
  const expected = U.passProbability(64, Math.round(0.9 * 64), 8);
  assert.ok(Math.abs(passed / trials - expected) < 0.08, `passed ${passed / trials} expected ${expected}`);
});

test('cheating never pays: the expected cost of a ticket is lowest for honest work', () => {
  for (const s of [4, 8, 16]) {
    const honest = U.expectedTicketCost(1024, 1024, s);
    for (const computed of [512, 900, 1000, 1023]) assert.ok(U.expectedTicketCost(1024, computed, s) >= honest);
  }
});

test('verifiers and relay peers: drawn from beacon and regRoot among distinct operators', () => {
  const all = nodes(12);
  const chosen = U.assignVerifiers(beacon, reg.root, key.id, all, 5);
  assert.equal(chosen.length, 5);
  assert.equal(new Set(chosen.map((n) => n.operator)).size, 5);
  assert.deepEqual(U.assignVerifiers(beacon, reg.root, key.id, all, 5).map((n) => n.id), chosen.map((n) => n.id));
  assert.notDeepEqual(U.assignVerifiers(beacon, reg.root, other.id, all, 5).map((n) => n.id), chosen.map((n) => n.id));

  const relays = U.assignRelayPeers(beacon, reg.root, key.id, all, 2);
  assert.equal(relays.length, 2);
  assert.equal(new Set(relays.map((n) => n.operator)).size, 2);
});

test('three verifiers, each with its own challenge: honest work passes all three', () => {
  const chunks = U.fragment(SEED, 'task-1', 256, 64);
  const work = U.solve(beacon, key.id, chunks, 16);
  const r = U.verifyBy(nodes(3), { beacon, regRoot: reg.root, regProof, requester: key.id, commitment: U.commitment(chunks), root: work.root, chunkCount: chunks.length, d: 16, s: 8, seed: 5 }, (positions) => U.respond(work, chunks, positions));
  assert.equal(r.passed, 3);
  assert.ok(r.hashes < work.hashes / 3, `three verifications ${r.hashes} vs work ${work.hashes}`);
});

test('three independent challenges make cheating pass at about f^(3s)', () => {
  const p1 = U.passProbability(64, 58, 8);
  assert.ok(Math.abs(U.passProbability(64, 58, 8, 3) - p1 ** 3) < 1e-12);
  for (const s of [4, 8]) {
    const honest = U.expectedTicketCost(1024, 1024, s, 3);
    for (const computed of [512, 1000, 1023]) assert.ok(U.expectedTicketCost(1024, computed, s, 3) >= honest);
  }
});

test('tickets: valid only with three distinct assigned operators; rejects off-draw colluders and malformed inputs', () => {
  const all = nodes(10);
  const assigned = U.assignVerifiers(beacon, reg.root, key.id, all, 5);
  const unassigned = all.filter((n) => !assigned.some((a) => a.id === n.id));
  const ledger = new U.TicketLedger(all.map((n) => ({ id: n.id, operator: n.operator })), 3);

  const t = U.ticket(assigned.slice(0, 3), 7, 'token-secret-1', assigned);
  assert.equal(ledger.redeem(t, 7, assigned).ok, true);
  assert.equal(ledger.redeem(t, 7, assigned).reason, 'spent');

  // Off-draw colluding operators (even if trusted nodes in the network) cannot mint a valid ticket
  const colluding = U.ticket(unassigned.slice(0, 3), 7, 'token-secret-collude', unassigned);
  assert.equal(ledger.redeem(colluding, 7, assigned).reason, 'unassigned-verifiers');

  const sneaky = U.ticket(unassigned.slice(0, 3), 7, 'token-secret-sneaky', assigned);
  assert.equal(ledger.redeem(sneaky, 7, assigned).reason, 'threshold');

  // Under threshold, same operator, expired, and malformed attestations fail safely without throwing
  assert.equal(ledger.redeem(U.ticket(assigned.slice(0, 2), 7, 'token-secret-2', assigned), 7, assigned).reason, 'threshold');
  const sameOperator = [assigned[0], { ...assigned[1], operator: assigned[0].operator }, assigned[2]];
  const ledger2 = new U.TicketLedger(sameOperator.map((n) => ({ id: n.id, operator: n.operator })), 3);
  assert.equal(ledger2.redeem(U.ticket(sameOperator, 7, 'token-secret-3', assigned), 7, assigned).reason, 'threshold');
  assert.equal(ledger.redeem(U.ticket(assigned.slice(0, 3), 7, 'token-secret-4', assigned), 9, assigned).reason, 'expired');
  assert.equal(ledger.redeem({ epoch: 7, nullifier: 'abc', verifierSetHash: U.verifierSetHash(assigned), attestations: [{ issuer: 'bad-key', sig: 'zz' }] }, 7, assigned).reason, 'threshold');
  assert.equal(ledger.redeem(null, 7, assigned).reason, 'invalid');
});

test('difficulty: published per epoch, rises with load, and never beyond what a reference phone can do', () => {
  const p = { base: 8, min: 4, max: 64 };
  assert.equal(U.difficulty(0.5, p), 8);
  assert.equal(U.difficulty(2, p), 16);
  assert.equal(U.difficulty(1000, p), 64);
});
