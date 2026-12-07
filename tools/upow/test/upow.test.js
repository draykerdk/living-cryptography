'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const U = require('../upow');

const SEED = 'test';
const key = U.requesterKey(SEED, 'alice');
const other = U.requesterKey(SEED, 'bob');
const beacon = U.beacon(SEED, 7);

test('assignment: the task comes from the beacon and the requester key, not from the requester\'s choice', () => {
  const a = U.assignTask(beacon, key.id, 1000);
  assert.equal(a, U.assignTask(beacon, key.id, 1000));
  assert.ok(a >= 0 && a < 1000);
  assert.notEqual(U.assignTask(U.beacon(SEED, 8), key.id, 1000), a);
  const spread = new Set(Array.from({ length: 50 }, (_, i) => U.assignTask(beacon, U.requesterKey(SEED, 'r' + i).id, 1000)));
  assert.ok(spread.size > 40);
});

test('fragment: deterministic, chunked, and committed to by a plain Merkle root published at storage time', () => {
  const f = U.fragment(SEED, 'task-1', 16, 64);
  assert.equal(f.length, 16);
  assert.equal(f[0].length, 64);
  assert.deepEqual(U.fragment(SEED, 'task-1', 16, 64), f);
  assert.match(U.commitment(f), /^[0-9a-f]{64}$/);
});

test('solve and verify: an honest solution passes, and verifying costs s/L of the work', () => {
  const chunks = U.fragment(SEED, 'task-1', 256, 64);
  const C = U.commitment(chunks);
  const work = U.solve(key.id, chunks, 16);
  const positions = U.challenge(U.rng(1), chunks.length, 8);
  const response = U.respond(work, chunks, positions);
  const v = U.verify({ requester: key.id, commitment: C, root: work.root, positions, response, d: 16 });
  assert.equal(v.ok, true);
  // keyed leaves (L·d) and their tree (L−1), plus the plain tree of the fragment (L + L−1)
  assert.equal(work.hashes, 256 * 16 + 255 + 511);
  assert.ok(v.hashes < work.hashes / 10, `verify ${v.hashes} vs work ${work.hashes}`);
});

test('verify: the work is bound to the requester key and cannot be handed to someone else', () => {
  const chunks = U.fragment(SEED, 'task-1', 32, 64);
  const work = U.solve(key.id, chunks, 4);
  const positions = U.challenge(U.rng(2), chunks.length, 8);
  const response = U.respond(work, chunks, positions);
  const v = U.verify({ requester: other.id, commitment: U.commitment(chunks), root: work.root, positions, response, d: 4 });
  assert.equal(v.ok, false);
});

test('verify: a chunk that does not match the published commitment is evidence against the storage node', () => {
  const chunks = U.fragment(SEED, 'task-1', 32, 64);
  const C = U.commitment(chunks);
  const tampered = chunks.map((c, i) => (i === 5 ? Buffer.alloc(64, 1) : c));
  const work = U.solve(key.id, tampered, 4);
  const positions = [5, 9];
  const v = U.verify({ requester: key.id, commitment: C, root: work.root, positions, response: U.respond(work, tampered, positions), d: 4 });
  assert.equal(v.ok, false);
  assert.equal(v.reason, 'fragment-mismatch');
});

test('cheating: computing only part of the leaves is caught at the rate f^s', () => {
  const chunks = U.fragment(SEED, 'task-1', 64, 16);
  const C = U.commitment(chunks);
  const rand = U.rng(3);
  let passed = 0;
  const trials = 400;
  for (let t = 0; t < trials; t++) {
    const work = U.cheatSolve(key.id, chunks, 1, 0.9, rand);
    const positions = U.challenge(rand, chunks.length, 8);
    if (U.verify({ requester: key.id, commitment: C, root: work.root, positions, response: U.respond(work, chunks, positions), d: 1 }).ok) passed++;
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

function nodes(n) {
  return Array.from({ length: n }, (_, i) => ({ ...U.nodeKey(SEED, 'node ' + i), operator: 'operator-' + i }));
}

test('verifiers: drawn from the beacon among independent operators, never chosen by the requester', () => {
  const all = nodes(12);
  const chosen = U.assignVerifiers(beacon, key.id, all, 5);
  assert.equal(chosen.length, 5);
  assert.equal(new Set(chosen.map((n) => n.operator)).size, 5);
  assert.deepEqual(U.assignVerifiers(beacon, key.id, all, 5).map((n) => n.id), chosen.map((n) => n.id));
  assert.notDeepEqual(U.assignVerifiers(beacon, other.id, all, 5).map((n) => n.id), chosen.map((n) => n.id));
});

test('three verifiers, each with its own challenge: honest work passes all three', () => {
  const chunks = U.fragment(SEED, 'task-1', 256, 64);
  const work = U.solve(key.id, chunks, 16);
  const r = U.verifyBy(nodes(3), { requester: key.id, commitment: U.commitment(chunks), root: work.root, chunkCount: chunks.length, d: 16, s: 8, seed: 5 }, (positions) => U.respond(work, chunks, positions));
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

test('tickets: valid only with attestations from three distinct operators; one attempt; expires with its epoch', () => {
  // A ticket carries no requester key: redeeming it does not say who did the work.
  const all = nodes(5);
  const ledger = new U.TicketLedger(all.map((n) => ({ id: n.id, operator: n.operator })), 3);
  const t = U.ticket(all.slice(0, 3), 7, 'token-secret-1');
  assert.equal(ledger.redeem(t, 7).ok, true);
  assert.equal(ledger.redeem(t, 7).reason, 'spent');
  assert.equal(ledger.redeem(U.ticket(all.slice(0, 2), 7, 'token-secret-2'), 7).reason, 'threshold');
  const sameOperator = [all[0], { ...all[1], operator: all[0].operator }, all[2]];
  const ledger2 = new U.TicketLedger(sameOperator.map((n) => ({ id: n.id, operator: n.operator })), 3);
  assert.equal(ledger2.redeem(U.ticket(sameOperator, 7, 'token-secret-3'), 7).reason, 'threshold');
  assert.equal(ledger.redeem(U.ticket(all.slice(0, 3), 7, 'token-secret-4'), 9).reason, 'expired');
  const impostors = [U.nodeKey(SEED, 'x'), U.nodeKey(SEED, 'y'), U.nodeKey(SEED, 'z')];
  assert.equal(ledger.redeem(U.ticket(impostors, 7, 'token-secret-5'), 7).reason, 'threshold');
});

test('difficulty: published per epoch, rises with load, and never beyond what a reference phone can do', () => {
  const p = { base: 8, min: 4, max: 64 };
  assert.equal(U.difficulty(0.5, p), 8);
  assert.equal(U.difficulty(2, p), 16);
  assert.equal(U.difficulty(1000, p), 64);
});
