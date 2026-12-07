'use strict';

// Reference model of the uPOW admission ticket (docs/upow.md, living-cryptography#1).
// Only node:crypto. Everything a real deployment draws at random or receives from other
// parties (the public beacon, the fragments held by storage nodes, the requester's and the
// nodes' keys) is derived here from a seed, so every run can be repeated exactly. This is a
// model to reason and measure with, not an implementation to deploy.

const crypto = require('node:crypto');

const DOMAIN = 'upow/v0';

function sha256(...parts) {
  const h = crypto.createHash('sha256');
  for (const p of parts) h.update(typeof p === 'string' ? Buffer.from(p) : p);
  return h.digest();
}

// mulberry32: a small seeded generator, for the model's own random choices.
function rng(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const PKCS8_ED25519 = Buffer.from('302e020100300506032b657004220420', 'hex');
function ed25519(seed, label, purpose) {
  const raw = sha256(`${DOMAIN}/model/${purpose}/${seed}/${label}`);
  const privateKey = crypto.createPrivateKey({ key: Buffer.concat([PKCS8_ED25519, raw]), format: 'der', type: 'pkcs8' });
  const pub = crypto.createPublicKey(privateKey).export({ format: 'der', type: 'spki' }).subarray(-32);
  return { id: 'ed25519:' + pub.toString('hex'), privateKey };
}

// The requester's ephemeral key: one per attempt, or per short session.
const requesterKey = (seed, label) => ed25519(seed, label, 'requester');
const nodeKey = (seed, label) => ed25519(seed, label, 'node');

// Stand-in for a public randomness beacon run by independent operators (a threshold
// beacon in a real deployment): nobody can predict it before the epoch starts.
function beacon(seed, epoch) {
  return sha256(`${DOMAIN}/beacon\n${seed}\n${epoch}`).toString('hex');
}

// Which task a requester gets. The "global random queue" exists only as this rule: no
// server hands out tasks, and no requester chooses its own.
function assignTask(beaconHex, requesterId, taskCount) {
  const h = sha256(`${DOMAIN}/assign\n${beaconHex}\n${requesterId}`);
  return Number(h.readBigUInt64BE(0) % BigInt(taskCount));
}

// Stand-in for an encrypted fragment held by storage nodes: bytes that look random. The
// requester never holds a key that opens it.
function fragment(seed, taskId, chunkCount, chunkSize) {
  if (chunkCount < 2 || (chunkCount & (chunkCount - 1)) !== 0) throw new Error('fragment: chunk count must be a power of two');
  const chunks = [];
  for (let i = 0; i < chunkCount; i++) {
    const parts = [];
    for (let j = 0; parts.length * 32 < chunkSize; j++) parts.push(sha256(`${DOMAIN}/fragment\n${seed}\n${taskId}\n${i}\n${j}`));
    chunks.push(Buffer.concat(parts).subarray(0, chunkSize));
  }
  return chunks;
}

function tree(leaves) {
  const levels = [leaves];
  let hashes = 0;
  while (levels[levels.length - 1].length > 1) {
    const prev = levels[levels.length - 1];
    const next = [];
    for (let i = 0; i < prev.length; i += 2) { next.push(sha256(`${DOMAIN}/node`, prev[i], prev[i + 1])); hashes++; }
    levels.push(next);
  }
  return { levels, root: levels[levels.length - 1][0].toString('hex'), hashes };
}

function path(levels, index) {
  const out = [];
  for (let l = 0, i = index; l < levels.length - 1; l++, i >>= 1) out.push(levels[l][i ^ 1].toString('hex'));
  return out;
}

function rootFromPath(leaf, index, siblings) {
  let h = leaf;
  let hashes = 0;
  for (let l = 0, i = index; l < siblings.length; l++, i >>= 1) {
    const s = Buffer.from(siblings[l], 'hex');
    h = (i & 1) ? sha256(`${DOMAIN}/node`, s, h) : sha256(`${DOMAIN}/node`, h, s);
    hashes++;
  }
  return { root: h.toString('hex'), hashes };
}

const plainLeaf = (chunk) => sha256(`${DOMAIN}/leaf`, chunk);

// The commitment storage nodes publish when they store a fragment.
function commitment(chunks) {
  return tree(chunks.map(plainLeaf)).root;
}

// One keyed leaf: d chained hashes over the chunk, bound to the requester's key, so the
// work cannot be handed to someone else and cannot be done before the task is known.
function keyedLeaf(requesterId, index, chunk, d) {
  let x = sha256(`${DOMAIN}/keyed\n${requesterId}\n${index}\n`, chunk);
  for (let k = 1; k < d; k++) x = sha256(x);
  return x;
}

function finish(keyedLeaves, chunks, leafHashes) {
  const keyed = tree(keyedLeaves);
  const plain = tree(chunks.map(plainLeaf));
  return { root: keyed.root, keyed: keyed.levels, plain: plain.levels, hashes: leafHashes + keyed.hashes + chunks.length + plain.hashes };
}

function solve(requesterId, chunks, d) {
  return finish(chunks.map((c, i) => keyedLeaf(requesterId, i, c, d)), chunks, chunks.length * d);
}

// A cheater computes a fraction f of the keyed leaves and makes up the rest.
function cheatSolve(requesterId, chunks, d, f, rand) {
  const computed = new Set(challenge(rand, chunks.length, Math.round(f * chunks.length)));
  const leaves = chunks.map((c, i) => (computed.has(i) ? keyedLeaf(requesterId, i, c, d) : sha256(`made up ${rand()}`)));
  return finish(leaves, chunks, computed.size * d);
}

// s distinct positions, chosen by the verifier after the root is committed.
function challenge(rand, chunkCount, s) {
  const idx = Array.from({ length: chunkCount }, (_, i) => i);
  for (let i = 0; i < s; i++) {
    const j = i + Math.floor(rand() * (chunkCount - i));
    [idx[i], idx[j]] = [idx[j], idx[i]];
  }
  return idx.slice(0, s).sort((a, b) => a - b);
}

function respond(work, chunks, positions) {
  return positions.map((i) => ({ chunk: chunks[i].toString('hex'), plainPath: path(work.plain, i), keyedPath: path(work.keyed, i) }));
}

// What a verifying node does: for each position, the chunk must belong to the fragment the
// storage node committed to, and the keyed leaf recomputed from it must lead to the root.
function verify({ requester, commitment: C, root, positions, response, d }) {
  let hashes = 0;
  for (let k = 0; k < positions.length; k++) {
    const i = positions[k];
    const r = response[k];
    if (!r) return { ok: false, reason: 'incomplete', hashes };
    const chunk = Buffer.from(r.chunk, 'hex');
    const plain = rootFromPath(plainLeaf(chunk), i, r.plainPath);
    hashes += 1 + plain.hashes;
    if (plain.root !== C) return { ok: false, reason: 'fragment-mismatch', position: i, hashes };
    const keyed = rootFromPath(keyedLeaf(requester, i, chunk, d), i, r.keyedPath);
    hashes += d + keyed.hashes;
    if (keyed.root !== root) return { ok: false, reason: 'work', position: i, hashes };
  }
  return { ok: true, hashes };
}

// Probability that a cheater who computed only some leaves passes: each of v verifiers
// draws s positions without replacement, independently, and every position must fall among
// the computed leaves.
function passProbability(chunkCount, computed, s, verifiers = 1) {
  let p = 1;
  for (let i = 0; i < s; i++) p *= Math.max(0, computed - i) / (chunkCount - i);
  return p ** verifiers;
}

// Expected number of keyed leaves computed per ticket obtained, cheating or not.
function expectedTicketCost(chunkCount, computed, s, verifiers = 1) {
  const p = passProbability(chunkCount, computed, s, verifiers);
  return p === 0 ? Infinity : computed / p;
}

// The verifiers of one requester's work: drawn from the beacon among nodes of distinct
// operators, so neither the requester nor any one node picks them.
function assignVerifiers(beaconHex, requesterId, nodes, count) {
  const ranked = nodes
    .map((n) => ({ n, rank: sha256(`${DOMAIN}/verifier\n${beaconHex}\n${requesterId}\n${n.id}`).toString('hex') }))
    .sort((a, b) => (a.rank < b.rank ? -1 : 1));
  const out = [];
  const operators = new Set();
  for (const { n } of ranked) {
    if (operators.has(n.operator)) continue;
    operators.add(n.operator);
    out.push(n);
    if (out.length === count) break;
  }
  return out;
}

// Each verifier draws its own s positions, independently of the others, and checks them.
// answer(positions) is the requester's response to that verifier.
function verifyBy(verifiers, { requester, commitment: C, root, chunkCount, d, s, seed }, answer) {
  let passed = 0;
  let hashes = 0;
  for (let k = 0; k < verifiers.length; k++) {
    const positions = challenge(rng(seed * 1009 + k), chunkCount, s);
    const r = verify({ requester, commitment: C, root, positions, response: answer(positions), d });
    hashes += r.hashes;
    if (r.ok) passed++;
  }
  return { passed, hashes };
}

// Tickets. A ticket is valid with attestations from at least three nodes of distinct
// operators, the same threshold the network uses to accept modules and veto-chain entries,
// so that no single node can admit or block anyone. Stand-in: each attestation is a plain
// signature over the epoch and a nullifier. A real deployment issues it blind (privacy-pass
// style, as a threshold blind signature), so that the nodes that checked the work cannot
// link the ticket to the attempt it is later spent on.
function ticketBody(epoch, nullifier) {
  return Buffer.from(`${DOMAIN}/ticket\n${epoch}\n${nullifier}`);
}

function ticket(attestingNodes, epoch, tokenSecret) {
  const nullifier = sha256(`${DOMAIN}/nullifier\n${tokenSecret}`).toString('hex');
  const attestations = attestingNodes.map((n) => ({ issuer: n.id, sig: crypto.sign(null, ticketBody(epoch, nullifier), n.privateKey).toString('hex') }));
  return { epoch, nullifier, attestations };
}

const SPKI_ED25519 = Buffer.from('302a300506032b6570032100', 'hex');

class TicketLedger {
  // trusted: [{ id, operator }] of the nodes allowed to attest.
  constructor(trusted, threshold = 3, overlap = 1) {
    this.operatorOf = new Map(trusted.map((t) => [t.id, t.operator]));
    this.threshold = threshold;
    this.overlap = overlap;
    this.spent = new Set();
  }

  redeem(t, epoch) {
    const operators = new Set();
    for (const a of t.attestations || []) {
      const operator = this.operatorOf.get(a.issuer);
      if (operator === undefined) continue;
      const pub = crypto.createPublicKey({ key: Buffer.concat([SPKI_ED25519, Buffer.from(a.issuer.slice(8), 'hex')]), format: 'der', type: 'spki' });
      if (crypto.verify(null, ticketBody(t.epoch, t.nullifier), pub, Buffer.from(a.sig, 'hex'))) operators.add(operator);
    }
    if (operators.size < this.threshold) return { ok: false, reason: 'threshold' };
    if (epoch < t.epoch || epoch - t.epoch > this.overlap) return { ok: false, reason: 'expired' };
    if (this.spent.has(t.nullifier)) return { ok: false, reason: 'spent' };
    this.spent.add(t.nullifier);
    return { ok: true };
  }
}

// Difficulty (hash iterations per leaf) for an epoch, from the load the shard measured
// (demand divided by capacity), published with the beacon. Bounded above by what a
// reference low-end phone does within the time a person can wait.
function difficulty(load, { base, min, max }) {
  return Math.min(max, Math.max(min, Math.round(base * Math.max(1, load))));
}

module.exports = {
  DOMAIN, rng, requesterKey, nodeKey, beacon, assignTask, fragment, commitment, solve, cheatSolve,
  challenge, respond, verify, passProbability, expectedTicketCost, assignVerifiers, verifyBy, ticket, TicketLedger, difficulty,
};
