'use strict';

// Reference model of the uPOW admission ticket (docs/upow.md, living-cryptography#1).
// Only node:crypto. Everything a real deployment draws at random or receives from other
// parties (the public beacon, the pre-epoch registration root, the fragments held by
// storage nodes, the requester's and the nodes' keys) is derived here from a seed, so
// every run can be repeated exactly. This is a model to reason and measure with, not
// software to deploy.

const crypto = require('node:crypto');

const DOMAIN = 'upow/v0';
const ZERO_LEAF = Buffer.alloc(32, 0);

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
const SPKI_ED25519 = Buffer.from('302a300506032b6570032100', 'hex');

function ed25519(seed, label, purpose) {
  const raw = sha256(`${DOMAIN}/model/${purpose}/${seed}/${label}`);
  const privateKey = crypto.createPrivateKey({ key: Buffer.concat([PKCS8_ED25519, raw]), format: 'der', type: 'pkcs8' });
  const pub = crypto.createPublicKey(privateKey).export({ format: 'der', type: 'spki' }).subarray(-32);
  return { id: 'ed25519:' + pub.toString('hex'), privateKey };
}

function verifySig(keyId, body, sigHex) {
  try {
    if (typeof keyId !== 'string' || !/^ed25519:[0-9a-f]{64}$/.test(keyId)) return false;
    if (typeof sigHex !== 'string' || !/^[0-9a-f]{128}$/.test(sigHex)) return false;
    const pub = crypto.createPublicKey({ key: Buffer.concat([SPKI_ED25519, Buffer.from(keyId.slice(8), 'hex')]), format: 'der', type: 'spki' });
    return crypto.verify(null, body, pub, Buffer.from(sigHex, 'hex'));
  } catch (_) {
    return false;
  }
}

// The requester's ephemeral key: committed in epoch e-1 before beacon(e) is revealed.
const requesterKey = (seed, label) => ed25519(seed, label, 'requester');
const nodeKey = (seed, label) => ed25519(seed, label, 'node');

// Stand-in for a public randomness beacon run by independent operators (a threshold
// beacon in a real deployment): nobody can predict it before the epoch starts.
function beacon(seed, epoch) {
  return sha256(`${DOMAIN}/beacon\n${seed}\n${epoch}`).toString('hex');
}

function tree(leaves) {
  if (!leaves.length) throw new Error('tree: empty leaves');
  const levels = [leaves];
  let hashes = 0;
  while (levels[levels.length - 1].length > 1) {
    const prev = levels[levels.length - 1];
    const next = [];
    for (let i = 0; i < prev.length; i += 2) {
      const right = i + 1 < prev.length ? prev[i + 1] : prev[i];
      next.push(sha256(`${DOMAIN}/node`, prev[i], right));
      hashes++;
    }
    levels.push(next);
  }
  return { levels, root: levels[levels.length - 1][0].toString('hex'), hashes };
}

function path(levels, index) {
  const out = [];
  for (let l = 0, i = index; l < levels.length - 1; l++, i >>= 1) {
    const siblingIndex = i ^ 1;
    const sibling = siblingIndex < levels[l].length ? levels[l][siblingIndex] : levels[l][i];
    out.push(sibling.toString('hex'));
  }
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

// Pre-epoch registration commitment (commit-then-beacon): requesters commit their
// ephemeral requesterId in epoch e-1 BEFORE beacon(e) is revealed, preventing an
// attacker from grinding ephemeral keys to choose tasks, verifiers or relay peers.
function regLeaf(requesterId) {
  return sha256(`${DOMAIN}/reg\n${requesterId}`);
}

function buildRegistration(requesterIds) {
  const unique = [...new Set(requesterIds)].sort();
  const t = tree(unique.map(regLeaf));
  return {
    root: t.root,
    ids: unique,
    prove(requesterId) {
      const idx = unique.indexOf(requesterId);
      if (idx < 0) throw new Error('registration: requester not pre-committed');
      return { index: idx, path: path(t.levels, idx) };
    },
  };
}

function verifyRegistration(requesterId, regRoot, proof) {
  if (!proof || !Number.isSafeInteger(proof.index) || proof.index < 0 || !Array.isArray(proof.path)) return false;
  try {
    return rootFromPath(regLeaf(requesterId), proof.index, proof.path).root === regRoot;
  } catch (_) {
    return false;
  }
}

// Which task a pre-committed requester gets. Binding regRoot + beacon prevents post-beacon grinding.
function assignTask(beaconHex, regRoot, requesterId, taskCount) {
  const h = sha256(`${DOMAIN}/assign\n${beaconHex}\n${regRoot}\n${requesterId}`);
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

const plainLeaf = (chunk) => sha256(`${DOMAIN}/leaf`, chunk);

// The commitment storage nodes publish when they store a fragment.
function commitment(chunks) {
  return tree(chunks.map(plainLeaf)).root;
}

// Signed storage receipt: when a storage node serves a chunk for audit, it signs the chunk
// so a mismatch against the published commitment is provable evidence against that storage node
// (preventing malicious requesters from framing honest storage nodes).
function storageReceiptBody(taskId, index, chunk) {
  return Buffer.concat([Buffer.from(`${DOMAIN}/storage-receipt\n${taskId}\n${index}\n`), plainLeaf(chunk)]);
}

function signStorageChunk(storageNode, taskId, index, chunk) {
  return {
    storageNode: storageNode.id,
    sig: crypto.sign(null, storageReceiptBody(taskId, index, chunk), storageNode.privateKey).toString('hex'),
  };
}

function verifyStorageChunk(receipt, taskId, index, chunk) {
  if (!receipt) return false;
  return verifySig(receipt.storageNode, storageReceiptBody(taskId, index, chunk), receipt.sig);
}

// One sequentially chained keyed leaf: depends on beacon, requesterId, chunk index,
// the previous keyed leaf (ZERO_LEAF for index 0) and chunk_i, iterated d times.
// Cross-chunk sequential dependency eliminates L-way GPU parallelization across chunks
// while keeping per-challenge verification at O(d + log L).
function keyedLeaf(beaconHex, requesterId, index, prevLeaf, chunk, d) {
  let x = sha256(`${DOMAIN}/keyed\n${beaconHex}\n${requesterId}\n${index}\n`, prevLeaf, chunk);
  for (let k = 1; k < d; k++) x = sha256(x);
  return x;
}

function finish(keyedLeaves, chunks, leafHashes) {
  const keyed = tree(keyedLeaves);
  const plain = tree(chunks.map(plainLeaf));
  return { root: keyed.root, keyed: keyed.levels, plain: plain.levels, hashes: leafHashes + keyed.hashes + chunks.length + plain.hashes };
}

function solve(beaconHex, requesterId, chunks, d) {
  const leaves = [];
  let prev = ZERO_LEAF;
  for (let i = 0; i < chunks.length; i++) {
    prev = keyedLeaf(beaconHex, requesterId, i, prev, chunks[i], d);
    leaves.push(prev);
  }
  return finish(leaves, chunks, chunks.length * d);
}

// A cheater computes only a fraction f of the keyed leaves (substituting random values for
// the rest) and tries to pass random verification challenges.
function cheatSolve(beaconHex, requesterId, chunks, d, f, rand) {
  const computed = new Set(challenge(rand, chunks.length, Math.round(f * chunks.length)));
  const leaves = [];
  let prev = ZERO_LEAF;
  for (let i = 0; i < chunks.length; i++) {
    const leaf = computed.has(i) ? keyedLeaf(beaconHex, requesterId, i, prev, chunks[i], d) : sha256(`made up ${rand()}`);
    leaves.push(leaf);
    prev = leaf;
  }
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

function respond(work, chunks, positions, receipts = null) {
  return positions.map((i) => ({
    chunk: chunks[i].toString('hex'),
    plainPath: path(work.plain, i),
    keyedPath: path(work.keyed, i),
    prevLeaf: i === 0 ? ZERO_LEAF.toString('hex') : work.keyed[0][i - 1].toString('hex'),
    prevKeyedPath: i === 0 ? [] : path(work.keyed, i - 1),
    receipt: receipts ? receipts[i] : null,
  }));
}

// What a verifying node does:
// 1. If a registration proof is supplied, checks the requester pre-committed before beacon(e).
// 2. For each challenged position i, verifies chunk_i against the published fragment commitment,
//    verifies prevLeaf against the requester's committed Merkle root (for i > 0), and
//    recomputes keyedLeaf(i) to verify it leads to root.
function verify({ beacon: beaconHex, regRoot, regProof, requester, taskId, commitment: C, root, positions, response, d }) {
  let hashes = 0;
  if (regRoot && !verifyRegistration(requester, regRoot, regProof)) {
    return { ok: false, reason: 'unregistered', hashes };
  }
  for (let k = 0; k < positions.length; k++) {
    const i = positions[k];
    const r = response[k];
    if (!r || typeof r.chunk !== 'string' || !Array.isArray(r.plainPath) || !Array.isArray(r.keyedPath)) {
      return { ok: false, reason: 'incomplete', hashes };
    }
    const chunk = Buffer.from(r.chunk, 'hex');
    const plain = rootFromPath(plainLeaf(chunk), i, r.plainPath);
    hashes += 1 + plain.hashes;
    if (plain.root !== C) {
      const provableFault = Boolean(taskId !== undefined && r.receipt && verifyStorageChunk(r.receipt, taskId, i, chunk));
      return {
        ok: false,
        reason: provableFault ? 'fragment-mismatch' : 'unproven-mismatch',
        position: i,
        provableFault,
        storageNode: provableFault ? r.receipt.storageNode : null,
        hashes,
      };
    }
    let prevLeaf = ZERO_LEAF;
    if (i > 0) {
      if (typeof r.prevLeaf !== 'string' || !/^[0-9a-f]{64}$/.test(r.prevLeaf) || !Array.isArray(r.prevKeyedPath)) {
        return { ok: false, reason: 'incomplete', hashes };
      }
      prevLeaf = Buffer.from(r.prevLeaf, 'hex');
      const prevCheck = rootFromPath(prevLeaf, i - 1, r.prevKeyedPath);
      hashes += prevCheck.hashes;
      if (prevCheck.root !== root) return { ok: false, reason: 'work', position: i, hashes };
    }
    const keyed = rootFromPath(keyedLeaf(beaconHex, requester, i, prevLeaf, chunk, d), i, r.keyedPath);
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

function rankDistinctOperators(purpose, beaconHex, regRoot, requesterId, nodes, count) {
  const ranked = nodes
    .map((n) => ({ n, rank: sha256(`${DOMAIN}/${purpose}\n${beaconHex}\n${regRoot}\n${requesterId}\n${n.id}`).toString('hex') }))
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

// The verifiers of one pre-committed requester's work: drawn from the beacon among nodes
// of distinct operators, never chosen by the requester.
function assignVerifiers(beaconHex, regRoot, requesterId, nodes, count) {
  return rankDistinctOperators('verifier', beaconHex, regRoot, requesterId, nodes, count);
}

// Two-neighbor Hydra relay assignment: each connection relays/verifies packets for two
// beacon-assigned independent peers, preventing attackers from choosing whom they eclipse.
function assignRelayPeers(beaconHex, regRoot, requesterId, nodes, count = 2) {
  return rankDistinctOperators('relay', beaconHex, regRoot, requesterId, nodes, count);
}

function verifierSetHash(verifiers) {
  return sha256(`${DOMAIN}/verifier-set\n${verifiers.map((v) => v.id).sort().join('\n')}`).toString('hex');
}

// Each verifier draws its own s positions, independently of the others, and checks them.
function verifyBy(verifiers, { beacon: beaconHex, regRoot, regProof, requester, taskId, commitment: C, root, chunkCount, d, s, seed }, answer) {
  let passed = 0;
  let hashes = 0;
  for (let k = 0; k < verifiers.length; k++) {
    const positions = challenge(rng(seed * 1009 + k), chunkCount, s);
    const r = verify({ beacon: beaconHex, regRoot, regProof, requester, taskId, commitment: C, root, positions, response: answer(positions), d });
    hashes += r.hashes;
    if (r.ok) passed++;
  }
  return { passed, hashes };
}

// Tickets. Valid only with attestations from at least three distinct operators belonging
// to the assigned verifier set drawn for this epoch.
function ticketBody(epoch, nullifier, setHash) {
  return Buffer.from(`${DOMAIN}/ticket\n${epoch}\n${nullifier}\n${setHash}`);
}

function ticket(attestingNodes, epoch, tokenSecret, assignedVerifiers = attestingNodes) {
  const nullifier = sha256(`${DOMAIN}/nullifier\n${tokenSecret}`).toString('hex');
  const setHash = verifierSetHash(assignedVerifiers);
  const attestations = attestingNodes.map((n) => ({
    issuer: n.id,
    sig: crypto.sign(null, ticketBody(epoch, nullifier, setHash), n.privateKey).toString('hex'),
  }));
  return { epoch, nullifier, verifierSetHash: setHash, attestations };
}

class TicketLedger {
  // trusted: [{ id, operator }] of the nodes allowed to attest.
  constructor(trusted, threshold = 3, overlap = 1) {
    this.operatorOf = new Map(trusted.map((t) => [t.id, t.operator]));
    this.threshold = threshold;
    this.overlap = overlap;
    this.spent = new Set();
  }

  // If expectedVerifiers is supplied, every attester must belong to that assigned committee
  // AND match ticket.verifierSetHash, preventing arbitrary off-draw colluding operators from
  // minting tickets.
  redeem(t, epoch, expectedVerifiers = null) {
    if (!t || !Number.isSafeInteger(t.epoch) || typeof t.nullifier !== 'string' || typeof t.verifierSetHash !== 'string') {
      return { ok: false, reason: 'invalid' };
    }
    let allowedSet = null;
    if (expectedVerifiers) {
      if (t.verifierSetHash !== verifierSetHash(expectedVerifiers)) return { ok: false, reason: 'unassigned-verifiers' };
      allowedSet = new Set(expectedVerifiers.map((v) => v.id));
    }
    const operators = new Set();
    for (const a of t.attestations || []) {
      if (!a || typeof a.issuer !== 'string' || typeof a.sig !== 'string') continue;
      if (allowedSet && !allowedSet.has(a.issuer)) continue;
      const operator = this.operatorOf.get(a.issuer);
      if (operator === undefined) continue;
      if (verifySig(a.issuer, ticketBody(t.epoch, t.nullifier, t.verifierSetHash), a.sig)) operators.add(operator);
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
  DOMAIN, ZERO_LEAF, rng, requesterKey, nodeKey, beacon,
  buildRegistration, verifyRegistration, assignTask,
  fragment, commitment, signStorageChunk, verifyStorageChunk,
  solve, cheatSolve, challenge, respond, verify,
  passProbability, expectedTicketCost,
  assignVerifiers, assignRelayPeers, verifierSetHash, verifyBy,
  ticket, TicketLedger, difficulty,
};
