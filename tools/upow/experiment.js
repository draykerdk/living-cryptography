#!/usr/bin/env node
'use strict';

// Runs the measurements reported in docs/upow.md, section 7. Deterministic: the same
// command prints the same bytes.
//
//   node experiment.js          tables
//   node experiment.js --json   the same numbers as JSON

const U = require('./upow');
const { ASSUMPTIONS, admitEpoch } = require('./admission');

const SEED = 'upow experiment';

// 1. Work against verification, with real sequential cross-chunk hashing: one honest ticket, three verifiers.
function cost() {
  const rows = [];
  const beaconHex = U.beacon(SEED, 1);
  for (const [chunks, d] of [[1024, 16], [1024, 64], [1024, 256]]) {
    const requester = U.requesterKey(SEED, `cost ${chunks} ${d}`);
    const reg = U.buildRegistration([requester.id]);
    const regProof = reg.prove(requester.id);
    const fragment = U.fragment(SEED, `cost ${chunks} ${d}`, chunks, 64);
    const work = U.solve(beaconHex, requester.id, fragment, d);
    const verifiers = Array.from({ length: 3 }, (_, i) => ({ ...U.nodeKey(SEED, `v${i}`), operator: `op${i}` }));
    const v = U.verifyBy(
      verifiers,
      { beacon: beaconHex, regRoot: reg.root, regProof, requester: requester.id, commitment: U.commitment(fragment), root: work.root, chunkCount: chunks, d, s: 8, seed: 11 },
      (pos) => U.respond(work, fragment, pos),
    );
    rows.push({ chunks, d, s: 8, verifiers: 3, passed: v.passed, requesterHashes: work.hashes, networkHashes: v.hashes, ratio: +(v.hashes / work.hashes).toFixed(4) });
  }
  return rows;
}

// 2. Cheating, measured: compute a fraction f of the leaves and see how often it passes.
function cheating() {
  const chunks = 64;
  const s = 8;
  const trials = 1000;
  const beaconHex = U.beacon(SEED, 2);
  const fragment = U.fragment(SEED, 'cheating', chunks, 16);
  const C = U.commitment(fragment);
  const requester = U.requesterKey(SEED, 'cheater');
  const rows = [];
  for (const f of [0.5, 0.9, 0.97]) {
    for (const verifiers of [1, 3]) {
      const rand = U.rng(Math.round(f * 1000) * 10 + verifiers);
      let passed = 0;
      for (let t = 0; t < trials; t++) {
        const work = U.cheatSolve(beaconHex, requester.id, fragment, 1, f, rand);
        let all = true;
        for (let k = 0; k < verifiers && all; k++) {
          const positions = U.challenge(rand, chunks, s);
          all = U.verify({ beacon: beaconHex, requester: requester.id, commitment: C, root: work.root, positions, response: U.respond(work, fragment, positions), d: 1 }).ok;
        }
        if (all) passed++;
      }
      const computed = Math.round(f * chunks);
      rows.push({ chunks, s, f, verifiers, trials, passed, measured: +(passed / trials).toFixed(4), predicted: +U.passProbability(chunks, computed, s, verifiers).toFixed(4), costVsHonest: +(U.expectedTicketCost(chunks, computed, s, verifiers) / chunks).toFixed(2) });
    }
  }
  return rows;
}

// 3. Admission under a botnet, with and without the members' per-person quota.
function admission() {
  const rows = [];
  for (const botnet of [0, 1e3, 1e4, 1e5, 1e6]) {
    for (const memberQuota of [true, false]) {
      const r = admitEpoch({ botnet, memberQuota });
      rows.push({
        botnet,
        memberQuota,
        difficulty: r.difficulty,
        members: `${r.members.admitted}/${r.members.wanted}`,
        anonymous: `${r.anonymous.admitted}/${r.anonymous.wanted}`,
        botTickets: r.botnet.admitted,
        amplification: +r.amplification.toFixed(4),
        audits: r.useful.audits,
        networkTasks: r.useful.networkTasks,
        puzzles: r.useful.puzzles,
      });
    }
  }
  return rows;
}

function table(rows) {
  const keys = Object.keys(rows[0]);
  return [`| ${keys.join(' | ')} |`, `|${keys.map(() => '---').join('|')}|`].concat(rows.map((r) => `| ${keys.map((k) => r[k]).join(' | ')} |`)).join('\n');
}

// The tables as docs/upow.md, section 7, shows them.
function markdown(out = run()) {
  return [
    `### Work against verification\n\n${table(out.cost)}`,
    `### Cheating\n\n${table(out.cheating)}`,
    `### Admission under a botnet\n\n${table(out.admission)}`,
  ].join('\n\n');
}

function run() {
  return { assumptions: ASSUMPTIONS, cost: cost(), cheating: cheating(), admission: admission() };
}

if (require.main === module) {
  const out = run();
  if (process.argv.includes('--json')) process.stdout.write(JSON.stringify(out, null, 2) + '\n');
  else process.stdout.write(markdown(out) + '\n');
}

module.exports = { cost, cheating, admission, run, markdown };
