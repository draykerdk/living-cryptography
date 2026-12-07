'use strict';

// One epoch of admission at one shard, under load. A deterministic model of who gets a
// ticket when a botnet floods the shard: everything it uses is a stated assumption below,
// meant to be changed. See docs/upow.md, section 6.

const U = require('./upow');

const ASSUMPTIONS = Object.freeze({
  epochSeconds: 60,
  chunks: 1024,             // L: sequentially chained chunks per fragment
  s: 8,                     // positions each verifier checks
  verifiers: 3,             // independent verifiers per ticket, of distinct operators
  dBase: 16,                // hash iterations per leaf with no load
  phoneRate: 1e6,           // single-core sequential hashes/sec on a reference low-end phone
  maxWaitSeconds: 10,       // the longest a person should wait for a ticket on that phone
  botRate: 2e6,             // single-core sequential hashes/sec per attacker core (sequential chaining closes GPU parallelism)
  members: 2000,            // members wanting one attempt this epoch
  anonymous: 500,           // legitimate requesters without a quota token
  capacity: 5000,           // tickets the shard's verifiers can check per epoch
  auditDemand: 3000,        // fragment audits the shard needs per epoch
  networkWorkDemand: 2000,  // distributed Dk / two-neighbor relay & verification tasks per epoch
  memberQuota: true,        // members present an anonymous per-person quota token
});

const log2 = (n) => Math.round(Math.log2(n));

// Requester work for one ticket: sequentially chained keyed leaves, their tree, and the fragment's plain tree.
const workHashes = (a, d) => a.chunks * d + (a.chunks - 1) + (2 * a.chunks - 1);
// Network work for one ticket: each verifier checks s positions (plain path, prevLeaf path, keyed leaf, keyed path).
const verifyHashes = (a, d) => a.verifiers * a.s * (1 + 3 * log2(a.chunks) + d);
const dMaxOf = (a) => Math.floor((a.maxWaitSeconds * a.phoneRate) / a.chunks);
const ticketsPerBot = (a, d) => Math.floor((a.epochSeconds * a.botRate) / workHashes(a, d));

function admitEpoch(input = {}) {
  const a = { ...ASSUMPTIONS, ...input };
  const dMax = dMaxOf(a);
  const quotaHeld = a.memberQuota ? Math.min(a.members, a.capacity) : 0;
  const capacityForPool = Math.max(0, a.capacity - quotaHeld);
  const legitInPool = a.anonymous + (a.memberQuota ? 0 : a.members);

  // Use the exact published difficulty rule of upow.js: compute load at dBase first,
  // then apply U.difficulty(load, { base, min, max }).
  const demandAtBase = legitInPool + a.botnet * ticketsPerBot(a, a.dBase);
  const load = capacityForPool === 0 ? Infinity : demandAtBase / capacityForPool;
  const d = U.difficulty(load, { base: a.dBase, min: a.dBase, max: dMax });

  const botTickets = a.botnet * ticketsPerBot(a, d);
  const pool = legitInPool + botTickets;
  const share = pool <= capacityForPool ? 1 : (pool === 0 ? 0 : capacityForPool / pool);
  const legitAdmitted = Math.floor(legitInPool * share);
  const botAdmitted = Math.floor(botTickets * share);
  const membersAdmitted = a.memberQuota
    ? quotaHeld
    : (legitInPool === 0 ? 0 : Math.floor(legitAdmitted * (a.members / legitInPool)));
  const anonymousAdmitted = a.memberQuota ? legitAdmitted : legitAdmitted - membersAdmitted;

  const quotaTickets = quotaHeld;
  const poolTickets = legitAdmitted + botAdmitted;
  const networkHashes = quotaTickets * verifyHashes(a, a.dBase) + poolTickets * verifyHashes(a, d);
  const requesterHashes = quotaTickets * workHashes(a, a.dBase) + poolTickets * workHashes(a, d);
  const verified = quotaTickets + poolTickets;

  const audits = Math.min(verified, a.auditDemand);
  const remainingAfterAudits = Math.max(0, verified - audits);
  const networkTasks = Math.min(remainingAfterAudits, a.networkWorkDemand);
  const puzzles = Math.max(0, remainingAfterAudits - networkTasks);

  return {
    difficulty: d,
    dMax,
    members: { wanted: a.members, admitted: membersAdmitted },
    anonymous: { wanted: a.anonymous, admitted: anonymousAdmitted },
    botnet: { devices: a.botnet, submitted: botTickets, admitted: botAdmitted },
    amplification: requesterHashes === 0 ? 0 : networkHashes / requesterHashes,
    useful: { audits, networkTasks, puzzles },
  };
}

module.exports = { ASSUMPTIONS, admitEpoch, workHashes, verifyHashes, dMaxOf };
