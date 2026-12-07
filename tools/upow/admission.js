'use strict';

// One epoch of admission at one shard, under load. A deterministic model of who gets a
// ticket when a botnet floods the shard: everything it uses is a stated assumption below,
// meant to be changed. See docs/upow.md, section 6.

const ASSUMPTIONS = Object.freeze({
  epochSeconds: 60,
  chunks: 1024,             // L: chunks per fragment
  s: 8,                     // positions each verifier checks
  verifiers: 3,             // independent verifiers per ticket, of distinct operators
  dBase: 16,                // hash iterations per leaf with no load
  phoneRate: 1e6,           // hashes per second on a reference low-end phone (assumed)
  maxWaitSeconds: 10,       // the longest a person should wait for a ticket on that phone
  botRate: 1e6,             // hashes per second per botnet device (assumed: phone-class)
  members: 2000,            // members wanting one attempt this epoch
  anonymous: 500,           // legitimate requesters without a quota token
  capacity: 5000,           // tickets the shard's verifiers can check per epoch
  auditDemand: 3000,        // fragment audits the shard needs per epoch
  memberQuota: true,        // members present an anonymous per-person quota token
});

const log2 = (n) => Math.round(Math.log2(n));

// Requester work for one ticket: keyed leaves, their tree, and the fragment's plain tree.
const workHashes = (a, d) => a.chunks * d + (a.chunks - 1) + (2 * a.chunks - 1);
// Network work for one ticket: each verifier checks s positions (plain path, keyed leaf, keyed path).
const verifyHashes = (a, d) => a.verifiers * a.s * (1 + 2 * log2(a.chunks) + d);
const dMaxOf = (a) => Math.floor((a.maxWaitSeconds * a.phoneRate) / a.chunks);
const ticketsPerBot = (a, d) => Math.floor((a.epochSeconds * a.botRate) / workHashes(a, d));

function admitEpoch(input = {}) {
  const a = { ...ASSUMPTIONS, ...input };
  const dMax = dMaxOf(a);
  const quotaHeld = a.memberQuota ? a.members : 0;
  const capacityForPool = Math.max(0, a.capacity - quotaHeld);
  const legitInPool = a.anonymous + (a.memberQuota ? 0 : a.members);

  // The shard raises the difficulty until the anonymous pool fits its capacity, and stops
  // at dMax: past that point it rations instead of raising.
  let d = a.dBase;
  while (d < dMax && legitInPool + a.botnet * ticketsPerBot(a, d) > capacityForPool) d = Math.min(dMax, d * 2);

  const botTickets = a.botnet * ticketsPerBot(a, d);
  const pool = legitInPool + botTickets;
  const share = pool <= capacityForPool ? 1 : capacityForPool / pool;
  const legitAdmitted = Math.floor(legitInPool * share);
  const botAdmitted = Math.floor(botTickets * share);
  const membersAdmitted = a.memberQuota ? a.members : Math.floor(legitAdmitted * (a.members / legitInPool));
  const anonymousAdmitted = a.memberQuota ? legitAdmitted : legitAdmitted - membersAdmitted;

  const quotaTickets = quotaHeld;
  const poolTickets = legitAdmitted + botAdmitted;
  const networkHashes = quotaTickets * verifyHashes(a, a.dBase) + poolTickets * verifyHashes(a, d);
  const requesterHashes = quotaTickets * workHashes(a, a.dBase) + poolTickets * workHashes(a, d);
  const verified = quotaTickets + poolTickets;

  return {
    difficulty: d,
    dMax,
    members: { wanted: a.members, admitted: membersAdmitted },
    anonymous: { wanted: a.anonymous, admitted: anonymousAdmitted },
    botnet: { devices: a.botnet, submitted: botTickets, admitted: botAdmitted },
    amplification: requesterHashes === 0 ? 0 : networkHashes / requesterHashes,
    useful: { audits: Math.min(verified, a.auditDemand), puzzles: Math.max(0, verified - a.auditDemand) },
  };
}

module.exports = { ASSUMPTIONS, admitEpoch, workHashes, verifyHashes, dMaxOf };
