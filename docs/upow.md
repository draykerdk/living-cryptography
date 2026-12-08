# uPOW: the admission ticket

> **Status:** Working research baseline toward the base MVP (format version 0). This specification and reference model provide a concrete starting point to build and test against; they are evolvable and replaceable, and may be superseded or discarded if a stronger design proves better in practice.

Specification of the unit of proof of work a requester runs before it may attempt to authenticate: what it takes as input, how its cost is set, how the network verifies it, and how the work splits between authentication and the network's own distributed computation. It answers [open function #1](https://github.com/draykerdk/living-cryptography/issues/1). Format version 0, a draft.

Nothing here runs. A [reference model](https://github.com/draykerdk/living-cryptography/tree/master/tools/upow) implements the mechanism with real hashing and signatures, and measures it (section 7). It is a model to reason and measure with, not software to deploy.

This specification reconciles the public sketch with Drayker's Living Cryptography architecture: verifiable useful network work, two-neighbor Hydra relaying, non-manipulable verifier draws, sequential resistance to parallel GPU/ASIC bypass, and two-gate AI verification on the secondary testing network.

## 1. The idea in one paragraph

Before a request may attempt to authenticate, its requester pre-commits an ephemeral key before the epoch randomness is revealed, draws a useful network task from that beacon, executes sequentially chained verifiable work over encrypted ciphertext (seeing no plaintext), and has the result checked by at least three independent verifiers from the drawn committee. If it passes, the requester receives a single-use ticket bound to that committee. Checking the work costs the network a small fraction of what doing it cost the requester (amplification ≪ 1). Under load, tickets prioritize real distributed work the network needs—encrypted fragment audits, two-neighbor relay/verification tasks, and verifiable Dk compute—falling back to synthetic puzzles only if the useful queue is temporarily saturated. A failed authentication spends the ticket: each further attempt costs new work.

## 2. The flow

1. **Pre-epoch registration (commit-then-beacon).** Before epoch `e` begins, a requester commits its ephemeral key `requesterId` into the epoch `e − 1` registration Merkle tree, whose root `regRoot` is sealed *before* `beacon(e)` is revealed. Because `requesterId` is fixed before the beacon is known, no attacker can grind ephemeral keys to pick a cached fragment, steer which verifiers are drawn, or choose which two neighbors they relay for.
2. **Epoch and beacon.** Time is divided into epochs (60 seconds in the model). Independent operators jointly produce `beacon(e)` so nobody can predict it beforehand. With it, each shard publishes the epoch's difficulty `d` (section 4) and the useful task queue (fragments due for audit and distributed network verification tasks).
3. **Task, verifier and two-neighbor relay assignment.** From `(beacon, regRoot, requesterId)`, three deterministic draws run without any central queue server:
   - **Task:** `index = H("assign" ‖ beacon ‖ regRoot ‖ requesterId) mod tasks`.
   - **Verifiers:** five nodes of five distinct operators ranked by `H("verifier" ‖ beacon ‖ regRoot ‖ requesterId ‖ node_id)`.
   - **Hydra relay peers:** two independent neighboring nodes ranked by `H("relay" ‖ beacon ‖ regRoot ‖ requesterId ‖ node_id)` whose packets/verification work the connection helps carry, without letting an attacker choose whom to eclipse.
4. **Sequentially chained work.** For a fragment audit, the requester fetches the encrypted fragment (`L` chunks) along with a **signed storage receipt** from the storage node serving it. To prevent a GPU or ASIC from computing all `L` chunks in parallel, each keyed leaf chains sequentially from the previous leaf:
   - `leaf_0 = H^d("keyed" ‖ beacon ‖ requesterId ‖ 0 ‖ 0^32 ‖ chunk_0)`
   - `leaf_i = H^d("keyed" ‖ beacon ‖ requesterId ‖ i ‖ leaf_{i−1} ‖ chunk_i)`
   The requester builds a Merkle tree over `leaf_0 … leaf_{L−1}` and commits its root to the five assigned verifiers. Total sequential depth is `L·d` hashes: massively parallel hardware gains no `L`-way speedup over a single phone core.
5. **The check.** Each verifier confirms `requesterId` belongs to `regRoot`, then independently draws `s` random positions (8 in the model) after receiving the committed root. For each position `i`, the requester returns `chunk_i`, its Merkle path in the fragment's published commitment, `leaf_{i−1}` with its path in the keyed tree, and `leaf_i`'s path. The verifier checks:
   - `chunk_i` matches the fragment's published commitment; if not, a valid **signed storage receipt** makes the mismatch cryptographically provable fault evidence against that storage node (`fragment-mismatch`), whereas an unsigned mismatch is rejected as `unproven-mismatch` so requesters cannot frame honest nodes;
   - `leaf_{i−1}` belongs to the requester's committed tree (for `i > 0`);
   - recomputing `d` sequential hashes from `(beacon, requesterId, i, leaf_{i−1}, chunk_i)` leads to the committed root.
6. **The ticket.** Each verifier whose check passes signs an attestation bound to `(epoch, nullifier, verifierSetHash)`. A ticket needs attestations from **at least three distinct operators belonging to the drawn five-verifier committee**—preventing arbitrary off-draw colluding operators from minting tickets. With five drawn, two can fail or refuse and the requester still gets through.
7. **The attempt.** The requester presents the ticket with one authentication attempt. The admission layer checks the committee binding, attestations, epoch window (`epoch` and `epoch + 1`), and ticket nullifier, recording the nullifier as spent. Whatever the outcome, the ticket is consumed.

In production, attestations are issued blind (threshold blind signatures) so the verifying committee cannot link a ticket to the attempt where it is spent.

## 3. Inputs

| input | who provides it | what it is |
|---|---|---|
| `regRoot` | epoch `e − 1` header | Merkle root of ephemeral requester keys committed before `beacon(e)` |
| `beacon` | independent operators, jointly, per epoch | unpredictable randomness fixing tasks, verifiers and relay peers |
| difficulty `d` | the shard, by the rule of section 4 | sequential hash iterations per chunk |
| task queue | the shard | encrypted fragments due for audit (with published commitments) and distributed network verification tasks |
| fragment + receipt | storage node holding it | `L` ciphertext chunks plus storage-node signature over served chunks |
| `requesterId` | the requester | ephemeral key pre-committed in `regRoot` |
| `s` | the specification | positions each verifier checks (8) |
| verifiers | drawn from `(beacon, regRoot, requesterId)` | five nodes of distinct operators; three from this set must attest |
| relay peers | drawn from `(beacon, regRoot, requesterId)` | two distinct operators whose traffic/checks the connection assists |

## 4. The cost, and who sets it

The requester's sequential work for one ticket is `L·d` chained hashes, plus `3L − 2` hashes for the two Merkle trees. The shard computes `d` per epoch from measured load (`demand / capacity`) using the exact published rule shared by `upow.js` and `admission.js`:

```
d = min(d_max, max(d_min, round(d_base · max(1, load))))        load = demand / capacity
```

- **`d_max` protects people, not the network.** It is the most a reference low-end phone computes sequentially within the maximum wait (10 seconds in the model). Because cross-chunk chaining forces sequential evaluation, a GPU cluster does not bypass this ceiling by parallelizing across `L` chunks.
- **The bounds are governed by members.** `d_base`, `d_min`, `d_max` and the reference phone are specification parameters, never arbitrary per-node choices; anyone can recompute `d` from published load.
- **Members keep access at `d_base`.** Active members present an unlinkable per-person quota token (section 6) and work at `d_base` regardless of flood load, capped only by physical shard verification capacity.

## 5. Verification, and why cheating does not pay

Each verifier checks `s` positions. Because checking position `i` also verifies `leaf_{i−1}` in the committed tree, verification costs at most `s·(1 + 3·log₂L + d)` hashes against `L·d` for the work: still a few percent of requester cost, shrinking as `d` grows (section 7).

A cheater who computes only `c` of the `L` keyed leaves and fabricates the rest passes a verifier only if all `s` challenged positions fall inside the computed set. With three verifiers drawing independently:

```
p = [ c(c−1)…(c−s+1) / L(L−1)…(L−s+1) ]³  ≤  (c/L)^(3s)
```

Expected work per ticket obtained is `c / p ≥ L · (L/c)^(3s−1) ≥ L`. Cheating is always more expensive than honest work.

## 6. Not a denial of service against legitimate users

- **Amplification far below 1, by construction.** Three verifiers together spend ~2.35–5.8% of the requester's work, and only up to the shard's verification capacity.
- **Members keep access under any flood.** A botnet has many machines but cannot mint many UIDs. Each active member holds a per-person quota of unlinkable single-use tokens ([UID identity requirements](https://github.com/draykerdk/uid/blob/master/docs/identity-requirements.md), C7/P3), served first at `d_base` up to shard capacity.
- **Weak devices can delegate.** A phone can delegate the sequential work to a trusted device or its personal Dk node.
- **What is not protected.** Anonymous requesters without a quota token compete with botnets for remaining pool capacity. Volumetric link saturation is addressed at the network layer by distributing entry points across independent operators ([Dk Network](https://dknetwork.drayker.org)).

## 7. Measurements

From `node experiment.js` in the reference model. Every number below is regenerated by that command, byte for byte, and a test fails if this section differs from its output. The assumptions (single-core sequential hash rates, capacity, audit and network-task demand) are parameters of [`admission.js`](https://github.com/draykerdk/living-cryptography/blob/master/tools/upow/admission.js), meant to be varied.

<!-- experiment:start -->
### Work against verification

| chunks | d | s | verifiers | passed | requesterHashes | networkHashes | ratio |
|---|---|---|---|---|---|---|---|
| 1024 | 16 | 8 | 3 | 3 | 19454 | 1128 | 0.058 |
| 1024 | 64 | 8 | 3 | 3 | 68606 | 2280 | 0.0332 |
| 1024 | 256 | 8 | 3 | 3 | 265214 | 6888 | 0.026 |

### Cheating

| chunks | s | f | verifiers | trials | passed | measured | predicted | costVsHonest |
|---|---|---|---|---|---|---|---|---|
| 64 | 8 | 0.5 | 1 | 1000 | 6 | 0.006 | 0.0024 | 210.4 |
| 64 | 8 | 0.5 | 3 | 1000 | 0 | 0 | 0 | 37257718 |
| 64 | 8 | 0.9 | 1 | 1000 | 403 | 0.403 | 0.4331 | 2.09 |
| 64 | 8 | 0.9 | 3 | 1000 | 92 | 0.092 | 0.0812 | 11.16 |
| 64 | 8 | 0.97 | 1 | 1000 | 784 | 0.784 | 0.7639 | 1.27 |
| 64 | 8 | 0.97 | 3 | 1000 | 439 | 0.439 | 0.4457 | 2.17 |

### Admission under a botnet

| botnet | memberQuota | difficulty | members | anonymous | botTickets | amplification | audits | networkTasks | puzzles |
|---|---|---|---|---|---|---|---|---|---|
| 0 | true | 16 | 2000/2000 | 500/500 | 0 | 0.058 | 2500 | 0 | 0 |
| 0 | false | 16 | 2000/2000 | 500/500 | 0 | 0.058 | 2500 | 0 | 0 |
| 1000 | true | 9765 | 2000/2000 | 130/500 | 2869 | 0.0235 | 3000 | 1999 | 0 |
| 1000 | false | 9765 | 740/2000 | 185/500 | 4074 | 0.0235 | 3000 | 1999 | 0 |
| 10000 | true | 9765 | 2000/2000 | 13/500 | 2986 | 0.0235 | 3000 | 1999 | 0 |
| 10000 | false | 9765 | 88/2000 | 23/500 | 4888 | 0.0235 | 3000 | 1999 | 0 |
| 100000 | true | 9765 | 2000/2000 | 1/500 | 2998 | 0.0235 | 3000 | 1999 | 0 |
| 100000 | false | 9765 | 8/2000 | 3/500 | 4988 | 0.0235 | 3000 | 1999 | 0 |
| 1000000 | true | 9765 | 2000/2000 | 0/500 | 2999 | 0.0235 | 3000 | 1999 | 0 |
| 1000000 | false | 9765 | 0/2000 | 1/500 | 4998 | 0.0235 | 3000 | 1999 | 0 |
<!-- experiment:end -->

**Reading them.**

- *Work against verification.* Even with cross-chunk sequential chaining closing the 1,024-way GPU parallelization gap, three verifiers together spend only 2.6–5.8% of the requester's work (and less as `d` rises).
- *Cheating.* Measured pass rates match the analytical formula. With three verifiers, computing 90% of the leaves costs ~11× honest work per ticket, and computing half costs tens of millions of times more.
- *Admission.* With no attack, everyone enters at `d_base`. Under a botnet, difficulty hits `d_max` and stays capped for phones. Members with quota tokens stay 2000/2000 at every botnet size (within shard capacity), while without quotas 10,000 bots crowd out >95% of members. Network verification overhead stays at **2.35%**, and ticket volume fills all 3,000 storage audits plus 1,999 distributed network tasks (`networkTasks`) before any fallback puzzle is needed.

## 8. Choices and limits

- **The split between authentication and useful distributed work.** Authentication overhead (pre-registration check, random challenges, committee attestations) is a small fraction (<6%) of total effort. The bulk of requester computation flows into a **pluggable useful-work queue**: (1) encrypted fragment storage audits with signed storage receipts, (2) two-neighbor Hydra relay and batch verification tasks assigned unpredictably by the beacon, and (3) verifiable distributed Dk/testing-network compute units. Beacon-seeded sequential puzzles are used only as a pressure-relief fallback when useful queue demand is temporarily saturated.
- **Anti-grinding and anti-collusion.** Pre-epoch commitment (`regRoot` sealed before `beacon(e)`) closes post-beacon key grinding so requesters cannot cherry-pick fragments, verifiers or relay peers. Binding tickets to `verifierSetHash` ensures only three distinct operators from the drawn committee—never arbitrary off-draw colluding nodes—can mint a valid ticket.
- **The requester sees only ciphertext.** Fragment audits and sequential proofs run directly on encrypted chunks without homomorphic encryption overhead.
- **Quantum computation.** Cross-chunk sequential SHA-256 chaining receives no speedup from Grover's algorithm. Committee attestations use Ed25519 in this v0 model and upgrade to post-quantum signatures (`ML-DSA` or `SLH-DSA`) before production deployment.
- **Two-gate integration with the specialized AI verifier.** Deterministic uPOW checks form the non-bypassable base gate so amplification stays < 1 and no adversarial input can bypass payment or quota enforcement. On top of that base gate, specialized AI verifiers operate across the secondary testing and main networks to detect anomalous probes, adjust compartmentalization and isolate compromised nodes, evolving through sandboxed adversarial testing rather than unvalidated online updates ([threat model](https://github.com/draykerdk/living-cryptography/blob/master/docs/threat-model-re-encryption.md), section 8–9).
- **Precomputation.** Tasks, verifiers and sequential chains depend on `beacon(e)` and tickets expire after `epoch + 1`, preventing work stockpiling.

## 9. Open questions

1. Who operates the threshold randomness beacon, and how operator independence is verified without a central directory.
2. Which threshold blind signature scheme issues committee-bound attestations with a post-quantum margin.
3. How per-person member quota tokens are issued unlinkably from UID personhood proofs.
4. Benchmarking reference phone sequential SHA-256 throughput and `d_max` across real low-end devices.
5. Scheduling policy across storage audits, two-neighbor relay proofs and verifiable Dk distributed compute tasks, plus slashing/isolation rules for provable `fragment-mismatch` faults.
6. Standardizing verifiable compute kernels for the Dk secondary testing network so additional ML/DFM validation work can join the useful queue with asymmetric verification cost.

## 10. Reference model

[`tools/upow`](https://github.com/draykerdk/living-cryptography/tree/master/tools/upow), Node 20 or later, no dependencies:

- `upow.js`: pre-epoch registration, beacon, task/verifier/relay assignment, signed storage receipts, sequentially chained keyed work, verification, committee-bound threshold tickets, difficulty;
- `admission.js`: one epoch of admission at one shard under a botnet using the shared `difficulty()` rule and capacity-capped quotas;
- `experiment.js`: the measurements of section 7.

`npm test` runs all tests, including the check that section 7 matches `node experiment.js` byte for byte.

Stand-ins: the beacon is a hash of a seed and the epoch; fragments are pseudo-random bytes; attestations are plain Ed25519 signatures rather than threshold blind signatures.
