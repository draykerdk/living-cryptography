# uPOW: the admission ticket

Specification of the unit of proof of work a requester runs before it may attempt to authenticate: what it takes as input, how its cost is set, how the network verifies it, and how the work splits between authentication and the network's own needs. It answers [open function #1](https://github.com/draykerdk/living-cryptography/issues/1). Format version 0, a draft.

Nothing here runs. A [reference model](https://github.com/draykerdk/living-cryptography/tree/master/tools/upow) implements the mechanism with real hashing and signatures, and measures it (section 7). It is a model to reason and measure with, not software to deploy.

Drayker has earlier drafts on this subject, mostly in Portuguese, that are not published yet. When they are, this specification will need to be reconciled with them.

## 1. The idea in one paragraph

Before a request may attempt to authenticate, its requester takes a packet of work drawn at random, processes it, and has the result checked by at least three independent nodes. If it passes, the requester receives a ticket that is good for one attempt. The work is real work the network needs: an audit of an encrypted fragment that storage nodes hold. The requester only ever sees ciphertext. Checking the work costs the network a small fraction of what doing it cost the requester, so the network never spends more than the requester who asks it to. A failed authentication spends the ticket: each further attempt costs new work. This is the sense in which repeating a brute-force attempt stops paying off.

## 2. The flow

1. **Epoch and beacon.** Time is divided into epochs (60 seconds in the model). Each epoch has a public random value, the beacon, produced jointly by independent operators so that no one can predict it before the epoch starts. With it, each shard publishes the epoch's difficulty `d` (section 4) and the list of fragments to be audited.
2. **The requester's key.** The requester generates an ephemeral key for this attempt. It says nothing about who they are.
3. **The task.** Its task is fixed by the beacon and its key: `index = H(beacon ‖ key) mod tasks`. This is the "global random queue": it exists only as this rule, with no server that hands out tasks and could be flooded, and no requester can choose an easy or precomputed task.
4. **The work.** The requester fetches the fragment, encrypted, `L` chunks, from any node that holds it. For each chunk `i` it computes a keyed leaf: `d` chained SHA-256 hashes starting from `H("keyed" ‖ key ‖ i ‖ chunk_i)`. It builds a Merkle tree over the keyed leaves. Its root is the result. Because the leaves include the requester's key, the work cannot be handed to anyone else or reused.
5. **The verifiers.** Five nodes of five distinct operators are drawn from the beacon and the requester's key. Neither the requester nor any one node chooses them. The requester sends the root to them.
6. **The check.** Each verifier independently draws `s` positions (8 in the model) after receiving the root. For each position the requester returns the chunk, its path in the fragment's published tree and its path in the keyed tree. The verifier checks that:
   - the chunk belongs to the fragment the storage nodes committed to when they stored it;
   - the keyed leaf, recomputed from the chunk, leads to the root.
7. **The ticket.** Each verifier whose check passes signs an attestation. A ticket needs attestations from **at least three distinct operators**: the same threshold the network uses to accept modules and veto-chain entries. No single node can admit anyone or block anyone. With five drawn, two can fail or refuse and the requester still gets through.
8. **The attempt.** The requester presents the ticket with one authentication attempt. A node checks the attestations, the epoch (valid in its own epoch and the next) and the ticket's nullifier, a hash of a secret only the requester knows. It records the nullifier as spent. Whatever the outcome, the ticket is gone: a failed attempt costs a new ticket.

The attestations are issued blind (section 8): the nodes that checked the work cannot link the ticket to the attempt it is spent on, so the ticket says nothing about who did the work.

## 3. Inputs

| input | who provides it | what it is |
|---|---|---|
| beacon | independent operators, jointly, per epoch | the unpredictable value that fixes tasks and verifiers |
| difficulty `d` | the shard, by the rule of section 4, published with the beacon | hash iterations per leaf |
| task list | the shard | the fragments due for audit this epoch, each with the commitment published when it was stored |
| fragment | any node holding it | `L` chunks of ciphertext; the requester holds no key to it |
| requester key | the requester | ephemeral, one per attempt |
| `s` | the specification | positions each verifier checks (8) |
| verifiers | drawn from the beacon and the requester key | five nodes of distinct operators; three must attest |

## 4. The cost, and who sets it

The requester's work for one ticket is about `L·d` hashes, plus `3L` for the two trees. The shard sets `d` for each epoch by a published rule from the load it measured, the demand divided by what its verifiers can check:

```
d = min(d_max, max(d_min, d_base · load))        load = demand / capacity
```

- **`d_max` protects people, not the network.** It is the most a reference low-end phone can do within the time a person can wait (10 seconds in the model). Past it, the shard stops raising the price and rations instead. A difficulty that only a data centre can pay would turn the defence into a denial of service against members.
- **The bounds are not a node's choice.** `d_base`, `d_min`, `d_max` and the reference phone are parameters of the specification, changed through the members' process. The shard only applies the rule, and anyone can recompute `d` from the published load.
- **Members do not pay the raised price.** A member presents an anonymous per-person quota token (section 6) and works at `d_base` whatever the load.

## 5. Verification, and why cheating does not pay

Each verifier checks `s` positions. That costs `s·(1 + 2·log₂L + d)` hashes, against about `L·d` for the work: a small fraction that shrinks as `d` grows (section 7).

A cheater who computes only `c` of the `L` keyed leaves and makes up the rest passes a verifier only if all `s` positions it draws fall among the computed ones. With three verifiers drawing independently, the probability is:

```
p = [ c(c−1)…(c−s+1) / L(L−1)…(L−s+1) ]³  ≤  (c/L)^(3s)
```

The expected work per ticket obtained is `c / p ≥ L · (L/c)^(3s−1) ≥ L`. It is never lower than doing the work honestly, and grows very fast as the cheater skips more. Cheating never pays. Section 7 measures it.

A chunk that does not match the fragment's published commitment fails the check as `fragment-mismatch`. That failure is evidence against the storage node that served it: it lost or altered the fragment.

## 6. Not a denial of service against legitimate users

- **Amplification at most 1, by construction.** The network spends verification, a few percent of the requester's work (section 7), and spends it only on tickets it has capacity to check. Excess submissions are dropped before any verification.
- **Members keep access under any flood.** A botnet has many machines but cannot make many UIDs. Each member holds a quota of attempts per epoch, presented as an anonymous single-use token, so it does not say which member they are (the per-person uniqueness of the [UID identity requirements](https://github.com/draykerdk/uid/blob/master/docs/identity-requirements.md), P3). Members' quota is served first and at `d_base`.
- **Weak devices can delegate.** A phone can have the work done by a device or node its member trusts, such as their personal Dk. The ticket is valid whoever computed it.
- **What is not protected.** Requesters without a UID compete with the botnet for what capacity remains. Section 7 shows that a thousand phone-class bots take about half of their access, and ten thousand nearly all of it. No amount of work protects anonymous access against a large enough botnet: only personhood does.
- **Volumetric floods** that saturate links before any protocol runs are outside what the uPOW can address. They need capacity spread across many independent nodes, as Dk Network proposes.

## 7. Measurements

From `node experiment.js` in the reference model. Every number below is regenerated by that command, byte for byte, and a test fails if this section differs from its output. The assumptions (phone and bot hash rates, capacity, demand) are parameters of [`admission.js`](https://github.com/draykerdk/living-cryptography/blob/master/tools/upow/admission.js), meant to be changed.

<!-- experiment:start -->
### Work against verification

| chunks | d | s | verifiers | passed | requesterHashes | networkHashes | ratio |
|---|---|---|---|---|---|---|---|
| 1024 | 16 | 8 | 3 | 3 | 19454 | 888 | 0.0456 |
| 1024 | 64 | 8 | 3 | 3 | 68606 | 2040 | 0.0297 |
| 1024 | 256 | 8 | 3 | 3 | 265214 | 6648 | 0.0251 |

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

| botnet | memberQuota | difficulty | members | anonymous | botTickets | amplification | audits | puzzles |
|---|---|---|---|---|---|---|---|---|
| 0 | true | 16 | 2000/2000 | 500/500 | 0 | 0.0456 | 2500 | 0 |
| 0 | false | 16 | 2000/2000 | 500/500 | 0 | 0.0456 | 2500 | 0 |
| 1000 | true | 9765 | 2000/2000 | 272/500 | 2727 | 0.0235 | 3000 | 1999 |
| 1000 | false | 9765 | 1332/2000 | 334/500 | 3333 | 0.0235 | 3000 | 1999 |
| 10000 | true | 9765 | 2000/2000 | 29/500 | 2970 | 0.0235 | 3000 | 1999 |
| 10000 | false | 9765 | 190/2000 | 48/500 | 4761 | 0.0235 | 3000 | 1999 |
| 100000 | true | 9765 | 2000/2000 | 2/500 | 2997 | 0.0235 | 3000 | 1999 |
| 100000 | false | 9765 | 19/2000 | 5/500 | 4975 | 0.0235 | 3000 | 1999 |
| 1000000 | true | 9765 | 2000/2000 | 0/500 | 2999 | 0.0235 | 3000 | 1999 |
| 1000000 | false | 9765 | 1/2000 | 1/500 | 4997 | 0.0235 | 3000 | 1999 |
<!-- experiment:end -->

**Reading them.**

- *Work against verification.* Three verifiers together spend 2.5–4.6% of the requester's work, and less as `d` grows.
- *Cheating.* Measured pass rates match the predicted ones within sampling noise. With three verifiers, computing 90% of the leaves costs about eleven times the honest work per ticket obtained, and computing half costs tens of millions of times more.
- *Admission.* With no attack, everyone gets in at `d_base`. With a botnet, the difficulty reaches `d_max` and stays there. Members with their quota all get in at every botnet size. Without the quota, 10,000 bots leave fewer than one member in ten with access. Anonymous requesters lose about half of their access to a thousand bots and nearly all of it to ten thousand, either way. The network spends about 2.4% of the work it checks throughout. Up to the audit demand (3,000 in the model) the work done is useful audits; beyond it, it is puzzles over synthetic fragments, which cost the storage nodes no bandwidth and give the network nothing but the price.

## 8. Choices and limits

- **The split between authentication and network work.** The authentication part is small: the challenge and response, the attestations and the ticket. The network part is the audit, nearly all of the work. When the network has fewer audits to do than tickets to issue, as under a flood, the surplus tasks are puzzles over synthetic fragments derived from the beacon. They protect the network by their cost and do nothing else. The reference model reports how many of each.
- **What the network gets back.** Independent audits that storage nodes still hold the fragments they promised to keep, unaltered, with evidence when they do not. These are checks the network needs anyway, and the three verifiers validate them as they would validate any other result. Computation an attacker spends offline, on their own machines, never reaches the network and cannot be absorbed.
- **The requester sees only ciphertext.** It computes on encrypted fragments without any key to them. Computing on data while it stays hidden from the one computing (homomorphic encryption) costs a thousand to a million times more and would destroy the economics. The work is chosen so that it does not need it.
- **Quantum computation.** The work is sequential hashing. Grover's algorithm speeds up searching, not computing a chain of hashes, so a quantum computer does this work no faster than a classical one. The attestations are signatures, and in the model they are Ed25519, which Shor's algorithm breaks. A deployment needs post-quantum signatures (ML-DSA or SLH-DSA). Blind signatures with a post-quantum margin are still young, which is open question 2.
- **The AI verifier stays out of admission.** The README describes the work as combining a Boolean calculation with a specialised AI that authenticates the request. In this specification, admission depends only on checks anyone can recompute. A learned model can be fooled by inputs crafted for it, and poisoned if attack traffic trains it. It can weigh a request after admission, never decide who may try.
- **Collusion.** A ticket needs three distinct operators. Three colluding verifiers drawn together can admit anyone, so the draw has to make that unlikely: the operators must be independent and many, which is a property of the network, not of the uPOW. A storage node colluding with a requester gains nothing: the keyed work is bound to the requester's key and has to be done anyway.
- **Precomputation.** No one knows their task before the beacon, and tickets expire after the next epoch. Work cannot be stockpiled for a burst.

## 9. Open questions

1. Who runs the beacon, and how its operators are kept independent.
2. Which blind signature scheme the attestations use, issued by three of five verifiers together, with a post-quantum margin.
3. How the members' quota tokens are issued without linking them to the member, and how many attempts per epoch a quota holds.
4. The reference phone, `d_max` and the epoch length, measured on real devices.
5. How audits are scheduled so that each fragment is audited often enough, and what the network does with a `fragment-mismatch`.
6. Whether other useful, verifiable work (relaying, checking signatures in batches) can join audits without weakening verification.

## 10. Reference model

[`tools/upow`](https://github.com/draykerdk/living-cryptography/tree/master/tools/upow), Node 20 or later, no dependencies:

- `upow.js`: beacon, task and verifier assignment, fragments and their commitments, keyed work, challenges, verification, threshold tickets, difficulty;
- `admission.js`: one epoch of admission at one shard under a botnet, with its assumptions;
- `experiment.js`: the measurements of section 7.

`npm test` runs the tests, which include the check that section 7 is the experiment's output.

Stand-ins: the beacon is a hash of a seed and the epoch; fragments are pseudo-random bytes; attestations are plain Ed25519 signatures, not blind ones.
