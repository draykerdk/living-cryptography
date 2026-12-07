# Threat model: re-encryption on failed authentication

A threat model for the part of [Living Cryptography](https://github.com/draykerdk/living-cryptography#readme) in which a failed authentication changes the encryption state: what that defends against, what it does not, and what it costs. It answers [open function #2](https://github.com/draykerdk/living-cryptography/issues/2). Nothing here runs, and this document does not claim any mechanism is secure. It writes down an adversary next to the claim, as the issue asks.

**The short answer.** Taken literally, re-encrypting after every failed authentication adds little against brute force: well-chosen keys already make brute force hopeless, and what an online attacker guesses is usually a credential, which re-encrypting data does not change. It also hands an attacker a lever: every failure they cause costs the network work and can lock out legitimate holders. A narrower version does hold, and it is worth building: change the keys that a failure gives evidence about, on a schedule and within a budget, so that a compromise stays bounded and no one can make the network do more work than they pay for. Section 8 states that version as requirements, and section 9 adds what quantum computers, massive floods and attacks driven by AI require of it.

Drayker has earlier drafts on this subject, mostly in Portuguese, that are not published yet. When they are, this document will need to be reconciled with them.

## 1. The mechanism being modelled

The published design says:

- "a failed attempt reconfigures the encryption, an attack makes the network stronger" ([README](https://github.com/draykerdk/living-cryptography#the-research-question));
- "whenever an authentication attempt fails, the rejected request immediately triggers a re-keying / scheme-reconfiguration event across the target shard … Sustained brute-force probing continuously invalidates the very cipher surface the attacker just sampled" ([Dknowledge paper](https://dknowledge.drayker.org/papers/main-projects/dk/living-cryptography));
- access needs a unit of verifiable computational work, uPOW, and an AI verifier ([README](https://github.com/draykerdk/living-cryptography#first-contributions));
- a failed or violating request leads back to the UID that made it, and its holder is informed ([README](https://github.com/draykerdk/living-cryptography#the-research-question)).

Several things are unspecified, so this model names the readings it assumes. Each section says which reading a conclusion depends on.

| | reading | alternatives the design leaves open |
|---|---|---|
| **M1** | what changes on failure: a fresh **key** under the same cipher | a different **scheme** (another cipher or mode), or a different **parameter set** |
| **M2** | what is re-encrypted: the data of the target shard, **at rest** | only the key that wraps the data keys (envelope encryption); only future traffic |
| **M3** | who gets the new key: every legitimate holder of access to that shard | holders re-derive it from a secret they already have |
| **M4** | what counts as a failure: any rejected request, including a wrong credential, a malformed request or a failed uPOW | only failures the verifier judges hostile |
| **M5** | how the change is chosen: **deterministically** from the failure and the previous state | from fresh randomness held by the shard's nodes |

## 2. What is protected

- **Data at rest** in a shard: fragments held by nodes that must not be able to read them.
- **Data in flight** between a device and nodes, and between nodes.
- **Credentials**: what a member or a node presents to authenticate.
- **Keys**: data keys, the keys that wrap them, node keys.
- **Availability**: legitimate holders reaching their data when they need it.
- **The network's capacity**: computation, bandwidth and coordination.
- **The members' standing and privacy**: not being locked out, framed or watched because of what someone else did.

## 3. Adversaries

| | adversary | can | cannot (assumed) |
|---|---|---|---|
| **A1** | online guesser | send requests with guessed credentials to any access port, many times, from many addresses | break the cipher |
| **A2** | deliberate failer | fail on purpose, as often as the cost of a request allows, to trigger the response | — |
| **A3** | collector | record ciphertext in flight or copy fragments at rest, and attack them offline for years, possibly with a quantum computer | — |
| **A4** | holder of a valid credential, their own or a stolen one | authenticate successfully within that credential's scope | exceed the scope without another flaw |
| **A5** | compromised node or nodes | read what passes through them, misreport, refuse, collude | compromise a majority of independent operators at once (assumed, to be tested) |
| **A6** | network adversary | delay, drop, reorder, partition | — |
| **A7** | framer | make failures appear to come from someone else's UID | forge that person's signature |
| **A8** | powerful actor | combine A1–A6 at scale, block the network in a region, treat encryption itself as a threat ([README](https://github.com/draykerdk/living-cryptography#what-an-evaluation-should-establish)) | — |
| **A9** | attacker with AI | run A1–A7 faster and cheaper: search the code for flaws, generate synthetic people and plausible requests, imitate members, steer members' agents | break sound primitives by being clever (9.3) |

**Trust assumptions.** The primitives used are standard and sound (an authenticated cipher such as AES-256-GCM, a hash such as SHA-256, signatures and key agreement chosen for their post-quantum margin). Nodes are run by independent operators. A member's device is trusted by that member while it is not compromised.

## 4. The claims, one by one

### 4.1 "Repeating a brute-force attempt stops paying off"

**What an online brute-force attempt guesses** is a credential (a password, a PIN, a token), not the data key. Re-encrypting data under a new key (M1, M2) leaves the credential unchanged, so the attacker's next guess against it is exactly as good as before. The claim holds only if what changes is the thing being guessed, the credential. Changing a credential after a failed guess changes the legitimate holder's credential too. Every guess then locks the real holder out (A2, section 5.1).

**Guessing a key directly** is already hopeless with a 256-bit key: no number of attempts, mutation or not, makes progress. Against a quantum attacker, Grover's algorithm at best halves the effective key length, and a 256-bit symmetric key keeps a wide margin. Mutation adds nothing to that margin.

**Where something like it is right.** A low-entropy credential guessed online needs its attempts limited. The established tools are rate limits per credential and per source, password-authenticated key exchange so that guesses cannot be checked offline, and memory-hard hashing of whatever is stored. None of them needs data to be re-encrypted.

*Does not hold* under M1–M2 against A1. *Holds as stated* only for credentials, and then at the price of section 5.1.

### 4.2 "It invalidates the cipher surface the attacker just sampled"

A modern authenticated cipher gives an attacker no useful statistical leverage from ciphertext samples within the limits of its use. Those limits are real (AES-GCM with random nonces should not encrypt more than about 2^32 messages under one key), and keys should be rotated before reaching them. That rotation is triggered by volume and time, which the network controls, not by failures, which an attacker controls.

Against A3 the claim fails outright. Re-encrypting stored data produces new ciphertext but does not retract the old copy the collector already holds, as the README itself notes. If the old key ever leaks, the old copy opens. Only the strength of the key and keeping it secret protect a copy already taken.

*Does not hold* against A3. *Unnecessary* against A1 with sound primitives.

### 4.3 "Under attack the network gets stronger"

The work an attacker does becomes useful to the network only if:

1. it is **verifiable**, so an attacker cannot hand back garbage;
2. checking it costs **much less** than doing it;
3. it is **not** the attacker's own position in the network. Relaying for two neighbouring nodes, as the design proposes, places an attacker's nodes on other people's paths: more traffic for them to see (A5) and a step towards surrounding a target (an eclipse).

An attacker who stops after making the network spend work, opening a connection, issuing a uPOW challenge or starting verification, contributes nothing. Whether hostile traffic adds net capacity has to be measured, as the README says: it is a hypothesis, not a property.

*Holds only if* (1)–(3) hold. *Does not hold* for an attacker who abandons requests after the network has spent work on them.

## 5. The attacks the issue names

### 5.1 An adversary who fails on purpose to force re-encryption

This is the central weakness of the literal design. Under M2–M4, one failed request (cost to the attacker: one request and its uPOW) makes the network:

- generate and agree on a new key across the shard's nodes;
- re-encrypt the shard's data at rest;
- deliver the new key to every legitimate holder;
- and, if the credential changes, lock its holder out until they recover.

Call the ratio of the network's cost to the attacker's cost the **amplification** of a failure. Section 7 estimates it: under M2 it grows with the size of the shard and the number of holders, and it is far above 1 for any shard worth protecting. Above 1, attacking is cheaper than defending, the opposite of the hydra. A botnet with cheap computation can trigger failures for every shard it can name, and the network spends its capacity re-encrypting instead of serving.

**Lockout as a weapon.** Under M4, failures in someone's name lock them out. An attacker who wants a member silenced at a given moment, before a vote or during a veto's deadline, only needs to fail as them. This is the old account-lockout denial of service.

*Does not hold* under M2–M4. Section 8 bounds it.

### 5.2 The cost of re-encryption to legitimate holders

Even with no attacker, ordinary mistakes trigger it (a mistyped credential, a device with a stale key, a request that times out). Every legitimate holder then has to fetch a new key, and a holder who is offline when it changes finds their next access fails, which counts as another failure (5.3). Devices with little battery or bandwidth, often those of the people with the fewest resources, pay the most. The README asks that a lost credential or a mistake be told apart from an attack. The literal design makes all three cost the same.

### 5.3 Data in flight during a change

A message encrypted under the old key and arriving after the change cannot be read. Without a rule for that window:

- it is rejected, which is a failure, which triggers another change. Two nodes that change at slightly different moments can keep each other changing: a **feedback loop** nobody has to attack;
- a partition (A6) lets each side change separately. When it heals, the sides hold different keys for the same shard. The [partition experiment in Dk Network](https://github.com/draykerdk/dk-network/blob/master/experiments/veto-partition/REPORT.md) shows partitions are where a single-history design forks;
- a device that signed or encrypted offline, as the veto chain requires, comes back with material under a key that no longer exists.

A change needs epochs: each ciphertext names the epoch of its key, the previous epoch stays readable for a bounded overlap, and a rejection for a stale epoch is answered with "use the new key", never counted as a failure.

### 5.4 Whether an attacker can tell schemes apart

Under M1 with one cipher, a key change is invisible in the ciphertext, but its timing is not. If a change follows an attacker's failure, the attacker learns that the failure was counted and when. Observing which shards change, they learn which shards their requests reached and how the network is laid out.

If the scheme itself changes (the other reading of M1), the ciphertext length, timing and handshake of each scheme can be told apart. Two further problems follow:

- **The weakest scheme sets the security.** A network that may switch among schemes is only as strong as the weakest one an attacker can make it choose. Downgrade attacks on protocols with many cipher suites (FREAK and Logjam, both in 2015) did exactly that.
- **A deterministic mutation is predictable.** If the next scheme follows from public inputs (M5), an attacker computes it too: the mutation adds no secret. If it follows from a secret, that secret is a key, and the mechanism is ordinary key derivation with extra complexity. Security should rest on keys, not on keeping the choice of scheme hidden (Kerckhoffs's principle).

*Does not hold* as a source of security under either reading of M1.

## 6. Other attacks this design invites

- **Framing through attribution (A7).** If a failure is traced to a UID by what the request claims, an attacker can make failures appear to come from someone else, so that person is told they are under suspicion, loses access, or gets a reputation for attacks. Only a failure signed with the holder's key should be attributed to them; anything else stays unattributed.
- **Attribution against anonymity.** Tracing failures to a UID must not become a way to identify members who act anonymously, such as the author of a veto. The [identity requirements of UID](https://github.com/draykerdk/uid/blob/master/docs/identity-requirements.md) (P5, P8) limit that link to the holder and to the processes that protect the network.
- **The AI verifier.** A learned verifier can be fooled by inputs crafted for it, can wrongly reject a legitimate user, and can decide differently on different nodes. Each wrong rejection is a failure that triggers the response. Its decisions need a bounded false-rejection rate, agreement across the nodes that act on them, and an appeal.
- **Dissent read as attack.** The README asks that protection not turn criticism, dissent or independent audit into suspects. A verifier trained on "unusual" requests will flag the auditor first. An audit has to be distinguishable from an attack by its signature and scope, not by how it looks.
- **Metadata.** Re-keying events, uPOW challenges and the extra relaying all reveal who talks to whom and when, to every node on the path.

## 7. What it costs

A rough model, to show the shape. The numbers are assumptions, written so anyone can change them.

For one failure on a shard:

```
attacker cost   = r                        one request and its uPOW
network cost    = k + e·D + h·d            agree on a key, re-encrypt D bytes, deliver it to h holders
amplification   = (k + e·D + h·d) / r
```

Illustration, all values assumed: a shard of D = 1 GB re-encrypted at about 1 GB/s per core, so e·D ≈ 1 core-second; key agreement among n = 5 nodes, k ≈ a few milliseconds of computation plus a round of messages; h = 1,000 holders each fetching a key, d ≈ 1 ms of server work each, so h·d ≈ 1 core-second. A uPOW priced at r = 0.1 core-seconds gives an amplification near 20. For an attacker to pay as much as the network, a request has to cost about 2 core-seconds, and that cost also falls on every legitimate request, most of them made from phones.

With envelope encryption (the other reading of M2), a change rewraps one data key instead of re-encrypting D: e·D disappears. With holders re-deriving the key from a secret they already hold (the other reading of M3), h·d disappears. What is left is k, a few milliseconds per change. Most of the literal design's cost is therefore avoidable, but only by giving up "re-encrypt the shard" as the response.

An experiment should measure these terms on real devices and report amplification, legitimate latency and availability under each attacker of section 3, as the README asks.

## 8. A version that holds

The defensible core of "living" cryptography is that keys should keep changing so that a compromise stays bounded in time and in reach. These requirements keep that core and close the attacks above:

1. **Strong fixed primitives, changed only by a versioned upgrade.** No switching among schemes at runtime and no negotiation an attacker can steer. Choose them with a post-quantum margin now: a collected copy (A3) lives for decades.
2. **Rotation on schedule and on volume.** Keys rotate per epoch and before reaching their usage limits. Ratchets give post-compromise security: a key stolen today stops opening traffic after the next epoch.
3. **Re-key on evidence, scoped to what the evidence points at.** A failure re-keys only the credential or key it gives evidence of compromise about (a credential tried from somewhere its holder has never been, a node key used twice), never a whole shard. An ordinary failure is just refused.
4. **A budget per shard and per epoch.** Changes are batched per epoch, however many failures arrive, so no attacker can make a shard change more often than the schedule allows.
5. **Amplification at most 1, by construction.** No failure may make the network spend more than the request cost to make. Use envelope encryption so that a change rewraps keys rather than data, and let holders re-derive keys rather than fetch them.
6. **Failures never lock out a holder.** Rate limits slow guessing against a credential, but its holder keeps a path that does not go through it, as UID's recovery and freeze requirements (L3, L5) describe.
7. **Epochs on everything in flight.** Each ciphertext names its key's epoch, the previous epoch stays readable for a bounded overlap, and a stale-epoch rejection is never counted as a failure.
8. **Attribute only what is signed.** A failure is linked to a UID only when the holder's key signed the request, and that link reaches only the holder and the protection processes.
9. **Proactive refresh among nodes.** Where nodes hold shares of a key, refresh the shares on schedule, so that an adversary who slowly compromises nodes one by one (A5) never holds enough shares from the same period.
10. **Work that pays the network is verified before it is counted**, and relaying for neighbours does not let a newcomer choose whose traffic it carries.

## 9. Quantum computers, massive floods and attacks driven by AI

These three come up whenever the network is described as armoured: brute force by quantum computers, floods of traffic, and attacks run with AI. This section says what each can and cannot do against the version of section 8, and what each adds to its requirements. No deployed system is mathematically invulnerable, and this document does not claim that one is. It does name the few parts that hold whatever computation an attacker has (9.4).

### 9.1 A quantum adversary

- **What a quantum computer breaks.** Shor's algorithm breaks the public-key cryptography in use almost everywhere: RSA, Diffie–Hellman and elliptic curves, Ed25519 and X25519 included. Every signature and key agreement built on them falls once a large enough quantum computer exists.
- **What it only weakens.** Grover's algorithm speeds up search quadratically, so a 256-bit key or hash keeps about 128 bits of security, still out of reach. Its speedup needs one long quantum computation: splitting the search over many machines gains far less, and it gives no help to an online guesser, whose every attempt still has to be sent to the network and answered.
- **What it does not speed up at all.** Computing a chain of hashes one after another, the work of the [uPOW](https://github.com/draykerdk/living-cryptography/blob/master/docs/upow.md). A quantum adversary pays the same price per attempt as anyone else.
- **Collect now, decrypt later (A3).** Ciphertext and key exchanges recorded today open once that computer exists. For data meant to last, and for append-only records such as the veto chain, the threat is already present.

Requirements:

- **Q1.** Key agreement is hybrid: a classical exchange (X25519) and a post-quantum key encapsulation (ML-KEM, FIPS 203) combined, so the result is safe while either holds. Signatures move to post-quantum schemes (ML-DSA, FIPS 204, or SLH-DSA, FIPS 205, whose security rests only on its hash), alongside classical ones during the transition.
- **Q2.** Symmetric keys and hashes are 256 bits.
- **Q3.** Long-lived secrets are split (9.4), so that one broken exchange yields one share, not the secret.
- **Q4.** Every primitive carries a version, and replacing one is a versioned upgrade (requirement 1). A broken scheme is retired without the runtime switching of 5.4.

### 9.2 Massive denial of service

A flood comes in two kinds, and each needs its own answer.

- **Volumetric**: packets that fill the links before any computation happens. No cryptography keeps a link from filling. The answers are capacity and spread: many entry points across operators and regions, anycast, dropping traffic that is not even well-formed, and a first reply that costs a node almost nothing and keeps no state, so that spoofed addresses cost the network nothing (as QUIC's retry does).
- **On the protocol**: requests that look legitimate and make the network compute, the deliberate failer of 5.1 at scale. Pricing works here. The [uPOW specification](https://github.com/draykerdk/living-cryptography/blob/master/docs/upow.md) makes every attempt to authenticate pay with a ticket first, checked by three independent verifiers for about 2.4% of its cost, so amplification stays below 1 (requirement 5). Tor added a similar puzzle to its onion services in 2023, after months of floods against them.

Pricing alone does not protect members: a botnet of a million machines outbids any phone. The uPOW specification's measurements show it. With a per-person quota, members all get in under a botnet of a million. Without one, ten thousand bots leave fewer than one member in ten with access. Requirements:

- **D1.** Every attempt to authenticate costs a ticket, and a failed attempt costs the network nothing beyond refusing it.
- **D2.** Each member holds a quota of attempts per epoch, presented as an anonymous single-use token: the network learns that a member spent an attempt, not which member.
- **D3.** Difficulty has a ceiling set by a low-end phone and a maximum wait. Above it, requests without a token wait or are refused while members' quotas still clear. That is the price of anonymity under attack, and it is stated rather than hidden.
- **D4.** Entry points are spread across independent operators, so that no single provider can be flooded, or ordered, to shut the door (A8).

### 9.3 Attacks driven by AI

AI changes the economics of attack more than its kind: it makes skilled work cheap and fast. What to plan for:

- **Finding flaws in the implementation.** Models that read code and search for bugs make implementation errors, not the mathematics, the likeliest way in. Answer: small audited code, memory-safe languages, primitives from reviewed libraries, fuzzing and formal verification of parsers and state machines, and reproducible builds.
- **Synthetic people.** Generated faces, voices, video and documents can pass enrolment checks built on how someone looks or sounds. One person enrolled many times turns a per-person quota (D2) and a per-person voice into a per-machine one. Answer: the [identity requirements of UID](https://github.com/draykerdk/uid/blob/master/docs/identity-requirements.md), under which personhood never rests on generated media alone.
- **Attacks on the AI verifier.** A learned model can be fooled by inputs crafted for it, and poisoned if attack traffic trains it. Answer: the verifier never decides admission (uPOW, section 8). It may weigh a request after admission; its model is versioned, fixed between reviews, and never trained online on traffic.
- **Mimicry.** An agent can imitate a member's timing, wording and habits well enough to pass behavioural checks. Answer: authenticate with keys the member holds, not with how they behave.
- **Agents with access.** An AI agent acting for a member can be steered by text it reads (prompt injection) into using the member's access. Answer: an agent gets its own scoped, revocable credential, never the member's keys, and acts such as a veto or a recovery need the member's own signature.
- **Requests and grounds fabricated at scale.** Generated text can fill a review or a veto process with plausible grounds. Per-person quotas apply there as in D2, and triage weighs grounds, not volume.

### 9.4 The layer that does not depend on hard problems

Most cryptography is secure only while some problem stays hard: factoring, a lattice problem, inverting a hash. A few constructions are secure against an adversary with unlimited computation, quantum or not. They are what can honestly be called mathematically unbreakable:

- **Secret sharing** (Shamir, 1979). A secret split into n shares so that any t of them recover it and fewer than t reveal nothing at all, not merely nothing computable. A key held as shares by independent nodes cannot be recovered by an adversary with fewer than t shares, however much computation they have.
- **Proactive refresh** (requirement 9). The shares are re-randomised every epoch, so shares stolen in different epochs do not combine. This is the sound form of "the network heals itself under attack": evidence that a node is compromised triggers an early refresh of the shares it held, scoped as in requirement 3, and what the attacker took becomes useless.
- **Authentication with one-time keys** (Wegman and Carter, 1981). Tags that no amount of computation can forge, for a key used once.

The limit: shares still travel and are stored, and the channels that carry them rest on hard problems (Q1). This layer bounds what any one compromise yields; it does not replace the others.

## 10. Prior art

- **Client puzzles and proof of work against denial of service** (Juels and Brainard, 1999; Hashcash, 1997). They charge a request before the server spends work on it, which is the right order for uPOW. They are also unfair to weak devices: an attacker's botnet computes cheaply, a member's phone does not.
- **Account lockout.** Long known to turn guessing defences into a denial of service against the account holder. That is the lesson of 5.1.
- **Ratchets** (the double ratchet of the Signal protocol). Keys that change with every exchange and give post-compromise security. This is the sound form of "keys that keep changing", driven by use rather than by failures.
- **Proactive secret sharing** (Herzberg, Jarecki, Krawczyk and Yung, 1995). Shares refreshed periodically, so an attacker who compromises parties over time never gathers a threshold from one period. It is the closest established result to a network that heals itself under attack.
- **Moving-target defence.** Changing a system's configuration to waste an attacker's reconnaissance. It works against reconnaissance of configurations, not against cryptanalysis, and its benefit has to be weighed against the cost and new failure modes the changes create.
- **Downgrade attacks** (FREAK and Logjam, 2015). Why a network that switches among schemes is as weak as its weakest scheme.
- **Post-quantum standards** (NIST FIPS 203, 204 and 205, 2024: ML-KEM, ML-DSA and SLH-DSA). The schemes Q1 names. Hybrid key agreement, classical and post-quantum together, is already deployed in TLS by major browsers.
- **Proof of work against floods on Tor onion services** (2023). A puzzle whose difficulty follows load, added after months of floods against onion services. The closest deployed precedent for the uPOW and its ceiling.
- **Secret sharing and information-theoretic authentication** (Shamir, 1979; Wegman and Carter, 1981). The layer of 9.4.
- **Honey encryption** (Juels and Ristenpart, 2014). Makes wrong guesses against a low-entropy key decrypt to plausible decoys, so an offline guesser cannot tell when they have succeeded. It is a different answer to the same worry about low-entropy secrets, and one that, unlike re-encryption, works against offline guessing.

## 11. Open questions

1. What exactly a failure is (M4), and how the verifier tells an attack from a mistake with a bounded false-rejection rate.
2. Which keys a failure can be evidence about, and how that evidence is weighed without a single node deciding alone.
3. The epoch length, the overlap window, and how they behave across a partition.
4. How uPOW is priced so that requirement 5 holds without excluding members on weak devices. The [uPOW specification](https://github.com/draykerdk/living-cryptography/blob/master/docs/upow.md) (open function [#1](https://github.com/draykerdk/living-cryptography/issues/1)) proposes a ceiling set by a low-end phone and a per-person quota, with measurements. Its own open questions remain.
5. Whether hostile traffic can contribute net useful work at all, measured against an attacker who abandons requests (section 4.3).
6. How audit and dissent are kept distinguishable from attacks by signature and declared scope.
7. Which post-quantum schemes serve the anonymous parts, blind signatures for tickets and quota tokens and proofs of standing, which are still young (Q1, D2).
8. How many shares, which threshold and which epoch length make proactive refresh affordable for a shard (9.4).

## Sources

- [Living Cryptography README](https://github.com/draykerdk/living-cryptography#readme) and [component contract](https://github.com/draykerdk/living-cryptography/blob/master/.drayker/component.yml).
- [Living cryptography — current synthesis](https://dknowledge.drayker.org/papers/main-projects/dk/living-cryptography), Dknowledge.
- [Veto partition experiment](https://github.com/draykerdk/dk-network/blob/master/experiments/veto-partition/REPORT.md), Dk Network.
- [UID identity requirements](https://github.com/draykerdk/uid/blob/master/docs/identity-requirements.md).
- [uPOW specification](https://github.com/draykerdk/living-cryptography/blob/master/docs/upow.md), Living Cryptography.
