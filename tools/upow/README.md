# uPOW: reference model

Reference model for the specification [uPOW: the admission ticket](https://github.com/draykerdk/living-cryptography/blob/master/docs/upow.md) (open function [#1](https://github.com/draykerdk/living-cryptography/issues/1)). It implements, with real SHA-256 hashing and Ed25519 signatures:

- the assignment of tasks and verifiers from a public beacon;
- the keyed audit of an encrypted fragment;
- verification by three independent verifiers;
- single-use threshold tickets and the difficulty rule;
- a model of admission at one shard under a botnet.

It is a model to reason and measure with, not software to deploy.

Node 20 or later, no dependencies.

```
npm test            # the tests, including the check that the specification's section 7 is the experiment's output
node experiment.js  # the measurements, as tables; --json for JSON
```

| file | what it does |
|---|---|
| `upow.js` | beacon, task and verifier assignment, fragments and commitments, keyed work, challenges, verification, threshold tickets, difficulty |
| `admission.js` | one epoch of admission under a botnet, with every assumption as a parameter |
| `experiment.js` | work against verification, cheating, admission under load |

**Stand-ins.** The beacon is a hash of a seed and the epoch; a real one is produced jointly by independent operators. Fragments are pseudo-random bytes standing for ciphertext. Attestations are plain Ed25519 signatures; a deployment issues them blind and with a post-quantum scheme. Keys and choices are derived from a seed so that every run repeats exactly.

If you change the model, run `node experiment.js` and replace the tables between the markers in section 7 of the specification: the tests fail until they agree.

Code under the MIT licence (see `LICENSE`); the specification under CC BY 4.0, like the rest of this repository.
