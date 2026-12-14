# Three deployed privacy circuits on the leanPCS reference prover

This directory rebuilds the proof circuits of three deployed privacy protocols on the leanPCS reference prover and measures them at the tree depths the protocols deploy:

- the Tornado Cash withdrawal, depth 20;
- the RAILGUN transfer, depth 16, with one or two inputs and two or three outputs;
- the Privacy Pools withdrawal, with a state tree and an association-set tree of up to 32 levels each.

Every hash of the originals (MiMC, Pedersen, Poseidon) is replaced by Keccak-256, one Keccak call for one original hash call. RAILGUN's signature check on an elliptic curve is replaced by a hash-based check. Everything else is meant to be the original statement: the same private and public values, the same checks, the same tree depths. The mapping tables below say, line by line, what was kept, what was replaced and what was left out.

These circuits replace two looser ones in [the earlier comparison](../comparison/README.md): its `withdrawal` case was a simplified bearer note, and its `change` case used the note format of Tint, an experimental pool, not RAILGUN's.

## What was shown and what was not

Shown, by running code on synthetic inputs:

- Each circuit computes the same public values as an independent implementation of the statement outside any circuit, on real small trees.
- For each circuit at its protocol's depth, a proof was generated, Rust verified it in full, and the verifier contract accepted its first stage in a modified EVM.
- Bad witnesses (a wrong Merkle path, a wrong nullifier, an unbalanced or out-of-range amount, and others) do not reach the public values the contract would compute, and their proofs are refused.

Not shown:

- **Nothing here is zero knowledge, secure or post-quantum because it ran.** The prototype's proofs are not zero knowledge: the proof data exposes values that depend on the witness. The leanPCS repository says so itself, and [a separate study](../zk/README.md) looks at what hiding would cost.
- Tables of 2^23 rows are outside the prototype's security parameters. Three of the six deployed shapes measured here need one. Those results measure speed and size only, and are marked wherever they appear.
- No pool contract was built. The contract tested here is the proof verifier alone. The pool's own work (recomputing the digest of the public values, checking the root and the nullifier, moving tokens) is described but not run.
- The contract does not check the proof data. In the leanPCS draft, the protocol checks it once for a whole block. Here only Rust checks it.
- The circuits were not audited, and Keccak-256 is used without any domain separation beyond what the originals have.

## Terms used for the prover

- **Row.** The prover's circuit is a list of rows. Each row computes one gate on bits, `out = y XOR (c AND NOT x)`. One Keccak-f permutation (the inner function of Keccak-256, run once for every 136 bytes hashed) takes about 113,000 rows, and a tree level, with its inputs and its swap, about 114,000.
- **Table.** The rows are padded to a power of two. Proving time and memory follow the size of this table, not the exact row count. The prototype's parameters cover tables of up to 2^22 rows (4,194,304).
- **Witness.** The value of every row for one set of private inputs.
- **Reduction.** The first stage of a proof. The prover commits to the witness and reduces "every gate and every wire is right" to three claims of the form "this committed table, read as a polynomial, takes this value at this point". The contract checks this stage. It reads 273 bytes.
- **Proof data.** The three polynomial opening proofs that show the three claims hold. Together they are about 0.9 MB. The contract does not read them.
- **Public digest.** The prover exposes exactly two public 32-byte values, called `y` and `root`. A circuit with more public values hashes them into `y`, and the contract recomputes that hash from its calldata.

## Results

Sizes, from building each circuit and counting its rows:

| Circuit | Keccak calls | Permutations | Rows | Table | Fits 2^22 rows |
|---|---:|---:|---:|---:|---|
| Tornado Cash withdrawal, depth 20 | 23 | 24 | 2,740,446 | 2^22 | yes |
| RAILGUN transfer, 1 input x 2 outputs, depth 16 | 24 | 25 | 2,851,447 | 2^22 | yes |
| RAILGUN transfer, 1 input x 3 outputs, depth 16 | 25 | 26 | 2,966,035 | 2^22 | yes |
| RAILGUN transfer, 2 inputs x 2 outputs, depth 16 | 43 | 44 | 5,019,556 | 2^23 | no, outside the prototype's parameters |
| RAILGUN transfer, 2 inputs x 3 outputs, depth 16 | 44 | 45 | 5,134,144 | 2^23 | no, outside the prototype's parameters |
| Privacy Pools withdrawal, state depth 32 and association-set depth 32 | 70 | 71 | 8,152,857 | 2^23 | no, outside the prototype's parameters |
| Privacy Pools withdrawal, state depth 15 and association-set depth 14 (not the deployed maximum) | 35 | 36 | 4,131,053 | 2^22 | yes |

Proving, on a 16 GB laptop under memory pressure (medians over runs without swap-out where there were any; a row marked "all runs" has no clean run behind it):

| Circuit | Runs without swap-out | Witness | Reduction | Proof data | Total | Peak memory footprint | Peak resident memory |
|---|---:|---:|---:|---:|---:|---:|---:|
| Tornado Cash withdrawal, depth 20 | 5 of 6 | 0.020 s | 3.74 s | 1.78 s | 5.49 s | 5.85 GiB | 4.31 GiB |
| RAILGUN transfer, 1 input x 2 outputs, depth 16 | 4 of 6 | 0.020 s | 3.41 s | 2.00 s | 5.48 s | 5.86 GiB | 4.34 GiB |
| RAILGUN transfer, 1 input x 3 outputs, depth 16 | 5 of 6 | 0.021 s | 3.42 s | 1.70 s | 5.15 s | 5.86 GiB | 4.41 GiB |
| RAILGUN transfer, 2 inputs x 2 outputs, depth 16 (all runs, swapped ones included) | 3 of 3 used | 0.046 s | 17.09 s | 9.10 s | 25.16 s | 11.63 GiB | 5.27 GiB |
| RAILGUN transfer, 2 inputs x 3 outputs, depth 16 (all runs, swapped ones included) | 3 of 3 used | 0.048 s | 13.26 s | 8.83 s | 22.14 s | 11.63 GiB | 6.08 GiB |
| Privacy Pools withdrawal, state depth 32 and association-set depth 32 (all runs, swapped ones included) | 3 of 3 used | 0.043 s | 14.09 s | 9.05 s | 22.73 s | 11.63 GiB | 5.94 GiB |
| Privacy Pools withdrawal, state depth 15 and association-set depth 14 (not the deployed maximum) | 3 of 3 | 0.024 s | 3.21 s | 1.76 s | 5.30 s | 5.86 GiB | 4.44 GiB |

Each column is its own median, so a total need not equal the sum of the three columns before it.

Proof data, the contract check and Rust verification (medians over all runs):

| Circuit | Proof data: witness table | wiring table | quotient table | total | Calldata | Claims | Execution gas | Rust: reduction | Rust: proof data |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Tornado Cash withdrawal, depth 20 | 284,520 B | 284,952 B | 343,080 B | 912,520 B | 273 B | 3 | 15,753 | 34 µs | 8.2 ms |
| RAILGUN transfer, 1 input x 2 outputs, depth 16 | 285,080 B | 284,920 B | 343,080 B | 913,128 B | 273 B | 3 | 15,753 | 32 µs | 8.4 ms |
| RAILGUN transfer, 1 input x 3 outputs, depth 16 | 284,840 B | 284,568 B | 343,160 B | 912,728 B | 273 B | 3 | 15,753 | 33 µs | 8.2 ms |
| RAILGUN transfer, 2 inputs x 2 outputs, depth 16 | 296,712 B | 296,904 B | 355,848 B | 949,144 B | 273 B | 3 | 16,013 | 43 µs | 15.2 ms |
| RAILGUN transfer, 2 inputs x 3 outputs, depth 16 | 296,360 B | 296,712 B | 354,728 B | 948,088 B | 273 B | 3 | 16,013 | 48 µs | 10.3 ms |
| Privacy Pools withdrawal, state depth 32 and association-set depth 32 | 295,368 B | 296,584 B | 355,432 B | 947,160 B | 273 B | 3 | 16,013 | 45 µs | 27.0 ms |
| Privacy Pools withdrawal, state depth 15 and association-set depth 14 (not the deployed maximum) | 284,344 B | 284,184 B | 343,576 B | 912,328 B | 273 B | 3 | 15,753 | 31 µs | 8.2 ms |

Times are for a 10-core Apple M1 Pro with 16 GB, with four prover threads. The laptop was under memory pressure from other applications throughout. A run counts as clean when the system's swap-out counter did not move while it ran. Medians are over clean runs only. The section on [measurements](#measurements) gives the method, every run, and the cases where three clean runs were not obtained.

## How to reproduce

You need a recent Rust toolchain with edition 2024 support, Git, a POSIX shell and Python 3. Run these in this directory.

```sh
run=$(mktemp -d)
work=$(sh build.sh "$run")            # the checkout; binaries are in $work/target/release/examples
(cd "$work" && cargo test --release --locked -p quotient --lib pools:: -- --test-threads 2)
"$work/target/release/examples/pool_rows" | diff -u rows.csv -
"$work/target/release/examples/pool_proofs" reject 1
sh mutation_check.sh "$work"
sh measure.sh "$work/target/release/examples/pool_proofs" > "$run/runs.txt"
python3 summarize.py | diff -u results.json -
```

With no further arguments, `measure.sh` proves the six deployed shapes three times each. The three that need a 2^23-row table take about 12 GiB of memory. To run fewer, name the cases, for example `sh measure.sh "$work/target/release/examples/pool_proofs" tornado:20 railgun:1:2:16`.

[The build](build.sh) first runs [the comparison's build](../comparison/build.sh), which makes a patched checkout of [leanPCS](https://github.com/leanEthereum/leanPCS/tree/053995903ac65b735b85cfc891de23bec009efa4) at commit `0539959`. It then applies [one line](pools.patch) that registers the new module and copies in [the sources](overlay). `LEANPCS_SOURCE` can name a local Git mirror. The last command checks the recorded [summary](results.json) against the raw logs in [`logs`](logs) and [`rows.csv`](rows.csv); to summarize new measurements, put the new log in `logs/` under a name that starts with `runs-`.

`pool_proofs` takes a circuit, its shape and a fixture number, for example `tornado 20 1`, `railgun 2 2 16 1` or `privacy-pools 32 32 1`. The fixture number seeds synthetic inputs. It is not a source of private randomness.

The sources:

| File | What it holds |
|---|---|
| [`pools/mod.rs`](overlay/crates/membership/quotient/src/pools/mod.rs) | The shared gadgets: Keccak-256 of any length, the Merkle level, the integer adder, the flag byte. |
| [`pools/tornado.rs`](overlay/crates/membership/quotient/src/pools/tornado.rs) | The Tornado Cash withdrawal, its statement outside the circuit, and its tests. |
| [`pools/railgun.rs`](overlay/crates/membership/quotient/src/pools/railgun.rs) | The RAILGUN transfer, likewise. |
| [`pools/privacy_pools.rs`](overlay/crates/membership/quotient/src/pools/privacy_pools.rs) | The Privacy Pools withdrawal, likewise. |
| [`pools/trees.rs`](overlay/crates/membership/quotient/src/pools/trees.rs) | The two kinds of Merkle tree, built outside any circuit, that the tests check paths against. |
| [`pool_proofs.rs`](overlay/crates/membership/evm/examples/pool_proofs.rs) | Proves a case, verifies it in Rust, checks the reduction in the EVM, prints one line. |
| [`pool_rows.rs`](overlay/crates/membership/evm/examples/pool_rows.rs) | Counts rows at every depth without proving. |

## How the originals were translated

The same rules apply to all three circuits.

**Values.** Every field element of an original becomes a 32-byte word, with an integer stored big-endian, as the EVM stores a `uint256`. Where the original limits a value to `k` bits with `Num2Bits(k)`, only the low `k` bits of the word are inputs and the rest is the constant zero, so the limit holds by construction. Where the original puts no limit on a value, all 256 bits are inputs. A word can hold values at or above the originals' field modulus. Nothing in these circuits reduces modulo anything, so that changes no check.

**Hashes.** Each hash call of the original becomes one Keccak-256 call over the same inputs in the same order, each input a word. The two Pedersen hashes in Tornado Cash work on bits, and their replacements hash the same bytes. A call on up to 135 bytes costs one permutation. A longer one costs two.

**Public values.** The second public value, `root`, is the Merkle root that the circuit computes from the spent note. The first, `y`, is the Keccak-256 of every public signal of the original, in the order the original's verifier takes them, each as a word. This follows the convention of the existing harness. In a pool, the contract would compute `y` from the same values in its calldata and pass `y` and `root` to the verifier.

**Equalities with public signals.** The originals constrain a computed value to equal a public input, for example `nullifierHash === hasher.nullifierHash`. Here the computed value is what gets hashed into `y`, so the equality holds by construction. If the prover's calldata names any other value, the contract computes a different `y`.

**Other checks.** A row in this prover only computes. It has no constraint that can fail. A check that is not an equality with a public signal becomes a wire that must be zero. The OR of all such wires is the low bit of one extra byte at the end of the preimage of `y`, called the flag byte, and the contract hashes that byte as zero. A witness that breaks a check still fills the circuit, but it reaches a `y` that the contract will not compute. The existing transfer circuit uses the same device. Soundness of these checks therefore rests on the collision resistance of Keccak-256, on top of the proof system.

**No domain separation was added.** In the originals, hashes with different numbers of inputs are different functions. Here, hashes are separated only by the length of their preimage. Where the original uses the same Poseidon arity for different purposes (RAILGUN's nullifier, note public key and tree nodes are all `Poseidon(2)`), the rebuilt circuit uses 64-byte Keccak calls for all of them, which is the same situation. One separation is lost: RAILGUN's master public key was `Poseidon(3)` and is now also a 64-byte call. A production design would add tags.

## Tornado Cash withdrawal

Original: [`tornadocash/tornado-core`](https://github.com/tornadocash/tornado-core/tree/1ef6a263ac6a0e476d063fcb269a9df65a1bd56a) at `1ef6a263ac6a0e476d063fcb269a9df65a1bd56a`, [`circuits/withdraw.circom`](https://github.com/tornadocash/tornado-core/blob/1ef6a263ac6a0e476d063fcb269a9df65a1bd56a/circuits/withdraw.circom) and [`circuits/merkleTree.circom`](https://github.com/tornadocash/tornado-core/blob/1ef6a263ac6a0e476d063fcb269a9df65a1bd56a/circuits/merkleTree.circom), instantiated as `Withdraw(20)`. Rebuilt in [`tornado.rs`](overlay/crates/membership/quotient/src/pools/tornado.rs).

| Original | Rebuilt circuit | Status |
|---|---|---|
| Private `nullifier`, `Num2Bits(248)` | 248 input bits (31 bytes) | Kept. The range holds by construction. |
| Private `secret`, `Num2Bits(248)` | 248 input bits (31 bytes) | Kept. |
| `commitment = Pedersen(496)` of the nullifier's bits then the secret's bits | `Keccak256(nullifier[31] ‖ secret[31])`, 62 bytes, the same byte string `cli.js` hashes | Replaced. One permutation. |
| `nullifierHash = Pedersen(248)` of the nullifier's bits | `Keccak256(nullifier[31])`, 31 bytes | Replaced. One permutation. |
| `hasher.nullifierHash === nullifierHash` (public) | The computed hash is the word hashed into `y`. | Kept, by construction. |
| Private `pathElements[20]` | 20 words of input bits | Kept. |
| Private `pathIndices[20]`, each forced to 0 or 1 in `DualMux` | 20 input bits | Kept. An input bit is 0 or 1 by its own gate. |
| `DualMux`: swap the node and the path element when the index is 1 | The same swap, three rows a bit | Kept. |
| `HashLeftRight = MiMCSponge(2, 1)` with key 0, once a level | `Keccak256(left ‖ right)`, 64 bytes, once a level | Replaced. One permutation a level. |
| `root === hashers[levels - 1].hash` (public) | The last node is the public value `root` and the first word of `y`'s preimage. | Kept, by construction. |
| Public `recipient`, `relayer`, `fee`, `refund`, each squared so the proof depends on it | Four words of input bits that enter `y`'s preimage and nothing else | Kept. The squares are not needed: the digest binds the values. |
| Six public signals passed to the verifier | `y = Keccak256(root ‖ nullifierHash ‖ recipient ‖ relayer ‖ fee ‖ refund)`, 192 bytes | Added. The original has no such hash. Two permutations. |
| No other check | No flag byte | Nothing to flag. |

Counts at depth 20: 22 original hash calls become 22 Keccak calls, plus the digest: 23 calls and 24 permutations.

Differences from the original, and why:

1. The public digest is an added hash. The prover exposes two public values and the original has six.
2. `root` appears twice, as the second public value and inside the digest. The digest would cost two permutations with or without it.
3. The four bound values are full words, as the original's field elements are. A digest that left out `root` and held `fee` and `refund` in 16 bytes each would be 128 bytes, which fits one block, and the circuit would have 23 permutations, not 24. I did not do this because the original takes full field elements. (Inferred from the preimage length. Not built.)

What stays in the contract, as in the original: the list of known roots, the spent-nullifier set, `fee <= denomination`, and the tree itself, whose node hash would become `keccak256`.

## RAILGUN transfer

Original: [`Railgun-Privacy/circuits-v2`](https://github.com/Railgun-Privacy/circuits-v2/tree/0aa2d13763a9fcfbb7b7ea9c02e004e71f1394bb) at `0aa2d13763a9fcfbb7b7ea9c02e004e71f1394bb`, [`joinsplit.circom`](https://github.com/Railgun-Privacy/circuits-v2/blob/0aa2d13763a9fcfbb7b7ea9c02e004e71f1394bb/src/library/joinsplit.circom), [`nullifier-check.circom`](https://github.com/Railgun-Privacy/circuits-v2/blob/0aa2d13763a9fcfbb7b7ea9c02e004e71f1394bb/src/library/nullifier-check.circom) and [`merkle-proof-verifier.circom`](https://github.com/Railgun-Privacy/circuits-v2/blob/0aa2d13763a9fcfbb7b7ea9c02e004e71f1394bb/src/library/merkle-proof-verifier.circom), instantiated as `JoinSplit(nInputs, nOutputs, 16)`. The depth is `TREE_DEPTH = 16` in [`Commitments.sol`](https://github.com/Railgun-Privacy/contract/blob/36bcf5ed7cf94bfafb6e1a303e1832c769c16780/contracts/logic/Commitments.sol#L30). [`circuitConfigs.js`](https://github.com/Railgun-Privacy/circuits-v2/blob/0aa2d13763a9fcfbb7b7ea9c02e004e71f1394bb/lib/circuitConfigs.js) generates every shape with at least one input, at least one output and at most 14 of both together. Rebuilt in [`railgun.rs`](overlay/crates/membership/quotient/src/pools/railgun.rs) for any shape, and measured for 1 x 2, 1 x 3, 2 x 2 and 2 x 3. A transfer that also pays a broadcaster has three outputs.

| Original | Rebuilt circuit | Status |
|---|---|---|
| Public `merkleRoot` | The first input's computed root: the public value `root` and the first word of the message | Kept. |
| Public `boundParamsHash` | A word of input bits that enters the message and nothing else, as in the original | Kept. |
| Public `nullifiers[nInputs]`, `commitmentsOut[nOutputs]` | Computed in the circuit and hashed into the message | Kept, by construction. |
| Private `token`, `nullifyingKey`, `randomIn[]`, `npkOut[]` | A word of input bits each | Kept. |
| Private `valueIn[]`, no range check | A word of input bits each, no range check | Kept. |
| Private `valueOut[]`, `Num2Bits(120)` (step 6) | 120 input bits each | Kept. The range holds by construction. |
| Private `leavesIndices[]`, `Num2Bits(16)` inside the Merkle verifier | 16 input bits each | Kept. |
| Private `pathElements[][16]` | 16 words of input bits for each input | Kept. |
| Private `publicKey[2]`, a point on BabyJubJub | Not an input. `publicKey = Keccak256(spendingKey)`, one word | Replaced. See below. |
| Private `signature[3]` (`R8x`, `R8y`, `S`) | Private `spendingKey`, a word of input bits | Replaced. See below. |
| Step 1: `messageHash = Poseidon(nInputs + nOutputs + 2)` of `merkleRoot`, `boundParamsHash`, the nullifiers, the output commitments | `y = Keccak256` of the same words in the same order, then the flag byte: 161 bytes for 1 x 2, 193 for 1 x 3 and 2 x 2, 225 for 2 x 3 | Replaced. Two permutations. It is also the public digest, because the message is exactly the public signals. |
| Step 2: `EdDSAPoseidonVerifier`: `S` below the subgroup order, `Poseidon(5)` of `R8`, the key and the message, three point doublings, the key is not the identity, a variable-base and a fixed-base scalar multiplication, a point addition, two equalities | `publicKey = Keccak256(spendingKey)`, 32 bytes | Replaced by knowledge of a preimage. One permutation. |
| Step 3: `NullifierCheck`: `Poseidon(2)(nullifyingKey, leafIndex)` equals the public nullifier | `Keccak256(nullifyingKey ‖ leafIndex)`, 64 bytes, the index as a word | Replaced. The equality holds by construction. |
| Step 4: `mpk = Poseidon(3)(publicKey[0], publicKey[1], nullifyingKey)` | `Keccak256(publicKey ‖ nullifyingKey)`, 64 bytes | Replaced. Two words, not three, because the public key is one word. |
| Step 5: `npk = Poseidon(2)(mpk, randomIn)` | `Keccak256(mpk ‖ random)`, 64 bytes | Replaced. |
| Step 5: `commitment = Poseidon(3)(npk, token, valueIn)` | `Keccak256(npk ‖ token ‖ value)`, 96 bytes | Replaced. |
| Step 5: `MerkleProofVerifier(16)`: `Switcher` and `Poseidon(2)` a level | The same swap and `Keccak256(left ‖ right)`, 64 bytes, a level | Replaced. One permutation a level. |
| Step 5: each input's root equals `merkleRoot` | The first input's root is `merkleRoot`. Every later input's root must equal it, bit for bit (flag byte). | Kept. |
| Step 7: `Poseidon(3)(npkOut, token, valueOut) === commitmentsOut` | `Keccak256(npkOut ‖ token ‖ value)`, 96 bytes | Replaced. The equality holds by construction. |
| Step 8: `sumIn === sumOut`, in the field | The two sums are equal as integers (flag byte). The adders widen by one bit for each term, so no sum wraps. | Kept, and without a modulus. |

Counts for `nInputs` and `nOutputs` at depth 16: the original has `3 + 19 nInputs + nOutputs` hash calls, counting the one inside the signature check. The rebuilt circuit has the same number of Keccak calls: `Keccak256(spendingKey)` stands where the signature's internal hash was. The message hash takes two permutations, so there is one more permutation than there are calls.

### The signature check

The original proves that an EdDSA signature over the message hash verifies under the note owner's public key. A signature on an elliptic curve cannot be part of a post-quantum design, so it had to go. The rebuilt circuit keeps the key hierarchy and replaces the check with the simplest hash-based one: the prover knows the `spendingKey` whose hash is the public key.

```
spendingKey ──Keccak──▶ publicKey ─┐
                                    ├─Keccak──▶ masterPublicKey ─┐
                    nullifyingKey ──┘                             ├─Keccak──▶ notePublicKey
                                                         random ──┘
```

The master public key, the note public key, the commitment and the nullifier are derived as in the original. A party that holds the nullifying key but not the spending key can still compute nullifiers and cannot spend (test `the_spending_key_is_needed`).

What changes:

1. **Who can prove.** In the original, the proof needs a signature, not the signing key. The key can stay in a hardware wallet or with a co-signer while another device or service builds the proof. Here the spending key is a witness of the circuit. Whoever builds the proof holds the key and can spend every note it controls, now and later. Delegated proving and a separate signing device are lost unless that device builds the whole proof.
2. **What authorizes a transaction.** In the original, one signature authorizes one message. Here the proof is the authorization, and it is tied to its message because the message hash is the public value `y`: the proof is a signature of knowledge on the public signals. Unforgeability no longer rests on a signature scheme. It rests on the proof system's knowledge soundness and on the preimage resistance of Keccak-256.
3. **What a leak costs.** In the original, the witness holds a signature, which is useless for any other message. Here the witness holds the key itself. This prototype's proof data is not zero knowledge, so this substitution is only meaningful with a proof system that hides the witness. Nothing here shows that.
4. **Signing features.** Threshold or multi-party signing of the EdDSA key has no counterpart here.

A closer replacement would verify a hash-based signature inside the circuit. That takes hundreds of hash calls per signature, each about 114,000 rows here, which is far beyond the tables this prototype supports. (Inferred from the size of such signatures. Not built.)

### Other differences from the original

1. The balance is checked over the integers. The original checks it modulo the field's prime and relies on every note in the tree holding less than 2^120, which the contract and the output range check ensure. The integer check needs no such argument.
2. An unshield uses the same circuit in the original: the contract recomputes the last output commitment from a public preimage. That contract step would become one `keccak256` and is not built here.
3. If `merkleRoot` were left out of the message, the 1 x 2 message would be 129 bytes and cost one permutation, not two. I kept it because the original signs it. (Inferred from the preimage length. Not built.)

## Privacy Pools withdrawal

Original: [`0xbow-io/privacy-pools-core`](https://github.com/0xbow-io/privacy-pools-core/tree/6f82c0b7ca0e8cfdbcb693cc15af35a457ab978a) at `6f82c0b7ca0e8cfdbcb693cc15af35a457ab978a`, [`withdraw.circom`](https://github.com/0xbow-io/privacy-pools-core/blob/6f82c0b7ca0e8cfdbcb693cc15af35a457ab978a/packages/circuits/circuits/withdraw.circom), [`commitment.circom`](https://github.com/0xbow-io/privacy-pools-core/blob/6f82c0b7ca0e8cfdbcb693cc15af35a457ab978a/packages/circuits/circuits/commitment.circom) and [`merkleTree.circom`](https://github.com/0xbow-io/privacy-pools-core/blob/6f82c0b7ca0e8cfdbcb693cc15af35a457ab978a/packages/circuits/circuits/merkleTree.circom), instantiated as `Withdraw(32)` ([`src/index.ts`](https://github.com/0xbow-io/privacy-pools-core/blob/6f82c0b7ca0e8cfdbcb693cc15af35a457ab978a/packages/circuits/src/index.ts#L19-L23)). The maximum depth is `MAX_TREE_DEPTH = 32` in [`State.sol`](https://github.com/0xbow-io/privacy-pools-core/blob/6f82c0b7ca0e8cfdbcb693cc15af35a457ab978a/packages/contracts/src/contracts/State.sol#L37). Rebuilt in [`privacy_pools.rs`](overlay/crates/membership/quotient/src/pools/privacy_pools.rs).

| Original | Rebuilt circuit | Status |
|---|---|---|
| Public `withdrawnValue`, `Num2Bits(128)` (step 5) | 128 input bits, a word in `y`'s preimage | Kept. |
| Public `stateRoot`, `stateRoot === stateRootChecker.out` (step 3) | The computed root: the public value `root` and a word in `y`'s preimage | Kept, by construction. |
| Public `ASPRoot`, `ASPRoot === ASPRootChecker.out` (step 4) | The computed root, a word in `y`'s preimage | Kept, by construction. |
| Public `stateTreeDepth`, `ASPTreeDepth` | Six input bits each, a word each in `y`'s preimage | Kept. |
| Public `context`, squared so the proof depends on it (step 9) | A word of input bits that enters `y`'s preimage and nothing else | Kept. The square is not needed. |
| Outputs `newCommitmentHash`, `existingNullifierHash` (steps 2 and 8) | Computed, a word each in `y`'s preimage | Kept. |
| Private `label`, `existingNullifier`, `existingSecret`, `newNullifier`, `newSecret` | A word of input bits each | Kept. |
| Private `stateSiblings[32]`, `ASPSiblings[32]` | 32 words of input bits each | Kept. |
| Private `stateIndex`, `ASPIndex`, `Num2Bits(32)` | 32 input bits each | Kept. |
| Private `existingValue`; `remainingValue = existingValue - withdrawnValue`; `Num2Bits(128)` of `remainingValue` (step 5) | `remainingValue` is 128 input bits. `existingValue` is the 129-bit sum `remainingValue + withdrawnValue`, computed by an adder that cannot wrap. | Kept. The same relation, written as an addition. |
| Step 1: `Poseidon(1)(existingNullifier)` | `Keccak256(nullifier)`, 32 bytes | Replaced. |
| Step 1: `precommitment = Poseidon(2)(nullifier, secret)` | `Keccak256(nullifier ‖ secret)`, 64 bytes | Replaced. |
| Step 1: `commitment = Poseidon(3)(value, label, precommitment)` | `Keccak256(value ‖ label ‖ precommitment)`, 96 bytes | Replaced. |
| Steps 3 and 4: `LeanIMTInclusionProof(32)`, twice. `LessEqThan(6)`: the declared depth is at most 32. | The six depth bits are compared with the constant 32 (flag byte). | Kept. |
| The same template: `MultiMux1` and `Poseidon(2)` at each of 32 levels | The same swap and `Keccak256(left ‖ right)`, 64 bytes, at each of 32 levels | Replaced. One permutation a level. |
| The same template: `IsZero(sibling)`; the node stays unchanged where the sibling is zero | The OR of the sibling's 256 bits chooses between the hash and the unchanged node. | Kept. This is the run-time depth. |
| Step 6: `existingNullifier` differs from `newNullifier` | The OR of the bitwise differences must be one (flag byte). | Kept. |
| Step 7: new commitment: `Poseidon(2)`, `Poseidon(3)` | Two Keccak calls, 64 and 96 bytes | Replaced. |
| Step 7: `Poseidon(1)(newNullifier)`, computed and discarded (`_ <== newCommitmentHasher.nullifierHash`) | Not computed | Omitted. It constrains nothing. Including it costs one more permutation (see below). |
| Eight public signals passed to the verifier | `y = Keccak256(newCommitmentHash ‖ existingNullifierHash ‖ withdrawnValue ‖ stateRoot ‖ stateTreeDepth ‖ ASPRoot ‖ ASPTreeDepth ‖ context ‖ flag byte)`, 257 bytes, in the order of `ProofLib.sol` | Added. Two permutations. |

Counts at depths 32 and 32: the original has 70 Poseidon calls. The rebuilt circuit has 70 Keccak calls (one original call omitted, the digest added) and 71 permutations.

### The run-time depth

The original uses a lean incremental Merkle tree. Its depth grows with the number of leaves, and a node that has no sibling is passed up unchanged. One circuit serves every depth up to 32 because each level keeps the node unchanged where the sibling it is given is zero, and a proof for a shallower tree is padded with zero siblings. The declared depth is a public input that the circuit only compares with 32. The original's own comment calls it unused.

**I reproduced this, and did not substitute a fixed-depth path.** The rebuilt circuit has 32 levels for each tree, a zero test and a selection at each level, and the same comparison of the declared depth. The tests build real lean trees of 1 to 40 leaves and check the circuit against them, including leaves whose proofs skip levels.

What it costs: the circuit computes all 32 hashes for each tree whatever the tree's current depth, as the original does. A shallow tree is no cheaper to prove. The zero test and the selection add 768 rows a level: a level costs about 114,900 rows here and about 114,140 in the other two circuits. The row sweep below counts circuits built for smaller maximum depths, which is what a pool with a lower `MAX_TREE_DEPTH` would use.

### Other differences from the original

1. The discarded hash of the new nullifier is left out. With it, the circuit at depths 32 and 32 has 72 permutations and 8,265,396 rows, against 71 and 8,152,857. Both need a 2^23-row table. (Ran: `rows.csv`, last line, and the test `the_unused_hash_changes_nothing_but_the_counts`.)
2. `existingValue` is not a free input (see the table). The set of accepted values is the same.
3. The original's `LessEqThan(6)` also accepts 31 field elements just below the prime as a declared depth, because of how the comparison is built; the pool contract rejects them. The six bits here cannot express them. (Read in circomlib's `comparators.circom`. Not run.)
4. The measurements at depths 32 and 32 give every level a nonzero sibling, so every level hashes. The paths are synthetic, not paths of a tree with four billion leaves.

## Measurements

Host: an Apple M1 Pro with 10 cores (8 performance cores) and 16 GB, macOS 26.7.2, Rust 1.99.1, release mode, `RUSTFLAGS="-C target-cpu=native"`, `LEANVM_NUM_THREADS=4`, on December 14, 2026. [The measurement script](measure.sh) proves one case per process, one process at a time, and records the system's swap counters, free memory and load average before and after each run. The raw output is in [`logs/runs-1-table-2p22.txt`](logs/runs-1-table-2p22.txt), [`logs/runs-2-table-2p22.txt`](logs/runs-2-table-2p22.txt) and [`logs/runs-3-table-2p23.txt`](logs/runs-3-table-2p23.txt), and [`results.json`](results.json) has every run.

**What the times cover.** Witness is the time to compute every row's value from the input bits. Reduction is the first stage of the proof. Proof data is the time to make the three opening proofs. The total is their sum. It leaves out making the synthetic inputs and building the circuit (about 10 to 30 ms), indexing the circuit (0.2 to 0.9 s, done once per circuit, not per proof) and verification.

**What the memory figures cover.** Both are for the whole process, indexing and verification included. Peak resident memory is the largest resident set, the figure the earlier comparison reports. Peak memory footprint is what `/usr/bin/time -l` reports. It also counts the process's pages that the system had compressed or swapped out, so it is the better measure of what the prover needs when memory is short. On this machine the resident peak stayed well below the footprint in every run, which means part of the prover's own memory was compressed even in runs without swap-out.

**Memory pressure.** Between 12 and 22 GB of swap was in use during the measurements, most of it by other applications, and the one-minute load average at the start of a run was between 9 and 50 in the two series that recorded it. A run is clean when the system-wide swap-out counter did not move while it ran. The first runs of the first series pushed other applications' memory out to swap and are not clean. Later runs found that memory free.

- **2^22-row cases** (Tornado Cash, RAILGUN 1 x 2 and 1 x 3, and Privacy Pools at depths 15 and 14): each has at least three clean runs. Their medians are in the table. Clean runs of the same circuit still ranged from 3.1 to 4.9 s for the reduction, so the machine's state shows in these numbers.
- **2^23-row cases** (RAILGUN 2 x 2 and 2 x 3, Privacy Pools at depths 32 and 32): **no clean run was obtained, and I do not think one is possible on this machine.** The prover's footprint is 11.6 GiB of the laptop's 16 GB, and every run swapped out between 4 and 11 GB. The times in the table for these three cases come from swapped runs and are marked. They show that the proofs complete and verify. They are not a fair measure of proving speed. They are also outside the prototype's security parameters.

**Privacy Pools at its deployed maximum.** At depths 32 and 32 the circuit has 8,152,857 rows. It does not fit 2^22 rows. It fits a 2^23-row table with 235,751 rows to spare. It ran there three times, each proof verified, and every run swapped heavily. The largest Privacy Pools configuration that ran cleanly is the largest that fits 2^22 rows: depths that add up to 29, measured at 15 and 14, three clean runs of three.

**Proof data.** The three opening proofs are counted as leanPCS's own benchmark counts them: 24 bytes for each field element of the transcript, 32 for each sibling hash, 8 for each word of an opened row, no framing. Their sizes move by a few hundred bytes from run to run with the transcript. They follow the table size, not the circuit: about 913 KB at 2^22 rows and about 948 KB at 2^23.

**The contract check.** The verifier contract reads 273 bytes: the two public values (64), the two commitment roots (64), six field elements of the reduction (144) and one byte that names the transaction's frame of claims. The frame is 97 bytes and declares three claims. Execution costs 15,753 gas at 2^22 rows and 16,013 at 2^23. These figures also follow the table size alone, and they match the earlier comparison's. They leave out what a pool would add: its public signals in calldata (192 bytes for Tornado Cash, 161 to 225 for RAILGUN, 257 for Privacy Pools) and one `keccak256` over them, which the EVM prices at 66 to 84 gas for these lengths. (That price is inferred from the gas schedule. It was not run.) The `draft_model_gas` field in the logs, 31,680 for every case, is the leanPCS draft's formula for a transaction with one such call. It is not a measurement.

**Rust verification.** For every run, Rust reconstructed the reduction from the contract's statement (30 to 50 microseconds) and verified all three opening proofs (about 8 ms at 2^22 rows in runs without swap-out, and up to 36 ms in swapped runs). A `RESULT` line is printed only after both passed, after the witness was checked against every gate and wire, and after the contract returned true.

Every run, in the order of the summary. A case is named by the program's arguments. The three series are the three log files above, in order. A swap-out of 0 marks a clean run.

| Case | Fixture | Swap-out | Swap-in | Witness | Reduction | Proof data | Footprint | Resident | Log |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `tornado:20` | 1 | 1,160 MB | 13 MB | 0.021 s | 5.71 s | 2.96 s | 5.85 GiB | 3.04 GiB | series 1 |
| `tornado:20` | 2 | 0 | 12 MB | 0.020 s | 4.93 s | 2.65 s | 5.85 GiB | 3.96 GiB | series 1 |
| `tornado:20` | 3 | 0 | 25 MB | 0.020 s | 3.80 s | 1.81 s | 5.85 GiB | 4.17 GiB | series 1 |
| `tornado:20` | 4 | 0 | 1 MB | 0.030 s | 3.74 s | 1.71 s | 5.85 GiB | 4.31 GiB | series 2 |
| `tornado:20` | 5 | 0 | 1 MB | 0.020 s | 3.31 s | 1.78 s | 5.85 GiB | 4.64 GiB | series 2 |
| `tornado:20` | 6 | 0 | 2 MB | 0.020 s | 3.10 s | 1.78 s | 5.85 GiB | 4.41 GiB | series 2 |
| `railgun:1:2:16` | 1 | 588 MB | 168 MB | 0.021 s | 5.13 s | 3.20 s | 5.85 GiB | 3.57 GiB | series 1 |
| `railgun:1:2:16` | 2 | 298 MB | 62 MB | 0.021 s | 4.42 s | 2.65 s | 5.86 GiB | 4.09 GiB | series 1 |
| `railgun:1:2:16` | 3 | 0 | 8 MB | 0.020 s | 3.69 s | 2.21 s | 5.85 GiB | 4.19 GiB | series 1 |
| `railgun:1:2:16` | 4 | 0 | 2 MB | 0.020 s | 3.25 s | 1.80 s | 5.86 GiB | 4.49 GiB | series 2 |
| `railgun:1:2:16` | 5 | 0 | 2 MB | 0.020 s | 3.15 s | 1.65 s | 5.86 GiB | 4.66 GiB | series 2 |
| `railgun:1:2:16` | 6 | 0 | 11 MB | 0.021 s | 3.56 s | 2.30 s | 5.86 GiB | 4.03 GiB | series 2 |
| `railgun:1:3:16` | 1 | 984 MB | 235 MB | 0.026 s | 5.30 s | 5.16 s | 5.86 GiB | 3.28 GiB | series 1 |
| `railgun:1:3:16` | 2 | 0 | 4 MB | 0.022 s | 3.66 s | 1.66 s | 5.86 GiB | 4.81 GiB | series 1 |
| `railgun:1:3:16` | 3 | 0 | 2 MB | 0.021 s | 3.42 s | 1.70 s | 5.86 GiB | 4.53 GiB | series 1 |
| `railgun:1:3:16` | 4 | 0 | 1 MB | 0.022 s | 3.34 s | 1.70 s | 5.86 GiB | 4.41 GiB | series 2 |
| `railgun:1:3:16` | 5 | 0 | 7 MB | 0.019 s | 3.51 s | 1.76 s | 5.86 GiB | 4.20 GiB | series 2 |
| `railgun:1:3:16` | 6 | 0 | 3 MB | 0.020 s | 3.29 s | 1.84 s | 5.86 GiB | 4.13 GiB | series 2 |
| `railgun:2:2:16` | 1 | 6,112 MB | 1,322 MB | 0.046 s | 17.09 s | 8.03 s | 11.63 GiB | 4.90 GiB | series 3 |
| `railgun:2:2:16` | 2 | 10,851 MB | 7,827 MB | 0.045 s | 20.29 s | 11.70 s | 11.63 GiB | 5.27 GiB | series 3 |
| `railgun:2:2:16` | 3 | 5,161 MB | 2,473 MB | 0.075 s | 13.27 s | 9.10 s | 11.63 GiB | 5.62 GiB | series 3 |
| `railgun:2:3:16` | 1 | 5,630 MB | 3,107 MB | 0.045 s | 13.26 s | 8.83 s | 11.63 GiB | 6.87 GiB | series 3 |
| `railgun:2:3:16` | 2 | 4,214 MB | 1,797 MB | 0.049 s | 12.13 s | 6.85 s | 11.63 GiB | 6.08 GiB | series 3 |
| `railgun:2:3:16` | 3 | 10,498 MB | 7,560 MB | 0.048 s | 15.22 s | 17.68 s | 11.63 GiB | 5.59 GiB | series 3 |
| `privacy-pools:32:32` | 1 | 7,058 MB | 4,139 MB | 0.044 s | 16.12 s | 11.52 s | 11.63 GiB | 5.94 GiB | series 3 |
| `privacy-pools:32:32` | 2 | 5,446 MB | 3,202 MB | 0.043 s | 14.09 s | 8.18 s | 11.63 GiB | 6.51 GiB | series 3 |
| `privacy-pools:32:32` | 3 | 6,493 MB | 3,260 MB | 0.043 s | 13.63 s | 9.05 s | 11.63 GiB | 5.45 GiB | series 3 |
| `privacy-pools:15:14` | 4 | 0 | 1 MB | 0.022 s | 3.21 s | 1.74 s | 5.86 GiB | 4.70 GiB | series 2 |
| `privacy-pools:15:14` | 5 | 0 | 35 MB | 0.024 s | 3.52 s | 1.76 s | 5.86 GiB | 3.86 GiB | series 2 |
| `privacy-pools:15:14` | 6 | 0 | 1 MB | 0.026 s | 3.17 s | 2.97 s | 5.86 GiB | 4.44 GiB | series 2 |

## Depth limits from row counts

These numbers come from building the gates of each circuit at every depth and counting rows. No proof is involved. [`rows.csv`](rows.csv) holds all 1,193 counts, including every pair of Privacy Pools depths from 1 to 32. Each count includes the 504 rows that pack the public values and the 16 random rows the prover reserves.

In all three circuits, 36 permutations fit 2^22 rows and 37 do not.

| Circuit | Permutations at depth `d` | Rows for each extra level | Deepest tree in 2^22 rows | Rows there | Rows one level deeper |
|---|---|---:|---:|---:|---:|
| Tornado Cash withdrawal | `d + 4` | 114,140 | 32 | 4,110,126 | 4,224,266 |
| RAILGUN 1 x 2 | `d + 9` | 114,142 | 27 | 4,107,009 | 4,221,151 |
| RAILGUN 1 x 3 | `d + 10` | 114,142 | 26 | 4,107,455 | 4,221,597 |
| RAILGUN 2 x 2 | `2d + 12` | 228,284 | 12 | 4,106,420 | 4,334,704 |
| RAILGUN 2 x 3 | `2d + 13` | 228,284 | 11 | 3,992,724 | 4,221,008 |
| Privacy Pools withdrawal, depths `s` and `a` | `s + a + 7` | 114,904 to 114,926 | `s + a` up to 29 | 4,131,053 to 4,131,065 | 4,245,957 to 4,245,973 |

- **Tornado Cash** fits at its deployed depth of 20 and up to depth 32. Its tree contract accepts at most 31 levels.
- **RAILGUN** at its deployed depth of 16 fits with one input and does not fit with two: 2 x 2 has 5,019,556 rows and 2 x 3 has 5,134,144. With two inputs the deepest tree that fits is 12 levels for 2 x 2 and 11 for 2 x 3. In a 2^23-row table, which is outside the prototype's parameters, both fit up to depth 30.
- **Privacy Pools** fits 2^22 rows exactly when the state depth and the association-set depth add up to at most 29. That is 406 of the 1,024 pairs: a state tree of depth `s` leaves room for an association-set tree of depth `29 - s`, for example 15 and 14, 20 and 9, or 24 and 5. Here a depth means the maximum depth the circuit is built for, the `maxTreeDepth` of the original's template. A circuit built for 32 levels costs the same for a tree that is only 10 deep. At the deployed maximum of 32 and 32 the circuit has 8,152,857 rows, nearly twice the limit.

The row counts are not exactly linear in the depth for Privacy Pools, because the comparison of the declared depth with the maximum costs a few rows more or less depending on the maximum. The table gives the range.

## Tests that bad witnesses are rejected

A bad witness is not refused by a gate that fails, because this prover's rows only compute. It is refused because it leads to public values that the contract would not compute. Each negative test runs the circuit on a bad witness, checks that the witness still fills the circuit (every gate and every wire holds), and checks that the two public values it reaches differ from the ones the contract would derive from the public signals the prover sends.

### Unit tests

All 26 pass ([`logs/tests.log`](logs/tests.log)). They use trees of depth 4 or 5. The circuits at the deployed depths are the same code with a longer loop, and each measured run checks, before proving, that its witness reaches the statement computed outside the circuit. The positive tests compare each circuit with the statement computed outside any circuit, on real trees: a fixed-depth tree with zero-filled empty leaves for Tornado Cash and RAILGUN, and lean incremental trees of several sizes for Privacy Pools. The circuit's Keccak-256 is compared with two independent implementations at every preimage length the circuits use.

| Circuit | What is rejected | Test |
|---|---|---|
| Tornado Cash | A wrong Merkle path: a wrong sibling, a wrong side, a deposit that is not in the tree | `tornado::tests::a_wrong_merkle_path_is_rejected` |
| | A wrong nullifier: a public nullifier hash that is not the hash of the note's nullifier, and another nullifier in the witness | `tornado::tests::a_wrong_nullifier_is_rejected` |
| | Another recipient, relayer, fee or refund than the proof was made for | `tornado::tests::the_proof_is_bound_to_recipient_relayer_fee_and_refund` |
| | (This circuit has no amounts.) | |
| RAILGUN | A wrong Merkle path for the first input (sibling, position, a note not in the tree) and for the second input (flag byte) | `railgun::tests::a_wrong_merkle_path_is_rejected` |
| | A wrong nullifier: a public nullifier of another position, and another nullifying key | `railgun::tests::a_wrong_nullifier_is_rejected` |
| | An unbalanced transfer: one output one more, one less, or 2^100 more than the inputs allow | `railgun::tests::an_unbalanced_transfer_is_rejected` |
| | An out-of-range amount: an output of 2^120 more than its 120 bits, and an input word of 2^128 or more | `railgun::tests::an_out_of_range_output_is_rejected` |
| | A wrong spending key with the right nullifying key, and another token | `railgun::tests::the_spending_key_is_needed` |
| | Another `boundParamsHash`, another output commitment, the outputs in another order | `railgun::tests::the_proof_is_bound_to_the_public_signals` |
| Privacy Pools | A wrong state path (sibling, side, a sibling zeroed out, a commitment not in the tree), a wrong association-set path (sibling, side), another label | `privacy_pools::tests::a_wrong_merkle_path_is_rejected` |
| | A wrong nullifier: a public nullifier hash that is not the hash of the commitment's nullifier, another nullifier in the witness, and a new nullifier equal to the existing one | `privacy_pools::tests::a_wrong_nullifier_is_rejected` |
| | A wrong amount: withdrawing more than the commitment holds, a withdrawn value above 128 bits, a withdrawn value other than the one subtracted, a new commitment that keeps too much, another existing value | `privacy_pools::tests::a_wrong_amount_is_rejected` |
| | A declared depth above the maximum, for either tree | `privacy_pools::tests::a_declared_depth_above_the_maximum_is_rejected` |
| | A change to any one of the eight public signals | `privacy_pools::tests::the_proof_is_bound_to_the_public_signals` |

One case is not refused by the circuit, in the original or here. A note that is not in the tree, spent alone, gives a valid proof for a root that is not the tree's. The contract's list of known roots is what refuses it. The RAILGUN test `an_unbalanced_transfer_is_rejected` asserts exactly that, so the gap is recorded and not hidden.

### End to end

[`pool_proofs reject`](overlay/crates/membership/evm/examples/pool_proofs.rs) takes 14 bad cases at depth 2 through the real prover, the Rust verifier and the EVM ([`logs/reject.log`](logs/reject.log)): three for Tornado Cash (wrong Merkle path, wrong nullifier, another recipient), five for RAILGUN 2 x 2 (wrong Merkle path, wrong nullifier, unbalanced, out-of-range output, wrong spending key) and six for Privacy Pools (wrong state path, wrong association-set path, wrong nullifier, withdrawing more than held, reused nullifier, depth above the maximum). In each case:

1. The prover makes a proof for the statement the bad witness reaches. That proof is valid for that statement, which nobody asked for.
2. For the statement the contract would compute, Rust's reduction derives three other claims, and the proof data does not prove them. Verification of the opening proofs fails.
3. The contract reverts when the transaction declares the claims that the proof data does prove.
4. The contract returns true when the transaction declares the claims the contract derives, which are the unproven ones. This is expected and it matters: the contract binds three claims to the statement, and it does not check proof data. In the leanPCS draft the protocol refuses a transaction whose declared claims are not proven. Nothing in this prototype's EVM does that, so step 2 is where the bad proof is actually caught.

### Removing a check

A test that passes says little unless it would fail without the check. [`mutation_check.sh`](mutation_check.sh) removes one check at a time and reruns the unit tests ([`logs/mutation.log`](logs/mutation.log)). All eight removals made at least one test fail: RAILGUN's balance check, its shared-root check and its 120-bit output range; Privacy Pools' nullifier inequality, its depth bound and its zero-sibling rule; the link between the flag byte and the checks; and the recipient in Tornado Cash's digest.

## What failed, was skipped, or is uncertain

Failed or not possible:

- **No clean run at 2^23 rows.** RAILGUN 2 x 2, RAILGUN 2 x 3 and Privacy Pools at 32 and 32 each ran three times and verified, and every run swapped out several GB. Their timings are not medians over clean runs. See [Measurements](#measurements).
- **Three of the six deployed shapes need a 2^23-row table**, which is outside the prototype's security parameters.
- The times for the 2^22-row cases come from clean runs on a machine that was still short of memory and busy with other work. An idle machine with more memory would be faster. The leanPCS repository reports about 1 s for a 2^22-row membership proof on 8 server cores. (Read in its `AGENTS.md`. Not reproduced here.)

Skipped:

- **The pool contracts.** No contract recomputes the digest, checks the root or the nullifier, or moves tokens. The digest's gas is inferred, not run.
- **Proof data on chain.** The EVM does not check the opening proofs. Rust does.
- **Trees at full depth.** The measured paths are synthetic: random siblings that fold to some root. Real trees are used only in the tests, at depths 4 and 5.
- **A hash-based signature for RAILGUN.** The signature check was replaced by knowledge of a key, with the consequences listed above.
- **Splitting a two-input transfer into several proofs**, which the earlier comparison did for Tint's format. It was not rebuilt for RAILGUN's format.
- **The Privacy Pools ragequit circuit**, which is the commitment hasher on its own. Only the withdrawal was rebuilt.
- **Zero knowledge.** Not attempted. The prototype's proof data depends on the witness in the clear, and in the RAILGUN circuit the witness now includes the spending key.

Choices I was unsure about. Each is the reading I judged closest to the original, and each changes a count only where stated:

1. **The discarded hash in Privacy Pools.** The original computes `Poseidon(1)(newNullifier)` and throws the result away. I left it out because it constrains nothing. A reader who counts hash calls in the R1CS will count it. With it: 72 permutations and 8,265,396 rows at 32 and 32, still a 2^23-row table.
2. **RAILGUN's input values.** The original puts no range check on them, so I made them full words. Making them 120 bits would remove a few hundred rows and change no result.
3. **Tornado Cash's root inside the digest.** It is already the second public value. I included it so that the digest covers every public signal in all three circuits. It costs no permutation.
4. **The width of Tornado Cash's `recipient` and `relayer`.** Full words, as the original's field elements. The contract's `address` type limits them, as it does in the original.
5. **RAILGUN's public key as one word.** The original's public key is a curve point with two coordinates, so its master public key hashes three values. With a hashed key there is one value to hash, and I did not pad the preimage to imitate the original's shape.
6. **The leaf index as a full word** in RAILGUN's nullifier preimage, with only its low 16 bits free. This matches a field element limited by `Num2Bits(16)`.
7. **The message hash as the public digest in RAILGUN.** The original computes the message hash only to sign it. I kept it as a hash over the same values and let it serve as the digest, since the prover needs a digest of exactly those values. Counting a separate digest would add two permutations.
8. **Domain separation.** None was added (see [How the originals were translated](#how-the-originals-were-translated)).
9. **The existing value in Privacy Pools** as a sum, not a free input (see that section).

The build was checked from an empty directory with [`build.sh`](build.sh) ([`logs/build-from-scratch.log`](logs/build-from-scratch.log)).

## Evidence

Each claim is marked **ran** (code was run and the log is kept), **read** (read in a source) or **inferred** (reasoned, not run).

| Claim | Basis | Where |
|---|---|---|
| Hash and permutation counts, rows, table size for every shape and depth | ran | [`rows.csv`](rows.csv); the `counts` tests in [`logs/tests.log`](logs/tests.log) |
| Deepest trees and depth pairs that fit 2^22 rows | ran | [`rows.csv`](rows.csv), summarized in [`results.json`](results.json) under `depth_limits_from_row_counts` |
| Each circuit computes the statement of an independent implementation on real trees | ran | `honest_*` tests, [`logs/tests.log`](logs/tests.log) |
| The circuit's Keccak-256 is Ethereum's at every length used | ran | `pools::tests::keccak_matches_at_every_length_used`, [`logs/tests.log`](logs/tests.log) |
| Bad witnesses are rejected (unit level) | ran | [`logs/tests.log`](logs/tests.log) |
| Bad witnesses are rejected through the prover, the Rust verifier and the EVM | ran | [`logs/reject.log`](logs/reject.log) |
| Removing any one of eight checks makes a test fail | ran | [`logs/mutation.log`](logs/mutation.log) |
| Timings, memory, swap, proof data sizes, calldata, claims, gas at the deployed depths | ran | [`logs/runs-1-table-2p22.txt`](logs/runs-1-table-2p22.txt), [`logs/runs-2-table-2p22.txt`](logs/runs-2-table-2p22.txt), [`logs/runs-3-table-2p23.txt`](logs/runs-3-table-2p23.txt) |
| Rust verified the reduction and all three opening proofs, and the contract accepted, for every `RESULT` line | ran | the same logs; the program asserts each before it prints |
| The build works from an empty directory | ran | [`logs/build-from-scratch.log`](logs/build-from-scratch.log) |
| What each original circuit contains | read | the pinned sources linked in each section; circomlib `v2.0.5` for `EdDSAPoseidonVerifier`, `Switcher`, `MultiMux1`, `LessEqThan` |
| Deployed depths: Tornado Cash 20, RAILGUN 16, Privacy Pools up to 32 and 32 | read | `Withdraw(20)` in `withdraw.circom`; `TREE_DEPTH` in `Commitments.sol`; `MAX_TREE_DEPTH` in `State.sol` and `params: [32]` in `src/index.ts` |
| RAILGUN shapes 1 x 2, 1 x 3, 2 x 2, 2 x 3 exist | read | `lib/circuitConfigs.js` |
| A 2^23-row table is outside the prototype's security parameters | read | [`../leanpcs.patch`](../leanpcs.patch), the comment on `MAX_LOG_ROWS` |
| The prototype's proof data is not zero knowledge | read | leanPCS `AGENTS.md` at the pinned commit |
| Gas of the digest a pool would compute (66 to 84 gas) | inferred | the EVM's price for `keccak256`: 30 gas plus 6 a word |
| Savings from a narrower Tornado Cash digest or a RAILGUN message without the root | inferred | preimage lengths against the 136-byte block of Keccak-256 |
| A hash-based signature inside the circuit would not fit | inferred | the size of such signatures against 114,000 rows a permutation |
| An idle machine with more memory would prove faster, and a clean 2^23-row run is not possible on this laptop | inferred | the footprint against 16 GB; the spread between clean runs |
