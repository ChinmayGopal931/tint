# Spike: a post-quantum Tint spend on leanPCS (hash-based proofs, binary fields)

Status: research spike, 2026-12-06. Branch `spike/whir-leanpcs`. Not production code, not audited.

## In plain English

The Ethereum Foundation now says BN254, the curve under Tint's Groth16 proofs, should be treated as breakable. The
ecosystem is moving to hash-based proofs (WHIR), but checking one directly inside a contract costs millions of gas.
leanPCS, a draft EIP, moves the expensive part of that check out of the contract and into one shared proof per block,
so the contract only does a small final check.

This spike writes Tint's spend as a leanPCS circuit, including Tint's real accumulator (the skew-MMR), and measures it
on the prototype:

- A 1-input, 1-output, 1-withdrawal spend against the real 42-deep skew-MMR verifies for **31,680 gas**.
- Tint's largest shape (5 inputs, 5 outputs, 2 withdrawals) proves as six linked proofs and verifies for **164,760 gas**
  in total, less than today's Groth16 verifier alone (204,304).
- A whole spend, run end to end through a minimal pool contract on the prototype's EVM (Tint's accumulator and frontier
  check, nullifiers, the leanPCS verifiers, an ERC-20 payout), executes in **97,561 gas** for 1×1×1 and 340,261 for
  5×5×2, against 375,617 and 563,420 for Tint's Groth16 `operate` today. The pool leaves out Tint's policy calls and
  operation hashing.
- Proving takes 0.8 to 3.2 seconds for proofs of 2^20 to 2^22 rows on a laptop, doubling with each size. The real
  accumulator needs 2^23 rows, one step above the prototype's limit, which this spike raises: that proof takes
  **7.8 seconds and about 12 GiB** of memory.
- Under the gas rules coming with Glamsterdam, a nullifier write costs about 110k gas, so storage, not proof
  verification, becomes the main cost of a private transfer. A leanPCS spend's checks fit inside EIP-8141's public
  mempool budget; a Groth16 spend's do not.

The limits: the prototype's proofs are not zero-knowledge yet, it runs over GF(2^192) rather than the EIP's GF(2^128),
the 2^23 size is outside the range its security analysis certifies, and leanPCS is not scheduled for any fork. Hegota does schedule frame transactions
(EIP-8141), which leanPCS builds on.

![Gas to verify hash-based spend proofs](img/verification-gas.png)

![Client-side cost of one leanPCS proof](img/prover-scaling.png)

## How this compares

Gas to verify, from different sources. Sizes, security levels and accounting differ, so this is not like-for-like.

| Route | Gas | Status | Source |
|---|---|---|---|
| Groth16 over BN254 (Tint today), `verify` call execution | 204,304 | treat as insecure | measured here |
| One WHIR opening checked in Solidity (2^22, 100-bit), transaction | 2.97M to 5.65M | works today | [sol-whir-p3](https://github.com/ethereum/sol-whir-p3), [ethresear.ch](https://ethresear.ch/t/evm-verification-of-whir-over-a-31-bit-field/24902) |
| A leanVM proof checked in Solidity, transaction | 10.67M | works today | [sol-whir-p3](https://github.com/ethereum/sol-whir-p3) |
| Topi settlement (two spends, one WHIR terminal proof) | about 16.3M | research testnet | [Topi](https://github.com/Naveen-6087/topi) |
| leanPCS, Tint 1×1×1 with the real skew-MMR (this spike) | 31,680 | draft EIP, prototype | measured here |
| leanPCS, Tint 5×5×2, six proofs (this spike) | 164,760 | draft EIP, prototype | measured here |

The leanPCS figures follow the EIP draft's accounting: the larger of standard and floor (64 gas a byte) pricing of the
calldata and the claim frame, plus `5,000 + 1,000 × claims`, leaving out EIP-8141's 12,000 per transaction and 475
per frame. The proofs' openings (about 890 KiB each) are checked off-chain by the block's aggregator, not by the
contract. EIP-8141 itself notes that "a STARK verified by a contract typically needs more than `MAX_VERIFY_GAS`", so
the Solidity routes above cannot use the public mempool.

## What was built

All of it lives in `spikes/whir-leanpcs/`: an overlay of new files copied into a pinned leanPCS checkout, a patch to
leanPCS, and `run.sh`, which does both and runs everything.

### The circuit (`overlay/crates/membership/quotient/src/tint.rs`)

leanPCS's Keccak-256 membership example (`crates/membership/quotient`) is a general circuit framework: every row is one
gate, `V = Y + C + X·C` over GF(2^64), which on bits is Keccak's χ (`Y ⊕ (C ∧ ¬X)`) and gives XOR, NOT, AND and OR. A
copy-constraint permutation wires the rows together, and any circuit reduces to the same 3 PCS claims. On-chain
verification is a generated contract taking a fixed two-word statement `(y, root)`, so the gas does not depend on
what the circuit computes, only on its size. (leanPCS's quotient protocol is adapted from leanVM's Flock quotient.)

On that builder, Tint's spend with Keccak-256 in place of Poseidon2:

- `npk = H(nk)`, `policyHash = H(policyAddress ‖ policyWitness)`
- `commitment = H(asset[20] ‖ amount[16] ‖ policyHash ‖ npk ‖ random)`: 132 bytes, one Keccak-f permutation
- `nullifier = H(nk ‖ commitment)`
- value conservation with exact integer adders, `Σ in = Σ out + Σ withdrawals`, so no wraparound
- membership, either a plain Keccak Merkle path (the first measurement's stand-in), or **Tint's skew-MMR**: `skew-mmr`
  at `828dacc` (the hashed-leaf variant) with `SkewMmrWithHistory`'s default hash `keccak256(abi.encode(element, left,
  right))`. The note's node is `H(commitment ‖ c0 ‖ c1)`, up to 42 steps fold it into its tree's root (`H(element ‖
  sibling ‖ node)` or `H(element ‖ node ‖ sibling)`, a step skipped once the path ends), and that root must be one of
  the frontier's 42 roots, chosen by a one-hot tree index. The statement's `root` is `keccak256` of the 42 roots,
  which the contract recomputes from the roots it already checks against its history ring.
- **split spends**: a spend too large for one proof becomes one proof per input and a balance proof. Each input proof
  computes `link = H(asset ‖ amount ‖ blind)` for its note; the balance proof opens every link and checks the sum. A
  link hides its amount (fresh `blind`) and binds it (a Keccak preimage), and every proof hashes the same `bind`.
- `y` is a Keccak digest of every other public signal (nullifiers, policy addresses, links or output commitments,
  withdrawal amounts, the asset, `bind`, and a `flags` byte), which the contract recomputes from calldata. The builder
  has no assert-equal, so every must-be-zero wire (unequal roots, a path that misses the frontier, two trees chosen,
  unbalanced values) is OR-ed into `flags`, which the contract hashes as zero.

Tests (`cargo test --release -p quotient --lib tint`) check the circuit against a native implementation for full and
split spends, and against `skew-mmr` itself: the random spends draw their notes from a real 4,096-element `skew-mmr`
accumulator and use its proofs, which the native fold must reproduce. They also check that forged paths raise the
flag (a wrong sibling, step element or child, a flipped direction, a truncated path, another tree, another owner's
key), that an unbalanced split spend moves the balance proof's statement, and that another frontier moves `root`.
`benches/tint_spend.rs` runs the real prover and verifies every proof in Rust, openings included. `evm/tests/tint_gas.rs`
deploys leanPCS's generated verifier for each circuit (revm with the prototype's EIP-8141 frames and `FIELD_MUL`),
checks that real proofs are accepted and a wrong `y` is refused, and reports gas the way the EIP draft does.

### The patch to leanPCS (`leanpcs.patch`)

Besides registering the module, the benchmark and the `skew-mmr` dependency, the patch raises the prototype's size
limit by one step, from 2^22 to 2^23 rows, because one input against a 42-deep skew-MMR needs about 6.8M rows:

- `MAX_LOG_ROWS` 22 → 23 (`quotient/src/protocol.rs`) and `MAX_VARIABLES` 28 → 29 (`pcs_claim/src/lib.rs`): the
  quotient table of a 2^23-row circuit has 29 variables, inside the EIP's `MAX_PCS_VARIABLES = 32`.
- The vendored leanVM verifier tabulates WHIR's per-round query counts for 15 to 28 variables. Those 14 entries are
  exactly what leanVM's own parameter code (`pcs::whir::config_for_rate`, its 128-bit Johnson-regime profile with
  17-bit grinding) derives for those sizes, at all four rates. The patch adds the entry that code derives for 29
  variables (rate 1/2: queries `[225, 56, 32, 23, 18, 14]`) and lets the verifier accept that size. Nothing else of
  leanVM changes, and circuits up to 2^22 rows are unaffected: their rows, gas and verifier contract are identical.
- What is not extended: the level-0 list sizes that `PCS_CLAIM.md` certifies for out-of-domain binding stop at
  `n = 28`. Treat 2^23-row proofs as a performance measurement, not a security claim.

## Results

Machine: Apple M1 Pro (10 cores, 16 GB), macOS, `RUSTFLAGS=-C target-cpu=native`, leanPCS `38432076` plus
`leanpcs.patch`.

### Verification gas (measured)

| Spend | Accumulator | Proofs (rows) | Calldata | Claims | Execution | Gas |
|---|---|---|---|---|---|---|
| 1×1×0 | Merkle, depth 30 | 1 (4,109,287 of 2^22) | 273 B | 3 | 15,753 | 31,680 |
| 1×1×1 | Merkle, depth 29 | 1 (4,111,648 of 2^22) | 273 B | 3 | 15,753 | 31,680 |
| 1×1×1 | skew-MMR, 42 deep | 1 (6,957,755 of 2^23) | 273 B | 3 | 16,013 | 31,680 |
| 5×5×2 | skew-MMR, 42 deep | 6: 5 × 6,838,312 of 2^23, and 1,499,228 of 2^21 | 1,638 B | 18 | 95,558 | 164,760 |

Every row is floor-bound: one proof is `64 × (273 + 97) + 5,000 + 3 × 1,000`, and six are
`64 × (1,638 + 577) + 5,000 + 18 × 1,000`. The six proofs were verified in separate contract calls and priced as one
frame transaction (calldata and claims together, executions summed). The end-to-end test below runs them in one
transaction: each proof's claims sit in their own frame, and each verifier call names its frame, so no change to the
verifier is needed. One proof of the whole
5×5×2 spend against the skew-MMR would need 29,407,984 rows (2^25).

### A whole spend, end to end (measured)

`pool/src/TintLean.sol` is a minimal Keccak-note pool: it inherits Tint's `SkewMmrWithHistory` unchanged (42 deep,
default Keccak hash, 256-entry history), checks the frontier with its `verifyFrontier`, marks nullifiers, recomputes
each proof's `y` and `root` from calldata, calls the generated leanPCS verifiers, appends the output commitments, emits
them with their ciphertexts, and pays withdrawals out through an ERC-20 transfer to an existing holder.
`evm/tests/tint_pool.rs` rebuilds the accumulator on-chain with one deposit per element (4,097 for 1×1×1), proves a
spend bound to `keccak256(abi.encode(msg.sender, recipients))`, runs it in one frame transaction, and checks that a
replay, another sender and a stale frontier are each refused. Prices are the prototype's (Cancun, today's rules).

| Spend | Note ciphertext | Calldata | Claim frames | Execution | Frame transaction | As a plain call |
|---|---|---|---|---|---|---|
| 1×1×1 | 258 B (X25519) | 1,028 B | 1 | 97,561 | 119,529 | 131,001 |
| 1×1×1 | 1,314 B (with ML-KEM-768) | 2,084 B | 1 | 106,225 | 147,584 | 156,561 |
| 5×5×2, six proofs | 258 B | 3,684 B | 6 | 340,261 | 426,561 | 415,261 |
| 5×5×2, six proofs | 1,314 B | 8,964 B | 6 | 383,128 | 633,944 | 542,608 |

"Frame transaction" is the EIP draft's accounting (the larger of standard and floor pricing over calldata and claim
frames, plus `5,000 + 1,000 × claims`), without EIP-8141's 12,000 base and 475 per frame. "As a plain call" is
`21,000 + calldata + execution`. A deposit (the Keccak append and its event, no token transfer) executes in 28,428 gas.

Against Tint today (`operate` 375,617 and 563,420 of execution) this pool leaves out the policy contract calls,
Tint's operation hashing and its adapter paths, so the comparison is indicative. Large ML-KEM ciphertexts put the
5×5×2 frame transaction on the calldata floor.

### Proving (measured)

Medians of three runs, each timing witness, reduction and openings (the index is committed once per circuit and
excluded). None of these runs swapped; the 2^23 runs were taken with other applications closed.

| Rows | Shape | Prover | Peak memory |
|---|---|---|---|
| 913,367 of 2^20 | 1×1×0, Merkle depth 2 | 0.82 s | 1.8 GiB |
| 1,826,487 of 2^21 | 1×1×0, Merkle depth 10 | 1.59 s | 3.6 GiB |
| 4,109,287 of 2^22 | 1×1×0, Merkle depth 30 | 3.16 s | 6.0 GiB |
| 6,957,755 of 2^23 | 1×1×1, skew-MMR | 7.80 s (8.52, 7.71, 7.80) | 9.5 GiB resident, 11.8 GiB peak footprint |

Time and memory roughly double with each size. The full 5×5×2 split (five 2^23 proofs and one 2^21) took 53 seconds
in one run, with some swapping in the later proofs; five clean 2^23 proofs and the balance proof would be about 41
seconds. Every proof's openings verified in Rust.

The proof calldata is 273 bytes, about the same as Groth16's 256. Earlier single runs at 2^22 took 3.0 to 5.1 seconds
with 3.6 to 6.0 GiB peak; memory varies between sessions.

### Reproduced from a fresh clone

On 2026-12-06 `run.sh` was rerun from a fresh clone of leanPCS at `38432076`. Every gas figure and row count of the
first measurement matched exactly, and the patch leaves them unchanged.

### Tint today (Groth16/BN254), measured in this worktree

`forge test --match-path test/TintBenchmark.t.sol --gas-report`, using the real `TintVerifier` behind the
benchmark's `AlwaysTrueVerifier`:

| | 1×1×1 | 5×5×2 | Shield |
|---|---|---|---|
| README | 389,443 | 577,359 | 94,881 |
| `operate` average (function gas) | 375,617 | 563,420 | 94,881 (median `deposit`) |
| of which the Groth16 `verify` call | 204,304 | 204,304 | none |
| of which Poseidon2 (`compress`, 9,375 each) | 1 call (the append) | 5 calls | 2 calls |

## Costs after Glamsterdam (derived)

The measurements above use today's prices. Glamsterdam (live on Sepolia since 2026-10-06; mainnet pencilled for
2027-01-26) prices new state (EIP-8037), state access (EIP-8038) and calldata (EIP-7976) differently. Combining the measurements above with those rules
([appendix](whir-leanpcs-glamsterdam-costs.md)), in thousand gas, whole transaction:

| | 1×1×1 | 5×5×2 |
|---|---|---|
| Today, Groth16 | ≈410 | ≈628 |
| Glamsterdam, Groth16 | ≈537 | ≈1,143 |
| Glamsterdam, leanPCS and a Keccak MMR | ≈347 | ≈1,044 |
| the same, with EIP-8250 keyed nonces and EIP-8272 recent roots | ≈343 | ≈1,041 |
| extra for ML-KEM-768 note ciphertexts (1,088 B per output) | +26 to +30 | +128 to +240 |

- A nullifier write goes from about 22.2k gas to about 110.2k (`2,100 + 100 + 100 + 10,000 + 97,920`), so five
  nullifiers cost about 551k and dominate a 5×5×2 spend. Verification drops to about 27k (one proof) and 125k (six).
- Keyed nonces do not save gas under the current EIP-8250 (each fresh key is `12,100 + 97,920`); their value is
  mempool validity, below.
- Post-quantum note encryption is a real cost: under EIP-7976's floor an ML-KEM-768 ciphertext is about 70k gas per
  output, and it puts the 5×5×2 frame transaction on the floor.

## The EIP-8141 public mempool (derived)

Privacy pools can drop relayers if a spend's validation fits the public mempool's budget
([#25889](https://ethresear.ch/t/25889)). Under the current EIP-8141, EIP-8250 and EIP-8272 texts:

- A leanPCS spend's validation prefix (`recent_root_verify`, then Tint's `self_verify` with the PIOP verifier) costs
  about 22k gas for one input and 85k for five (six proofs), under `MAX_VERIFY_GAS = 100,000`. It fits only if the
  verifier holds its circuit commitment in code: validation may not read storage outside `tx.sender`.
- Each nullifier as a keyed nonce budgets 97,920 state gas, so five use 489,600 of `MAX_VERIFY_STATE_GAS = 500,000`.
  Five inputs is the most a public-mempool spend can have.
- The Groth16 equivalent needs about 197k (#25889's 211,828 counted an older 20,000 per nullifier): it does not fit.
- EIP-8141's policy of one pending frame transaction per sender, which EIP-8250 keeps, means a pool used as the shared
  `tx.sender` can have only one pending public-mempool spend at a time. EIP-8250 notes a future policy may relax it.
- The leanPCS draft targets an older EIP-8141 with signature entries; EIP-8141 now has proof frames whose contract
  verifiers run in a pure context. How a leanPCS claim attaches to a transaction under proof frames is not specified
  yet.

## What a privacy pool needs from leanPCS v1

1. **Zero-knowledge openings.** The prototype's openings are leanVM's WHIR, which shows Merkle leaves in the clear.
   leanPCS's protocol is zero-knowledge over any zero-knowledge PCS (its formal statement `zeroKnowledge_of_pcs`), so
   ZK-WHIR is the remaining gap, and its prover cost and parameters are unknown.
2. **At least 2^23-row proofs (29 variables),** with verifier parameters and certificates to match. One input against a
   2^42-capacity accumulator needs 6.8M rows; the EIP's `MAX_PCS_VARIABLES = 32` would cover it.
3. **A client-sized prover.** About 6 GiB at 2^22 and 11.8 GiB at 2^23 (measured peak footprint) is beyond phones and beyond
   wasm32's 4 GiB address space. Either a memory-lean prover, or cheap support for many small proofs per spend: each
   extra proof adds about 26.6k gas here (`(164,760 − 31,680) / 5`, on the floor), so splitting is affordable on-chain.
4. **Binding to transactions under today's EIP-8141**, compatible with the validation prefix's rules (no storage reads,
   pure-context verifiers).
5. **Public-mempool room for shared senders**: the one-pending-transaction rule and the 500k state-gas cap limit
   relayer-free pools more than verification does.
6. **The cost of aggregating a wallet's own openings** (the mode-1 wrapper), which this spike did not measure.

The prover is also where most of the gap to other hash-based work lies. A Tornado-style withdrawal on Flock proves in
about 29 ms with a batched circuit ([#26163](https://ethresear.ch/t/26163)), while this monolithic χ-gate circuit
spends about 114k rows on each Keccak-f permutation. Batching identical hash invocations is an obvious next step.

## What Tint's design would have to change

- **Note hash and MMR → Keccak-256.** Keccak is native in a binary-field circuit (about 114k one-gate rows per
  permutation); Poseidon2 over BN254 would need non-native prime-field arithmetic. `SkewMmrWithHistory._hash` already
  defaults to Keccak, so Tint's Poseidon2 override goes away (about 9.2k gas less per append). Commitments, `npk`,
  nullifiers and `policyHash` become Keccak digests, and amounts exact 128-bit integers.
- **Public signals.** The verifier takes two words. Hybrid compression goes away, and `y` replaces
  `pub[0]`/`operationHash`. `ProofLib`, `Constants.sol` and the `sol!` mirror in `tint/src/abis/tint.rs` change.
- **Proof size.** One input per proof with the 42-deep MMR, or a shallower fixed-depth frontier commitment, or the
  spend as a leanVM program verified by recursion (the EIP's figure: 63,328 gas, about constant in program size).
- **Frame transactions (EIP-8141).** A spend becomes a frame transaction carrying its PCS claims, and the 4337
  paymaster gives way to native sponsorship.
- **Front-running.** A leanPCS claim is not tied to its transaction, so Tint's `context.caller` and `context.binding`
  have to stay inside `y`, as `bind` does here.
- **Policies.** EVM `requireAuthorized(op)` policies keep working. The password policy is a Keccak preimage, cheap
  here. The multisig policy verifies secp256k1 ECDSA in-circuit, which would need non-native arithmetic far beyond
  2^23 rows, and secp256k1 is itself a curve: it needs a hash-based design.

## Caveats

- leanPCS is a draft ("expect slop, work not finished"), and gas pricing is not final.
- The prototype runs over GF(2^192), not the EIP's GF(2^128), and its openings are not zero-knowledge.
- 2^23-row proofs use WHIR parameters from leanVM's own derivation, but outside the sizes `PCS_CLAIM.md` certifies.
- leanPCS depends on EIP-8141 (scheduled for Hegota) and EIP-8288 (not scheduled), and has no fork target.
- The Glamsterdam and mempool figures are derived, not measured; the appendix lists their assumptions.

## How to reproduce

```sh
spikes/whir-leanpcs/run.sh /path/to/scratch/leanPCS        # clone, patch, overlay, then everything below
SHAPES="1,1,1,mmr" SPLIT_SHAPES="" spikes/whir-leanpcs/run.sh /path/to/scratch/leanPCS
# inside the patched checkout:
TINT_SHAPE=5,5,2,mmr TINT_PART=split cargo bench -q -p quotient --bench tint_spend
TINT_SHAPE=5,5,2,mmr TINT_PART=split cargo test -q --release -p evm --test tint_gas -- --ignored --nocapture
cargo test --release -p quotient --lib tint -- --nocapture  # tests and exact row counts
TINT_PART=split TINT_CIPHERTEXT=1314 cargo test -q --release -p evm --test tint_pool -- --ignored --nocapture
python3 spikes/whir-leanpcs/charts.py                      # figures from results.json
```

A shape is `inputs,outputs,withdrawals,depth` for a Keccak Merkle tree, or `inputs,outputs,withdrawals,mmr` for the
42-deep skew-MMR. leanPCS is third-party draft code: read it before running. The skew-MMR shapes need network access
for the `skew-mmr` git dependency and about 12 GiB of free memory; the pool needs Foundry (`forge`) with solc 0.8.28.
