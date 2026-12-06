# Spike: Tint's spend proof on leanPCS (ZK-WHIR claims, binary fields)

Status: time-boxed research spike, 2026-12-06. Branch `spike/whir-leanpcs`. Not production code.

## In plain English

The Ethereum Foundation now says BN254, the curve under Tint's Groth16 proofs, should be treated as breakable. The
ecosystem is moving to hash-based proofs (WHIR), but checking one directly inside a contract costs millions of gas.
leanPCS, a draft EIP, moves the expensive part of that check out of the contract and into one shared proof per block,
so the contract only does a small final check.

This spike writes Tint's spend as a leanPCS circuit and measures it on the prototype. A 1-input, 1-output spend
verifies for **31,680 gas**, against 204,304 for Tint's current Groth16 verifier, and proves in about 4 to 5 seconds
on a laptop. A second run from a fresh clone reproduced every gas figure and row count exactly.

The limits: the prototype caps a proof at 2^22 rows, so Tint's full 5-input shape and its skew-MMR have to be split
across several proofs. The prototype's proofs are not zero-knowledge yet. And leanPCS is not scheduled for any fork,
though Hegota does schedule frame transactions (EIP-8141), which leanPCS builds on.

## How this compares

Gas to verify one proof, from different sources. Sizes and security levels differ, so this is not like-for-like.

| Route | Gas | Status | Source |
|---|---|---|---|
| Groth16 over BN254 (Tint today) | 204,304 | treat as insecure | measured here |
| One WHIR opening checked in Solidity (2^22, 100-bit) | 2.97M to 5.65M | works today | [sol-whir-p3](https://github.com/ethereum/sol-whir-p3), [ethresear.ch](https://ethresear.ch/t/evm-verification-of-whir-over-a-31-bit-field/24902) |
| A leanVM proof checked in Solidity | 10.67M | works today | [sol-whir-p3](https://github.com/ethereum/sol-whir-p3) |
| Topi settlement (two spends, one WHIR terminal proof) | about 16.3M | research testnet | [Topi](https://github.com/Naveen-6087/topi) |
| leanPCS, Tint 1×1×1 (this spike) | 31,680 | draft EIP, prototype | measured here |

The leanPCS figure follows the EIP draft's accounting, which leaves out per-transaction and per-frame overheads. The
proof's openings (about 890 KiB) are checked off-chain by the block's aggregator, not by the contract.

## Why

The Ethereum Foundation now says BN254 has to be treated as insecure, even classically. Pairing curves in general
are suspect, so Tint's Groth16/BN254 proofs need a hash-based replacement. The strongest candidate on Ethereum is
the draft **leanPCS** EIP ([TomWambsgans/leanPCS](https://github.com/TomWambsgans/leanPCS),
`eip-draft_leanPCS.md`). A transaction declares polynomial-commitment claims in an EIP-8141 frame, the block's
recursive STARK proves every opening (via EIP-8288 dependencies), and the contract runs only the cheap rest of the
verifier (the "PIOP": Fiat-Shamir Keccak plus binary-field arithmetic with a 10-gas `MULFIELD`). Gas is
`PCS_TX_GAS` 5,000 plus `PCS_CLAIM_GAS` 1,000 per claim, on top of the PIOP frame.

This spike asks what Tint's private transfer would cost on leanPCS.

## What I built

leanPCS's Keccak-256 membership example (`crates/membership/quotient`) is a general circuit framework, not a fixed
membership gadget. Every row is one gate, `V = Y + C + X·C` over GF(2^64). On bits that gate is Keccak's χ
(`Y ⊕ (C ∧ ¬X)`), which also gives XOR, NOT and OR. A copy-constraint permutation wires the rows together. Any
circuit of up to **2^22 rows** reduces to the same **3 PCS claims** on 2 proof commitments plus the circuit's own
commitment. On-chain verification is a generated contract that takes a fixed 2×32-byte statement `(y, root)`. So the
on-chain cost does not depend on what the circuit computes, only on whether it fits.

Starting from that, I wrote:

- **`spikes/whir-leanpcs/overlay/crates/membership/quotient/src/tint.rs`**: Tint's join-split spend as a χ-gate
  circuit, with Keccak-256 in place of Poseidon2, for any shape `inputs × outputs × withdrawals` and Merkle `depth`:
  - `npk = H(nk)`, `policyHash = H(policyAddress ‖ policyWitness)`
  - `commitment = H(asset[20] ‖ amount[16] ‖ policyHash ‖ npk ‖ random)`: 132 bytes, so one Keccak-f permutation.
    Today it's two Poseidon2 calls; see "Design changes".
  - `nullifier = H(nk ‖ commitment)`
  - membership: a binary Keccak Merkle path (`H(left ‖ right)`) from the commitment to a shared `root`.
    **This is a plain Merkle tree, not Tint's skew-MMR.** The MMR cost is estimated below.
  - value conservation: exact integer adders with `Σ in = Σ out + Σ withdrawals`, so no wraparound.
  - The public statement is `(y, root)`. `y = H(nullifier_i ‖ policyAddress_i …, commitmentOut_j …,
    withdrawalAmount_k …, asset (if withdrawing), bind, flags)`, and the contract recomputes it from calldata.
    `bind` stands for whatever Tint binds today (`boundParamsHash`/`operationHash`, recipients, caller). The builder
    has no assert-equal, so every must-be-zero wire (balance mismatch, root mismatch across inputs) is OR-ed into a
    `flags` byte that the contract hashes as zero.
  - Tests check the circuit against a native Rust implementation and the wiring checks
    (`check_k`, `errors_have_their_own_poles`). They also check that an unbalanced spend changes `y`.
- **`.../quotient/benches/tint_spend.rs`**: the prover benchmark. It runs the real prover on a real witness, then
  verifies in Rust, including the WHIR openings.
- **`.../evm/tests/tint_gas.rs`**: deploys leanPCS's generated verifier contract (revm with the prototype's
  EIP-8141 frames and `FIELD_MUL`) for the Tint circuit's index. It submits the real proof plus its declared claims,
  checks that the proof is accepted and that a wrong `y` is rejected, and reports gas the way the EIP draft does.
- **`spikes/whir-leanpcs/run.sh`**: clones leanPCS at the pinned commit, copies in the overlay, and runs
  everything.

The WHIR-reference fallback (step 4 of the plan) wasn't needed, because the leanPCS prototype could express the spend
directly.

## Results

Machine: Apple M1 Pro (10 cores, 16 GB), macOS, `RUSTFLAGS=-C target-cpu=native`. leanPCS commit `38432076`.
Prover times are the median of 3 interleaved runs, with the range in brackets. They are noisy: the first run of each
session was about 50% slower. Following the EIP's convention, add 0.1 s per claim (+0.3 s) for client-side
aggregation of the openings.

### Measured

| Configuration | Keccak-f perms | Rows used (of 2^22 = 4,194,304) | Prover | Peak mem | Proof calldata | PIOP gas | Claims | Total gas |
|---|---|---|---|---|---|---|---|---|
| leanPCS membership, depth-32 Keccak Merkle (reproduction) | 34 | 3,878,615 (92.5%) | 3.97 s [3.9–6.6] | 2.9 GiB | 273 B | 20,085 | 3 | **31,680** |
| **Tint 1×1×0**, Keccak notes, depth-30 Merkle | 36 | 4,109,287 (98.0%) | 4.23 s [3.9–6.1] | 4.3 GiB | 273 B | 20,097 | 3 | **31,680** |
| **Tint 1×1×1**, Keccak notes, depth-29 Merkle | 36 | 4,111,648 (98.0%) | 4.09 s [3.8–4.5] | 4.0 GiB | 273 B | 20,097 | 3 | **31,680** |

- "Total gas" is the EIP draft's figure. It follows EIP-8141 with EIP-7976's calldata floor and includes `pcs_gas`.
  It excludes the per-transaction and per-frame overheads. The transaction is floor-bound:
  `64 × (273 + 97) + 5,000 + 3 × 1,000`. The PIOP's own execution is 15,753 gas, including 343 `FIELD_MUL`s and two
  cold `SLOAD`s of the circuit commitment.
- The openings are about 890 KiB per proof. They never go on-chain: the sender aggregates them into the block's
  STARK.
- Peak memory varied between runs: 3.6–4.9 GiB for the Tint shapes, 2.9–4.0 GiB for membership.
- The draft EIP's own figure for the same membership benchmark is 1.7 s on an M4 Max. On this M1 Pro it took
  3.9–6.6 s.
- **Depth 32 doesn't fit.** A 1×1×0 spend with a depth-32 path needs 4,337,063 rows and 1×1×1 needs 4,453,564, both
  over the 2^22 maximum. These are exact counts from the builder, taken before the 504 packing rows and 16 random rows that `finish` adds, so the real totals are slightly higher. One Keccak-f permutation plus a Merkle mux is about
  114k rows, so the circuit has room for roughly 36 permutations.

### Reproduced from a fresh clone

On 2026-12-06 `run.sh` was rerun from a fresh clone of leanPCS at `38432076` on the same machine. Every gas figure
(31,680 total; 20,097 PIOP and 15,753 execution for the Tint shapes) and every row count matched exactly. Single-run
prover times were 5.05 s (1×1×0) and 4.01 s (1×1×1), with peak memory of 3.97 GiB and 4.86 GiB. The membership
baseline took 8.24 s; it was the first prover run after the build.

### Tint today (Groth16/BN254), measured in this worktree

`forge test --match-path test/TintBenchmark.t.sol --gas-report`, using the real `TintVerifier` behind the
benchmark's `AlwaysTrueVerifier`:

| | 1×1×1 | 5×5×2 | Shield |
|---|---|---|---|
| README | 389,443 | 577,359 | 94,881 |
| this worktree: test gas / 100 | 386,943 | 574,859 | — |
| this worktree: `operate` average (function gas) | 375,617 | 563,420 | 94,881 (median `deposit`) |
| of which the Groth16 `verify` call | 204,304 | 204,304 | — |
| of which Poseidon2 (`compress`, 9,375 each) | 1 call (the append) | 5 calls | 2 calls (commitment + append) |

The Groth16 proof is 256 bytes (`uint256[8]`). The Groth16 prover time was not measured in this spike.

### Estimates (derived, not measured)

Each estimate combines the measured rows above. "Keccak append ≈ 150 gas" and "cold `CALL` to the verifier ≈ 2,600
gas" are my assumptions.

| Scenario | Estimate | How it's derived |
|---|---|---|
| Tint 1×1×1 `operate` on leanPCS (binary Merkle, depth 29) | **≈ 189k gas** (vs 375,617, about −50%) | 375,617 − 204,304 (Groth16) − 9,375 (Poseidon2 append) + 150 (Keccak append) + 15,753 (measured PIOP execution) + 2,600 (call) + ~200 (computing `y`) + 8,000 (`pcs_gas`). The proof calldata is about the same size as Groth16's (+17 B). |
| Shield with Keccak commitment and MMR | ≈ 76k gas (vs 94,881) | 94,881 − 2 × 9,375 + 2 × 150 |
| Tint 5×5×2 in one proof | does **not** fit the prototype | 189 permutations, 21,580,613 rows (exact count) → 2^25 rows. The prototype's layouts stop at 2^22 rows (`MAX_LOG_ROWS`, and PCS `n ≤ 28`). |
| 5×5×2 as one 2^25-row proof, if version 1 supports `n ≤ 32` (the EIP's `MAX_PCS_VARIABLES`) | ≈ 340k gas; prover ≈ 35 s and ≈ 35 GiB on this M1 Pro | Gas: 563,420 − 204,304 − 5 × 9,375 + 5 × 150 + ~18.5k (PIOP + call) + 8,000. Prover: linear extrapolation of 8× the rows, which won't run on a 16 GB machine. |
| 5×5×2 split into 6 proofs of ≤ 2^22 rows | ≈ 446k gas; prover ≈ 25 s sequential at 4.3 GiB | 6 × (15,753 + 2,600) + 5,000 + 18 × 1,000 ≈ 133k for verification, plus some unpriced linking between the proofs (they must carry hidden partial sums). |
| 5×5×2 via leanVM recursion | ≈ 380k gas; prover unknown | The EIP's leanVM-verification figure (63,328 gas, 7 claims, about constant in program size) replaces Groth16. Tint would need to be a leanVM program, which I didn't try. |
| Skew-MMR instead of a single Merkle root | +11 perms per input, +10 per proof (≈ +1.26M rows per input, +1.14M per proof); **gas about unchanged** | Hashed leaf `H(C,0,0)`: +1 per input. Path to `MMR_MAX_DEPTH = 42`, one 96-byte `H(elem ‖ left ‖ right)` per level: +10 over depth 32. The 42 frontier roots (1,344 B, already in Tint's calldata today) are absorbed into `y`, about 10 perms. Each input then checks its peak against them with OR-of-equalities, about 32k rows. 1×1×0 grows to ≈ 6.7M rows (2^23) and 5×5×2 to ≈ 29M (2^25). On-chain only the cost of the contract hashing the roots changes (a few hundred gas). |

What remains for 5×5×2 is mostly storage, not proving: 5 nullifier `SSTORE`s, MMR writes, token transfers, and events
carrying ciphertexts. Once the verifier costs about 20–30k, a bigger single proof saves gas only by avoiding extra
proofs.

## How to reproduce

```sh
spikes/whir-leanpcs/run.sh /path/to/scratch/leanPCS          # clones leanPCS@38432076, applies the overlay, runs all
SHAPES="1,1,0,30" spikes/whir-leanpcs/run.sh /path/...         # one shape: inputs,outputs,withdrawals,depth
# Groth16 baseline (needs the generated verifiers under packages/contracts/src/codegen/):
cd packages/contracts && forge soldeer install && forge test --match-path test/TintBenchmark.t.sol --gas-report
```

Exact row counts for any shape, including ones that don't fit:
`cargo test --release -p quotient --lib tint::tests::row_counts -- --nocapture` inside the patched leanPCS checkout.
Treat leanPCS as untrusted draft code ("expect slop, work not finished"). I read its build files before running it:
there are no `build.rs` scripts in the workspace, and the membership path only builds Rust crates. The full
`bench.sh` also fetches leanMultisig for the leanVM benchmark, which I didn't run.

## What Tint's design would have to change

- **Note hash → Keccak-256.** In a binary-field circuit Keccak is native (about 113k one-gate rows per permutation).
  Poseidon2 over BN254's scalar field would need non-native prime-field arithmetic and would cost far more.
  Commitments, `npk`, nullifiers and `policyHash` all become `bytes32` Keccak digests. Packing the commitment into one
  132-byte preimage (`asset[20] ‖ amount[16] ‖ policyHash ‖ npk ‖ random`) saves one permutation per note, but drops
  the separate `partialHash`. Keeping `PartialCommitment` as its own hash costs about 114k rows per note. Amounts
  become exact 128-bit integers, so there's no field modulus to worry about.
- **MMR → Keccak.** `SkewMmrWithHistory._hash` already defaults to `keccak256(abi.encode(a, b, c))`, and Tint only
  overrides it with Poseidon2, so the override goes away. That cuts about 9.2k gas per append and 18.5k per shield.
  The frontier commitment (`LibSkewMmr.fold`) is already a Keccak chain. Computing that chain in-circuit would take up
  to 42 permutations, so the circuit should instead absorb the frontier roots into `y`, as above, or Tint should
  commit the frontier as a 64-slot Keccak Merkle tree (+6 perms per input).
- **Public signals.** leanPCS's verifier takes exactly two 32-byte public values. Hybrid compression goes away, and
  `y` (a Keccak digest of the public signals and `bind`) replaces `pub[0]`/`operationHash` binding. `ProofLib`,
  `Constants.sol` and the `sol!` mirror in `tint/src/abis/tint.rs` change accordingly.
- **Circuit size is the real constraint.** A proof is capped at 2^22 rows today, about 36 Keccak permutations,
  which covers roughly a 1×1×1 spend with a depth-29 tree and no MMR. `N_INPUTS = 5` with a 42-deep MMR needs about
  2^25 rows. Tint would need one of these:
  1. per-input proofs plus a balance proof, with hidden partial sums as linking values;
  2. version-1 parameters up to `n = 32` and a client with about 35 GiB of RAM (or a server prover, which hurts
     privacy);
  3. writing the spend as a leanVM program and verifying it by recursion (EIP figure: 63k gas).
  The circuit tooling also changes: from arkworks R1CS to a hand-written χ-gate builder (about 300 lines here), with
  none of today's Picus/arkworks ecosystem.
- **Frame transactions (EIP-8141).** A spend becomes a frame transaction with a dependency-verification frame
  (`PCS_SCHEME ‖ keccak256(claim)×3`). The verifier contract checks
  `FRAMEPARAM(i, 0x02) == DEP_VERIFY_FRAME_MODE`, then the first byte of `FRAMEDATALOAD(0, i)`, then payloads
  `0..2` against the claims it derives from the transcript (EIP "Reading PCS claims"). PCS dependencies travel only in
  mode-1 wrappers: the sender has to produce the STARK aggregating its own openings, and wallets have to build that
  wrapper.
- **How `Tint.sol` reads claims.** Keep a separate generated verifier, whose code leanPCS compiles from the Rust
  verifier. It holds the circuit's index commitment in storage, so deploy it with owner 0 to freeze it. Tint computes
  `y` from the operation, takes `root` (or the frontier) from its history ring, and calls the verifier with
  `(y, root, proof, frameIndex)`. The contract recompiles whenever the circuit changes, the same way
  `gen_verifier` works now.
- **Front-running.** The EIP warns that a claim is not tied to its transaction. Tint already binds `context.caller`
  and `context.binding` into `boundParamsHash`, and that has to stay inside `y`. With the `PCS_SIG_SCHEME` form, a
  proof could commit to `compute_sig_hash(tx)` directly, but only if a `VERIFY` frame checks the signature entry.
- **Paymaster.** `TintPaymaster` runs a Tint operation during ERC-4337 validation. A 4337 bundle transaction can't
  carry PCS claims unless the bundler emits an 8141 frame transaction with the dependency frame and the aggregated
  STARK. The natural replacement is native 8141 sponsorship, which the README already plans: a `VERIFY` frame runs
  `preVerify` and pays, reading the later dependency frame (the EIP allows validation code to read later frames). The
  README's open issue about storage writes in `VERIFY` frames carries over.
- **Policies.** `requireAuthorized(op)` contracts are plain EVM and keep working. The policy circuits
  (`MultisigVerifier`, `PasswordVerifier`) are also Groth16/BN254 and have to move too. A password policy is a Keccak
  preimage, which is cheap here. The multisig policy verifies secp256k1 ECDSA in-circuit, which in a binary χ-gate
  circuit means non-native 256-bit prime-field arithmetic and probably far more than 2^22 rows (not measured).
  It would likely need leanVM, or a design change.

## Blockers

- **leanPCS is a draft.** Its README says "expect slop, work not finished", and gas pricing isn't final. PCS
  version 1 (ZK-WHIR over GF(2^128)) isn't specified yet, including which sizes `n` it supports.
- **The measured prototype is not the target system.** It runs over GF(2^192), not the EIP's GF(2^128) (field
  elements will shrink from 24 to 16 bytes, but each commitment gains a second out-of-domain answer), and **its
  openings are not zero-knowledge**. For a privacy pool that's the whole point: ZK-WHIR's prover cost and soundness
  parameters are still unknown. The EIP itself hasn't re-measured over GF(2^128).
- **It depends on EIP-8141 (frame transactions) and EIP-8288 (in-mempool aggregation).** Neither has an
  activation date, and there's no leanPCS fork target.
- **Security margins.** Challenges in GF(2^128) give at most about 2^-106 per attempt for a degree-2^22 identity (EIP
  security section). The membership protocol's own analysis gives about 126 bits as Q/ε.

## What Tint could do before leanPCS ships

1. **Abstract the proof system** behind `IVerifier` plus an operation format that carries the public signals
   separately from the proof bytes. That lets a two-word-statement verifier replace hybrid compression without
   touching the pool logic.
2. **Restructure the spend into ≤ 2^22-row units**: per-input proofs plus a balance proof. Alternatively, lower
   `N_INPUTS`/`MMR_MAX_DEPTH` for a leanPCS profile, or switch the frontier commitment to a fixed-depth Keccak tree so
   MMR membership costs a predictable number of permutations.
3. **Keep the χ-gate Tint circuit from this spike in step with `join_split.rs`**, and add a drift test like
   `public_signals_match_onchain.rs` for `y`.
4. **Prototype EIP-8141 integration on the Hegota devnet** (already a README TODO), including reading frames from a
   `VERIFY` frame. That's needed for both native sponsorship and leanPCS.
5. **Weigh switching the note and MMR hash to Keccak now.** It's cheaper on-chain (−9.2k gas per append and −18.5k
   per shield) and it's what a binary-field system wants. But inside today's Groth16 a Keccak permutation costs
   about 150k R1CS constraints (a commonly cited figure, not measured here), so the BN254 prover would get much
   slower. That makes sense only if the Groth16 path is being retired anyway.
6. **Track leanVM** as the size-independent route (any computation for about 63k gas by recursion), especially for
   5×5×2 and the multisig policy.

## Open questions

- Which `n` will PCS version 1 support? Does it reach 2^25–2^26 rows, and at what client memory?
- What do ZK-WHIR's prover time and soundness parameters look like?
- How fast is the prover on phones and browsers? It needs about 4–5 GiB at 2^22 rows, and wallets also have to aggregate
  the openings into a mode-1 STARK.
- How should a split multi-proof spend link its proofs without leaking amounts, and what does that do to gas?
- Can the multisig policy's in-circuit ECDSA live in this model at all?
