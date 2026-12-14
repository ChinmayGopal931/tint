# What would zero knowledge cost the payment?

Target case throughout: one input, two outputs, binary Keccak Merkle depth 28 (`1,2,0,28`), 4,112,462 rows, a
`2^22`-row circuit, so `m = 24`: the witness table `W` and the wiring at `n = 24` variables, the quotient table `T`
at `n = 28`. leanPCS pinned at `053995903ac65b735b85cfc891de23bec009efa4`, with `../leanpcs.patch` and `../overlay`
as `../comparison/build.sh` applies them. Synthetic data only. Machine: 16 GB M1 Pro, macOS 26.7.2, Rust 1.99.1,
`RUSTFLAGS="-C target-cpu=native"`, `LEANVM_NUM_THREADS=4`.

Nothing here is zero knowledge, secure or post-quantum. Each statement is marked **ran** (verified by running
code), **read** (read in code or text) or **inferred**.

## Summary

| question, target case | answer | evidence |
|---|---|---|
| Does the protocol's own masking hold for the payment circuit? | Yes: ranks 12 of 12 (row values and `W`'s answer over the random rows) and 3 of 3 (`T`'s answer over the slack words), at `2^20` and `2^22` rows, at one set of random challenges | ran (A) |
| What does a plain opening expose? | 914,408 B of opening data; the `W` and `T` openings carry 23,336 nonzero level-0 table words, each a `K`-linear function of the witness, against 42 words of protocol randomness | ran (B) |
| Extra circuit rows | none | read, inferred (C) |
| Table size | `T` stays at `2^28` words if its random group sits in its own limb-3 lanes (placement (ii); the unchanged verifier accepts it). `W` has no spare lanes and grows to `2^25` words (36 of 64 lanes nonzero). Placing `T`'s group outside the claimed table would need `2^29` words, outside the certified range | ran (D), inferred (C) |
| Bytes | hiding commitment: **+10,872 B** exactly (226 + 227 folded-padding scalars), +1.2%; `W`'s random group about +12 kB (proxy); the outer proof's extra opening, not built: a hiding key table needs `n ≥ 17`, whose plain opening is already 182 kB (229 kB at leanVM's `n = 20`; proxy) | ran (E, C) |
| Prover time | hiding commitment: not measurable (isolated, at `W`'s and `T`'s shapes: commits within 0.5%, padded openings 1% and 5% faster than plain, which is noise); `T`'s filler +0.1 to +0.26 s (2 to 6%); `W`'s group +40 ms commit, +92 ms opening (proxy); the outer proof's extra opening about 25 ms at `n = 20` (proxy) | ran |
| Verifier time | about +1.7 ms an opening for the padding share | ran (E) |
| Memory | no change I can detect: macOS memory pressure moves peak RSS by more than any difference | ran (D, E) |
| Another table doubling? | **No**, with (ii) for `T` and (i) for `W` at `2^22` rows. **Yes** if `T`'s group must sit outside the claimed table: 29 variables, or, to stay within the 28-variable certificates, `2^21` rows, where the deepest trees fall from 30 / 28 / 12 to 12 / 10 / 3 | inferred (C) |

The prototype in E is a **hiding commitment only**: its lane-round scalars travel in the clear and `W` has no random
group, so it is not zero knowledge. The open proof obligations are listed at the end.

## A. Does the protocol's own masking hold for the payment circuit?

Yes at both sizes tried. Upstream's `hiding::check_uniform`, copied into `zk_payment.rs` (`crates/membership/quotient/src/` in `zk.patch`) with its assertions
turned into reported numbers (same method: every challenge and out-of-domain point fixed, one randomness word
changed at a time, 78 proofs without openings), on the Tint payment circuit of `tint.rs`:

| shape | rows (`2^k`) | group W rank (needed) | group T rank (needed) | additive, `K`-linear, same map at a second randomness | time |
|---|---|---|---|---|---|
| `1,2,0,1` | 1,030,682 (`2^20`) | 12 (12) | 3 (3) | yes, yes, yes | 54 s |
| `1,2,0,28` | 4,112,462 (`2^22`) | 12 (12) | 3 (3) | yes, yes, yes | 334 s |

**ran**: `logs/A1-payment-1-2-0-1.log`, `logs/A2-payment-1-2-0-28.log` (upstream's own toy test, run first as a
control: `logs/A0-upstream-toy-hiding.log`). Group W is `X`, `C`, `V + Y` at `t` and `W`'s out-of-domain answer
over the 32 random-row words; group T is `T`'s out-of-domain answer over the four slack words. As upstream says of
its own test, this is a check at one set of random challenges, not a proof for every challenge; the Lean bounds
(`εgroup1`, `εslack`) are proved for the membership circuit only. The machine swapped during the `2^22` run (about
5 GiB swapped in, 9 GiB out, system-wide); that does not affect a rank.

## B. What does a plain opening expose for this payment?

Two of the three openings are of secret tables, and in both nearly every byte is a function of the witness. **ran**:
`examples/zk_dissect.rs` proves the target case (fixture 1), verifies all three openings, then labels every stream
scalar from the WHIR configuration (`pcs::whir::config_for_rate`; the program asserts that the labels account for
the whole stream) and splits the Merkle data by level. Bytes use `opening_bytes`' accounting (24 B a stream scalar,
8 B a row word, 32 B a sibling hash). Log: `logs/B-dissect-1-2-0-28.log`.

| | `W` (witness) | wiring (index) | `T` (quotient table) |
|---|---|---|---|
| variables, level-0 queries | 24, 224 | 24, 224 | 28, 225 |
| secret? | yes: the cells' polynomial | no: the public circuit | yes: `q` and `x h`, functions of the cells |
| raw level-0 row words (8 B) | 224 rows × 64 = 14,336 (114,688 B) | 14,336 (114,688 B) | 225 × 64 = 14,400 (115,200 B), of which 24 lanes are zero in every row: 9,000 nonzero words (72,000 B) |
| deeper-level row elements (`E`, 24 B) | 128 rows × 16 = 2,048 (49,152 B) | 2,048 (49,152 B) | 143 × 16 = 2,288 (54,912 B) |
| stream scalars (24 B) | 89 (2,136 B) | 89 (2,136 B) | 105 (2,520 B) |
| of which: the claim's root | 2 | 2 | 2 |
| of which: lane-round messages before the lane fold | 12 | 12 | 12 |
| of which: rounds after the fold, intros, deeper roots, deeper OOD answers, final polynomial | 36 + 18 + 8 + 4 + 4 | same | 44 + 22 + 10 + 5 + 4 |
| of which: grinding nonces | 5 | 5 | 6 |
| sibling hashes (32 B) | 3,723 (119,136 B) | 3,725 (119,200 B) | 5,359 (171,488 B) |
| **total** | **285,112 B** | **285,176 B** | **344,120 B** |

What depends on the witness (**read** in `pcs/src/whir.rs`, `tensor_lane_rounds` and `after_lane_rounds`;
**inferred** for the dependence itself):

- In the `W` and `T` openings, everything but the claim's two root scalars (public already) and `T`'s 24 zero lanes.
  Each level-0 word is a `K`-linear function of the committed table: 14,336 such functionals of `W` and 9,000 of `T`,
  against the protocol's 32 random-row words, 6 blinding words and 4 slack words. A verifier who guesses a witness
  can recompute and compare them. The 12 lane-round scalars are sums of the table against the claim's weight; every
  later message (deeper roots, OOD answers, rows, final polynomial) is a function of the lane-folded table
  `f^(1) = Σ_l eq(φ, l) lane_l`. Sibling hashes are Keccak of witness-dependent rows. The grinding nonces are
  functions of the transcript.
- In the wiring opening, nothing beyond the public circuit and the claim point `t` (itself public).

The level-0 zero lanes of `T` (**ran**: the words zero in all 225 opened rows, `ZEROLANES` in the log): limb 3 of both kinds (lanes 25 to 31 and 56 to 63; lane
24 holds the slack words) and the blinding's digit-1 slots past their first lane (lanes 37 to 39, 45 to 47, 53 to 55).

## C. Sizing the October hiding commitment for the target case

The design (**read**: leanVM `riscv-exploration` at `06e5c9cd`, `doc/leanvm/body/b-polynomial-commitment-scheme.tex`
§"The hiding commitment", `f-zero-knowledge.tex`, `crates/pcs/src/whir/{commit,query,verify}.rs`): every committed
level-0 lane is padded past its `2^κ` coefficients by `npad = nq0 + 2` uniform words,
`P_u + Ŵ_κ(X + s) Σ_{j<npad} p_u[j] X_j`; after the lane fold the prover sends the folded padding
`P̄ = Σ_u eq(φ, u) p_u ∈ E^npad`, and each level-0 query takes its share `Ŵ_κ(x + s) Σ_j P̄[j] X_j(x)` off the
folded row. A random group of four uniform lanes, untouched by every claim's weight, makes `f^(1)` and `P̄` uniform.
The scalars sent before the lane fold travel under one-time pads, and an outer Spartan proof shows the padded
transcript passes; that last part is not built here.

### Per secret table

| | `W` (witness) | `T` (quotient table) |
|---|---|---|
| variables, lane length `2^κ` | 24, `2^18` | 28, `2^22` |
| level-0 queries, plain → at the padded rate | 224 → 224 | 225 → 225 |
| padding per lane, `npad = nq0 + 2` | 226 words of `K` | 227 words of `K` |
| level-0 rate, plain → padded | 1/2 → 0.500431 | 1/2 → 0.500027 |
| lanes to pad (all-zero lanes are public and need none) | 64 | 40 (44 with the filler) |
| padding words a proof draws | 14,464 | 9,988 |
| folded padding `P̄` an opening sends | 226 × 24 = **5,424 B** | 227 × 24 = **5,448 B** |
| extra circuit rows | none | none |
| where four random lanes can live | not inside `W`: all 64 lanes are dense data, and `W` has no limb structure to read a filler as zero. Only (i). | (ii): lanes 28 to 31, the reads-zero pattern with lanes 4 to 7 and 12 to 15 (section D). Or (i). |

The query counts (**ran**: `scripts/padded_queries.py`, `logs/C-padded-queries.txt`) replicate leanVM's eta search
(the same replica as leanPCS's `params/whir_params.py`) with the reduced rate `(2^κ + npad − 1)/2^(κ+1)`, iterated to
the fixed point `npad = nq0 + 2`. The replica reproduces all fifteen tabulated level-0 counts (`n` = 15 to 29) before
any padding. Padding leaves `nq0` unchanged from `n = 22` up, raises it below (`n = 20`: 223 → 228, `npad` 230;
`n = 17`: 223 → 272), and at `n = 15` and 16 no slack meets 128 bits. These are the code's own counts, **not
certified**: leanerVM certifies the unpadded level-0 code only.

The per-proof byte cost of the hiding commitment alone is `5,424 + 5,448 = 10,872 B` of `P̄`, on 914,408 B of opening
data (fixture 1), plus whatever placing `W`'s random group costs (below). The opened rows keep their size (64 words a
level-0 row). **ran**: section E's prototype carries exactly these 226 and 227 extra scalars.

### Placement (i): outside the claimed table

A leanPCS claim is the evaluation of the whole `2^n`-word table (`docs/PCS_CLAIM.md`), and the opening's weight is
`eq(z, ·) + λ eq(point, ·)`, nonzero on every lane for a random `z`. A group "no claim's weight touches" therefore
needs a larger table whose extra half the claims skip: commit `2^(n+1)` words, the data in lanes 0 to 31 and the
random group in lanes 32 to 35, and put every claim at `(point, 0)`. What grows (**read** in `verifier/src/whir.rs`
and `pcs_claim`; **inferred** for the consequences):

- **variables** `n → n + 1`; the claim's point gains a zero coordinate, so the PCS claim, the reduction (`reduce`) and
  the contract change;
- **lane count** stays 64 (the verifier fixes the first fold at `2^6`); **lane length** and the **code dimension**
  double (`2^κ → 2^(κ+1)`, plus `npad`), and so does the codeword (`2^(κ+2)` leaves, one more Merkle level);
- **queries**: unchanged at level 0 for these sizes (224 at `n` = 24 and 25; 225 at 28 and 29), and every deeper
  level's message doubles;
- **nonzero words**: `W` 64 lanes of `2^18` → 36 of `2^19` (+12.5%); `T` 40 lanes of `2^22` → 22 data lanes of
  `2^23` (pairs of old lanes, 10 of 32 still all zero) plus 4 random: 26 of `2^23` (+30%), and its kept words
  1.75 GiB → 2.25 GiB.

For `W` this stays inside the certified range (`n = 25`). **Measured proxy (ran**, random tables,
`examples/zk_proxy_open.rs`, `logs/C-proxy-openings.log`, three trials, no swap-out): a dense 64-lane table at
`n = 24` commits in 96 ms median and opens in 119 ms, 284,920 B; 36 lanes at `n = 25` with the claim's last coordinate
zero commit in 136 ms and open in 210 ms, 296,616 B: **+12 kB, +40 ms commit, +92 ms opening** for `W`'s random group.

For `T`, `n = 29` is **outside upstream's certified range**. What the `n ≤ 28` limit depends on (**read**): leanVM
`c445e3d5`'s `MAX_STACKED_LOG = 28` and its tabulated query counts (`verifier/src/whir.rs`, which the article's patch
extends by one entry derived with leanVM's own `config_for_rate`); `pcs_claim::MAX_VARIABLES = 28`; and, the part
that cannot be patched, leanerVM's certified parameters (`Params/Deployed.lean`, `certTable`; `formal/WhirBridge`'s
`LargeParams` for 24 to 28) whose level-0 list sizes `L` (3,564 at `n = 28`) feed both the opening's soundness and the
out-of-domain binding bound `C(L, 2)·n/2^192`. The EIP's `MAX_PCS_VARIABLES = 32` is not what binds. It is a
certification limit, not a format limit.

**Consequence for the capacity table if zero knowledge costs `T` one variable** (and the 28-variable limit holds):
`T` has `m + 5 ≤ 28` variables, so `m ≤ 23`, at most `2^21` rows. From `../comparison/rows.csv` (rows `≤ 2^21`; each
also fits `circuit_of`'s 504-row margin):

| payment | deepest tree in `2^22` rows (article) | deepest tree in `2^21` rows |
|---|---:|---:|
| one input, one output | 30 (4,109,303 rows) | **12** (2,054,783) |
| one input, two outputs | 28 (4,112,462) | **10** (2,057,942) |
| two inputs, two outputs | 12 (4,111,305) | **3** (2,056,785) |

Kept at `2^22` rows instead, `T` needs 29 variables: the same certification gap as the article's `2^23`-row extension.

### Placement (ii): inside `T`'s all-zero limb-3 lanes

Fill four limb-3 lanes with uniform words `r_k` and add each word to the same coefficient of the limb-0 and limb-1
lanes of the same kind and digit, so that each coefficient's limbs gain `(r, r, 0, r)`. With lanes 28 to 31 (kind 0,
digit 1, limb 3; partners 4 to 7 and 12 to 15), trying to break it:

1. **The fold weights.** The copy claim reads limbs with weights `(1, Y, Y^2, Y^3)` times a public scale, at the
   fixed coordinates of `extension()`, and `Y^3 = Y + 1`, so the filler adds nothing to any claim (**read**;
   **ran**: 0 of 12 changes moved the copy claim). It enters `f^(1)` with weight
   `c_k = eq(φ, 4+k) + eq(φ, 12+k) + eq(φ, 28+k) = P_k (1 + φ_4 + φ_3 φ_4)`, `P_k = eq((φ_0, φ_1), k) φ_2 (1 + φ_5)`
   (lane bits `b_0 b_1` = the coefficient's top bits, `b_2` digit, `b_3 b_4` limb, `b_5` kind). The `c_k` span `E`
   over `K` exactly when `1, φ_0, φ_1, φ_0 φ_1` do and the common factor is nonzero: the October lemma's argument, so
   failure below about `2^-127` (**inferred**). **ran**: rank 3 at random `φ`, three positions.
2. **Independence from the data lanes.** The `c_k` depend on `φ` alone, so `f^(1) = (data fold) + Σ_k c_k r_k` is
   uniform whatever the data (**ran**: the same map at a second randomness). But the group is not outside the data:
   lanes 4 to 7 and 12 to 15 hold `data + r`. The October theorem's step "the group's four padded rows are one
   solution plus `a·G`" needs the message weights and the padding weights of the group to share their kernel; here
   the messages weigh `c_k` and the paddings `eq(φ, 28+k)`, so it does not apply verbatim. A replacement argument
   (**inferred**, needs review): write the level-0 view as `V = A(data) + L(r, p)` with `(r, p)` uniform; then
   `A(δ) ∈ image(L)` for every data change `δ` whenever the `c_k` span `E`, some padded lanes' weights span `E`, and
   every padded lane has `npad ≥ |Q| + 2` (choose `r` for `f^(1)`; each lane's padding for its opened symbols; the
   padding's remaining freedom absorbs `P̄`; the one compatibility condition is the fold identity
   `Σ_u e_u T_u(x) = Enc(Σ_k c_k r_k)(x) + Enc(D)(x) = 0`, `D = Σ_u e_u δ_u`, `T_u(x)` the symbol lane `u`'s padding
   must supply, which holds because `r` was chosen with `Σ_k c_k r_k = D`). So `(f^(1), P̄, opened rows)` would be uniform
   on a set that does not depend on the data, and a simulator could output an all-zero prover's view.
3. **What the opened level-0 columns reveal.** Without padding, everything, and the filler cancels in a sum of
   three opened words: `Enc(lane 4)(x) + Enc(lane 28)(x) = Enc(A_1 limb 0)(x)`. (ii) is a random group only, never
   a substitute for the padding; all 44 nonzero lanes need padding.
4. **`T`'s out-of-domain answer** reads the limbs at random coordinates, so the filler moves it. It was uniform already
   (the slack words), the filler and it stay jointly uniform with `f^(1)` (**ran**: rank 12 of 12), and its binding is
   unaffected: it is an honest evaluation of the committed table.
5. **Soundness.** Unaffected: upstream's soundness argument already lets a prover put anything in limb 3, and the
   verifier, the reduction and the claims are unchanged (**read** `PROTOCOL.md`; **ran**: the unchanged verifier and
   contract accept, section D). The padded code's parameters are the open part, as for any placement.
6. **Where it could fail.** (a) If a later protocol read `T`'s limbs at a challenge-dependent coordinate, the filler
   would move a claim. (b) The 12 lane-round scalars depend on the filler (through `eq(z, ·)`, and through the
   partially folded limb coordinates), so the filler is not confined to the post-fold view; under the October design
   these scalars are under pads anyway. (c) Nothing proves that a hiding WHIR with this group meets leanPCS's
   `PcsZeroKnowledge` hypothesis as stated, whose commitment carries a public out-of-domain answer. (d) `W` cannot use
   it.

So (ii) survived this attempt, at no extra variable and no extra row, for `T` only. `W` still needs (i), which stays
in range at the target size. Combined: **no table doubling for the circuit**; `W` grows from `2^24` to `2^25` words
(36 nonzero lanes), `T` stays at `2^28`.

### The part not built: pads and the outer proof

- **Scalars before the lane fold** (**ran**, section B's labels): 12 per opening (six round polynomials, two
  coefficients each), 24 per proof (the wiring opening is public). Each would carry a one-time pad, and each opening
  would reveal its running claim `c'` in the clear (one more scalar each).
- **The verifier's checks on them are linear** (**read** `verify_whir`: sums of round values, and evaluations at
  public challenges), so the record would have no product rows. Whether the outer proof then reduces to one linear
  claim on the key commitment is not analysed.
- **The random group cannot stand in for the pads** (**inferred**). The lane rounds see the table only through each
  lane's inner products with the two low weights (`tensor_lane_rounds`). Once `f^(1)` is fixed, a four-lane group
  keeps one direction `a ⊗ g` (`a` spanning the kernel of `t ↦ Σ_k c_k t_k`), which moves those inner products by
  `a_k ⟨low_z, g⟩` and `a_k ⟨low_p, g⟩`: 6 `K`-dimensions, against the 33 the twelve lane-round scalars have beyond
  `f^(1)` and the claim. Filling all 15 spare limb-3 lanes would give enough dimensions by count; whether they would
  reach all 33 is untested. leanPCS's own pre-EIP "hidden layouts" (`git show abe22812^:docs/membership/HIDING.md`)
  masked the lane rounds with random lanes and a gadget claim, which the EIP's claim format leaves no room for.
- **The key commitment's extra opening, proxy** (**ran**, plain openings of random dense tables, five trials each,
  medians, `logs/C-proxy-openings.log`):

  | `n` | bytes | open | commit | padded code (section C's search) |
  |---|---:|---:|---:|---|
  | 15 | 141,576 | 4.8 ms | 0.5 ms | no 128-bit parameters |
  | 17 | 181,928 | 11.3 ms | 1.5 ms | `nq0` 223 → 272, `P̄` 274 scalars |
  | 18 | 195,480 | 8.4 ms | 1.9 ms | `nq0` 223 → 243, `P̄` 245 scalars |
  | 20 (leanVM's key stack) | 228,984 | 18.0 ms | 7.3 ms | `nq0` 223 → 228, `P̄` 230 scalars |

  So a hiding key commitment needs `n ≥ 17`, and its opening would be larger than these plain proxies (more level-0
  queries, plus its `P̄`; not measured). The Spartan proof itself and the extra PCS claim on the contract side are not
  sized.

On these figures the byte cost of zero knowledge is dominated by that extra opening (at least about 182 kB against
the payment's 914 kB), not by the hiding commitment (about 11 kB of `P̄` plus about 12 kB for `W`'s larger table).

## D. Cheap experiment for placement (ii): fill `T`'s spare lanes, unchanged verifier

Placement (ii) was not refuted on paper (section C), so I built it. `zk.rs` (`crates/membership/quotient/src/` in `zk.patch`) fills slot 7 of `T` (kind 0, limb 3,
digit 1: WHIR lanes 28 to 31, `2^24` words at the target size) with ChaCha12 words keyed from the proof's other
secret randomness, and adds each word to the same coefficient of slot 1 (limb 0, lanes 4 to 7) and slot 3 (limb 1,
lanes 12 to 15): the pattern `(r, r, 0, r)` that upstream's slack words use and that the copy claim reads as zero.
The switch is `TINT_ZK_FILL=1`, read once, so one `compare_payments` binary runs both provers.

**The unchanged verifier accepts it (ran).** 8 of 8 filled proofs of the target case (fixtures 1 to 8) pass
everything `compare_payments` checks (and 17 more filled runs in section E's batches): the Rust reduction, all three WHIR openings, the anchors, gates and wiring,
and the EVM contract with three declared claims. Logs: `logs/D2-fill-vs-plain-change28.log`,
`logs/D3-fill-vs-plain-change28-batch2.log`.

**The numeric rank check at a small size (ran)**, `zk_payment::filler_reads_zero_and_spans` on `1,2,0,1`
(`2^20` rows, `T` at 26 variables), every challenge and out-of-domain point fixed, one filler word changed at a time
(`logs/D1-filler-ranks-1-2-0-1.log`):

| check | result | needed |
|---|---|---|
| the copy claim's value moves | 0 of 12 changes | 0 |
| the lane fold `f^(1)[j]` over the 4 filler words at position `j`, three positions | rank 3, 3, 3 | 3 each |
| `T`'s out-of-domain answer and `f^(1)` at the three positions, over the 12 filler words | rank 12 | 12 |
| a filler word at position `j` moves `f^(1)` elsewhere | never (asserted) | never |
| the same maps at a second randomness (other random rows, blinding, slack and filler) | identical | identical |

**Cost against the plain prover (ran)**, same binary, back to back, one case per process, `change28`:

| | plain | filled |
|---|---|---|
| trials without a swap-out (all trials) | 7 (8) | 5 (8) |
| median proving time, witness + reduction + openings | **4.600 s** | **4.860 s** (+0.26 s, +5.7%) |
| median reduction / openings | 2.846 s / 1.695 s | 3.084 s / 1.746 s |
| median peak RSS | 4.99 GiB | 5.02 GiB (noise: the per-trial spread is 4.7 to 5.4 GiB) |
| opening bytes, `W` / wiring / `T` | 284,600 / 285,016 / 343,192 | 285,528 / 284,952 / 344,056 |
| level-0 row words of `T`'s opening | 14,400 (24 zero lanes) | 14,400 (20 zero lanes) |

Every trial, with its swap counters, is in `logs/D2-D3-summary.txt` (`scripts/summarize_modes.py`). The first batch
(fixtures 1 to 3) swapped out 111 to 317 MiB in four of six runs; the second batch (fixtures 4 to 8, after a discarded
warm-up) swapped out nothing, with at most 66 MiB swapped in, system-wide. The medians above are over the runs
without a swap-out. The byte counts move only with the transcript's sibling hashes: the filled proof has the same
rows, the same row widths and the same stream length (`logs/D5-dissect-filled-1-2-0-28.log`). The filler itself
takes 26 to 32 ms (`logs/D4-fill-time.log`, `examples/zk_fill_time.rs`); the rest of the difference is `T`'s commit,
out-of-domain answer and lane rounds reading 44 nonzero lanes instead of 40.

What this does not show: the filler hides nothing in a plain opening, whose level-0 rows reveal
`Enc(lane 4)(x) + Enc(lane 28)(x) = Enc(A_1 limb 0)(x)` and so on. It is the random group of a hiding commitment,
which needs per-row padding (section E) and, for zero knowledge, one-time pads on the lane rounds.

## E. Stretch: the hiding commitment, prototyped ("hiding commitment only")

**This is not zero knowledge.** The 12 lane-round scalars of each secret opening travel in the clear and are sums of
the table against the claim's weight. `W` has no random group either. What is built is the level-0 hiding
commitment, which is the part of the October design that changes proof size and prover work.

What `zk.patch` adds, switched on by `TINT_ZK_MODE=hiding` (which also turns on section D's filler):

- **Commit** (`pcs_claim::commit_padded`, `pcs::whir::commit_tree_skipping_padded_in`). Every nonzero level-0 lane of
  `W` and `T` is padded by `npad = nq0 + 2` words: 226 for `W`, 227 for `T`. The words come from a Keccak stream keyed
  from the proof's secret randomness. The padding enters as the October design says, "one more butterfly layer":
  replica `r` of lane `b`'s message gets `λ_r p_b` added to its first `npad` coefficients as the two-sweep encoder's
  first sweep reads them, `λ_r = Ŵ_κ(r 2^κ + s)`, `s = 2^(κ+1)`. That is a hook in `two_sweep_gathered`, and it needs
  a first sweep and tiles of at least `npad` rows; both hold at both target sizes. All-zero lanes are public and are
  not padded. The root binds the padded codeword. The out-of-domain answer is the table's, unchanged.
- **Open** (`after_lane_rounds`). The queried level-0 rows are re-encoded plain, as before, and each lane gets its
  padding's share, `Ŵ_κ(q + s) Σ_j p_b[j] X_j(q)`. The prover's induce still folds the plain rows. After the lane fold
  the prover sends `P̄ = Σ_b eq(φ, b) p_b`, `npad` scalars, after the first round on the folded table and before
  level 1's root.
- **Verify** (`verifier::whir::verify_whir_padded`). The verifier reads `P̄` there and adds its share
  `Ŵ_κ(q + s) Σ_j P̄[j] X_j(q)` to each folded level-0 row; everything else is the unchanged verifier. The query
  counts are the tabulated plain ones, equal at `n` = 24 and 28 to the padded-rate counts (section C).
- **Random group**: `T`'s in its limb-3 lanes (placement (ii), section D). `W` has none: it needs placement (i),
  not built here, and its cost is the proxy in section C.

**Correctness (ran).**

- `zk_payment::padded_openings_reject_tampering` (`logs/E0-padded-tamper.log`): a random `2^20`-word table, 40 of 48
  leading lanes nonzero. The honest padded opening verifies. It is rejected by the plain verifier, by a padding count
  one short, by each of three single-coefficient changes to `P̄`, and by one changed row word. The padding moves the
  root. Opened words of all-zero (unpadded) lanes stay zero.
- Payment proofs verify in hiding mode: `1,2,0,1` (`2^20` rows) and the target `1,2,0,28` through `zk_dissect`
  (`logs/E1-dissect-hiding-1-2-0-28.log`), and every `compare_payments` run in hiding mode (Rust reduction, all three
  openings with `W` and `T` through the padded verifier, anchors, gates and wiring, the EVM contract with three
  declared claims): 17 logged runs of the target case (`logs/E2-*`, `E3-*`, `E5-*`: 5, 6 and 6 fixtures), plus one
  from a fresh build of the final patch (`logs/E6-fresh-build-smoke.log`).

**Bytes (ran, exact).** The `W` opening's stream grows from 89 to 315 scalars and `T`'s from 105 to 332: +5,424 B and
+5,448 B, **+10,872 B per proof**, 1.2% of 914 kB. Rows, row widths, the deeper levels and the calldata are
unchanged.

**Time and memory, isolated (ran)**, `examples/zk_padding_cost.rs`. One table shaped as `W` (`n = 24`, 64 dense
lanes) or `T` (`n = 28`, section D's 44 nonzero lanes), committed, opened at a random point and verified, plain or
padded. One process per case, plain and padded alternated, five trials each, no swap-out
(`logs/E4-padding-cost.log`):

| | plain | padded |
|---|---|---|
| `W`: commit / open / verify (median) | 105.6 / 117.6 / 2.5 ms | 106.1 / 116.0 / 4.2 ms |
| `T`: commit / open / verify (median) | 1,485 / 1,393 / 3.2 ms | 1,485 / 1,328 / 4.9 ms |
| peak RSS, `W` / `T` | 0.53 / 4.19 GiB | 0.53 / 4.25 GiB |

The padding costs the prover nothing measurable. It is `npad` additions a lane and replica in the first sweep, `npad`
products a lane for `P̄`, and `npad` products a lane and query for the opened rows. The verifier pays about 1.7 ms an
opening. A first version recomputed the padding's factor, with `κ` field inversions, for every lane of every row: that
cost 44 ms on `W`'s opening (median 160 ms against 116 ms; that run's log was overwritten by the rerun, so only
these two numbers remain), and is fixed by making the subspace polynomials' normalizers once (`SubspaceRoots`).

**Time and memory, end to end (ran)**, `compare_payments change28`, plain, filler alone and hiding (filler plus
padding) from one binary, the order rotated each round, each run started once the 1-minute load average was below 4
(`scripts/measure_rounds.sh`; `logs/E5-rounds-final-change28.log`, `logs/E5-summary.txt`):

| | plain | fill | hiding |
|---|---|---|---|
| trials without a swap-out (all) | 6 (6) | 5 (6) | 4 (6) |
| median proving time, witness + reduction + openings | 4.958 s | 5.069 s | 4.863 s |
| median reduction / openings | 3.201 / 1.749 s | 3.283 / 1.783 s | 3.065 / 1.777 s |
| per-trial proving times without a swap-out | 4.645, 5.052, 4.625, 5.965, 4.899, 5.018 | 5.017, 4.904, 5.726, 5.167, 5.069 | 4.868, 4.945, 4.848, 4.858 |
| median peak RSS | 4.35 GiB | 4.43 GiB | 4.89 GiB |
| median opening bytes, `W` + wiring + `T` | 913,592 | 913,824 | 923,744 |

On this machine the three are not separable: the plain runs alone spread from 4.6 to 6.0 s, and peak RSS from 3.7 to
5.6 GiB across every plain run in this directory. That RSS spread is macOS memory pressure (other applications held
10 to 15 GiB of swap throughout), not the prover. Two earlier batches with the first version of the code, under more
load, agree within their larger noise (`logs/E2-*`, `logs/E3-*`; E2 swapped in most runs). The filler's +5.7% in
section D's quieter batch is the cleaner estimate of the filler's cost. The byte medians move with the transcript.
The exact difference is +10,872 B (above).

**Not done in E**: `W`'s random group (placement (i): one more variable, a zero coordinate in the witness claim, so
`reduce` and the contract change), one-time pads, the outer proof. The result is a hiding commitment for `T` and a
padded, groupless commitment for `W`.

## Open proof obligations

None of these is discharged here. An implementation passing its tests establishes none of them.

1. **The hiding opening for leanPCS's claim format.** The October theorem is stated for leanVM's interface: claim
   weights that vanish on the random group, and no out-of-domain answer at level 0. A leanPCS opening proves
   `Σ W f = ood + λ value` with `W = eq(z, ·) + λ eq(point, ·)`, `z` derived from the root, and the commitment carries
   the public answer `ood`. A simulator from `(root, ood, point, value)` is not written.
2. **Placement (ii)'s argument** (section C, item 2) is a paper argument of mine, not reviewed. It replaces a step of
   the October proof that does not apply verbatim. The random-oracle simulation of the root (unopened leaves'
   min-entropy: 44 padded lanes, each with two padding coefficients past its opened symbols) is assumed as in the
   October proof, not redone.
3. **Soundness of the padded level-0 code.** Its rate is `(2^κ + npad)/2^(κ+1)`. The query counts in
   `logs/C-padded-queries.txt` are leanVM's own uncertified search at that rate. leanerVM certifies the unpadded code
   only (`certTable`, `n` = 15 to 28), and the out-of-domain binding bound `C(L, 2) n / 2^192` uses its certified
   list sizes.
4. **29 variables.** Placement (i) for `T` (and the article's `2^23` rows) needs `n = 29`, outside every binding and
   soundness certificate.
5. **One-time pads and the outer proof**: not built, not analysed for leanPCS. That the record would be linear only
   is a reading of `verify_whir`. The key commitment's own list factor (leanVM's annex squares the list factor of every
   challenge drawn before the openings) is not accounted for.
6. **`PcsZeroKnowledge`.** leanPCS's Lean theorem (`zeroKnowledge_of_pcs`) takes it as a hypothesis. Whether a hiding
   WHIR with pads meets it, with the out-of-domain answer public, is unproved.
7. **The payment circuit's own masking.** The Lean bounds `εgroup1`, `εslack` are proved for the membership circuit
   only. For the payment circuit there are only the rank checks of section A, at one set of random challenges.
8. **Randomness.** The prototype draws its padding and filler from the proof's Keccak KDF (as upstream draws the
   random rows), so any zero knowledge would be computational and single-proof.
9. **Transcript order.** The prototype sends the folded padding after the first round on the folded table, before
   level 1's root. That is before the level-0 queries, which soundness needs. The October design sends it right after
   the last lane challenge. A specification would have to fix one.

## Corrections to the brief's "already established" list

- Item 6, `T`'s zero lanes (**ran**): there are 24, not 15. The 15 limb-3 lanes (25 to 31 and 56 to 63; lane 24 holds
  the slack words) are joined by 9 lanes of the blinding's digit-1 slots (37 to 39, 45 to 47, 53 to 55), whose
  polynomial `B_1` has only three coefficients. A filler can still use the limb-3 lanes of kind 1 (60 to 63, partners
  36 to 39 and 44 to 47) in the reads-zero pattern, since the pattern leaves `B_1` as read unchanged. "At least 15"
  was right.
- Item 1, "the protocol's own masking is already in the article's row counts": the 16 random rows are (the counts
  include them); the blinding of `h` (three coefficients a limb in `T`'s digit-1 slots) and the four slack words (in
  `T`'s limb 3) take no rows at all.
- Everything else in the list matched what I read or ran: the hypothesis `PcsZeroKnowledge`, the pinned checkout,
  the vendored WHIR with `K = GF(2^64)`, `E = GF(2^192)`, 64 lanes of `2^(n−6)` words and skipped zero lanes, and the
  table shapes `[m, m, m + 4]`.

## Files and reproduction

- `zk.patch`: everything below, on top of the checkout `../comparison/build.sh` makes (leanPCS at `05399590`,
  `../leanpcs.patch`, `../overlay`, the two comparison examples, the `bench` dev-dependency). It touches the vendored
  `pcs` (the encoder's pad hook, the padded commitment, the opening's padding) and `verifier` (`verify_whir_padded`),
  `pcs_claim` (`commit_padded`, `verify_claim_padded`) and `quotient` (`zk.rs`: the filler and the switches;
  `protocol.rs`: the hooks; `opening.rs`; the tests in `zk_payment.rs`; the examples `zk_dissect`, `zk_proxy_open`,
  `zk_fill_time`, `zk_padding_cost`). Every changed spot says "Tint spike". Copies of the new files are in `src/`.
  The switch `TINT_ZK_MODE` is `plain` (the default), `fill` or `hiding`. In plain mode the patched binary
  reproduces `../comparison/runs.txt` exactly for `membership` and `withdrawal`, fixture 1: all three opening sizes,
  calldata, frame, claims and EVM execution (**ran**, `logs/E7-plain-mode-matches-runs-txt.log`).
- `scripts/build_zk.sh <dir>`: makes that checkout in a new subdirectory of `<dir>`, applies `zk.patch`, builds, and
  prints the checkout's path (`LEANPCS_SOURCE` may name a local mirror). Checked from scratch:
  `logs/E6-fresh-build-smoke.log`.
- `scripts/`: `logged.sh` (a command with swap counters), `measure_modes.sh` and `measure_rounds.sh` (one case per
  process, as `../comparison/measure.sh`), `summarize_modes.py`, `padded_queries.py`.

In the checkout, with `RUSTFLAGS="-C target-cpu=native" LEANVM_NUM_THREADS=4`:

```sh
cargo test --release -p quotient --lib hiding::revealed_scalars_are_uniform -- --exact          # A, control
ZK_SHAPE=1,2,0,28 cargo test --release -p quotient --lib zk_payment::payment -- --ignored --nocapture  # A
./target/release/examples/zk_dissect 1,2,0,28 1                                                   # B
python3 <this dir>/scripts/padded_queries.py                                                      # C
./target/release/examples/zk_proxy_open 20 64 5                                                   # C, proxy
ZK_SHAPE=1,2,0,1 cargo test --release -p quotient --lib zk_payment::filler -- --ignored --nocapture   # D, ranks
<this dir>/scripts/measure_modes.sh target/release/examples/compare_payments change28 "4 5 6 7 8" TINT_ZK_MODE "plain fill"  # D
cargo test --release -p quotient --lib zk_payment::padded_openings_reject_tampering -- --nocapture  # E
./target/release/examples/zk_padding_cost T padded 1                                              # E, isolated
<this dir>/scripts/measure_rounds.sh target/release/examples/compare_payments change28 "31 32 33"  # E, end to end
```

Each log in `logs/` starts with the swap counters and free pages it ran under. Exact sizes (rows, ranks, scalars,
row words) are reproducible; times, memory and swapping depend on the host, which was a 16 GB M1 Pro with other
applications holding 10 to 15 GiB of swap throughout.
