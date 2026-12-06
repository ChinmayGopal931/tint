# Tint costs under Glamsterdam and Hegota rules (derived)

Appendix to [whir-leanpcs-spike.md](whir-leanpcs-spike.md). Nothing here is a new measurement: it combines the spike's
measured numbers (marked **M**) with the gas rules in the current EIP texts (`ethereum/EIPs` master, read 2026-12-06),
and ethresear.ch [#26337](https://ethresear.ch/t/26337) and [#25889](https://ethresear.ch/t/25889). The constants it
relies on were checked against the primary texts: EIP-7773 schedules EIP-2780, 7976, 8037 and 8038 for Glamsterdam;
EIP-8037 sets `CPSB = 1530` and `STATE_BYTES_PER_STORAGE_SET = 64` (97,920 state gas a new slot); EIP-8038 raises
`STORAGE_WRITE` to 10,000; EIP-8141 sets `MAX_VERIFY_GAS = 100_000` and `MAX_VERIFY_STATE_GAS = 500_000`; EIP-8250's
keyed nonce costs `COLD_STORAGE_ACCESS + STORAGE_WRITE` (12,100) plus 97,920 state gas a fresh key; EIP-8272 is a
`recent_root_verify` frame over a ring of 8,192 roots.


Derived on 2026-12-06 from `ethereum/EIPs` master (fetched today), ethresear.ch #26337 and #25889, and the leanPCS draft. **M** = measured (spike doc); everything else is derived. Values are in thousand gas, given as 1x1x1 / 5x5x2.

## Rules applied

- **Glamsterdam** (EIP-7773, Last Call): live on Sepolia since 2026-10-06. Hoodi (2026-12-15) and mainnet (pencilled for 2027-01-26) are from #26337; the meta EIP doesn't list them yet. Scheduled: EIP-2780, 7976, 8037 **and 8038**.
  - New slot: access + `STORAGE_WRITE` 10,000 + 97,920 state gas (64 × 1,530).
  - Rewrite: access + 10,000 (today 2,900 when warm).
  - Cold account: 3,000.
  - Base for a call to a contract: 15,000. Floor: 15,000 + 64 per byte, matching #26337.
- **EIP-8141 frame transactions:** 12,000 + 475 per frame + data (16 per nonzero byte, 4 per zero byte). The floor is checked against execution only: `gas_used = max(exec, floor) + state`.
- **The current texts differ from #25889:**
  - EIP-8250 charges 12,100 intrinsic + 97,920 state gas per new key, not 20,000.
  - EIP-8272 is a `recent_root_verify` frame (72 B per root, ordinary gas), not a 4,402-gas field.
- **leanPCS:** `pcs_gas = 5,000 + 1,000 × claims`, added to both intrinsic gas and the floor.

## 1. Cost of one `operate`

| | (a) today, Groth16 | (b) Glamsterdam, Groth16 | (c) Glamsterdam, leanPCS, Keccak MMR | (d) (c) + 8250 + 8272 |
|---|---|---|---|---|
| Verification | 204.3 / 204.3 M | 204.3 / 204.3 | 27.0 / 125.1 | 27.0 / 125.1 |
| Nullifiers | 22.2 / 111.0 | 110.2 / 551.1 | 110.2 / 551.1 | 110.0 / 550.1 |
| Accumulator | 40.6 / 107.8 | 69.8 / 165.8 | 60.6 / 119.7 | 65.3 / 124.4 |
| Calldata | 28.4 / 49.1 | 28.4 / 49.1 | 29.7 / 79.9 | 21.0 / 73.3 |
| Other | 114.8 / 156.0 | 124.0 / 172.4 | 119.4 / 167.9 | 119.9 / 168.3 |
| **Total** | **410 / 628** | **537 / 1,143** | **347 / 1,044** | **343 / 1,041** |
| of which state gas | 0 | 97.9 / 489.6 | 97.9 / 489.6 | 97.9 / 489.6 |
| ML-KEM-768 notes (extra) | +25.5 / +127.5 | +25.5 / +127.5 | +29.9 / +202.0 | +25.5 / +239.7 |

**Derivations**

- **Verification.**
  - (a, b): 204,304 M. Precompile prices don't change.
  - (c, d): per proof, 15,753 M + ~200 for `y` + 3,000 for a cold verifier call (100 if warm), plus `pcs_gas`. 1x1x1 is 1 proof and 3 claims; 5x5x2 is 6 proofs and 18 claims.
- **Nullifiers** (per input).
  - (a): 2,100 + 100 + 20,000.
  - (b, c): 2,100 + 100 + 100 + 10,000 + 97,920.
  - (d): 12,100 + 97,920.
- **Accumulator.**
  - (a): 9,375 M per Poseidon2 append, plus steady-state storage, reads, fold and calls. 1x1x1 rewrites 4 slots (`roots[t]`, `chains[t]`, packed state, `history`); 5x5x2 rewrites 8 ± 4.
  - (b): +7,200 per rewrite, +400 per cold account.
  - (c): −9,225 per append for Keccak.
  - (d): drops the history ring (−16,200). Adds the EIP-8272 write (~15,500) and the `recent_root_verify` frame (~5,400: 3,000 cold entry + 2,100 cold read).
- **Calldata** (standard pricing).
  - Size: 1,956 + 32·D + 288 per output, so 2,884 / 4,036 B. D = 20 live roots, the worst case near 10⁶ notes; D = 42 adds 704 B. Each note ciphertext (X25519 + ChaCha20-Poly1305) is ~258 B.
  - (c): −288 B (Groth16 proof and `beta`), +273 B per proof, +(1 + 32 × claims) B.
  - (d): −640 B (roots), +72 B (root tuple), +34 / 167 B (nonce keys).
  - None of the columns hits the floor. The closest is (c) 1x1x1, with a 211k floor against 249k of execution.
- **Other.**
  - Base: 21,000 / 15,000 / 13,425 / 13,900.
  - Ciphertext logs: ~2,360 per output, added because the benchmark used empty ciphertexts.
  - Measured residual: 91.4k / 123.2k (compression, ERC-20 transfer, events).
  - (b) adds 7,200 per ERC-20 balance-slot rewrite.
- **(a) total** = 21,000 + calldata + (375,617 / 563,420 M − 17,100) + logs.
  - The benchmark's history slot was always fresh because the ring hadn't wrapped; the −17,100 prices it as a rewrite.
  - About 5k of other benchmark artifacts remain, so the split between rows is ±15k.
- **ML-KEM.** +1,056 B per output (a 1,088 B ciphertext replaces the 32 B X25519 key), costing ~25.5k at 16 + 8 gas per byte. In (c), and in (d) for 5x5x2, the frame-transaction floor then binds, so these bytes cost 64 gas each.

## 2. EIP-8141 public-mempool validation

**What counts toward the caps:**
- `MAX_VERIFY_GAS` (100,000) counts the declared `limits.execution` of the validation-prefix frames, including proof frames and `recent_root_verify`.
- It does not count intrinsic gas (12,000, 475 per frame, data, `pcs_gas`, 12,100 per key), or the PCS claim frames that follow the prefix.
- Keyed-nonce state gas counts toward `MAX_VERIFY_STATE_GAS` (500,000) instead.

The prefix modelled is `[recent_root_verify, self_verify]`, with Tint as `tx.sender`.

| Counted item | 1 input | 5 inputs, 6 proofs |
|---|---|---|
| `recent_root_verify` | 5.4 | 5.4 |
| `self_verify` entry (warm) + glue | 2.1 | 4.1 |
| PIOP, commitment hard-coded: (15,753 M − 4,200) per proof | 11.6 | 69.3 |
| Verifier calls | 3.0 | 6.4 |
| **Total vs 100k** | **≈22** | **≈85** |
| State gas vs 500k | 97.9 | 489.6 |

**Verdict: it fits.**
- 1 input uses about a fifth of the cap.
- 5 inputs leave ~15k of headroom and use 489,600 of the 500,000 state-gas cap, so a 6th nullifier would not fit.
- Two things would break the 5-input case: keeping the commitment `SLOAD`s (110k), or needing 8+ proofs.
- Groth16 does not fit. #25889's 211,828 counted 20,000 per nullifier; under the current texts the same spend is ~197k, still about twice the cap.

## 3. Assumptions and open questions

- **Commitment storage.** Validation can't read storage outside `tx.sender`, and `SLOAD` halts in a proof frame's pure context. The circuit commitment therefore has to live in code (−4,200 per proof).
- **leanPCS vs current EIP-8141.**
  - The draft relies on signature entries (`SIGPARAM`, `SIGDATACOPY`). EIP-8141 has since replaced them with proof frames.
  - Other frames can't read a proof frame's data, and its verifier can't call `FRAMEDATALOAD`.
  - So how the PIOP binds to its transaction and reads its claims is open.
- **Floor composition.**
  - EIP-2780 rebases the legacy floor to 15,000. Frame transactions have their own floor, checked against execution only.
  - leanPCS's 31,680 omits the 12,000 base and the 475 per frame. A standalone verify transaction costs ~45k; inside a spend, a proof costs ~33k.
- **Proof count.**
  - With the 42-deep MMR, even one input needs ~2²³ rows.
  - In (d), the frontier-chain suffix is also computed in-circuit (up to D Keccak permutations).
  - Each extra proof costs ~16k + 273 B + 3k.
- **Keyed nonces save only ~200 gas per nullifier.** `NONCE_MANAGER` has no read path (its code is `0x60006000fd`). Either every spend goes through keyed frames, or Tint keeps `isSpent`; mixing the two paths allows double spends.
- **One pending frame transaction per sender** still applies, since EIP-8250 keeps the rule. So the shared Tint sender can have only one pending public-mempool spend at a time.
- **Also:**
  - EIP-8272's 8,192-entry ring makes early root writes new slots, at ~110k each.
  - Excluded from the totals: fresh-address unshields (+97,920 each), the per-block checkpoint (+11.9k) and policies.
  - `CPSB` may change (EIP-8368).
  - The prototype uses GF(2^192) and is not zero-knowledge.
