# Reproducing the leanPCS payment comparison

The [article](../../../docs/ethresearch-post-draft.md) compares four proof runs and 96 circuit sizes. The [technical report](../../../docs/whir-leanpcs-spike.md) also covers the older pool experiments.

## Check the results without compiling Rust

Run these commands in this directory. They use only Python 3 and the standard library.

```sh
python3 summarize.py | diff -u results.json -
```

[The summary script](summarize.py) reads [the raw measurements](runs.txt) and [the depth sweep](rows.csv). It checks the proof counts, row totals, padding, digest lengths, the old gas floor, the crossover depths and the agreement between the two Rust programs. It sums the proof stages and the payloads for each payment. The [recorded summary](results.json) should match exactly. A log check alone cannot establish that a proof verifies. The Rust program generates and checks fresh proofs.

## Run the experiments

Use a recent Rust toolchain with edition 2024 support, Git, a POSIX shell and Python 3. The build fetches pinned sources and Cargo dependencies. Keep a few GiB of disk space available for the checkout and compiled dependencies. For timing, use a host with enough free memory for the 2²³-row cases. A 16 GB Mac with other applications open swapped heavily. The row sweep is much lighter.

```sh
run=$(mktemp -d)
binary=$(sh build.sh "$run")
"$(dirname "$binary")/transfer_limits" > "$run/rows.csv"
diff -u rows.csv "$run/rows.csv"
sh measure.sh "$binary" > "$run/runs.txt"
python3 summarize.py "$run/runs.txt" > "$run/results.json"
cat "$run/results.json"
```

[The build](build.sh) creates a new checkout below the directory you give it. It pins [leanPCS](https://github.com/leanEthereum/leanPCS/tree/053995903ac65b735b85cfc891de23bec009efa4) and uses the [patch](../leanpcs.patch) and [note circuit](../overlay/crates/membership/quotient/src/tint.rs) in this repository. The patch pins [skew-mmr](https://github.com/Robert-MacWha/skew-mmr/tree/828dacc363dd1d9126c7b0f0c70217fc7ecaff9a). It also extends the quotient program and WHIR parameter tables. The build adds the upstream benchmark allocator and memory counter as a development dependency and runs Cargo with the lockfile enforced. A local Git mirror can be supplied in `LEANPCS_SOURCE`. Leave `CARGO_TARGET_DIR` unset or use an absolute path.

[The sweep](transfer_limits.rs) only constructs the gates and counts rows. You can stop after comparing the CSV. To run just one case, call `"$binary" change 1`. To repeat all four with three different fixtures, use `TRIALS="1 2 3" sh measure.sh "$binary" > "$run/runs.txt"`. Keep the corresponding `rows.csv` beside the log. Expect exact agreement on circuit dimensions. Times, memory and system paging vary by host. Opening payloads depend on the transcript.

## What verified

[The Rust harness](compare_payments.rs) uses deterministic synthetic fixtures. The seed is a fixture number, never a source of private wallet randomness. The four primary cases use the same binary.

| Case | Statement and limits |
|---|---|
| `membership` | The reference depth-32 path from `H(x ‖ 0x22…22)`. The other public word is `H(x ‖ 0x11…11)`. |
| `withdrawal` | The same path and secret, a leaf `H(x ‖ blind)` and a public digest `H(H(x ‖ 0x11…11) ‖ context)`. Each word is 32 bytes. The denomination belongs to the imagined pool. There is no payout contract in this test. |
| `change` | One note, two output commitments, binary Merkle depth 32. A Keccak version of the Tint circuit checks policy and nullifier preimages, membership and integer value conservation. The fixture divides the amount as evenly as possible. It does not sign, encrypt or deliver notes. |
| `two_mmr` | Two inputs in the same skew Merkle mountain range among 4,096 filler entries. One input proof per note and a third proof for balance, with the same two outputs by count. The circuit allows up to 42 steps and 42 frontier slots. The harness checks the two roots, common binding and ordered amount links across the public records. |

For each proof, Rust reconstructs the reduction, verifies all three WHIR openings and checks the public anchors, gates and wiring. The modified EVM accepts the corresponding reduction with three declared claims. A result line is printed only after those checks pass. The EVM here does not check the openings, run a pool or verify a recursive wrapper. The earlier Solidity experiments have their own runner.

## Reading the measurements

- Each row count includes 504 packing rows and 16 reserved random rows. The CSV counts a single unsplit circuit with one path per input. The split example reports its three actual circuits separately. The `permutations` column counts Keccak-f calls from the note layout.
- The [upstream convention](https://github.com/leanEthereum/leanPCS/blob/053995903ac65b735b85cfc891de23bec009efa4/crates/membership/quotient/benches/membership.rs#L19-L27) counts 24 bytes per transcript field element, 32 per sibling hash and 8 per opened row word. The three opening payloads exclude framing, verifier calldata, claim data and any wrapper.
- `execution` records only the verifier contract call. `old_model_gas` is the older prototype’s per-call formula. Adding those per-call estimates would misprice a transaction with a shared frame.
- Proving time sums witness construction, reduction and openings. It excludes fixture creation, circuit construction, indexing, verification and deployment. The split case reuses one index for both input proofs. Peak RSS is the process high-water mark at each sample. Swap counters measure the whole system, in pages. The summary reports their deltas in bytes.
- The recorded comparison ran on December 12, 2026 on a 10-core Apple M1 Pro with 16 GB, macOS 26.7.2 and Rust 1.99.1. I used release mode, `RUSTFLAGS="-C target-cpu=native"` and `LEANVM_NUM_THREADS=4`. I used [the measurement script](measure.sh) in two invocations, once for the first three cases and once for the split case at a lower scheduling priority. I kept one copy of the identical header and size records. Each recorded case uses fixture 1 in its own process. Earlier test runs while building the harness are excluded.
- The [reference opening scheme](https://github.com/leanEthereum/leanPCS/blob/053995903ac65b735b85cfc891de23bec009efa4/AGENTS.md) exposes values. The 2²³-row extension needs a 29-variable table beyond the prototype’s 28-variable binding certificates. These tests demonstrate functional verification on synthetic inputs. They provide no assurance of end-to-end privacy or quantum security.
