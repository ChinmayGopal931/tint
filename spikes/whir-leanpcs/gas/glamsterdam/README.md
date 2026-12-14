# The same six tests under Osaka and Amsterdam rules

This directory reruns the [Prague measurement](../README.md) on a newer Anvil that knows the Amsterdam execution-layer fork (Glamsterdam). The contracts, proofs, seeds and transaction bytes are the same. Only the Anvil binary and its `--hardfork` flag change.

## Versions

| Item | Value |
|---|---|
| Foundry release | [v1.10.1](https://github.com/foundry-rs/foundry/releases/tag/v1.10.1), `foundry_v1.10.1_darwin_arm64.tar.gz` |
| Archive SHA-256 | `c9b7a341c64bc707d61b020f22370060640a904c6e84324881b3f9fb434b9f88` (matches the published `.sha256`) |
| `anvil --version` | 1.10.1, commit `7c15a1dd0ca75f2b4d6d7961ac55aacbe5cf6378`, built 2026-11-26T19:03:37Z |
| `anvil` binary SHA-256 | `b4174d45a2726ed04e90043277581f02849758c502f447bffe60190e8b70a056` |
| Hardfork names accepted | `prague`, `osaka`, `amsterdam`. `glamsterdam` and `latest` are rejected. |
| Rust | 1.99.1 |
| Tint | df22f29d, same four artifacts as in the parent README |
| EIP texts | ethereum/EIPs at `b65a019600003b4dd7e8a4b39bc7961f7edecd95` (2026-12-14) |

The installed Foundry (1.3.1-nightly, d24e733a) was not touched. Anvil was always started from an explicit path with its own `HOME`.

## Files

- [receipts-amsterdam.jsonl](receipts-amsterdam.jsonl), [receipts-osaka.jsonl](receipts-osaka.jsonl), [receipts-prague.jsonl](receipts-prague.jsonl): twelve receipt summaries per fork, same shape as [../receipts.jsonl](../receipts.jsonl). The Prague file is a control on the new binary.
- `extras-<fork>.jsonl`: one sidecar record per receipt, read back from the node. It holds the gas limit, the gas at the first step, the state gas reported by the step trace, every SSTORE and call step, the refund counter, the block's `gasUsed` and the regular gas summed per opcode.
- [repeat-forks.sh](repeat-forks.sh) and [tint-fork.patch](tint-fork.patch): the script and patch that produced these files.
- [summarize.py](summarize.py) and [summary.json](summary.json): checks, medians and the gas split.
- [probes/](probes/): [probe.py](probes/probe.py) and its output for each fork. The `.txt` files are the tables, the `.json` files hold every transaction, receipt, block header and step trace.

## Probes: are Amsterdam rules really active?

`probe.py` sends 20 small transactions and compares each receipt with two predictions, one from Prague/Osaka constants and one from the constants in the current EIP texts. Under `--hardfork amsterdam` all 20 receipts equal the Amsterdam prediction, and 19 of them differ from the Prague one. Under `prague` and `osaka`, on both Anvil versions, all 20 equal the Prague prediction.

| Probe | Prague, Osaka | Amsterdam | Shows |
|---|---:|---:|---|
| Zero-value call to an EOA | 21,000 | 15,000 | EIP-2780 |
| Value transfer to self | 21,000 | 12,000 | EIP-2780 |
| Value transfer creating an account | 21,000 | 204,600 | EIP-2780, EIP-8037 (183,600 state gas) |
| 1,000 nonzero calldata bytes | 61,000 | 79,000 | EIP-7976 floor on the EIP-2780 base |
| 1,000 zero calldata bytes | 31,000 | 79,000 | EIP-7976 |
| Deploy 8 bytes of code | 54,856 | 220,102 | EIP-2780, EIP-8037 code deposit |
| SSTORE into a fresh slot | 43,392 | 125,312 | EIP-8037 (97,920), EIP-8038 (12,100) |
| SSTORE changing a slot | 26,292 | 27,392 | EIP-8038 `STORAGE_WRITE` |
| SSTORE clearing a slot | 21,670 | 21,904 | EIP-8038 refund 11,616 |
| BALANCE, EXTCODESIZE, STATICCALL of a cold account | 2,600 each | 3,000, 3,100, 3,000 | EIP-8038 |

The receipt has no field for state gas. The step trace does: each step carries `stateGasReservoir`, and a step that creates state carries `stateGasCost`. With a gas limit of 20,000,000 the trace starts with 16,761,936 gas and a reservoir of 3,222,784, and the SSTORE takes 97,920 from the reservoir, as EIP-8037 describes. Anvil repeats a callee's state gas on the caller's CALL step, so only SSTORE steps are summed here.

Block-level accounting is not observable. The header `gasUsed` equals the receipt `gasUsed` in every probe and every test block. EIP-7778 and the two-dimensional rule in EIP-8037 would give 27,380 for the slot-clearing probe and 97,920 for the fresh-slot probe. Neither changes what a sender pays.

## Results

Median receipt gas over seeds 1, 2 and 3:

| Fork | Transfer in full | Transfer with change | Withdrawal after full | Withdrawal after change |
|---|---:|---:|---:|---:|
| Prague, Anvil 1.3.1 (recorded) | 402,814 | 432,840 | 335,554 | 339,619 |
| Prague, Anvil 1.10.1 | 402,814 | 432,840 | 335,554 | 339,619 |
| Osaka, Anvil 1.10.1 | 402,814 | 432,840 | 335,554 | 339,619 |
| Amsterdam, Anvil 1.10.1 | 764,094 | 808,520 | 514,078 | 524,959 |

The Prague and Osaka files are byte-identical to `../receipts.jsonl`.

Transfer with change, median:

| Part | Prague, Osaka | Amsterdam |
|---|---:|---:|
| Intrinsic base and calldata | 43,616 | 37,616 |
| Verifier call | 201,218 | 201,218 |
| State gas, four new slots | 0 | 391,680 |
| Everything else | 188,006 | 178,006 |
| Receipt | 432,840 | 808,520 |
| Calldata floor | 77,540 | 179,096 |

The floor does not bind on any row. The verifier call is 201,218 in all 36 records. The 10,000 drop in everything else is SSTORE regular gas (−10,900), one EXTCODESIZE (+500) and one cold call (+400).

Withdrawals carry 195,840 state gas: one nullifier slot and the recipient's first token balance slot. The withdrawal after a full payment clears the pool's token balance and gets a refund of 4,800 (Prague, Osaka) or 11,616 (Amsterdam). Its receipt is already net of that.

## Reproduce

Python 3.10 or newer, standard library only:

```sh
python3 -B summarize.py | diff -u summary.json -
```

To rerun, unpack the release into a new directory and point the commands at it. `TINT` is the checkout described in the parent README.

```sh
ANVIL=/path/to/foundry-v1.10.1/anvil
mkdir new-run
ANVIL_HOME=$(mktemp -d) python3 probes/probe.py "$ANVIL" amsterdam new-run/probe.json
bash repeat-forks.sh "$TINT" "$ANVIL" new-run amsterdam osaka prague
for fork in amsterdam osaka prague; do
  diff -u "receipts-$fork.jsonl" "new-run/receipts-$fork.jsonl"
done
```

Only the receipt files have been compared across runs. The Prague file matched the recorded one on a different Anvil version.

## Changes from `../repeat.sh` and `../tint.patch`

- The test takes the Anvil binary from `ANVIL_BIN`, the fork from `ANVIL_HARDFORK` and Anvil's `HOME` from `ANVIL_HOME`. Before, it used `anvil` from `PATH` with `prague` fixed.
- The step trace is requested for withdrawals as well as transfers. The fresh-slot count is still transfer-only and its code is unchanged.
- Each test prints an `EXTRA` line next to the unchanged `RECEIPT` line. It asserts that the first step is at depth 1, that the reservoir is empty and that only SSTORE and CALL steps carry state gas.
- The script takes the binary, an output directory and a list of forks, builds once and writes files instead of standard output.

No check was relaxed. The original tests assert no gas value. No RPC or trace parsing needed to change for Anvil 1.10.1.

## Limits

- This is one client's implementation. It was not compared with Sepolia, Hoodi or another client.
- The EIPs are in Last Call. `CPSB` is 1,530 in the text read here.
- The bytecode is the Prague build from Solidity 0.8.33. Nothing was recompiled for Amsterdam.
