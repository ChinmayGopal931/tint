# Gas of three deployed privacy protocols, as mined and under Amsterdam

This directory measures what a private transaction costs in Tornado Cash, RAILGUN and Privacy Pools. The numbers come from 23 mainnet transactions and from replays of the same calls under the Amsterdam rules, the execution-layer part of Glamsterdam. The measured numbers are then given to the frame-transaction model in [../model.py](../model.py) and [../aggregated_signature.py](../aggregated_signature.py).

The measurements were made on 2026-12-14 on mainnet blocks 26,610,341 to 26,630,340. Today's rules are taken to be Osaka: local replays under `--hardfork osaka` reproduced the mined gas of all 23 transactions exactly.

Every number is in [results.json](results.json). Its `labels` entry says which fields were run, which are estimates from draft rules, and which are readings of draft texts.

## Files

- [addresses.json](addresses.json): the contract addresses and where each came from.
- [find_txs.py](find_txs.py) scans event logs and writes [raw/candidates.json](raw/candidates.json). [prescreen.py](prescreen.py) reads the receipts of the newest candidates and writes [raw/prescreen.json](raw/prescreen.json). [selection.json](selection.json) lists the transactions chosen from them, with full hashes.
- [check_addresses.py](check_addresses.py) reads getters on the addresses and writes [raw/address_checks.json](raw/address_checks.json).
- [measure.py](measure.py) measures one transaction and writes `raw/<protocol>/<hash>.json`. That file holds the mined transaction, receipt and block header, two traces of the mined transaction, and three local replays, each with its receipt, call trace and a summary of its step trace.
- [summarize.py](summarize.py) checks every per-transaction file, calls the frame-transaction model and writes [results.json](results.json).
- [rpc.py](rpc.py) and [abi.py](abi.py) are helpers.

## Addresses

| Contract | Address | Source |
|---|---|---|
| Tornado Cash 0.1 ETH pool | `0x12D66f87A04A9E220743712cE6d9bB1B5616B8Fc` | [tornado-cli config.js](https://github.com/tornadocash/tornado-cli/blob/378ddf8b8b92a4924037d7b64a94dbfd5a7dd6e8/config.js), [docs](https://github.com/tornadocash/docs/blob/b91f1a469ff7c7094e535fd41c4586d1080869c4/general/tornado-cash-smart-contracts.md) |
| Tornado Cash 1 ETH pool | `0x47CE0C6eD5B0Ce3d3A51fdb1C52DC66a7c3c2936` | same two files |
| Tornado Cash 10 ETH pool | `0x910Cbd523D972eb0a6f4cAe4618aD62622b39DbF` | same two files |
| Tornado Cash 100 ETH pool | `0xA160cdAB225685dA1d56aa342Ad8841c3b53f291` | same two files |
| Tornado Router | `0xd90e2f925DA726b50C4Ed8D0Fb90Ad053324F31b` | same two files (`proxy` in config.js), and [tornado-classic-ui networkConfig.js](https://github.com/tornadocash/tornado-classic-ui/blob/a83fae0772c8da084c0e76b3a756b456f5b9f5bb/networkConfig.js) |
| RAILGUN smart wallet (proxy) | `0xfa7093cdd9ee6932b4eb2c9e1cde7ce00b1fa4b9` | [shared-models network-config.ts](https://github.com/Railgun-Community/shared-models/blob/b37e643ef38e3df554deffa33f40530b20ce9065/src/models/network-config.ts) |
| Privacy Pools Entrypoint (proxy) | `0x6818809eefce719e480a7526d76bd3e561526b46` | [privacy-pools-core deployments.md](https://github.com/0xbow-io/privacy-pools-core/blob/6f82c0b7ca0e8cfdbcb693cc15af35a457ab978a/docs/docs/deployments.md) |
| Privacy Pools ETH pool | `0xf241d57c6debae225c0f2e6ea1529373c9a9c9fb` | same file |
| Privacy Pools WithdrawalVerifier | `0x022891f938ae7fdc8ab9ead0fbf50aba8c897d6d` | same file |

`check_addresses.py` shows that the contracts point at each other as these sources say. The four Tornado pools report their denominations and name one verifier, `0xce172ce1f20ec0b3728c9965470eaf994a03557a`. The Privacy Pools ETH pool names the Entrypoint and the WithdrawalVerifier above, and the Entrypoint maps the pool's scope back to the pool.

One entry in the Privacy Pools table is out of date. It gives `0xdd8aa0560a08e39c0b3a84bba356bc025afbd4c1` as the Entrypoint implementation, but the proxy now delegates to `0x15e355024de1cdc74addea7ebdf98418ba5b1a2c`.

## Which transactions

The scan covers 20,000 blocks, a little under three days.

- **Tornado Cash.** 762 withdrawals from the four ETH pools. 23 called the pool directly. 260 went through the router with the relayer field zero. 257 went through the router and were sent by the address named as relayer. The other 222 name a relayer that is not the sender and were not measured. Eight were measured.
- **RAILGUN.** 94 `transact` calls sent straight to the wallet with one proof and no shield or unshield. Ten were measured. Another 186 direct calls carried a shield or unshield, 7 carried more than one proof, and 769 transactions that nullified notes reached the wallet through another address. None of those were measured.
- **Privacy Pools.** 13 withdrawals from the ETH pool, 11 of them through `relay` on the Entrypoint, so that is the common path. Five were measured. Ten more `relay` calls used the token pools and were not measured.

## How one transaction was measured

**As mined.** The receipt gives gas used and the logs. The transaction gives the calldata. A public endpoint served two traces of the mined transaction: `callTracer`, which gives the gas of the verifier's call frame and of each precompile call, and `prestateTracer` in diff mode, which gives every storage slot that went from zero to nonzero. The endpoint refused the opcode-level trace, so opcode-level facts come from the control replay.

**Control.** Anvil 1.10.1 forks mainnet at the parent block with `--hardfork osaka`. The block's coinbase, base fee and timestamp are set to those of the mined block. The same call is sent from the same sender by impersonation, with the same target, calldata, value, fee fields and access list. In all 23 cases the receipt gas, the logs and the gas of every call frame equal those of the mined transaction, and the count of new slots equals the mined state diff. The call is replayed once with the mined gas limit and once with 5,000,000. The gas used is the same.

**Amsterdam.** A second fork of the same block runs with `--hardfork amsterdam` and a gas limit of 5,000,000. The receipt has no state-gas field, so state gas is read from the step trace, as [../glamsterdam/README.md](../glamsterdam/README.md) describes. Anvil repeats a callee's state gas on the caller's call step. A call step is therefore credited only with what it reports beyond the steps inside it. That leaves 97,920 on each SSTORE that fills an empty slot and 183,600 on a call that sends ETH to an account that did not exist.

The Amsterdam receipt is split into these parts:

- **Intrinsic.** 15,000 for a call to another account plus 4 gas per zero byte and 16 per nonzero byte of calldata. It equals the gas limit minus the gas at the first step in every replay. The 64-per-byte calldata floor never binds.
- **Verifier.** For Tornado Cash and Privacy Pools this is the gas used by the verifier contract's call frame, precompiles included. It does not include the caller's cost of making the call.
- **State gas for new storage.** 97,920 per slot. The number of slots charged equals the number that went from zero to nonzero in the mined state diff.
- **State gas for a new account.** 183,600, only when the recipient did not exist in the parent block.
- **Everything else.** The receipt minus the parts above. It is net of refunds.

RAILGUN has no verifier contract. The wallet loads the verifying key from its own storage and checks the proof in its own code, so no call frame isolates the check. Its verifier figure is the sum of two step ranges found from markers in the trace: the key load, from the first to the last SLOAD of the stored key, and the proof check, from the first scalar multiplication to the pairing call inclusive. Hashing the bound parameters and filling the input array lie between the two ranges, cost 8,351 to 10,547 gas, and are counted in everything else. The boundaries are a choice made here. The precompile gas, also recorded, is a lower bound that does not depend on them.

The public inputs of each proof are counted twice: from the calldata layout and from the number of scalar multiplications in the trace. The two agree for every transaction.

## Results

All figures are gas. `python3 -B summarize.py --tables` prints one row per transaction, with the full split.

| Protocol | Kind | Transactions | Mined gas | Amsterdam receipt | Verifier | New slots | Calldata bytes | Public inputs |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| tornado | relayer, via router | 3 | 406,788 to 412,866 | 513,086 to 521,432 | 240,666 | 1 | 548 | 6 |
| tornado | relayer, via router, new recipient | 1 | 437,866 | 696,686 | 240,666 | 1 | 548 | 6 |
| tornado | direct, via router | 2 | 349,043 | 443,363 | 240,666 | 1 | 548 | 6 |
| tornado | direct, to the pool | 2 | 317,456 to 319,787 | 409,476 to 411,807 | 240,666 | 1 | 516 | 6 |
| railgun | 1 in, 2 out | 3 | 1,027,764 to 1,093,239 | 1,305,304 to 1,378,079 | 286,772 | 2 | 1,892 | 5 |
| railgun | 2 in, 2 out | 3 | 1,040,457 to 1,127,373 | 1,370,517 to 1,493,133 | 298,690 | 3 | 2,020 | 6 |
| railgun | 1 in, 3 out | 3 | 1,077,590 to 1,214,025 | 1,348,130 to 1,506,265 | 298,702 | 2 | 2,340 | 6 |
| railgun | 2 in, 3 out | 1 | 1,164,287 | 1,508,847 | 310,620 | 3 | 2,372 | 7 |
| privacy_pools | relay, ETH pool | 4 | 596,566 to 652,158 | 880,159 to 941,826 | 235,451 | 2 to 3 | 772 | 8 |
| privacy_pools | relay, ETH pool, new recipient | 1 | 652,378 | 1,054,118 | 235,451 | 2 | 772 | 8 |

Each Amsterdam replay has the same number of steps and the same opcode counts as its control. The increase is the state gas, plus a higher price for overwriting a nonzero slot (12,100 instead of 5,000 when cold), less 6,000 on the intrinsic base. The overwrites matter for pools that rewrite a path of their Merkle tree: 86,800 of the 277,540 increase in the first RAILGUN row is regular SSTORE gas.

Under Amsterdam each ETH transfer also emits a log from `0xfffffffffffffffffffffffffffffffffffffffe`. The contracts' own logs are unchanged.

## Frame-transaction estimates

Nothing here executes a frame transaction. The six figures per transaction are what `gas_case` and `aggregated_case` return, imported unchanged, for these measured inputs:

- `app_bytes` and `zeros`: the calldata length and zero bytes of the mined transaction;
- `slots`: the new slots charged in the Amsterdam replay;
- `verify`: the verifier figure for the Groth16 cases, and 16,013 for the leanPCS cases, a placeholder for one leanPCS proof check;
- `common`: everything else in the Amsterdam replay.

The drafts and the layout are those described in [../README.md](../README.md). Four things should be kept in mind.

- The leanPCS cases keep the measured calldata. They assume the new proof data takes the room of the Groth16 proof.
- Everything else is what each protocol does today. It includes work that a redesign might drop, such as the relayer registry for Tornado Cash.
- The model has no term for the 183,600 state gas of a new account. `results.json` records it beside the estimates as `state_gas_new_accounts_not_in_model`.
- `gas_case` fixes the application frame at 500,000 execution gas and asserts that `verify + common` fits. RAILGUN does not fit in any case, and Privacy Pools does not fit with Groth16. The limit does not enter the arithmetic, so those figures were computed with Python's assertions switched off and are flagged `computed_with_assertions_off`. A real transaction would declare a larger limit.

## Can the pool pay for its own transaction?

This is a reading of two drafts, [EIP-8141 at 43e55e93](https://github.com/ethereum/EIPs/blob/43e55e93efa6f3be2a1bc7a95f35ecf3306c4391/EIPS/eip-8141.md) and the [leanPCS draft at 05399590](https://github.com/leanEthereum/leanPCS/blob/053995903ac65b735b85cfc891de23bec009efa4/eip-draft_leanPCS.md), set against the measured gas. Nothing was executed.

A frame transaction reaches the public mempool only if the frames up to and including the one that approves payment declare at most `MAX_VERIFY_GAS` = 100,000 execution gas in total, proof frames included. The leanPCS draft adds `PCS_VERIFY_GAS` = 30,000, a provisional value, for each distinct statement.

| Protocol | Groth16 check | Its precompiles alone | Fits | leanPCS check plus statement allowance | Fits | Left for the pool's own checks |
|---|---:|---:|---|---:|---|---:|
| Tornado Cash | 240,666 | 218,050 | no | 16,013 + 30,000 = 46,013 | yes | 53,987 |
| RAILGUN | 286,772 to 310,620 | 211,900 to 224,200 | no | 46,013 | yes | 53,987 |
| Privacy Pools | 235,451 | 230,200 | no | 46,013 | yes | 53,987 |

The pairing check of four pairs alone costs 181,000, so no Groth16 check fits. The leanPCS figure rests on the 16,013 placeholder. If the 3,000 that the leanPCS verifier charges for reaching the PIOP contract is also counted, 50,987 is left.

Fitting the gas budget is not sufficient. The same section of EIP-8141 keeps at most one pending frame transaction per sender and requires the sender's account nonce, so a pool that is the sender gives all its users one nonce and one mempool slot until a later fork allows nonce keys. Validation may read only the sender's storage and may not write. Privacy Pools reads the association-set root from the Entrypoint, a different contract from the pool.

## Limits

- The Amsterdam rules are one client's implementation, Anvil 1.10.1. They were not compared with another client or a test network.
- The contracts ran as deployed. Nothing was recompiled or redesigned for the new prices.
- The sample is 23 transactions from three days. Gas varies with the state of each Merkle tree: three RAILGUN transfers of the same shape differ by up to 136,435 gas.
- The opcode-level trace of the mined transactions was not available. It comes from the control replay, which matched the mined transaction in gas, logs and call frames.
- The frame-transaction figures are a model, and 16,013 is a placeholder from a different experiment.

## Reproduce

Python 3.10 or newer, standard library only. The results can be rebuilt from the files in `raw/` without a network:

```sh
python3 -B summarize.py | diff -u results.json -
python3 -B summarize.py --tables
```

To repeat a measurement, unpack [Foundry v1.10.1](https://github.com/foundry-rs/foundry/releases/tag/v1.10.1) into a directory of its own and name the binaries by path. Anvil gets its own `HOME`, so an installed Foundry is not touched. The scripts use public endpoints that need no key and send them nothing but JSON-RPC requests.

```sh
FOUNDRY=/path/to/foundry-v1.10.1
export ANVIL=$FOUNDRY/anvil CAST=$FOUNDRY/cast
export ANVIL_HOME=$(mktemp -d) FOUNDRY_HOME=$ANVIL_HOME
FORCE=1 python3 -B measure.py tornado 0xe975faa6016b119a917577f5273c45a81954f25080e9805959851b2fbd848aa4
python3 -B summarize.py | diff -u results.json -
```

A repeat rewrites the file in `raw/` with the same contents, apart from the list of endpoints used. Seven transactions were measured twice on different endpoints and gave the same numbers. `FORK_URLS` sets the endpoints Anvil forks from. One transaction takes about two minutes. Run one batch at a time, because the public endpoints limit request rates.

To choose transactions again, run `find_txs.py`, then `prescreen.py`, then edit `selection.json`. `check_addresses.py` repeats the on-chain checks of the addresses. These three need `CAST` only.

The Anvil binary used here has SHA-256 `b4174d45a2726ed04e90043277581f02849758c502f447bffe60190e8b70a056`, the same binary as in [../glamsterdam/README.md](../glamsterdam/README.md).
