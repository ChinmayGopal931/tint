"""Build results.json and the README's tables from the raw records, and compute the frame-transaction estimates.

Usage: python3 -I summarize.py WORK_DIR [OUT_DIR] [--tables]
WORK_DIR is only used to start Anvil for the two protocol-defined contracts the estimates measure (frames.py).
OUT_DIR (default: this directory's parent) holds railgun/raw and privacypools/raw and receives results.json; with
--tables the markdown tables of the README are printed.
"""
import glob
import json
import os
import sys

sys.dont_write_bytecode = True   # write no __pycache__ next to these files or ../../gas
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import frames  # noqa: E402

PORTS = os.path.dirname(HERE)
PLACEHOLDER = frames.PCS_PLACEHOLDER
WALLET_VERIFY = 2_300   # assumption: a leanSPHINCS account's VERIFY frame (warm entry 100, one cold SLOAD of its key
                        # hash 2,100, HASCLAIM, TXPARAM, APPROVE and stack work)
PINS = dict(
    railgun_contract=dict(repository="https://github.com/Railgun-Privacy/contract",
                          commit="36bcf5ed7cf94bfafb6e1a303e1832c769c16780",
                          licence="none granted (package.json and every Solidity file: UNLICENSED; no licence file)"),
    railgun_circuits=dict(repository="https://github.com/Railgun-Privacy/circuits-v2",
                          commit="0aa2d13763a9fcfbb7b7ea9c02e004e71f1394bb",
                          licence="none granted (License.md: no licence for any party)", use="read only"),
    privacy_pools=dict(repository="https://github.com/0xbow-io/privacy-pools-core",
                       commit="6f82c0b7ca0e8cfdbcb693cc15af35a457ab978a",
                       licence="Apache-2.0; snarkjs verifiers GPL-3.0"),
    npm=dict(railgun=["@openzeppelin/contracts@4.9.6", "@openzeppelin/contracts-upgradeable@4.9.6",
                      "circomlibjs@0.1.7 (build time only, GPL-3.0)"],
             privacy_pools=["@openzeppelin/contracts@5.1.0", "@openzeppelin/contracts-upgradeable@5.0.2",
                            "@zk-kit/lean-imt.sol@2.0.0", "poseidon-solidity@0.0.5"]),
    leanpcs=dict(repository="https://github.com/leanEthereum/leanPCS",
                 commit="053995903ac65b735b85cfc891de23bec009efa4", use="read only"),
    eips=dict(repository="https://github.com/ethereum/EIPs", commit="43e55e93efa6f3be2a1bc7a95f35ecf3306c4391"),
    foundry="1.10.1 (anvil and forge, commit 7c15a1dd)",
    solc=dict(railgun="0.8.17, optimizer 200, evm london", privacy_pools="0.8.28, optimizer 10000, evm cancun"),
)
STEP_LABELS = {
    "original": "0. Original (Groth16 check executed, answer ignored)",
    "original-groth16-removed": "0'. Original without the Groth16 check (measurement only)",
    "1-keccak": "1. Keccak-256 tree and commitments",
    "2-leanpcs": "2. + leanPCS check (stub, see placeholder column)",
    "3-ownership": "3. + hash-based ownership check",
    "4-ml-kem": "4. + ML-KEM-768 note delivery",
    "5-recent-roots": "5. + recent roots and keyed nonces (contract side)",
}


def load(out):
    recs = []
    for proto in ("railgun", "privacypools"):
        for path in sorted(glob.glob(os.path.join(out, proto, "raw", "*.json"))):
            with open(path) as f:
                recs += json.load(f)
    return recs


def columns(r):
    p = dict(r["parts"])
    d = r["detail"]
    verifier = d.get("verifier_execution", 0)
    leanpcs = r["variant"] in ("2-leanpcs", "4-ml-kem", "5-recent-roots", "3-ownership")
    row = dict(
        intrinsic_and_calldata=p.get("intrinsic_base", 0) + p.get("calldata", 0) + p.get("calldata_floor_top_up", 0),
        of_which_ciphertext_calldata=r.get("ciphertext_calldata_gas"),
        of_which_proof_calldata=r.get("proof_calldata_gas"),
        proof_check=p.get("proof_check", 0),
        tree_insertion=p.get("tree_hashing", 0) + p.get("tree_other", 0),
        of_which_hashing=p.get("tree_hashing", 0),
        new_storage=p.get("new_storage", 0),
        logs=p.get("logs", 0),
        asset_transfers=p.get("asset_transfers", 0),
        everything_else=p.get("other", 0) + p.get("commitment_hashing", 0) + p.get("refund", 0),
        of_which_refund=p.get("refund", 0),
        total=r["gas_used"],
        new_slots=d["new_slots"], new_accounts=d["new_accounts"],
        floor_binds=d["floor_binds"], calldata_bytes=d["calldata_bytes"],
    )
    if leanpcs:
        row["stub_execution"] = verifier
        row["proof_check_with_placeholder"] = row["proof_check"] - verifier + PLACEHOLDER
        row["total_with_placeholder"] = r["gas_used"] - verifier + PLACEHOLDER
    else:
        row["total_with_placeholder"] = r["gas_used"]
    assert (row["intrinsic_and_calldata"] + row["proof_check"] + row["tree_insertion"] + row["new_storage"]
            + row["logs"] + row["asset_transfers"] + row["everything_else"]) == r["gas_used"], r["tx_hash"]
    return row


def group(recs):
    out = {}
    for r in recs:
        key = (r["protocol"], r["operation"], r["fork"], r["scenario"])
        out.setdefault(key, {})[r["variant"]] = r
    return out


def poseidon_check(recs):
    rows = []
    for r in recs:
        if r["protocol"] != "railgun" or r["variant"] != "original":
            continue
        costs = r["detail"].get("library_hash_call_costs", [])
        outputs = r["shape"][1]
        rows.append(dict(fork=r["fork"], scenario=r["scenario"], operation=r["operation"], leaves_inserted=outputs,
                         start_leaf_index=r["leaf_index_before"], poseidon_calls=len(costs), total=sum(costs),
                         first_call=costs[0] if costs else None,
                         later_calls=sorted(set(costs[1:])) if len(costs) > 1 else []))
    return rows


def groth16_line(groups):
    out = []
    for (proto, op, fork, scen), v in sorted(groups.items()):
        if "original" in v and "original-groth16-removed" in v:
            a, b = v["original"], v["original-groth16-removed"]
            out.append(dict(protocol=proto, operation=op, fork=fork, scenario=scen,
                            by_attribution=a["parts"].get("proof_check", 0),
                            by_difference=a["gas_used"] - b["gas_used"],
                            precompile_and_verifier_note="attribution: every step of Verifier.verify and Snark.* "
                            "(RAILGUN) or of the verifier contract call (Privacy Pools); difference: original minus a "
                            "build without the check"))
    return out


def frame_estimates(groups, protocol_contracts):
    out = []
    for (proto, op, fork, scen), v in sorted(groups.items()):
        if fork != "amsterdam":
            continue
        contract_side = v.get("4-ml-kem") if proto == "railgun" else v.get("2-leanpcs")
        pool_side = v.get("5-recent-roots")
        if not contract_side or not pool_side:
            continue
        d = contract_side["detail"]
        execution = (d["execution_regular"] - d.get("verifier_execution", 0) - d["refund_applied"]
                     + frames.COLD_ACCOUNT_ACCESS + WALLET_VERIFY)
        wallet = [frames.wallet_case(sig, d["calldata_bytes"], d["zero_bytes"], execution, d["execution_state"])
                  for sig in ("inline", "aggregated")]
        regular_tx = contract_side["gas_used"] - d.get("verifier_execution", 0) + PLACEHOLDER
        # The pool pays: split the measured step-5 execution into pool_verify (proof check, binding) and pool_settle.
        dp = pool_side["detail"]
        proof_part = pool_side["parts"].get("proof_check", 0) - dp.get("verifier_execution", 0)
        bound = pool_side["functions"].get("Verifier.hashBoundParams", 0)
        verify_exec = proof_part + bound + PLACEHOLDER + frames.POOL_CHECKS
        settle_exec = dp["execution_regular"] - pool_side["parts"].get("proof_check", 0) - bound - dp["refund_applied"]
        nullifiers = pool_side["shape"][0] if proto == "railgun" else 1
        tuples = 1 if proto == "railgun" else 2
        settle_len = dp["calldata_bytes"] - frames.PCS_TRANSCRIPT
        settle_data = bytes(dp["zero_bytes"]) + b"x" * (settle_len - dp["zero_bytes"])
        pool = frames.pool_case(nullifiers, tuples, b"t" * frames.PCS_TRANSCRIPT, settle_data, settle_exec,
                                verify_exec, dp["execution_state"], protocol_contracts)
        out.append(dict(protocol=proto, operation=op, scenario=scen,
                        regular_transaction_full_contract_port=regular_tx,
                        inputs=dict(wallet_execution=execution, wallet_state=d["execution_state"],
                                    wallet_app_bytes=d["calldata_bytes"], wallet_zero_bytes=d["zero_bytes"],
                                    pool_verify_execution=verify_exec, pool_settle_execution=settle_exec,
                                    pool_settle_state=dp["execution_state"], nullifiers=nullifiers,
                                    recent_root_tuples=tuples),
                        wallet_inline=wallet[0], wallet_aggregated=wallet[1], pool_pays=pool))
    return out


def main():
    work = sys.argv[1]
    args = [a for a in sys.argv[2:] if not a.startswith("--")]
    out = args[0] if args else PORTS
    recs = load(out)
    groups = group(recs)
    pc = frames.measure_protocol_contracts(work, 18990)
    pc.update(frames.probe_recent_root_write(work, 18992))
    table = {}
    for (proto, op, fork, scen), v in sorted(groups.items()):
        rows = []
        for name in ("original", "original-groth16-removed", "1-keccak", "2-leanpcs", "4-ml-kem", "5-recent-roots"):
            if name in v:
                rows.append(dict(step=name, label=STEP_LABELS[name], **columns(v[name])))
        table.setdefault(proto, {}).setdefault(op, {}).setdefault(fork, {})[scen] = rows
    checks = {f"{r['protocol']} {r['operation']} {r['fork']} {r['scenario']} {r['variant']}": r["checks"] for r in recs}
    result = dict(
        pins=PINS,
        placeholder=dict(leanpcs_check_execution=PLACEHOLDER, transcript_bytes=frames.PCS_TRANSCRIPT,
                         source="../comparison/results.json, case 'change' (a Tint spend, 2^23 rows): execution_gas_sum "
                                "16,013 and reduction calldata 273 bytes (208 of proof, 64 of statement, 1 frame index)"),
        tables=table,
        groth16_line=groth16_line(groups),
        poseidon_forum_check=poseidon_check(recs),
        protocol_contracts_measured=pc,
        frame_estimates=frame_estimates(groups, pc),
        checks=checks,
        measurements=[{k: r[k] for k in ("protocol", "variant", "fork", "scenario", "operation", "gas_used", "parts",
                                          "tx_hash")} for r in recs],
    )
    with open(os.path.join(out, "results.json"), "w") as f:
        json.dump(result, f, indent=1, sort_keys=True)
        f.write("\n")
    if "--tables" in sys.argv:
        print_tables(result)


def fmt(x):
    if x is None:
        return ""
    if isinstance(x, bool):
        return "yes" if x else "no"
    return f"{x:,}"


def print_tables(res):
    cols = [("intrinsic_and_calldata", "Intrinsic and calldata"), ("proof_check", "Proof check"),
            ("tree_insertion", "Tree insertion"), ("of_which_hashing", "of which hashing"),
            ("new_storage", "New storage"), ("logs", "Logs"), ("asset_transfers", "Token or ETH transfers"),
            ("everything_else", "Everything else"), ("total", "Receipt"),
            ("total_with_placeholder", "With the leanPCS placeholder")]
    for proto, ops in res["tables"].items():
        for op, forks in ops.items():
            for fork, scens in forks.items():
                for scen, rows in scens.items():
                    print(f"\n#### {proto} {op}, {fork}, {scen}\n")
                    print("| Step | " + " | ".join(c[1] for c in cols) + " |")
                    print("|---|" + "---:|" * len(cols))
                    for r in rows:
                        print(f"| {r['label']} | " + " | ".join(fmt(r.get(c[0])) for c in cols) + " |")


if __name__ == "__main__":
    main()
