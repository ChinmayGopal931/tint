"""Check the per-fork receipt files and print medians and the gas split (Python 3.10+).

Run in this directory:  python3 -B summarize.py | diff -u summary.json -

Every number comes from the JSONL files. The only constants are the calldata-floor
formulas, the intrinsic bases and the EIP-8037 slot price, and each is asserted
against what the node reported. The probes in probes/ test the same constants.
"""
import json
import statistics
from pathlib import Path

HERE = Path(__file__).resolve().parent
CALLS = [[7, 6000], [6, 150]] * 3 + [[8, 45000 + 4 * 34000]]
KEYS = {(s, c, k) for s in (1, 2, 3) for c in (0, 3) for k in ("transfer", "withdrawal")}
SLOT_STATE_GAS = 64 * 1530  # EIP-8037
CASES = [(k, c) for k in ("transfer", "withdrawal") for c in (0, 3)]


def load(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


def weighted(n, zeros):
    return 4 * zeros + 16 * (n - zeros)


def base(rules):
    # EIP-2780: TX_BASE_COST + COLD_ACCOUNT_ACCESS for a zero-value call to another account.
    return 12_000 + 3_000 if rules == "amsterdam" else 21_000


def floor(rules, n, zeros):
    if rules == "amsterdam":  # EIP-7976, 64 per byte on the EIP-2780 base
        return base(rules) + 64 * n
    return 21_000 + 10 * (zeros + 4 * (n - zeros))  # EIP-7623


def check(rows):
    """The checks model.py makes on receipts.jsonl. None of them involves a Prague gas value."""
    assert len(rows) == 12
    assert {(r["seed"], r["change"], r["kind"]) for r in rows} == KEYS
    groth = rows[0]["verifier_call_gas"]
    for r in rows:
        assert r["ok"] and r["verifier_call_gas"] == groth
        assert r["verifier_children"] == CALLS and r["verifier_selector"] == "0xf592f4ce"
        assert r["verifier_call_bytes"] == 4 + 256 + 3 * 32
        if r["kind"] == "transfer":
            assert r["ciphertext_bytes"] == [260, 260 if r["change"] else 0, 0, 0, 0]
            assert r["fresh_slots"] == 4
        else:
            assert r["fresh_slots"] is None
    return groth


def state_gas(e):
    """State gas from the step trace: SSTORE steps only.

    Anvil repeats a callee's state gas on the caller's CALL step (see
    probes/anvil-1.10.1-amsterdam.txt, nested call). Check that every CALL
    entry equals the SSTORE entries below it, so nothing is counted twice or missed.
    """
    steps = e["state_gas_steps"]
    for i, (op, depth, gas) in enumerate(steps):
        if op == "SSTORE":
            assert gas == SLOT_STATE_GAS
            continue
        assert op == "CALL"
        inner = 0
        for op2, depth2, gas2 in steps[i + 1:]:
            if depth2 <= depth:
                break
            assert op2 == "SSTORE"
            inner += gas2
        assert inner == gas
    total = sum(g for op, _, g in steps if op == "SSTORE")
    assert total == e["state_gas"] == sum(s[2] for s in e["sstores_depth_regular_state"])
    return total


def fork_summary(rules, rows, extras):
    groth = check(rows)
    out = {"rules": rules, "verifier_call_gas": groth, "median_receipt_gas": {},
           "receipt_gas_by_seed": {}}
    by_key = {(e["seed"], e["change"], e["kind"]): e for e in extras or []}
    if extras is not None:
        assert set(by_key) == KEYS
        out["client"] = sorted({e["client"] for e in extras})
        out["hardfork_reported"] = sorted({e["hardfork_reported"] for e in extras})
        out["receipt_keys"] = sorted({k for e in extras for k in e["receipt_keys"]})
        out["block_gas_used_equals_receipt_gas_in_every_row"] = all(
            e["block_gas_used"] == e["receipt_gas"] for e in extras)
    splits = {}
    for kind, change in CASES:
        parts = []
        for r in sorted(rows, key=lambda r: r["seed"]):
            if r["kind"] != kind or r["change"] != change:
                continue
            n, z = r["tx_data_bytes"], r["zero_bytes"]
            e = by_key.get((r["seed"], r["change"], r["kind"]))
            if e is None:  # the recorded Prague run has no step-trace sidecar
                intrinsic, state, refund, source = base(rules) + weighted(n, z), 0, None, "computed"
            else:
                assert e["receipt_gas"] == e["trace_gas"] == e["struct_trace_gas"] == r["receipt_gas"]
                assert e["verifier_call_gas"] == r["verifier_call_gas"]
                assert e["block_tx_count"] == 1 and e["hardfork_flag"].lower() == e["hardfork_reported"].lower()
                intrinsic, state, source = e["intrinsic_gas"], state_gas(e), "step trace"
                assert intrinsic == base(rules) + weighted(n, z)
                assert (state != 0) == (rules == "amsterdam")
                if kind == "transfer":  # the storage-diff count and the step trace must agree
                    assert state == (r["fresh_slots"] * SLOT_STATE_GAS if rules == "amsterdam" else 0)
                # The refund counter is far below the 20% cap, so it is applied in full,
                # and the gas limit Anvil estimated is exactly the gas before the refund.
                refund = e["refund_counter_last"]
                assert refund < r["receipt_gas"] // 5
                assert e["tx_gas_limit"] - r["receipt_gas"] == refund
            fl = floor(rules, n, z)
            rest = r["receipt_gas"] - intrinsic - r["verifier_call_gas"] - state
            parts.append({
                "seed": r["seed"], "receipt_gas": r["receipt_gas"],
                "intrinsic_and_calldata": intrinsic, "verifier_call": r["verifier_call_gas"],
                "state_gas": state, "everything_else_net_of_refund": rest,
                "refund": refund, "regular_gas": r["receipt_gas"] - state,
                "calldata_floor": fl, "floor_binds": r["receipt_gas"] <= fl,
                "tx_data_bytes": n, "zero_bytes": z,
                "block_gas_used": None if e is None else e["block_gas_used"],
                "intrinsic_state_refund_source": source})
        name = f"{kind}_change_{change}"
        med = {k: statistics.median(p[k] for p in parts)
               for k in ("receipt_gas", "intrinsic_and_calldata", "verifier_call", "state_gas",
                         "everything_else_net_of_refund", "regular_gas", "calldata_floor")}
        med["floor_binds"] = any(p["floor_binds"] for p in parts)
        med["refund"] = None if parts[0]["refund"] is None else statistics.median(
            p["refund"] for p in parts)
        out["median_receipt_gas"][name] = med["receipt_gas"]
        out["receipt_gas_by_seed"][name] = [p["receipt_gas"] for p in parts]
        splits[name] = {"median": med, "by_seed": parts}
    out["split"] = splits
    return out


def explain(new, old):
    """Where the Amsterdam receipt differs from Prague, on the same Anvil and the same bytes.

    Step counts are identical, so every non-call opcode can be compared directly.
    Call opcodes report forwarded gas in gasCost, so their own charge is left as a residual.
    """
    a = {(e["seed"], e["change"], e["kind"]): e for e in new}
    b = {(e["seed"], e["change"], e["kind"]): e for e in old}
    out = {}
    for kind, change in CASES:
        seen = []
        for seed in (1, 2, 3):
            x, y = a[seed, change, kind], b[seed, change, kind]
            ops_x, ops_y = x["regular_gas_cost_by_op"], y["regular_gas_cost_by_op"]
            assert x["steps"] == y["steps"]
            assert {k: v[0] for k, v in ops_x.items()} == {k: v[0] for k, v in ops_y.items()}
            non_call = {k: ops_x[k][1] - ops_y[k][1] for k in ops_x
                        if not k.endswith("CALL") and ops_x[k][1] != ops_y[k][1]}
            d = {"receipt_gas": x["receipt_gas"] - y["receipt_gas"],
                 "intrinsic": x["intrinsic_gas"] - y["intrinsic_gas"],
                 "state_gas": state_gas(x) - state_gas(y),
                 "refund": -(x["refund_counter_last"] - y["refund_counter_last"]),
                 "regular_gas_of_non_call_opcodes": non_call}
            d["residual_on_call_opcodes"] = (d["receipt_gas"] - d["intrinsic"] - d["state_gas"]
                                             - d["refund"] - sum(non_call.values()))
            d["verifier_call_gas"] = x["verifier_call_gas"] - y["verifier_call_gas"]
            seen.append(d)
        assert seen[0] == seen[1] == seen[2]
        out[f"{kind}_change_{change}"] = seen[0]
    return out


def main():
    recorded = load(HERE.parent / "receipts.jsonl")
    forks = {"prague_recorded_anvil_1.3.1": ("pre", recorded, None)}
    extras = {}
    for fork in ("prague", "osaka", "amsterdam"):
        path = HERE / f"receipts-{fork}.jsonl"
        if path.exists():
            extras[fork] = load(HERE / f"extras-{fork}.jsonl")
            forks[f"{fork}_anvil_1.10.1"] = (
                "amsterdam" if fork == "amsterdam" else "pre", load(path), extras[fork])
    out = {name: fork_summary(*args) for name, args in forks.items()}
    for name, (_, rows, _) in forks.items():
        out[name]["rows_identical_to_recorded_prague"] = rows == recorded
    if {"prague", "amsterdam"} <= set(extras):
        out["amsterdam_minus_prague_anvil_1.10.1"] = explain(extras["amsterdam"], extras["prague"])
    if {"prague", "osaka"} <= set(extras):
        out["osaka_minus_prague_anvil_1.10.1"] = explain(extras["osaka"], extras["prague"])
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
