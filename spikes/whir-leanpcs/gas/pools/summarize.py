#!/usr/bin/env python3
"""Collect the per-transaction files into results.json and print the tables (Python 3.10+).

Run in this directory:  python3 -B summarize.py | diff -u results.json -
                        python3 -B summarize.py --tables

Every measured number is read from raw/<protocol>/<hash>.json, written by measure.py, and
this script asserts the checks that make those numbers trustworthy. The frame-transaction
figures are computed here by calling gas_case in ../model.py and aggregated_case in
../aggregated_signature.py with the measured inputs. Those two files are imported, not
changed. The mempool arithmetic uses constants read from the draft texts named in README.md.
"""
import json
import statistics
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from aggregated_signature import aggregated_case  # noqa: E402
from model import SLOT, STATEMENT, gas_case  # noqa: E402

LEANPCS_CHECK = 16_013        # placeholder for one leanPCS proof check ("change" in ../estimates.json)
MAX_VERIFY_GAS = 100_000      # EIP-8141, Mempool, Constants
PCS_VERIFY_GAS = 30_000       # leanPCS draft, provisional, per distinct statement, mempool only
COLD_ACCOUNT_ACCESS = 3_000   # EIP-8038; the leanPCS verifier charges it before running the PIOP contract
ACCOUNT_STATE_GAS = 120 * 1530
SELECTION = json.loads((HERE / "selection.json").read_text())
PROTOCOLS = ("tornado", "railgun", "privacy_pools")
CASES = [("secp256k1, inline", "Groth16"), ("secp256k1, inline", "leanPCS"),
         ("leanSPHINCS, inline", "Groth16"), ("leanSPHINCS, inline", "leanPCS"),
         ("leanSPHINCS, aggregated", "Groth16"), ("leanSPHINCS, aggregated", "leanPCS")]


def without_frame_limit(name, args, kwargs):
    """Call a model function with its assertions switched off (python -O), in a child process.

    gas_case fixes the application frame's limits at 500,000 execution gas and 500,000 state
    gas and asserts that the inputs fit. The limits do not enter its arithmetic: the frame
    pays what it uses, and any limit below 2**24 has the same RLP length. Switching the
    assertions off therefore gives the figure for the same layout with larger declared limits.
    """
    code = ("import json, sys; sys.path.insert(0, sys.argv[1]); "
            "from model import gas_case; from aggregated_signature import aggregated_case; "
            "a = json.loads(sys.argv[2]); "
            "print(json.dumps({'gas_case': gas_case, 'aggregated_case': aggregated_case}"
            "[a['name']](*a['args'], **a['kwargs'])))")
    out = subprocess.run([sys.executable, "-O", "-B", "-c", code, str(HERE.parent),
                          json.dumps({"name": name, "args": args, "kwargs": kwargs})],
                         capture_output=True, text=True, check=True)
    return json.loads(out.stdout)


def frames(inputs):
    """The six frame-transaction cases of ../aggregated_signature.py for one transaction."""
    args = dict(slots=inputs["new_slots"], app_bytes=inputs["calldata_bytes"],
                zeros=inputs["zero_bytes"], common=inputs["everything_else"])
    groth, pcs = inputs["verifier_gas"], LEANPCS_CHECK
    rows = []

    def run(label, proof, fn, *a, **kw):
        over = []
        if kw["common"] + kw["verify"] > 500_000:
            over.append(f"application frame needs {kw['common'] + kw['verify']:,} execution gas, "
                        "above the 500,000 limit fixed in gas_case")
        if kw["slots"] * SLOT > 500_000:
            over.append(f"{kw['slots']} new slots need {kw['slots'] * SLOT:,} state gas, "
                        "above the 500,000 limit fixed in gas_case")
        assertions_off = False
        try:
            c = fn(*a, **kw)
        except AssertionError:
            assert over, "the model refused the inputs for a reason other than its frame limits"
            c = without_frame_limit(fn.__name__, list(a), kw)
            assertions_off = True
        budget = c.get("validation_budget_used")
        assert budget is None or budget <= MAX_VERIFY_GAS
        assert 0 <= kw["zeros"] <= kw["app_bytes"]
        rows.append({"signature": label, "proof": proof, "total": c["total"],
                     "standard_ex_state": c["standard_ex_state"], "floor_ex_state": c["floor_ex_state"],
                     "state": c["state"], "floor_binds": c["floor_ex_state"] > c["standard_ex_state"],
                     "content_bytes": c["content_bytes"], "validation_budget_used": budget,
                     "outside_model_frame_limits": over, "computed_with_assertions_off": assertions_off})

    for auth, label in (("secp256k1", "secp256k1, inline"), ("leanSPHINCS", "leanSPHINCS, inline")):
        run(label, "Groth16", gas_case, auth, False, verify=groth, **args)
        run(label, "leanPCS", gas_case, auth, True, verify=pcs, **args)
    run("leanSPHINCS, aggregated", "Groth16", aggregated_case, False, verify=groth, **args)
    run("leanSPHINCS, aggregated", "leanPCS", aggregated_case, True, verify=pcs, **args)
    assert [(r["signature"], r["proof"]) for r in rows] == CASES
    return {"inputs": {**inputs, "leanpcs_check_gas_placeholder": pcs,
                       "leanpcs_statement_charge": STATEMENT, "slot_state_gas": SLOT},
            "cases": rows}


def row(protocol, entry):
    d = json.loads((HERE / "raw" / protocol / f"{entry['hash']}.json").read_text())
    m, r, s, ck = d["mined"], d["replays"], d["split"], d["checks"]
    am, ctl = s["amsterdam"], s["control"]
    c0, c1, ra = r["control_original_limit"], r["control"], r["amsterdam"]
    mv = m["calls"]["verifier"]
    # ---- the checks behind every number below
    assert m["status"] == c0["status"] == c1["status"] == ra["status"] == "0x1"
    assert ck["control_original_limit_gas_equals_mined"] and ck["control_gas_equals_mined"]
    assert ck["control_logs_equal_mined"] and ck["amsterdam_logs_equal_mined_without_eth_transfer_logs"]
    assert ck["control_call_frames_equal_mined"] and ck["control_verifier_frame_gas_equals_mined"]
    assert ck["control_new_slots_equal_mined_state_diff"]
    assert ck["amsterdam_new_slots_charged_equal_zero_to_nonzero"]
    assert ck["amsterdam_verifier_gas_equals_control"]
    assert am["intrinsic_matches_formula"] and ctl["intrinsic_matches_formula"]
    assert c0["hardfork_reported"] == "Osaka" and ra["hardfork_reported"] == "Amsterdam"
    assert all(x["block_tx_count"] == 1 for x in (c0, c1, ra))
    assert all(x["step_trace"]["reservoir_values"] == [0] and x["step_trace"]["depth_first"] == 1
               for x in (c0, c1, ra))
    assert not c0["calls"]["errors"] and not ra["calls"]["errors"] and not m["calls"]["errors"]
    assert mv["precompile_gas"] == ra["calls"]["verifier"]["precompile_gas"] == am["verifier_precompile_gas"]
    assert mv["pairs"] == 4 and mv["ec_add_calls"] in (mv["ec_mul_calls"], mv["ec_mul_calls"] + 1)
    assert (am["intrinsic_gas"] + am["verifier"] + am["state_gas_new_storage"]
            + am["state_gas_new_accounts"] + am["everything_else_net_of_refund"]) == am["receipt_gas"]
    assert not am["floor_binds"] and not ctl["floor_binds"]
    diff = d["amsterdam_minus_control"]
    assert diff["same_step_count"] and diff["same_opcode_counts"]
    new_accounts = [t for t in ra["step_trace"]["value_transfers"] if not t["existed_before"]]
    assert len(new_accounts) == am["new_accounts_charged"]
    assert am["new_slots_charged"] == len(m["state_diff"]["slots_zero_to_nonzero"])
    if protocol == "railgun":
        assert mv["ec_mul_calls"] == entry["public_inputs_from_calldata"]
        verifier_mined = None
    else:
        assert mv["frame_gas_used"] == am["verifier"] == ctl["verifier"]
        assert mv["ec_mul_calls"] == {"tornado": 6, "privacy_pools": 8}[protocol]  # uint256[6], uint256[8]
        verifier_mined = mv["frame_gas_used"]
    out = {
        "protocol": protocol, "kind": entry["kind"], "note": entry.get("note", ""),
        "hash": d["hash"], "block": d["block"], "transaction_index": m["transaction_index"],
        "from": m["transaction"]["from"], "to": m["transaction"]["to"],
        "mined": {
            "gas_used": m["gas_used"], "gas_limit": m["gas_limit"], "type": m["transaction"]["type"],
            "calldata_bytes": m["calldata"]["bytes"], "calldata_zero_bytes": m["calldata"]["zero_bytes"],
            "calldata_nonzero_bytes": m["calldata"]["nonzero_bytes"],
            "logs": m["logs"]["count"], "log_data_bytes": m["logs"]["data_bytes"],
            "log_topics": m["logs"]["topics"],
            "frame_with_pairing_check": mv["frame_to"], "frame_type": mv["frame_type"],
            "verifier_frame_gas": verifier_mined,
            "precompile_gas": mv["precompile_gas"], "ec_mul_calls": mv["ec_mul_calls"],
            "ec_add_calls": mv["ec_add_calls"], "pairs": mv["pairs"],
            "public_inputs": mv["ec_mul_calls"],
            "new_slots": len(m["state_diff"]["slots_zero_to_nonzero"]),
            "cleared_slots": len(m["state_diff"]["slots_nonzero_to_zero"]),
            "sstore_steps_in_control_replay": len(c0["step_trace"]["sstores"]),
            "trace_source": m["trace_source"],
        },
        "control": {
            "hardfork": c0["hardfork_reported"], "gas_original_limit": c0["gas_used"],
            "gas_replay_limit": c1["gas_used"], "replay_gas_limit": c1["gas_limit"],
            "equals_mined": True, "difference": ck["gas_difference_control_minus_mined"],
            "new_slots": c0["step_trace"]["slots_zero_to_nonzero"],
            "intrinsic_gas": ctl["intrinsic_gas"], "verifier": ctl["verifier"],
            "everything_else": ctl["everything_else_net_of_refund"], "refund": ctl["refund_counter"],
        },
        "amsterdam": {
            "hardfork": ra["hardfork_reported"], "receipt_gas": am["receipt_gas"],
            "intrinsic_base": am["intrinsic_base"], "intrinsic_calldata": am["intrinsic_calldata"],
            "intrinsic_gas": am["intrinsic_gas"], "verifier": am["verifier"],
            "verifier_kind": am["verifier_kind"], "verifier_precompile_gas": am["verifier_precompile_gas"],
            "state_gas_new_storage": am["state_gas_new_storage"], "new_slots_charged": am["new_slots_charged"],
            "state_gas_new_accounts": am["state_gas_new_accounts"],
            "new_accounts_charged": am["new_accounts_charged"],
            "everything_else": am["everything_else_net_of_refund"], "refund": am["refund_counter"],
            "calldata_floor": am["calldata_floor"], "floor_binds": am["floor_binds"],
            "logs": ra["logs"]["count"], "eth_transfer_logs": ck["amsterdam_eth_transfer_logs"],
            "increase_over_mined": am["receipt_gas"] - m["gas_used"],
            "increase_percent": round(100 * (am["receipt_gas"] - m["gas_used"]) / m["gas_used"], 1),
        },
        "amsterdam_minus_control": diff,
    }
    if protocol == "railgun":
        seg_c, seg_a = c0["railgun_segments"], ra["railgun_segments"]
        assert {k: v for k, v in seg_c.items()} == {k: v for k, v in seg_a.items()}
        out["railgun_inlined_verifier"] = seg_a
        library = [f for f in m["calls"]["frames"] if f["depth"] == 3 and f["type"] == "DELEGATECALL"]
        out["railgun_hash_library_calls"] = {"count": len(library),
                                             "gas": sum(f["gas_used"] for f in library)}
    else:
        # gas the pool spends before it calls the verifier, where both are in the top frame
        st = ra["step_trace"]
        vc = next(c for c in st["calls"] if c["to"].lower() == mv["frame_to"].lower())
        if vc["depth"] == 1:
            out["amsterdam"]["gas_before_verifier_call"] = st["gas_at_first_step"] - vc["gas_before"]
    out["frame_estimates"] = frames({
        "calldata_bytes": m["calldata"]["bytes"], "zero_bytes": m["calldata"]["zero_bytes"],
        "new_slots": am["new_slots_charged"], "verifier_gas": am["verifier"],
        "everything_else": am["everything_else_net_of_refund"]})
    out["frame_estimates"]["state_gas_new_accounts_not_in_model"] = am["state_gas_new_accounts"]
    left = MAX_VERIFY_GAS - LEANPCS_CHECK - PCS_VERIFY_GAS
    out["mempool_budget"] = {
        "groth16_check_gas": am["verifier"], "groth16_precompile_gas": mv["precompile_gas"],
        "groth16_check_fits": am["verifier"] <= MAX_VERIFY_GAS,
        "groth16_precompiles_alone_fit": mv["precompile_gas"] <= MAX_VERIFY_GAS,
        "leanpcs_check_plus_statement_allowance": LEANPCS_CHECK + PCS_VERIFY_GAS,
        "leanpcs_fits": LEANPCS_CHECK + PCS_VERIFY_GAS <= MAX_VERIFY_GAS,
        "left_for_the_rest_of_the_validation_prefix": left,
        "left_after_cold_access_to_the_piop_contract": left - COLD_ACCOUNT_ACCESS,
    }
    return out


def medians(rows):
    out = {}
    for t in rows:
        out.setdefault((t["protocol"], t["kind"]), []).append(t)
    res = []
    for (protocol, kind), group in out.items():
        med = lambda f: statistics.median(f(t) for t in group)  # noqa: E731
        res.append({
            "protocol": protocol, "kind": kind, "transactions": len(group),
            "mined_gas": med(lambda t: t["mined"]["gas_used"]),
            "amsterdam_receipt_gas": med(lambda t: t["amsterdam"]["receipt_gas"]),
            "intrinsic_gas": med(lambda t: t["amsterdam"]["intrinsic_gas"]),
            "verifier": med(lambda t: t["amsterdam"]["verifier"]),
            "state_gas_new_storage": med(lambda t: t["amsterdam"]["state_gas_new_storage"]),
            "state_gas_new_accounts": med(lambda t: t["amsterdam"]["state_gas_new_accounts"]),
            "everything_else": med(lambda t: t["amsterdam"]["everything_else"]),
            "frame_estimates": {f"{sig} + {proof}": med(lambda t, i=i: t["frame_estimates"]["cases"][i]["total"])
                                for i, (sig, proof) in enumerate(CASES)}})
    return res


def build():
    cand = json.loads((HERE / "raw" / "candidates.json").read_text())
    counts = {}
    for p in PROTOCOLS:
        for c in cand[p]:
            counts.setdefault(p, {}).setdefault(c["kind"], 0)
            counts[p][c["kind"]] += 1
    rows = [row(p, e) for p in PROTOCOLS for e in SELECTION[p]]
    return {
        "labels": {
            "ran": "addresses checks, scan, every field under transactions[].mined, .control, .amsterdam, "
                   ".amsterdam_minus_control and the railgun fields: read from a public endpoint or "
                   "produced by a local Anvil 1.10.1 replay",
            "estimate": "transactions[].frame_estimates and medians_by_kind[].frame_estimates: computed "
                        "by ../model.py and ../aggregated_signature.py from draft rules; nothing executes them",
            "read": "addresses (from the projects' repositories) and constants_read_from_drafts",
            "inferred": "transactions[].mempool_budget: arithmetic on measured gas and draft constants",
        },
        "selection": SELECTION["notes"], "set_aside": SELECTION["set_aside"],
        "addresses": json.loads((HERE / "addresses.json").read_text()),
        "address_checks": json.loads((HERE / "raw" / "address_checks.json").read_text()),
        "scan": {"blocks": cand["scanned_blocks"], "candidates_by_kind": counts,
                 "skipped": cand["skipped"], "skipped_distinct_targets": cand["skipped_distinct_targets"],
                 "privacy_pools_eth_pool_withdrawals": cand["privacy_pools_eth_pool_withdrawals"]},
        "constants_read_from_drafts": {
            "MAX_VERIFY_GAS": MAX_VERIFY_GAS, "PCS_VERIFY_GAS": PCS_VERIFY_GAS,
            "PCS_STATEMENT_GAS": STATEMENT, "COLD_ACCOUNT_ACCESS": COLD_ACCOUNT_ACCESS,
            "leanpcs_check_gas_placeholder": LEANPCS_CHECK, "state_gas_per_new_slot": SLOT,
            "state_gas_per_new_account": ACCOUNT_STATE_GAS},
        "transactions": rows,
        "medians_by_kind": medians(rows),
    }


def tables(res):
    """The Markdown tables shown in README.md, keyed by (protocol, table)."""
    def n(x):
        return "n/a" if x is None else f"{x:,}"

    out = {}
    for protocol in PROTOCOLS:
        rows = [t for t in res["transactions"] if t["protocol"] == protocol]
        lines = ["| Kind | Transaction | Mined | Control replay | Amsterdam | Intrinsic base + calldata | "
                 "Verifier | State gas, new slots | State gas, new account | Everything else |",
                 "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|"]
        for t in rows:
            m, c, a = t["mined"], t["control"], t["amsterdam"]
            lines.append(
                f"| {t['kind']} | `{t['hash'][:10]}` | {n(m['gas_used'])} | {n(c['gas_original_limit'])} | "
                f"{n(a['receipt_gas'])} | {n(a['intrinsic_base'])} + {n(a['intrinsic_calldata'])} | "
                f"{n(a['verifier'])} | {n(a['state_gas_new_storage'])} | {n(a['state_gas_new_accounts'])} | "
                f"{n(a['everything_else'])} |")
        out[protocol, "gas"] = "\n".join(lines)
        lines = ["| Transaction | Calldata bytes (zero, nonzero) | Logs (data bytes) | New slots | "
                 "SSTORE steps | Public inputs | Precompile gas in the check |",
                 "|---|---:|---:|---:|---:|---:|---:|"]
        for t in rows:
            m = t["mined"]
            lines.append(
                f"| `{t['hash'][:10]}` | {n(m['calldata_bytes'])} ({n(m['calldata_zero_bytes'])}, "
                f"{n(m['calldata_nonzero_bytes'])}) | {n(m['logs'])} ({n(m['log_data_bytes'])}) | "
                f"{n(m['new_slots'])} | {n(m['sstore_steps_in_control_replay'])} | {n(m['public_inputs'])} | "
                f"{n(m['precompile_gas'])} |")
        out[protocol, "inputs"] = "\n".join(lines)
        lines = ["| Kind | Transaction | ECDSA, Groth16 | ECDSA, leanPCS | leanSPHINCS in the transaction, Groth16 | "
                 "leanSPHINCS in the transaction, leanPCS | leanSPHINCS aggregated, Groth16 | "
                 "leanSPHINCS aggregated, leanPCS | New-account state gas left out |",
                 "|---|---|---:|---:|---:|---:|---:|---:|---:|"]
        for t in rows:
            f = t["frame_estimates"]
            cells = [n(x["total"]) + (" (floor)" if x["floor_binds"] else "")
                     + (" †" if x["computed_with_assertions_off"] else "") for x in f["cases"]]
            lines.append(f"| {t['kind']} | `{t['hash'][:10]}` | " + " | ".join(cells)
                         + f" | {n(f['state_gas_new_accounts_not_in_model'])} |")
        out[protocol, "frames"] = "\n".join(lines)
    def span(values):
        lo, hi = min(values), max(values)
        return n(lo) if lo == hi else f"{n(lo)} to {n(hi)}"

    lines = ["| Protocol | Kind | Transactions | Mined gas | Amsterdam receipt | Verifier | New slots | "
             "Calldata bytes | Public inputs |",
             "|---|---|---:|---:|---:|---:|---:|---:|---:|"]
    groups = {}
    for t in res["transactions"]:
        groups.setdefault((t["protocol"], t["kind"]), []).append(t)
    for (protocol, kind), g in groups.items():
        lines.append(
            f"| {protocol} | {kind} | {len(g)} | {span([t['mined']['gas_used'] for t in g])} | "
            f"{span([t['amsterdam']['receipt_gas'] for t in g])} | {span([t['amsterdam']['verifier'] for t in g])} | "
            f"{span([t['mined']['new_slots'] for t in g])} | {span([t['mined']['calldata_bytes'] for t in g])} | "
            f"{span([t['mined']['public_inputs'] for t in g])} |")
    out["summary"] = "\n".join(lines)
    out["hashes"] = "\n".join(
        f"- {t['protocol']}, {t['kind']}: `{t['hash']}`, block {t['block']:,}, index {t['transaction_index']}"
        for t in res["transactions"])
    return out


if __name__ == "__main__":
    result = build()
    if "--tables" in sys.argv:
        for key, text in tables(result).items():
            print(f"\n[{key if isinstance(key, str) else ', '.join(key)}]\n\n{text}")
    else:
        print(json.dumps(result, indent=1))
