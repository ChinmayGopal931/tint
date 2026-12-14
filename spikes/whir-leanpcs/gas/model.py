"""Recompute the local medians and conditional frame transaction costs (Python 3.10+)."""
import json
import statistics
from pathlib import Path

HERE = Path(__file__).resolve().parent
SLOT = 64 * 1530  # EIP-8037
COMMON = 150_000  # illustrative execution after refunds, including the account approval
STATEMENT = 60_000  # provisional price per leanPCS proof frame
ADMISSION = 30_000  # allowance per distinct statement, not a fee
RATES = {"secp256k1": (65, 44, 4_000), "leanSPHINCS": (36 + 5646, 32, 22_000)}


def as_bytes(n):
    return n.to_bytes((n.bit_length() + 7) // 8, "big")


def rlp(x):
    """RLP for frame byte counts. Markers represent arbitrary payload bytes."""
    if isinstance(x, int):
        return rlp(as_bytes(x))
    if isinstance(x, list):
        data, start = b"".join(map(rlp, x)), 192
    else:
        if len(x) == 1 and x[0] < 128:
            return x
        data, start = x, 128
    if len(data) <= 55:
        return bytes([start + len(data)]) + data
    size = as_bytes(len(data))
    return bytes([start + 55 + len(size)]) + size + data


def weighted(n, zeros):
    assert 0 <= zeros <= n
    return 4 * zeros + 16 * (n - zeros)


def median(rows, field):
    return statistics.median(r[field] for r in rows)


def gas_case(auth, pcs, slots, app_bytes, zeros, verify, common=COMMON):
    # Exact sizes for this layout only. These byte strings are not signatures.
    tail, header_zeros, limit = RATES[auth]
    target = b"a" * 20
    auth_data = b"k" * (64 - header_zeros) + bytes(header_zeros) + b"s" * tail
    frames = [[3, 0, target, [limit, 0], 0, auth_data]]
    if pcs:
        # Nonzero key and digest, then 32-byte statement, address and key.
        # All proof tails pay 16/byte even for zeros.
        frames.append([3, 0, target, [5000, 0], 0, b"e" * 116 + bytes(32)])
    frames.append([1, 3, b"", [25_000, 0], 0, b""])
    frames.append([2, 0, target, [500_000, 500_000], 0,
                   bytes(zeros) + b"p" * (app_bytes - zeros)])
    sizes = [len(rlp(f)) for f in frames]
    data = sum(weighted(len(f[5]), f[5][:64 if f[0] == 3 else None].count(0))
               for f in frames)
    proof_limits = sum(f[3][0] for f in frames if f[0] == 3)
    admission = proof_limits + 25_000 + (ADMISSION if pcs else 0)
    assert admission <= 100_000
    assert 0 <= slots * SLOT <= 500_000 and common + verify <= 500_000
    dependency = STATEMENT if pcs else 0
    standard = 12_000 + 475 * len(frames) + data + proof_limits + verify + common + dependency
    floor = 12_000 + 64 * sum(sizes) + dependency
    state = slots * SLOT
    return dict(auth=auth, pcs=pcs, slots=slots, rlp_bytes=sizes, content_bytes=sum(sizes),
                validation_budget_used=admission, standard_ex_state=standard,
                floor_ex_state=floor, state=state, minimum_for_layout=floor + state,
                total=max(standard, floor) + state)


def summarize():
    rows = [json.loads(line) for line in (HERE / "receipts.jsonl").read_text().splitlines()]
    assert len(rows) == 12
    assert {(r["seed"], r["change"], r["kind"]) for r in rows} == {
        (s, c, k) for s in (1, 2, 3) for c in (0, 3) for k in ("transfer", "withdrawal")}
    calls = [[7, 6000], [6, 150]] * 3 + [[8, 45000 + 4 * 34000]]
    groth = rows[0]["verifier_call_gas"]
    medians = {}
    for r in rows:
        assert r["ok"] and r["verifier_call_gas"] == groth
        assert r["verifier_children"] == calls and r["verifier_selector"] == "0xf592f4ce"
        assert r["verifier_call_bytes"] == 4 + 256 + 3 * 32
        if r["kind"] == "transfer":
            assert r["ciphertext_bytes"] == [260, 260 if r["change"] else 0, 0, 0, 0]
    for kind in ("transfer", "withdrawal"):
        for change in (0, 3):
            group = [r for r in rows if r["change"] == change and r["kind"] == kind]
            medians[f"{kind}_after_change_{change}"] = median(group, "receipt_gas")
    pay = [r for r in rows if r["change"] and r["kind"] == "transfer"]
    size = median(pay, "tx_data_bytes")
    zeros = median(pay, "zero_bytes")
    slots = median(pay, "fresh_slots")
    assert all(r["fresh_slots"] == slots and r["tx_data_bytes"] == size for r in pay)
    residuals = {r["receipt_gas"] - 21000 - weighted(size, r["zero_bytes"]) - groth for r in pay}
    assert len(residuals) == 1
    runs = json.loads((HERE.parent / "comparison/results.json").read_text())["runs"]
    pts = {r["case"]: r for r in runs}
    reductions = {}
    for r in runs:
        assert 1 <= r["claims"] <= 256
        red = r["execution_gas_sum"]
        reductions[r["case"]] = dict(reduction=red, claims=r["claims"],
            one_frame=red + STATEMENT, frame_per_proof=red + r["proofs"] * STATEMENT)
    short = pts["change"]["execution_gas_sum"]
    assert pts["change"]["proofs"] == 1
    args = dict(app_bytes=size, zeros=zeros)
    cases = [gas_case(auth, pcs, n, verify=short if pcs else groth, **args)
             for n in (slots, 1) for auth in RATES for pcs in (False, True)]
    for a, b in zip(cases[::2], cases[1::2]):
        # Both run the same common application. The crossing is where
        # Groth16's standard branch catches up with the higher PCS floor.
        assert b["floor_ex_state"] > a["floor_ex_state"]
        assert a["standard_ex_state"] > b["standard_ex_state"]
        b["equal_cost_common_gas"] = COMMON + b["floor_ex_state"] - a["standard_ex_state"]
    return dict(measured=dict(medians=medians, verifier=groth,
                    precompiles=sum(c[1] for c in calls), other_execution_prague=residuals.pop(),
                    change_payment_bytes=size, zero_bytes=zeros, fresh_slots=slots),
                reduction_plus_dependency=reductions,
                model=dict(assumed_common_execution=COMMON, cases=cases),
                max_content_bytes_for_750k_one_slot_pcs=(750_000-12_000-STATEMENT-SLOT)//64)


if __name__ == "__main__":
    print(json.dumps(summarize(), indent=2))
