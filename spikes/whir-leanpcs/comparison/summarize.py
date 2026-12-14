"""Recompute the comparison from the benchmark's stdout, using only Python 3."""
import csv
import json
import sys
from pathlib import Path

DEFAULT = Path(__file__).with_name("runs.txt")
CASES = ("membership", "withdrawal", "change", "two_mmr")


def require(condition, msg):
    if not condition:
        raise ValueError(msg)


def parse(line):
    tag, *tokens = line.split()
    pairs = (token.split("=", 1) for token in tokens)
    return tag, {k: int(v) if v.isdigit() else v for k, v in pairs}


def check_row_counts(sizes):
    cap = 2**22
    rows = {k: v["rows"] for k, v in sizes.items()}
    delta = rows["change"] - rows["full"]
    for label, entry in sizes.items():
        inputs, outputs, withdrawals, _ = entry["shape"].split(",")
        require(withdrawals == "0", label)
        expect = 52 * int(inputs) + 32 * int(outputs) + 32 + 1
        require(entry["digest_bytes"] == expect, label)
    for names in [("full30", "full31", "full"),
                  ("change28", "change29", "change30", "change31", "change")]:
        for a, b in zip(names, names[1:]):
            require(rows[b] - rows[a] == 114140, (a, b))
        require(rows[names[0]] <= cap < rows[names[1]], names)
    for suffix in ("30", "31", ""):
        require(rows["change" + suffix] - rows["full" + suffix] == delta, suffix)
    require(rows["two_mmr"] > 2**23 and rows["two_merkle"] > 2**23, "unsplit size")
    return {"extra_rows_for_change": delta, "rows_per_merkle_level": 114140,
            "digest_permutations": [sizes[c]["digest_bytes"] // 136 + 1
                                    for c in ("full", "change")]}


def depth_sweep(path, sizes):
    with path.open() as stream:
        cells = [tuple(int(row[k]) for k in ("inputs", "outputs", "depth", "permutations", "rows"))
                 for row in csv.DictReader(stream)]
    table = {(i, o, d): rows for i, o, d, _, rows in cells}
    require(len(cells) == len(table) == 96, "expected three circuits at 32 depths")
    for entry in sizes.values():
        inputs, outputs, _, depth = entry["shape"].split(",")
        if depth != "mmr":
            key = (int(inputs), int(outputs), int(depth))
            require(table[key] == entry["rows"], key)
    for i, o, d, permutations, count in cells:
        digest = 52 * i + 32 * o + 33
        require(permutations == i * (4 + d) + o + digest // 136 + 1, "Keccak count")
        if d > 1:
            require(count - table[i, o, d - 1] == i * 114140, "path cost")
    return {f"{i}x{o}": {str(log): max(d for d in range(1, 33) if table[i, o, d] <= 2**log)
                         for log in (22, 23)}
            for i, o in ((1, 1), (1, 2), (2, 2))}


def totals(run, end, host, sizes):
    name, proofs = run["case"], run["proofs"]
    require((name, run["seed"]) == (end["case"], end["seed"]), "mismatched run")
    split = name in ("two_merkle", "two_mmr")
    expected = ([("input", 0), ("input", 1), ("balance", 0)] if split else
                [(name if name in ("membership", "withdrawal") else "full", 0)])
    require([(p["part"], p["index"]) for p in proofs] == expected, name)
    if name in sizes and not split:
        require(sizes[name]["rows"] == proofs[0]["rows"], "builder and proof disagree")
    for p in proofs:
        require(p["log"] == (p["rows"] - 1).bit_length(), "padded table")
        require([p[k] for k in ("calldata", "frame_bytes", "claims")] == [273, 97, 3],
                "unexpected verifier interface")
        require(p["old_model_gas"] == 64 * (273 + 97) + 5000 + 3 * 1000, "old floor")
        for k in ("witness_ns", "reduction_ns", "opening_ns", "verify_ns",
                  "witness_bytes", "wiring_bytes", "copy_bytes", "execution"):
            require(p[k] > 0, k)
    start_pages, end_pages = (list(map(int, r["swap_pages"].split(","))) for r in (run, end))
    if min(start_pages + end_pages) >= 0:
        swap = [(b - a) * host["page_bytes"] for a, b in zip(start_pages, end_pages)]
    else:
        swap = None
    def total(*metrics):
        return sum(p[k] for p in proofs for k in metrics)
    return {
        "case": name, "seed": run["seed"], "proofs": len(proofs),
        "rows_by_proof": [p["rows"] for p in proofs],
        "log_rows_by_proof": [p["log"] for p in proofs],
        "padded_rows_sum": sum(2 ** p["log"] for p in proofs),
        "prover_s": total("witness_ns", "reduction_ns", "opening_ns") / 1e9,
        "system_swap_in_out_bytes": swap,
        "opening_payload_bytes": total("witness_bytes", "wiring_bytes", "copy_bytes"),
        "reduction_calldata_bytes": total("calldata"),
        "claims": total("claims"), "execution_gas_sum": total("execution"),
    }


def summarize(path):
    host, sizes, runs, current = {}, {}, [], None
    for line in path.read_text().splitlines():
        tag, data = parse(line)
        if tag == "HOST":
            require(not host and not runs, "multiple headers")
            host = data
        elif tag == "SIZE":
            require(data["case"] not in sizes and not runs, "duplicate or late size")
            sizes[data.pop("case")] = data
        elif tag == "START":
            require(current is None, "unfinished previous run")
            current = dict(data, proofs=[])
        elif tag == "RESULT":
            require(current is not None, "orphan result")
            current["proofs"].append(data)
        elif tag == "END":
            require(current is not None, "orphan end")
            runs.append(totals(current, data, host, sizes))
            current = None
        else:
            raise ValueError(line)
    require(current is None and host and runs, "truncated log")
    pairs = {(r["case"], r["seed"]) for r in runs}
    require(len(pairs) == len(runs), "duplicate fixture")
    for seed in {s for _, s in pairs}:
        require(all((case, seed) in pairs for case in CASES), "missing benchmark")
    return {"leanpcs": "053995903ac65b735b85cfc891de23bec009efa4",
            "host": host, "checks": check_row_counts(sizes),
            "largest_fitting_depth_tested": depth_sweep(path.with_name("rows.csv"), sizes),
            "unsplit": sizes, "runs": runs}


if __name__ == "__main__":
    print(json.dumps(summarize(Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT), indent=2))
