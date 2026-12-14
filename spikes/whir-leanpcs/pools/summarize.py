#!/usr/bin/env python3
"""Turn the raw logs in this directory into results.json.

Reads rows.csv (pool_rows), logs/runs-*.txt (measure.sh), logs/reject.log (pool_proofs reject), logs/tests.log
(cargo test) and logs/mutation.log (mutation_check.sh). Uses only the standard library. A run is "clean" when the
system's swap-out counter did not move while it ran; medians are taken over clean runs only, and the medians over
all runs are given separately under a name that says so.
"""
import csv
import glob
import json
import os
import re
import statistics
import sys

here = os.path.dirname(os.path.abspath(__file__))
LIMIT = 22  # the largest table the prototype's parameters cover: 2^22 rows
DEPLOYED = {
    "tornado:20": "Tornado Cash withdrawal, depth 20",
    "railgun:1:2:16": "RAILGUN transfer, 1 input x 2 outputs, depth 16",
    "railgun:1:3:16": "RAILGUN transfer, 1 input x 3 outputs, depth 16",
    "railgun:2:2:16": "RAILGUN transfer, 2 inputs x 2 outputs, depth 16",
    "railgun:2:3:16": "RAILGUN transfer, 2 inputs x 3 outputs, depth 16",
    "privacy-pools:32:32": "Privacy Pools withdrawal, state depth 32 and association-set depth 32",
}


def fields(line):
    return dict(part.split("=", 1) for part in line.split()[1:] if "=" in part)


def read_rows():
    table = {}
    with open(os.path.join(here, "rows.csv")) as f:
        for r in csv.DictReader(f):
            if r["circuit"] == "tornado":
                key = f"tornado:{r['depth']}"
            elif r["circuit"] == "railgun":
                key = f"railgun:{r['inputs']}:{r['outputs']}:{r['depth']}"
            elif r["circuit"] == "privacy-pools":
                key = f"privacy-pools:{r['depth']}:{r['asp_depth']}"
            else:
                key = f"{r['circuit']}:{r['depth']}:{r['asp_depth']}"
            table[key] = {k: int(r[k]) for k in ("hashes", "permutations", "rows", "log_rows")}
    return table


def read_runs():
    runs = []
    for path in sorted(glob.glob(os.path.join(here, "logs", "runs-*.txt"))):
        page, current = None, None
        for line in open(path):
            line = line.strip()
            if line.startswith("HOST "):
                page = int(fields(line)["page_bytes"])
            elif line.startswith("START "):
                current = {"log": os.path.relpath(path, here), "start": fields(line)}
            elif line.startswith("RESULT ") and current is not None:
                current["result"] = fields(line)
            elif line.startswith("TIME ") and current is not None:
                current["time"] = fields(line)
            elif line.startswith("FAILED ") and current is not None:
                current["failed"] = fields(line)
            elif line.startswith("END ") and current is not None:
                current["end"] = fields(line)
                current["page"] = page
                runs.append(current)
                current = None
    return runs


def host_lines():
    out = []
    for path in sorted(glob.glob(os.path.join(here, "logs", "runs-*.txt"))):
        for line in open(path):
            if line.startswith("HOST "):
                out.append({"log": os.path.relpath(path, here), **fields(line)})
    return out


def shape_run(run):
    start, end = run["start"], run["end"]
    swap_in0, swap_out0 = map(int, start["swap_pages"].split(","))
    swap_in1, swap_out1 = map(int, end["swap_pages"].split(","))
    out = {
        "log": run["log"],
        "fixture": int(start["fixture"]),
        "started_utc": start["date"],
        "swap_in_bytes": (swap_in1 - swap_in0) * run["page"],
        "swap_out_bytes": (swap_out1 - swap_out0) * run["page"],
        "clean": swap_out1 == swap_out0,
    }
    if "result" not in run:
        out["failed"] = True
        out["clean"] = False
        return out
    r = run["result"]
    seconds = lambda name: int(r[name]) / 1e9
    out.update(
        {
            "witness_s": seconds("witness_ns"),
            "reduction_s": seconds("reduction_ns"),
            "openings_s": seconds("opening_ns"),
            "prove_s": seconds("witness_ns") + seconds("reduction_ns") + seconds("opening_ns"),
            "circuit_build_s": seconds("build_ns"),
            "index_setup_s": seconds("setup_ns"),
            "rust_verify_reduction_s": seconds("verify_reduction_ns"),
            "rust_verify_openings_s": seconds("verify_openings_ns"),
            "peak_rss_bytes": int(r["peak_rss"]),
            "opening_bytes": {
                "witness_table": int(r["witness_bytes"]),
                "wiring_table": int(r["wiring_bytes"]),
                "quotient_table": int(r["copy_bytes"]),
            },
            "proof_data_bytes": int(r["witness_bytes"]) + int(r["wiring_bytes"]) + int(r["copy_bytes"]),
            "calldata_bytes": int(r["calldata"]),
            "claims_frame_bytes": int(r["frame_bytes"]),
            "claims": int(r["claims"]),
            "execution_gas": int(r["execution"]),
            "draft_model_gas": int(r["draft_model_gas"]),
            "public_signal_bytes": int(r["digest_bytes"]),
            "rows": int(r["rows"]),
            "log_rows": int(r["log"]),
            "hashes": int(r["hashes"]),
            "permutations": int(r["permutations"]),
        }
    )
    if "time" in run and run["time"].get("peak_footprint"):
        out["os_max_rss_bytes"] = int(run["time"]["max_rss"])
        out["os_peak_footprint_bytes"] = int(run["time"]["peak_footprint"])
    return out


MEDIAN_KEYS = [
    "witness_s",
    "reduction_s",
    "openings_s",
    "prove_s",
    "peak_rss_bytes",
    "os_peak_footprint_bytes",
    "rust_verify_reduction_s",
    "rust_verify_openings_s",
    "proof_data_bytes",
]


def medians(runs):
    if not runs:
        return None
    out = {"runs": len(runs)}
    for key in MEDIAN_KEYS:
        values = [r[key] for r in runs if key in r]
        if values:
            out[key] = statistics.median(values)
    return out


def constant(runs, key):
    values = sorted({r[key] for r in runs})
    assert len(values) == 1, (key, values)
    return values[0]


def describe(case):
    if case in DEPLOYED:
        return DEPLOYED[case]
    name, *shape = case.split(":")
    if name == "tornado":
        return f"Tornado Cash withdrawal, depth {shape[0]} (not the deployed depth)"
    if name == "railgun":
        return f"RAILGUN transfer, {shape[0]} x {shape[1]}, depth {shape[2]} (not the deployed depth)"
    return f"Privacy Pools withdrawal, state depth {shape[0]} and association-set depth {shape[1]} (not the deployed maximum)"


def summarize_case(case, rows, runs):
    count = rows[case]
    good = [r for r in runs if not r.get("failed")]
    clean = [r for r in good if r["clean"]]
    out = {
        "what": describe(case),
        "keccak_calls": count["hashes"],
        "keccak_permutations": count["permutations"],
        "rows": count["rows"],
        "table_rows": 1 << count["log_rows"],
        "log_table_rows": count["log_rows"],
        "fits_2^22": count["log_rows"] <= LIMIT,
        "outside_prototype_parameters": count["log_rows"] > LIMIT,
        "runs_total": len(runs),
        "runs_failed": len(runs) - len(good),
        "runs_without_swap_out": len(clean),
        "three_clean_runs": len(clean) >= 3,
        "median_over_clean_runs": medians(clean),
        "median_over_all_runs_including_swapped": medians(good),
        "runs": runs,
    }
    if good:
        for r in good:
            assert (r["rows"], r["log_rows"], r["hashes"], r["permutations"]) == (
                count["rows"],
                count["log_rows"],
                count["hashes"],
                count["permutations"],
            ), case
        out["contract_check"] = {
            "calldata_bytes": constant(good, "calldata_bytes"),
            "claims": constant(good, "claims"),
            "claims_frame_bytes": constant(good, "claims_frame_bytes"),
            "execution_gas": constant(good, "execution_gas"),
            "draft_model_gas": constant(good, "draft_model_gas"),
            "public_signal_bytes_not_sent_in_this_test": constant(good, "public_signal_bytes"),
        }
    return out


def limits(rows):
    cap = 1 << LIMIT
    out = {}
    tornado = {int(k.split(":")[1]): v["rows"] for k, v in rows.items() if k.startswith("tornado:")}
    deepest = max(d for d, n in tornado.items() if n <= cap)
    out["tornado"] = {"deepest_at_2^22": deepest, "rows_there": tornado[deepest], "rows_one_deeper": tornado[deepest + 1]}
    out["railgun"] = {}
    for shape in ("1:2", "2:2", "1:3", "2:3"):
        table = {int(k.split(":")[3]): v["rows"] for k, v in rows.items() if k.startswith(f"railgun:{shape}:")}
        deepest = max(d for d, n in table.items() if n <= cap)
        deepest23 = max(d for d, n in table.items() if n <= 2 * cap)
        out["railgun"][shape.replace(":", "x")] = {
            "deepest_at_2^22": deepest,
            "rows_there": table[deepest],
            "rows_one_deeper": table[deepest + 1],
            "rows_at_16": table[16],
            "deepest_at_2^23_up_to_32": deepest23,
        }
    pools = {tuple(map(int, k.split(":")[1:])): v["rows"] for k, v in rows.items() if k.startswith("privacy-pools:")}
    assert len(pools) == 32 * 32
    fitting = sorted(pair for pair, n in pools.items() if n <= cap)
    largest_sum = max(s + a for s, a in fitting)
    assert set(fitting) == {(s, a) for s in range(1, 33) for a in range(1, 33) if s + a <= largest_sum}
    out["privacy_pools"] = {
        "rule": f"fits 2^22 rows exactly when state depth + association-set depth <= {largest_sum}",
        "largest_depth_sum_at_2^22": largest_sum,
        "pairs_that_fit": len(fitting),
        "deepest_association_set_for_each_state_depth": {str(s): largest_sum - s for s in range(1, largest_sum)},
        "rows_at_largest_sum_min_max": [
            min(n for (s, a), n in pools.items() if s + a == largest_sum),
            max(n for (s, a), n in pools.items() if s + a == largest_sum),
        ],
        "rows_at_32_32": pools[(32, 32)],
        "fits_2^23_at_32_32": pools[(32, 32)] <= 2 * cap,
        "rows_at_32_32_with_the_unused_hash": rows["privacy-pools-with-unused-hash:32:32"]["rows"],
    }
    return out


def read_rejects():
    path = os.path.join(here, "logs", "reject.log")
    if not os.path.exists(path):
        return None
    return [fields(line) for line in open(path) if line.startswith("REJECT ")]


def read_tests():
    path = os.path.join(here, "logs", "tests.log")
    if not os.path.exists(path):
        return None
    lines = open(path).read().splitlines()
    passed = sorted(m.group(1) for line in lines if (m := re.match(r"test (pools::\S+) \.\.\. ok", line)))
    failed = sorted(m.group(1) for line in lines if (m := re.match(r"test (pools::\S+) \.\.\. FAILED", line)))
    return {"passed": passed, "failed": failed}


def read_mutations():
    path = os.path.join(here, "logs", "mutation.log")
    if not os.path.exists(path):
        return None
    out = []
    for line in open(path):
        if m := re.match(r"(NOTICED|NOT NOTICED): (.*?)(?:\. Failing tests: (.*))?$", line.strip()):
            out.append({"check_removed": m.group(2), "noticed": m.group(1) == "NOTICED", "failing_tests": (m.group(3) or "").split(", ")})
    return out


def markdown(result):
    """The README's tables, from the same data as results.json."""
    gib = lambda b: f"{b / 2**30:.2f}"
    cases = result["cases"]
    print("| Circuit | Keccak calls | Permutations | Rows | Table | Fits 2^22 rows |")
    print("|---|---:|---:|---:|---:|---|")
    for c in cases.values():
        fits = "yes" if c["fits_2^22"] else "no, outside the prototype's parameters"
        print(f"| {c['what']} | {c['keccak_calls']} | {c['keccak_permutations']} | {c['rows']:,} | 2^{c['log_table_rows']} | {fits} |")
    print()
    print("| Circuit | Runs without swap-out | Witness | Reduction | Proof data | Total | Peak memory footprint | Peak resident memory |")
    print("|---|---:|---:|---:|---:|---:|---:|---:|")
    for c in cases.values():
        for label, m in (("", c["median_over_clean_runs"]), (" (all runs, swapped ones included)", c["median_over_all_runs_including_swapped"])):
            if m is None or (label and c["three_clean_runs"]):
                continue
            count = f"{c['runs_without_swap_out']} of {c['runs_total']}" if not label else f"{m['runs']} of {c['runs_total']} used"
            footprint = gib(m["os_peak_footprint_bytes"]) + " GiB" if "os_peak_footprint_bytes" in m else "not recorded"
            print(
                f"| {c['what']}{label} | {count} | {m['witness_s']:.3f} s | {m['reduction_s']:.2f} s | {m['openings_s']:.2f} s | "
                f"{m['prove_s']:.2f} s | {footprint} | {gib(m['peak_rss_bytes'])} GiB |"
            )
    print()
    print("| Circuit | Proof data: witness table | wiring table | quotient table | total | Calldata | Claims | Execution gas | Rust: reduction | Rust: proof data |")
    print("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    for c in cases.values():
        good = [r for r in c["runs"] if not r.get("failed")]
        if not good:
            continue
        med = lambda f: statistics.median(f(r) for r in good)
        k = c["contract_check"]
        print(
            f"| {c['what']} | {med(lambda r: r['opening_bytes']['witness_table']):,.0f} B | "
            f"{med(lambda r: r['opening_bytes']['wiring_table']):,.0f} B | {med(lambda r: r['opening_bytes']['quotient_table']):,.0f} B | "
            f"{med(lambda r: r['proof_data_bytes']):,.0f} B | {k['calldata_bytes']} B | {k['claims']} | {k['execution_gas']:,} | "
            f"{med(lambda r: r['rust_verify_reduction_s']) * 1e6:.0f} µs | {med(lambda r: r['rust_verify_openings_s']) * 1e3:.1f} ms |"
        )
    print()
    for name, c in cases.items():
        for r in c["runs"]:
            if r.get("failed"):
                print(f"- {name} fixture {r['fixture']}: FAILED ({r['log']})")
                continue
            print(
                f"- {name} fixture {r['fixture']}: swap-out {r['swap_out_bytes'] / 1e6:,.0f} MB, swap-in {r['swap_in_bytes'] / 1e6:,.0f} MB, "
                f"witness {r['witness_s']:.3f} s, reduction {r['reduction_s']:.2f} s, proof data {r['openings_s']:.2f} s, "
                f"footprint {gib(r.get('os_peak_footprint_bytes', 0))} GiB, resident {gib(r['peak_rss_bytes'])} GiB ({r['log']})"
            )


def main():
    rows = read_rows()
    by_case = {}
    for run in read_runs():
        by_case.setdefault(run["start"]["case"], []).append(shape_run(run))
    cases = {}
    for case in list(DEPLOYED) + sorted(c for c in by_case if c not in DEPLOYED):
        if case in by_case or case in DEPLOYED:
            cases[case] = summarize_case(case, rows, by_case.get(case, []))
    result = {
        "sources": {
            "leanPCS": "leanEthereum/leanPCS 053995903ac65b735b85cfc891de23bec009efa4, with ../leanpcs.patch and ../overlay as ../comparison/build.sh applies them, then pools.patch and overlay",
            "tornado": "tornadocash/tornado-core 1ef6a263ac6a0e476d063fcb269a9df65a1bd56a",
            "railgun_circuits": "Railgun-Privacy/circuits-v2 0aa2d13763a9fcfbb7b7ea9c02e004e71f1394bb",
            "railgun_contract": "Railgun-Privacy/contract 36bcf5ed7cf94bfafb6e1a303e1832c769c16780",
            "privacy_pools": "0xbow-io/privacy-pools-core 6f82c0b7ca0e8cfdbcb693cc15af35a457ab978a",
        },
        "host": {
            "noted_by_hand": "Apple M1 Pro, 10 cores (8 performance), 16 GB, macOS 26.7.2, Rust 1.99.1, release mode, RUSTFLAGS=-C target-cpu=native",
            "from_the_logs": host_lines(),
        },
        "notes": [
            "Rows include the 504 rows that pack the public words and the 16 random rows.",
            "A table of 2^23 rows is outside the prototype's security parameters; such results measure speed and size only.",
            "A run is clean when the system-wide swap-out counter did not move while it ran. Medians over clean runs only.",
            "The prototype's proofs are not zero knowledge. Nothing here shows security or post-quantum security.",
        ],
        "cases": cases,
        "depth_limits_from_row_counts": limits(rows),
        "end_to_end_rejections": read_rejects(),
        "unit_tests": read_tests(),
        "checks_removed_one_at_a_time": read_mutations(),
    }
    if "--markdown" in sys.argv:
        markdown(result)
        return
    json.dump(result, sys.stdout, indent=2)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
