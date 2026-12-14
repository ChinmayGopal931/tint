"""Summarize measure_modes.sh logs: every trial, then the median per mode, keeping exact sizes apart from timings.

    python3 summarize_modes.py <log> [<log> ...]

A trial "swapped" if the system's swap-out counter moved during its process (pages of 16 KiB). Swap-ins are
reported too; both counters are system-wide, as in ../../comparison/measure.sh.
"""
import re
import statistics
import sys

PAGE = 16384


def parse(paths):
    trials = []
    for path in paths:
        current = None
        for line in open(path):
            m = re.match(r"START case=(\S+) seed=(\S+) (\S+)=(\S+) swap_pages=(\d+),(\d+)", line)
            if m:
                current = dict(case=m[1], seed=m[2], var=m[3], mode=m[4], sin0=int(m[5]), sout0=int(m[6]), log=path)
                continue
            if line.startswith("RESULT") and current is not None:
                fields = dict(kv.split("=", 1) for kv in line.split()[1:])
                current["result"] = {k: (int(v) if v.isdigit() else v) for k, v in fields.items()}
                continue
            m = re.match(r"END case=(\S+) seed=(\S+) (\S+)=(\S+) swap_pages=(\d+),(\d+)", line)
            if m and current is not None:
                current["sin"] = int(m[5]) - current["sin0"]
                current["sout"] = int(m[6]) - current["sout0"]
                if "result" in current:
                    trials.append(current)
                current = None
    return trials


def main():
    trials = parse(sys.argv[1:])
    print("trial  mode  seed  witness_s  reduction_s  opening_s  prove_s  peak_rss_GiB  W_B  wiring_B  T_B  swapin_MiB  swapout_MiB  log")
    for t in trials:
        r = t["result"]
        prove = (r["witness_ns"] + r["reduction_ns"] + r["opening_ns"]) / 1e9
        print(f"{t['var']}={t['mode']:<5} seed={t['seed']:<3} {r['witness_ns']/1e9:9.3f} {r['reduction_ns']/1e9:12.3f} "
              f"{r['opening_ns']/1e9:10.3f} {prove:8.3f} {r['peak_rss']/2**30:13.2f} {r['witness_bytes']:8d} "
              f"{r['wiring_bytes']:8d} {r['copy_bytes']:8d} {t['sin']*PAGE/2**20:10.1f} {t['sout']*PAGE/2**20:11.1f}  {t['log']}")
    print()
    modes = sorted({(t["var"], t["mode"]) for t in trials})
    for var, mode in modes:
        group = [t for t in trials if (t["var"], t["mode"]) == (var, mode)]
        clean = [t for t in group if t["sout"] == 0]
        for label, sel in (("all", group), ("no swap-out", clean)):
            if not sel:
                continue
            med = lambda key: statistics.median(t["result"][key] for t in sel)
            prove = statistics.median(
                (t["result"]["witness_ns"] + t["result"]["reduction_ns"] + t["result"]["opening_ns"]) for t in sel)
            print(f"MEDIAN {var}={mode} trials={len(sel)} ({label}): reduction {med('reduction_ns')/1e9:.3f} s, "
                  f"opening {med('opening_ns')/1e9:.3f} s, prove {prove/1e9:.3f} s, peak RSS {med('peak_rss')/2**30:.2f} GiB, "
                  f"opening bytes W {med('witness_bytes'):.0f} wiring {med('wiring_bytes'):.0f} T {med('copy_bytes'):.0f}")


if __name__ == "__main__":
    main()
