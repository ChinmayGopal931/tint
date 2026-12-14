"""Level-0 query counts of leanPCS's WHIR when every level-0 lane is padded (VEIL-style hiding commitment).

Replicates leanVM c445e3d5's eta search (crates/vendor/leanvm-c445e3d5/pcs/src/whir_config.rs, as leanPCS's own
params/whir_params.py replicates it) with one change: a padded lane is a Reed-Solomon codeword of dimension
2^c + npad instead of 2^c on the same 2^(c+1)-point domain, so the reduced rate is (2^c + npad - 1) / 2^(c+1).
The October hiding design (leanVM riscv-exploration, doc/leanvm/body/b-polynomial-commitment-scheme.tex,
"The hiding commitment") sets npad = nq0 + 2 and re-derives nq0 at that rate: a fixed point.

These are the code's own (uncertified) counts. leanPCS's level-0 parameters are certified by leanerVM's certTable
only for the unpadded code at n = 15..28; nothing here is certified.

    python3 padded_queries.py
"""
import math
import struct

LOGQ = 192.0
RS_DEG = (1 << 31) + (1 << 15) + (1 << 7) + (1 << 3) + (1 << 1) + 1


def reduced_rate(r, c, pad=0):
    return (2.0**c + pad - 1) / 2.0 ** (c + r)


def mparam(r, c, eta, pad):
    return max(math.ceil(math.sqrt(reduced_rate(r, c, pad)) / eta), 3)


def log_a(r, eta, c, pad):
    rho = reduced_rate(r, c, pad)
    s = math.sqrt(rho)
    g = 1 - s - eta
    h = mparam(r, c, eta, pad) + 0.5
    num = 2 * h**5 + 3 * h * g * rho
    den = 3 * rho**1.5
    n = 2.0 ** (c + r)
    return math.log2(num / den * n + h / s)


def per_q(r, c, eta, pad):
    rho = reduced_rate(r, c, pad)
    g = 1 - math.sqrt(rho) - eta
    return math.log2(1 / (1 - g))


def log_l(r, c, eta, pad):
    rho = reduced_rate(r, c, pad)
    return math.log2(1 / (2 * eta * math.sqrt(rho)))


def ood_bits(r, c, eta, mu, s, pad):
    l, lm = log_l(r, c, eta, pad), math.log2(mu)
    return LOGQ - l - lm if s == 0 else s * (LOGQ - lm) - (2 * l - 1)


def alg_bits(r, c, eta, prev, s, pad):
    d = max(RS_DEG, prev + s, 2)
    return LOGQ - math.log2(d) - log_l(r, c, eta, pad)


def next_up(x):
    return struct.unpack("d", struct.pack("q", struct.unpack("q", struct.pack("d", x))[0] + 1))[0]


def eta_for_m(r, c, m, pad):
    eta = math.sqrt(reduced_rate(r, c, pad)) / m
    while mparam(r, c, eta, pad) > m:
        eta = next_up(eta)
    return eta


def optimize_level0(c, pad=0, r=1, ilv=6, target=128, grind=17):
    """whir_config.rs `optimize_johnson_level` at level 0 (no OOD sample, prev_queries 0)."""
    qt, mu, bl, best = target - grind, c + ilv, 2 ** (c + r), None
    for m in range(3, 4097):
        eta = eta_for_m(r, c, m, pad)
        if eta >= 1 - math.sqrt(reduced_rate(r, c, pad)):
            continue
        pg = LOGQ - log_a(r, eta, c, pad)
        if pg + 1e-12 < target:
            break
        pq = per_q(r, c, eta, pad)
        q = math.ceil(qt / pq)
        if q > bl:
            continue
        s = 0
        if ood_bits(r, c, eta, mu, s, pad) + 1e-12 < target or alg_bits(r, c, eta, 0, s, pad) + 1e-12 < target:
            continue
        cand = dict(m=m, eta=eta, queries=q, logL=log_l(r, c, eta, pad), pg=pg, perq=pq)
        if best is None or q < best["queries"]:
            best = cand
    return best


def fixed_point(c):
    """npad = nq0 + 2 with nq0 derived at the padded rate."""
    q = optimize_level0(c)["queries"]
    seen = []
    while True:
        pad = q + 2
        best = optimize_level0(c, pad)
        if best is None:
            return pad, None, seen
        nq = best["queries"]
        seen.append((pad, nq))
        if nq == q:
            return pad, nq, seen
        q = nq


# leanPCS's tabulated level-0 counts at rate 1/2 (verifier/src/whir.rs WHIR_QUERIES, the spike's n = 29 entry
# included), to check the replica first.
TABLE = {15: 222, 16: 223, 17: 223, 18: 223, 19: 223, 20: 223, 21: 223, 22: 224, 23: 224, 24: 224, 25: 224,
         26: 224, 27: 225, 28: 225, 29: 225}

if __name__ == "__main__":
    print("n  lane_log  plain_q0(table)  plain_q0(replica)  padded: npad  q0  rate_0            per_query_bits  log2_list")
    for n in range(15, 30):
        c = n - 6
        plain = optimize_level0(c)
        assert plain["queries"] == TABLE[n], (n, plain["queries"], TABLE[n])
        pad, q, seen = fixed_point(c)
        if q is None:
            print(f"{n:2d} {c:8d}  {TABLE[n]:15d}  {plain['queries']:17d}  {pad:12d}  no eta candidate meets 128 bits")
            continue
        best = optimize_level0(c, pad)
        rho = (2**c + pad) / 2 ** (c + 1)
        print(f"{n:2d} {c:8d}  {TABLE[n]:15d}  {plain['queries']:17d}  {pad:12d}  {q:3d}  {rho:.12f}  "
              f"{best['perq']:.6f}/{plain['perq']:.6f}  {best['logL']:.3f}/{plain['logL']:.3f}  iterations={seen}")
