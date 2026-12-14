"""Frame transaction costs when the wallet's leanSPHINCS signature is aggregated offchain (Python 3.10+).

Same layout and prices as model.py's gas_case, with one change: an EIP-8288 dependency frame replaces the inline
signature proof frame. That frame has mode 5, an absent target, a 96-byte triple and an execution limit of
LEANSPHINCS_VERIFICATION_GAS, billed in full. EIP-8288 also adds dependency_proof_gas, LEANSTARK_VERIFICATION_GAS
per triple, to the intrinsic gas and to the data floor. EIP texts at 43e55e93, leanPCS draft at 05399590.

These are estimates from draft texts. Nothing executes these transactions. EIP-8288 gives the dependency a 32-byte
leanSPHINCS key and EIP-8141 a 36-byte one; this follows the 96-byte triple as EIP-8288 writes it.
"""
import json

from model import COMMON, SLOT, STATEMENT, gas_case, rlp, weighted

SIGNATURE_LIMIT = 3_000   # LEANSPHINCS_VERIFICATION_GAS
SIGNATURE_PROOF = 30_000  # dependency_proof_gas for one triple


def aggregated_case(pcs, slots, app_bytes, zeros, verify, common=COMMON):
    target = b"a" * 20
    # scheme (31 zero bytes, 0x10), zero data_hash (stands for the signature hash), 32-byte key
    triple = bytes(31) + b"\x10" + bytes(32) + b"k" * 32
    frames = [[5, 0, b"", [SIGNATURE_LIMIT, 0], 0, triple]]
    if pcs:
        frames.append([3, 0, target, [5000, 0], 0, b"e" * 116 + bytes(32)])
    frames.append([1, 3, b"", [25_000, 0], 0, b""])
    frames.append([2, 0, target, [500_000, 500_000], 0, bytes(zeros) + b"p" * (app_bytes - zeros)])
    sizes = [len(rlp(f)) for f in frames]
    data = sum(weighted(len(f[5]), f[5][:64 if f[0] == 3 else None].count(0)) for f in frames)
    limits = sum(f[3][0] for f in frames if f[0] in (3, 5))
    dependency = SIGNATURE_PROOF + (STATEMENT if pcs else 0)
    assert limits + 25_000 + (30_000 if pcs else 0) <= 100_000
    standard = 12_000 + 475 * len(frames) + data + limits + verify + common + dependency
    floor = 12_000 + 64 * sum(sizes) + dependency
    state = slots * SLOT
    return dict(auth="leanSPHINCS aggregated", pcs=pcs, slots=slots, rlp_bytes=sizes, content_bytes=sum(sizes),
                standard_ex_state=standard, floor_ex_state=floor, state=state,
                total=max(standard, floor) + state)


def summarize(app_bytes=2564, zeros=1534, groth=201_218, reduction=16_013):
    args = dict(app_bytes=app_bytes, zeros=zeros)
    inline = [gas_case(auth, pcs, 4, verify=reduction if pcs else groth, **args)
              for auth in ("secp256k1", "leanSPHINCS") for pcs in (False, True)]
    aggregated = [aggregated_case(pcs, n, verify=reduction if pcs else groth, **args)
                  for n in (4, 1) for pcs in (False, True)]
    table = [dict(signature=f"{c['auth']}, inline", proof="leanPCS" if c["pcs"] else "Groth16", total=c["total"])
             for c in inline]
    table += [dict(signature="leanSPHINCS, aggregated", proof="leanPCS" if c["pcs"] else "Groth16",
                   total=c["total"]) for c in aggregated[:2]]
    # Two ML-KEM-768 ciphertexts in place of two 32-byte X25519 keys: 2 x (1,088 - 32) more nonzero bytes.
    larger = aggregated_case(True, 4, verify=reduction, app_bytes=app_bytes + 2 * 1056, zeros=zeros)
    return dict(four_slot_totals=table, aggregated_cases=aggregated,
                margin_over_floor_leanpcs=aggregated[1]["standard_ex_state"] - aggregated[1]["floor_ex_state"],
                with_two_ml_kem_ciphertexts=dict(standard_ex_state=larger["standard_ex_state"],
                                                 floor_ex_state=larger["floor_ex_state"], total=larger["total"]),
                max_calldata_bytes_under_cap=2**24 // 64)


if __name__ == "__main__":
    print(json.dumps(summarize(), indent=2))
