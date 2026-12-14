#!/usr/bin/env python3
"""Find recent mainnet transactions of each type and write raw/candidates.json.

Usage: CAST=/path/to/cast python3 -B find_txs.py [windows] [last-block]

Scans `windows` consecutive ranges of 10,000 blocks (default 2, a little under three days)
ending at `last-block` (default: 20 blocks behind the head) for events of the three
protocols, groups them by transaction, fetches each transaction and classifies it from its
target, selector, calldata and events. Nothing is executed here. Addresses come from
addresses.json. The file in raw/ was written by `find_txs.py 2 26630340`.
"""
import json
import sys
from pathlib import Path

import abi
import rpc

HERE = Path(__file__).resolve().parent
ADDR = json.loads((HERE / "addresses.json").read_text())
SPAN = 10_000
LOG_URLS = ["https://ethereum-rpc.publicnode.com", "https://rpc.mevblocker.io"]


def logs(address, lo, hi):
    return rpc.call("eth_getLogs", [{"address": address, "fromBlock": hex(lo), "toBlock": hex(hi)}],
                    urls=LOG_URLS)


def by_tx(entries):
    out = {}
    for e in entries:
        out.setdefault(e["transactionHash"], []).append(e)
    return out


def with_txs(grouped, label):
    """Fetch the transaction for every hash in `grouped`; yields (hash, logs, transaction)."""
    hashes = list(grouped)
    txs = rpc.many("eth_getTransactionByHash", [[h] for h in hashes], label=label)
    return [(h, grouped[h], tx) for h, tx in zip(hashes, txs)]


def main():
    windows = int(sys.argv[1]) if len(sys.argv) > 1 else 2
    sel, top = abi.selectors(), abi.topics()
    if len(sys.argv) > 2:
        latest = int(sys.argv[2])
    else:
        latest = int(rpc.call("eth_blockNumber", []), 16) - 20  # stay behind the head
    ranges = [(latest - SPAN * (i + 1) + 1, latest - SPAN * i) for i in range(windows)]
    out = {"scanned_blocks": [ranges[-1][0], ranges[0][1]], "selectors": sel, "topics": top,
           "tornado": [], "railgun": [], "privacy_pools": [], "skipped": {}}

    targets = {}

    def skip(proto, why, target=None):
        key = f"{proto}: {why}"
        out["skipped"][key] = out["skipped"].get(key, 0) + 1
        if target:
            targets.setdefault(key, set()).add(target)

    # ---- Tornado Cash: Withdrawal events on the four classic ETH pools
    pools = {v.lower(): k for k, v in ADDR["tornado"]["eth_pools"].items()}
    router = ADDR["tornado"]["router"].lower()
    for pool, denom in pools.items():
        for lo, hi in ranges:
            grouped = {h: e for h, e in by_tx(logs(pool, lo, hi)).items()
                       if any(x["topics"][0] == top["tornado_withdrawal"] for x in e)}
            for h, entries, tx in with_txs(grouped, f"tornado {denom} ETH"):
                to, s = (tx["to"] or "").lower(), tx["input"][:10]
                if to == pool and s == sel["tornado_pool_withdraw"]:
                    args = abi.decode("tornado_pool_withdraw", tx["input"])
                    relayer, fee = args[4], int(args[5])
                    path = "pool"
                elif to == router and s == sel["tornado_router_withdraw"]:
                    args = abi.decode("tornado_router_withdraw", tx["input"])
                    relayer, fee = args[5], int(args[6])
                    path = "router"
                else:
                    skip("tornado", f"withdrawal reached through another contract, selector {s}")
                    continue
                relayed = int(relayer, 16) != 0 and relayer.lower() == tx["from"].lower()
                own = int(relayer, 16) == 0
                if not (relayed or own):
                    skip("tornado", "relayer field set but sender is someone else")
                    continue
                kind = f"{'relayer' if relayed else 'direct'}_via_{path}"
                out["tornado"].append({"hash": h, "block": int(tx["blockNumber"], 16), "kind": kind,
                                       "pool": pool, "denomination_eth": denom, "from": tx["from"],
                                       "to": to, "relayer": relayer, "fee_wei": fee})

    # ---- RAILGUN: transact() sent straight to the proxy, no shield or unshield
    proxy = ADDR["railgun"]["proxy"].lower()
    for lo, hi in ranges:
        grouped = {h: e for h, e in by_tx(logs(proxy, lo, hi)).items()
                   if any(x["topics"][0] == top["railgun_nullified"] for x in e)}
        for h, entries, tx in with_txs(grouped, "railgun"):
            seen = {e["topics"][0] for e in entries}
            to, s = (tx["to"] or "").lower(), tx["input"][:10]
            if to != proxy or s != sel["railgun_transact"]:
                skip("railgun", f"reached through another address, selector {s}", to)
                continue
            if top["railgun_unshield"] in seen or top["railgun_shield"] in seen:
                skip("railgun", "transact with an unshield or shield event")
                continue
            shape = []
            for t in abi.decode("railgun_transact", tx["input"])[0]:
                # t = [proof, merkleRoot, nullifiers, commitments, boundParams, unshieldPreimage]
                bound = t[4]
                shape.append({"nullifiers": len(t[2]), "commitments": len(t[3]),
                              "tree_number": int(bound[0]), "unshield_type": int(bound[2]),
                              "adapt_contract": bound[4], "ciphertexts": len(bound[6]),
                              "annotation_bytes": [len(c[3]) // 2 - 1 for c in bound[6]],
                              "memo_bytes": [len(c[4]) // 2 - 1 for c in bound[6]]})
            if any(x["unshield_type"] != 0 for x in shape):
                skip("railgun", "unshield type set")
                continue
            if len(shape) != 1:
                skip("railgun", f"{len(shape)} proofs in one call")
                continue
            kind = f"{shape[0]['nullifiers']}x{shape[0]['commitments']}"
            out["railgun"].append({"hash": h, "block": int(tx["blockNumber"], 16), "kind": kind,
                                   "from": tx["from"], "to": to, "shape": shape})

    # ---- Privacy Pools: relay() on the entrypoint
    entry = ADDR["privacy_pools"]["entrypoint"].lower()
    eth_pool = ADDR["privacy_pools"]["eth_pool"].lower()
    for lo, hi in ranges:
        grouped = {h: e for h, e in by_tx(logs(entry, lo, hi)).items()
                   if any(x["topics"][0] == top["pp_withdrawal_relayed"] for x in e)}
        for h, entries, tx in with_txs(grouped, "privacy pools"):
            to, s = (tx["to"] or "").lower(), tx["input"][:10]
            if to != entry or s != sel["pp_relay"]:
                skip("privacy_pools", f"reached through another address, selector {s}")
                continue
            asset = "0x" + entries[0]["topics"][3][-40:]
            rc = rpc.call("eth_getTransactionReceipt", [h])
            pool = next((l["address"].lower() for l in rc["logs"]
                         if l["topics"][0] == top["pp_withdrawn"]), None)
            kind = "relay_eth_pool" if pool == eth_pool else "relay_other_pool"
            out["privacy_pools"].append({"hash": h, "block": int(tx["blockNumber"], 16), "kind": kind,
                                         "from": tx["from"], "to": to, "pool": pool, "asset": asset})
        # direct pool.withdraw calls, to see how common they are next to relay()
        for h, entries in by_tx(logs(eth_pool, lo, hi)).items():
            if any(e["topics"][0] == top["pp_withdrawn"] for e in entries):
                out.setdefault("privacy_pools_eth_pool_withdrawn_txs", []).append(h)

    out["skipped_distinct_targets"] = {k: len(v) for k, v in targets.items()}
    for k in ("tornado", "railgun", "privacy_pools"):
        out[k].sort(key=lambda r: -r["block"])
    relayed = {r["hash"] for r in out["privacy_pools"]}
    w = out.pop("privacy_pools_eth_pool_withdrawn_txs", [])
    out["privacy_pools_eth_pool_withdrawals"] = {"total": len(w),
                                                 "through_entrypoint_relay": len(relayed & set(w))}
    (HERE / "raw").mkdir(exist_ok=True)
    (HERE / "raw" / "candidates.json").write_text(json.dumps(out, indent=1) + "\n")
    for k in ("tornado", "railgun", "privacy_pools"):
        kinds = {}
        for r in out[k]:
            kinds[r["kind"]] = kinds.get(r["kind"], 0) + 1
        print(k, kinds)
    print("skipped", json.dumps(out["skipped"], indent=1))
    print("eth pool withdrawals", out["privacy_pools_eth_pool_withdrawals"])


if __name__ == "__main__":
    main()
