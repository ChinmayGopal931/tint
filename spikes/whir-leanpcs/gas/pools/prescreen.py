#!/usr/bin/env python3
"""Look at the newest candidates of each kind before choosing which to replay.

Usage: CAST=/path/to/cast python3 -B prescreen.py [per-kind]

For the newest `per-kind` candidates (default 8) of each kind in raw/candidates.json this reads
the receipt and, for withdrawals, whether the recipient account existed in the parent block.
A recipient that did not exist matters under Amsterdam, where creating an account costs
183,600 state gas. Writes raw/prescreen.json. Nothing is executed.
"""
import json
import sys
from pathlib import Path

import abi
import rpc

HERE = Path(__file__).resolve().parent
KINDS = {"tornado": ["relayer_via_router", "direct_via_router", "direct_via_pool"],
         "railgun": ["1x2", "2x2", "1x3", "2x3"],
         "privacy_pools": ["relay_eth_pool"]}


def exists(address, block):
    tag = hex(block)
    nonce = int(rpc.call("eth_getTransactionCount", [address, tag], urls=rpc.ARCHIVE), 16)
    balance = int(rpc.call("eth_getBalance", [address, tag], urls=rpc.ARCHIVE), 16)
    code = rpc.call("eth_getCode", [address, tag], urls=rpc.ARCHIVE)
    return bool(nonce or balance or code != "0x")


def main():
    per = int(sys.argv[1]) if len(sys.argv) > 1 else 8
    cand = json.loads((HERE / "raw" / "candidates.json").read_text())
    out = {}
    for proto, kinds in KINDS.items():
        for kind in kinds:
            rows = [r for r in cand[proto] if r["kind"] == kind][:per]
            for r in rows:
                h = r["hash"]
                rc = rpc.call("eth_getTransactionReceipt", [h])
                tx = rpc.call("eth_getTransactionByHash", [h])
                row = {"protocol": proto, "kind": kind, "hash": h, "block": r["block"],
                       "index": int(rc["transactionIndex"], 16), "status": rc["status"],
                       "gas_used": int(rc["gasUsed"], 16), "type": tx["type"],
                       "calldata_bytes": len(tx["input"]) // 2 - 1, "logs": len(rc["logs"])}
                recipient = None
                if proto == "tornado":
                    name = "tornado_pool_withdraw" if kind.endswith("pool") else "tornado_router_withdraw"
                    args = abi.decode(name, tx["input"])
                    recipient = args[3] if kind.endswith("pool") else args[4]
                    row["denomination_eth"] = r["denomination_eth"]
                elif proto == "privacy_pools":
                    data = abi.decode("pp_relay", tx["input"])[0][1]
                    recipient = "0x" + data[2:][24:64]
                else:
                    row["shape"] = r["shape"][0]
                if recipient:
                    row["recipient"] = recipient
                    row["recipient_existed_in_parent_block"] = exists(recipient, r["block"] - 1)
                out.setdefault(proto, []).append(row)
                print(json.dumps(row), flush=True)
    (HERE / "raw" / "prescreen.json").write_text(json.dumps(out, indent=1) + "\n")


if __name__ == "__main__":
    main()
