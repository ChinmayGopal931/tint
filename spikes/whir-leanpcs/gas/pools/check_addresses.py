#!/usr/bin/env python3
"""Read a few getters on the addresses in addresses.json and write raw/address_checks.json.

Usage: CAST=/path/to/cast python3 -B check_addresses.py

This does not prove an address is the official one (addresses.json records where each came
from). It shows that the contracts at those addresses point at each other as the sources say.
"""
import json
from pathlib import Path

import abi
import rpc

HERE = Path(__file__).resolve().parent
ADDR = json.loads((HERE / "addresses.json").read_text())
# EIP-1967 implementation slot: keccak256("eip1967.proxy.implementation") - 1
IMPL_SLOT = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"


def view(address, signature, *args):
    data = abi.cast("calldata", signature, *args)
    return rpc.call("eth_call", [{"to": address, "data": data}, "latest"])


def addr(word):
    return "0x" + word[-40:]


def main():
    out = {"block": int(rpc.call("eth_blockNumber", []), 16)}
    t = ADDR["tornado"]
    out["tornado"] = {}
    for denom, pool in t["eth_pools"].items():
        out["tornado"][denom] = {
            "pool": pool, "denomination_wei": int(view(pool, "denomination()"), 16),
            "verifier": addr(view(pool, "verifier()")),
            "code_bytes": len(rpc.call("eth_getCode", [pool, "latest"])) // 2 - 1}
    out["tornado"]["router_code_bytes"] = len(rpc.call("eth_getCode", [t["router"], "latest"])) // 2 - 1
    r = ADDR["railgun"]["proxy"]
    out["railgun"] = {"proxy": r, "eip1967_implementation": addr(rpc.call("eth_getStorageAt", [r, IMPL_SLOT, "latest"])),
                      "code_bytes": len(rpc.call("eth_getCode", [r, "latest"])) // 2 - 1}
    p = ADDR["privacy_pools"]
    out["privacy_pools"] = {
        "eth_pool_ENTRYPOINT": addr(view(p["eth_pool"], "ENTRYPOINT()")),
        "eth_pool_WITHDRAWAL_VERIFIER": addr(view(p["eth_pool"], "WITHDRAWAL_VERIFIER()")),
        "eth_pool_ASSET": addr(view(p["eth_pool"], "ASSET()")),
        "eth_pool_SCOPE": view(p["eth_pool"], "SCOPE()"),
        "entrypoint_eip1967_implementation": addr(rpc.call("eth_getStorageAt", [p["entrypoint"], IMPL_SLOT, "latest"])),
    }
    out["privacy_pools"]["entrypoint_scopeToPool"] = addr(
        view(p["entrypoint"], "scopeToPool(uint256)", str(int(out["privacy_pools"]["eth_pool_SCOPE"], 16))))
    out["matches"] = {
        "privacy_pools_pool_points_at_entrypoint": out["privacy_pools"]["eth_pool_ENTRYPOINT"].lower() == p["entrypoint"].lower(),
        "privacy_pools_pool_points_at_verifier": out["privacy_pools"]["eth_pool_WITHDRAWAL_VERIFIER"].lower() == p["withdrawal_verifier"].lower(),
        "privacy_pools_entrypoint_implementation": out["privacy_pools"]["entrypoint_eip1967_implementation"].lower() == p["entrypoint_implementation"].lower(),
        "privacy_pools_entrypoint_maps_scope_to_pool": out["privacy_pools"]["entrypoint_scopeToPool"].lower() == p["eth_pool"].lower(),
        "tornado_denominations": all(out["tornado"][d]["denomination_wei"] == int(float(d) * 10**18 + 0.5)
                                     for d in t["eth_pools"]),
    }
    (HERE / "raw").mkdir(exist_ok=True)
    (HERE / "raw" / "address_checks.json").write_text(json.dumps(out, indent=1) + "\n")
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
