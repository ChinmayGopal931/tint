"""Signatures, selectors and event topics for the three protocols, and a wrapper around `cast`.

The signatures are written out from the projects' Solidity sources (see README.md for the files).
Selectors and topics are computed with `cast`, never typed in by hand.
"""
import json
import os
import subprocess

CAST = os.environ.get("CAST", "cast")
_ENV = {"PATH": "/usr/bin:/bin", "HOME": os.environ.get("FOUNDRY_HOME", "/tmp"), "NO_COLOR": "1"}

# RAILGUN, contracts/logic/Globals.sol
G1 = "(uint256,uint256)"
G2 = "(uint256[2],uint256[2])"
PROOF = f"({G1},{G2},{G1})"
CIPHERTEXT = "(bytes32[4],bytes32,bytes32,bytes,bytes)"
BOUND = f"(uint16,uint72,uint8,uint64,address,bytes32,{CIPHERTEXT}[])"
TOKEN = "(uint8,address,uint256)"
PREIMAGE = f"(bytes32,{TOKEN},uint120)"
RAILGUN_TX = f"({PROOF},bytes32,bytes32[],bytes32[],{BOUND},{PREIMAGE})"

FUNCTIONS = {
    "tornado_pool_withdraw": "withdraw(bytes,bytes32,bytes32,address,address,uint256,uint256)",
    "tornado_router_withdraw": "withdraw(address,bytes,bytes32,bytes32,address,address,uint256,uint256)",
    "tornado_verify": "verifyProof(bytes,uint256[6])",
    "railgun_transact": f"transact({RAILGUN_TX}[])",
    "pp_relay": "relay((address,bytes),(uint256[2],uint256[2][2],uint256[2],uint256[8]),uint256)",
    "pp_pool_withdraw": "withdraw((address,bytes),(uint256[2],uint256[2][2],uint256[2],uint256[8]))",
    "pp_verify": "verifyProof(uint256[2],uint256[2][2],uint256[2],uint256[8])",
}
EVENTS = {
    "tornado_withdrawal": "Withdrawal(address,bytes32,address,uint256)",
    "tornado_deposit": "Deposit(bytes32,uint32,uint256)",
    "railgun_nullified": "Nullified(uint16,bytes32[])",
    "railgun_transact": f"Transact(uint256,uint256,bytes32[],{CIPHERTEXT}[])",
    "railgun_unshield": f"Unshield(address,{TOKEN},uint256,uint256)",
    "railgun_shield": f"Shield(uint256,uint256,{PREIMAGE}[],(bytes32[3],bytes32)[],uint256[])",
    "pp_withdrawn": "Withdrawn(address,uint256,uint256,uint256)",
    "pp_withdrawal_relayed": "WithdrawalRelayed(address,address,address,uint256,uint256)",
}


def cast(*args):
    out = subprocess.run([CAST, *args], capture_output=True, text=True, env=_ENV)
    if out.returncode:
        raise RuntimeError(f"cast {args[0]}: {out.stderr.strip()[:400]}")
    return out.stdout.strip()


def selectors():
    return {k: cast("sig", v) for k, v in FUNCTIONS.items()}


def topics():
    return {k: cast("sig-event", v) for k, v in EVENTS.items()}


def decode(name, data):
    """Decode calldata for one of FUNCTIONS; returns the list of arguments cast prints."""
    out = json.loads(cast("decode-calldata", "--json", FUNCTIONS[name], data))
    assert out["success"] and not out["errors"], out
    return out["data"]
