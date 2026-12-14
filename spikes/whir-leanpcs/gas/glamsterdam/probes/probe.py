#!/usr/bin/env python3
"""Probe which gas rules a local Anvil really applies.

Usage: python3 -I probe.py /path/to/anvil <hardfork> <out.json>

Spawns a throwaway Anvil with `--hardfork <hardfork>`, sends a fixed list of
small transactions from Anvil's unlocked dev accounts using raw JSON-RPC, and
compares every receipt with two predictions computed from constants:

  pre   : Prague/Osaka rules (flat 21,000 base, EIP-7623 floor 10/40,
          SSTORE set 20,000 + cold 2,100, cold account 2,600, refund 4,800)
  glam  : Amsterdam rules as written in the EIP texts fetched on 2026-12-14
          (EIP-2780, EIP-7976, EIP-8037, EIP-8038)

ANVIL_HOME must name a scratch directory; Anvil is started with HOME set to it
so that it keeps its temporary files out of the real ~/.foundry.

Nothing here touches a network other than 127.0.0.1. Standard library only.
"""
import json
import os
import subprocess
import sys
import time
import urllib.request

# ---- constants read from the EIP texts (ethereum/EIPs master, 2026-12-14) ----
TX_BASE_COST = 12_000            # EIP-2780
TX_VALUE_COST = 6_000            # EIP-2780
COLD_ACCOUNT_ACCESS = 3_000      # EIP-8038 (was 2,600)
COLD_STORAGE_ACCESS = 2_100      # EIP-8038 (unchanged)
WARM_ACCESS = 100                # EIP-8038 (unchanged)
STORAGE_WRITE = 10_000           # EIP-8038
CREATE_ACCESS = 12_000           # EIP-8038
STORAGE_CLEAR_REFUND = 11_616    # EIP-8038
CPSB = 1_530                     # EIP-8037
STATE_BYTES_PER_STORAGE_SET = 64   # EIP-8037
STATE_BYTES_PER_NEW_ACCOUNT = 120  # EIP-8037
FLOOR_PER_BYTE_GLAM = 64         # EIP-7976 (16 per token x 4 tokens per byte)
FLOOR_PER_TOKEN_PRE = 10         # EIP-7623
SLOT_STATE = STATE_BYTES_PER_STORAGE_SET * CPSB      # 97,920
ACCOUNT_STATE = STATE_BYTES_PER_NEW_ACCOUNT * CPSB   # 183,600

STORE_RUNTIME = "6020356000355500"   # SSTORE(calldata[0:32], calldata[32:64]); STOP
BAL_RUNTIME = "600035315000"         # BALANCE(calldata[0:32]); POP; STOP
EXT_RUNTIME = "6000353b5000"         # EXTCODESIZE(calldata[0:32]); POP; STOP
# STATICCALL(gas, calldata[0:32], 0, 0, 0, 0); POP; STOP
CALL_RUNTIME = "60006000600060006000355afa5000"
# CALLDATACOPY(0, 32, 64); CALL(gas, calldata[0:32], 0, 0, 64, 0, 0); POP; STOP
FWD_RUNTIME = "604060206000376000600060406000600060003 55af15000".replace(" ", "")


def initcode(runtime_hex):
    n = len(runtime_hex) // 2
    return f"{0x5f + n:02x}{runtime_hex}600052" f"60{n:02x}60{32 - n:02x}f3"


INIT_EXEC = 3 + 3 + 3 + 3 + 3 + 3  # PUSHn, PUSH1, MSTORE (+3 memory), PUSH1, PUSH1, RETURN


def word(n):
    return f"{n:064x}"


def counts(data_hex):
    b = bytes.fromhex(data_hex)
    z = b.count(0)
    return z, len(b) - z


def predict(kind, data_hex, value, to, sender, exec_gas=0, runtime_len=0,
            new_account=False, pre_sstore=0, glam_sstore_exec=0, glam_state=0,
            pre_refund=0, glam_refund=0, pre_cold=0, glam_cold=0):
    """Return (pre_rules_gas, glam_rules_gas, glam_state_gas, glam_block_gas)."""
    z, nz = counts(data_hex)
    tokens = z + 4 * nz
    nbytes = z + nz
    words = (nbytes + 31) // 32
    create = to is None
    # --- Prague / Osaka ---
    pre = 21_000 + 4 * tokens + exec_gas + pre_sstore + pre_cold
    if create:
        pre += 32_000 + 2 * words + 200 * runtime_len
    pre -= min(pre // 5, pre_refund)
    pre = max(pre, 21_000 + FLOOR_PER_TOKEN_PRE * tokens)
    # --- Amsterdam ---
    base = TX_BASE_COST
    if create:
        base += CREATE_ACCESS
    elif to != sender:
        base += COLD_ACCOUNT_ACCESS
        if value:
            base += TX_VALUE_COST
    state = glam_state
    regular = base + 4 * tokens + exec_gas + glam_sstore_exec + glam_cold
    if create:
        regular += 2 * words + 6 * ((runtime_len + 31) // 32)
        state += ACCOUNT_STATE + CPSB * runtime_len
    if new_account:
        state += ACCOUNT_STATE
    before_refund = regular + state
    after_refund = before_refund - min(before_refund // 5, glam_refund)
    floor = base + FLOOR_PER_BYTE_GLAM * nbytes
    glam = max(after_refund, floor)
    # EIP-8037 with EIP-7778: block counts max(execution dimension, state dimension),
    # execution dimension taken before refunds and floored by the calldata floor.
    block = max(max(before_refund - state, floor), state)
    return pre, glam, state, block


class Node:
    def __init__(self, anvil, fork, port):
        self.url = f"http://127.0.0.1:{port}"
        self.proc = subprocess.Popen(
            [anvil, "--hardfork", fork, "--port", str(port), "--steps-tracing"],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            env={"NO_COLOR": "1", "PATH": "/usr/bin:/bin", "HOME": os.environ["ANVIL_HOME"]})
        self.banner = []
        deadline = time.time() + 30
        while time.time() < deadline:
            line = self.proc.stdout.readline()
            if not line:
                break
            self.banner.append(line.rstrip("\n"))
            if line.startswith("Listening on"):
                return
        raise SystemExit("anvil did not start:\n" + "\n".join(self.banner))

    def rpc(self, method, *params):
        req = urllib.request.Request(
            self.url, json.dumps({"jsonrpc": "2.0", "id": 1, "method": method,
                                  "params": list(params)}).encode(),
            {"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=30) as r:
            out = json.load(r)
        if "error" in out:
            raise RuntimeError(f"{method}: {out['error']}")
        return out["result"]

    def send(self, tx):
        h = self.rpc("eth_sendTransaction", tx)
        for _ in range(200):
            rc = self.rpc("eth_getTransactionReceipt", h)
            if rc:
                return rc
            time.sleep(0.05)
        raise RuntimeError("no receipt")

    def stop(self):
        self.proc.terminate()
        try:
            self.proc.wait(5)
        except subprocess.TimeoutExpired:
            self.proc.kill()


def main():
    anvil, fork, out_path = sys.argv[1:4]
    port = int(sys.argv[4]) if len(sys.argv) > 4 else 18545
    node = Node(anvil, fork, port)
    rows = []
    try:
        version = node.rpc("web3_clientVersion")
        info = node.rpc("anvil_nodeInfo")
        a0, a1 = node.rpc("eth_accounts")[:2]
        fresh_value = "0x00000000000000000000000000000000000f4e51"
        fresh_zero = "0x00000000000000000000000000000000000f4e52"
        cold_a = "0x00000000000000000000000000000000000c01da"
        cold_b = "0x00000000000000000000000000000000000c01db"
        cold_c = "0x00000000000000000000000000000000000c01dc"
        gas = hex(1_000_000)

        def run(name, eips, tx, **kw):
            data_hex = tx.get("data", "0x")[2:]
            value = int(tx.get("value", "0x0"), 16)
            pre, glam, state, block_pred = predict(
                name, data_hex, value, tx.get("to"), tx["from"], **kw)
            rc = node.send(tx)
            blk = node.rpc("eth_getBlockByNumber", rc["blockNumber"], False)
            used = int(rc["gasUsed"], 16)
            row = {
                "probe": name, "tests": eips, "tx": tx,
                "predicted_prague_osaka_rules": pre,
                "predicted_amsterdam_rules": glam,
                "predicted_amsterdam_state_gas": state,
                "predicted_amsterdam_block_gas_used": block_pred,
                "observed_gas_used": used,
                "observed_block_gas_used": int(blk["gasUsed"], 16),
                "status": rc["status"],
                "matches": ("both" if used == pre == glam else
                            "prague_osaka" if used == pre else
                            "amsterdam" if used == glam else "neither"),
                "receipt": {k: v for k, v in rc.items() if k != "logsBloom"},
                "block": {k: v for k, v in blk.items() if k != "logsBloom"},
            }
            rows.append(row)
            return rc

        run("value transfer to existing EOA", "EIP-2780 (21,000 on both)",
            {"from": a0, "to": a1, "value": "0x1", "gas": gas})
        run("zero-value call to existing EOA", "EIP-2780",
            {"from": a0, "to": a1, "value": "0x0", "gas": gas})
        run("value transfer to self", "EIP-2780",
            {"from": a0, "to": a0, "value": "0x1", "gas": gas})
        run("value transfer creating a new account", "EIP-2780 + EIP-8037 new-account state gas",
            {"from": a0, "to": fresh_value, "value": "0x1", "gas": gas}, new_account=True)
        run("zero-value call to non-existent account", "EIP-2780",
            {"from": a0, "to": fresh_zero, "value": "0x0", "gas": gas})
        run("1000 nonzero calldata bytes to EOA", "EIP-7976 floor on EIP-2780 base",
            {"from": a0, "to": a1, "value": "0x0", "gas": gas, "data": "0x" + "11" * 1000})
        run("1000 zero calldata bytes to EOA", "EIP-7976 floor on EIP-2780 base",
            {"from": a0, "to": a1, "value": "0x0", "gas": gas, "data": "0x" + "00" * 1000})

        addr = {}
        for label, runtime in [("store", STORE_RUNTIME), ("bal", BAL_RUNTIME), ("ext", EXT_RUNTIME),
                               ("call", CALL_RUNTIME), ("fwd", FWD_RUNTIME)]:
            rc = run(f"deploy {label} probe ({len(runtime) // 2} bytes of code)",
                     "EIP-2780 create base + EIP-8037 account and code-deposit state gas",
                     {"from": a0, "gas": hex(3_000_000), "data": "0x" + initcode(runtime)},
                     exec_gas=INIT_EXEC, runtime_len=len(runtime) // 2)
            addr[label] = rc["contractAddress"]
            code = node.rpc("eth_getCode", addr[label], "latest")
            assert code == "0x" + runtime, (label, code)

        sstore_exec = 3 + 3 + 3 + 3  # PUSH1, CALLDATALOAD, PUSH1, CALLDATALOAD
        rc_fresh = run("SSTORE 0 -> 1 in a fresh slot", "EIP-8037 slot state gas + EIP-8038 STORAGE_WRITE",
            {"from": a0, "to": addr["store"], "gas": gas, "data": "0x" + word(1) + word(1)},
            exec_gas=sstore_exec, pre_sstore=22_100,
            glam_sstore_exec=COLD_STORAGE_ACCESS + STORAGE_WRITE, glam_state=SLOT_STATE)
        run("SSTORE 1 -> 2 in an existing slot", "EIP-8038 STORAGE_WRITE (12,100 vs 5,000)",
            {"from": a0, "to": addr["store"], "gas": gas, "data": "0x" + word(1) + word(2)},
            exec_gas=sstore_exec, pre_sstore=5_000,
            glam_sstore_exec=COLD_STORAGE_ACCESS + STORAGE_WRITE)
        rc_clear = run("SSTORE 2 -> 0 clearing a slot", "EIP-8038 refund 11,616; EIP-7778 block gas before refund",
            {"from": a0, "to": addr["store"], "gas": gas, "data": "0x" + word(1) + word(0)},
            exec_gas=sstore_exec, pre_sstore=5_000, pre_refund=4_800,
            glam_sstore_exec=COLD_STORAGE_ACCESS + STORAGE_WRITE, glam_refund=STORAGE_CLEAR_REFUND)
        # Same write with a gas limit above the EIP-7825 cap of 2**24: under EIP-8037 the
        # excess should appear as the state gas reservoir and pay for the slot.
        rc_big = run("SSTORE 0 -> 1 in a fresh slot, gas limit 20,000,000",
            "EIP-8037 reservoir above the EIP-7825 cap",
            {"from": a0, "to": addr["store"], "gas": hex(20_000_000), "data": "0x" + word(2) + word(1)},
            exec_gas=sstore_exec, pre_sstore=22_100,
            glam_sstore_exec=COLD_STORAGE_ACCESS + STORAGE_WRITE, glam_state=SLOT_STATE)
        bal_exec = 3 + 3 + 2  # PUSH1, CALLDATALOAD, POP
        run("BALANCE of a cold account", "EIP-8038 COLD_ACCOUNT_ACCESS 3,000 vs 2,600",
            {"from": a0, "to": addr["bal"], "gas": gas, "data": "0x" + word(int(cold_a, 16))},
            exec_gas=bal_exec, pre_cold=2_600, glam_cold=COLD_ACCOUNT_ACCESS)
        run("EXTCODESIZE of a cold account", "EIP-8038 extra WARM_ACCESS (3,100 vs 2,600)",
            {"from": a0, "to": addr["ext"], "gas": gas, "data": "0x" + word(int(cold_b, 16))},
            exec_gas=bal_exec, pre_cold=2_600, glam_cold=COLD_ACCOUNT_ACCESS + WARM_ACCESS)

        call_exec = 3 * 5 + 3 + 2 + 2  # five PUSH1, CALLDATALOAD, GAS, POP
        run("STATICCALL to a cold account", "EIP-8038 COLD_ACCOUNT_ACCESS 3,000 vs 2,600",
            {"from": a0, "to": addr["call"], "gas": gas, "data": "0x" + word(int(cold_c, 16))},
            exec_gas=call_exec, pre_cold=2_600, glam_cold=COLD_ACCOUNT_ACCESS)

        # A fresh slot written one call deep, to see how the step trace reports state gas
        # on the CALL step and on the callee's SSTORE.
        fwd_exec = (3 * 3 + (3 + 6 + 6)      # three PUSH1, CALLDATACOPY of two words into new memory
                    + 3 * 6 + 3 + 2 + 2      # six PUSH1, CALLDATALOAD, GAS, POP
                    + sstore_exec)           # the callee's four opcodes before SSTORE
        rc_nested = run("nested CALL whose callee writes a fresh slot",
            "EIP-8037 state gas through a call; EIP-8038 cold call 3,000",
            {"from": a0, "to": addr["fwd"], "gas": gas,
             "data": "0x" + word(int(addr["store"], 16)) + word(3) + word(1)},
            exec_gas=fwd_exec, pre_sstore=22_100, pre_cold=2_600,
            glam_sstore_exec=COLD_STORAGE_ACCESS + STORAGE_WRITE, glam_state=SLOT_STATE,
            glam_cold=COLD_ACCOUNT_ACCESS)

        traces = {}
        for label, rc in [("fresh_slot", rc_fresh), ("clear_slot", rc_clear),
                          ("fresh_slot_gas_limit_20m", rc_big),
                          ("nested_call_fresh_slot", rc_nested)]:
            traces[label] = {
                "callTracer": node.rpc("debug_traceTransaction", rc["transactionHash"],
                                       {"tracer": "callTracer"}),
                "structLogs": node.rpc("debug_traceTransaction", rc["transactionHash"],
                                       {"disableStorage": True, "enableMemory": False}),
            }
    finally:
        node.stop()

    binary = subprocess.run([anvil, "--version"], capture_output=True, text=True,
                            env={"PATH": "/usr/bin:/bin", "HOME": os.environ["ANVIL_HOME"]})
    out = {"anvil_version": binary.stdout.splitlines(), "hardfork_flag": fork,
           "client_version": version, "node_info": info, "probes": rows, "traces": traces}
    with open(out_path, "w") as f:
        json.dump(out, f, indent=1, sort_keys=True)
        f.write("\n")
    print(" | ".join(out["anvil_version"]))
    print(f"{version}  --hardfork {fork}  reports hardFork={info.get('hardFork')}")
    print(f"{'probe':46} {'observed':>9} {'pre':>9} {'glam':>9} {'glam state':>10} "
          f"{'block obs':>9} {'block pred':>10}  matches")
    for r in rows:
        print(f"{r['probe'][:46]:46} {r['observed_gas_used']:>9} "
              f"{r['predicted_prague_osaka_rules']:>9} {r['predicted_amsterdam_rules']:>9} "
              f"{r['predicted_amsterdam_state_gas']:>10} {r['observed_block_gas_used']:>9} "
              f"{r['predicted_amsterdam_block_gas_used']:>10}  {r['matches']}")
    for label, t in traces.items():
        print(f"step trace {label}:")
        for op in t["structLogs"]["structLogs"]:
            print("   ", json.dumps({k: v for k, v in op.items() if k != "stack"}, sort_keys=True))
    extra = sorted(set(rows[-1]["receipt"]) - {
        "blockHash", "blockNumber", "contractAddress", "cumulativeGasUsed", "effectiveGasPrice",
        "from", "gasUsed", "logs", "logsBloom", "status", "to", "transactionHash",
        "transactionIndex", "type", "blobGasPrice", "blobGasUsed", "root"})
    print("receipt keys beyond the usual set:", extra)
    print("block keys:", sorted(rows[-1]["block"]))


if __name__ == "__main__":
    main()
