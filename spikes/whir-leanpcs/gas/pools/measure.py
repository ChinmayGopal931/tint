#!/usr/bin/env python3
"""Measure one mainnet transaction as mined and replay it under today's rules and Amsterdam.

Usage:
  ANVIL=/path/to/anvil CAST=/path/to/cast ANVIL_HOME=/scratch/dir \
      python3 -B measure.py <protocol> <tx-hash> [<tx-hash> ...]

<protocol> is tornado, railgun or privacy_pools. For each hash this writes
raw/<protocol>/<hash>.json with:

  mined     the transaction, receipt and block header from a public endpoint, the calldata
            and log sizes, and two traces of the mined transaction served by the endpoint
            (callTracer, and prestateTracer in diff mode)
  replays   three local replays on an Anvil fork of mainnet at the parent block: the same
            sender (impersonated), target, calldata, value, fee fields and access list
              control_original_limit   --hardfork osaka, the mined gas limit
              control                  --hardfork osaka, gas limit REPLAY_GAS
              amsterdam                --hardfork amsterdam, gas limit REPLAY_GAS
            each with the receipt, the call trace and a summary of the step trace
  split     the Amsterdam receipt divided into intrinsic gas, verifier, state gas and the rest

Anvil is started from the explicit path in ANVIL with HOME set to ANVIL_HOME, so the
installed Foundry and ~/.foundry are never touched. Standard library only.
"""
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import abi
import rpc

HERE = Path(__file__).resolve().parent
ADDR = json.loads((HERE / "addresses.json").read_text())
ANVIL = os.environ["ANVIL"]
ANVIL_HOME = os.environ["ANVIL_HOME"]
REPLAY_GAS = 5_000_000        # below the EIP-7825 cap of 2**24, so the EIP-8037 reservoir stays empty
SLOT_STATE_GAS = 64 * 1530    # EIP-8037, one new storage slot
ACCOUNT_STATE_GAS = 120 * 1530  # EIP-8037, one new account
PRECOMPILES = {6: "ecAdd", 7: "ecMul", 8: "ecPairing"}
TRANSFER_LOG_ADDRESS = "0xfffffffffffffffffffffffffffffffffffffffe"  # EIP-7708 ETH transfer logs
CALL_OPS = ("CALL", "STATICCALL", "DELEGATECALL", "CALLCODE")
PORT = int(os.environ.get("ANVIL_PORT", "18610"))
# Endpoints Anvil forks from, in round-robin. FORK_URLS (comma separated) overrides the default.
FORK_URLS = [u for u in os.environ.get("FORK_URLS", "").split(",") if u] or rpc.ARCHIVE


# ----------------------------------------------------------------------------- local node
class Anvil:
    """One Anvil fork of mainnet. Public endpoints throttle, so starting is retried."""

    def __init__(self, fork_block, hardfork):
        self.url = f"http://127.0.0.1:{PORT}"
        last = ""
        for attempt in range(6):
            urls = FORK_URLS[attempt % len(FORK_URLS):] + FORK_URLS[:attempt % len(FORK_URLS)]
            cmd = [ANVIL, "--hardfork", hardfork, "--port", str(PORT), "--steps-tracing",
                   "--auto-impersonate", "--no-mining", "--fork-block-number", str(fork_block)]
            for url in urls:
                cmd += ["--fork-url", url]
            self.log = open(Path(ANVIL_HOME) / "anvil.log", "w")
            self.proc = subprocess.Popen(cmd, stdout=self.log, stderr=subprocess.STDOUT,
                                         env={"NO_COLOR": "1", "PATH": "/usr/bin:/bin", "HOME": ANVIL_HOME})
            deadline = time.time() + 120
            while time.time() < deadline and self.proc.poll() is None:
                try:
                    self.info = self.rpc("anvil_nodeInfo")
                    self.fork_urls = urls
                    return
                except Exception:
                    time.sleep(0.5)
            self.stop()
            last = (Path(ANVIL_HOME) / "anvil.log").read_text()[-600:]
            time.sleep(20 * (attempt + 1))
        raise RuntimeError("anvil did not start: " + last)

    def rpc(self, method, *params):
        return rpc.local(self.url, method, *params)

    def stop(self):
        self.proc.terminate()
        try:
            self.proc.wait(10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        self.log.close()


# ----------------------------------------------------------------------------- helpers
def h2i(x):
    return int(x, 16)


def data_stats(hex_data):
    b = bytes.fromhex(hex_data[2:])
    zeros = b.count(0)
    return {"bytes": len(b), "zero_bytes": zeros, "nonzero_bytes": len(b) - zeros}


def log_stats(logs):
    return {"count": len(logs), "data_bytes": sum(len(l["data"]) // 2 - 1 for l in logs),
            "topics": sum(len(l["topics"]) for l in logs),
            "per_log": [[l["address"], len(l["topics"]), len(l["data"]) // 2 - 1] for l in logs]}


def log_key(logs, drop_transfer_logs=False):
    return [[l["address"].lower(), l["topics"], l["data"]] for l in logs
            if not (drop_transfer_logs and l["address"].lower() == TRANSFER_LOG_ADDRESS)]


def walk(call, depth=1, out=None):
    """Flatten a callTracer result in execution order."""
    out = [] if out is None else out
    out.append((depth, call))
    for c in call.get("calls", []):
        walk(c, depth + 1, out)
    return out


def call_summary(trace):
    """Per-frame facts from a callTracer result, and the frame that holds the pairing check."""
    frames = walk(trace)
    rows, verifier, errors = [], None, []
    for depth, c in frames:
        to = c.get("to") or ""
        row = {"depth": depth, "type": c["type"], "to": to, "gas": h2i(c["gas"]),
               "gas_used": h2i(c["gasUsed"]), "input_bytes": len(c.get("input", "0x")) // 2 - 1,
               "selector": c.get("input", "0x")[:10], "value": h2i(c.get("value", "0x0") or "0x0")}
        if c.get("error"):
            errors.append([depth, to, c["error"]])
        rows.append(row)
        kids = [(h2i(k["to"]), h2i(k["gasUsed"])) for k in c.get("calls", [])
                if k.get("to") and h2i(k["to"]) in PRECOMPILES]
        if any(a == 8 for a, _ in kids):
            assert verifier is None, "more than one frame calls the pairing precompile"
            pairing_input = next(len(k["input"]) // 2 - 1 for k in c["calls"]
                                 if k.get("to") and h2i(k["to"]) == 8)
            verifier = {"frame_to": to, "frame_type": c["type"], "frame_depth": depth,
                        "frame_gas_used": row["gas_used"], "frame_selector": row["selector"],
                        "frame_input_bytes": row["input_bytes"],
                        "precompile_calls": [[PRECOMPILES[a], g] for a, g in kids],
                        "precompile_gas": sum(g for _, g in kids),
                        "ec_mul_calls": sum(1 for a, _ in kids if a == 7),
                        "ec_add_calls": sum(1 for a, _ in kids if a == 6),
                        "pairing_input_bytes": pairing_input, "pairs": pairing_input // 192}
    return {"frames": rows, "verifier": verifier, "errors": errors}


def step_summary(steps, tx_to):
    """Reduce an Anvil step trace to the facts used here. `steps` is structLogs."""
    ctx = {1: tx_to.lower()}        # storage context per depth
    pending = None
    sstores, state_steps, calls = [], [], []
    by_op = {}
    for i, s in enumerate(steps):
        d, op = s["depth"], s["op"]
        if pending is not None:
            if d == pending[0] + 1:
                ctx[d] = pending[1]
            pending = None
        e = by_op.setdefault(op, [0, 0])
        e[0] += 1
        e[1] += s["gasCost"]
        state = s.get("stateGasCost", 0)
        if op == "SSTORE":
            st = s["stack"]
            sstores.append({"i": i, "depth": d, "address": ctx[d], "key": hex(h2i(st[-1])),
                            "value": hex(h2i(st[-2])), "gas_cost": s["gasCost"], "state_gas": state})
        if op in CALL_OPS:
            st = s["stack"]
            target = "0x" + f"{h2i(st[-2]):040x}"
            value = h2i(st[-3]) if op in ("CALL", "CALLCODE") else 0
            # DELEGATECALL and CALLCODE keep the caller's storage
            pending = (d, target if op in ("CALL", "STATICCALL") else ctx[d])
            entered = i + 1 < len(steps) and steps[i + 1]["depth"] == d + 1
            after = None
            for j in range(i + 1, len(steps)):
                if steps[j]["depth"] <= d:
                    after = steps[j]["gas"]
                    break
            calls.append({"i": i, "depth": d, "op": op, "to": target, "value": value,
                          "entered": entered, "gas_before": s["gas"], "gas_after": after,
                          "state_gas_reported": state})
        if state:
            state_steps.append([op, d, state, i])
    # Anvil repeats a callee's state gas on the caller's CALL step. A step's own state gas is
    # what it reports minus what the steps inside its callee report as their own.
    own = []
    for op, d, state, i in state_steps:
        if op == "SSTORE":
            own.append({"op": op, "depth": d, "i": i, "own_state_gas": state})
            continue
        assert op in CALL_OPS, f"state gas on an unexpected opcode {op}"
        inner = 0
        for op2, d2, state2, i2 in state_steps:
            if i2 <= i:
                continue
            if steps[i2]["depth"] <= d and all(steps[k]["depth"] > d for k in range(i + 1, i2)):
                break
            # only steps inside this call's subtree
            if all(steps[k]["depth"] > d for k in range(i + 1, i2 + 1)):
                if op2 == "SSTORE":
                    inner += state2
        own.append({"op": op, "depth": d, "i": i, "own_state_gas": None, "reported": state,
                    "sstore_state_gas_inside": inner})
    # Resolve CALL steps from the deepest up, so nested new-account charges are attributed once.
    call_rows = sorted((r for r in own if r["op"] != "SSTORE"), key=lambda r: -r["depth"])
    for r in call_rows:
        nested = sum(q["own_state_gas"] for q in call_rows
                     if q is not r and q["own_state_gas"] is not None and q["i"] > r["i"]
                     and all(steps[k]["depth"] > r["depth"] for k in range(r["i"] + 1, q["i"] + 1)))
        r["own_state_gas"] = r["reported"] - r["sstore_state_gas_inside"] - nested
    refunds = [s["refund"] for s in steps if "refund" in s]
    return {"steps": len(steps), "gas_at_first_step": steps[0]["gas"],
            "reservoir_values": sorted({s.get("stateGasReservoir", 0) for s in steps}),
            "depth_first": steps[0]["depth"], "sstores": sstores, "state_gas_steps": own,
            "calls": calls, "refund_counter_last": refunds[-1] if refunds else 0,
            "gas_cost_by_op": {k: v for k, v in sorted(by_op.items())}}


def railgun_segments(steps, summ):
    """RAILGUN checks the proof inside the wallet's own code, so there is no verifier frame.

    Two step ranges stand in for it, found from markers in the trace:
      key_load   from the first SLOAD of the stored verifying key to its last SLOAD
      snark      from the first ecMul call to the pairing call, both included
    Hashing the bound parameters and filling the input array lie between or before these
    ranges and are not counted.
    """
    pre = [c for c in summ["calls"] if not c["entered"] and h2i(c["to"]) in PRECOMPILES]
    first_mul = next(c for c in pre if h2i(c["to"]) == 7)
    pairing = next(c for c in pre if h2i(c["to"]) == 8)
    d = first_mul["depth"]
    assert pairing["depth"] == d
    snark = first_mul["gas_before"] - pairing["gas_after"]
    # SLOADs at the same depth before the first ecMul, in order
    sloads = [(i, h2i(s["stack"][-1])) for i, s in enumerate(steps[:first_mul["i"]])
              if s["op"] == "SLOAD" and s["depth"] == d]
    keys = [k for _, k in sloads]
    # the struct occupies 16 consecutive slots: string, alpha1 (2), beta2 (4), gamma2 (4), delta2 (4), ic length
    base = next(k for k in keys if all(k + j in keys for j in range(1, 16)))
    start = next(i for i, k in sloads if k == base)
    group = [(i, k) for i, k in sloads if i >= start]
    # after the 16 struct slots come the string data and the ic array, each a run of consecutive keys
    assert all(steps[i]["op"] not in ("SSTORE",) + CALL_OPS for i in range(start, group[-1][0] + 1))
    end = group[-1][0]
    key_load = steps[start]["gas"] - steps[end + 1]["gas"]
    return {"definition": "key_load = first to last SLOAD of the stored verifying key; "
                          "snark = first ecMul call to the pairing call inclusive",
            "key_load_gas": key_load, "key_load_sloads": len(group),
            "key_load_sload_gas": sum(steps[i]["gasCost"] for i, _ in group),
            "sloads_before_key": len(sloads) - len(group),
            "snark_gas": snark, "inlined_verifier_gas": key_load + snark,
            "steps_between_key_load_and_snark": first_mul["i"] - end - 1,
            "gas_between_key_load_and_snark": steps[end + 1]["gas"] - first_mul["gas_before"]}


# ----------------------------------------------------------------------------- replay
def replay(node, tx, header, gas_limit, protocol):
    out = {"hardfork_flag": None, "hardfork_reported": node.info.get("hardFork"),
           "fork_block": node.info["forkConfig"]["forkBlockNumber"], "gas_limit": gas_limit,
           "fork_urls": node.fork_urls, "client": node.rpc("web3_clientVersion")}
    node.rpc("anvil_setCoinbase", header["miner"])
    node.rpc("anvil_setNextBlockBaseFeePerGas", header["baseFeePerGas"])
    node.rpc("evm_setNextBlockTimestamp", h2i(header["timestamp"]))
    req = {"from": tx["from"], "to": tx["to"], "data": tx["input"], "value": tx["value"],
           "gas": hex(gas_limit)}
    if tx["type"] == "0x2":
        req["maxFeePerGas"], req["maxPriorityFeePerGas"] = tx["maxFeePerGas"], tx["maxPriorityFeePerGas"]
        price = h2i(tx["maxFeePerGas"])
    else:
        req["gasPrice"] = tx["gasPrice"]
        price = h2i(tx["gasPrice"])
    if tx.get("accessList"):
        req["accessList"] = tx["accessList"]
    need = gas_limit * price + h2i(tx["value"])
    balance = h2i(node.rpc("eth_getBalance", tx["from"], "latest"))
    out["sender_balance_topped_up"] = balance < need
    if balance < need:
        node.rpc("anvil_setBalance", tx["from"], hex(need + 10**18))
    h = node.rpc("eth_sendTransaction", req)
    node.rpc("evm_mine")
    rc = node.rpc("eth_getTransactionReceipt", h)
    assert rc is not None, "replay was not mined"
    blk = node.rpc("eth_getBlockByNumber", rc["blockNumber"], False)
    out["receipt"] = {k: v for k, v in rc.items() if k != "logsBloom"}
    out["receipt_keys"] = sorted(rc)
    out["block"] = {k: blk[k] for k in ("number", "timestamp", "baseFeePerGas", "miner", "gasUsed", "gasLimit")}
    out["block_tx_count"] = len(blk["transactions"])
    out["gas_used"] = h2i(rc["gasUsed"])
    out["status"] = rc["status"]
    out["logs"] = log_stats(rc["logs"])
    call = node.rpc("debug_traceTransaction", h, {"tracer": "callTracer"})
    out["call_trace"] = call
    out["calls"] = call_summary(call)
    struct = node.rpc("debug_traceTransaction", h, {"disableStorage": True, "enableMemory": False})
    steps = struct["structLogs"]
    out["struct_trace_gas"] = struct.get("gas")
    summ = step_summary(steps, tx["to"])
    if protocol == "railgun" and out["status"] == "0x1":
        out["railgun_segments"] = railgun_segments(steps, summ)
    # values of every written slot before the transaction (the fork block) and after it
    slots = {}
    for s in summ["sstores"]:
        slots.setdefault((s["address"], s["key"]), None)
    fork_block = hex(out["fork_block"])
    for (address, key) in slots:
        before = node.rpc("eth_getStorageAt", address, key, fork_block)
        after = node.rpc("eth_getStorageAt", address, key, "latest")
        slots[(address, key)] = [before, after]
    summ["written_slots"] = [{"address": a, "key": k, "before": v[0], "after": v[1],
                              "zero_to_nonzero": h2i(v[0]) == 0 and h2i(v[1]) != 0,
                              "nonzero_to_zero": h2i(v[0]) != 0 and h2i(v[1]) == 0}
                             for (a, k), v in slots.items()]
    summ["slots_zero_to_nonzero"] = sum(1 for w in summ["written_slots"] if w["zero_to_nonzero"])
    # value-bearing calls and whether the receiver existed at the fork block
    transfers = []
    for c in summ["calls"]:
        if c["value"]:
            to = c["to"]
            nonce = h2i(node.rpc("eth_getTransactionCount", to, fork_block))
            bal = h2i(node.rpc("eth_getBalance", to, fork_block))
            code = node.rpc("eth_getCode", to, fork_block)
            transfers.append({"to": to, "value": c["value"], "depth": c["depth"],
                              "existed_before": bool(nonce or bal or code != "0x"),
                              "state_gas_reported_on_call": c["state_gas_reported"]})
    summ["value_transfers"] = transfers
    out["step_trace"] = summ
    out["intrinsic_gas"] = gas_limit - summ["gas_at_first_step"]
    return out, steps


def split(run, tx, protocol, rules):
    """Divide a replay receipt into intrinsic gas, the verifier, state gas and the rest."""
    d = data_stats(tx["input"])
    tokens = d["zero_bytes"] + 4 * d["nonzero_bytes"]
    value = h2i(tx["value"]) != 0
    access = tx.get("accessList") or []
    if rules == "amsterdam":   # EIP-2780 base and cold target, EIP-7976 floor
        base = 12_000 + 3_000 + (6_000 if value else 0)
        floor = base + 64 * d["bytes"]
    else:                      # EIP-7623 floor
        base = 21_000
        floor = 21_000 + 10 * tokens
    predicted = base + 4 * tokens
    st = run["step_trace"]
    own = st["state_gas_steps"]
    storage = sum(r["own_state_gas"] for r in own if r["op"] == "SSTORE")
    account = sum(r["own_state_gas"] for r in own if r["op"] != "SSTORE")
    assert all(r["own_state_gas"] == SLOT_STATE_GAS for r in own if r["op"] == "SSTORE")
    assert all(r["own_state_gas"] in (0, ACCOUNT_STATE_GAS) for r in own if r["op"] != "SSTORE"), own
    v = run["calls"]["verifier"]
    if protocol == "railgun":
        verifier = run["railgun_segments"]["inlined_verifier_gas"]
        verifier_kind = "inlined: stored key load plus Snark.verify step ranges (see railgun_segments)"
    else:
        verifier = v["frame_gas_used"]
        verifier_kind = "gasUsed of the verifier contract's call frame"
    rest = run["gas_used"] - run["intrinsic_gas"] - verifier - storage - account
    return {"rules": rules, "receipt_gas": run["gas_used"], "intrinsic_base": base,
            "intrinsic_calldata": 4 * tokens, "intrinsic_gas": run["intrinsic_gas"],
            "intrinsic_matches_formula": run["intrinsic_gas"] == predicted and not access,
            "access_list_entries": len(access),
            "verifier": verifier, "verifier_kind": verifier_kind,
            "verifier_precompile_gas": v["precompile_gas"],
            "state_gas_new_storage": storage, "new_slots_charged": storage // SLOT_STATE_GAS,
            "state_gas_new_accounts": account, "new_accounts_charged": account // ACCOUNT_STATE_GAS,
            "everything_else_net_of_refund": rest, "refund_counter": st["refund_counter_last"],
            "calldata_floor": floor, "floor_binds": run["gas_used"] <= floor}


def compare(a, b):
    """Where the Amsterdam replay differs from the control with the same gas limit."""
    x, y = a["step_trace"], b["step_trace"]
    ox, oy = x["gas_cost_by_op"], y["gas_cost_by_op"]
    same_ops = {k: v[0] for k, v in ox.items()} == {k: v[0] for k, v in oy.items()}
    non_call = {k: ox[k][1] - oy[k][1] for k in ox
                if k in oy and not k.endswith("CALL") and k not in ("CREATE", "CREATE2")
                and ox[k][1] != oy[k][1]}
    state = sum(r["own_state_gas"] for r in x["state_gas_steps"])
    d = {"same_step_count": x["steps"] == y["steps"], "same_opcode_counts": same_ops,
         "receipt_gas": a["gas_used"] - b["gas_used"],
         "intrinsic": a["intrinsic_gas"] - b["intrinsic_gas"], "state_gas": state,
         "refund": -(x["refund_counter_last"] - y["refund_counter_last"]),
         "regular_gas_of_non_call_opcodes": non_call}
    d["residual_on_call_opcodes"] = (d["receipt_gas"] - d["intrinsic"] - d["state_gas"] - d["refund"]
                                     - sum(non_call.values()))
    return d


# ----------------------------------------------------------------------------- one transaction
def measure(protocol, h):
    tx = rpc.call("eth_getTransactionByHash", [h])
    rc = rpc.call("eth_getTransactionReceipt", [h])
    block = h2i(tx["blockNumber"])
    header = rpc.call("eth_getBlockByNumber", [tx["blockNumber"], False])
    header = {k: v for k, v in header.items() if k not in ("transactions", "withdrawals", "logsBloom")}
    assert tx["type"] in ("0x0", "0x1", "0x2"), f"transaction type {tx['type']} is not replayed here"
    mined = {"transaction": tx, "receipt": {k: v for k, v in rc.items() if k != "logsBloom"},
             "block_header": header, "gas_used": h2i(rc["gasUsed"]), "gas_limit": h2i(tx["gas"]),
             "status": rc["status"], "transaction_index": h2i(rc["transactionIndex"]),
             "calldata": data_stats(tx["input"]), "logs": log_stats(rc["logs"])}
    try:
        call = rpc.call("debug_traceTransaction", [h, {"tracer": "callTracer"}], urls=rpc.TRACE)
        mined["call_trace"] = call
        mined["calls"] = call_summary(call)
        diff = rpc.call("debug_traceTransaction",
                        [h, {"tracer": "prestateTracer", "tracerConfig": {"diffMode": True}}],
                        urls=rpc.TRACE)
        new = []
        for address, post in diff["post"].items():
            before = diff["pre"].get(address, {}).get("storage", {})
            for key, val in post.get("storage", {}).items():
                if h2i(val) != 0 and h2i(before.get(key, "0x0")) == 0:
                    new.append([address, key])
        cleared = [[a, k] for a, pre in diff["pre"].items() for k, v in pre.get("storage", {}).items()
                   if h2i(v) != 0 and k not in diff["post"].get(a, {}).get("storage", {})]
        mined["state_diff"] = {
            "slots_zero_to_nonzero": new, "slots_nonzero_to_zero": cleared,
            "accounts_absent_before": [a for a in diff["post"] if a not in diff["pre"]],
            "storage_pre": {a: v["storage"] for a, v in diff["pre"].items() if v.get("storage")},
            "storage_post": {a: v["storage"] for a, v in diff["post"].items() if v.get("storage")}}
        mined["trace_source"] = rpc.TRACE[0]
    except Exception as e:  # the public endpoint may refuse; the control replay still gives a trace
        mined["trace_error"] = str(e)[:300]

    replays = {}
    node = Anvil(block - 1, "osaka")
    try:
        snap = node.rpc("evm_snapshot")
        replays["control_original_limit"], _ = replay(node, tx, header, mined["gas_limit"], protocol)
        node.rpc("evm_revert", snap)
        replays["control"], _ = replay(node, tx, header, max(REPLAY_GAS, mined["gas_limit"]), protocol)
    finally:
        node.stop()
    node = Anvil(block - 1, "amsterdam")
    try:
        replays["amsterdam"], _ = replay(node, tx, header, max(REPLAY_GAS, mined["gas_limit"]), protocol)
    finally:
        node.stop()
    for name, flag in (("control_original_limit", "osaka"), ("control", "osaka"), ("amsterdam", "amsterdam")):
        replays[name]["hardfork_flag"] = flag

    c0, c1, am = replays["control_original_limit"], replays["control"], replays["amsterdam"]
    checks = {
        "control_original_limit_gas_equals_mined": c0["gas_used"] == mined["gas_used"],
        "control_gas_equals_mined": c1["gas_used"] == mined["gas_used"],
        "control_logs_equal_mined": log_key(c0["receipt"]["logs"]) == log_key(rc["logs"]),
        # Amsterdam adds one EIP-7708 log per ETH transfer; the contract logs must be unchanged
        "amsterdam_logs_equal_mined_without_eth_transfer_logs":
            log_key(am["receipt"]["logs"], True) == log_key(rc["logs"]),
        "amsterdam_eth_transfer_logs": sum(1 for l in am["receipt"]["logs"]
                                           if l["address"].lower() == TRANSFER_LOG_ADDRESS),
        "control_status": c0["status"], "amsterdam_status": am["status"],
        "gas_difference_control_minus_mined": c0["gas_used"] - mined["gas_used"],
    }
    if "calls" in mined:
        mv, cv = mined["calls"]["verifier"], c0["calls"]["verifier"]
        checks["control_call_frames_equal_mined"] = (
            [(f["depth"], f["type"], f["to"], f["gas_used"]) for f in c0["calls"]["frames"]]
            == [(f["depth"], f["type"], f["to"], f["gas_used"]) for f in mined["calls"]["frames"]])
        checks["control_verifier_frame_gas_equals_mined"] = mv["frame_gas_used"] == cv["frame_gas_used"]
        checks["control_new_slots_equal_mined_state_diff"] = (
            c0["step_trace"]["slots_zero_to_nonzero"] == len(mined["state_diff"]["slots_zero_to_nonzero"]))
    out = {"protocol": protocol, "hash": h, "block": block, "mined": mined, "replays": replays,
           "checks": checks,
           "split": {"control": split(c1, tx, protocol, "osaka"),
                     "amsterdam": split(am, tx, protocol, "amsterdam")},
           "amsterdam_minus_control": compare(am, c1)}
    out["checks"]["amsterdam_new_slots_charged_equal_zero_to_nonzero"] = (
        out["split"]["amsterdam"]["new_slots_charged"] == am["step_trace"]["slots_zero_to_nonzero"])
    out["checks"]["amsterdam_verifier_gas_equals_control"] = (
        out["split"]["amsterdam"]["verifier"] == out["split"]["control"]["verifier"])
    target = HERE / "raw" / protocol
    target.mkdir(parents=True, exist_ok=True)
    (target / f"{h}.json").write_text(json.dumps(out, indent=1) + "\n")
    return out


def main():
    protocol, hashes = sys.argv[1], sys.argv[2:]
    assert protocol in ("tornado", "railgun", "privacy_pools")
    failed = 0
    for h in hashes:
        if (HERE / "raw" / protocol / f"{h}.json").exists() and not os.environ.get("FORCE"):
            print(h, "already measured, set FORCE=1 to repeat", flush=True)
            continue
        try:
            out = measure(protocol, h)
        except Exception as e:  # keep going; a failed replay is reported, not hidden
            failed += 1
            print(h, "FAILED", type(e).__name__, str(e)[:500], flush=True)
            continue
        s = out["split"]["amsterdam"]
        print(h, "mined", out["mined"]["gas_used"],
              "control", out["replays"]["control_original_limit"]["gas_used"],
              "amsterdam", s["receipt_gas"], "=", s["intrinsic_gas"], "+", s["verifier"], "+",
              s["state_gas_new_storage"], "+", s["state_gas_new_accounts"], "+",
              s["everything_else_net_of_refund"], json.dumps(out["checks"]), flush=True)
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
