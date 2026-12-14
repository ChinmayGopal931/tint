"""Split one transaction's gas into named parts from Anvil's step trace (struct logs) and call trace.

Every step's own gas is the drop in its frame's gas counter from that step to the frame's next step; a call step's own
gas is that drop less what the callee frame used. Under Amsterdam rules, state gas (EIP-8037) is drawn from the
transaction's reservoir, so it is read the same way from the `stateGasReservoir` field. Transactions are sent with a
gas limit above the EIP-7825 cap, so the reservoir covers all state gas; this is asserted.

Each step is then given a part:
- `new_storage`: the extra charge for a storage slot written from zero (Osaka: 17,100, which is SSTORE_SET 20,000 less
  a reset's 2,900; Amsterdam: the 97,920 state gas) or for a call that creates an account (Osaka: 25,000; Amsterdam:
  183,600 state gas). The rest of that SSTORE or call stays with the step's other part.
- `logs`: LOG0 to LOG4.
- `asset_transfers`: calls to the token contract, calls that send ETH, and everything their callees do.
- `proof_check`: calls to the proof verifier contract and everything it does.
- otherwise the part `classify(function)` returns for the Solidity function (from solc source maps) that the step's
  instruction belongs to. Library code without a source map takes the part of the step that called it.
The intrinsic cost is computed from the transaction bytes under the fork's rules; the parts, the refund and any calldata
floor must add up to the receipt exactly, or the split raises.
"""
from evm import as_bytes

CALLS = {"CALL", "CALLCODE", "DELEGATECALL", "STATICCALL"}
CREATES = {"CREATE", "CREATE2"}
HALTS = {"STOP", "RETURN", "REVERT", "INVALID", "SELFDESTRUCT"}
SLOT_STATE = 64 * 1530       # EIP-8037
ACCOUNT_STATE = 120 * 1530   # EIP-8037


def intrinsic(fork, data, to, sender, value=0):
    """Intrinsic gas and calldata floor of a type-2 transaction without access list, under Osaka or Amsterdam rules."""
    z = data.count(0)
    tokens = z + 4 * (len(data) - z)
    if fork == "osaka":
        return dict(base=21_000, calldata=4 * tokens, floor=21_000 + 10 * tokens)     # EIP-7623 floor
    assert fork == "amsterdam"
    base = 12_000                         # EIP-2780 TX_BASE_COST
    if to.lower() != sender.lower():
        base += 3_000                     # EIP-2780 recipient access, at EIP-8038 COLD_ACCOUNT_ACCESS
        if value:
            base += 6_000                 # EIP-2780 TX_VALUE_COST
    return dict(base=base, calldata=4 * tokens, floor=base + 64 * len(data))          # EIP-7976: 64 per byte


def _flatten(node, out):
    for c in node.get("calls", []) or []:
        out.append(c)
        _flatten(c, out)
    return out


class CodeInfo:
    """What the split needs to know about addresses: `roles[address] = (artifact name or None, role)` with role in
    contract, token, verifier, other, or `library:<part>` for a hash library whose calls all belong to <part>;
    `artifacts` resolves (artifact, pc) to a Solidity function."""

    def __init__(self, artifacts, roles):
        self.artifacts = artifacts
        self.roles = {k.lower(): v for k, v in roles.items()}

    def role(self, address):
        return self.roles.get(address.lower(), (None, "other"))

    def function(self, address, pc):
        name, _ = self.role(address)
        return self.artifacts.function_at(name, pc) if name else None


def split(logs, calltree, tx, receipt, fork, info, classify, existed_before):
    steps = logs["structLogs"]
    calls = _flatten(calltree, [])
    n = len(steps)
    state = fork == "amsterdam"

    # Frames and the frame each step runs in.
    frames = [dict(address=tx["to"].lower(), call=None, step=None)]
    step_frame = [0] * n
    call_of_step = {}
    stack, ci = [0], 0
    for i, st in enumerate(steps):
        d = st["depth"]
        del stack[d:]
        step_frame[i] = stack[-1]
        if st["op"] in CALLS or st["op"] in CREATES:
            call = calls[ci]
            ci += 1
            call_of_step[i] = call
            if i + 1 < n and steps[i + 1]["depth"] == d + 1:
                frames.append(dict(address=(call.get("to") or "").lower(), call=call, step=i))
                stack.append(len(frames) - 1)
    assert ci == len(calls), ("call trace and step trace disagree", ci, len(calls))

    # The next step of the same frame.
    nxt, last = [None] * n, {}
    for i in range(n - 1, -1, -1):
        d = steps[i]["depth"]
        nxt[i] = last.get(d)
        last[d] = i
        for dd in [k for k in last if k > d]:
            del last[dd]

    own, own_state = [0] * n, [0] * n
    frame_regular, frame_state = [0] * len(frames), [0] * len(frames)
    min_reservoir = None
    for i in range(n - 1, -1, -1):
        st = steps[i]
        j = nxt[i]
        if state:
            r = st["stateGasReservoir"]
            min_reservoir = r if min_reservoir is None else min(min_reservoir, r)
        if j is None:
            incl = st["gas"] if st.get("error") else st["gasCost"]
            incl_state = 0
        else:
            incl = st["gas"] - steps[j]["gas"]
            incl_state = (st["stateGasReservoir"] - steps[j]["stateGasReservoir"]) if state else 0
        f = step_frame[i]
        if i + 1 < n and steps[i + 1]["depth"] == st["depth"] + 1:
            callee = step_frame[i + 1]
            own[i], own_state[i] = incl - frame_regular[callee], incl_state - frame_state[callee]
        else:
            own[i], own_state[i] = incl, incl_state
        frame_regular[f] += incl
        frame_state[f] += incl_state
    total_regular, total_state = frame_regular[0], frame_state[0]
    if state:
        assert min_reservoir and min_reservoir > 0, "state gas reservoir ran out; raise the gas limit"

    # Parts.
    parts = {}
    detail = dict(new_slots=0, new_accounts=0, library_hash_calls=0, keccak_tree_hashes=0, functions={})

    def add(part, g):
        if g:
            parts[part] = parts.get(part, 0) + g

    frame_part = [None] * len(frames)

    def part_of_frame(f):
        if frame_part[f] is None:
            fr = frames[f]
            name, role = info.role(fr["address"])
            if role == "token":
                frame_part[f] = "asset_transfers"
            elif role == "verifier":
                frame_part[f] = "proof_check"
            elif role.startswith("library:"):
                frame_part[f] = role.split(":", 1)[1]
            elif fr["call"] is not None and int(fr["call"].get("value", "0x0") or "0x0", 16) > 0:
                frame_part[f] = "asset_transfers"
            elif name is None and fr["step"] is not None:
                frame_part[f] = part_of_step(fr["step"])
            else:
                frame_part[f] = ""
        return frame_part[f]

    def part_of_step(i):
        fp = part_of_frame(step_frame[i])
        if fp:
            return fp
        fn = info.function(frames[step_frame[i]]["address"], steps[i]["pc"])
        return classify(fn) if fn else "other"

    for i, st in enumerate(steps):
        part = part_of_step(i)
        op = st["op"]
        g, gs = own[i], own_state[i]
        if info.role(frames[step_frame[i]]["address"])[1] == "verifier":
            detail["verifier_execution"] = detail.get("verifier_execution", 0) + g + gs
        if not frame_part[step_frame[i]]:
            fn = info.function(frames[step_frame[i]]["address"], st["pc"]) or "(no function)"
            detail["functions"][fn] = detail["functions"].get(fn, 0) + g + gs
        if op == "SSTORE":
            created = gs >= SLOT_STATE if state else g in (20_000, 22_100)
            if created:
                prem = SLOT_STATE if state else 17_100
                add("new_storage", prem)
                detail["new_slots"] += 1
                if state:
                    gs -= prem
                else:
                    g -= prem
            add(part, g + gs)
            continue
        if op.startswith("LOG"):
            add("logs", g + gs)
            continue
        if op in CALLS:
            call = call_of_step[i]
            value = int(call.get("value", "0x0") or "0x0", 16)
            to = (call.get("to") or "").lower()
            _, crole = info.role(to)
            callpart = part
            if crole == "token" or value > 0:
                callpart = "asset_transfers"
            elif crole == "verifier":
                callpart = "proof_check"
            elif crole.startswith("library:"):
                callpart = crole.split(":", 1)[1]
                key = "library_hash_calls" if callpart == "tree_hashing" else "library_commitment_hash_calls"
                detail[key] = detail.get(key, 0) + 1
                if i + 1 < n and steps[i + 1]["depth"] == st["depth"] + 1:
                    callee = step_frame[i + 1]
                    incl = g + frame_regular[callee] + gs + frame_state[callee]
                    detail.setdefault(key.replace("calls", "call_costs"), []).append(incl)
            if op == "CALL" and value > 0 and not existed_before(to):
                prem = ACCOUNT_STATE if state else 25_000
                add("new_storage", prem)
                detail["new_accounts"] += 1
                if state:
                    gs -= prem
                else:
                    g -= prem
            add(callpart, g + gs)
            continue
        if op == "KECCAK256" and part == "tree_hashing":
            detail["keccak_tree_hashes"] += 1
        add(part, g + gs)

    # Intrinsic cost, refund, calldata floor.
    used = int(receipt["gasUsed"], 16)
    data = as_bytes(tx["input"])
    intr = intrinsic(fork, data, tx["to"], tx["from"], int(tx.get("value", "0x0"), 16))
    # Anvil's step trace has no refund counter, so the applied refund is read off the receipt: it is what the receipt
    # is below the sum of the parts, and must lie within the EIP-3529 cap. When the calldata floor binds, the receipt
    # is the floor and the refund cannot be seen; it is then recorded as zero.
    refund_counter = None
    before = intr["base"] + intr["calldata"] + total_regular + total_state
    applied = 0 if used == intr["floor"] and intr["floor"] >= before - before // 5 else before - used
    assert 0 <= applied <= before // 5, ("refund outside the EIP-3529 cap", applied, before)
    after = before - applied
    parts["intrinsic_base"] = intr["base"]
    parts["calldata"] = intr["calldata"]
    if applied:
        parts["refund"] = -applied
    if intr["floor"] > after:
        parts["calldata_floor_top_up"] = intr["floor"] - after
    detail.update(execution_regular=total_regular, execution_state=total_state, refund_counter=refund_counter,
                  refund_applied=applied, floor=intr["floor"], floor_binds=intr["floor"] > after, receipt=used,
                  calldata_bytes=len(data), zero_bytes=data.count(0), steps=n)
    if max(after, intr["floor"]) != used or sum(parts.values()) != used:
        raise AssertionError(f"split does not add up to the receipt {used}: parts {parts}, detail "
                             f"{ {k: v for k, v in detail.items() if k != 'functions'} }")
    return parts, detail
