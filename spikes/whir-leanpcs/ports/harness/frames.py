"""Frame-transaction estimates for the ported pools (Python 3.10+). Nothing here executes a frame transaction: no
client available locally implements EIP-8141 with EIP-8250, EIP-8272, EIP-8288 and the leanPCS draft. The estimates
combine (a) execution measured on Anvil for the ported contracts, (b) EVM execution measured on Anvil for the two
protocol-defined contracts a frame transaction calls (the EIP-8141 expiry verifier and the EIP-8272 recent root
contract), and (c) the intrinsic, data, floor, nonce and dependency charges of the EIP texts at 43e55e93 and the
leanPCS draft at 05399590, through ../../gas/model.py and ../../gas/aggregated_signature.py, imported unchanged.

Two shapes:
- `wallet`: a leanSPHINCS smart account signs and pays, and calls the pool in a SENDER frame (model.gas_case and
  aggregated_signature.aggregated_case). The pool keeps nullifiers and roots in its own storage: EIP-8250 keys belong
  to tx.sender, so they cannot record a pool's nullifiers when the wallet is the sender (ethresear.ch/t/26223).
- `pool`: the pool is tx.sender and pays from the withdrawn or shielded value, with the proof as authorization, as in
  EIP-8182 section 5.2: [leanPCS echo proof frame, expiry_verify, recent_root_verify, pool_verify, pool_settle], with
  the nullifiers as single-use EIP-8250 nonce keys.
"""
import os
import sys

sys.dont_write_bytecode = True   # write no __pycache__ next to these files or ../../gas
GAS = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "gas")
sys.path.insert(0, GAS)
import model  # noqa: E402
import aggregated_signature  # noqa: E402

from evm import Anvil, keccak256  # noqa: E402

# Constants from the texts (and the models' own constants where they exist).
FRAME_TX_INTRINSIC_COST = 12_000          # EIP-8141
FRAME_TX_PER_FRAME_COST = 475             # EIP-8141
FLOOR_GAS_PER_BYTE = 64                   # EIP-8141, EIP-7976
COLD_ACCOUNT_ACCESS = 3_000               # EIP-8038 (Amsterdam), charged at frame entry for a cold target
WARM_ACCESS = 100                         # frame entry for tx.sender, which is warm
KEYED_NONCE_ACCESS_COST = 12_100          # EIP-8250: COLD_STORAGE_ACCESS + STORAGE_WRITE, intrinsic and floor
KEYED_NONCE_FIRST_USE_STATE_GAS = model.SLOT   # EIP-8250: 64 * CPSB = 97,920 per fresh key
ACCOUNT_STATE = 120 * 1530                # EIP-8037 new account
PCS_STATEMENT_GAS = model.STATEMENT       # leanPCS draft, 60,000 per leanPCS proof frame (provisional)
PCS_VERIFY_GAS = model.ADMISSION          # leanPCS draft, 30,000 per distinct statement, mempool budget only
MAX_VERIFY_GAS = 100_000                  # EIP-8141 mempool
ECHO_PROOF_LIMIT = 5_000                  # model.py: execution limit of the echo proof frame
RECENT_ROOT_TUPLE_BYTES = 72              # EIP-8272
POOL_CHECKS = 1_000                       # assumption: the EIP-8182 pool_verify checks besides the PIOP (frame
                                          # introspection, nonce-key hash, root freshness), as ethresear.ch/t/25889
                                          # estimates "~1,000" for the same work
PCS_PLACEHOLDER = 16_013                  # placeholder: leanPCS check execution measured for a Tint spend
PCS_TRANSCRIPT = 208                      # placeholder: its transcript bytes
EXPIRY_CODE = "0x60083614600a575f5ffd5b5f3560c01c4211601657005b5f5ffd"     # EIP-8141
EXPIRY_VERIFIER = "0x81413f0cF12e9b6a49B1D0439E081c577D57FfFf"
RECENT_ROOT = "0x8272D9679689Ea2f307140CdF9002D27dC00Ffff"


def measure_protocol_contracts(work, port):
    """EVM execution of the expiry verifier and of the EIP-8272 validation operation (one and two tuples), measured on
    Anvil under Amsterdam rules. Anvil's SLOTNUM is always 0, so no tuple can be older than the current slot; the
    validation copy here has its SLOTNUM (0x4b, 2 gas) replaced by NUMBER (0x43, 2 gas) so that it runs to the end."""
    from run_railgun import RECENT_ROOT_CODE
    node = Anvil("amsterdam", port, os.path.join(work, "anvil-home"))
    try:
        a0 = node.accounts[0]
        node.rpc("anvil_setCode", EXPIRY_VERIFIER, EXPIRY_CODE)
        code = bytes.fromhex(RECENT_ROOT_CODE[2:])
        # Replace SLOTNUM opcodes only, not bytes of PUSH data: one in the validation path, two in the write path.
        out, pc, replaced = bytearray(code), 0, 0
        while pc < len(code):
            op = code[pc]
            if op == 0x4b:
                out[pc] = 0x43
                replaced += 1
            pc += 1 + (op - 0x5f if 0x60 <= op <= 0x7f else 0)
        assert replaced == 3, replaced
        copy = "0x00000000000000000000000000000000008272c0"
        node.rpc("anvil_setCode", copy, "0x" + out.hex())
        for _ in range(3):
            node.rpc("evm_mine")
        res = {}

        def execution(rc):
            # From the step trace: these calls are small enough that the calldata floor sets the receipt.
            steps = node.trace(rc["transactionHash"])[0]["structLogs"]
            return steps[0]["gas"] - steps[-1]["gas"] + steps[-1]["gasCost"]

        rc = node.send(a0, EXPIRY_VERIFIER, (2 ** 40).to_bytes(8, "big"), gas=100_000)
        res["expiry_verifier_execution"] = execution(rc)
        dom_e, dom_s = keccak256(b"RECENT_ROOT_ENTRY"), keccak256(b"RECENT_ROOT_STORAGE")
        tuples = []
        for k in range(2):
            source = keccak256(bytes(19) + bytes([k + 1]) + bytes(32))
            slot, root = 1, keccak256(bytes([k + 7]))
            entry = keccak256(dom_e + source + slot.to_bytes(8, "big") + root)
            key = keccak256(dom_s + source + (slot % 8192).to_bytes(8, "big"))
            node.rpc("anvil_setStorageAt", copy, "0x" + key.hex(), "0x" + entry.hex())
            tuples.append(source + slot.to_bytes(8, "big") + root)
        for n in (1, 2):
            data = b"".join(tuples[:n])
            rc = node.send(a0, copy, data, gas=100_000)
            assert rc["status"] == "0x1"
            res[f"recent_root_validation_{n}_tuple_execution"] = execution(rc)
        bad = tuples[0][:-1] + bytes([tuples[0][-1] ^ 1])
        rc = node.send(a0, copy, bad, gas=100_000, expect_ok=False)
        res["recent_root_validation_refuses_wrong_root"] = rc["status"] == "0x0"
        return res
    finally:
        node.stop()


def _tokens(data):
    z = data.count(0)
    return z + 4 * (len(data) - z)


def probe_recent_root_write(work, port):
    """Whether the EIP-8272 write operation runs under each rule set, and what Anvil's SLOTNUM returns (ran)."""
    from run_railgun import RECENT_ROOT_CODE
    out = {}
    for k, fork in enumerate(("osaka", "amsterdam")):
        node = Anvil(fork, port + k, os.path.join(work, "anvil-home"))
        try:
            a0 = node.accounts[0]
            node.rpc("anvil_setCode", RECENT_ROOT, RECENT_ROOT_CODE)
            rc = node.send(a0, RECENT_ROOT, bytes(31) + b"\x01" + bytes(31) + b"\x02", gas=300_000, expect_ok=None)
            out[f"write_status_{fork}"] = rc["status"]
            if fork == "amsterdam":
                probe = "0x00000000000000000000000000000000000051a7"
                node.rpc("anvil_setCode", probe, "0x4b60005260206000f3")      # SLOTNUM, return it
                node.rpc("evm_mine")
                out["slotnum_on_anvil"] = int.from_bytes(node.call(probe, b""), "big")
        finally:
            node.stop()
    return out


def wallet_case(signature, app_bytes, zeros, execution, state, verify=PCS_PLACEHOLDER):
    """A leanSPHINCS wallet pays and calls the pool. `execution`: the pool call's execution measured on Anvil (without
    the PIOP stub) plus the SENDER frame's entry access and the wallet's VERIFY execution; `state`: its state gas."""
    if signature == "inline":
        c = model.gas_case("leanSPHINCS", True, 0, app_bytes, zeros, verify, common=execution)
    else:
        c = aggregated_signature.aggregated_case(True, 0, app_bytes, zeros, verify, common=execution)
    return dict(shape=f"wallet ({'leanSPHINCS proof frame' if signature == 'inline' else 'leanSPHINCS aggregated by EIP-8288'})",
                standard_ex_state=c["standard_ex_state"], floor_ex_state=c["floor_ex_state"], state=state,
                total=max(c["standard_ex_state"], c["floor_ex_state"]) + state,
                floor_binds=c["floor_ex_state"] > c["standard_ex_state"], frames_rlp_bytes=c["rlp_bytes"],
                validation_budget_used=c.get("validation_budget_used",
                                             3_000 + ECHO_PROOF_LIMIT + 25_000 + PCS_VERIFY_GAS))


def pool_case(nullifiers, tuples, verify_data, settle_data, settle_execution, verify_execution, settle_state,
              protocol_contracts, recent_root_override=None):
    """The pool as tx.sender, paying for itself (EIP-8182 section 5.2 frame grammar, with the leanPCS echo proof frame
    of the leanPCS draft in place of EIP-8182's dep_verify frame). Returns the gas and the validation budget."""
    pool = b"p" * 20
    statement = b"s" * 32
    echo_key = b"k" * 32
    # Echo proof frame: key, msg = statement, proof = statement || ECHO_PIOP || piop_key (84 bytes), as model.py.
    frames = [[3, 0, b"e" * 20, [ECHO_PROOF_LIMIT, 0], 0, echo_key + statement + b"e" * 52 + bytes(32)]]
    expiry_exec = COLD_ACCOUNT_ACCESS + protocol_contracts["expiry_verifier_execution"]
    rr_exec = recent_root_override or (COLD_ACCOUNT_ACCESS +
                                       protocol_contracts[f"recent_root_validation_{tuples}_tuple_execution"])
    frames.append([1, 0, bytes.fromhex(EXPIRY_VERIFIER[2:]), [expiry_exec, 0], 0, b"\x00\x00\x00\x00\x6a\x00\x00\x00"])
    frames.append([1, 0, bytes.fromhex(RECENT_ROOT[2:]), [rr_exec, 0], 0, b"r" * (RECENT_ROOT_TUPLE_BYTES * tuples)])
    verify_limit = WARM_ACCESS + verify_execution
    frames.append([1, 3, b"", [verify_limit, nullifiers * KEYED_NONCE_FIRST_USE_STATE_GAS], 0, verify_data])
    settle_limit = WARM_ACCESS + settle_execution
    frames.append([2, 0, pool, [settle_limit, settle_state], 0, settle_data])
    sizes = [len(model.rlp(f)) for f in frames]
    data_cost = 0
    for f in frames:
        d = f[5]
        data_cost += 4 * (_tokens(d[:64]) + 4 * len(d[64:])) if f[0] == 3 else 4 * _tokens(d)
    keys = model.rlp([b"\xff" * 32] * nullifiers)          # nonce_keys: 32-byte nullifiers, nonce_seq exempt
    nonce_data_cost = 4 * _tokens(keys)
    intrinsic = (FRAME_TX_INTRINSIC_COST + FRAME_TX_PER_FRAME_COST * len(frames) + data_cost + nonce_data_cost
                 + KEYED_NONCE_ACCESS_COST * nullifiers + PCS_STATEMENT_GAS)
    execution = ECHO_PROOF_LIMIT + expiry_exec + rr_exec + verify_limit + settle_limit
    floor = (FRAME_TX_INTRINSIC_COST + FLOOR_GAS_PER_BYTE * (sum(sizes) + len(keys))
             + KEYED_NONCE_ACCESS_COST * nullifiers + PCS_STATEMENT_GAS)
    state = nullifiers * KEYED_NONCE_FIRST_USE_STATE_GAS + settle_state
    prefix = ECHO_PROOF_LIMIT + expiry_exec + rr_exec + verify_limit + PCS_VERIFY_GAS
    return dict(shape="pool pays (EIP-8182 frame grammar, proof as authorization)",
                intrinsic=intrinsic, execution=execution, standard_ex_state=intrinsic + execution,
                floor_ex_state=floor, state=state, total=max(intrinsic + execution, floor) + state,
                floor_binds=floor > intrinsic + execution, frames_rlp_bytes=sizes, nonce_keys_rlp_bytes=len(keys),
                lines=dict(frame_intrinsic=FRAME_TX_INTRINSIC_COST + FRAME_TX_PER_FRAME_COST * len(frames),
                           frame_data=data_cost, nonce_keys_data=nonce_data_cost,
                           keyed_nonce_access=KEYED_NONCE_ACCESS_COST * nullifiers,
                           keyed_nonce_state=nullifiers * KEYED_NONCE_FIRST_USE_STATE_GAS,
                           pcs_statement=PCS_STATEMENT_GAS, echo_proof_frame=ECHO_PROOF_LIMIT,
                           expiry_verify=expiry_exec, recent_root_verify=rr_exec, pool_verify=verify_limit,
                           pool_settle=settle_limit, settle_state=settle_state),
                validation_budget_used=prefix, fits_max_verify_gas=prefix <= MAX_VERIFY_GAS)
