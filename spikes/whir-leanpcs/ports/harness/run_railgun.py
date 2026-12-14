"""Build every RAILGUN variant, run the scenarios on Anvil under Osaka and Amsterdam rules, check behaviour, and write
one JSON record per measured transaction.

Usage: python3 -I run_railgun.py WORK_DIR OUT_DIR [fork ...]
WORK_DIR holds the pinned upstream clone (up/railgun-contract), node_modules (deps/railgun/node_modules) and build
output; OUT_DIR is ports/railgun/raw. See ../README.md.
"""
import json
import os
import sys
import time

sys.dont_write_bytecode = True   # write no __pycache__ next to these files or ../../gas
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from build import Artifacts, forge_build, prepare  # noqa: E402
from evm import Anvil, TxError, RpcError, calldata, encode  # noqa: E402
from railgun import BYPASS, IPFS, Railgun, types  # noqa: E402
from split import CodeInfo, split  # noqa: E402

PORTS = os.path.dirname(HERE)
PATCHES = os.path.join(PORTS, "railgun", "patches")
STEPS = ["1-keccak-tree-and-commitments", "2-leanpcs-check", "4-ml-kem-note-delivery",
         "5-recent-roots-and-keyed-nonces"]
VARIANTS = [
    # name, patches applied in order, flags
    ("original", [], {}),
    ("original-groth16-removed", ["measure-groth16-removed"], {"groth16_removed": True}),
    ("1-keccak", STEPS[:1], {"keccak": True}),
    ("2-leanpcs", STEPS[:2], {"keccak": True, "leanpcs": True}),
    ("4-ml-kem", STEPS[:3], {"keccak": True, "leanpcs": True, "mlkem": True}),
    ("5-recent-roots", STEPS[:4], {"keccak": True, "leanpcs": True, "mlkem": True, "recent_roots": True}),
]
SHAPES = [(1, 2), (2, 2), (2, 3)]
FOUNDRY_TOML = """[profile.default]
src = "contracts"
out = "out"
libs = ["node_modules"]
solc_version = "0.8.17"
optimizer = true
optimizer_runs = 200
via_ir = false
evm_version = "london"
ast = true
build_info = true
auto_detect_remappings = false
remappings = ["@openzeppelin/=node_modules/@openzeppelin/"]

[lint]
lint_on_build = false
"""
FILES = ["contracts/logic/RailgunSmartWallet.sol", "contracts/proxy/Proxy.sol", "contracts/proxy/ProxyAdmin.sol",
         "contracts/teststubs/TokenStubs.sol", "contracts/port/PcsVerifierStub.sol"]
PARTS = {"Verifier.verify": "proof_check", "Verifier.verifyProof": "proof_check", "Snark.verify": "proof_check",
         "Snark.negate": "proof_check", "Snark.add": "proof_check", "Snark.scalarMul": "proof_check",
         "Snark.pairing": "proof_check", "Commitments.hashLeftRight": "tree_hashing",
         "Commitments.insertLeaves": "tree_other", "Commitments.newTree": "tree_other",
         "RailgunLogic.hashCommitment": "commitment_hashing"}
RECENT_ROOT = "0x8272D9679689Ea2f307140CdF9002D27dC00Ffff"
RECENT_ROOT_CODE = ("0x346100ba57366040146100c05736604836066100ba5780156100ba5761048081116100ba574b60005b6020810135"
                    "60c01c828110156100ba5780830361200011156100ba577f8f42481679c8e6fefa040974b3c905e0ce3f2e464ba93acdb0"
                    "74a41181617efc60005260488260203760686000207fbdc897da2177d260ff5f4be5d4b2aad43f89c3347a305b584fa5a2"
                    "546d053daa60005290611fff1660c01b60405260486000205414156100ba5760480182811061002857005b60006000fd5b"
                    "33600052602060006020376034600c20807f8f42481679c8e6fefa040974b3c905e0ce3f2e464ba93acdb074a41181617e"
                    "fc6040524b606852606052602060206088376068604020817fbdc897da2177d260ff5f4be5d4b2aad43f89c3347a305b58"
                    "4fa5a2546d053daa60a852611fff4b1660d05260c852604860a8205500")
WARM_SHIELDS, WARM_NOTES, WARM_TRANSFERS = 10, 100, 20


def build_all(work):
    out = {}
    up = os.path.join(work, "up", "railgun-contract")
    nm = os.path.join(work, "deps", "railgun", "node_modules")
    stub = os.path.join(PORTS, "railgun", "src", "PcsVerifierStub.sol")
    for name, patches, flags in VARIANTS:
        bdir = os.path.join(work, "build", "railgun", name)
        prepare(bdir, up, ["contracts"], [os.path.join(PATCHES, p + ".patch") for p in patches],
                [(stub, "contracts/port/PcsVerifierStub.sol")], nm, FOUNDRY_TOML)
        t = time.time()
        forge_build(bdir, FILES, os.path.join(work, "forge-home"))
        print(f"built {name} in {time.time() - t:.0f}s", flush=True)
        out[name] = Artifacts(bdir)
    return out


def ciphertext_calldata(flags, tx):
    """Calldata gas (4 a zero byte, 16 otherwise) of the ABI-encoded note ciphertexts of a transaction."""
    data = encode([types(flags)["ct"] + "[]"], [tx[4][6]])
    return sum(4 if b == 0 else 16 for b in data), len(data)


def proof_calldata(flags, tx):
    data = encode(["bytes" if flags.get("leanpcs") else "((uint256,uint256),(uint256[2],uint256[2]),(uint256,uint256))"],
                  [tx[0]])
    return sum(4 if b == 0 else 16 for b in data), len(data)


def reverts_with(node, frm, to, data, text):
    try:
        node.call(to, data, frm)
    except RpcError as e:
        return text in json.dumps(e.err)
    return False


class Run:
    def __init__(self, work, art, name, flags, fork, port, poseidon):
        self.work, self.art, self.name, self.flags, self.fork = work, art, name, flags, fork
        self.node = Anvil(fork, port, os.path.join(work, "anvil-home"))
        try:
            self.nm = os.path.join(work, "deps", "railgun", "node_modules")
            self.rg = Railgun(self.node, art, flags, self.nm)
            if flags.get("recent_roots"):
                self.node.rpc("anvil_setCode", RECENT_ROOT, RECENT_ROOT_CODE)
            self.rg.deploy(poseidon)
            self.info = CodeInfo(art, self.rg.roles)
        except BaseException:
            self.node.stop()
            raise

    def measured(self, label, data, scenario, shape, extra):
        n, rg = self.node, self.rg
        leaf_before = rg.next_leaf()
        if self.flags.get("recent_roots"):
            # Anvil's SLOTNUM is always 0, so every root goes to ring index 0. Fresh: that entry is empty, as in a pool
            # whose root ring has not wrapped yet; steady: it holds an older root (the ring has wrapped).
            key = self.recent_root_key()
            if scenario == "fresh":
                n.rpc("anvil_setStorageAt", RECENT_ROOT, key, "0x" + "00" * 32)
            else:
                assert int(n.rpc("eth_getStorageAt", RECENT_ROOT, key, "latest"), 16) != 0
        rc = n.send(BYPASS, rg.proxy, data)
        tx = n.rpc("eth_getTransactionByHash", rc["transactionHash"])
        logs, calls = n.trace(rc["transactionHash"])
        parts, detail = split(logs, calls, tx, rc, self.fork, self.info, lambda fn: PARTS.get(fn, "other"),
                              lambda a: True)
        top = sorted(detail.pop("functions").items(), key=lambda x: -x[1])
        rec = dict(protocol="railgun", variant=self.name, fork=self.fork, scenario=scenario, operation=label,
                   shape=list(shape), leaf_index_before=leaf_before, tx_hash=rc["transactionHash"],
                   gas_used=int(rc["gasUsed"], 16), status=rc["status"], log_count=len(rc["logs"]),
                   log_data_bytes=sum(len(lg["data"]) // 2 - 1 for lg in rc["logs"]), parts=parts, detail=detail,
                   functions=dict(top), **extra)
        return rec

    def recent_root_key(self):
        # The storage key the write operation of EIP-8272 uses for this pool's tree 0 at slot 0 (index 0).
        from evm import keccak256
        dom_s = keccak256(b"RECENT_ROOT_STORAGE")
        source = keccak256(bytes.fromhex(self.rg.proxy[2:]) + (0).to_bytes(32, "big"))
        return "0x" + keccak256(dom_s + source + (0).to_bytes(8, "big")).hex()

    def transfer(self, nin, nout, scenario, measure=True):
        rg = self.rg
        tx, info = rg.transaction(nin, nout)
        data = rg.transact_data([tx])
        if not measure:
            self.node.send(BYPASS, rg.proxy, data)
            rg.apply(info)
            return None, tx, info
        ct_gas, ct_bytes = ciphertext_calldata(self.flags, tx)
        pf_gas, pf_bytes = proof_calldata(self.flags, tx)
        rec = self.measured(f"transfer {nin}x{nout}", data, scenario, (nin, nout),
                            dict(ciphertext_calldata_gas=ct_gas, ciphertext_abi_bytes=ct_bytes,
                                 proof_calldata_gas=pf_gas, proof_abi_bytes=pf_bytes))
        rg.apply(info)
        return rec, tx, info

    def checks(self, tx, info):
        """After a measured transfer: the tree root, double spends, unknown roots, and an unshield's balances."""
        n, rg, out = self.node, self.rg, {}
        out["root_matches_offchain_tree"] = rg.merkle_root() == rg.tree.root()
        # Spend a fresh note with one of the nullifiers just used.
        again, _ = rg.transaction(1, 2, nullifiers=[info["nullifiers"][0]], consume=False)
        if not self.flags.get("recent_roots"):
            out["spent_nullifier_refused"] = reverts_with(n, BYPASS, rg.proxy, rg.transact_data([again]),
                                                          "Note already spent")
            bad, _ = rg.transaction(1, 2, root=12345, consume=False)
            out["unknown_root_refused"] = reverts_with(n, BYPASS, rg.proxy, rg.transact_data([bad]),
                                                       "Invalid Merkle Root")
        else:
            try:
                n.call(rg.proxy, rg.transact_data([again]), BYPASS)
                out["spent_nullifier_refused"] = "not by the contract: keyed nonces refuse it before execution"
            except RpcError:
                out["spent_nullifier_refused"] = "unexpected revert"
        # Unshield one of the new notes to a fresh address and check every balance.
        self.unshields = getattr(self, "unshields", 0) + 1
        recipient = "0x" + (0xA11CE000 + self.unshields).to_bytes(20, "big").hex()
        pool0, tre0 = rg.balance(rg.proxy), rg.balance(rg.treasury)
        utx, uinfo = rg.transaction(1, 2, unshield=recipient)
        n.send(BYPASS, rg.proxy, rg.transact_data([utx]))
        rg.apply(uinfo)
        value = uinfo["values"][-1]
        base = value - value * 25 // 10_000
        out["unshield_balances"] = (rg.balance(recipient) == base and rg.balance(rg.treasury) - tre0 == value - base
                                    and pool0 - rg.balance(rg.proxy) == value)
        out["root_matches_after_unshield"] = rg.merkle_root() == rg.tree.root()
        return out

    def stop(self):
        self.node.stop()


def scenario_fresh(work, art, name, flags, fork, port, poseidon):
    recs = []
    for nin, nout in SHAPES:
        run = Run(work, art, name, flags, fork, port, poseidon)
        try:
            rc, _ = run.rg.shield([10 ** 18] * nin)
            pool, tre = run.rg.balance(run.rg.proxy), run.rg.balance(run.rg.treasury)
            shield_ok = pool == sum(v for _, v in run.rg.notes) and tre == nin * 10 ** 18 - pool
            rec, tx, info = run.transfer(nin, nout, "fresh")
            rec["checks"] = dict(shield_balances=shield_ok, **run.checks(tx, info))
            recs.append(rec)
            print(f"  {fork} {name} fresh {nin}x{nout}: {rec['gas_used']} {rec['checks']}", flush=True)
        finally:
            run.stop()
    return recs


def scenario_steady(work, art, name, flags, fork, port, poseidon):
    recs = []
    run = Run(work, art, name, flags, fork, port, poseidon)
    try:
        for _ in range(WARM_SHIELDS):
            run.rg.shield([10 ** 18] * WARM_NOTES)
        for _ in range(WARM_TRANSFERS):
            run.transfer(2, 2, "warm-up", measure=False)
        warm = dict(shields=WARM_SHIELDS, notes_per_shield=WARM_NOTES, transfers_2x2=WARM_TRANSFERS,
                    leaves=run.rg.next_leaf())
        for nin, nout in SHAPES:
            # Spend notes shielded long ago (from the warm-up), as a mature pool's users do.
            rec, tx, info = run.transfer(nin, nout, "steady")
            rec["warm_up"] = warm
            rec["checks"] = run.checks(tx, info)
            recs.append(rec)
            print(f"  {fork} {name} steady {nin}x{nout}: {rec['gas_used']} leaf {rec['leaf_index_before']} "
                  f"{rec['checks']}", flush=True)
    finally:
        run.stop()
    return recs


def main():
    work, out_dir = sys.argv[1], sys.argv[2]
    forks = sys.argv[3:] or ["osaka", "amsterdam"]
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(work, "poseidon.json")) as f:
        poseidon = json.load(f)
    arts = build_all(work)
    port = 18700
    for fork in forks:
        for name, _, flags in VARIANTS:
            if flags.get("recent_roots") and fork != "amsterdam":
                print(f"  skip {name} under {fork}: the EIP-8272 contract needs SLOTNUM, not defined before Amsterdam")
                continue
            recs = []
            port += 1
            recs += scenario_fresh(work, arts[name], name, flags, fork, port, poseidon)
            port += 1
            recs += scenario_steady(work, arts[name], name, flags, fork, port, poseidon)
            with open(os.path.join(out_dir, f"{fork}-{name}.json"), "w") as f:
                json.dump(recs, f, indent=1, sort_keys=True)
                f.write("\n")


if __name__ == "__main__":
    main()
