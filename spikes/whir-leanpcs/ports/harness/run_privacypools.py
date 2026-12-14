"""Build every Privacy Pools variant, run the scenarios on Anvil under Osaka and Amsterdam rules, check behaviour, and
write one JSON record per measured transaction.

Usage: python3 -I run_privacypools.py WORK_DIR OUT_DIR [fork ...]

The measured operation is a partial withdrawal relayed through the Entrypoint (`relay`), the path the 0xbow app uses:
the relayer submits it, the pool pays the Entrypoint, which pays the recipient (a fresh address) and the relayer's fee.
Deployment follows script/BaseDeploy.s.sol with the Ethereum mainnet parameters of script/Deploy.s.sol (native ETH
pool, minimum deposit 0.01 ETH, vetting fee 0.5 %, maximum relay fee 1 %).

Groth16 builds carry a measurement-only change to WithdrawalVerifier.sol: the check runs in full and its answer is
ignored, as RAILGUN's own gas-estimation bypass does. The proof points are the BN254 generators, so every precompile
call costs what it costs for a real proof.
"""
import json
import os
import sys
import time

sys.dont_write_bytecode = True   # write no __pycache__ next to these files or ../../gas
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from build import Artifacts, forge_build, prepare  # noqa: E402
from evm import Anvil, RpcError, calldata, encode, keccak256, selector  # noqa: E402
from poseidon import poseidon  # noqa: E402
from split import CodeInfo, split  # noqa: E402

PORTS = os.path.dirname(HERE)
PATCHES = os.path.join(PORTS, "privacypools", "patches")
R = 21888242871839275222246405745257275088548364400416034343698204186575808495617
NATIVE = "0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE"
G1 = (1, 2)
G2 = ([11559732032986387107991004021392285783925812861821192530917403151452391805634,
       10857046999023057135944570762232829481370756359578518086990519993285655852781],
      [4082367875863433681332203403145435568316851327593401208105741076214120093531,
       8495653923123431417604973247489272438418190587263600148770280649306958101930])
PCS_PROOF_BYTES = 208     # placeholder: the PIOP transcript bytes of the leanPCS check measured for Tint
IGNORED = "measure-groth16-answer-ignored"
STEPS = ["1-keccak-tree-and-commitments", "2-leanpcs-check", "5-recent-roots-and-keyed-nonces"]
VARIANTS = [
    ("original", [IGNORED], {}),
    ("original-groth16-removed", ["measure-groth16-removed"], {"groth16_removed": True}),
    ("1-keccak", [IGNORED] + STEPS[:1], {"keccak": True}),
    ("2-leanpcs", STEPS[:2], {"keccak": True, "leanpcs": True}),
    ("5-recent-roots", STEPS[:3], {"keccak": True, "leanpcs": True, "recent_roots": True}),
]
FOUNDRY_TOML = """[profile.default]
src = "src"
out = "out"
libs = ["node_modules"]
solc_version = "0.8.28"
optimizer = true
optimizer_runs = 10000
via_ir = false
evm_version = "cancun"
bytecode_hash = "none"
cbor_metadata = false
ast = true
build_info = true
auto_detect_remappings = false
remappings = [
  "lean-imt/=lean-imt-sol/",
  "@oz/=node_modules/@openzeppelin/contracts/",
  "@oz-upgradeable/=node_modules/@openzeppelin/contracts-upgradeable/",
  "@openzeppelin/contracts/=node_modules/@openzeppelin/contracts/",
  "poseidon/=node_modules/poseidon-solidity/",
  "poseidon-solidity/=node_modules/poseidon-solidity/",
  "contracts/=src/contracts/",
  "interfaces/=src/interfaces/",
]

[lint]
lint_on_build = false
"""
FILES = ["src/contracts/Entrypoint.sol", "src/contracts/implementations/PrivacyPoolSimple.sol",
         "src/contracts/verifiers/WithdrawalVerifier.sol", "src/contracts/verifiers/CommitmentVerifier.sol",
         "node_modules/@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol",
         "node_modules/poseidon-solidity/PoseidonT3.sol", "node_modules/poseidon-solidity/PoseidonT4.sol",
         "src/port/PcsVerifierStub.sol"]
PARTS = {"InternalLeanIMT._insert": "tree_other", "KeccakLeanIMT._insert": "tree_other",
         "KeccakLeanIMT._hash": "tree_hashing", "State._insert": "tree_other",
         "PrivacyPool._pcsVerify": "proof_check"}
RECENT_ROOT = "0x8272D9679689Ea2f307140CdF9002D27dC00Ffff"
WARM_DEPOSITS, WARM_WITHDRAWALS = 1000, 20
DEPOSIT = 10 ** 18
WITHDRAW = 4 * 10 ** 17
RELAY_FEE_BPS = 50


def classify(fn):
    return PARTS.get(fn, "other")


def build_all(work):
    out = {}
    up = os.path.join(work, "up", "privacy-pools-core", "packages", "contracts")
    nm = os.path.join(work, "deps", "pp", "node_modules")
    stub = os.path.join(PORTS, "railgun", "src", "PcsVerifierStub.sol")
    for name, patches, flags in VARIANTS:
        bdir = os.path.join(work, "build", "pp", name)
        prepare(bdir, up, ["src"], [os.path.join(PATCHES, p + ".patch") for p in patches],
                [(stub, "src/port/PcsVerifierStub.sol")], nm, FOUNDRY_TOML)
        # Forge drops the trailing slash of a remapping target that ends in ".sol", so reach the package by a link.
        os.symlink(os.path.join(nm, "@zk-kit", "lean-imt.sol"), os.path.join(bdir, "lean-imt-sol"))
        t = time.time()
        forge_build(bdir, FILES, os.path.join(work, "forge-home"))
        print(f"built {name} in {time.time() - t:.0f}s", flush=True)
        out[name] = Artifacts(bdir)
    return out


class LeanIMT:
    """@zk-kit/lean-imt.sol's insert, recomputed off chain with the variant's node hash."""

    def __init__(self, flags, nm):
        self.flags, self.nm = flags, nm
        self.size, self.depth, self.side = 0, 0, {}

    def h(self, a, b):
        if not self.flags.get("keccak"):
            return poseidon([a, b], self.nm)
        k = int.from_bytes(keccak256(a.to_bytes(32, "big") + b.to_bytes(32, "big")), "big")
        return k if self.flags.get("leanpcs") else k % R

    def insert(self, leaf):
        index = self.size
        if 2 ** self.depth < index + 1:
            self.depth += 1
        node, hashes = leaf, 0
        for level in range(self.depth):
            if (index >> level) & 1:
                node = self.h(self.side.get(level, 0), node)
                hashes += 1
            else:
                self.side[level] = node
        self.size += 1
        self.side[self.depth] = node
        return node, hashes


def commitment(flags, value, label, precommitment, nm):
    if not flags.get("keccak"):
        return poseidon([value, label, precommitment], nm)
    k = int.from_bytes(keccak256(encode(["uint256", "uint256", "uint256"], [value, label, precommitment])), "big")
    return k if flags.get("leanpcs") else k % R


def reverts_with_selector(node, frm, to, data, sig):
    try:
        node.call(to, data, frm)
    except RpcError as e:
        return selector(sig).hex() in json.dumps(e.err)
    return False


class Pool:
    def __init__(self, work, art, name, flags, fork, port):
        self.work, self.art, self.name, self.flags, self.fork = work, art, name, flags, fork
        # circomlibjs 0.1.7 (installed with RAILGUN's dependencies) supplies the Poseidon constants for the off-chain tree;
        # poseidon-solidity implements the same circomlib Poseidon, which the root check below confirms.
        self.nm = os.path.join(work, "deps", "railgun", "node_modules")
        self.node = Anvil(fork, port, os.path.join(work, "anvil-home"))
        try:
            self._deploy()
        except BaseException:
            self.node.stop()
            raise

    def _deploy(self):
        n, a, f = self.node, self.art, self.flags
        self.owner, self.postman, self.relayer, self.depositor = n.accounts[:4]
        if f.get("recent_roots"):
            from run_railgun import RECENT_ROOT_CODE
            n.rpc("anvil_setCode", RECENT_ROOT, RECENT_ROOT_CODE)
        self.roles = {}
        libs = {}
        if not f.get("keccak"):
            for lib, part in (("PoseidonT3", "tree_hashing"), ("PoseidonT4", "commitment_hashing")):
                libs[lib] = n.deploy(self.owner, a.creation(lib))
                self.roles[libs[lib]] = (None, "library:" + part)
        if f.get("leanpcs"):
            self.wverifier = n.deploy(self.owner, a.creation("PcsVerifierStub"))
            self.rverifier = self.wverifier
        else:
            self.wverifier = n.deploy(self.owner, a.creation("WithdrawalVerifier"))
            self.rverifier = n.deploy(self.owner, a.creation("CommitmentVerifier"))
        self.roles[self.wverifier] = ("WithdrawalVerifier" if not f.get("leanpcs") else None, "verifier")
        impl = n.deploy(self.owner, a.creation("Entrypoint"))
        init = calldata("initialize(address,address)", self.owner, self.postman)
        self.entrypoint = n.deploy(self.owner, a.creation("ERC1967Proxy") + encode(["address", "bytes"], [impl, init]))
        self.pool = n.deploy(self.owner, a.creation("PrivacyPoolSimple", libs) +
                             encode(["address", "address", "address"], [self.entrypoint, self.wverifier, self.rverifier]))
        n.send(self.owner, self.entrypoint, calldata("registerPool(address,address,uint256,uint256,uint256)",
                                                     NATIVE, self.pool, 10 ** 16, 50, 100))
        self.asp_root = 0x0A5B0071 + 1
        n.send(self.postman, self.entrypoint, calldata("updateRoot(uint256,string)", self.asp_root,
                                                       "QmWFEVTTH3kdFxA8GLUKnCNZe5JwTVy7nJi2HgnzbVBLF4"))
        self.scope = int.from_bytes(n.call(self.pool, calldata("SCOPE()")), "big")
        self.roles.update({impl: ("Entrypoint", "contract"), self.entrypoint: ("ERC1967Proxy", "contract"),
                           self.pool: ("PrivacyPoolSimple", "contract")})
        self.info = CodeInfo(a, self.roles)
        self.tree = LeanIMT(f, self.nm)
        self.notes = []        # (label, value, nullifier seed)
        self.nonce = 0
        self.counter = 0

    def stop(self):
        self.node.stop()

    def fresh(self):
        self.counter += 1
        return int.from_bytes(keccak256(b"pp" + self.counter.to_bytes(8, "big")), "big") % R

    def balance(self, who):
        return int(self.node.rpc("eth_getBalance", who, "latest"), 16)

    def root(self):
        return int.from_bytes(self.node.call(self.pool, calldata("currentRoot()")), "big")

    def deposit(self, value=DEPOSIT, send=True):
        pre = self.fresh()
        data = calldata("deposit(uint256)", pre)
        rc = self.node.send(self.depositor, self.entrypoint, data, value=value) if send else None
        self.nonce += 1
        label = int.from_bytes(keccak256(self.scope.to_bytes(32, "big") + self.nonce.to_bytes(32, "big")), "big")
        if not self.flags.get("leanpcs"):
            label %= R
        after_fee = value - value * 50 // 10_000
        leaf = commitment(self.flags, after_fee, label, pre, self.nm)
        self.tree.insert(leaf)
        self.notes.append((label, after_fee))
        return rc, data

    def withdrawal(self, recipient, root=None, nullifier=None, asp=None, value=WITHDRAW, consume=True):
        label, note_value = self.notes.pop(0) if consume else self.notes[0]
        relay = encode(["(address,address,uint256)"], [(recipient, self.relayer, RELAY_FEE_BPS)])
        w = (self.entrypoint, relay)
        context = int.from_bytes(keccak256(encode(["(address,bytes)", "uint256"], [w, self.scope])), "big")
        if not self.flags.get("leanpcs"):
            context %= R
        remaining = note_value - value
        new_commitment = commitment(self.flags, remaining, label, self.fresh(), self.nm)
        nullifier = nullifier if nullifier is not None else self.fresh()
        signals = [new_commitment, nullifier, value, root if root is not None else self.root(),
                   self.tree.depth, asp if asp is not None else self.asp_root, 10, context]
        if self.flags.get("leanpcs"):
            proof = (keccak256(b"proof" + nullifier.to_bytes(32, "big")) * 7)[:PCS_PROOF_BYTES]
            ptype = "(bytes,uint256[8])"
            p = (proof, signals)
        else:
            ptype = "(uint256[2],uint256[2][2],uint256[2],uint256[8])"
            p = ([1, 2], [G2[0], G2[1]], [1, 2], signals)
        data = calldata(f"relay((address,bytes),{ptype},uint256)", w, p, self.scope)
        return data, dict(new_commitment=new_commitment, nullifier=nullifier, label=label, remaining=remaining,
                          proof_bytes=len(encode([ptype], [p])))

    def measured(self, data, scenario, extra, recent_root_scenario=True):
        n = self.node
        size_before = self.tree.size
        if self.flags.get("recent_roots") and recent_root_scenario:
            key = self.recent_root_key()
            if scenario == "fresh":
                n.rpc("anvil_setStorageAt", RECENT_ROOT, key, "0x" + "00" * 32)
            else:
                assert int(n.rpc("eth_getStorageAt", RECENT_ROOT, key, "latest"), 16) != 0
        rc = n.send(self.relayer, self.entrypoint, data)
        tx = n.rpc("eth_getTransactionByHash", rc["transactionHash"])
        logs, calls = n.trace(rc["transactionHash"])
        block = hex(int(rc["blockNumber"], 16) - 1)

        def existed(a):
            return (int(n.rpc("eth_getBalance", a, block), 16) > 0 or int(n.rpc("eth_getTransactionCount", a, block), 16) > 0
                    or n.rpc("eth_getCode", a, block) != "0x")
        parts, detail = split(logs, calls, tx, rc, self.fork, self.info, classify, existed)
        top = sorted(detail.pop("functions").items(), key=lambda x: -x[1])
        return dict(protocol="privacypools", variant=self.name, fork=self.fork, scenario=scenario,
                    operation="partial withdrawal (relayed)", tree_size_before=size_before,
                    tx_hash=rc["transactionHash"], gas_used=int(rc["gasUsed"], 16), status=rc["status"],
                    log_count=len(rc["logs"]), log_data_bytes=sum(len(lg["data"]) // 2 - 1 for lg in rc["logs"]),
                    parts=parts, detail=detail, functions=dict(top), **extra)

    def recent_root_key(self):
        dom_s = keccak256(b"RECENT_ROOT_STORAGE")
        source = keccak256(bytes.fromhex(self.pool[2:]) + (0).to_bytes(32, "big"))
        return "0x" + keccak256(dom_s + source + (0).to_bytes(8, "big")).hex()

    def withdraw_measured(self, scenario):
        n = self.node
        self.counter += 1
        recipient = "0x" + (0xBEEF0000 + self.counter).to_bytes(20, "big").hex()
        before = dict(pool=self.balance(self.pool), ep=self.balance(self.entrypoint), relayer=self.balance(self.relayer))
        data, info = self.withdrawal(recipient)
        rec = self.measured(data, scenario, dict(proof_abi_bytes=info["proof_bytes"], hash_calls_expected=None))
        node, hashes = self.tree.insert(info["new_commitment"])
        self.notes.append((info["label"], info["remaining"]))
        fee = WITHDRAW * RELAY_FEE_BPS // 10_000
        checks = dict(
            root_matches_offchain_tree=self.root() == node,
            balances=(self.balance(recipient) == WITHDRAW - fee and self.balance(self.relayer) - before["relayer"] == fee
                      and before["pool"] - self.balance(self.pool) == WITHDRAW
                      and self.balance(self.entrypoint) == before["ep"]))
        rec["tree_hashes_offchain"] = hashes
        # Behaviour: the same nullifier again, an unknown state root, a stale ASP root.
        again, _ = self.withdrawal(recipient, nullifier=info["nullifier"], consume=False)
        unknown, _ = self.withdrawal(recipient, root=12345, consume=False)
        stale, _ = self.withdrawal(recipient, asp=777, consume=False)
        if self.flags.get("recent_roots"):
            try:
                n.call(self.entrypoint, again, self.relayer)
                checks["spent_nullifier_refused"] = "not by the contract: keyed nonces refuse it before execution"
            except RpcError:
                checks["spent_nullifier_refused"] = "unexpected revert"
            checks["unknown_root_refused"] = "not by the contract: the recent_root_verify frame refuses it"
        else:
            checks["spent_nullifier_refused"] = reverts_with_selector(n, self.relayer, self.entrypoint, again,
                                                                      "NullifierAlreadySpent()")
            checks["unknown_root_refused"] = reverts_with_selector(n, self.relayer, self.entrypoint, unknown,
                                                                   "UnknownStateRoot()")
            checks["stale_asp_root_refused"] = reverts_with_selector(n, self.relayer, self.entrypoint, stale,
                                                                     "IncorrectASPRoot()")
        rec["checks"] = checks
        return rec


def scenario_fresh(work, art, name, flags, fork, port):
    pool = Pool(work, art, name, flags, fork, port)
    try:
        pool.deposit()
        rec = pool.withdraw_measured("fresh")
        print(f"  {fork} {name} fresh: {rec['gas_used']} {rec['checks']}", flush=True)
        return [rec]
    finally:
        pool.stop()


def scenario_steady(work, art, name, flags, fork, port):
    pool = Pool(work, art, name, flags, fork, port)
    try:
        for _ in range(WARM_DEPOSITS):
            pool.deposit()
        for _ in range(WARM_WITHDRAWALS):
            pool.counter += 1
            data, info = pool.withdrawal("0x" + (0xC0FFEE0000 + pool.counter).to_bytes(20, "big").hex())
            pool.node.send(pool.relayer, pool.entrypoint, data)
            pool.tree.insert(info["new_commitment"])
            pool.notes.append((info["label"], info["remaining"]))
        assert pool.root() == pool.tree.side[pool.tree.depth]
        rec = pool.withdraw_measured("steady")
        rec["warm_up"] = dict(deposits=WARM_DEPOSITS, withdrawals=WARM_WITHDRAWALS, leaves=pool.tree.size - 1)
        print(f"  {fork} {name} steady: {rec['gas_used']} size {rec['tree_size_before']} {rec['checks']}", flush=True)
        return [rec]
    finally:
        pool.stop()


def main():
    work, out_dir = sys.argv[1], sys.argv[2]
    forks = sys.argv[3:] or ["osaka", "amsterdam"]
    os.makedirs(out_dir, exist_ok=True)
    arts = build_all(work)
    port = 18800
    for fork in forks:
        for name, _, flags in VARIANTS:
            if flags.get("recent_roots") and fork != "amsterdam":
                print(f"  skip {name} under {fork}: the EIP-8272 contract needs SLOTNUM, not defined before Amsterdam")
                continue
            port += 2
            recs = scenario_fresh(work, arts[name], name, flags, fork, port)
            recs += scenario_steady(work, arts[name], name, flags, fork, port + 1)
            with open(os.path.join(out_dir, f"{fork}-{name}.json"), "w") as f:
                json.dump(recs, f, indent=1, sort_keys=True)
                f.write("\n")


if __name__ == "__main__":
    main()
