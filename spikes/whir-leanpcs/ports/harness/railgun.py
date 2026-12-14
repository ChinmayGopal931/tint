"""RAILGUN (Railgun-Privacy/contract) on a local Anvil: deploy, shield, private transfers, and the checks that the
contracts still behave like the protocol. Works for the original contracts and for every step of the port; `flags`
says which checklist items a build includes.

The original verifier runs the Groth16 check in full and then, because the transaction comes from
0x000000000000000000000000000000000000dEaD, returns true whatever the pairing result (RAILGUN's own gas-estimation
bypass, Verifier.sol). The proof points and verifying-key points are valid BN254 points (the group generators), so every
precompile call costs what it costs for a real proof; the pairing simply returns false and the bypass ignores it.
"""
import random

from evm import addr, calldata, encode, keccak256

R = 21888242871839275222246405745257275088548364400416034343698204186575808495617
BYPASS = "0x000000000000000000000000000000000000dead"
G1 = (1, 2)
G2 = ([11559732032986387107991004021392285783925812861821192530917403151452391805634,
       10857046999023057135944570762232829481370756359578518086990519993285655852781],
      [4082367875863433681332203403145435568316851327593401208105741076214120093531,
       8495653923123431417604973247489272438418190587263600148770280649306958101930])
IPFS = {(1, 1): "QmbL79udF5fLb3yn4FsXzT9fTo5A6urwhM9UGS9f3nUJp4",  # helpers/logic/artifactsIPFSHashes.ts
        (1, 2): "QmWFEVTTH3kdFxA8GLUKnCNZe5JwTVy7nJi2HgnzbVBLF4",
        (2, 2): "QmP5DgR8k6WyPsayRr172YCUg9NQHFC377FQS9C9J8fuWx",
        (2, 3): "QmTjRNAmvNx6p3rNJXmLdifygGTbxnwgj2wSJBBCVi2y1F"}
TREE_DEPTH = 16
KEM_CIPHERTEXT = 1088          # ML-KEM-768 ciphertext (FIPS 203)
ANNOTATION = 48                # helpers/logic/note.ts: AES-CTR IV (16) + 32 encrypted bytes
SENDER_SECRET = 32             # port: the KEM shared secret, encrypted to the sender's own viewing key
PCS_PROOF_BYTES = 208          # placeholder: the PIOP transcript bytes of the leanPCS check measured for Tint

TOKEN_DATA = "(uint8,address,uint256)"
PREIMAGE = f"(bytes32,{TOKEN_DATA},uint120)"
SHIELD_CT = "(bytes32[3],bytes32)"
SHIELD_CT_KEM = "(bytes32[3],bytes)"
CT = "(bytes32[4],bytes32,bytes32,bytes,bytes)"
CT_KEM = "(bytes32[4],bytes,bytes,bytes)"
G16 = "((uint256,uint256),(uint256[2],uint256[2]),(uint256,uint256))"


def types(flags):
    ct = CT_KEM if flags.get("mlkem") else CT
    proof = "bytes" if flags.get("leanpcs") else G16
    bound = f"(uint16,uint72,uint8,uint64,address,bytes32,{ct}[])"
    tx = f"({proof},bytes32,bytes32[],bytes32[],{bound},{PREIMAGE})"
    shield = f"({PREIMAGE},{SHIELD_CT_KEM if flags.get('mlkem') else SHIELD_CT})"
    return dict(tx=tx, shield=shield, bound=bound, ct=ct)


class Rng:
    def __init__(self, seed):
        self.r = random.Random(seed)

    def field(self):
        return self.r.randrange(1, R)

    def b32(self):
        return self.r.randbytes(32)

    def bytes(self, n):
        return self.r.randbytes(n)


def hash_pair(flags, left, right, nm):
    """The tree's node hash: Poseidon (original), Keccak-256 reduced into the BN254 field while the Groth16 check is
    still in place (item 1 alone), plain Keccak-256 once the leanPCS check replaces it (item 2)."""
    if not flags.get("keccak"):
        from poseidon import poseidon
        return poseidon([left, right], nm)
    k = int.from_bytes(keccak256(left.to_bytes(32, "big") + right.to_bytes(32, "big")), "big")
    return k if flags.get("leanpcs") else k % R


def hash_commitment(flags, npk, token_id, value, nm):
    if not flags.get("keccak"):
        from poseidon import poseidon
        return poseidon([npk, token_id, value], nm)
    k = int.from_bytes(keccak256(b"".join(x.to_bytes(32, "big") for x in (npk, token_id, value))), "big")
    return k if flags.get("leanpcs") else k % R


ZERO_VALUE = int.from_bytes(keccak256(b"Railgun"), "big") % R


class Tree:
    """RAILGUN's depth-16 batch incremental tree, recomputed off chain."""

    def __init__(self, flags, nm):
        self.flags, self.nm, self.leaves = flags, nm, []
        self.zeros = [ZERO_VALUE]
        for _ in range(TREE_DEPTH):
            self.zeros.append(hash_pair(flags, self.zeros[-1], self.zeros[-1], nm))

    def root(self):
        level = list(self.leaves)
        for d in range(TREE_DEPTH):
            if len(level) % 2:
                level.append(self.zeros[d])
            level = [hash_pair(self.flags, level[k], level[k + 1], self.nm) for k in range(0, len(level), 2)]
            if not level:
                level = [self.zeros[d + 1]]
        return level[0] if level else self.zeros[TREE_DEPTH]


class Railgun:
    def __init__(self, node, art, flags, nm, seed=1):
        self.node, self.art, self.flags, self.nm = node, art, flags, nm
        self.t = types(flags)
        self.rng = Rng(seed)
        self.owner, self.user, self.treasury = node.accounts[0], node.accounts[1], node.accounts[2]
        self.tree = Tree(flags, nm)
        self.notes = []            # (leaf index, value) of unspent shielded notes
        self.roles = {}

    # ---- deployment -------------------------------------------------------------------------------------------------
    def deploy(self, poseidon_code):
        n, a = self.node, self.art
        libs = {}
        if not self.flags.get("keccak"):
            libs["PoseidonT3"] = n.deploy(self.owner, bytes.fromhex(poseidon_code["PoseidonT3"][2:]))
            libs["PoseidonT4"] = n.deploy(self.owner, bytes.fromhex(poseidon_code["PoseidonT4"][2:]))
            self.roles[libs["PoseidonT3"]] = (None, "library:tree_hashing")
            self.roles[libs["PoseidonT4"]] = (None, "library:commitment_hashing")
        self.impl = n.deploy(self.owner, a.creation("RailgunSmartWallet", libs))
        self.admin = n.deploy(self.owner, a.creation("ProxyAdmin") + encode(["address"], [self.owner]))
        self.proxy = n.deploy(self.owner, a.creation("PausableUpgradableProxy") + encode(["address"], [self.admin]))
        n.send(self.owner, self.admin, calldata("upgrade(address,address)", self.proxy, self.impl))
        n.send(self.owner, self.admin, calldata("unpause(address)", self.proxy))
        n.send(self.owner, self.proxy, calldata("initializeRailgunLogic(address,uint120,uint120,uint256,address)",
                                                self.treasury, 25, 25, 25, self.owner))
        if self.flags.get("leanpcs"):
            self.verifier = n.deploy(self.owner, a.creation("PcsVerifierStub"))
            self.roles[self.verifier] = (None, "verifier")
            for (nin, nout) in IPFS:
                n.send(self.owner, self.proxy, calldata("setPcsVerifier(uint256,uint256,address)", nin, nout,
                                                        self.verifier))
        else:
            for (nin, nout) in IPFS:
                # One IC point per public input (merkleRoot, boundParamsHash, nullifiers, commitments) plus IC[0].
                vk = (IPFS[(nin, nout)], G1, G2, G2, G2, [G1] * (1 + 2 + nin + nout))
                n.send(self.owner, self.proxy, calldata(
                    "setVerificationKey(uint256,uint256,(string,(uint256,uint256),(uint256[2],uint256[2]),"
                    "(uint256[2],uint256[2]),(uint256[2],uint256[2]),(uint256,uint256)[]))", nin, nout, vk))
        self.token = n.deploy(self.owner, a.creation("TestERC20"))
        n.send(self.owner, self.token, calldata("mint(address,uint256)", self.user, 10 ** 30))
        n.send(self.user, self.token, calldata("approve(address,uint256)", self.proxy, 2 ** 256 - 1))
        self.roles.update({self.impl: ("RailgunSmartWallet", "contract"),
                           self.proxy: ("PausableUpgradableProxy", "contract"),
                           self.token: ("TestERC20", "token")})
        n.rpc("anvil_setBalance", BYPASS, hex(10 ** 24))
        n.rpc("anvil_impersonateAccount", BYPASS)

    # ---- helpers ----------------------------------------------------------------------------------------------------
    def merkle_root(self):
        return int.from_bytes(self.node.call(self.proxy, calldata("merkleRoot()")), "big")

    def next_leaf(self):
        return int.from_bytes(self.node.call(self.proxy, calldata("nextLeafIndex()")), "big")

    def token_id(self):
        return int(self.token, 16)

    def balance(self, who):
        return int.from_bytes(self.node.call(self.token, calldata("balanceOf(address)", who)), "big")

    def shield_request(self, value):
        npk = self.rng.field()
        bundle = [self.rng.b32() for _ in range(3)]
        key = self.rng.bytes(KEM_CIPHERTEXT) if self.flags.get("mlkem") else self.rng.b32()
        return ((npk, (0, self.token, 0), value), (bundle, key)), npk

    def shield(self, values):
        reqs, npks = zip(*(self.shield_request(v) for v in values))
        rc = self.node.send(self.user, self.proxy, calldata(f"shield({self.t['shield']}[])", list(reqs)))
        start = len(self.tree.leaves)
        for npk, v in zip(npks, values):
            base = v - v * 25 // 10_000
            leaf = hash_commitment(self.flags, npk, self.token_id(), base, self.nm)
            self.tree.leaves.append(leaf)
            self.notes.append((len(self.tree.leaves) - 1, base))
        assert self.next_leaf() == len(self.tree.leaves)
        return rc, start

    def ciphertext(self):
        ct = [self.rng.b32() for _ in range(4)]
        if self.flags.get("mlkem"):
            return (ct, self.rng.bytes(KEM_CIPHERTEXT), self.rng.bytes(ANNOTATION + SENDER_SECRET), b"")
        return (ct, self.rng.b32(), self.rng.b32(), self.rng.bytes(ANNOTATION), b"")

    def proof(self):
        if self.flags.get("leanpcs"):
            return self.rng.bytes(PCS_PROOF_BYTES)
        return (G1, G2, G1)

    def transaction(self, nin, nout, root=None, nullifiers=None, unshield=None, consume=True):
        """A transaction spending `nin` notes and creating `nout` commitments (the last one an unshield if given).
        With consume=False the notes stay unspent in the bookkeeping (for calls that are not sent)."""
        spent = [self.notes.pop(0) for _ in range(nin)] if consume else self.notes[:nin]
        total = sum(v for _, v in spent)
        nulls = nullifiers or [self.rng.field() for _ in range(nin)]
        outs, npks, values = [], [], []
        n_notes = nout - (1 if unshield else 0)
        for k in range(nout):
            values.append(total // nout if k < nout - 1 else total - (nout - 1) * (total // nout))
        ciphertexts = [self.ciphertext() for _ in range(n_notes)]
        for k in range(n_notes):
            npk = self.rng.field()
            npks.append(npk)
            outs.append(hash_commitment(self.flags, npk, self.token_id(), values[k], self.nm))
        unshield_pre = (0, (0, "0x" + "00" * 20, 0), 0)
        if unshield:
            recipient = unshield
            unshield_pre = (int(recipient, 16), (0, self.token, 0), values[-1])
            outs.append(hash_commitment(self.flags, int(recipient, 16), self.token_id(), values[-1], self.nm))
        bound = (0, 0, 1 if unshield else 0, 31337, "0x" + "00" * 20, b"\x00" * 32, ciphertexts)
        tx = (self.proof(), (root if root is not None else self.merkle_root()).to_bytes(32, "big"),
              [x.to_bytes(32, "big") for x in nulls], [x.to_bytes(32, "big") for x in outs], bound, unshield_pre)
        new_notes = list(zip(outs[:n_notes], values[:n_notes]))
        return tx, dict(spent=spent, nullifiers=nulls, outs=outs, new_notes=new_notes, values=values)

    def transact_data(self, txs):
        return calldata(f"transact({self.t['tx']}[])", txs)

    def apply(self, info):
        for leaf, value in info["new_notes"]:
            self.tree.leaves.append(leaf)
            self.notes.append((len(self.tree.leaves) - 1, value))
