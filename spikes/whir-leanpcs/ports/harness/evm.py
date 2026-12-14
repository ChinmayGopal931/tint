"""Keccak-256, a small ABI encoder, and a local Anvil driven over JSON-RPC (Python 3.10+, standard library only).

Anvil is always started from the explicit binary path given by ANVIL (default: the Foundry 1.10.1 binary used for
the Glamsterdam measurements in ../gas/glamsterdam), with its own HOME, so the installed Foundry is never used.
"""
import json
import os
import subprocess
import time
import urllib.request

ANVIL = os.environ.get(
    "ANVIL", "anvil")

# ---------------------------------------------------------------------------------------------------------------------
# Keccak-256 (the pre-standard padding Ethereum uses), straight from the Keccak reference description.

_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000, 0x000000000000808B,
    0x0000000080000001, 0x8000000080008081, 0x8000000000008009, 0x000000000000008A, 0x0000000000000088,
    0x0000000080008009, 0x000000008000000A, 0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
    0x8000000000008003, 0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008]
_ROT = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]
_M64 = (1 << 64) - 1


def _rol(x, n):
    return ((x << n) | (x >> (64 - n))) & _M64 if n else x


def _f1600(a):
    for rc in _RC:
        c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
        a = [[a[x][y] ^ d[x] for y in range(5)] for x in range(5)]
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2 * x + 3 * y) % 5] = _rol(a[x][y], _ROT[x][y])
        a = [[b[x][y] ^ ((~b[(x + 1) % 5][y]) & b[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
        a[0][0] ^= rc
    return a


def keccak256(data: bytes) -> bytes:
    rate = 136
    msg = bytearray(data) + b"\x01"
    msg += b"\x00" * (-len(msg) % rate)
    msg[-1] |= 0x80
    a = [[0] * 5 for _ in range(5)]
    for off in range(0, len(msg), rate):
        block = msg[off:off + rate]
        for i in range(rate // 8):
            x, y = i % 5, i // 5
            a[x][y] ^= int.from_bytes(block[8 * i:8 * i + 8], "little")
        a = _f1600(a)
    out = b"".join(a[i % 5][i // 5].to_bytes(8, "little") for i in range(4))
    return out


assert keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
assert keccak256(b"abc").hex() == "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"


def selector(signature: str) -> bytes:
    return keccak256(signature.encode())[:4]


# ---------------------------------------------------------------------------------------------------------------------
# ABI encoding. Types are strings such as "uint256", "bytes32[]", "address", "bytes", or tuples written as
# "(uint256,bytes32[4],bytes)". Values: ints, bytes, hex strings for addresses, lists, tuples.

def _split_top(s):
    depth, out, cur = 0, [], ""
    for ch in s:
        if ch == "," and depth == 0:
            out.append(cur)
            cur = ""
            continue
        depth += ch == "("
        depth -= ch == ")"
        cur += ch
    if cur:
        out.append(cur)
    return out


def _parse(t):
    t = t.strip()
    if t.endswith("]"):
        base, dim = t[:t.rindex("[")], t[t.rindex("[") + 1:-1]
        return ("array", _parse(base), int(dim) if dim else None)
    if t.startswith("("):
        return ("tuple", [_parse(x) for x in _split_top(t[1:-1])])
    return ("base", t)


def _dynamic(p):
    if p[0] == "base":
        return p[1] in ("bytes", "string")
    if p[0] == "array":
        return p[2] is None or _dynamic(p[1])
    return any(_dynamic(c) for c in p[1])


def _word(n):
    return (n % (1 << 256)).to_bytes(32, "big")


def _enc(p, v):
    if p[0] == "base":
        t = p[1]
        if t in ("bytes", "string"):
            b = v.encode() if isinstance(v, str) and t == "string" else as_bytes(v)
            return _word(len(b)) + b + b"\x00" * (-len(b) % 32)
        if t == "address":
            return _word(int(v, 16) if isinstance(v, str) else v)
        if t == "bool":
            return _word(1 if v else 0)
        if t.startswith("bytes"):
            b = v.to_bytes(int(t[5:]), "big") if isinstance(v, int) else as_bytes(v)
            assert len(b) == int(t[5:]), (t, len(b))
            return b + b"\x00" * (32 - len(b))
        if t.startswith("uint") or t.startswith("int"):
            return _word(v)
        raise ValueError(t)
    if p[0] == "array":
        items = list(v)
        if p[2] is not None:
            assert len(items) == p[2], (p, len(items))
            return _enc(("tuple", [p[1]] * p[2]), items)
        return _word(len(items)) + _enc(("tuple", [p[1]] * len(items)), items)
    heads, tails = [], []
    for sub, val in zip(p[1], v, strict=True):
        if _dynamic(sub):
            heads.append(None)
            tails.append(_enc(sub, val))
        else:
            heads.append(_enc(sub, val))
            tails.append(b"")
    size = sum(32 if h is None else len(h) for h in heads)
    out, tail = b"", b""
    for h, tl in zip(heads, tails):
        if h is None:
            out += _word(size + len(tail))
            tail += tl
        else:
            out += h
    return out + tail


def as_bytes(v):
    if isinstance(v, (bytes, bytearray)):
        return bytes(v)
    if isinstance(v, str):
        return bytes.fromhex(v[2:] if v.startswith("0x") else v)
    raise TypeError(type(v))


def encode(types, values) -> bytes:
    return _enc(("tuple", [_parse(t) for t in types]), values)


def calldata(signature, *values) -> bytes:
    """`signature` like "transfer(address,uint256)"; tuple arguments are written in parentheses."""
    name, args = signature[:signature.index("(")], signature[signature.index("(") + 1:-1]
    return selector(signature) + encode(_split_top(args) if args else [], list(values))


def h(b: bytes) -> str:
    return "0x" + b.hex()


def addr(x) -> str:
    return "0x" + (x.to_bytes(20, "big").hex() if isinstance(x, int) else as_bytes(x)[-20:].hex())


# ---------------------------------------------------------------------------------------------------------------------
# Anvil

class Anvil:
    """A throwaway Anvil instance under `fork` rules. Gas price 0 keeps balances exact; base fee 0 for the same reason."""

    def __init__(self, fork, port, home, extra=()):
        os.makedirs(home, exist_ok=True)
        self.fork, self.url = fork, f"http://127.0.0.1:{port}"
        args = [ANVIL, "--hardfork", fork, "--port", str(port), "--steps-tracing", "--base-fee", "0",
                "--gas-price", "0", "--gas-limit", "100000000", "--code-size-limit", "1000000",
                "--accounts", "4", "--balance", "1000000", *extra]
        # Anvil logs every transaction; its output goes to a file so that a full pipe can never block it.
        self.log = open(os.path.join(home, f"anvil-{port}.log"), "w")
        self.proc = subprocess.Popen(args, stdout=self.log, stderr=subprocess.STDOUT, text=True,
                                     env={"NO_COLOR": "1", "PATH": "/usr/bin:/bin", "HOME": home})
        deadline = time.time() + 60
        while True:
            try:
                self.rpc("web3_clientVersion")
                break
            except (OSError, RpcError):
                if self.proc.poll() is not None or time.time() > deadline:
                    with open(os.path.join(home, f"anvil-{port}.log")) as f:
                        raise RuntimeError("anvil did not start: " + f.read()[-2000:])
                time.sleep(0.1)
        self.accounts = self.rpc("eth_accounts")
        self.version = self.rpc("web3_clientVersion")

    def rpc(self, method, *params):
        req = urllib.request.Request(
            self.url, json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": list(params)}).encode(),
            {"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=600) as r:
            out = json.load(r)
        if "error" in out:
            raise RpcError(method, out["error"])
        return out["result"]

    def send(self, frm, to, data=b"", value=0, gas=None, expect_ok=True):
        """Send a transaction from an unlocked or impersonated account and return its receipt."""
        if gas is None:
            gas = 20_000_000 if self.fork == "amsterdam" else 16_000_000
        tx = {"from": frm, "data": h(data), "value": hex(value), "gas": hex(gas), "gasPrice": "0x0"}
        if to is not None:
            tx["to"] = to
        txh = self.rpc("eth_sendTransaction", tx)
        for _ in range(2000):
            rc = self.rpc("eth_getTransactionReceipt", txh)
            if rc:
                break
            time.sleep(0.02)
        else:
            raise RuntimeError("no receipt")
        if expect_ok is not None and (rc["status"] == "0x1") != expect_ok:
            raise TxError(rc)
        return rc

    def call(self, to, data, frm=None, block="latest"):
        tx = {"to": to, "data": h(data)}
        if frm:
            tx["from"] = frm
        return as_bytes(self.rpc("eth_call", tx, block))

    def deploy(self, frm, initcode):
        # Under Amsterdam rules a contract's code is state gas (EIP-8037), 1,530 per byte, above the EIP-7825 cap.
        rc = self.send(frm, None, initcode, gas=90_000_000 if self.fork == "amsterdam" else None)
        return rc["contractAddress"]

    def trace(self, txh):
        logs = self.rpc("debug_traceTransaction", txh, {"disableStack": True, "disableStorage": True,
                                                       "enableMemory": False, "enableReturnData": False})
        calls = self.rpc("debug_traceTransaction", txh, {"tracer": "callTracer"})
        return logs, calls

    def stop(self):
        self.proc.terminate()
        try:
            self.proc.wait(10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        self.log.close()


class RpcError(RuntimeError):
    def __init__(self, method, err):
        super().__init__(f"{method}: {err}")
        self.err = err


class TxError(RuntimeError):
    def __init__(self, rc):
        super().__init__(f"transaction status {rc['status']} gasUsed {int(rc['gasUsed'], 16)}")
        self.receipt = rc
