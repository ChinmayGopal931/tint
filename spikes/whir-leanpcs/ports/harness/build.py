"""Build a variant of a protocol's contracts with Foundry 1.10.1 (explicit path, own HOME) and load what the gas split
needs from its build-info: creation and runtime bytecode, library link positions, and solc source maps resolved to the
Solidity function each instruction belongs to."""
import glob
import json
import os
import shutil
import subprocess

FORGE = os.environ.get(
    "FORGE", "forge")


def forge_build(build_dir, files, home):
    os.makedirs(home, exist_ok=True)
    env = {"HOME": home, "PATH": "/usr/bin:/bin", "FOUNDRY_DISABLE_NIGHTLY_WARNING": "1", "NO_COLOR": "1"}
    out = subprocess.run([FORGE, "build", *files], cwd=build_dir, env=env, capture_output=True, text=True)
    if out.returncode != 0:
        raise RuntimeError(f"forge build failed in {build_dir}:\n{out.stdout[-4000:]}\n{out.stderr[-4000:]}")
    return out.stdout


def prepare(build_dir, upstream_dir, subdirs, patches, extra_files, node_modules, foundry_toml):
    """A fresh copy of `subdirs` of the pinned upstream checkout, the patches applied in order, new files copied in."""
    if os.path.exists(build_dir):
        shutil.rmtree(build_dir)
    os.makedirs(build_dir)
    for d in subdirs:
        shutil.copytree(os.path.join(upstream_dir, d), os.path.join(build_dir, d))
    for p in patches:
        r = subprocess.run(["git", "apply", "--whitespace=nowarn", p], cwd=build_dir, capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(f"patch {p} does not apply:\n{r.stderr}")
    for src, dst in extra_files:
        os.makedirs(os.path.dirname(os.path.join(build_dir, dst)), exist_ok=True)
        shutil.copy(src, os.path.join(build_dir, dst))
    os.symlink(node_modules, os.path.join(build_dir, "node_modules"))
    with open(os.path.join(build_dir, "foundry.toml"), "w") as f:
        f.write(foundry_toml)


def _instruction_starts(code_hex):
    """Program counter of each instruction, in order (PUSH data skipped). Link placeholders count as data."""
    code = bytes.fromhex(_unplaceholder(code_hex))
    pcs, pc = [], 0
    while pc < len(code):
        pcs.append(pc)
        op = code[pc]
        pc += 1 + (op - 0x5f if 0x60 <= op <= 0x7f else 0)
    return pcs


def _unplaceholder(code_hex):
    code_hex = code_hex[2:] if code_hex.startswith("0x") else code_hex
    out, i = [], 0
    while i < len(code_hex):
        if code_hex[i:i + 3] == "__$":
            out.append("00" * 20)
            i += 40
        else:
            out.append(code_hex[i:i + 2])
            i += 2
    return "".join(out)


def _decode_source_map(sm):
    entries, prev = [], ["-1", "-1", "-1", "-", "0"]
    for item in sm.split(";"):
        fields = item.split(":")
        cur = list(prev)
        for k, v in enumerate(fields):
            if v != "":
                cur[k] = v
        entries.append((int(cur[0]), int(cur[1]), int(cur[2])))
        prev = cur
    return entries


class Artifacts:
    """Contracts from every build-info file in `out/build-info` of a build directory."""

    def __init__(self, build_dir):
        self.contracts = {}   # name -> dict(creation, runtime, links, runtime_links, sourcemap, path)
        self.functions = {}   # source id -> list of (start, end, "Contract.function") innermost-first lookup data
        infos = sorted(glob.glob(os.path.join(build_dir, "out", "build-info", "*.json")))
        assert infos, f"no build-info in {build_dir}"
        for info_path in infos:
            with open(info_path) as f:
                info = json.load(f)
            output = info["output"]
            for path, src in output["sources"].items():
                self.functions[src["id"]] = self._functions(src["ast"])
            for path, by_name in output["contracts"].items():
                for name, c in by_name.items():
                    evm = c["evm"]
                    entry = dict(path=path, creation=evm["bytecode"]["object"],
                                 runtime=evm["deployedBytecode"]["object"],
                                 links=evm["bytecode"].get("linkReferences", {}),
                                 runtime_links=evm["deployedBytecode"].get("linkReferences", {}),
                                 sourcemap=evm["deployedBytecode"].get("sourceMap", ""),
                                 abi=c["abi"])
                    key = name if name not in self.contracts else f"{path}:{name}"
                    self.contracts[key] = entry
        self._pc_maps = {}

    @staticmethod
    def _functions(ast):
        found = []

        def walk(node, contract):
            if isinstance(node, dict):
                t = node.get("nodeType")
                if t == "ContractDefinition":
                    contract = node["name"]
                if t in ("FunctionDefinition", "ModifierDefinition") and "src" in node:
                    s, l, _ = (int(x) for x in node["src"].split(":"))
                    name = node.get("name") or node.get("kind", "fallback")
                    found.append((s, s + l, f"{contract}.{name}"))
                for v in node.values():
                    walk(v, contract)
            elif isinstance(node, list):
                for v in node:
                    walk(v, contract)

        walk(ast, None)
        found.sort(key=lambda x: x[1] - x[0])
        return found

    def creation(self, name, libraries=None):
        c = self.contracts[name]
        code = c["creation"][2:] if c["creation"].startswith("0x") else c["creation"]
        for path, libs in c["links"].items():
            for lib, places in libs.items():
                address = libraries[lib]
                for p in places:
                    code = code[:2 * p["start"]] + address[2:].lower() + code[2 * (p["start"] + 20):]
        assert "__$" not in code, f"unlinked library in {name}"
        return bytes.fromhex(code)

    def function_at(self, name, pc):
        """The Solidity function (Contract.function) whose source contains the instruction at `pc` of `name`'s runtime
        code, or None if the instruction maps to no function (dispatcher, generated code)."""
        if name not in self._pc_maps:
            c = self.contracts[name]
            starts = _instruction_starts(c["runtime"])
            entries = _decode_source_map(c["sourcemap"]) if c["sourcemap"] else []
            m = {}
            for idx, pc_i in enumerate(starts):
                if idx < len(entries):
                    m[pc_i] = entries[idx]
            self._pc_maps[name] = m
        loc = self._pc_maps[name].get(pc)
        if loc is None or loc[2] < 0:
            return None
        s, l, fidx = loc
        for start, end, fn in self.functions.get(fidx, []):
            if start <= s and s + l <= end:
                return fn
        return None
