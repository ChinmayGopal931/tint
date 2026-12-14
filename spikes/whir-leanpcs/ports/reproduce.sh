#!/bin/sh
# Reproduces this directory's measurements from scratch: clones RAILGUN and Privacy Pools at their pinned commits,
# installs the npm packages their contracts import (exact versions, checked against the upstream lockfiles), builds
# the original contracts and every step of the port with Foundry 1.10.1, runs them on Anvil 1.10.1 under Osaka and
# Amsterdam rules, and writes railgun/raw, privacypools/raw and results.json.
#
# Usage: ANVIL=/path/to/anvil FORGE=/path/to/forge sh reproduce.sh WORK_DIR [OUT_DIR]
#   WORK_DIR  scratch space for clones, node_modules, builds and Anvil's home (about 300 MB)
#   OUT_DIR   where raw/ and results.json go (default: this directory)
# Needs git, node (for circomlibjs, which generates RAILGUN's Poseidon library bytecode), npm, Python 3.10 or newer.
# Network access is needed for the clones, npm and Foundry's solc download (0.8.17 and 0.8.28). Nothing else.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
work=${1:?usage: sh reproduce.sh WORK_DIR [OUT_DIR]}
out=${2:-$here}
: "${ANVIL:?set ANVIL to the Foundry 1.10.1 anvil binary}"
: "${FORGE:?set FORGE to the Foundry 1.10.1 forge binary}"
export ANVIL FORGE
mkdir -p "$work/up" "$work/deps/railgun" "$work/deps/pp" "$work/npm-cache"
work=$(cd "$work" && pwd)

clone() {
    if [ ! -d "$2/.git" ]; then git clone -q "$1" "$2"; fi
    git -C "$2" checkout -q "$3"
    test "$(git -C "$2" rev-parse HEAD)" = "$3"
}
clone https://github.com/Railgun-Privacy/contract.git "$work/up/railgun-contract" \
    36bcf5ed7cf94bfafb6e1a303e1832c769c16780
clone https://github.com/0xbow-io/privacy-pools-core.git "$work/up/privacy-pools-core" \
    6f82c0b7ca0e8cfdbcb693cc15af35a457ab978a

install() {
    dir=$1; shift
    if [ ! -d "$dir/node_modules" ]; then
        printf '{"name":"port-deps","private":true}\n' > "$dir/package.json"
        (cd "$dir" && npm_config_cache="$work/npm-cache" npm install --ignore-scripts --no-audit --no-fund \
            --save-exact --legacy-peer-deps "$@" >/dev/null)
    fi
}
install "$work/deps/railgun" @openzeppelin/contracts@4.9.6 @openzeppelin/contracts-upgradeable@4.9.6 circomlibjs@0.1.7
install "$work/deps/pp" @openzeppelin/contracts@5.1.0 @openzeppelin/contracts-upgradeable@5.0.2 \
    @zk-kit/lean-imt.sol@2.0.0 poseidon-solidity@0.0.5

# The installed tarballs must be the ones the upstream lockfiles pin.
python3 -I - "$work" <<'PY'
import json, re, sys
work = sys.argv[1]
def yarn_integrity(path):
    out = {}
    for block in open(path).read().split("\n\n"):
        lines = block.strip().splitlines()
        version = [l.split('"')[1] for l in lines if l.strip().startswith("version ")]
        integrity = [l.split()[1] for l in lines if l.strip().startswith("integrity ")]
        if not lines or not version or not integrity:
            continue
        for spec in lines[0].rstrip(":").split(", "):
            spec = spec.strip('"')
            name = spec[:spec.rindex("@")]
            out[f"{name}@{version[0]}"] = integrity[0]
    return out
pairs = [("railgun", "up/railgun-contract/yarn.lock",
          ["@openzeppelin/contracts", "@openzeppelin/contracts-upgradeable", "circomlibjs"]),
         ("pp", "up/privacy-pools-core/yarn.lock",
          ["@openzeppelin/contracts", "@openzeppelin/contracts-upgradeable", "@zk-kit/lean-imt.sol",
           "poseidon-solidity"])]
for dep, lock, names in pairs:
    upstream = yarn_integrity(f"{work}/{lock}")
    installed = json.load(open(f"{work}/deps/{dep}/package-lock.json"))["packages"]
    for name in names:
        p = installed[f"node_modules/{name}"]
        key = f"{name}@{p['version']}"
        assert upstream.get(key) == p["integrity"], (key, upstream.get(key), p["integrity"])
        print(f"{dep}: {key} matches the upstream lockfile")
PY

node "$here/harness/poseidon_artifacts.mjs" "$work/deps/railgun/node_modules" > "$work/poseidon.json"
python3 -I "$here/harness/run_railgun.py" "$work" "$out/railgun/raw" osaka amsterdam
python3 -I "$here/harness/run_privacypools.py" "$work" "$out/privacypools/raw" osaka amsterdam
python3 -I "$here/harness/summarize.py" "$work" "$out"
