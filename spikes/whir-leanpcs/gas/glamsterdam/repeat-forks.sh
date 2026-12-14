#!/usr/bin/env bash
# Runs the six isolated transfer tests once per hardfork against a chosen Anvil binary.
# Writes OUT/receipts-<fork>.jsonl (same shape as ../receipts.jsonl) and
# OUT/extras-<fork>.jsonl (state gas, intrinsic gas and block fields read from the node).
# All transactions run on local Anvil.
#
# Usage: repeat-forks.sh <tint-checkout> <anvil-binary> <out-dir> <hardfork>...
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
pin=df22f29df014eb61a83634a23de1dc9b3ad78c66
repo=$(git -C "$1" rev-parse --show-toplevel)
anvil=$2
out=$(cd "$3" && pwd)
shift 3
test -x "$anvil"
test $# -gt 0
work=$(mktemp -d "${TMPDIR:-/tmp}/tint-receipts.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
git -C "$repo" archive "$pin" packages/crates | tar -C "$work" -xf -
mkdir -p "$work/packages/contracts" "$work/anvil-home"
cp -R "$repo/packages/contracts/out" "$work/packages/contracts/"
cd "$work"
git init --quiet
git apply "$here/tint-fork.patch"
cd packages/crates
export RUSTFLAGS="-C target-cpu=native" CARGO_BUILD_JOBS=4 RAYON_NUM_THREADS=4
export RUST_LOG=warn
# Anvil is taken from this path only, never from PATH, and gets its own HOME.
export ANVIL_BIN="$anvil" ANVIL_HOME="$work/anvil-home"
HOME="$ANVIL_HOME" "$anvil" --version >&2
for fork in "$@"; do
    : > "$out/receipts-$fork.jsonl"
    : > "$out/extras-$fork.jsonl"
    for seed in ${SEEDS:-1 2 3}; do
        for change in ${CHANGES:-0 3}; do
            echo "Testing fork $fork, seed $seed, change $change" >&2
            ANVIL_HARDFORK=$fork EXAMPLE_SEED=$seed EXAMPLE_CHANGE=$change \
                cargo test --locked --release \
                -p tint --test transfer -- --ignored --nocapture > "$work/log" 2>&1 \
                || { tail -n 40 "$work/log" >&2; exit 1; }
            grep -q 'test result: ok. 1 passed' "$work/log"
            test "$(grep -c '^RECEIPT ' "$work/log")" -eq 2
            test "$(grep -c '^EXTRA ' "$work/log")" -eq 2
            sed -n 's/^RECEIPT //p' "$work/log" >> "$out/receipts-$fork.jsonl"
            sed -n 's/^EXTRA //p' "$work/log" >> "$out/extras-$fork.jsonl"
        done
    done
done
