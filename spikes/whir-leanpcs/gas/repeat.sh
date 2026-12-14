#!/usr/bin/env bash
# Emits the twelve receipt summaries on stdout. All transactions run on local Anvil.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
pin=df22f29df014eb61a83634a23de1dc9b3ad78c66
repo=$(git -C "${1:-.}" rev-parse --show-toplevel)
work=$(mktemp -d "${TMPDIR:-/tmp}/tint-receipts.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
git -C "$repo" archive "$pin" packages/crates | tar -C "$work" -xf -
mkdir -p "$work/packages/contracts"
cp -R "$repo/packages/contracts/out" "$work/packages/contracts/"
cd "$work"
git init --quiet
git apply "$here/tint.patch"
cd packages/crates
export RUSTFLAGS="-C target-cpu=native" CARGO_BUILD_JOBS=4 RAYON_NUM_THREADS=4
export RUST_LOG=warn
for seed in 1 2 3; do
    for change in 0 3; do
        echo "Testing seed $seed, change $change" >&2
        EXAMPLE_SEED=$seed EXAMPLE_CHANGE=$change cargo test --locked --release \
            -p tint --test transfer -- --ignored --nocapture > "$work/log" 2>&1 \
            || { tail -n 40 "$work/log" >&2; exit 1; }
        grep -q 'test result: ok. 1 passed' "$work/log"
        test "$(grep -c '^RECEIPT ' "$work/log")" -eq 2
        sed -n 's/^RECEIPT //p' "$work/log"
    done
done
