#!/bin/sh
# Reproduces docs/whir-leanpcs-spike.md: clones leanPCS at a pinned commit into $1 (default ./target/leanPCS),
# copies this spike's overlay into it (a Tint spend circuit, a prover benchmark, a gas test), and runs:
#   1. leanPCS's own Keccak-256 Merkle membership benchmark and gas report (the baseline the EIP draft quotes);
#   2. the Tint spend circuit's correctness tests and row counts;
#   3. the Tint spend prover benchmark and gas report for each shape in $SHAPES.
# leanPCS is third-party draft code ("expect slop"); read it before running. Needs a Rust toolchain (edition 2024)
# and about 5 GiB of free memory.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
dir=${1:-$here/target/leanPCS}
commit=38432076ad4b8154f427f4e0eb851e8f799d8dc3
shapes=${SHAPES:-"1,1,0,30 1,1,1,29"}
export RUSTFLAGS="${RUSTFLAGS:--C target-cpu=native}"

if [ ! -d "$dir/.git" ]; then
    git clone -q https://github.com/TomWambsgans/leanPCS "$dir"
fi
git -C "$dir" checkout -q "$commit"

cp -R "$here/overlay/." "$dir/"
grep -q '^pub mod tint;' "$dir/crates/membership/quotient/src/lib.rs" ||
    echo 'pub mod tint;' >> "$dir/crates/membership/quotient/src/lib.rs"
grep -q 'name = "tint_spend"' "$dir/crates/membership/quotient/Cargo.toml" ||
    printf '\n[[bench]]\nname = "tint_spend"\nharness = false\n' >> "$dir/crates/membership/quotient/Cargo.toml"

cd "$dir"
echo "== leanPCS membership (depth-32 Keccak Merkle), prover"
cargo bench -q -p quotient --bench membership 2>/dev/null | grep -E 'rows used|prover total|calldata|peak memory'
echo "== leanPCS membership, gas"
cargo test -q --release -p evm -- --ignored --nocapture --exact quotient::tests::gas_report 2>/dev/null | grep '^BENCH'
echo "== Tint spend circuit: tests and row counts"
cargo test -q --release -p quotient --lib tint -- --nocapture 2>/dev/null | grep -E 'Shape|test result'
for s in $shapes; do
    echo "== Tint spend $s (inputs,outputs,withdrawals,depth): prover"
    TINT_SHAPE=$s cargo bench -q -p quotient --bench tint_spend 2>/dev/null |
        grep -E 'shape|rows used|prover total|calldata|openings total|peak memory'
    echo "== Tint spend $s: gas"
    TINT_SHAPE=$s cargo test -q --release -p evm --test tint_gas -- --ignored --nocapture 2>/dev/null | grep '^BENCH'
done
