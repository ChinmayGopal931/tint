#!/bin/sh
# Reproduces docs/whir-leanpcs-spike.md. Clones leanPCS at a pinned commit into $1 (default ./target/leanPCS),
# applies leanpcs.patch (registers the Tint module and benchmark, adds the skew-mmr dependency, and raises the
# prototype's size limit from 2^22 to 2^23 rows), copies this spike's overlay into it, and runs:
#   1. leanPCS's own Keccak-256 Merkle membership benchmark and gas report (the baseline the EIP draft quotes);
#   2. the Tint circuit's tests (agreement with the native statement and with skew-mmr's proofs, forged paths, split
#      spends) and its row counts;
#   3. the prover benchmark and gas report for each shape in $SHAPES (one proof) and $SPLIT_SHAPES (one proof per
#      input and a balance proof).
# A shape is inputs,outputs,withdrawals,depth (a Keccak Merkle tree) or inputs,outputs,withdrawals,mmr (Tint's
# skew-MMR, 42 deep). leanPCS is third-party draft code ("expect slop"); read it before running. Needs a Rust toolchain
# (edition 2024), network access for the skew-mmr git dependency, and about 5 GiB of free memory (about 10 GiB for
# the 2^23-row skew-MMR proofs).
set -eu

here=$(cd "$(dirname "$0")" && pwd)
dir=${1:-$here/target/leanPCS}
commit=38432076ad4b8154f427f4e0eb851e8f799d8dc3
shapes=${SHAPES:-"1,1,0,30 1,1,1,29 1,1,1,mmr"}
split_shapes=${SPLIT_SHAPES:-"5,5,2,mmr"}
export RUSTFLAGS="${RUSTFLAGS:--C target-cpu=native}"

if [ ! -d "$dir/.git" ]; then
    git clone -q https://github.com/TomWambsgans/leanPCS "$dir"
fi
git -C "$dir" checkout -q -- .
git -C "$dir" checkout -q "$commit"
git -C "$dir" apply "$here/leanpcs.patch"
cp -R "$here/overlay/." "$dir/"
# The end-to-end pool (needs Foundry): its bytecode goes where tint_pool.rs reads it.
(cd "$here/pool" && FOUNDRY_DISABLE_NIGHTLY_WARNING=1 forge build --offline >/dev/null)
mkdir -p "$dir/crates/membership/evm/tests/pool"
for n in TintLean MockToken; do
    python3 -I -c "import json,sys; print(json.load(open(sys.argv[1]))['bytecode']['object'])" \
        "$here/pool/out/$n.sol/$n.json" > "$dir/crates/membership/evm/tests/pool/$n.hex"
done

cd "$dir"
echo "== leanPCS membership (depth-32 Keccak Merkle), prover"
cargo bench -q -p quotient --bench membership 2>/dev/null | grep -E 'rows used|prover total|calldata|peak memory'
echo "== leanPCS membership, gas"
cargo test -q --release -p evm -- --ignored --nocapture --exact quotient::tests::gas_report 2>/dev/null | grep '^BENCH'
echo "== Tint circuit: tests and row counts"
cargo test -q --release -p quotient --lib tint -- --nocapture 2>/dev/null | grep -E 'Shape|split|test result'

# $1: the shape; $2: "split" or empty.
bench() {
    TINT_SHAPE=$1 TINT_PART=$2 cargo bench -q -p quotient --bench tint_spend 2>/dev/null |
        grep -E '^==|shape|rows used|prover total|calldata|openings total|peak memory'
    TINT_SHAPE=$1 TINT_PART=$2 cargo test -q --release -p evm --test tint_gas -- --ignored --nocapture 2>/dev/null |
        grep -E '^BENCH|^(Full|Input|Balance):'
}
for s in $shapes; do
    echo "== Tint spend $s, one proof"
    bench "$s" ""
done
for s in $split_shapes; do
    echo "== Tint spend $s, split into input proofs and a balance proof"
    bench "$s" split
done
echo "== End-to-end pool spends (whole transaction)"
for part in one split; do
    for ct in 258 1314; do
        TINT_PART=$part TINT_CIPHERTEXT=$ct cargo test -q --release -p evm --test tint_pool -- --ignored --nocapture 2>/dev/null |
            grep -E '^(deposits|spend|total|BENCH)'
    done
done
