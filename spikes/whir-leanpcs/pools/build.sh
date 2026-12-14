#!/bin/sh
# Build the three pool circuits in a new subdirectory of the directory given. The script first runs
# ../comparison/build.sh, which makes a patched checkout of leanPCS at 0539959 and compiles the comparison
# examples, then adds ./pools.patch (one line that registers the new module) and the sources in ./overlay, and
# compiles the two new examples and the tests. It prints the path of the checkout; the binaries are in
# target/release/examples below it. A local Git mirror can be given in LEANPCS_SOURCE.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
base=${1:-${TMPDIR:-/tmp}}
mkdir -p "$base"
stage=$(mktemp -d "$base/pools.XXXXXXXX")
# The paths printed below assume the default target directory.
unset CARGO_TARGET_DIR
sh "$here/../comparison/build.sh" "$stage" >/dev/null
work=$(echo "$stage"/compare-leanpcs.*)
[ -d "$work" ] || { echo "no checkout below $stage" >&2; exit 1; }
cd "$work"
git apply "$here/pools.patch"
cp -R "$here/overlay/." .
export RUSTFLAGS="${RUSTFLAGS:--C target-cpu=native}"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"
cargo build --release --locked -p evm --example pool_proofs --example pool_rows >&2
cargo test --release --locked -p quotient --lib pools:: --no-run >&2
printf '%s\n' "$work"
