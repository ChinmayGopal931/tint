#!/bin/sh
# Build the zero-knowledge experiments in a new subdirectory of the directory given: the checkout
# ../../comparison/build.sh makes (leanPCS at 0539959, ../../leanpcs.patch, ../../overlay, the comparison examples),
# then ../zk.patch on top. Prints the checkout's path. A local Git mirror can be given in LEANPCS_SOURCE.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
comparison="$here/../../comparison"
pin=053995903ac65b735b85cfc891de23bec009efa4
base=${1:-${TMPDIR:-/tmp}}
work=$(mktemp -d "$base/zk-leanpcs.XXXXXXXX")
echo "Working directory $work" >&2
git clone -q --no-checkout "${LEANPCS_SOURCE:-https://github.com/leanEthereum/leanPCS.git}" "$work"
cd "$work"
git checkout -q --detach "$pin"
git apply "$comparison/../leanpcs.patch"
cp -R "$comparison/../overlay/." .
mkdir -p crates/membership/evm/examples
cp "$comparison/compare_payments.rs" "$comparison/transfer_limits.rs" crates/membership/evm/examples/
python3 - <<'PY'
from pathlib import Path
manifest = Path("crates/membership/evm/Cargo.toml")
assert [line for line in manifest.read_text().splitlines() if line.startswith("[")][-1] == "[dev-dependencies]"
with manifest.open("a") as f:
    f.write("\nbench.workspace = true\n")
lock = Path("Cargo.lock")
src = lock.read_text()
marker = 'name = "evm"\nversion = "0.1.0"\ndependencies = [\n'
assert src.count(marker) == 1
lock.write_text(src.replace(marker, marker + ' "bench",\n'))
PY
git apply "$here/../zk.patch"
export RUSTFLAGS="${RUSTFLAGS:--C target-cpu=native}"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"
cargo build --release --locked -p evm --example compare_payments >&2
cargo build --release --locked -p quotient --example zk_dissect --example zk_proxy_open --example zk_fill_time --example zk_padding_cost >&2
cargo test --release --locked -p quotient --lib zk_payment --no-run >&2
printf '%s\n' "$work"
