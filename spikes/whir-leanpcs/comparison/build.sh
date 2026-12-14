#!/bin/sh
# Build in a new subdirectory. No changes to a caller's leanPCS checkout.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
pin=053995903ac65b735b85cfc891de23bec009efa4
base=${1:-${TMPDIR:-/tmp}}
work=$(mktemp -d "$base/compare-leanpcs.XXXXXXXX")
echo "Working directory $work" >&2
git clone -q --no-checkout "${LEANPCS_SOURCE:-https://github.com/leanEthereum/leanPCS.git}" "$work"
cd "$work"
git checkout -q --detach "$pin"
git apply "$here/../leanpcs.patch"
cp -R "$here/../overlay/." .
mkdir -p crates/membership/evm/examples
cp "$here/compare_payments.rs" "$here/transfer_limits.rs" crates/membership/evm/examples/
# Use the same allocator and RSS counter as the upstream Rust benchmarks.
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
export RUSTFLAGS="${RUSTFLAGS:--C target-cpu=native}"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"
cargo build --release --locked -p evm --example compare_payments --example transfer_limits >&2
printf '%s\n' "${CARGO_TARGET_DIR:-$work/target}/release/examples/compare_payments"
