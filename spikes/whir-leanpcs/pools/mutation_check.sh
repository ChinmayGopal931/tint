#!/bin/sh
# Show that the tests notice a missing check: remove one check of a circuit at a time in the checkout build.sh made,
# run the tests, and expect at least one to fail. The checkout's sources are restored from ./overlay afterwards.
# Usage: mutation_check.sh <checkout>
set -eu
here=$(cd "$(dirname "$0")" && pwd)
work=${1:?the checkout build.sh printed}
src="$work/crates/membership/quotient/src/pools"
export RUSTFLAGS="${RUSTFLAGS:--C target-cpu=native}"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"
restore() { cp -R "$here/overlay/." "$work/"; }
trap restore EXIT

# name | file | text to find (one line, exactly once) | replacement
mutations='RAILGUN balance check removed|railgun.rs|    cs.require_equal(&sum_in, &sum_out);|
RAILGUN later inputs need not share the first root|railgun.rs|            Some(root) => cs.require_equal(root, &node),|            Some(_) => {}
RAILGUN output range widened from 120 to 128 bits|railgun.rs|        let value = cs.uint(output.value, VALUE_BITS);|        let value = cs.uint(output.value, 128);
Privacy Pools nullifier inequality removed|privacy_pools.rs|    cs.require_zero(same);|    let _ = same;
Privacy Pools depth bound removed|privacy_pools.rs|    cs.require_zero(too_deep);|    let _ = too_deep;
Privacy Pools zero sibling no longer skips its level|privacy_pools.rs|        node = cs.select(present, &hash, &node);|        node = hash; let _ = present;
Flag byte disconnected from the checks|mod.rs|        byte[0] = flag;|        let _ = flag;
Tornado Cash digest no longer covers the recipient|tornado.rs|    let y = cs.keccak(&[&node[..], &nullifier_hash, &recipient, &relayer, &fee, &refund].concat());|    let y = cs.keccak(&[&node[..], &nullifier_hash, &relayer, &relayer, &fee, &refund].concat()); let _ = recipient;'

status=0
echo "$mutations" | while IFS='|' read -r name file find replace; do
    restore
    python3 - "$src/$file" "$find" "$replace" <<'PY'
import sys
path, find, replace = sys.argv[1:4]
text = open(path).read()
assert text.count(find + "\n") == 1, (path, find)
open(path, "w").write(text.replace(find + "\n", replace + "\n"))
PY
    if out=$(cd "$work" && cargo test --release --locked -p quotient --lib pools:: -- --test-threads 2 2>&1 </dev/null); then
        echo "NOT NOTICED: $name"
        exit 1
    fi
    failed=$(printf '%s\n' "$out" | awk '/^failures:$/{seen++} seen==2 && /^    pools::/{printf "%s%s", sep, $1; sep=", "}')
    [ -n "$failed" ] || { echo "DID NOT BUILD OR RUN: $name"; printf '%s\n' "$out" | tail -20; exit 1; }
    echo "NOTICED: $name. Failing tests: $failed"
done || status=$?
restore
if [ "$status" -eq 0 ]; then
    (cd "$work" && cargo test --release --locked -p quotient --lib pools:: -- --test-threads 2 2>&1 | grep '^test result')
fi
exit "$status"
