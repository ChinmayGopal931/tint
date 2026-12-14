#!/bin/sh
# Prove each case in its own process, one at a time, and record around each run the system's swap counters (in
# pages, as ../comparison/measure.sh records them), the free and inactive pages, the swap in use and the one-minute
# load average. The process's own peak memory is recorded twice: by the program (peak resident set) and by
# /usr/bin/time where it reports it (peak resident set and peak memory footprint, which also counts the process's
# compressed and swapped pages).
# Usage: measure.sh <path to pool_proofs> [case ...]
# A case is the program's arguments joined by colons, without the fixture number: tornado:20, railgun:1:2:16,
# privacy-pools:32:32. TRIALS lists the fixture numbers (default "1 2 3"), PAUSE the seconds to wait between runs.
set -eu
binary=${1:?path to pool_proofs}
shift
if [ "$#" -eq 0 ]; then
    set -- tornado:20 railgun:1:2:16 railgun:1:3:16 railgun:2:2:16 railgun:2:3:16 privacy-pools:32:32
fi
export LEANVM_NUM_THREADS=${LEANVM_NUM_THREADS:-4}
swap_counts() {
    if command -v vm_stat >/dev/null 2>&1; then
        vm_stat | awk '/^Swapins:|^Swapouts:/{gsub(/\./,"",$2); printf "%s%s",sep,$2; sep=","}'
    elif [ -r /proc/vmstat ]; then
        awk '/^pswpin |^pswpout /{printf "%s%s",sep,$2; sep=","}' /proc/vmstat
    else
        printf '%s' '-1,-1'
    fi
}
memory_state() {
    if command -v vm_stat >/dev/null 2>&1; then
        vm_stat | awk '/^Pages free:/{gsub(/\./,"",$3); f=$3} /^Pages inactive:/{gsub(/\./,"",$3); i=$3} END{printf "free_pages=%s inactive_pages=%s", f, i}'
        printf ' swap_used=%s load_1min=%s' "$(sysctl -n vm.swapusage | awk '{print $6}')" "$(sysctl -n vm.loadavg | awk '{print $2}')"
    fi
}
timed() {
    if /usr/bin/time -l true >/dev/null 2>&1; then
        /usr/bin/time -l "$@" 2>"$stderr" || return $?
        awk '/maximum resident set size/{r=$1} /peak memory footprint/{p=$1} END{printf "TIME max_rss=%s peak_footprint=%s\n", r, p}' "$stderr"
    else
        "$@"
    fi
}
stderr=$(mktemp)
trap 'rm -f "$stderr"' EXIT
printf 'HOST page_bytes=%s threads=%s date=%s\n' "$(getconf PAGESIZE)" "$LEANVM_NUM_THREADS" "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
for trial in ${TRIALS:-1 2 3}; do
    for case do
        arguments=$(printf '%s' "$case" | tr ':' ' ')
        printf 'START case=%s fixture=%s date=%s swap_pages=%s %s\n' "$case" "$trial" "$(date -u +%H:%M:%S)" "$(swap_counts)" "$(memory_state)"
        status=0
        # shellcheck disable=SC2086
        timed "$binary" $arguments "$trial" || status=$?
        [ "$status" -eq 0 ] || { printf 'FAILED case=%s fixture=%s status=%s\n' "$case" "$trial" "$status"; tail -5 "$stderr"; }
        printf 'END case=%s fixture=%s date=%s swap_pages=%s %s\n' "$case" "$trial" "$(date -u +%H:%M:%S)" "$(swap_counts)" "$(memory_state)"
        sleep "${PAUSE:-0}"
    done
done
