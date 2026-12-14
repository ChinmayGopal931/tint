#!/bin/sh
# Rounds of plain / fill / hiding (TINT_ZK_MODE), the order rotated each round, one case per process, each run
# started only once the 1-minute load average is below LOAD_MAX (polled every 10 s, at most WAIT_MAX s), with the
# system's swap counters before and after, as measure_modes.sh logs them (summarize_modes.py reads both).
# Usage: measure_rounds.sh <compare_payments> <case> "<seeds>"
set -eu
binary=${1:?path to compare_payments}
case_name=${2:?case}
seeds=${3:?seeds}
LOAD_MAX=${LOAD_MAX:-4}
WAIT_MAX=${WAIT_MAX:-600}
export LEANVM_NUM_THREADS=${LEANVM_NUM_THREADS:-4}
swap_counts() {
    vm_stat | awk '/^Swapins:|^Swapouts:/{gsub(/\./,"",$2); printf "%s%s",sep,$2; sep=","}'
}
load1() {
    sysctl -n vm.loadavg | awk '{print $2}'
}
wait_quiet() {
    waited=0
    while [ "$(echo "$(load1) >= $LOAD_MAX" | bc)" -eq 1 ] && [ "$waited" -lt "$WAIT_MAX" ]; do
        sleep 10
        waited=$((waited + 10))
    done
    printf 'QUIET load1=%s waited_s=%s\n' "$(load1)" "$waited"
}
printf 'HOST page_bytes=%s threads=%s load_max=%s\n' "$(getconf PAGESIZE)" "$LEANVM_NUM_THREADS" "$LOAD_MAX"
round=0
for seed in $seeds; do
    case $((round % 3)) in
        0) order="plain hiding fill" ;;
        1) order="hiding fill plain" ;;
        *) order="fill plain hiding" ;;
    esac
    round=$((round + 1))
    for mode in $order; do
        wait_quiet
        printf 'START case=%s seed=%s TINT_ZK_MODE=%s swap_pages=%s\n' "$case_name" "$seed" "$mode" "$(swap_counts)"
        TINT_ZK_MODE=$mode "$binary" "$case_name" "$seed" 2>&1 | grep -v jemalloc || true
        printf 'END case=%s seed=%s TINT_ZK_MODE=%s swap_pages=%s\n' "$case_name" "$seed" "$mode" "$(swap_counts)"
    done
done
