#!/bin/sh
# Plain and modified provers from one binary, back to back, one case per process, as ../../comparison/measure.sh
# runs them (swap counters before and after each process). Usage:
#   measure_modes.sh <compare_payments> <case> "<trials>" <VAR> "<value for plain> <value for modified>"
# e.g. measure_modes.sh "$bin" change28 "1 2 3" TINT_ZK_FILL "0 1"
set -eu
binary=${1:?path to compare_payments}
case_name=${2:?case}
trials=${3:?trials}
var=${4:?environment variable}
values=${5:?values}
export LEANVM_NUM_THREADS=${LEANVM_NUM_THREADS:-4}
swap_counts() {
    vm_stat | awk '/^Swapins:|^Swapouts:/{gsub(/\./,"",$2); printf "%s%s",sep,$2; sep=","}'
}
printf 'HOST page_bytes=%s threads=%s\n' "$(getconf PAGESIZE)" "$LEANVM_NUM_THREADS"
for trial in $trials; do
    for value in $values; do
        printf 'START case=%s seed=%s %s=%s swap_pages=%s\n' "$case_name" "$trial" "$var" "$value" "$(swap_counts)"
        env "$var=$value" "$binary" "$case_name" "$trial"
        printf 'END case=%s seed=%s %s=%s swap_pages=%s\n' "$case_name" "$trial" "$var" "$value" "$(swap_counts)"
    done
done
