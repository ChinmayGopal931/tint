#!/bin/sh
# Run one case per process. Keep each proof on its own line for reanalysis.
set -eu
binary=${1:?path to compare_payments}
export LEANVM_NUM_THREADS=${LEANVM_NUM_THREADS:-4}
shift
if [ "$#" -eq 0 ]; then
    set -- membership withdrawal change two_mmr
fi
swap_counts() {
    if command -v vm_stat >/dev/null 2>&1; then
        vm_stat | awk '/^Swapins:|^Swapouts:/{gsub(/\./,"",$2); printf "%s%s",sep,$2; sep=","}'
    elif [ -r /proc/vmstat ]; then
        awk '/^pswpin |^pswpout /{printf "%s%s",sep,$2; sep=","}' /proc/vmstat
    else
        printf '%s' '-1,-1'
    fi
}
printf 'HOST page_bytes=%s threads=%s\n' "$(getconf PAGESIZE)" "$LEANVM_NUM_THREADS"
"$binary" sizes 1
for trial in ${TRIALS:-1}; do
    for model do
        printf 'START case=%s seed=%s swap_pages=%s\n' "$model" "$trial" "$(swap_counts)"
        "$binary" "$model" "$trial"
        printf 'END case=%s seed=%s swap_pages=%s\n' "$model" "$trial" "$(swap_counts)"
    done
done
