#!/bin/sh
# Run one command with the system's swap counters (pages) and free memory recorded before and after, as
# ../comparison/measure.sh records them. Usage: logged.sh <label> <command...>
set -eu
label=${1:?label}
shift
swap_counts() {
    vm_stat | awk '/^Swapins:|^Swapouts:/{gsub(/\./,"",$2); printf "%s%s",sep,$2; sep=","}'
}
free_pages() {
    vm_stat | awk '/^Pages free:/{gsub(/\./,"",$3); f=$3} /^Pages inactive:/{gsub(/\./,"",$3); i=$3} END{printf "free=%s inactive=%s", f, i}'
}
printf 'START label=%s date=%s swap_pages=%s %s swapusage="%s"\n' "$label" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$(swap_counts)" "$(free_pages)" "$(sysctl -n vm.swapusage)"
status=0
"$@" || status=$?
printf 'END label=%s date=%s status=%s swap_pages=%s %s swapusage="%s"\n' "$label" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$status" "$(swap_counts)" "$(free_pages)" "$(sysctl -n vm.swapusage)"
exit $status
