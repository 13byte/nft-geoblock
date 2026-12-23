#!/usr/bin/env bash
# Contract: driver of the geoblock-ops namespace suite and of the disk-full tests of
#   geoblock-dataset, which need a private mount namespace.
#   Inputs: root; cargo +1.100.1; python3.
#   Steps: record a read-only digest of the host's kernel state (`nft -s -t list ruleset`
#     without the `# count M` comment of sized dynamic sets, which follows live traffic,
#     `iptables -S INPUT`, `ip6tables -S INPUT`, `ipset list -n`); build the `netns` test binary
#     of geoblock-ops and the `disk_full` one of geoblock-dataset; run each scenario in its own
#     fresh namespace through tests/netns/run-in-netns.sh; record the digest again.
#   Outputs: one line per scenario, then one JSON summary line
#     {"suite":"geoblock-ops-netns","ok":bool,"scenarios":[{"name","ok","seconds"}],"host_before","host_after"};
#     exit 1 on any failure or when the host digest changed.
#   Must not: run a kernel-changing command in the host namespace (this script only reads).
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
cd "${root}"
[[ $(id -u) == 0 ]] || { echo '{"ok":false,"error":{"code":"not_root"}}'; exit 6; }

host_state() {
    {
        nft -s -t list ruleset 2>/dev/null | sed -E 's/[[:space:]]+# count [0-9]+$//'
        iptables -S INPUT
        ip6tables -S INPUT
        ipset list -n
    } | sha256sum | cut -d' ' -f1
}

before=$(host_state)
build_test() {
    # $1 = package, $2 = test target; prints the path of its binary.
    cargo +1.100.1 test -p "$1" --test "$2" --no-run --message-format=json 2>/dev/null |
        python3 -c 'import json,sys
for line in sys.stdin:
    m = json.loads(line)
    if m.get("reason") == "compiler-artifact" and m.get("target", {}).get("name") == sys.argv[1] and m.get("executable"):
        print(m["executable"])' "$2"
}
bin=$(build_test geoblock-ops netns)
disk_full_bin=$(build_test geoblock-dataset disk_full)
[[ -x ${bin} && -x ${disk_full_bin} ]] ||
    { echo '{"ok":false,"error":{"code":"build_failed"}}'; exit 1; }
work=$(mktemp -d /tmp/geoblock-ops-netns.XXXXXX)

failed=0
results=()
run_scenario() {
    # $1 = scenario name, the rest = script and arguments for run-in-netns.sh.
    local name="$1" started log ok
    shift
    started=$(date +%s)
    log="${work}/${name//::/-}.log"
    if tests/netns/run-in-netns.sh "$@" >"${log}" 2>&1; then
        ok=true
        echo "ok   ${name}"
    else
        ok=false
        failed=1
        echo "FAIL ${name} (log: ${log})"
    fi
    results+=("{\"name\":\"${name}\",\"ok\":${ok},\"seconds\":$(( $(date +%s) - started ))}")
}
for name in \
    reconcile::tiers_drills_and_failures \
    reconcile::interleaved_commits \
    reconcile::a_full_apply_reads_the_index_or_the_ranges \
    reconcile::a_report_taken_during_an_apply_shows_drift_only_when_there_is_one \
    reconcile::a_session_is_judged_by_the_table_in_the_kernel \
    reconcile::a_deep_repair_is_not_held_back_by_a_live_session \
    boot::rescue_when_absent_and_untouched_when_present \
    boot::a_first_boot_is_not_forced_past_a_live_session \
    boot::a_boot_without_a_configuration_installs_the_rescue_table_only \
    health::log_settings_that_cannot_be_applied_are_reported \
    logd::records_packets_with_their_country \
    early::a_blocked_connection_is_dropped_before_connection_tracking; do
    run_scenario "${name}" tests/netns/ops/scenario.sh "${bin}" "${name}" "${work}/${name//::/-}"
done
run_scenario disk_full tests/netns/ops/disk_full.sh "${disk_full_bin}"
after=$(host_state)
[[ ${before} == "${after}" ]] || failed=1
ok=$([[ ${failed} == 0 ]] && echo true || echo false)
joined=$(IFS=,; echo "${results[*]}")
printf '{"suite":"geoblock-ops-netns","ok":%s,"scenarios":[%s],"host_before":"%s","host_after":"%s"}\n' \
    "${ok}" "${joined}" "${before}" "${after}"
exit "${failed}"
