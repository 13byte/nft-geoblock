#!/usr/bin/env bash
# Contract: driver of the geoblock-kernel namespace suite.
# Inputs: root; cargo +1.100.1.
# Outputs: per-test results and a host-namespace check: digests of
# `nft -s -t list ruleset` (without the `# count M` comment of sized dynamic sets, which
# follows live traffic on a host that runs `inet geoblock`), `iptables -S INPUT`,
# `ip6tables -S INPUT` and `ipset list -n`
# (read-only commands) before and after must be equal.
# Invariants: this script itself changes no kernel state; every kernel-changing step runs in
# its own fresh `unshare --net --mount` and refuses the host namespace (exit 6).
# Must not: run a kernel-changing command in the host namespace.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
cd "$root"
[[ $(id -u) == 0 ]] || { echo "root required" >&2; exit 6; }

host_state() {
    {
        nft -s -t list ruleset 2>/dev/null | sed -E 's/[[:space:]]+# count [0-9]+$//'
        iptables -S INPUT
        ip6tables -S INPUT
        ipset list -n
    } | sha256sum | cut -d' ' -f1
}

before=$(host_state)
test_bin=$(cargo +1.100.1 test -p geoblock-kernel --test netns --no-run --message-format=json 2>/dev/null |
    python3 -c 'import json,sys
for line in sys.stdin:
    m = json.loads(line)
    if m.get("reason") == "compiler-artifact" and m.get("target", {}).get("name") == "netns" and m.get("executable"):
        print(m["executable"])')
failed=0
for name in \
    owned_table_netlink_listing_and_verification \
    apply_and_check_rendered_scripts \
    a_deep_check_reads_the_network_sets \
    a_native_replace_equals_the_rendered_script \
    a_refused_replace_keeps_the_table_and_names_the_object \
    foreign_view_is_stable_while_the_owned_table_changes \
    the_foreign_view_lists_tables_nft_cannot_name \
    the_foreign_view_leaves_out_only_a_table_that_is_gone \
    a_deep_check_does_not_take_a_replaced_table_for_a_mismatch; do
    if unshare --net --mount env GEOBLOCK_NETNS_TESTS=1 "$test_bin" --ignored --exact "$name" --test-threads=1 >"/tmp/ngbk-$name.log" 2>&1; then
        echo "ok   $name"
    else
        echo "FAIL $name (log: /tmp/ngbk-$name.log)"
        failed=1
    fi
done
after=$(host_state)
if [[ $before == "$after" ]]; then
    echo "host namespace unchanged: $before"
else
    echo "HOST NAMESPACE CHANGED: $before -> $after" >&2
    failed=1
fi
exit "$failed"
