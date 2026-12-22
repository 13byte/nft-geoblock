#!/usr/bin/env bash
# Contract: first-run scenario of the CLI namespace suite: the README's "First run" order with
#   `block-all --except` as the first policy command, on a state that has never applied (run by
#   tests/netns/cli/run.sh through run-in-netns.sh; refuses the host namespaces).
#   Inputs: $1 = nft-geoblock binary, $2 = results file (JSON lines appended by cli_helper.py expect).
#   Steps (dataset: availability_probe.py bundle a, put in place before `admin migrate-db`
#     binds its catalog; the README's `update --no-apply` needs a network and is run by
#     tests/install/run.sh):
#     admin migrate-db; list (KR allowed, the rest blocked) and explain while no table exists;
#     status exit 3 unattached; a `block-all --except` naming a country the dataset does not
#     have -> exit 2, nothing stored, still no table; `block-all --except AU --except JP` as the
#     first policy command -> stored and the whole table applied (mode full, healthy); the
#     kernel holds KR in the protected sets, KR, AU and JP in the exception sets (which go to
#     the accept chain), US nowhere, and the default chains drop; explain for each; list; status exit 0;
#     `allow US` afterwards replaces the table (mode full); the same `block-all` again takes
#     US back (changed, mode full) and a third time changes nothing. Foreign objects (rust_state.sh ngbr_foreign_setup) are created first;
#     the foreign view is compared with its baseline after every step.
#   Outputs: result lines on stdout and in $2, closed by `scenario-complete:first-command` (ok
#     only when the foreign view never changed); exit 0 (the driver judges the results).
#   Must not: run outside a private namespace (checked); write outside its /tmp state dir and
#     the directory of $2; reach the host's systemd (rust_state.sh shims).
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
netns="$(cd "${here}/.." && pwd)"
# shellcheck source=tests/netns/lib.sh
source "${netns}/lib.sh"
# shellcheck source=tests/netns/rust_state.sh
source "${netns}/rust_state.sh"
require_private_netns
require_private_mountns

bin="$(realpath -e -- "$1")"
results="$2"
state="$(mktemp -d /tmp/ngbt-first.XXXXXX)"
trap 'rm -rf -- "${state}"' EXIT
ip link set lo up
ngbr_setup "${state}" "${bin}"
ngbr_foreign_setup
ngbr_foreign_view > "${state}/foreign-baseline.txt"
foreign_steps=0
foreign_changed=()

out="${state}/out.json"
name="" want=0 got=0
# x <name> <want-exit> <command...>: run, keep stdout in $out and the exit status in $got,
# then compare the foreign view with its baseline (any difference fails the closing check).
x() {
    name="$1" want="$2"
    shift 2
    got=0
    "$@" > "${out}" 2> "${state}/err.txt" || got=$?
    foreign_steps=$(( foreign_steps + 1 ))
    ngbr_foreign_same "${state}/foreign-baseline.txt" || foreign_changed+=("${name}")
}
chk() {
    python3 "${here}/cli_helper.py" expect --results "${results}" "${name}" "${want}" "${got}" \
        "${out}" "$@"
}
# plain <ok: true|false>: a result line for the last x, judged by the caller.
plain() {
    printf '{"check":"%s","ok":%s,"exit":%s,"want_exit":%s,"failed":[]}\n' "${name}" "$1" \
        "${got}" "${want}" | tee -a "${results}"
}
ok_env='d["schema"] == "geoblock.v1" and d["ok"] is True'
actions='{r["code"]: r["action"] for r in d["data"]["countries"]}'
# verdict_of <chain>: the verdict of the chain's closing rule (`counter accept|drop ...`).
verdict_of() {
    nft -s list chain inet geoblock "$1" |
        awk '$1 == "counter" && ($2 == "accept" || $2 == "drop") {v = $2} END {print v}'
}

# in_set <set> <address>: exit 0 when the set of the owned table has an element holding it.
in_set() {
    nft get element inet geoblock "$1" "{ $2 }" > /dev/null 2>&1
}

bundle="$(python3 "${netns}/availability_probe.py" bundle --out "${state}/bundles" --variant a)"
sha="$(ngbr_get 'd["sha256"]' <<< "${bundle}")"
ngbr_publish_bundle "${state}/bundles/${sha}" "${sha}"
x first-migrate-db 0 ngbr admin migrate-db
chk "${ok_env}" 'd["data"]["protected_added"] == ["KR"]'

x first-list-before 0 ngbr list
chk "${ok_env}" "(${actions})['KR'] == 'allow'" \
    "all(a == 'block' for c, a in (${actions}).items() if c != 'KR')" \
    "{'AU', 'JP', 'US'} <= set(${actions})"
x first-explain-before 0 ngbr explain 198.18.48.5
chk "${ok_env}" 'd["data"]["verdict"] == "drop"'
x first-table-absent 1 nft list table inet geoblock
plain "$([[ ${got} -ne 0 ]] && echo true || echo false)"
x first-status-before 3 ngbr status
chk "${ok_env}" 'd["data"]["kernel"]["state"] == "unattached"'

x first-unknown-except 2 ngbr block-all --except AU --except DE
chk 'd["ok"] is False and d["error"]["exit_code"] == 2' 'd["error"]["code"] == "unknown_except_country"'
x first-table-still-absent 1 nft list table inet geoblock
plain "$([[ ${got} -ne 0 ]] && echo true || echo false)"

x first-block-all-except 0 ngbr block-all --except AU --except JP
chk "${ok_env}" 'd["data"]["changed"] is True' \
    'd["data"]["revision_new"] > d["data"]["revision_old"]' \
    'd["data"]["apply"]["mode"] == "full"' 'd["data"]["apply"]["kernel_state"] == "healthy"' \
    'd["data"]["apply"]["policy_hash"] == d["data"]["policy_hash_new"]'
hash_first="$(ngbr_get 'd["data"]["policy_hash_new"]' < "${out}")"

x first-kernel-verdicts 0 nft list table inet geoblock
kernel="$(for chain in allow4 allow6 dflt4 dflt6; do
    printf '%s=%s ' "${chain}" "$(verdict_of "${chain}")"
done
for element in always4:198.18.16.5 always6:2001:db8:10::5 src4:198.18.48.5 src6:2001:db8:30::5 \
    src4:198.18.96.5 src6:2001:db8:60::5 src4:198.18.32.5 src6:2001:db8:20::5 src4:198.18.16.5; do
    printf '%s=%s ' "${element}" "$(in_set "${element%%:*}" "${element#*:}" && echo yes || echo no)"
done)"
want_kernel='allow4=accept allow6=accept dflt4=drop dflt6=drop always4:198.18.16.5=yes always6:2001:db8:10::5=yes src4:198.18.48.5=yes src6:2001:db8:30::5=yes src4:198.18.96.5=yes src6:2001:db8:60::5=yes src4:198.18.32.5=no src6:2001:db8:20::5=no src4:198.18.16.5=yes '
[[ "${kernel}" == "${want_kernel}" ]] || printf 'kernel verdicts: %s\n' "${kernel}" >&2
plain "$([[ ${got} -eq 0 && "${kernel}" == "${want_kernel}" ]] && echo true || echo false)"

explain() {
    # explain <address> <matched> <verdict> <VERDICT-CC of the record a packet leaves>
    x "first-explain-$1" 0 ngbr explain "$1"
    chk "${ok_env}" "d['data']['matched'] == '$2'" "d['data']['verdict'] == '$3'" \
        "d['data']['log_prefix'] == 'GEOBLOCK-${4%%-*}'" "d['data']['log_cc'] == '${4#*-}'"
}
explain 198.18.16.5 protected accept ACCEPT-KR
explain 198.18.48.5 country accept ACCEPT-AU
explain 2001:db8:30::5 country accept ACCEPT-AU
explain 198.18.96.5 country accept ACCEPT-JP
explain 198.18.32.5 country drop DROP-US
explain 2001:db8:20::5 country drop DROP-US
explain 198.19.200.1 default drop DROP-UNKNOWN

x first-list-after 0 ngbr list
chk "${ok_env}" "sorted(c for c, a in (${actions}).items() if a == 'allow') == ['AU', 'JP', 'KR']"
x first-status-after 0 ngbr status
chk "${ok_env}" 'd["data"]["healthy"] is True' 'd["data"]["default_verdict"] == "drop"' \
    "d['data']['kernel']['policy_hash'] == '${hash_first}'"

x first-allow-US 0 ngbr allow US
chk "${ok_env}" 'd["data"]["changed"] is True' 'd["data"]["apply"]["mode"] == "full"' \
    'd["data"]["apply"]["kernel_state"] == "healthy"'
x first-block-all-again 0 ngbr block-all --except JP --except AU
chk "${ok_env}" 'd["data"]["changed"] is True' 'd["data"]["apply"]["mode"] == "full"' \
    "d['data']['policy_hash_new'] == '${hash_first}'"
x first-block-all-unchanged 0 ngbr block-all --except AU --except JP
chk "${ok_env}" 'd["data"]["changed"] is False' 'd["data"]["apply"]["mode"] == "none"'
x first-status-end 0 ngbr status
chk "${ok_env}" 'd["data"]["healthy"] is True'

python3 "${here}/cli_helper.py" complete --results "${results}" --scenario first-command \
    --steps "${foreign_steps}" -- "${foreign_changed[@]}"
