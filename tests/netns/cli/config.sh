#!/usr/bin/env bash
# Contract: configuration scenario of the CLI namespace suite: the configuration file, the
#   protected countries it names and the SSH pre-check, with the real binary, a real kernel
#   and real sessions (run by tests/netns/cli/run.sh through run-in-netns.sh; refuses the host
#   namespaces).
#   Inputs: $1 = nft-geoblock binary, $2 = results file (JSON lines appended by cli_helper.py expect).
#   Topology: the fake host and its peer (lib.sh). A "live SSH session" is what sshd leaves
#     behind: an established TCP connection from a source in the peer namespace to the fake
#     host (cli_helper.py sessions) and a process whose environment holds the matching
#     SSH_CONNECTION; the tool finds both in the real /proc.
#   Steps (dataset: availability_probe.py bundle a):
#     config file `<state dir>/config.toml` protecting AU: `config` shows the value and its
#       source, the environment overrides the file, an invalid file fails every command with
#       invalid_config naming the key; admin migrate-db materialises AU, list puts AU first,
#       `block AU` is protected_country and KR an ordinary blocked country;
#     a session from a US source, nothing applied yet: the first policy command that would
#       drop US and a first `reconcile` are refused (exit 6, ssh_lockout naming the address
#       and US), nothing is stored, no table exists; a first command that allows US applies
#       the table (AU and US accepted, KR dropped, in the kernel and by probes); doctor lists
#       the session with its verdict; the check gives the same answers from the country index
#       with damaged ranges (`block US` refused, a change that allows US applied and proven by
#       probes) and from the ranges with the index missing or damaged (the apply writes it
#       again); with both damaged a command fails with dataset_bundle_invalid and changes
#       nothing; `block US` is refused and `block US --allow-lockout`
#       applied, after which an unrelated change is not refused and doctor reports
#       ssh_session_blocked;
#     the file now protects AU and KR: reconcile replaces the whole table (the always sets
#       change), KR is accepted; a session from a KR source, the file back to AU only:
#       reconcile is refused (the table in force is untouched), `reconcile --allow-lockout`
#       applies it and KR is dropped again.
#     Foreign objects (rust_state.sh ngbr_foreign_setup) are created first; the foreign view is
#     compared with its baseline after every step.
#   Outputs: result lines on stdout and in $2, closed by `scenario-complete:config` (ok only
#     when the foreign view never changed); exit 0 (the driver judges the results).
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
state="$(mktemp -d /tmp/ngbt-config.XXXXXX)"
shells=()
cleanup() {
    local pid
    for pid in "${shells[@]}"; do
        kill "${pid}" 2>/dev/null || true
    done
    fake_host_down
    rm -rf -- "${state}"
}
trap cleanup EXIT
fake_host_up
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
entries='{e["key"]: (e["value"], e["source"]) for e in d["data"]["entries"]}'
# verdict_of <chain>: the verdict of the chain's closing rule (`counter accept|drop ...`).
verdict_of() {
    nft -s list chain inet geoblock "$1" |
        awk '$1 == "counter" && ($2 == "accept" || $2 == "drop") {v = $2} END {print v}'
}
# in_set <set> <address>: exit 0 when the set of the owned table has an element holding it.
in_set() {
    nft get element inet geoblock "$1" "{ $2 }" > /dev/null 2>&1
}
# kernel_view <set:address...>: `set:address=yes|no ` for each.
kernel_view() {
    local element
    for element in "$@"; do
        printf '%s=%s ' "${element}" \
            "$(in_set "${element%%:*}" "${element#*:}" && echo yes || echo no)"
    done
}
# connects <source>: exit 0 when a new TCP connection from <source> (peer namespace) to the
# fake host's session port is accepted.
connects() {
    ngbt_peer python3 -c 'import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(1.0)
s.bind((sys.argv[1], 0))
try:
    s.connect((sys.argv[2], 22))
except OSError:
    sys.exit(1)' "$1" "${NGBT_HOST4}"
}
config="${GEOBLOCK_VAR_DIR}/config.toml"
write_config() {
    printf '%s\n' "$@" > "${config}"
    chmod 0644 "${config}"
}

bundle="$(python3 "${netns}/availability_probe.py" bundle --out "${state}/bundles" --variant a)"
sha="$(ngbr_get 'd["sha256"]' <<< "${bundle}")"
ngbr_publish_bundle "${state}/bundles/${sha}" "${sha}"

# --- The configuration file -------------------------------------------------------------
x config-defaults 0 ngbr config
chk "${ok_env}" "d['data']['file'] == '${config}'" 'd["data"]["file_present"] is False' \
    "(${entries})['protected_countries'] == (['KR'], 'default')" \
    "(${entries})['dataset.sanity.KR.min_ipv4_ranges'] == (1000, 'default')" \
    "(${entries})['dataset.sanity.KR.max_ipv4_addresses'] == (268435456, 'default')" \
    "(${entries})['paths.var_dir'] == ('${GEOBLOCK_VAR_DIR}', 'env')"

write_config 'protected_countries = ["AU"]' '' '[dataset.sanity.AU]' 'min_ipv4_ranges = 1' \
    '' '[reconcile]' 'deep_interval = 3600'
x config-file 0 ngbr config
chk "${ok_env}" 'd["data"]["file_present"] is True' \
    "(${entries})['protected_countries'] == (['AU'], 'file')" \
    "(${entries})['dataset.sanity.AU.min_ipv4_ranges'] == (1, 'file')" \
    "(${entries})['dataset.sanity.AU.max_ipv4_addresses'] == (None, 'default')" \
    "not any(k.startswith('dataset.sanity.KR') for k in (${entries}))" \
    "(${entries})['reconcile.deep_interval'] == (3600.0, 'file')" \
    "(${entries})['paths.var_dir'] == ('${GEOBLOCK_VAR_DIR}', 'env')"
x config-env-over-file 0 env GEOBLOCK_PROTECTED_COUNTRIES=KR,JP GEOBLOCK_RECONCILE_DEEP_INTERVAL=60 \
    "${bin}" config --json
chk "${ok_env}" "(${entries})['protected_countries'] == (['JP', 'KR'], 'env')" \
    "(${entries})['reconcile.deep_interval'] == (60.0, 'env')"

cp -- "${config}" "${state}/config.good"
write_config 'protected_countries = ["au"]'
x config-invalid-code 1 ngbr list
chk 'd["ok"] is False and d["error"]["code"] == "invalid_config"' \
    "'${config}: protected_countries[0]: \"au\" is not a country code' in d['error']['message']"
write_config 'protected_countries = ["AU"]' 'protected = ["KR"]'
x config-invalid-key 1 ngbr config
chk 'd["ok"] is False and d["error"]["code"] == "invalid_config"' \
    '"unknown key protected" in d["error"]["message"]'
write_config 'protected_countries = []'
x config-invalid-empty 1 ngbr reconcile
chk 'd["ok"] is False and d["error"]["code"] == "invalid_config"' \
    '"at least one country" in d["error"]["message"]'
cp -- "${state}/config.good" "${config}"

x config-migrate-db 0 ngbr admin migrate-db
chk "${ok_env}" 'd["data"]["protected_added"] == ["AU"]'
x config-list 0 ngbr list
chk "${ok_env}" 'd["data"]["countries"][0]["code"] == "AU"' "(${actions})['AU'] == 'allow'" \
    "all(a == 'block' for c, a in (${actions}).items() if c != 'AU')" "'KR' in (${actions})"
x config-block-protected 2 ngbr block AU
chk 'd["ok"] is False and d["error"]["code"] == "protected_country"'
x config-explain-kr 0 ngbr explain 198.18.16.5
chk "${ok_env}" 'd["data"]["matched"] == "country" and d["data"]["verdict"] == "drop"'
x config-explain-au 0 ngbr explain 198.18.48.5
chk "${ok_env}" 'd["data"]["matched"] == "protected" and d["data"]["verdict"] == "accept"'

# --- A live session from a US source, before anything is applied ------------------------
coproc SESSIONS { python3 "${here}/cli_helper.py" sessions --address "${NGBT_HOST4}" --port 22; }
read -r -t 10 listening <&"${SESSIONS[0]}"
[[ "${listening}" == *listening* ]]
# session <source>: an established connection from <source> and a process carrying its
# SSH_CONNECTION, as sshd leaves them for an authenticated session.
session() {
    local line port
    ngbt_peer python3 -c 'import socket, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.bind((sys.argv[1], 0))
s.connect((sys.argv[2], 22))
time.sleep(600)' "$1" "${NGBT_HOST4}" &
    shells+=("$!")
    # The probes of this scenario connect to the same port: skip their lines.
    while read -r -t 10 line <&"${SESSIONS[0]}"; do
        [[ "$(ngbr_get 'd["client"]' <<< "${line}")" == "$1" ]] && break
    done
    port="$(ngbr_get 'd["client_port"]' <<< "${line}")"
    env SSH_CONNECTION="$1 ${port} ${NGBT_HOST4} 22" sleep 600 &
    shells+=("$!")
}
us_source=198.18.32.5
session "${us_source}"
lockout_us="[{'address': '${us_source}', 'country': 'US', 'log_prefix': 'GEOBLOCK-DROP'}]"

x guard-first-command 6 ngbr block-all --except JP
chk 'd["ok"] is False and d["error"]["code"] == "ssh_lockout"' \
    "d['error']['detail']['sessions'] == ${lockout_us}" \
    '"nft-geoblock allow US" in d["error"]["message"]' \
    '"--allow-lockout" in d["error"]["message"]'
x guard-first-reconcile 6 ngbr reconcile
chk 'd["ok"] is False and d["error"]["code"] == "ssh_lockout"' \
    "d['error']['detail']['sessions'] == ${lockout_us}"
x guard-nothing-stored 0 ngbr list
chk "${ok_env}" 'all(r["kind"] == "default" for r in d["data"]["countries"])'
x guard-table-absent 1 nft list table inet geoblock
plain "$([[ ${got} -ne 0 ]] && echo true || echo false)"

x guard-first-allowed 0 ngbr block-all --except JP --except US
chk "${ok_env}" 'd["data"]["changed"] is True' 'd["data"]["apply"]["mode"] == "full"' \
    'd["data"]["apply"]["kernel_state"] == "healthy"'
x guard-kernel-verdicts 0 nft list table inet geoblock
kernel="$(kernel_view always4:198.18.48.5 always6:2001:db8:30::5 src4:198.18.16.5 \
    src6:2001:db8:10::5 src4:198.18.32.5 src4:198.18.96.5 src4:198.18.64.5)allow4=$(verdict_of allow4) dflt4=$(verdict_of dflt4) "
want_kernel='always4:198.18.48.5=yes always6:2001:db8:30::5=yes src4:198.18.16.5=no src6:2001:db8:10::5=no src4:198.18.32.5=yes src4:198.18.96.5=yes src4:198.18.64.5=no allow4=accept dflt4=drop '
[[ "${kernel}" == "${want_kernel}" ]] || printf 'kernel verdicts: %s\n' "${kernel}" >&2
plain "$([[ ${got} -eq 0 && "${kernel}" == "${want_kernel}" ]] && echo true || echo false)"
# The protected country is the one in the always sets and in src, and packets agree.
x guard-always-set 0 nft list set inet geoblock always4
always="$(kernel_view always4:198.18.48.5 src4:198.18.48.5 always4:198.18.16.5)"
plain "$([[ "${always}" == 'always4:198.18.48.5=yes src4:198.18.48.5=yes always4:198.18.16.5=no ' ]] && echo true || echo false)"
x guard-probes 0 true
probes="$(for src in 198.18.48.9 198.18.32.9 198.18.16.9 198.18.80.9; do
    connects "${src}" && printf 'open ' || printf 'closed '
done)"
[[ "${probes}" == 'open open closed closed ' ]] || printf 'probes: %s\n' "${probes}" >&2
plain "$([[ "${probes}" == 'open open closed closed ' ]] && echo true || echo false)"

x guard-doctor 0 ngbr doctor
chk "${ok_env}" \
    "d['data']['ssh']['sessions'] == [{'address': '${us_source}', 'country': 'US', 'verdict': 'accept'}]" \
    "d['data']['config'] == {'ok': True, 'error': None, 'file': '${config}', 'protected_countries': ['AU']}" \
    'not any(p["code"] == "ssh_session_blocked" for p in d["data"]["problems"])'

x guard-block-refused 6 ngbr block US
chk 'd["ok"] is False and d["error"]["code"] == "ssh_lockout"' \
    "d['error']['detail']['sessions'] == ${lockout_us}"
x guard-remove-refused 6 ngbr remove US
chk 'd["ok"] is False and d["error"]["code"] == "ssh_lockout"'

# The same check from the country index and from the ranges. The fixture bundle has no index
# file: the commands above were answered from the ranges, and the first apply wrote it.
index="${GEOBLOCK_VAR_DIR}/datasets/${sha}/country-index.bin"
ranges="${GEOBLOCK_VAR_DIR}/datasets/${sha}/country-ranges.json"
cp -- "${index}" "${state}/index.good"
cp -- "${ranges}" "${state}/ranges.good"
# guard_answers <case>: blocking US is refused; a change that keeps US and adds BR (which turns the default to accept) is applied
# (US and BR get in, KR does not), and one without BR again.
guard_answers() {
    x "guard-$1-refused" 6 ngbr block US
    chk 'd["ok"] is False and d["error"]["code"] == "ssh_lockout"' \
        "d['error']['detail']['sessions'] == ${lockout_us}"
    x "guard-$1-bulk-refused" 6 ngbr block-all --except JP
    chk 'd["ok"] is False and d["error"]["code"] == "ssh_lockout"' \
        "d['error']['detail']['sessions'] == ${lockout_us}"
    x "guard-$1-accepted" 0 ngbr block-all --except JP --except US --except BR
    chk "${ok_env}" 'd["data"]["apply"]["mode"] == "full"' \
        'd["data"]["apply"]["kernel_state"] == "healthy"'
    x "guard-$1-probes" 0 true
    plain "$(connects 198.18.32.9 && connects 198.18.64.9 && ! connects 198.18.16.9 &&
        echo true || echo false)"
    x "guard-$1-back" 0 ngbr block-all --except JP --except US
    chk "${ok_env}" 'd["data"]["apply"]["mode"] == "full"'
}
printf 'damaged' > "${ranges}"
guard_answers index
x guard-index-explain 0 ngbr explain "${us_source}"
chk "${ok_env}" 'd["data"]["country"] == "US" and d["data"]["verdict"] == "accept"'
x guard-index-doctor 0 ngbr doctor
chk "${ok_env}" 'd["data"]["ssh"]["sessions_error"] is None' \
    'not any(p["code"] == "dataset_unavailable" for p in d["data"]["problems"])'
x guard-index-doctor-deep 3 ngbr doctor --deep
chk "${ok_env}" 'any(p["code"] == "dataset_unavailable" for p in d["data"]["problems"])'
cp -- "${state}/ranges.good" "${ranges}"
for damage in missing damaged; do
    rm -f -- "${index}"
    [[ "${damage}" == missing ]] || head -c 100 "${state}/index.good" > "${index}"
    guard_answers "index-${damage}"
    x "guard-index-${damage}-rewritten" 0 cmp -- "${index}" "${state}/index.good"
    plain "$([[ ${got} -eq 0 ]] && echo true || echo false)"
done
printf 'damaged' > "${ranges}"
printf 'damaged' > "${index}"
before="$(nft -s list table inet geoblock | sha256sum)"
x guard-unanswered 1 ngbr allow BR
chk 'd["ok"] is False and d["error"]["code"] == "dataset_bundle_invalid"'
x guard-unanswered-doctor 3 ngbr doctor
chk "${ok_env}" \
    "[p['severity'] for p in d['data']['problems'] if p['code'] == 'ssh_sessions_unknown'] == ['error']"
x guard-unanswered-unchanged 0 ngbr list
chk "${ok_env}" "(${actions})['BR'] == 'block' and (${actions})['US'] == 'allow'" \
    "'$(nft -s list table inet geoblock | sha256sum)' == '${before}'"
cp -- "${state}/ranges.good" "${ranges}"
cp -- "${state}/index.good" "${index}"

x guard-unrelated-change 0 ngbr allow BR
chk "${ok_env}" 'd["data"]["apply"]["mode"] == "full"'
x guard-block-waived 0 ngbr block US --allow-lockout
chk "${ok_env}" 'd["data"]["changed"] is True' 'd["data"]["apply"]["mode"] == "full"'
x guard-us-dropped 0 true
plain "$(! in_set src4 198.18.32.9 && ! connects 198.18.32.9 && echo true || echo false)"
# A session an earlier, deliberate change shut out does not hold later changes back.
x guard-later-change 0 ngbr block BR
chk "${ok_env}" 'd["data"]["apply"]["mode"] == "full"'
x guard-doctor-blocked 0 ngbr doctor
chk "${ok_env}" \
    "d['data']['ssh']['sessions'] == [{'address': '${us_source}', 'country': 'US', 'verdict': 'drop'}]" \
    "[p['severity'] for p in d['data']['problems'] if p['code'] == 'ssh_session_blocked'] == ['warning']"

# --- The protected countries change ------------------------------------------------------
write_config 'protected_countries = ["AU", "KR"]' '' '[dataset.sanity.AU]' 'min_ipv4_ranges = 1'
x protected-added 0 ngbr reconcile
chk "${ok_env}" 'd["data"]["apply"]["mode"] == "full"' \
    '"protected countries changed" in d["data"]["apply"]["detail"]' \
    'd["data"]["apply"]["kernel_state"] == "healthy"'
x protected-added-kernel 0 nft list set inet geoblock always4
kernel="$(kernel_view always4:198.18.48.5 always4:198.18.16.9 always6:2001:db8:10::9)"
plain "$([[ "${kernel}" == 'always4:198.18.48.5=yes always4:198.18.16.9=yes always6:2001:db8:10::9=yes ' ]] &&
    connects 198.18.16.9 && echo true || echo false)"
x protected-added-status 0 ngbr status
chk "${ok_env}" 'd["data"]["healthy"] is True'
x protected-added-quick 0 ngbr reconcile
chk "${ok_env}" 'd["data"]["apply"]["mode"] == "none"'

kr_source=198.18.16.5
session "${kr_source}"
before="$(nft -s list table inet geoblock | sha256sum)"
write_config 'protected_countries = ["AU"]' '' '[dataset.sanity.AU]' 'min_ipv4_ranges = 1'
x protected-removed-refused 6 ngbr reconcile
chk 'd["ok"] is False and d["error"]["code"] == "ssh_lockout"' \
    "d['error']['detail']['sessions'] == [{'address': '${kr_source}', 'country': 'KR', 'log_prefix': 'GEOBLOCK-DROP'}]"
x protected-removed-untouched 0 true
plain "$([[ "$(nft -s list table inet geoblock | sha256sum)" == "${before}" ]] &&
    connects 198.18.16.9 && echo true || echo false)"
x protected-removed-status 3 ngbr status
chk "${ok_env}" 'd["data"]["healthy"] is False' \
    '(d["data"]["last_error"] or "").startswith("refused: new SSH connections from 198.18.16.5 (KR)")'
x protected-removed-waived 0 ngbr reconcile --allow-lockout
chk "${ok_env}" 'd["data"]["apply"]["mode"] == "full"' \
    'd["data"]["apply"]["kernel_state"] == "healthy"'
x protected-removed-kernel 0 true
plain "$(! in_set always4 198.18.16.9 && ! in_set src4 198.18.16.9 && ! connects 198.18.16.9 &&
    connects 198.18.48.9 && echo true || echo false)"
x protected-removed-healthy 0 ngbr status
chk "${ok_env}" 'd["data"]["healthy"] is True'

exec {SESSIONS[1]}>&-
python3 "${here}/cli_helper.py" complete --results "${results}" --scenario config \
    --steps "${foreign_steps}" -- "${foreign_changed[@]}"
