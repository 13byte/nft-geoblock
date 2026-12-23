#!/usr/bin/env bash
# Contract: log scenario of the CLI namespace suite: the table this tool applies, the log
#   daemon (`nft-geoblock logd`, the command of nft-geoblock-logd.service) and `nft-geoblock
#   logs`, with the real binary, a real kernel and real packets (run by tests/netns/cli/run.sh
#   through run-in-netns.sh; refuses the host namespaces).
#   Inputs: $1 = nft-geoblock binary, $2 = results file (JSON lines appended by cli_helper.py expect).
#   Topology: the fake host and its peer (lib.sh); a listener on the fake host's port 22.
#   Steps (dataset: availability_probe.py bundle a; allowed: KR protected, JP):
#     the table is applied with the default rates (drops 50/sec with a burst of 100, accepts
#       unlimited); doctor reports the group, the unlimited accept rate (log_rate_unlimited,
#       info) and no legacy configuration; the daemon starts and a second one is refused;
#     connections from a KR, a JP, a static, a US and an unlisted source: the first three
#       connect and leave one access record each, the other two are dropped and leave drop
#       records, each with the verdict and the country of its source; `logs` prints them as
#       stored (--json), filtered (--country, --verdict, --src) and as human lines;
#     a rate in the configuration file: reconcile replaces the table (log settings changed),
#       the kernel rule carries the limit, doctor reports no unlimited rate once both are set;
#       an unlimited drop rate leaves no limit in the kernel and is reported; an unreadable
#       rate fails every command with invalid_config;
#     the daemon is stopped: the table filters as before, no record is added;
#     `admin remove-legacy-logging` finds nothing to remove for a private state directory.
#     Foreign objects (rust_state.sh ngbr_foreign_setup) are created first; the foreign view is
#     compared with its baseline after every step.
#   Outputs: result lines on stdout and in $2, closed by `scenario-complete:logd` (ok only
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
state="$(mktemp -d /tmp/ngbt-logd.XXXXXX)"
pids=()
cleanup() {
    local pid
    for pid in "${pids[@]}"; do
        kill "${pid}" 2> /dev/null || true
        wait "${pid}" 2> /dev/null || true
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
# chk [--lines] <expr...>: judge the last x.
chk() {
    local lines=()
    if [[ "${1:-}" == --lines ]]; then lines=(--lines); shift; fi
    python3 "${here}/cli_helper.py" expect --results "${results}" "${lines[@]}" \
        "${name}" "${want}" "${got}" "${out}" "$@"
}
# plain <ok: true|false>: a result line for the last x, judged by the caller.
plain() {
    printf '{"check":"%s","ok":%s,"exit":%s,"want_exit":%s,"failed":[]}\n' "${name}" "$1" \
        "${got}" "${want}" | tee -a "${results}"
}
ok_env='d["schema"] == "geoblock.v1" and d["ok"] is True'
# connects <source>: exit 0 when a new TCP connection from <source> (peer namespace) to the
# fake host's port 22 is accepted.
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
# events <step>: the number of daemon events of that step in the operation log.
events() {
    "${bin}" logs --json --stream ops --lines 1000 2> /dev/null |
        python3 -c 'import json, sys
print(sum(1 for l in sys.stdin if (e := json.loads(l))["command"] == "logd" and e["step"] == sys.argv[1]))' "$1"
}
# stop_logd: SIGTERM, as the unit stops the daemon; its exit status.
stop_logd() {
    kill "${logd_pid}"
    wait "${logd_pid}"
}
# records <stream>: the number of records the stream holds.
records() {
    "${bin}" logs --json --stream "$1" --lines 100000 2> /dev/null | wc -l
}
config="${GEOBLOCK_VAR_DIR}/config.toml"

bundle="$(python3 "${netns}/availability_probe.py" bundle --out "${state}/bundles" --variant a)"
sha="$(ngbr_get 'd["sha256"]' <<< "${bundle}")"
ngbr_publish_bundle "${state}/bundles/${sha}" "${sha}"
python3 "${netns}/availability_probe.py" listen --port 22 > "${state}/listen.out" &
pids+=("$!")
for _ in $(seq 100); do
    grep -q ready "${state}/listen.out" 2> /dev/null && break
    sleep 0.05
done

x logd-migrate-db 0 ngbr admin migrate-db
chk "${ok_env}"
x logd-first-policy 0 ngbr block-all --except JP
chk "${ok_env}" 'd["data"]["apply"]["mode"] == "full"' 'd["data"]["apply"]["kernel_state"] == "healthy"'
x logd-index-file 0 test -s "${GEOBLOCK_VAR_DIR}/datasets/${sha}/country-index.bin"
plain "$([[ ${got} -eq 0 ]] && echo true || echo false)"
x logd-kernel-rules 0 nft -s list table inet geoblock
plain "$([[ "$(grep -c 'log prefix "GEOBLOCK-ACCEPT" group 4237' "${out}")" -eq 2 &&
    "$(grep -c 'limit rate 50/second burst 100 packets counter log prefix "GEOBLOCK-DROP" group 4237' "${out}")" -eq 2 ]] &&
    ! grep -q 'limit rate.*GEOBLOCK-ACCEPT' "${out}" && echo true || echo false)"
x logd-doctor-defaults 0 ngbr doctor
chk "${ok_env}" 'd["data"]["log_pipeline"]["nflog_group"] == 4237' \
    'd["data"]["log_pipeline"]["drop_log_rate"] == "50/sec"' \
    'd["data"]["log_pipeline"]["legacy_configs"] == []' \
    '[(p["severity"], "(logging.accept_log_rate unlimited)" in p["message"]) for p in d["data"]["problems"] if p["code"] == "log_rate_unlimited"] == [("info", True)]' \
    'not any(p["code"] == "legacy_log_config" for p in d["data"]["problems"])'

# --- The daemon ---------------------------------------------------------------------------
"${bin}" logd --json > "${state}/logd.out" 2> "${state}/logd.err" &
logd_pid=$!
pids+=("${logd_pid}")
for _ in $(seq 100); do
    [[ "$(events listen)" -ge 1 ]] && break
    sleep 0.1
done
x logd-listening 0 true
plain "$([[ "$(events listen)" -eq 1 && "$(events index)" -eq 1 ]] && kill -0 "${logd_pid}" &&
    echo true || echo false)"
x logd-second-refused 1 ngbr logd
chk 'd["ok"] is False and d["error"]["code"] == "netlink_error"' 'd["command"] == "logd"'

x logd-probes 0 true
probes="$(for src in 198.18.16.9 198.18.96.9 10.7.7.7 198.18.32.9 198.19.9.9; do
    connects "${src}" && printf 'open ' || printf 'closed '
done)"
[[ "${probes}" == 'open open open closed closed ' ]] || printf 'probes: %s\n' "${probes}" >&2
plain "$([[ "${probes}" == 'open open open closed closed ' ]] && echo true || echo false)"
for _ in $(seq 50); do
    [[ "$(records access)" -ge 3 && "$(records drop)" -ge 2 ]] && break
    sleep 0.1
done

fields='(l["verdict"], l["cc"], l["src"], l["dport"], l["proto"], tuple(l["flags"]), l["iface"])'
x logd-access-records 0 "${bin}" logs --json --stream access --lines 100
chk --lines "sorted(${fields} for l in d) == [
    ('ACCEPT', 'JP', '198.18.96.9', 22, 'TCP', ('SYN',), 'ngbt0'),
    ('ACCEPT', 'KR', '198.18.16.9', 22, 'TCP', ('SYN',), 'ngbt0'),
    ('ACCEPT', 'STATIC', '10.7.7.7', 22, 'TCP', ('SYN',), 'ngbt0')]" \
    'all(l["ts"][19] in "+-" and l["dst"] == "198.18.0.1" and l["sport"] > 0 and l["len"] > 0 and l["ttl"] > 0 for l in d)'
x logd-drop-records 0 "${bin}" logs --json --stream drop --lines 100
chk --lines "{${fields} for l in d} == {
    ('DROP', 'US', '198.18.32.9', 22, 'TCP', ('SYN',), 'ngbt0'),
    ('DROP', 'UNKNOWN', '198.19.9.9', 22, 'TCP', ('SYN',), 'ngbt0')}"
x logd-filter-country 0 "${bin}" logs --json --stream all --lines 100 --country US
chk --lines 'len(d) >= 1' 'all(l["cc"] == "US" and l["verdict"] == "DROP" for l in d)'
x logd-filter-verdict 0 "${bin}" logs --json --stream all --lines 100 --verdict accept
chk --lines 'sorted(l["cc"] for l in d) == ["JP", "KR", "STATIC"]'
x logd-filter-src 0 "${bin}" logs --json --stream all --lines 100 --src 198.19.
chk --lines 'len(d) >= 1' 'all(l["cc"] == "UNKNOWN" for l in d)'
x logd-human-lines 0 "${bin}" logs --stream drop --lines 100 --country US
plain "$([[ ${got} -eq 0 ]] &&
    grep -Eq '^[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9:]{8}  DROP    US  198\.18\.32\.9:[0-9]+ -> :22  TCP SYN$' "${out}" &&
    echo true || echo false)"
x logd-file-modes 0 stat -c '%a %U:%G' "${GEOBLOCK_LOG_DIR}/access.jsonl" "${GEOBLOCK_LOG_DIR}/drop.jsonl"
plain "$([[ "$(sort -u "${out}")" == '640 root:root' ]] && echo true || echo false)"

# --- Rates from the configuration file ------------------------------------------------------
printf '%s\n' '[logging]' 'drop_log_rate = "30/min"' > "${config}"
chmod 0644 "${config}"
x logd-rate-reconcile 0 ngbr reconcile
chk "${ok_env}" 'd["data"]["apply"]["mode"] == "full"' \
    '"log settings changed" in d["data"]["apply"]["detail"]' \
    'd["data"]["apply"]["kernel_state"] == "healthy"'
x logd-rate-kernel 0 nft -s list table inet geoblock
plain "$([[ "$(grep -c 'limit rate 30/minute burst 100 packets counter log prefix "GEOBLOCK-DROP" group 4237' "${out}")" -eq 2 ]] &&
    ! grep -q 'limit rate.*GEOBLOCK-ACCEPT' "${out}" && echo true || echo false)"
x logd-rate-doctor 0 ngbr doctor
chk "${ok_env}" 'd["data"]["log_pipeline"]["drop_log_rate"] == "30/min"' \
    'd["data"]["log_pipeline"]["accept_log_rate"] == "unlimited"' \
    '[p["severity"] for p in d["data"]["problems"] if p["code"] == "log_rate_unlimited"] == ["info"]'
x logd-rate-quick 0 ngbr reconcile
chk "${ok_env}" 'd["data"]["apply"]["mode"] == "none"'
printf '%s\n' '[logging]' 'drop_log_rate = "30/min"' 'accept_log_rate = "1/min"' > "${config}"
x logd-both-rates 0 ngbr reconcile
chk "${ok_env}" 'd["data"]["apply"]["mode"] == "full"'
x logd-both-rates-doctor 0 ngbr doctor
chk "${ok_env}" 'not any(p["code"] == "log_rate_unlimited" for p in d["data"]["problems"])'
# Still recording under the limited table (the daemon was not restarted).
before="$(records drop)"
x logd-limited-record 0 true
connects 198.18.80.9 || true
for _ in $(seq 50); do
    [[ "$(records drop)" -gt "${before}" ]] && break
    sleep 0.1
done
plain "$([[ "$(records drop)" -gt "${before}" ]] && echo true || echo false)"
printf '%s\n' '[logging]' 'drop_log_rate = "unlimited"' > "${config}"
x logd-unlimited 0 ngbr reconcile
chk "${ok_env}" 'd["data"]["apply"]["mode"] == "full"'
x logd-unlimited-kernel 0 nft -s list table inet geoblock
plain "$([[ "$(grep -c 'log prefix "GEOBLOCK-DROP" group 4237' "${out}")" -eq 2 ]] &&
    ! grep -q 'limit rate' "${out}" && echo true || echo false)"
x logd-unlimited-doctor 0 ngbr doctor
chk "${ok_env}" 'd["data"]["log_pipeline"]["drop_log_rate"] == "unlimited"' \
    '["(logging.accept_log_rate, logging.drop_log_rate unlimited)" in p["message"] for p in d["data"]["problems"] if p["code"] == "log_rate_unlimited"] == [True]'
printf '%s\n' '[logging]' 'drop_log_rate = "fast"' > "${config}"
x logd-rate-invalid 1 ngbr reconcile
chk 'd["ok"] is False and d["error"]["code"] == "invalid_config"' \
    '"logging.drop_log_rate" in d["error"]["message"]'
rm -f -- "${config}"
x logd-rate-removed 0 ngbr reconcile
chk "${ok_env}" 'd["data"]["apply"]["mode"] == "full"'

# --- Without the daemon ---------------------------------------------------------------------
x logd-stop 0 stop_logd
plain "$([[ ${got} -eq 0 && "$(events end)" -ge 1 ]] && echo true || echo false)"
before="$(records drop):$(records access)"
x logd-stopped 0 true
probes="$(for src in 198.18.16.9 198.18.32.9; do
    connects "${src}" && printf 'open ' || printf 'closed '
done)"
sleep 1
plain "$([[ "${probes}" == 'open closed ' && "$(records drop):$(records access)" == "${before}" ]] &&
    echo true || echo false)"
x logd-no-loss-events 0 true
plain "$([[ "$(events lost)" -eq 0 ]] && echo true || echo false)"

x logd-remove-legacy 0 ngbr admin remove-legacy-logging
chk "${ok_env}" 'd["data"]["files"] == []' 'd["data"]["reloaded"] == []'

python3 "${here}/cli_helper.py" complete --results "${results}" --scenario logd \
    --steps "${foreign_steps}" -- "${foreign_changed[@]}"
