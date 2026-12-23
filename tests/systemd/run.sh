#!/usr/bin/env bash
# Contract: run each unit of config/systemd under its own sandbox and resource limits, on a
#   kernel that is thrown away. Maintainer check for changes to the unit files; not part of
#   scripts/check.sh (it needs root and a running systemd).
#   Usage: tests/systemd/run.sh [--binary PATH] [--dataset DIR] [--online-update]
#     --binary   the nft-geoblock binary to run (default target/release/nft-geoblock, built
#                when absent)
#     --dataset  a bundle directory (country-ranges.json + dataset-meta.json) to run with, read
#                only; default: the small bundle of tests/netns/availability_probe.py. Give a
#                full-size bundle to measure the memory a real apply needs.
#     --online-update
#                also run the update unit on the host's network, to exercise name resolution,
#                TLS, the download and the conversion under the sandbox: without
#                PrivateNetwork=, and with GEOBLOCK_NFT pointing at a program that refuses
#                every call, so that run cannot write a kernel table (an apply sends nothing
#                before nft listed the owned table). It starts from a second
#                private state that holds the small bundle, so the published dataset always
#                differs: it downloads the dataset once and must end with saved_not_applied
#                (exit 5).
#   Steps: build a private state in /tmp (database, the bundle published, a log directory) and
#     a copy of the binary; then, for nft-geoblock.service, nft-geoblock-reconcile.service and
#     nft-geoblock-update.service, start one transient unit (`systemd-run --wait --pipe`) that
#     carries every [Service] directive of the unit file except Type=, ExecStart=,
#     RemainAfterExit=, StandardOutput=, StandardError=, SyslogIdentifier=, LogsDirectory*=
#     (the log directory is a bind mount here) and RuntimeDirectory*= (it would create
#     /run/sshd on this host; tests/install/boot-rescue.sh covers it), and runs the unit's own
#     ExecStart command.
#     Added to each: PrivateNetwork=yes, so the kernel the command writes is a new, empty
#     network namespace that ends with the unit; BindPaths= that put the private state at
#     /var/lib/nft-geoblock and /var/log/nft-geoblock and the binary at
#     /usr/local/nft-geoblock/current/bin inside the unit's mount namespace, so the unit file's
#     paths are used as written and an installation on this host is neither read nor written;
#     GEOBLOCK_CONFIG naming the configuration file of the private state (the built-in
#     defaults, written as a file), so this host's /etc/nft-geoblock/config.toml is not read
#     and the configuration file is read under the sandbox.
#     The command is started through a guard (`sh -c`) that exits 6 unless its network
#     namespace differs from the host's.
#     nft-geoblock-logd.service is a daemon: it is started the same way but not waited for.
#     In its network namespace (entered through the same guard) the table is applied
#     (`reconcile --allow-lockout`: sessions of this host mean nothing there) and one
#     connection is made on `lo` from an address of the first protected country of the
#     configuration, which the table accepts and logs; then the unit is stopped.
#   Expectations: boot-restore and reconcile exit 0 with "ok":true (a full apply of the table
#     inside the sandbox, sshd -T and the kernel reads included); update exits 1 with
#     fetch_failed (no network in the namespace: the command runs up to its first request);
#     no unit is killed by its limits (Result=success or exit-code, never oom-kill, signal or
#     timeout); the log daemon stays active without a restart, writes the record of the
#     connection (verdict ACCEPT, the country, interface lo) to access.jsonl with only the
#     access its unit gives it, and stops on request, its `end` event written; `nft list tables` of the host is the
#     same before and after.
#   Outputs: one line per unit on stderr, then one JSON line on stdout
#     {"suite":"systemd-units","ok":bool,"units":[{"unit","exit","result","memory_peak",
#     "memory_max","exposure"}]} where exposure is `systemd-analyze security --offline` of the
#     unit file. Exit 0 only when every expectation holds; 6 when not root.
#   Must not: write the host's kernel tables, an installation's state or logs, or leave a unit
#     behind (transient units are collected); write outside /tmp.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${root}"
binary="" dataset="" online=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --binary) binary="$2"; shift 2 ;;
        --dataset) dataset="$2"; shift 2 ;;
        --online-update) online=1; shift ;;
        *) echo '{"suite":"systemd-units","ok":false,"error":{"code":"usage"}}'; exit 2 ;;
    esac
done
if [[ "$(id -u)" -ne 0 ]]; then
    echo '{"suite":"systemd-units","ok":false,"error":{"code":"not_root"}}'
    exit 6
fi
if [[ -z "${binary}" ]]; then
    binary=target/release/nft-geoblock
    [[ -x "${binary}" ]] || cargo +1.100.1 build --release -p nft-geoblock >&2
fi
binary="$(realpath -e -- "${binary}")"

work="$(mktemp -d /tmp/ngb-systemd.XXXXXX)"
daemon_unit="ngb-logd-test-$$"
cleanup() {
    systemctl stop "${daemon_unit}.service" 2> /dev/null || true
    rm -rf -- "${work}"
}
trap cleanup EXIT
mkdir -m 0755 "${work}/bin"
install -m 0755 "${binary}" "${work}/bin/nft-geoblock"
host_netns="$(readlink /proc/1/ns/net)"
# Exec "$@" only in a network namespace other than the host's ($1). systemd expands `$` in a
# command line itself, so every `$` is doubled where the script is handed to systemd-run.
guard='own="$(readlink /proc/self/ns/net)"
if [ -z "${own}" ] || [ "${own}" = "$1" ]; then echo "refusing: host network namespace" >&2; exit 6; fi
shift
exec "$@"'

# The `nft` of the online update run: it refuses every call, the listing that precedes an apply
# among them, so nothing reaches the kernel.
printf '#!/bin/sh\necho "nft refused by tests/systemd/run.sh: $*" >&2\nexit 1\n' > "${work}/bin/nft-refuse"
chmod 0755 "${work}/bin/nft-refuse"

# A private state: a database and one published bundle (no kernel involved).
small_bundle() {
    python3 tests/netns/availability_probe.py bundle --out "${work}/bundles" --variant a |
        python3 -c 'import json,sys; print(json.load(sys.stdin)["dir"])'
}
prepare_state() {
    # $1 state directory (var/ and log/ are created in it), $2 bundle directory
    local state="$1" bundle="$2" sha
    mkdir -p "${state}"
    mkdir -m 0700 "${state}/var"
    mkdir -m 0750 "${state}/log"
    install -m 0644 config/config.toml "${state}/var/config.toml"
    sha="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["sha256"])' \
        "${bundle}/country-ranges.json")"
    local -a state_env=(env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin GEOBLOCK_VAR_DIR="${state}/var"
        GEOBLOCK_LOG_DIR="${state}/log")
    "${state_env[@]}" "${work}/bin/nft-geoblock" admin migrate-db --json >> "${work}/prepare.out"
    mkdir -m 0700 "${state}/var/datasets" "${state}/var/datasets/${sha}"
    install -m 0600 "${bundle}/country-ranges.json" "${bundle}/dataset-meta.json" \
        "${state}/var/datasets/${sha}/"
    ln -s "datasets/${sha}" "${state}/var/dataset-current"
    "${state_env[@]}" "${work}/bin/nft-geoblock" admin recover-publication --json >> "${work}/prepare.out"
}
[[ -n "${dataset}" ]] || dataset="$(small_bundle)"
prepare_state "${work}/state" "${dataset}"

host_tables() { nft list tables | LC_ALL=C sort | sha256sum | cut -d' ' -f1; }
tables_before="$(host_tables)"

# unit_properties <unit file> <state directory>: fill `props` (systemd-run -p arguments: the
# unit's [Service] directives and the bind mounts of the private state) and `argv` (its
# ExecStart command).
unit_properties() {
    local file="$1" state="$2" key value line
    props=() argv=()
    while IFS= read -r line; do
        key="${line%%=*}" value="${line#*=}"
        case "${key}" in
            Type | RemainAfterExit | StandardOutput | StandardError | SyslogIdentifier | \
                LogsDirectory | LogsDirectoryMode | RuntimeDirectory | RuntimeDirectoryMode | \
                RuntimeDirectoryPreserve) ;;
            ExecStart) read -r -a argv <<< "${value}" ;;
            *) props+=(-p "${key}=${value}") ;;
        esac
    done < <(awk '/^\[/ {section = $0} section == "[Service]" && /^[A-Za-z]+=/ {print}' "${file}")
    # The state directory is writable only for a unit that asks for it (ReadWritePaths=).
    if grep -q '^ReadWritePaths=-/var/lib/nft-geoblock$' "${file}"; then
        props+=(-p "BindPaths=${state}/var:/var/lib/nft-geoblock ${state}/log:/var/log/nft-geoblock"
            -p "BindReadOnlyPaths=${work}/bin:/usr/local/nft-geoblock/current/bin")
    else
        props+=(-p "BindPaths=${state}/log:/var/log/nft-geoblock"
            -p "BindReadOnlyPaths=${work}/bin:/usr/local/nft-geoblock/current/bin ${state}/var:/var/lib/nft-geoblock")
    fi
    props+=(
        -p ReadWritePaths=/var/log/nft-geoblock
        -p Environment=GEOBLOCK_CONFIG=/var/lib/nft-geoblock/config.toml)
}
exposure_of() {
    systemd-analyze security --offline=true --no-pager "$1" 2> /dev/null |
        sed -n 's/^→ Overall exposure level for [^:]*: \([0-9.]*\).*/\1/p'
}

run_unit() {
    # $1 unit file name, $2 expected exit status, $3 Python expression over the JSON output `d`,
    # $4 = online: on the host's network with the refusing nft, without the namespace guard
    local unit="$1" want_exit="$2" expect="$3" mode="${4:-private}" file="config/systemd/$1"
    local label="$1" state="${work}/state"
    [[ "${mode}" != online ]] || state="${work}/online"
    local -a props=() argv=()
    unit_properties "${file}" "${state}"
    local status=0
    if [[ "${mode}" == online ]]; then
        label="${unit} (online)"
        unit="${unit}.online"
        props+=(-p Environment=GEOBLOCK_NFT=/usr/local/nft-geoblock/current/bin/nft-refuse)
        systemd-run --wait --pipe --collect "${props[@]}" "${argv[@]}" \
            > "${work}/${unit}.out" 2> "${work}/${unit}.err" || status=$?
    else
        systemd-run --wait --pipe --collect "${props[@]}" -p PrivateNetwork=yes \
            /bin/sh -c "${guard//\$/\$\$}" guard "${host_netns}" "${argv[@]}" \
            > "${work}/${unit}.out" 2> "${work}/${unit}.err" || status=$?
    fi
    local result peak max exposure
    result="$(sed -n 's/^ *Finished with result: //p' "${work}/${unit}.err")"
    peak="$(sed -n 's/^ *Memory peak: \([^ ]*\).*/\1/p' "${work}/${unit}.err")"
    max="$(sed -n 's/^MemoryMax=//p' "${file}")"
    exposure="$(exposure_of "${file}")"
    local ok=true
    [[ "${status}" -eq "${want_exit}" ]] || ok=false
    [[ "${result}" == success || "${result}" == exit-code ]] || ok=false
    python3 -c 'import json,sys
d = json.loads(open(sys.argv[1]).read().strip().splitlines()[-1])
sys.exit(0 if eval(sys.argv[2], {"d": d}) else 1)' "${work}/${unit}.out" "${expect}" 2> /dev/null || ok=false
    if [[ "${ok}" != true ]]; then
        overall=1
        { echo "--- ${unit} stdout"; cat "${work}/${unit}.out"; echo "--- ${unit} stderr"
          cat "${work}/${unit}.err"; } >&2
    fi
    printf '%-4s %-34s exit %s result %s memory peak %s (MemoryMax=%s) exposure %s\n' \
        "$([[ ${ok} == true ]] && echo ok || echo FAIL)" "${label}" "${status}" "${result:-?}" \
        "${peak:-?}" "${max:-none}" "${exposure:-?}" >&2
    units_json+=("{\"unit\":\"${label}\",\"ok\":${ok},\"exit\":${status},\"result\":\"${result}\",\"memory_peak\":\"${peak}\",\"memory_max\":\"${max}\",\"exposure\":\"${exposure}\"}")
}

run_daemon() {
    # nft-geoblock-logd.service: see "Steps" in the header.
    local unit=nft-geoblock-logd.service file=config/systemd/nft-geoblock-logd.service
    local state="${work}/state" ok=true pid="" address listened
    local -a props=() argv=()
    unit_properties "${file}" "${state}"
    listened() { grep -c '"command":"logd".*"step":"listen"' "${state}/log/ops.jsonl" 2> /dev/null || true; }
    systemd-run --unit "${daemon_unit}" --collect "${props[@]}" -p PrivateNetwork=yes \
        /bin/sh -c "${guard//\$/\$\$}" guard "${host_netns}" "${argv[@]}" \
        > "${work}/${unit}.out" 2> "${work}/${unit}.err" || ok=false
    for _ in $(seq 100); do
        [[ "$(listened)" -ge 1 ]] && break
        sleep 0.1
    done
    [[ "$(listened)" -eq 1 ]] || ok=false
    pid="$(systemctl show -p MainPID --value "${daemon_unit}.service")"
    # Everything below runs in the unit's network namespace, never in the host's.
    in_unit() {
        nsenter --net="/proc/${pid}/ns/net" /bin/sh -c "${guard}" guard "${host_netns}" "$@"
    }
    address="$(python3 -c 'import ipaddress, json, sys, tomllib
code = tomllib.load(open(sys.argv[2], "rb")).get("protected_countries", ["KR"])[0]
ranges = json.load(open(sys.argv[1]))["countries"][code]["4"]
print(ipaddress.ip_network(ranges[0]).network_address)' \
        "${dataset}/country-ranges.json" "${state}/var/config.toml")"
    if [[ "${ok}" == true && "${pid}" -gt 0 ]]; then
        in_unit ip link set lo up
        in_unit ip addr add "${address}/32" dev lo
        in_unit env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin GEOBLOCK_VAR_DIR="${state}/var" \
            GEOBLOCK_LOG_DIR="${state}/log" "${work}/bin/nft-geoblock" reconcile --allow-lockout \
            --json > "${work}/${unit}.reconcile" 2>> "${work}/${unit}.err" || ok=false
        in_unit python3 -c 'import socket, sys
server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server.bind((sys.argv[1], 0))
server.listen(1)
client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
client.settimeout(5.0)
client.bind((sys.argv[1], 0))
client.connect(server.getsockname())' "${address}" 2>> "${work}/${unit}.err" || ok=false
        local found=false
        for _ in $(seq 50); do
            if python3 -c 'import json, sys
lines = [json.loads(line) for line in open(sys.argv[1])]
sys.exit(0 if any((r["verdict"], r["src"], r["iface"], r["proto"]) == ("ACCEPT", sys.argv[2], "lo", "TCP")
                  and len(r["cc"]) == 2 for r in lines) else 1)' \
                "${state}/log/access.jsonl" "${address}" 2> /dev/null; then
                found=true
                break
            fi
            sleep 0.1
        done
        [[ "${found}" == true ]] || ok=false
    else
        ok=false
    fi
    local active restarts result peak max exposure status=0
    active="$(systemctl show -p ActiveState --value "${daemon_unit}.service")"
    restarts="$(systemctl show -p NRestarts --value "${daemon_unit}.service")"
    result="$(systemctl show -p Result --value "${daemon_unit}.service")"
    peak="$(systemctl show -p MemoryPeak --value "${daemon_unit}.service" |
        python3 -c 'import sys
text = sys.stdin.read().strip()
print(f"{int(text) / 1048576:.1f}M" if text.isdigit() else "")')"
    [[ "${active}" == active && "${restarts}" == 0 && "${result}" == success ]] || ok=false
    systemctl stop "${daemon_unit}.service" || status=$?
    [[ "${status}" -eq 0 ]] || ok=false
    tail -n 1 "${state}/log/ops.jsonl" | grep -q '"command":"logd","step":"end","ok":true' || ok=false
    max="$(sed -n 's/^MemoryMax=//p' "${file}")"
    exposure="$(exposure_of "${file}")"
    if [[ "${ok}" != true ]]; then
        overall=1
        { echo "--- ${unit}: state ${active}, restarts ${restarts}"; cat "${work}/${unit}.err"
          cat "${work}/${unit}.reconcile" 2> /dev/null || true
          journalctl --no-pager -n 20 -u "${daemon_unit}.service" 2> /dev/null || true; } >&2
    fi
    printf '%-4s %-34s exit %s result %s memory peak %s (MemoryMax=%s) exposure %s\n' \
        "$([[ ${ok} == true ]] && echo ok || echo FAIL)" "${unit}" "${status}" "${result:-?}" \
        "${peak:-?}" "${max:-none}" "${exposure:-?}" >&2
    units_json+=("{\"unit\":\"${unit}\",\"ok\":${ok},\"exit\":${status},\"result\":\"${result}\",\"memory_peak\":\"${peak}\",\"memory_max\":\"${max}\",\"exposure\":\"${exposure}\"}")
}

overall=0
units_json=()
run_unit nft-geoblock.service 0 'd["ok"] is True'
run_unit nft-geoblock-reconcile.service 0 'd["ok"] is True and d["data"]["apply"]["kernel_state"] == "healthy"'
run_unit nft-geoblock-update.service 1 'd["ok"] is False and d["error"]["code"] == "fetch_failed"'
run_daemon
if [[ "${online}" -eq 1 ]]; then
    prepare_state "${work}/online" "$(small_bundle)"
    run_unit nft-geoblock-update.service 5 'd["error"]["code"] == "saved_not_applied"' online
fi

if [[ "$(host_tables)" != "${tables_before}" ]]; then
    echo "HOST TABLES CHANGED" >&2
    overall=1
fi
printf '{"suite":"systemd-units","ok":%s,"units":[%s]}\n' \
    "$([[ ${overall} -eq 0 ]] && echo true || echo false)" "$(IFS=,; printf '%s' "${units_json[*]}")"
exit "${overall}"
