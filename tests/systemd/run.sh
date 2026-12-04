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
#                every call, so that run cannot write a kernel table. It starts from a second
#                private state that holds the small bundle, so the published dataset always
#                differs: it downloads the dataset once and must end with saved_not_applied
#                (exit 5).
#   Steps: build a private state in /tmp (database, the bundle published, a log directory) and
#     a copy of the binary; then, for nft-geoblock.service, nft-geoblock-reconcile.service and
#     nft-geoblock-update.service, start one transient unit (`systemd-run --wait --pipe`) that
#     carries every [Service] directive of the unit file except Type=, ExecStart=,
#     RemainAfterExit=, StandardOutput=, StandardError=, SyslogIdentifier= and LogsDirectory*=
#     (the log directory is a bind mount here), and runs the unit's own ExecStart command.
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
#   Expectations: boot-restore and reconcile exit 0 with "ok":true (a full apply of the table
#     inside the sandbox, sshd -T and the kernel reads included); update exits 1 with
#     fetch_failed (no network in the namespace: the command runs up to its first request);
#     no unit is killed by its limits (Result=success or exit-code, never oom-kill, signal or
#     timeout); `nft list tables` of the host is the same before and after.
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
trap 'rm -rf -- "${work}"' EXIT
mkdir -m 0755 "${work}/bin"
install -m 0755 "${binary}" "${work}/bin/nft-geoblock"
host_netns="$(readlink /proc/1/ns/net)"
# Exec "$@" only in a network namespace other than the host's ($1). systemd expands `$` in a
# command line itself, so every `$` is doubled where the script is handed to systemd-run.
guard='own="$(readlink /proc/self/ns/net)"
if [ -z "${own}" ] || [ "${own}" = "$1" ]; then echo "refusing: host network namespace" >&2; exit 6; fi
shift
exec "$@"'

# The `nft` of the online update run: it refuses every call, so nothing reaches the kernel.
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

run_unit() {
    # $1 unit file name, $2 expected exit status, $3 Python expression over the JSON output `d`,
    # $4 = online: on the host's network with the refusing nft, without the namespace guard
    local unit="$1" want_exit="$2" expect="$3" mode="${4:-private}" file="config/systemd/$1"
    local label="$1" state="${work}/state"
    [[ "${mode}" != online ]] || state="${work}/online"
    local -a props=() argv=()
    local key value line
    while IFS= read -r line; do
        key="${line%%=*}" value="${line#*=}"
        case "${key}" in
            Type | RemainAfterExit | StandardOutput | StandardError | SyslogIdentifier | \
                LogsDirectory | LogsDirectoryMode) ;;
            ExecStart) read -r -a argv <<< "${value}" ;;
            *) props+=(-p "${key}=${value}") ;;
        esac
    done < <(awk '/^\[/ {section = $0} section == "[Service]" && /^[A-Za-z]+=/ {print}' "${file}")
    props+=(-p "BindPaths=${state}/var:/var/lib/nft-geoblock ${state}/log:/var/log/nft-geoblock"
        -p "BindReadOnlyPaths=${work}/bin:/usr/local/nft-geoblock/current/bin"
        -p ReadWritePaths=/var/log/nft-geoblock
        -p Environment=GEOBLOCK_CONFIG=/var/lib/nft-geoblock/config.toml)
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
    exposure="$(systemd-analyze security --offline=true --no-pager "${file}" 2> /dev/null |
        sed -n 's/^→ Overall exposure level for [^:]*: \([0-9.]*\).*/\1/p')"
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

overall=0
units_json=()
run_unit nft-geoblock.service 0 'd["ok"] is True'
run_unit nft-geoblock-reconcile.service 0 'd["ok"] is True and d["data"]["apply"]["kernel_state"] == "healthy"'
run_unit nft-geoblock-update.service 1 'd["ok"] is False and d["error"]["code"] == "fetch_failed"'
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
