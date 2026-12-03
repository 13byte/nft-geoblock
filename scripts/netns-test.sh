#!/usr/bin/env bash
# Contract: run every namespace suite (scripts/check.sh --netns) and prove the host untouched.
#   Inputs: root; cargo +1.100.1; python3; optional suite names to run a subset, in the given
#     order (default: all, in the order below). An unknown name or a name given twice is a
#     usage error (exit 2) reported before anything is built or run. No suite is ever skipped:
#     each selected suite passes or fails.
#   Steps: record read-only digests of the host state; build target/release/nft-geoblock once and
#     copy it to a per-run directory (target/netns/bin/run.XXXXXX), so a concurrent build
#     never swaps the binary under a running suite; run each selected suite with its own
#     timeout, holding the per-suite lock target/netns/locks/<suite>.lock (flock, waited for
#     up to the suite's timeout; not inherited by the suite), so two instances never run the
#     same suite at the same time or write the same log; through its namespace entry
#     (host-side drivers start their own namespaces with tests/netns/run-in-netns.sh or
#     unshare; the availability suite is entered here through run-in-netns.sh):
#       kernel        tests/netns/kernel/run.sh
#       ops           tests/netns/ops/run.sh
#       availability  tests/netns/run-in-netns.sh tests/netns/availability.sh <binary>
#       cli           tests/netns/cli/run.sh <binary>
#     then record the digests again. Suites judge their own results from per-run /tmp
#     directories, so concurrent instances cannot pass on each other's files.
#   Host digests (read only), each compared separately; chosen so that unrelated dynamic
#     state (sshguard/docker set elements, counters, container interfaces and their
#     forwarding/NAT rules) never changes them, while every object a suite creates would:
#       tables     `nft list tables`, sorted
#       rules      `nft -s -t list table` (no counters, no set elements, and without the
#                  `# count M` comment of sized dynamic sets) of every table except
#                  `ip|ip6 nat|raw|mangle` and `libvirt_*` (rewritten by docker/libvirt), and
#                  in `ip filter`/`ip6 filter` without the FORWARD and DOCKER* chains
#       ipset      `ipset list -n`, sorted
#       links      `ip -o link` lines of interfaces named ngbt* (the suites' veth names) and
#                  `ip netns list`
#       sysctl     the net.* keys tests/netns/lib.sh writes, read from /proc/sys
#       mounts     host mounts whose source starts with ngbt- or whose target is /run/netns
#       timers     UNIT/ACTIVATES columns of `systemctl list-timers --all` for the
#                  nft-geoblock-* timers
#   Volatile digests (read only, never failing): exactly the parts left out above, so a
#     suite that did reach them is visible; a difference prints `HOST VOLATILE CHANGED:
#     <part>` on stderr but may also come from docker/libvirt activity during the run:
#       tables     `nft -s -t list table` of `ip|ip6 nat|raw|mangle` and `libvirt_*` tables
#       chains     the FORWARD and DOCKER* chains of `ip filter`/`ip6 filter`
#       links      `ip -o link` lines of every interface not named ngbt*
#   Outputs: suite output in target/netns/logs/<suite>.log; progress on stderr; one JSON line
#     on stdout {"netns":"nft-geoblock","ok":bool,"binary_sha256","suites":[{"name","ok","seconds",
#     "exit"}],"host":{"<part>":{"before","after"}},"volatile":{"<part>":{"before","after"}}};
#     exit 0 only when every selected suite passed and every host digest is unchanged, 1
#     otherwise, 2 on usage errors, 6 when not root. A suite whose lock could not be taken
#     within its timeout fails with exit 75.
#   Must not: run any kernel-changing or state-changing command in the host namespace or
#     against the host's systemd (this script only reads, builds, and starts the drivers);
#     write outside target/ and /tmp.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${root}"

all=(kernel ops availability cli)
usage() {
    python3 -c 'import json, sys
print(json.dumps({"netns": "nft-geoblock", "ok": False,
                  "error": {"code": "usage", "message": sys.argv[1]}}, separators=(",", ":")))' "$1"
    exit 2
}
declare -A seen=()
selected=()
for name in "$@"; do
    [[ "${name}" =~ ^[a-z]+$ && " ${all[*]} " == *" ${name} "* ]] \
        || usage "unknown suite; known: ${all[*]}"
    [[ -z "${seen[${name}]:-}" ]] || usage "suite given twice"
    seen[${name}]=1
    selected+=("${name}")
done
[[ ${#selected[@]} -gt 0 ]] || selected=("${all[@]}")

if [[ "$(id -u)" -ne 0 ]]; then
    printf '{"netns":"nft-geoblock","ok":false,"error":{"code":"not_root","message":"root required"}}\n'
    exit 6
fi

filter_chains() {
    # $1 = drop|keep: drop, or keep only, the FORWARD and DOCKER* chain blocks of an
    # `nft -s -t list table` listing.
    awk -v keep="$([[ "$1" == keep ]] && echo 1 || echo 0)" '
        /^\tchain (FORWARD|DOCKER[^ ]*) \{$/ {inside = 1}
        (inside && keep) || (!inside && !keep) {print}
        inside && /^\t\}$/ {inside = 0}'
}
volatile_table() {
    case "$1 $2" in
        "ip nat" | "ip6 nat" | "ip raw" | "ip6 raw" | "ip mangle" | "ip6 mangle") return 0 ;;
        *" libvirt_"*) return 0 ;;
    esac
    return 1
}
list_table() {
    # `nft -s -t` still prints the element count of a sized dynamic set (`size N\t# count M`),
    # which follows live traffic on a host that runs `inet geoblock`; it is not a rule.
    nft -s -t list table "$1" "$2" 2>&1 | sed -E 's/[[:space:]]+# count [0-9]+$//'
}
sorted_tables() {
    nft list tables | awk '$1 == "table" {print $2, $3}' | LC_ALL=C sort
}
host_part() {
    local family name key
    case "$1" in
        tables) nft list tables | LC_ALL=C sort ;;
        rules)
            sorted_tables | while read -r family name; do
                volatile_table "${family}" "${name}" && continue
                printf '# table %s %s\n' "${family}" "${name}"
                if [[ "${name}" == filter && ("${family}" == ip || "${family}" == ip6) ]]; then
                    list_table "${family}" "${name}" | filter_chains drop
                else
                    list_table "${family}" "${name}"
                fi
            done
            ;;
        ipset) ipset list -n | LC_ALL=C sort ;;
        links)
            ip -o link | awk -F': ' '$2 ~ /^ngbt/' | sed -E 's/^[0-9]+: //'
            ip netns list 2> /dev/null || true
            ;;
        volatile_tables)
            sorted_tables | while read -r family name; do
                volatile_table "${family}" "${name}" || continue
                printf '# table %s %s\n' "${family}" "${name}"
                list_table "${family}" "${name}"
            done
            ;;
        volatile_chains)
            sorted_tables | while read -r family name; do
                [[ "${name}" == filter && ("${family}" == ip || "${family}" == ip6) ]] || continue
                printf '# table %s %s\n' "${family}" "${name}"
                list_table "${family}" "${name}" | filter_chains keep
            done
            ;;
        volatile_links) ip -o link | awk -F': ' '$2 !~ /^ngbt/' | sed -E 's/^[0-9]+: //' ;;
        sysctl)
            for key in net/ipv4/conf/all/rp_filter net/ipv4/conf/default/rp_filter \
                net/ipv4/conf/lo/rp_filter net/ipv6/conf/all/accept_dad \
                net/ipv6/conf/default/accept_dad net/ipv6/conf/all/accept_ra \
                net/ipv6/conf/default/accept_ra net/ipv6/conf/all/router_solicitations \
                net/ipv6/conf/default/router_solicitations net/ipv6/ip_nonlocal_bind; do
                printf '%s=%s\n' "${key}" "$(cat "/proc/sys/${key}" 2> /dev/null || echo absent)"
            done
            ;;
        mounts) findmnt -rn -o SOURCE,TARGET | awk '$1 ~ /^ngbt-/ || $2 == "/run/netns"' ;;
        timers)
            systemctl list-timers --all --no-legend 2> /dev/null | awk '/nft-geoblock/ {print $(NF-1), $NF}' \
                | LC_ALL=C sort
            ;;
    esac
}
host_parts=(tables rules ipset links sysctl mounts timers)
volatile_parts=(volatile_tables volatile_chains volatile_links)
declare -A before after
for part in "${host_parts[@]}" "${volatile_parts[@]}"; do
    before[${part}]="$(host_part "${part}" | sha256sum | cut -d' ' -f1)"
done

cargo +1.100.1 build --release -p nft-geoblock >&2
mkdir -p target/netns/logs target/netns/locks target/netns/bin
run_bin_dir="$(mktemp -d "${root}/target/netns/bin/run.XXXXXX")"
trap 'rm -rf -- "${run_bin_dir}"' EXIT
cp -- target/release/nft-geoblock "${run_bin_dir}/nft-geoblock"
bin="${run_bin_dir}/nft-geoblock"
bin_sha_json="\"$(sha256sum "${bin}" | cut -d' ' -f1)\""

suite_limit() {
    case "$1" in
        kernel | ops) echo 1800 ;;
        availability) echo 600 ;;
        cli) echo 900 ;;
    esac
}
suite_argv() {
    case "$1" in
        kernel) argv=(tests/netns/kernel/run.sh) ;;
        ops) argv=(tests/netns/ops/run.sh) ;;
        availability) argv=(tests/netns/run-in-netns.sh tests/netns/availability.sh "${bin}") ;;
        cli) argv=(tests/netns/cli/run.sh "${bin}") ;;
    esac
}

overall=0
suites_json=()
argv=()
for name in "${selected[@]}"; do
    suite_argv "${name}"
    limit="$(suite_limit "${name}")"
    started=${SECONDS}
    status=0
    flock -o -E 75 -w "${limit}" "target/netns/locks/${name}.lock" \
        timeout --kill-after=30 "${limit}" "${argv[@]}" > "target/netns/logs/${name}.log.$$" 2>&1 \
        || status=$?
    if [[ ${status} -eq 75 ]]; then
        printf 'suite lock not acquired within %ss\n' "${limit}" >> "target/netns/logs/${name}.log.$$"
    fi
    mv -f -- "target/netns/logs/${name}.log.$$" "target/netns/logs/${name}.log"
    seconds=$(( SECONDS - started ))
    if [[ ${status} -eq 0 ]]; then
        ok=true
        printf 'ok   %-13s %4ss\n' "${name}" "${seconds}" >&2
    else
        ok=false
        overall=1
        printf 'FAIL %-13s %4ss exit %s (log: target/netns/logs/%s.log)\n' \
            "${name}" "${seconds}" "${status}" "${name}" >&2
        tail -n 5 "target/netns/logs/${name}.log" >&2 || true
    fi
    suites_json+=("{\"name\":\"${name}\",\"ok\":${ok},\"seconds\":${seconds},\"exit\":${status}}")
done

host_json=()
for part in "${host_parts[@]}"; do
    after[${part}]="$(host_part "${part}" | sha256sum | cut -d' ' -f1)"
    if [[ "${before[${part}]}" != "${after[${part}]}" ]]; then
        overall=1
        printf 'HOST CHANGED: %s %s -> %s\n' "${part}" "${before[${part}]}" "${after[${part}]}" >&2
    fi
    host_json+=("\"${part}\":{\"before\":\"${before[${part}]}\",\"after\":\"${after[${part}]}\"}")
done
volatile_json=()
for part in "${volatile_parts[@]}"; do
    after[${part}]="$(host_part "${part}" | sha256sum | cut -d' ' -f1)"
    if [[ "${before[${part}]}" != "${after[${part}]}" ]]; then
        printf 'HOST VOLATILE CHANGED: %s\n' "${part#volatile_}" >&2
    fi
    volatile_json+=("\"${part#volatile_}\":{\"before\":\"${before[${part}]}\",\"after\":\"${after[${part}]}\"}")
done

ok=$([[ ${overall} -eq 0 ]] && echo true || echo false)
printf '{"netns":"nft-geoblock","ok":%s,"binary_sha256":%s,"suites":[%s],"host":{%s},"volatile":{%s}}\n' \
    "${ok}" "${bin_sha_json}" "$(IFS=,; printf '%s' "${suites_json[*]}")" \
    "$(IFS=,; printf '%s' "${host_json[*]}")" \
    "$(IFS=,; printf '%s' "${volatile_json[*]}")"
exit "${overall}"
