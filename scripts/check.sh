#!/usr/bin/env bash
# Contract: the one verifying command of this repository.
#   scripts/check.sh           static checks and tests that never change a kernel, including the
#                              syslog-ng snippet run by a private syslog-ng (tests/syslog-ng/run.sh;
#                              fails when syslog-ng is not installed)
#   scripts/check.sh --netns   the above plus the namespace suites (root required)
# Output: human-readable step output on stderr, then exactly one JSON summary line on stdout:
#   {"check":"nft-geoblock","ok":bool,"steps":[{"name":str,"ok":bool,"seconds":int}]}
# Exit status: 0 when every step passed, 1 otherwise.
# Must not: write outside target/ and temporary directories, touch the host's rule set, or need network access.
set -uo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${root}" || exit 1
cargo_cmd=(cargo +1.100.1)
with_netns=0
[[ "${1:-}" == "--netns" ]] && with_netns=1

steps_json=""
overall=0

run_step() {
    local name="$1"
    shift
    local started=${SECONDS}
    local ok=true
    printf '== %s\n' "${name}" >&2
    if ! "$@" >&2; then
        ok=false
        overall=1
    fi
    steps_json+="${steps_json:+,}{\"name\":\"${name}\",\"ok\":${ok},\"seconds\":$((SECONDS - started))}"
}

# No tracked file may contain an address or name of the machine the check runs on, or an IPv4
# literal outside the documentation, benchmark and product-constant ranges.
host_data_scan() {
    local failed=0 needle
    local -a needles=()
    while read -r needle; do
        [[ -n "${needle}" ]] && needles+=("${needle}")
    done < <(
        {
            hostname 2>/dev/null
            hostname -f 2>/dev/null
            ip -o addr show scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1
        } | sort -u | grep -Ev '^(localhost|10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.|169\.254\.|f[cd]|fe80)'
    )
    for needle in "${needles[@]}"; do
        if git grep -n -I -F -- "${needle}" -- . ':!Cargo.lock' >/dev/null 2>&1; then
            printf 'host data found in tracked files (value withheld); run: git grep -F <value>\n'
            failed=1
        fi
    done
    # This machine's sshd ports, read at run time so the number itself is never in the repository;
    # 22 is everyone's default and stays allowed. Without root `sshd -T` prints nothing.
    local port
    while read -r port; do
        [[ -n "${port}" && "${port}" != 22 ]] || continue
        if git grep -n -I -w -F -- "${port}" -- . ':!Cargo.lock' >/dev/null 2>&1; then
            printf "this machine's sshd port found in tracked files (value withheld); run: git grep -w <port>\n"
            failed=1
        fi
    done < <(sshd -T 2>/dev/null | awk 'tolower($1) == "port" {print $2}' | sort -u)
    # Globally routable IPv4 literals must come from the product constants (published Cloudflare
    # ranges) or the short list of synthetic test values below. Seeded random vectors and binary
    # fixtures are excluded here; the scan above for this machine's own values covers them.
    local hits
    hits="$(git grep -h -o -I -E '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b' -- . ':!Cargo.lock' \
        ':!crates/*/tests/vectors/*' ':!crates/*/tests/fixtures/*' | sort -u | python3 -c '
import ipaddress, sys
ALLOWED_NETS = [ipaddress.ip_network(n) for n in (
    "173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18 "
    "108.162.192.0/18 190.93.240.0/20 188.114.96.0/20 197.234.240.0/22 198.41.128.0/17 "
    "162.158.0.0/15 104.16.0.0/13 104.24.0.0/14 172.64.0.0/13 131.0.72.0/22 "
    "1.2.3.0/24 9.0.0.0/8 192.0.3.0/24 1.0.0.0/24 1.255.255.0/24 8.8.8.0/24"
).split()]
for line in sys.stdin:
    text = line.strip()
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        continue
    if not address.is_global or address.is_multicast or any(address in net for net in ALLOWED_NETS):
        continue
    print(text)
' || true)"
    if [[ -n "${hits}" ]]; then
        printf 'IPv4 literals outside the allowed ranges:\n%s\n' "${hits}"
        failed=1
    fi
    return "${failed}"
}

contract_headers() {
    local failed=0 file
    while read -r file; do
        if ! head -n 1 "${file}" | grep -q '^//! Contract:'; then
            printf 'missing contract header: %s\n' "${file}"
            failed=1
        fi
    done < <(git ls-files 'crates/*/src/*.rs' 'crates/*/src/**/*.rs')
    return "${failed}"
}

run_step fmt "${cargo_cmd[@]}" fmt --all -- --check
run_step clippy "${cargo_cmd[@]}" clippy --workspace --all-targets --locked -- -D warnings
run_step test "${cargo_cmd[@]}" test --workspace --locked
run_step syslog-ng tests/syslog-ng/run.sh
run_step contract-headers contract_headers
run_step host-data-scan host_data_scan
run_step docs scripts/check-docs.sh
if [[ "${with_netns}" -eq 1 ]]; then
    run_step netns scripts/netns-test.sh
fi

if [[ "${overall}" -eq 0 ]]; then ok=true; else ok=false; fi
printf '{"check":"nft-geoblock","ok":%s,"steps":[%s]}\n' "${ok}" "${steps_json}"
exit "${overall}"
