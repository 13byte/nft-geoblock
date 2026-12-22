#!/usr/bin/env bash
# Contract: boot-path scenario of the CLI namespace suite: `nft-geoblock admin boot-restore` in an
#   empty namespace (no table), run by tests/netns/cli/run.sh through run-in-netns.sh.
#   Inputs: $1 = nft-geoblock binary, $2 = results file, $3 = good|corrupt.
#     good: a valid dataset and stored policy -> the policy table (mode full), status exit 0.
#     corrupt: the published country-ranges.json and country-index.bin (a table can be
#     compiled from either) are damaged -> the rescue table (mode rescue, degraded): only
#     established, lo, private sources and the sshd ports (shim: 22) pass; status exit 3.
#     Checked by listing markers and by real connections from the peer namespace with
#     `nft-geoblock admin probe-tcp` (KR and US sources to port 22 connect, to port 2222 do
#     not; a private source connects to both).
#     Foreign objects (rust_state.sh ngbr_foreign_setup) are created first; the foreign view
#     is compared with its baseline after every step.
#   Outputs: result lines on stdout and appended to $2, closed by
#     `scenario-complete:boot-<variant>` (ok only when the foreign view never changed); the
#     rescue listing as cli-rescue-table.nft next to $2 (corrupt); exit 0 (the driver judges
#     results).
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
variant="$3"
state="$(mktemp -d /tmp/ngbt-boot.XXXXXX)"
listeners=()
cleanup() {
    local pid
    for pid in "${listeners[@]}"; do
        kill "${pid}" 2> /dev/null || true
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
bundle="$(python3 "${netns}/availability_probe.py" bundle --out "${state}/bundles" --variant a)"
sha="$(ngbr_get 'd["sha256"]' <<< "${bundle}")"
ngbr_publish_bundle "${state}/bundles/${sha}" "${sha}"
ngbr admin migrate-db > /dev/null
# Stored policy without touching the kernel: a boot starts from rows written before.
sqlite3 "${GEOBLOCK_VAR_DIR}/rules.db" \
    "INSERT OR REPLACE INTO policies(country_code, action) VALUES ('AU', 'allow');"

out="${state}/out.json"
name="" want=0 got=0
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
ok_env='d["schema"] == "geoblock.v1" and d["ok"] is True'

x "boot-${variant}-table-absent" 1 nft list table inet geoblock
chk

if [[ "${variant}" == corrupt ]]; then
    file="${GEOBLOCK_VAR_DIR}/datasets/${sha}/country-ranges.json"
    chmod u+w "${file}"
    printf '{"countries":' > "${file}"
    printf 'damaged' > "${GEOBLOCK_VAR_DIR}/datasets/${sha}/country-index.bin"
fi

python3 "${netns}/availability_probe.py" listen --port 22 > /dev/null &
listeners+=($!)
python3 "${netns}/availability_probe.py" listen --port 2222 > /dev/null &
listeners+=($!)
sleep 0.5

if [[ "${variant}" == good ]]; then
    x boot-good 0 ngbr admin boot-restore
    chk "${ok_env}" 'd["data"]["mode"] == "full"' 'd["data"]["degraded"] is False' \
        'd["data"]["apply"]["kernel_state"] == "healthy"'
    x boot-good-status 0 ngbr status
    chk "${ok_env}" 'd["data"]["healthy"] is True' 'd["data"]["kernel"]["state"] == "healthy"'
    x boot-good-again 0 ngbr admin boot-restore
    chk "${ok_env}" 'd["data"]["mode"] in ("none", "full")'
else
    x boot-corrupt 0 ngbr admin boot-restore
    chk "${ok_env}" 'd["data"]["mode"] == "rescue"' 'd["data"]["degraded"] is True' \
        'd["data"]["ssh_ports"] == [22]'
    x boot-corrupt-status 3 ngbr status
    chk "${ok_env}" 'd["data"]["healthy"] is False' 'd["data"]["kernel"]["state"] in ("rescue", "drift")'
    nft list table inet geoblock > "${state}/rescue.nft"
    cp "${state}/rescue.nft" "$(dirname -- "${results}")/cli-rescue-table.nft"
    x boot-corrupt-rescue-shape 0 cat "${state}/rescue.nft"
    python3 - "${state}/rescue.nft" "${results}" <<'PY'
import json, re, sys
text = open(sys.argv[1]).read()
rules = [line.strip() for line in text.splitlines()
         if line.strip() and not line.strip().startswith(("table", "chain", "type", "}", "set",
                                                           "map", "elements", "flags",
                                                           "comment"))]
failed = []
for needle in ("ct state established,related accept", 'iifname "lo" accept',
               "tcp dport 22 accept", "drop"):
    if not any(needle in rule for rule in rules):
        failed.append(f"missing: {needle}")
if "log" in text:
    failed.append("rescue table logs")
if re.search(r"GEOBLOCK-(ACCEPT|DROP)", text):
    failed.append("rescue table has log prefixes")
line = {"check": "boot-corrupt-rescue-shape", "ok": not failed, "exit": 0, "want_exit": 0,
        "failed": failed, "rules": rules}
print(json.dumps(line, sort_keys=True))
open(sys.argv[2], "a").write(json.dumps(line, sort_keys=True) + "\n")
PY
fi

# Real connections through whatever table boot-restore left.
probe() {
    # probe <name> <source> <target> <want-matched true|false>
    x "boot-${variant}-probe-$1" 0 ngbt_peer "${bin}" admin probe-tcp --target "$3" \
        --source "$2" --timeout-ms 700 --expect-prefix SSH-2.0-test --json
    chk "${ok_env}" "d['data']['matched'] is $4"
}
if [[ "${variant}" == good ]]; then
    probe kr-22 198.18.16.9 198.18.0.1:22 True
    probe kr-2222 198.18.16.9 198.18.0.1:2222 True
    probe au-2222 198.18.48.9 198.18.0.1:2222 True
    probe us-22 198.18.32.9 198.18.0.1:22 False
    probe us6-22 2001:db8:20::9 '[2001:db8:ffff::1]:22' False
    probe private-2222 10.9.9.9 198.18.0.1:2222 True
else
    probe kr-22 198.18.16.9 198.18.0.1:22 True
    probe kr-2222 198.18.16.9 198.18.0.1:2222 False
    probe us-22 198.18.32.9 198.18.0.1:22 True
    probe us-2222 198.18.32.9 198.18.0.1:2222 False
    probe us6-2222 2001:db8:20::9 '[2001:db8:ffff::1]:2222' False
    probe private-2222 10.9.9.9 198.18.0.1:2222 True
fi
python3 "${here}/cli_helper.py" complete --results "${results}" --scenario "boot-${variant}" \
    --steps "${foreign_steps}" -- "${foreign_changed[@]}"
