#!/usr/bin/env bash
# Contract: availability suite for the nft-geoblock binary.
#   Purpose: while a prober in the peer namespace opens a TCP connection every 20 ms from
#     protected-country (KR) sources, v4 and v6 alternating, to a banner listener
#     (`SSH-2.0-test`) on the fake host's management port (22, the sshd shim's port), and a
#     second prober does the same from blocked-country (US) sources, run in sequence: first
#     full apply (`nft-geoblock reconcile`), policy changes (`allow AU`, `block AU`, a temporary
#     override `allow AU --duration 1m`), `reconcile --force-full`, a dataset change (second
#     bundle published + `reconcile`), table delete + re-apply (`nft delete table inet
#     geoblock` here, then `reconcile`), rescue (table deleted, ranges and country index
#     damaged, `nft-geoblock admin boot-restore` installs the rescue table, ranges repaired,
#     `reconcile` replaces the rescue table), `allow-all` and `block-all` (default-shape
#     flips). Each command is a window, followed by a 1.5 s steady window. Foreign objects
#     (rust_state.sh ngbr_foreign_setup) exist throughout.
#   Checks (availability_probe.py analyze): the protected prober never fails, from the empty
#     kernel before the first apply to the end, including the windows in which the table is
#     deliberately absent and the rescue table is installed; both probers were alive when the
#     last window ended, exited cleanly, and made attempts in every steady window and at least
#     half of the attempts their interval allows over the whole run; the blocked prober never
#     connects while a healthy table blocks US and always connects while no table filters it
#     (table absent, rescue: port 22 is open to every source); every command exits as expected
#     and `nft-geoblock status` reports the expected state after it; the foreign view is
#     byte-identical to its baseline after every window.
#   Usage: tests/netns/run-in-netns.sh tests/netns/availability.sh [nft-geoblock-binary]
#     (default target/release/nft-geoblock).
#   Outputs: the report (per-window attempts/failures, apply modes, foreign checks) is
#     written in this run's /tmp state directory and judged there, then copied to
#     $NGBT_OUT/availability.json (default target/netns/); one JSON summary line on stdout.
#     Exit 0 when every check holds, 1 otherwise, 6 outside a private namespace.
#   Must not: run outside run-in-netns.sh (checked); write outside $NGBT_OUT and its own
#     mktemp directory under /tmp; reach the host's systemd (shims, rust_state.sh).
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "${here}/../.." && pwd)"
# shellcheck source=tests/netns/lib.sh
source "${here}/lib.sh"
# shellcheck source=tests/netns/rust_state.sh
source "${here}/rust_state.sh"
require_private_netns
require_private_mountns

bin="$(realpath -e -- "${1:-${root}/target/release/nft-geoblock}")"
out_dir="${NGBT_OUT:-${root}/target/netns}"
interval=0.02
state="$(mktemp -d /tmp/ngbt-avail.XXXXXX)"
pids=()
cleanup() {
    touch "${state}/stop" 2> /dev/null || true
    local pid
    for pid in "${pids[@]}"; do
        kill "${pid}" 2> /dev/null || true
        wait "${pid}" 2> /dev/null || true
    done
    fake_host_down
    rm -rf -- "${state}"
}
trap cleanup EXIT

fail() {
    printf '{"suite":"netns-availability","ok":false,"error":{"code":"%s"}}\n' "$1"
    exit 1
}

fake_host_up
ngbr_setup "${state}" "${bin}"
ngbr_foreign_setup
ngbr_foreign_view > "${state}/foreign-baseline.txt"

bundle_a="$(python3 "${here}/availability_probe.py" bundle --out "${state}/bundles" --variant a)"
bundle_b="$(python3 "${here}/availability_probe.py" bundle --out "${state}/bundles" --variant b)"
sha_a="$(ngbr_get 'd["sha256"]' <<< "${bundle_a}")"
sha_b="$(ngbr_get 'd["sha256"]' <<< "${bundle_b}")"
ngbr_publish_bundle "${state}/bundles/${sha_a}" "${sha_a}"
ngbr admin migrate-db > "${state}/migrate.json"

port=22
python3 "${here}/availability_probe.py" listen --port "${port}" > "${state}/listen.out" &
listener_pid=$!
pids+=("${listener_pid}")
for _ in $(seq 100); do
    grep -q ready "${state}/listen.out" 2> /dev/null && break
    sleep 0.05
done
grep -q ready "${state}/listen.out" || fail listener_not_ready
protected_log="${state}/availability-protected.jsonl"
blocked_log="${state}/availability-blocked.jsonl"
phases="${state}/availability-phases.jsonl"
: > "${protected_log}"
: > "${blocked_log}"
: > "${phases}"
ngbt_peer python3 "${here}/availability_probe.py" probe --src 198.18.16.10 --src 2001:db8:10::10 \
    --dst4 "${NGBT_HOST4}" --dst6 "${NGBT_HOST6}" --port "${port}" --interval "${interval}" \
    --timeout 1.0 --stop "${state}/stop" --out "${protected_log}" &
protected_pid=$!
pids+=("${protected_pid}")
ngbt_peer python3 "${here}/availability_probe.py" probe --src 198.18.32.10 --src 2001:db8:20::10 \
    --dst4 "${NGBT_HOST4}" --dst6 "${NGBT_HOST6}" --port "${port}" --interval "${interval}" \
    --timeout 0.3 --stop "${state}/stop" --out "${blocked_log}" &
blocked_pid=$!
pids+=("${blocked_pid}")

now() { python3 -c 'import time; print(repr(time.time()))'; }

# window <name> <protected-rule> <blocked-rule> <expect-exit> <command...>: run a command (or
# `sleep` for a steady window), compare the foreign view with its baseline, and append the
# window to the phases file.
window() {
    local name="$1" prule="$2" brule="$3" expect="$4" start end status=0 foreign=true
    shift 4
    start="$(now)"
    "$@" > "${state}/cmd.out" 2> "${state}/cmd.err" || status=$?
    end="$(now)"
    ngbr_foreign_same "${state}/foreign-baseline.txt" 2>> "${state}/foreign.diff" || foreign=false
    python3 - "${name}" "${prule}" "${brule}" "${expect}" "${start}" "${end}" "${status}" \
        "${state}/cmd.out" "${foreign}" "$*" >> "${phases}" <<'PY'
import json, sys
name, prule, brule, expect, start, end, status, out, foreign, command = sys.argv[1:11]
try:
    envelope = json.loads(open(out).read() or "null")
except json.JSONDecodeError:
    envelope = None
data = ((envelope or {}).get("data") or {}) if isinstance(envelope, dict) else {}
apply = data.get("apply") or {}
print(json.dumps({
    "window": name, "protected": prule, "blocked": brule, "start": float(start),
    "end": float(end), "exit": int(status), "expect_exit": int(expect),
    "command": command if not command.startswith("sleep") else None,
    "apply_mode": apply.get("mode") or data.get("mode"),
    "kernel_state": apply.get("kernel_state"),
    "error": (envelope or {}).get("error") if isinstance(envelope, dict) else None,
    "foreign_equal": foreign == "true",
}, sort_keys=True))
PY
}

# health <expected-exit> <expected-state>[|<state>...]: `nft-geoblock status`, recorded as a
# zero-length window.
health() {
    local status=0
    ngbr status > "${state}/status.json" 2> /dev/null || status=$?
    python3 - "${status}" "$1" "$2" "${state}/status.json" >> "${phases}" <<'PY'
import json, sys, time
status, want_exit, want_states, path = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], sys.argv[4]
envelope = json.loads(open(path).read() or "null") or {}
state = ((envelope.get("data") or {}).get("kernel") or {}).get("state")
ok = status == want_exit and state in want_states.split("|")
now = time.time()
print(json.dumps({"window": f"status:{want_states}", "protected": "free", "blocked": "free",
                  "start": now, "end": now, "exit": status, "expect_exit": want_exit,
                  "command": "status", "problems": [] if ok else [f"status:{status}:{state}"]},
                 sort_keys=True))
PY
}

steady() { window "$1:steady" must "$2" 0 sleep 1.5; }

dataset_file="${GEOBLOCK_VAR_DIR}/datasets/${sha_b}/country-ranges.json"
index_file="${GEOBLOCK_VAR_DIR}/datasets/${sha_b}/country-index.bin"
# Both files a table can be compiled from: an apply reads the ranges only without a usable index.
damage_dataset() {
    [[ -s "${index_file}" ]] || return 1
    printf 'damaged' > "${index_file}"
    chmod u+w "${dataset_file}"
    printf '{"countries":' > "${dataset_file}"
}
# The ranges only: the next apply writes the index again.
repair_dataset() {
    cp -- "${state}/bundles/${sha_b}/country-ranges.json" "${dataset_file}"
    chmod 0600 "${dataset_file}"
}

sleep 0.5
steady pre-apply always
window first-apply must free 0 ngbr reconcile
health 0 healthy
steady first-apply never
window policy-allow-AU must never 0 ngbr allow AU
health 0 healthy
steady policy-allow-AU never
window policy-block-AU must never 0 ngbr block AU
steady policy-block-AU never
window policy-allow-AU-1m must never 0 ngbr allow AU --duration 1m
health 0 healthy
steady policy-allow-AU-1m never
window force-full must never 0 ngbr reconcile --force-full
health 0 healthy
steady force-full never
window dataset-publish must never 0 ngbr_publish_bundle "${state}/bundles/${sha_b}" "${sha_b}"
window dataset-reconcile must never 0 ngbr reconcile
health 0 healthy
steady dataset-change never
window drift-delete-table must free 0 nft delete table inet geoblock
health 3 unattached
steady table-absent always
window drift-reconcile must free 0 ngbr reconcile
health 0 healthy
steady drift-repair never
window rescue-delete-table must free 0 nft delete table inet geoblock
window rescue-damage-dataset must always 0 damage_dataset
window rescue-boot-restore must free 0 ngbr admin boot-restore
health 3 rescue
steady rescue always
window rescue-repair-dataset must always 0 repair_dataset
window rescue-reconcile must free 0 ngbr reconcile
health 0 healthy
steady rescue-replaced never
window allow-all must free 0 ngbr allow-all
health 0 healthy
steady allow-all always
window block-all must free 0 ngbr block-all
health 0 healthy
steady block-all never

alive=true
for pid in "${protected_pid}" "${blocked_pid}" "${listener_pid}"; do
    kill -0 "${pid}" 2> /dev/null || alive=false
done
touch "${state}/stop"
probers_exit=0
wait "${protected_pid}" || probers_exit=$?
wait "${blocked_pid}" || probers_exit=$?
status=0
python3 "${here}/availability_probe.py" analyze --phases "${phases}" \
    --protected "${protected_log}" --blocked "${blocked_log}" --interval "${interval}" \
    --probers-alive "${alive}" --probers-exit "${probers_exit}" \
    --out "${state}/availability.json" || status=$?
mkdir -p "${out_dir}"
cp -- "${state}/availability.json" "${out_dir}/availability.json"
if [[ -s "${state}/foreign.diff" ]]; then
    head -c 4000 "${state}/foreign.diff" >&2
fi
exit "${status}"
