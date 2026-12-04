#!/usr/bin/env bash
# Contract: main scenario of the CLI namespace suite: the real nft-geoblock binary against a real
#   kernel, asserting JSON envelopes and exit codes (run by tests/netns/cli/run.sh through
#   run-in-netns.sh; refuses the host namespaces).
#   Inputs: $1 = nft-geoblock binary, $2 = results file (JSON lines appended by cli_helper.py expect).
#   Steps (dataset: availability_probe.py bundle a, no overlapping countries): status before
#     any apply; reconcile; status; allow AU (mutation fields, the table replaced) and its repeat
#     (unchanged); block KR (protected_country); writer lock held by another process
#     (cli_helper.py hold-lock) -> reconcile and block exit 4 lock_busy naming the holder; failing
#     kernel apply (GEOBLOCK_NFT shim refusing `-f`) on block AU -> exit 5 saved_not_applied, the
#     table byte-identical, status 3, reconcile repairs; doctor (ok, sections, the four log
#     files); explain for protected / blocked / static / unknown, both families; counters; check;
#     render (the removed --policy flag is a usage error); a deleted rule -> doctor exit 3
#     with kernel_drift, status 3, reconcile
#     heals; logs --json --stream ops --lines 20; unit files against `nft-geoblock schema --json`.
#     Foreign objects (rust_state.sh ngbr_foreign_setup) are created first; the foreign view
#     is compared with its baseline after every step.
#   Outputs: result lines on stdout and in $2, closed by `scenario-complete:main` (ok only
#     when the foreign view never changed); cli-ops-log.jsonl next to $2; exit 0 (the driver
#     judges the results).
#   Must not: run outside a private namespace (checked); write outside its /tmp state dir and
#     the directory of $2; reach the host's systemd (rust_state.sh shims).
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
netns="$(cd "${here}/.." && pwd)"
root="$(cd "${netns}/../.." && pwd)"
# shellcheck source=tests/netns/lib.sh
source "${netns}/lib.sh"
# shellcheck source=tests/netns/rust_state.sh
source "${netns}/rust_state.sh"
require_private_netns
require_private_mountns

bin="$(realpath -e -- "$1")"
results="$2"
state="$(mktemp -d /tmp/ngbt-cli.XXXXXX)"
trap 'rm -rf -- "${state}"' EXIT
ip link set lo up
ngbr_setup "${state}" "${bin}"
ngbr_foreign_setup
ngbr_foreign_view > "${state}/foreign-baseline.txt"
foreign_steps=0
foreign_changed=()
bundle="$(python3 "${netns}/availability_probe.py" bundle --out "${state}/bundles" --variant a)"
sha="$(ngbr_get 'd["sha256"]' <<< "${bundle}")"
ngbr_publish_bundle "${state}/bundles/${sha}" "${sha}"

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
ok_env='d["schema"] == "geoblock.v1" and d["ok"] is True'
err_env() { printf 'd["ok"] is False and d["error"]["code"] == "%s" and d["error"]["exit_code"] == %s' "$1" "$2"; }

x migrate-db 0 ngbr admin migrate-db
chk "${ok_env}" 'd["data"]["protected_added"] == ["KR"]'

x status-before-apply 3 ngbr status
chk "${ok_env}" 'd["data"]["kernel"]["state"] == "unattached"' 'd["data"]["healthy"] is False'

x reconcile-first 0 ngbr reconcile
chk "${ok_env}" 'd["data"]["apply"]["mode"] == "full"' 'd["data"]["apply"]["kernel_state"] == "healthy"'

x status-after-apply 0 ngbr status
chk "${ok_env}" 'd["data"]["healthy"] is True' 'd["data"]["kernel"]["state"] == "healthy"' \
    'd["data"]["default_verdict"] == "drop"' \
    'd["data"]["kernel"]["policy_hash"] == d["data"]["policy_hash_desired"]'

x allow-AU 0 ngbr allow AU
chk "${ok_env}" 'd["data"]["changed"] is True' \
    'd["data"]["revision_new"] == d["data"]["revision_old"] + 1' \
    'd["data"]["policy_hash_old"] != d["data"]["policy_hash_new"]' \
    'len(d["data"]["policy_hash_new"]) == 64' \
    'd["data"]["apply"]["mode"] == "full"' 'd["data"]["apply"]["kernel_state"] == "healthy"' \
    'd["data"]["apply"]["policy_hash"] == d["data"]["policy_hash_new"]' \
    'd["data"]["countries"] == ["AU"]' 'd["data"]["expires_at"] is None'
hash_au="$(ngbr_get 'd["data"]["policy_hash_new"]' < "${out}")"

x allow-AU-again 0 ngbr allow AU
chk "${ok_env}" 'd["data"]["changed"] is False' 'd["data"]["apply"]["mode"] == "none"' \
    "d['data']['policy_hash_new'] == '${hash_au}'"

x allow-temporary 0 ngbr allow JP --duration 30m
chk "${ok_env}" 'd["data"]["changed"] is True' 'd["data"]["expires_at"] is not None' \
    'd["data"]["apply"]["mode"] == "full"' 'd["data"]["overrides"] == 1'
x remove-JP 0 ngbr remove JP
chk "${ok_env}" 'd["data"]["changed"] is True' 'd["data"]["overrides"] == 0' \
    "d['data']['policy_hash_new'] == '${hash_au}'"

x block-KR 2 ngbr block KR
chk "$(err_env protected_country 2)" 'd["command"] == "block"'
x block-bad-country 2 ngbr block ZZZ
chk 'd["ok"] is False and d["error"]["exit_code"] == 2'
x block-bad-duration 2 ngbr block US --duration 5y
chk 'd["ok"] is False and d["error"]["exit_code"] == 2'

# Writer lock held by another process (same flock and owner line as the tool's lock).
coproc HOLDER { python3 "${here}/cli_helper.py" hold-lock --var-dir "${GEOBLOCK_VAR_DIR}"; }
holder_out="${HOLDER[0]}" holder_in="${HOLDER[1]}"
read -r -t 20 held_line <&"${holder_out}" || held_line='{}'
holder_pid="$(ngbr_get 'd.get("pid")' <<< "${held_line}")"
x lock-busy-reconcile 4 env GEOBLOCK_RECONCILE_LOCK_TIMEOUT=1 "${bin}" reconcile --json
chk "$(err_env lock_busy 4)" "'${holder_pid}' in __import__('json').dumps(d['error']['detail'])"
started=${SECONDS}
x lock-busy-block 4 ngbr block BR
chk "$(err_env lock_busy 4)" "'${holder_pid}' in __import__('json').dumps(d['error']['detail'])"
lock_wait=$(( SECONDS - started ))
x status-while-locked 0 ngbr status
chk "${ok_env}" 'd["data"]["healthy"] is True'
exec {holder_in}>&-
wait "${HOLDER_PID:-0}" 2> /dev/null || true
printf '{"check":"lock-busy-block-wait-seconds","ok":%s,"exit":0,"want_exit":0,"failed":[],"seconds":%s}\n' \
    "$([[ ${lock_wait} -ge 25 && ${lock_wait} -le 40 ]] && echo true || echo false)" "${lock_wait}" \
    | tee -a "${results}"

# A failing kernel apply: the nft shim refuses `-f` and passes reads through.
cat > "${state}/bin/nft-fail" <<'SHIM'
#!/usr/bin/env bash
# Contract: test shim; refuses every `nft -f` (apply), runs every other nft call unchanged.
for arg in "$@"; do
    if [[ "${arg}" == -f ]]; then
        echo "nft-fail shim: apply refused" >&2
        exit 1
    fi
done
exec /usr/sbin/nft "$@"
SHIM
chmod 0755 "${state}/bin/nft-fail"
nft -s list table inet geoblock > "${state}/table-before.nft"
x block-AU-apply-fails 5 env GEOBLOCK_NFT="${state}/bin/nft-fail" "${bin}" block AU --json
chk "$(err_env saved_not_applied 5)"
nft -s list table inet geoblock > "${state}/table-after.nft"
printf '{"check":"failed-apply-keeps-table","ok":%s,"exit":0,"want_exit":0,"failed":[]}\n' \
    "$(cmp -s "${state}/table-before.nft" "${state}/table-after.nft" && echo true || echo false)" \
    | tee -a "${results}"
x marker-still-previous 0 grep -c "policy=${hash_au}" "${state}/table-after.nft"
printf '{"check":"%s","ok":%s,"exit":%s,"want_exit":0,"failed":[]}\n' "${name}" \
    "$([[ ${got} -eq 0 ]] && echo true || echo false)" "${got}" | tee -a "${results}"
x list-after-failed-apply 0 ngbr list --filter AU
chk "${ok_env}" '[(r["action"], r["kind"]) for r in d["data"]["countries"]] == [("block", "permanent")]'
x status-after-failed-apply 3 ngbr status
chk "${ok_env}" 'd["data"]["healthy"] is False' "d['data']['kernel']['policy_hash'] == '${hash_au}' or d['data']['kernel']['state'] != 'healthy'"
x reconcile-after-failed-apply 0 ngbr reconcile
chk "${ok_env}" 'd["data"]["apply"]["mode"] == "full"' 'd["data"]["apply"]["kernel_state"] == "healthy"'
x status-repaired 0 ngbr status
chk "${ok_env}" 'd["data"]["healthy"] is True'

x doctor 0 ngbr doctor
chk "${ok_env}" 'd["data"]["ok"] is True' \
    'all(k in d["data"] for k in ("problems", "version", "paths", "database", "dataset", "policy", "kernel", "hooks", "foreign_tables", "lock", "units", "ssh", "log_pipeline", "operations"))' \
    'not [p for p in d["data"]["problems"] if p["code"].startswith("kernel_")]' \
    '[(f["name"], f["path"].rsplit("/", 1)[-1]) for f in d["data"]["log_pipeline"]["files"]] == [("drop_log", "drop.jsonl"), ("access_log", "access.jsonl"), ("ops_log", "ops.jsonl"), ("update_log", "update.jsonl")]' \
    'd["data"]["log_pipeline"]["nflog_group"] == 4237' \
    '(d["data"]["log_pipeline"]["accept_log_rate"], d["data"]["log_pipeline"]["drop_log_rate"]) == ("unlimited", "unlimited")' \
    'd["data"]["log_pipeline"]["legacy_configs"] == []' \
    '[p["severity"] for p in d["data"]["problems"] if p["code"] == "log_rate_unlimited"] == ["info"]'

explain() {
    # explain <address> <matched> <verdict> <VERDICT-CC of the record a packet leaves>
    x "explain-$1" 0 ngbr explain "$1"
    chk "${ok_env}" "d['data']['matched'] == '$2'" "d['data']['verdict'] == '$3'" \
        "d['data']['log_prefix'] == 'GEOBLOCK-${4%%-*}'" "d['data']['log_cc'] == '${4#*-}'"
}
explain 198.18.16.5 protected accept ACCEPT-KR
explain 2001:db8:10::5 protected accept ACCEPT-KR
explain 198.18.32.5 country drop DROP-US
explain 2001:db8:20::5 country drop DROP-US
explain 198.18.48.5 country drop DROP-AU
explain 198.18.96.5 country drop DROP-JP
explain 10.1.2.3 static accept ACCEPT-STATIC
explain fd12::5 static accept ACCEPT-STATIC
explain 198.19.200.1 default drop DROP-UNKNOWN
explain 2001:db8:f000::1 default drop DROP-UNKNOWN
x explain-invalid 2 ngbr explain 300.1.2.3
chk "$(err_env invalid_address 2)"

x counters 0 ngbr counters
chk "${ok_env}" '"input" in [c["chain"] for c in d["data"]["chains"]]' \
    'any(r["log_prefix"] for c in d["data"]["chains"] for r in c["rules"])' \
    'all(isinstance(r["packets"], int) for c in d["data"]["chains"] for r in c["rules"])'
x check 0 ngbr check
chk "${ok_env}" 'd["data"]["ok"] is True' 'd["data"]["script_bytes"] > 0'
x render 0 ngbr render --include-script
chk "${ok_env}" '"delete table inet geoblock" in __import__("json").dumps(d["data"])' \
    '"group 4237" in __import__("json").dumps(d["data"])' \
    '"flush chain" not in __import__("json").dumps(d["data"])'
x render-policy-removed 2 ngbr render --policy
chk 'd["ok"] is False and d["error"]["exit_code"] == 2'

handle="$(nft -a list chain inet geoblock input | awk '/iifname "lo" accept/ {print $NF}')"
nft delete rule inet geoblock input handle "${handle}"
x doctor-drift 3 ngbr doctor
chk "${ok_env}" 'd["data"]["ok"] is False' \
    '"kernel_drift" in [p["code"] for p in d["data"]["problems"]]'
x status-drift 3 ngbr status
chk "${ok_env}" 'd["data"]["kernel"]["state"] == "drift"'
x reconcile-drift 0 ngbr reconcile
chk "${ok_env}" 'd["data"]["apply"]["mode"] == "full"' 'd["data"]["apply"]["kernel_state"] == "healthy"'
x doctor-healed 0 ngbr doctor
chk "${ok_env}" 'd["data"]["ok"] is True'

x logs-ops 0 "${bin}" logs --json --stream ops --lines 20
chk --lines 'len(d) == 20' \
    'all(l["schema"] == "geoblock.op.v1" and l["ts"][19] in "+-" for l in d)' \
    'all(l["op_id"] and isinstance(l["duration_ms"], int) for l in d)' \
    '{"reconcile", "doctor"} <= {l["command"] for l in d} or {"reconcile"} <= {l["command"] for l in d}'
x logs-ops-all 0 "${bin}" logs --json --stream ops --lines 1000
chk --lines '{"allow", "block", "remove", "reconcile", "admin migrate-db"} <= {l["command"] for l in d} or {"allow", "block", "remove", "reconcile"} <= {l["command"] for l in d}' \
    'any(l["command"] == "block" and l["ok"] is False for l in d)' \
    'len({l["op_id"] for l in d}) >= 10'
cp "${out}" "$(dirname -- "${results}")/cli-ops-log.jsonl"

x schema 0 "${bin}" schema --json
cp "${out}" "${state}/schema.json"
python3 "${here}/cli_helper.py" units --results "${results}" --schema "${state}/schema.json" \
    --units "${root}/config/systemd"
x shim-calls 0 cat "${state}/shim-calls.log"
printf '{"check":"systemctl-shim-show-only","ok":%s,"exit":0,"want_exit":0,"failed":[]}\n' \
    "$(grep -qv '^systemctl show ' "${out}" && echo false || echo true)" | tee -a "${results}"
python3 "${here}/cli_helper.py" complete --results "${results}" --scenario main \
    --steps "${foreign_steps}" -- "${foreign_changed[@]}"
