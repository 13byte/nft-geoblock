#!/usr/bin/env bash
# Contract: boot-path scenario of the CLI namespace suite: `nft-geoblock admin boot-restore` in an
#   empty namespace (no table), run by tests/netns/cli/run.sh through run-in-netns.sh.
#   Inputs: $1 = nft-geoblock binary, $2 = results file, $3 = good|corrupt|invalid.
#     good: a valid dataset and stored policy -> the policy table (mode full), status exit 0.
#     corrupt: the published country-ranges.json and country-index.bin (a table can be
#     compiled from either) are damaged -> the rescue table (mode rescue, degraded): only
#     established, lo, private sources and the sshd ports (shim: 22) pass; status exit 3. With
#     another sshd (port 2222) in a valid configuration file and an empty GEOBLOCK_SSHD the
#     rescue table opens 2222 and not 22.
#     invalid: the configuration file, which also names the place of the database, has an
#     unknown key -> the same rescue table (detail `rescue: invalid_config: ...`), a `rescue`
#     step in the operation log of the environment's log directory, every other command fails
#     with invalid_config; a second boot-restore fails the same way and leaves the table as it
#     is; the database is unchanged and none appears at the default place. The table deleted
#     again, a file others can write, a refused nft path in the file, a bad value and one
#     that is not UTF-8 in the environment end in the rescue table too. The sshd asked is the
#     configured one: a shim (port 2222) that an invalid file names, together with the log
#     directory of that file, or that the environment names next to a refused nft and a file
#     with a misplaced `sshd`, gives a table that opens 2222 and not 22; without that
#     variable the misplaced key, an sshd set in an inline table, on the line of its table or
#     after a byte order mark in a file that is not TOML, and an sshd that is refused in the
#     file or not UTF-8 in the environment, give exit 1 and no table. With the file repaired
#     `reconcile` replaces the rescue table with the policy and status is healthy.
#     Checked by listing markers and by real connections from the peer namespace with
#     `nft-geoblock admin probe-tcp` (KR and US sources to port 22 connect, to port 2222 do
#     not; a private source connects to both), `invalid` again after the repair.
#     Foreign objects (rust_state.sh ngbr_foreign_setup) are created first; the foreign view
#     is compared with its baseline after every step.
#   Outputs: result lines on stdout and appended to $2, closed by
#     `scenario-complete:boot-<variant>` (ok only when the foreign view never changed); the
#     rescue listing as cli-rescue-table.nft next to $2 (corrupt only); exit 0 (the driver judges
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
config="${GEOBLOCK_VAR_DIR}/config.toml"
write_config() {
    printf '%s\n' "$@" > "${config}"
    chmod 0644 "${config}"
}
db_dir="${GEOBLOCK_VAR_DIR}"
if [[ "${variant}" == invalid ]]; then
    # The database lies where only the configuration file says.
    db_dir="${state}/db"
    mkdir -m 0700 "${db_dir}"
    good_config=('[paths]' "db_path = \"${db_dir}/rules.db\"")
    write_config "${good_config[@]}"
fi
ngbr admin migrate-db > /dev/null
# Stored policy without touching the kernel: a boot starts from rows written before.
sqlite3 "${db_dir}/rules.db" \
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
# chk [--lines] <expr...>: judge the last x.
chk() {
    local lines=()
    if [[ "${1:-}" == --lines ]]; then lines=(--lines); shift; fi
    python3 "${here}/cli_helper.py" expect "${lines[@]}" --results "${results}" \
        "${name}" "${want}" "${got}" "${out}" "$@"
}
ok_env='d["schema"] == "geoblock.v1" and d["ok"] is True'
invalid_env='d["ok"] is False and d["error"]["code"] == "invalid_config"'
# plain <true|false>: a result line for the last x, judged by the caller.
plain() {
    printf '{"check":"%s","ok":%s,"exit":%s,"want_exit":%s,"failed":[]}\n' "${name}" "$1" \
        "${got}" "${want}" | tee -a "${results}"
}
# rescued <name> <code> [env arguments...]: `admin boot-restore` in the environment changed by
# them (NAME=value, -u NAME) installs the rescue table because of <code>, for the sshd ports
# ${want_ports} (default [22]).
rescued() {
    local check="$1" code="$2"
    shift 2
    x "${check}" 0 env "$@" "${bin}" admin boot-restore --json
    chk "${ok_env}" 'd["data"]["mode"] == "rescue"' 'd["data"]["degraded"] is True' \
        "d['data']['ssh_ports'] == ${want_ports:-[22]}" \
        "d['data']['detail'].startswith('rescue: ${code}: ')"
}
# no_rescue <name> <code> <text> [env arguments...]: `admin boot-restore` in that environment
# fails with <code> and a message naming <text>, and there is no table.
no_rescue() {
    local check="$1" code="$2" text="$3"
    shift 3
    x "${check}" 1 env "$@" "${bin}" admin boot-restore --json
    chk 'd["ok"] is False' "d['error']['code'] == '${code}'" "'${text}' in d['error']['message']"
    x "${check}-no-table" 1 nft list table inet geoblock
    chk
}
# rescue_shape: the table in the kernel is the rescue table; its listing goes to rescue.nft.
rescue_shape() {
    nft -s list table inet geoblock > "${state}/rescue.nft" || true
    x "boot-${variant}-rescue-shape" 0 cat "${state}/rescue.nft"
    python3 - "${state}/rescue.nft" "${results}" "${name}" <<'PY'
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
line = {"check": sys.argv[3], "ok": not failed, "exit": 0, "want_exit": 0,
        "failed": failed, "rules": rules}
print(json.dumps(line, sort_keys=True))
open(sys.argv[2], "a").write(json.dumps(line, sort_keys=True) + "\n")
PY
}
# database_digest: every file of the database directory, by name and content.
database_digest() {
    (cd "${db_dir}" && find . -name 'rules.db*' -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum)
}

x "boot-${variant}-table-absent" 1 nft list table inet geoblock
chk

# Another sshd than the environment's shim (port 22), for a configuration file to name.
sshd="${state}/bin/sshd-2222"
printf '#!/usr/bin/env bash\n# Contract: test shim for sshd -T: port 2222.\necho "port 2222"\n' \
    > "${sshd}"
chmod 0755 "${sshd}"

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
elif [[ "${variant}" == corrupt ]]; then
    rescued boot-corrupt dataset_bundle_invalid
    x boot-corrupt-status 3 ngbr status
    chk "${ok_env}" 'd["data"]["healthy"] is False' 'd["data"]["kernel"]["state"] in ("rescue", "drift")'
    rescue_shape
    cp "${state}/rescue.nft" "$(dirname -- "${results}")/cli-rescue-table.nft"
else
    database_before="$(database_digest)"
    write_config "${good_config[@]}" '[logging]' 'keep_file = 3'
    rescued boot-invalid invalid_config
    rescue_shape
    x boot-invalid-status 1 ngbr status
    chk "${invalid_env}"
    x boot-invalid-oplog 0 cat "${GEOBLOCK_LOG_DIR}/ops.jsonl"
    chk --lines '[(l["step"], l["ok"]) for l in d if l["command"] == "admin boot-restore"] == [("start", True), ("rescue", True), ("end", True)]' \
        '[l["detail"]["cause"].split(":")[0] for l in d if l["step"] == "rescue"] == ["invalid_config"]' \
        '[l["detail"]["ports"] for l in d if l["step"] == "rescue"] == [[22]]'
    x boot-invalid-again 1 ngbr admin boot-restore
    chk "${invalid_env}" '"unknown key logging.keep_file" in d["error"]["message"]'
    x boot-invalid-again-untouched 0 nft -s list table inet geoblock
    if [[ "${got}" == 0 ]] && cmp -s "${out}" "${state}/rescue.nft"; then plain true; else plain false; fi
fi

# Real connections through whatever table is in place.
probe() {
    # probe <name> <source> <target> <want-matched True|False>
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

if [[ "${variant}" == corrupt ]]; then
    # An empty variable does not hide the sshd a valid file names.
    nft delete table inet geoblock || true
    write_config '[programs]' "sshd = \"${sshd}\""
    want_ports='[2222]' rescued boot-corrupt-empty-sshd dataset_bundle_invalid GEOBLOCK_SSHD=
    probe empty-sshd-us-2222 198.18.32.9 198.18.0.1:2222 True
    probe empty-sshd-us-22 198.18.32.9 198.18.0.1:22 False
fi

if [[ "${variant}" == invalid ]]; then
    # Every other way the configuration can be refused ends in the same table.
    nft delete table inet geoblock || true
    write_config "${good_config[@]}"
    chmod 0666 "${config}"
    rescued boot-invalid-loose-file invalid_config
    nft delete table inet geoblock || true
    cp /bin/false "${state}/bin/loose-nft"
    chmod 0777 "${state}/bin/loose-nft"
    write_config "${good_config[@]}" '[programs]' "nft = \"${state}/bin/loose-nft\""
    rescued boot-invalid-program invalid_program_path
    nft delete table inet geoblock || true
    write_config "${good_config[@]}"
    rescued boot-invalid-variable invalid_setting GEOBLOCK_PROTECTED_COUNTRIES=kr
    nft delete table inet geoblock || true
    rescued boot-invalid-not-utf8 invalid_setting GEOBLOCK_DATASETS_DIR=$'/x/\xff'
    nft delete table inet geoblock || true

    # The ports are those of the configured sshd, never of another one.
    write_config "${good_config[@]}" "log_dir = \"${state}/file-log\"" '[logging]' 'keep_file = 3' \
        '[programs]' "sshd = \"${sshd}\""
    want_ports='[2222]' rescued boot-invalid-file-sshd invalid_config -u GEOBLOCK_SSHD -u GEOBLOCK_LOG_DIR
    probe file-sshd-us-2222 198.18.32.9 198.18.0.1:2222 True
    probe file-sshd-us-22 198.18.32.9 198.18.0.1:22 False
    x boot-invalid-file-log 0 cat "${state}/file-log/ops.jsonl"
    chk --lines '[l["detail"]["ports"] for l in d if l["step"] == "rescue"] == [[2222]]'
    nft delete table inet geoblock || true
    # The template's sshd line without its [programs] line: which sshd is meant is unclear, and
    # only the environment can settle it.
    write_config "${good_config[@]}" "sshd = \"${state}/bin/sshd\""
    want_ports='[2222]' rescued boot-invalid-env-sshd invalid_config \
        GEOBLOCK_SSHD="${sshd}" GEOBLOCK_NFT="${state}/bin/loose-nft"
    probe env-sshd-us-2222 198.18.32.9 198.18.0.1:2222 True
    nft delete table inet geoblock || true
    no_rescue boot-invalid-misplaced-sshd invalid_config paths.sshd -u GEOBLOCK_SSHD
    write_config "programs = { sshd = \"${sshd}\" }" 'not toml'
    no_rescue boot-invalid-inline-sshd invalid_config 'sshd of line 1' -u GEOBLOCK_SSHD
    write_config "[programs] sshd = \"${sshd}\""
    no_rescue boot-invalid-one-line-sshd invalid_config 'sshd of line 1' -u GEOBLOCK_SSHD
    write_config $'\xef\xbb\xbf'"programs.sshd = \"${sshd}\"" 'not toml'
    no_rescue boot-invalid-bom-sshd invalid_config 'sshd of line 1' -u GEOBLOCK_SSHD
    cp "${sshd}" "${state}/bin/loose-sshd"
    chmod 0777 "${state}/bin/loose-sshd"
    write_config "${good_config[@]}" '[programs]' "sshd = \"${state}/bin/loose-sshd\""
    no_rescue boot-invalid-refused-sshd invalid_program_path GEOBLOCK_SSHD -u GEOBLOCK_SSHD
    write_config "${good_config[@]}"
    no_rescue boot-invalid-env-not-utf8-sshd invalid_setting GEOBLOCK_SSHD GEOBLOCK_SSHD=$'/x/\xff'

    rescued boot-invalid-before-repair invalid_setting GEOBLOCK_PROTECTED_COUNTRIES=kr

    x boot-invalid-database 0 database_digest
    if [[ "$(< "${out}")" == "${database_before}" && -n "${database_before}" \
        && ! -e "${GEOBLOCK_VAR_DIR}/rules.db" ]]; then plain true; else plain false; fi

    # The file is valid again: the next reconcile puts the policy in place of the rescue table.
    x boot-invalid-repaired-status 3 ngbr status
    chk "${ok_env}" 'd["data"]["kernel"]["state"] in ("rescue", "drift")'
    x boot-invalid-reconcile 0 ngbr reconcile
    chk "${ok_env}" 'd["data"]["apply"]["mode"] == "full"'
    x boot-invalid-healthy 0 ngbr status
    chk "${ok_env}" 'd["data"]["healthy"] is True' 'd["data"]["kernel"]["state"] == "healthy"'
    probe repaired-kr-2222 198.18.16.9 198.18.0.1:2222 True
    probe repaired-au-2222 198.18.48.9 198.18.0.1:2222 True
    probe repaired-us-22 198.18.32.9 198.18.0.1:22 False
fi
python3 "${here}/cli_helper.py" complete --results "${results}" --scenario "boot-${variant}" \
    --steps "${foreign_steps}" -- "${foreign_changed[@]}"
