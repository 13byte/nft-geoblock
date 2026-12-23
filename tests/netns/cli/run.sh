#!/usr/bin/env bash
# Contract: driver of the CLI namespace suite: the real nft-geoblock binary against a real kernel.
#   Inputs: root; [nft-geoblock-binary] (default target/release/nft-geoblock, built when absent).
#   Steps: run tests/netns/cli/scenario.sh, tests/netns/cli/first-command.sh,
#     tests/netns/cli/config.sh, tests/netns/cli/ssh-in-force.sh, tests/netns/cli/logd.sh,
#     tests/netns/cli/logd-failures.sh, then tests/netns/cli/boot.sh good, corrupt and invalid,
#     each in its
#     own fresh namespace through
#     tests/netns/run-in-netns.sh; collect their result lines (cli_helper.py expect format) in
#     this run's /tmp work directory.
#   Checks: every scenario exits 0, every result line is ok, and each scenario wrote its
#     closing line (`scenario-complete:<name>`, which also says the foreign view stayed
#     byte-identical after every step of that scenario), so a scenario that stopped early
#     cannot pass.
#   Outputs: the results are judged in the work directory, then copied with the scenarios'
#     side files to target/netns/ (cli-results.jsonl, cli-ops-log.jsonl,
#     cli-rescue-table.nft, cli-<scenario>.log); failing checks on stderr; one JSON line on
#     stdout {"suite":"netns-cli","ok":bool,"checks":N,"failed":[names],"missing":[names],
#     "scenarios":[{"name","exit"}]}; exit 0 only when every check above holds.
#   Must not: change kernel state of the host namespace (this driver only starts namespaces);
#     write outside target/netns and /tmp.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
cd "${root}"
if [[ "$(id -u)" -ne 0 ]]; then
    printf '{"suite":"netns-cli","ok":false,"error":{"code":"not_root"}}\n'
    exit 6
fi
bin="${1:-${root}/target/release/nft-geoblock}"
[[ -x "${bin}" ]] || cargo +1.100.1 build --release -p nft-geoblock >&2
bin="$(realpath -e -- "${bin}")"
work="$(mktemp -d /tmp/ngbt-cli-run.XXXXXX)"
trap 'rm -rf -- "${work}"' EXIT
results="${work}/cli-results.jsonl"
: > "${results}"

scenarios=()
run() {
    local name="$1" status=0
    shift
    tests/netns/run-in-netns.sh "$@" > "${work}/cli-${name}.log" 2>&1 || status=$?
    scenarios+=("{\"name\":\"${name}\",\"exit\":${status}}")
}
run main tests/netns/cli/scenario.sh "${bin}" "${results}"
run first-command tests/netns/cli/first-command.sh "${bin}" "${results}"
run config tests/netns/cli/config.sh "${bin}" "${results}"
run ssh-in-force tests/netns/cli/ssh-in-force.sh "${bin}" "${results}"
run logd tests/netns/cli/logd.sh "${bin}" "${results}"
run logd-failures tests/netns/cli/logd-failures.sh "${bin}" "${results}"
run boot-good tests/netns/cli/boot.sh "${bin}" "${results}" good
run boot-corrupt tests/netns/cli/boot.sh "${bin}" "${results}" corrupt
run boot-invalid tests/netns/cli/boot.sh "${bin}" "${results}" invalid

mkdir -p target/netns
cp -- "${work}"/cli-* target/netns/

joined="$(IFS=,; printf '%s' "${scenarios[*]}")"
python3 - "${results}" "${joined}" <<'PY'
import json, sys
lines = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
scenarios = json.loads("[" + sys.argv[2] + "]")
failed = [l for l in lines if not l["ok"]]
for line in failed:
    print(json.dumps(line, sort_keys=True), file=sys.stderr)
names = {l["check"] for l in lines}
missing = [f"scenario-complete:{s['name']}" for s in scenarios
           if f"scenario-complete:{s['name']}" not in names]
ok = bool(lines) and not failed and not missing and all(s["exit"] == 0 for s in scenarios)
print(json.dumps({"suite": "netns-cli", "ok": ok, "checks": len(lines),
                  "failed": [l["check"] for l in failed], "missing": missing,
                  "scenarios": scenarios}, sort_keys=True))
sys.exit(0 if ok else 1)
PY
