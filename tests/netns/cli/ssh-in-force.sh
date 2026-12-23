#!/usr/bin/env bash
# Contract: SSH pre-check scenario of the CLI namespace suite: a policy command is judged
#   against the table that is really in the kernel, not against the stored policy (docs/ssh.md:
#   "Checked: every policy command", "a source that the table in force already drops ... does
#   not hold later changes back"), with the real binary, a real kernel and real sessions (run
#   through run-in-netns.sh; refuses the host namespaces).
#   Inputs: $1 = nft-geoblock binary, $2 = results file (JSON lines appended by cli_helper.py expect).
#   Topology, sessions and results: as tests/netns/cli/config.sh.
#   Steps; in each a session's source is accepted by the kernel, the stored policy (or the
#     published dataset) would drop it, and an unrelated policy command without
#     --allow-lockout must be refused (exit 6, ssh_lockout) and leave the source reachable:
#     expired  a temporary allow of US that has expired but was not reconciled yet;
#     upgrade  the same with the table 5.0.1 wrote (layout 3, fixtures/table-5.0.1.nft), which
#              the first command after an upgrade finds;
#     unknown  the same with a table of a layout this version does not know;
#     unlisted, unasked  the same with an nft that runs but cannot list the table, or cannot look
#              an element up: the refusal says that the table in force could not be read;
#     vanished, remade  the same with a table that is deleted, or deleted and made again, between
#              the listing and the answer to the element lookup, which then reads "no such
#              element" for a source the table holds;
#     dataset  a dataset published without an apply that moves the source into a blocked country;
#     absent   the table is gone (deleted by hand, a boot that installed nothing);
#     rescue   the rescue table is in force and accepts the sshd port from every source.
#     Then `block US --allow-lockout` is applied and an unrelated command is not refused: a
#     source the table in force drops holds nothing back, also while the table logs connections
#     and other tables change (busy); and one that was stored while the
#     kernel refused the apply (ngbt_refuse_apply) is not in force, so the next command is refused.
#   Outputs: result lines on stdout and in $2, closed by `scenario-complete:ssh-in-force` (ok
#     only when the foreign view never changed); exit 0 only when every result line of this
#     scenario is ok, else 1.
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
results_before="$(wc -l 2> /dev/null < "${results}" || echo 0)"
state="$(mktemp -d /tmp/ngbt-in-force.XXXXXX)"
shells=()
cleanup() {
    local pid
    for pid in "${shells[@]}"; do
        kill "${pid}" 2>/dev/null || true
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
# connects <source>: exit 0 when a new TCP connection from <source> (peer namespace) to the
# fake host's session port is accepted.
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
# reach <name> <source>: a result line, ok when a new connection from <source> is accepted.
reach() {
    local ok=false
    connects "$2" && ok=true
    printf '{"check":"%s","ok":%s,"exit":0,"want_exit":0,"failed":[]}\n' "$1" "${ok}" |
        tee -a "${results}"
}
coproc SESSIONS { python3 "${here}/cli_helper.py" sessions --address "${NGBT_HOST4}" --port 22; }
read -r -t 10 listening <&"${SESSIONS[0]}"
[[ "${listening}" == *listening* ]]
# session <source>: see tests/netns/cli/config.sh.
session() {
    local line port
    ngbt_peer python3 -c 'import socket, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.bind((sys.argv[1], 0))
s.connect((sys.argv[2], 22))
time.sleep(600)' "$1" "${NGBT_HOST4}" &
    shells+=("$!")
    while read -r -t 10 line <&"${SESSIONS[0]}"; do
        [[ "$(ngbr_get 'd["client"]' <<< "${line}")" == "$1" ]] && break
    done
    port="$(ngbr_get 'd["client_port"]' <<< "${line}")"
    env SSH_CONNECTION="$1 ${port} ${NGBT_HOST4} 22" sleep 600 &
    shells+=("$!")
}
# held <check> <address> <policy command...>: the command is refused for the session of <address>.
held() {
    local check="$1" address="$2"
    shift 2
    reach "${check}-reachable-before" "${address}"
    x "${check}-refused" 6 ngbr "$@"
    chk 'd["ok"] is False and d["error"]["code"] == "ssh_lockout"' \
        "d['error']['detail']['sessions'][0]['address'] == '${address}'"
    reach "${check}-reachable-after" "${address}"
}
sha_a="$(python3 "${netns}/availability_probe.py" bundle --out "${state}/bundles" --variant a |
    ngbr_get 'd["sha256"]')"
sha_b="$(python3 "${netns}/availability_probe.py" bundle --out "${state}/bundles" --variant b |
    ngbr_get 'd["sha256"]')"
ngbr_publish_bundle "${state}/bundles/${sha_a}" "${sha_a}"
ngbr admin migrate-db > /dev/null

# expired: US is let in by a temporary rule only; it ends, no reconcile has run yet.
us=198.18.32.5
session "${us}"
x expired-setup 0 ngbr allow US --duration 1m
chk "${ok_env}"
sleep 61
held expired "${us}" allow BR

# upgrade: the policy is still the expired one; the table is the one 5.0.1 applied for it.
nft -f "${netns}/fixtures/table-5.0.1.nft"
held upgrade "${us}" allow BR

# unknown, unlisted, unasked: what the kernel accepts cannot be told, and the stored policy does
# not prove that US is shut out already.
unread='"The table in force could not be read" in d["error"]["message"]'
sed 's/ layout=3"/ layout=99"/' "${netns}/fixtures/table-5.0.1.nft" | nft -f -
held unknown "${us}" allow BR
chk "${unread}" '"layout 99" in d["error"]["message"]'
nft -f "${netns}/fixtures/table-5.0.1.nft"
for broken in unlisted:list unasked:get; do
    shim="${state}/bin/nft-${broken%%:*}"
    printf '#!/usr/bin/env bash\n# Contract: test shim for nft: `%s` fails, the rest works.\n[[ " $* " == *" %s "* ]] && { echo "shim: no %s" >&2; exit 1; }\nexec %s "$@"\n' \
        "${broken#*:}" "${broken#*:}" "${broken#*:}" "$(command -v nft)" > "${shim}"
    chmod 0755 "${shim}"
    export GEOBLOCK_NFT="${shim}"
    held "${broken%%:*}" "${us}" allow BR
    chk "${unread}" "'shim: no ${broken#*:}' in d['error']['message']"
    unset GEOBLOCK_NFT
done

# vanished, remade: nft words an element that is absent and a table that went away after it read
# its cache alike (nft 1.1.7, stopped before the request); the shim makes the second happen.
for moving in vanished: "remade:nft -f ${netns}/fixtures/table-5.0.1.nft"; do
    shim="${state}/bin/nft-${moving%%:*}"
    cat > "${shim}" <<EOF
#!/usr/bin/env bash
# Contract: test shim for nft: the table goes away before \`get\` is answered, the rest works.
[[ " \$* " == *" get "* ]] || exec $(command -v nft) "\$@"
nft delete table inet geoblock
${moving#*:}
printf 'Error: Could not process rule: No such file or directory\n%s\n' "\$*" >&2
exit 1
EOF
    chmod 0755 "${shim}"
    export GEOBLOCK_NFT="${shim}"
    held "${moving%%:*}" "${us}" allow BR
    chk "${unread}" "'it changed while it was read' in d['error']['message']"
    unset GEOBLOCK_NFT
    nft -f "${netns}/fixtures/table-5.0.1.nft"
done

# dataset: every country but BR is allowed; the source is in no country, then BR's.
nowhere=198.18.65.5
x dataset-setup 0 ngbr allow-all
chk "${ok_env}"
x dataset-setup-block 0 ngbr block BR
chk "${ok_env}"
session "${nowhere}"
ngbr_publish_bundle "${state}/bundles/${sha_b}" "${sha_b}"
held dataset "${nowhere}" block CN

# absent: US was blocked on purpose; then the table went away and US logged in.
x absent-setup 0 ngbr block-all --allow-lockout
chk "${ok_env}"
nft delete table inet geoblock
held absent "${us}" allow BR

# rescue: a boot that cannot apply the policy lets every source in on the sshd port.
nft delete table inet geoblock 2> /dev/null || true
marker="$(ngbr config | ngbr_get '[e["value"] for e in d["data"]["entries"] if e["key"] == "paths.install_transaction"][0]')"
touch "${marker}"
x rescue-setup 0 ngbr admin boot-restore
chk "${ok_env}" 'd["data"]["mode"] == "rescue"'
rm -f -- "${marker}"
held rescue "${us}" allow JP

# The deliberate block: in force it holds nothing back, stored only it does not count.
x deliberate-block 0 ngbr block US --allow-lockout
chk "${ok_env}"
x deliberate-later-change 0 ngbr allow BR
chk "${ok_env}"
# busy: with an accept log rate every logged connection adds an element to the table.
kr=198.18.16.5
export GEOBLOCK_ACCEPT_LOG_RATE=1/minute
x busy-setup 0 ngbr reconcile
chk "${ok_env}"
shim="${state}/bin/nft-busy"
cat > "${shim}" <<EOF
#!/usr/bin/env bash
# Contract: test shim for nft: before \`get\` the table logs a connection and another table comes
#   and goes; nft then answers itself.
if [[ " \$* " == *" get "* ]]; then
    ip netns exec ${NGBT_PEER_NS} python3 -c 'import socket
socket.create_connection(("${NGBT_HOST4}", 22), 1.0, ("${kr}", 0))'
    nft list set inet geoblock acc4 | grep -c "${kr}" >> "${state}/busy"
    nft add table ip ngbt_busy
    nft delete table ip ngbt_busy
fi
exec $(command -v nft) "\$@"
EOF
chmod 0755 "${shim}"
export GEOBLOCK_NFT="${shim}"
x busy-later-change 0 ngbr allow CN
chk "${ok_env}"
unset GEOBLOCK_NFT GEOBLOCK_ACCEPT_LOG_RATE
name=busy-logged want=0 got=0
grep -qx "[1-9][0-9]*" "${state}/busy" || got=1
printf '{}' > "${out}"
chk
x stored-setup 0 ngbr allow US
chk "${ok_env}"
x stored-only-block 5 ngbt_while_applies_are_refused "${bin}" block US --allow-lockout --json
chk 'd["ok"] is False and d["error"]["code"] == "saved_not_applied"'
held stored "${us}" allow JP

exec {SESSIONS[1]}>&-
python3 "${here}/cli_helper.py" complete --results "${results}" --scenario ssh-in-force \
    --steps "${foreign_steps}" -- "${foreign_changed[@]}"
# Judge the lines of this scenario only: a caller may collect several scenarios in one file.
tail -n "+$(( results_before + 1 ))" "${results}" | python3 -c 'import json, sys
lines = [json.loads(line) for line in sys.stdin]
sys.exit(0 if lines and all(line["ok"] for line in lines) else 1)'
