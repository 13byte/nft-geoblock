#!/usr/bin/env bash
# Contract: failure scenarios of the log daemon (CLI namespace suite): the real binary, a real
#   kernel and real packets (run by tests/netns/cli/run.sh through run-in-netns.sh; refuses the
#   host namespaces).
#   Inputs: $1 = nft-geoblock binary, $2 = results file (JSON lines in the format of
#     cli_helper.py expect).
#   Topology: the fake host and its peer (lib.sh); dataset: availability_probe.py bundle a;
#     allowed: KR (protected), JP; every dropped and accepted packet is logged.
#   Scenarios:
#     disk full: drop.jsonl alone lies on a file system without room; no fragment of a record
#       stays at its end, and every record written after there is room again is read back;
#     killed in a write: a cut last line does not swallow the first record of the next run;
#     stopped with a signal: SIGTERM and SIGINT end the daemon with exit 0 and an `end` event;
#       a daemon that was held up until the kernel discarded packets reports the loss before it
#       ends, and ends without working through the packets that still wait; one that waits
#       for a compression before it can rotate writes its records and ends, and the next start
#       compresses the file; a second signal ends a daemon that hangs in its last event.
#   Every step waits for its event (a record in a file, an event of the operation log), never
#   for a time to pass; packets of the group are recorded in the order they were logged, so an
#   access record shows that everything logged before it was dealt with.
#   Outputs: result lines on stdout and in $2, closed by `scenario-complete:logd-failures` (ok
#     only when the foreign view never changed); exit 0 (the driver judges the results).
#   Must not: run outside a private namespace (checked); write outside its /tmp state directory
#     and $2; leave a process or a mount behind.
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
state="$(mktemp -d /tmp/ngbt-logd-failures.XXXXXX)"
logd_pid=""
cleanup() {
    [[ -z "${logd_pid}" ]] || kill -KILL "${logd_pid}" 2> /dev/null || true
    wait 2> /dev/null || true
    fake_host_down
    umount "${state}/log/drop.jsonl" "${state}/full" 2> /dev/null || true
    rm -rf -- "${state}"
}
trap cleanup EXIT
fake_host_up
ngbr_setup "${state}" "${bin}"
ngbr_foreign_setup
ngbr_foreign_view > "${state}/foreign-baseline.txt"
foreign_steps=0
foreign_changed=()

ops="${GEOBLOCK_LOG_DIR}/ops.jsonl"
access="${GEOBLOCK_LOG_DIR}/access.jsonl"
drop="${GEOBLOCK_LOG_DIR}/drop.jsonl"
# check <name> <what was seen> <command...>: one result line, ok when the command succeeds.
check() {
    local name="$1" seen="$2" ok=true
    shift 2
    "$@" || ok=false
    python3 -c 'import json, sys
name, ok, seen = sys.argv[1:]
print(json.dumps({"check": name, "ok": ok == "true", "exit": 0, "want_exit": 0,
                  "failed": [] if ok == "true" else [seen]}, sort_keys=True))' \
        "${name}" "${ok}" "${seen}" | tee -a "${results}"
}
# finished <scenario>: the foreign view after a scenario.
finished() {
    foreign_steps=$(( foreign_steps + 1 ))
    ngbr_foreign_same "${state}/foreign-baseline.txt" || foreign_changed+=("$1")
}
# eventually <what> <command...>: wait until the command succeeds; the scenario fails after 30 s.
eventually() {
    local what="$1" deadline=$(( SECONDS + 30 ))
    shift
    until "$@"; do
        [[ ${SECONDS} -lt ${deadline} ]] || { echo "timed out: ${what}" >&2; exit 1; }
        sleep 0.02
    done
}
# lines <pattern> <file>: how many lines of the file match (0 for a missing file).
lines() { grep -c -- "$1" "$2" 2> /dev/null || true; }
more_than() { [[ "$(lines "$2" "$3")" -gt "$1" ]]; }
start() {
    local before
    before="$(lines '"step":"listen"' "${ops}")"
    "${bin}" logd --json > "${state}/logd.out" 2>&1 &
    logd_pid=$!
    eventually "the listener" more_than "${before}" '"step":"listen"' "${ops}"
}
# finish <signal>: end the daemon; its exit status is in $status (137: it had to be killed
# because the signal did not end it in 10 s).
finish() {
    status=0
    kill "-$1" "${logd_pid}"
    timeout 10 tail --pid="${logd_pid}" -f /dev/null || kill -KILL "${logd_pid}"
    wait "${logd_pid}" 2> /dev/null || status=$?
    logd_pid=""
}
# send <source> <count>: UDP datagrams from the peer to a closed port of the fake host.
send() {
    ngbt_peer python3 -c 'import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((sys.argv[1], 0))
for _ in range(int(sys.argv[2])):
    s.sendto(b"x", (sys.argv[3], 9))' "$1" "$2" "${NGBT_HOST4}"
}
# recorded: everything logged so far was dealt with (an accepted packet from JP has its record).
recorded() {
    local before
    before="$(lines 198.18.96.9 "${access}")"
    send 198.18.96.9 1
    eventually "an access record" more_than "${before}" 198.18.96.9 "${access}"
}
# read_back <source>: `logs` finds a drop record of the source and skips nothing.
read_back() {
    "${bin}" logs --json --stream drop --lines 100000 --src "$1" > "${state}/out" 2> "${state}/err"
    [[ "$(wc -l < "${state}/out")" -ge 1 && ! -s "${state}/err" ]]
}

bundle="$(python3 "${netns}/availability_probe.py" bundle --out "${state}/bundles" --variant a)"
sha="$(ngbr_get 'd["sha256"]' <<< "${bundle}")"
ngbr_publish_bundle "${state}/bundles/${sha}" "${sha}"
export GEOBLOCK_DROP_LOG_RATE=unlimited
ngbr admin migrate-db > "${state}/out"
ngbr block-all --except JP > "${state}/out"

# --- Disk full --------------------------------------------------------------------------------
# Room for 8 KiB: the first batches of the burst do not fit, and end inside a record.
mkdir "${state}/full"
mount -t tmpfs -o size=64k ngbt-full "${state}/full"
touch "${state}/full/drop.jsonl" "${drop}"
mount --bind "${state}/full/drop.jsonl" "${drop}"
start
head -c 57344 /dev/zero > "${state}/full/filler"
send 198.18.32.9 200
recorded
whole_lines() { [[ -s "${drop}" && -z "$(tail -c 1 "${drop}")" ]]; }
check logd-disk-full-leaves-no-fragment "ends with: $(tail -c 60 "${drop}")" whole_lines
rm -- "${state}/full/filler"
send 198.18.33.9 1
recorded
check logd-disk-full-recovers 'the record is missing or a line was skipped' read_back 198.18.33.9
finish TERM
check logd-disk-full-loss-is-reported "exit ${status}, lost events: $(lines '"step":"lost"' "${ops}")" \
    more_than 0 '"step":"lost".*"write_errors":[1-9]' "${ops}"
umount "${drop}" "${state}/full"
finished disk-full

# --- Killed in a write ------------------------------------------------------------------------
printf '{"ts":"2026-12-03T00:42:04+09:00","verd' > "${drop}"
start
send 198.18.34.9 1
recorded
only_the_fragment_is_skipped() {
    if read_back 198.18.34.9; then return 1; fi # the fragment itself is skipped
    [[ "$(wc -l < "${state}/out")" -eq 1 ]] && grep -q 'skipped 1 malformed' "${state}/err"
}
check logd-cut-line-swallows-nothing "$(head -c 200 "${drop}")" only_the_fragment_is_skipped
finish INT
clean_end() { [[ ${status} -eq 0 ]] && tail -n 1 "${ops}" | grep -q '"command":"logd","step":"end","ok":true'; }
check logd-sigint-ends-it "exit ${status}, $(tail -n 1 "${ops}")" clean_end
finished killed-in-a-write

# --- Stopped with a signal --------------------------------------------------------------------
# The packets the kernel discarded for the daemon's socket (/proc/net/netlink: protocol 12).
discarded() { awk '$2 == 12 && $5 >= 0 && $9 > most { most = $9 } END { print most + 0 }' /proc/net/netlink; }
# Stop the daemon (SIGSTOP) while it waits for packets: its last system call is recvfrom.
hold() {
    local call
    while :; do
        kill -STOP "${logd_pid}"
        eventually "the daemon to be held" grep -q '^State:.T' "/proc/${logd_pid}/status"
        call="$(cut -d' ' -f1 "/proc/${logd_pid}/syscall")"
        [[ "${call}" == 45 || "${call}" == 207 ]] && return 0 # x86_64, aarch64
        kill -CONT "${logd_pid}"
    done
}
rm -- "${drop}" "${ops}"
start
hold
sent=0
while [[ "$(discarded)" -eq 0 ]]; do
    send 198.18.35.9 20000
    sent=$(( sent + 20000 ))
    [[ ${sent} -lt 2000000 ]] || { echo "no packet was discarded" >&2; exit 1; }
done
kill -TERM "${logd_pid}"
finish CONT
check logd-sigterm-ends-it "exit ${status}, $(tail -n 1 "${ops}")" clean_end
check logd-sigterm-reports-the-loss "$(lines '"step":"lost"' "${ops}") lost events" \
    more_than 0 '"step":"lost".*"overruns":[1-9]' "${ops}"
few_records() { [[ "$(wc -l < "${drop}")" -lt 1000 ]]; }
check logd-sigterm-leaves-the-backlog "$(wc -l < "${drop}") records of ${sent}" few_records
finished sigterm

# The third rotation waits for the compression the second one began, which hangs on a FIFO
# without a reader.
export GEOBLOCK_LOG_MAX_BYTES=4096
start
mkfifo "${drop}.2.gz.tmp"
send 198.18.36.9 400
waits_for_the_compression() {
    [[ -f "${drop}.2" ]] || return 1
    case "$(cut -d' ' -f1 "/proc/${logd_pid}/syscall")" in
        202 | 98) return 0 ;; # futex: x86_64, aarch64
        *) return 1 ;;
    esac
}
eventually "the daemon to wait for the compression" waits_for_the_compression
before="$(stat -c %s "${drop}")"
finish TERM
check logd-sigterm-does-not-wait-for-a-compression "exit ${status}, $(tail -n 1 "${ops}")" clean_end
batch_is_written() { [[ "$(stat -c %s "${drop}")" -gt "${before}" ]] && read_back 198.18.36.9; }
check logd-sigterm-writes-the-batch-it-has "${before} bytes before, $(stat -c %s "${drop}") after" batch_is_written
start
made_up_for() { [[ ! -e "${drop}.2" && ! -e "${drop}.2.gz.tmp" ]] && gzip -t "${drop}.2.gz" 2> /dev/null; }
eventually "the next start to compress the file" made_up_for
finish TERM
unset GEOBLOCK_LOG_MAX_BYTES
finished sigterm-while-compressing

start
exec 8>> "${ops}"
flock 8
kill -TERM "${logd_pid}"
eventually "the daemon to wait for the operation log" \
    grep -Eq -- "-> FLOCK +ADVISORY +WRITE +${logd_pid} " /proc/locks
finish TERM
exec 8>&-
check logd-second-sigterm-ends-a-hang "exit ${status}" test "${status}" -eq 143
finished second-sigterm

python3 "${here}/cli_helper.py" complete --results "${results}" --scenario logd-failures \
    --steps "${foreign_steps}" -- "${foreign_changed[@]}"
