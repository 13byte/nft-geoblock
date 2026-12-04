#!/usr/bin/env bash
# Contract: the README's "Install", "First run" and "Units" sections, followed to the letter on
#   a fresh host: a Debian container booted with systemd, with its own network namespace.
#   Maintainer check for changes to the README, the units or the log pipeline files; not part
#   of scripts/check.sh (it needs root, Docker and a network: Debian packages and the DB-IP
#   dataset are downloaded).
#   Usage: tests/install/run.sh [--binary PATH] [--keep]
#     --binary  the nft-geoblock binary to install (default target/release/nft-geoblock, built
#               when absent; it must run on Debian 13's glibc)
#     --keep    leave the container and the image in place for inspection (names on stderr)
#   Steps:
#     image    build debian:trixie-slim + systemd, nftables, syslog-ng-core, logrotate,
#              openssh-server, ca-certificates (what "Requirements" lists).
#     boot     start it with systemd as PID 1. Not privileged: CAP_SYS_ADMIN and CAP_NET_ADMIN
#              are added, /proc/sys stays read-only, so no host-wide setting can change.
#     host     the part a real host already has: a running syslog-ng with a source for kernel
#              messages. The kernel log of the host must not be read from a container, so the
#              source is a FIFO the test writes kernel-format lines into.
#     install  the five rows of the README table (the configuration template among them),
#              `systemctl daemon-reload`, syslog-ng reload; syslog-ng and systemd accept the
#              files; no unit is enabled, no table exists.
#     first    the README command block: config (the installed template is read and leaves
#              every default: KR protected); admin migrate-db; update --no-apply (the real
#              download; still no table); list (only KR allowed); explain; allow US (the whole
#              table, mode full); allow JP (mode policy); status (exit 0, healthy).
#     units    `systemctl enable --now` of the three units as the README gives it; all active;
#              the reconcile and update services started once each end with Result=success
#              under their own sandbox and limits.
#     logs     an accept and a drop line arrive as access.jsonl and drop.jsonl (0640 root:root
#              in a 0750 directory) with the documented fields; `nft-geoblock logs` shows the
#              drop; `logrotate -f` with the README's reopen command leaves `<file>.1`, and
#              the next line lands in a new file.
#     doctor   `doctor --json`: ok, no problem.
#     reboot   restart the container (a new boot and a new, empty network namespace): the boot
#              unit applies the whole table (mode full) before anything else is asked, status
#              is healthy, both timers are active.
#     host     `nft list tables` of this host is the same before and after.
#   Outputs: one line per step on stderr, then one JSON line on stdout
#     {"suite":"install","ok":bool,"steps":[{"name","ok","detail"}]}. Exit 0 only when every
#     step holds; 6 when not root or Docker is missing. The run stops at the first failing step.
#   Must not: write this host's kernel tables, units, state or logs; publish a container port;
#     leave the container or the image behind (unless --keep).
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${root}"
binary="" keep=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --binary) binary="$2"; shift 2 ;;
        --keep) keep=1; shift ;;
        *) echo '{"suite":"install","ok":false,"error":{"code":"usage"}}'; exit 2 ;;
    esac
done
if [[ "$(id -u)" -ne 0 ]] || ! command -v docker > /dev/null 2>&1; then
    echo '{"suite":"install","ok":false,"error":{"code":"needs_root_and_docker"}}'
    exit 6
fi
if [[ -z "${binary}" ]]; then
    binary="${root}/target/release/nft-geoblock"
    [[ -x "${binary}" ]] || cargo +1.100.1 build --release --locked -p nft-geoblock >&2
fi
binary="$(realpath -e -- "${binary}")"

tag="nft-geoblock-install-test:$$"
box="ngbt-install-$$"
work="$(mktemp -d /tmp/ngbt-install.XXXXXX)"
cleanup() {
    if [[ "${keep}" -eq 1 ]]; then
        printf 'kept: container %s, image %s\n' "${box}" "${tag}" >&2
    else
        docker rm -f "${box}" > /dev/null 2>&1 || true
        docker rmi "${tag}" > /dev/null 2>&1 || true
    fi
    rm -rf -- "${work}"
}
trap cleanup EXIT

steps=()
failed=0
# note <name> <ok: true|false> <detail>: record one step.
note() {
    local name="$1" ok="$2" detail="$3"
    printf '%-4s %-8s %s\n' "$([[ "${ok}" == true ]] && echo ok || echo FAIL)" "${name}" "${detail}" >&2
    steps+=("$(python3 -c 'import json, sys
print(json.dumps({"name": sys.argv[1], "ok": sys.argv[2] == "true", "detail": sys.argv[3]}))' \
        "${name}" "${ok}" "${detail}")")
    [[ "${ok}" == true ]] || failed=1
}
finish() {
    local joined
    joined="$(IFS=,; printf '%s' "${steps[*]}")"
    printf '{"suite":"install","ok":%s,"steps":[%s]}\n' \
        "$([[ "${failed}" -eq 0 ]] && echo true || echo false)" "${joined}"
    exit "${failed}"
}
# box <command...>: run inside the container.
box() { docker exec "${box}" "$@"; }
# js <expression over d>: judge the JSON document on stdin; prints the reason when false.
js() {
    python3 -c 'import json, sys
d = json.load(sys.stdin)
for expression in sys.argv[1:]:
    if not eval(expression):
        print("false: " + expression)
        sys.exit(1)' "$@"
}
# until_true <seconds> <command...>: poll once a second.
until_true() {
    local limit="$1" waited=0
    shift
    until "$@" > /dev/null 2>&1; do
        waited=$(( waited + 1 ))
        [[ "${waited}" -lt "${limit}" ]] || return 1
        sleep 1
    done
}
# kernel_line <priority> <text>: one kernel-format line into the test's kernel source.
kernel_line() {
    box sh -c 'printf "<%s>%s kernel: %s\n" "$1" "$(date +%Y-%m-%dT%H:%M:%S+00:00)" "$2" > /run/ngbt/kmsg' \
        sh "$1" "$2"
}

host_tables="$(nft list tables)"

# image
if docker build -q -t "${tag}" - > "${work}/build.log" 2>&1 <<'DOCKERFILE'
FROM debian:trixie-slim
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        systemd systemd-sysv nftables syslog-ng-core logrotate openssh-server ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && systemctl mask systemd-udevd.service systemd-udevd-kernel.socket \
        systemd-udevd-control.socket systemd-modules-load.service systemd-sysctl.service \
        getty.target console-getty.service systemd-logind.service ssh.service ssh.socket \
 && printf '#!/bin/sh\nmount -o remount,rw /sys/fs/cgroup\nexec /lib/systemd/systemd\n' \
        > /sbin/ngbt-init \
 && chmod 0755 /sbin/ngbt-init
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/ngbt-init"]
DOCKERFILE
then
    note image true "debian:trixie-slim with the required packages"
else
    note image false "$(tail -n 3 "${work}/build.log" | tr '\n' ' ')"
    finish
fi

# boot
docker run -d --name "${box}" --cap-add SYS_ADMIN --cap-add NET_ADMIN \
    --security-opt seccomp=unconfined --cgroupns private \
    --tmpfs /run --tmpfs /run/lock --tmpfs /tmp -e container=docker \
    -v "${root}/config:/src/config:ro" -v "${binary}:/src/nft-geoblock:ro" \
    "${tag}" > /dev/null
running() { [[ "$(box systemctl is-system-running 2> /dev/null)" =~ ^(running|degraded)$ ]]; }
if until_true 60 running && ! box touch /proc/sys/kernel/sysrq 2> /dev/null \
    && [[ -z "$(box nft list tables)" ]]; then
    note boot true "$(box systemctl --version | head -n 1), /proc/sys read-only, no table"
else
    note boot false "systemd did not come up, or the container is not isolated as expected"
    finish
fi

# host: a running syslog-ng with a source for kernel messages
box sh -ec '
mkdir -p /run/ngbt
mkfifo /run/ngbt/kmsg
cat > /etc/syslog-ng/syslog-ng.conf <<EOF
@version: 4.2
source s_kernel { pipe("/run/ngbt/kmsg"); };
@include "/etc/syslog-ng/conf.d/*.conf"
EOF
systemctl enable --now syslog-ng.service' > "${work}/host.log" 2>&1 \
    && note syslog-ng true "$(box syslog-ng --version | head -n 1)" \
    || { note syslog-ng false "$(tail -n 2 "${work}/host.log" | tr '\n' ' ')"; finish; }

# install: the README table
if box sh -ec '
install -D -m 0755 /src/nft-geoblock /usr/local/nft-geoblock/current/bin/nft-geoblock
ln -s /usr/local/nft-geoblock/current/bin/nft-geoblock /usr/local/bin/nft-geoblock
cp /src/config/systemd/* /etc/systemd/system/
sed "s/@SYSLOG_NG_SOURCE@/s_kernel/" /src/config/syslog-ng-nft-geoblock.conf \
    > /etc/syslog-ng/conf.d/10-nft-geoblock.conf
sed "s|@SYSLOG_NG_REOPEN@|/usr/bin/systemctl kill -s HUP syslog-ng.service|" \
    /src/config/logrotate-nft-geoblock > /etc/logrotate.d/nft-geoblock
install -D -o root -g root -m 0644 /src/config/config.toml /etc/nft-geoblock/config.toml
syslog-ng --syntax-only
systemctl daemon-reload
systemctl reload syslog-ng.service
systemd-analyze verify /etc/systemd/system/nft-geoblock*.service /etc/systemd/system/nft-geoblock*.timer
logrotate -d /etc/logrotate.d/nft-geoblock
for unit in nft-geoblock.service nft-geoblock-reconcile.timer nft-geoblock-update.timer; do
    [ "$(systemctl is-enabled "$unit")" = disabled ]
done
[ -z "$(nft list tables)" ]' > "${work}/install.log" 2>&1; then
    note install true "files in place, accepted by syslog-ng, systemd and logrotate; nothing enabled"
else
    note install false "$(tail -n 3 "${work}/install.log" | tr '\n' ' ')"
    finish
fi

# first: the README command block
first() {
    box nft-geoblock config --json | js 'd["ok"] is True' \
        'd["data"]["file"] == "/etc/nft-geoblock/config.toml"' \
        'd["data"]["file_present"] is True' \
        'all(e["source"] == "default" for e in d["data"]["entries"])' \
        '[e["value"] for e in d["data"]["entries"] if e["key"] == "protected_countries"] == [["KR"]]' \
        || return 1
    box nft-geoblock admin migrate-db --json | js 'd["ok"] is True' || return 1
    box nft-geoblock update --no-apply --json > "${work}/update.json" || return 1
    js 'd["ok"] is True' 'd["data"]["outcome"] == "published"' 'd["data"]["countries"] > 200' \
        'd["data"]["reconcile"] is None' < "${work}/update.json" || return 1
    [[ -z "$(box nft list tables)" ]] || { echo "update --no-apply created a table"; return 1; }
    box nft-geoblock list --json | js \
        '[c["code"] for c in d["data"]["countries"] if c["action"] == "allow"] == ["KR"]' \
        'len(d["data"]["countries"]) > 200' || return 1
    box nft-geoblock explain 203.0.113.5 --json | js 'd["ok"] is True' \
        'd["data"]["verdict"] == "drop"' || return 1
    box nft-geoblock allow US --json | js 'd["ok"] is True' \
        'd["data"]["apply"]["mode"] == "full"' \
        'd["data"]["apply"]["kernel_state"] == "healthy"' || return 1
    [[ "$(box nft list tables)" == "table inet geoblock" ]] || { echo "no table after allow"; return 1; }
    box nft-geoblock allow JP --json | js 'd["ok"] is True' \
        'd["data"]["apply"]["mode"] == "policy"' || return 1
    box nft-geoblock status --json | js 'd["data"]["healthy"] is True' || return 1
    box nft-geoblock explain 8.8.8.8 --json | js 'd["data"]["country"] == "US"' \
        'd["data"]["verdict"] == "accept"' || return 1
}
if first > "${work}/first.log" 2>&1; then
    note first true "$(js 'print("dataset of %d countries, %d + %d ranges" % (d["data"]["countries"], d["data"]["v4_ranges"], d["data"]["v6_ranges"])) or True' < "${work}/update.json")"
else
    note first false "$(tail -n 3 "${work}/first.log" | tr '\n' ' ')"
    finish
fi

# units
result_of() { box systemctl show "$1" -p Result -p ExecMainStatus -p MemoryPeak | tr '\n' ' '; }
units() {
    box systemctl enable --now nft-geoblock.service nft-geoblock-reconcile.timer \
        nft-geoblock-update.timer || return 1
    local unit
    for unit in nft-geoblock.service nft-geoblock-reconcile.timer nft-geoblock-update.timer; do
        [[ "$(box systemctl is-active "${unit}")" == active ]] || { echo "${unit} not active"; return 1; }
    done
    for unit in nft-geoblock-reconcile.service nft-geoblock-update.service; do
        box systemctl start "${unit}" || { echo "${unit} failed"; return 1; }
    done
    for unit in nft-geoblock.service nft-geoblock-reconcile.service nft-geoblock-update.service; do
        [[ "$(result_of "${unit}")" == "Result=success ExecMainStatus=0 "* ]] || {
            echo "${unit}: $(result_of "${unit}")"
            return 1
        }
    done
}
if units > "${work}/units.log" 2>&1; then
    note units true "boot unit and both timers active; reconcile: $(result_of nft-geoblock-reconcile.service); update: $(result_of nft-geoblock-update.service)"
else
    note units false "$(tail -n 3 "${work}/units.log" | tr '\n' ' ')"
    finish
fi

# logs
lines_of() { box sh -c 'wc -l < "$1" 2> /dev/null || echo 0' sh "/var/log/nft-geoblock/$1"; }
has_lines() { [[ "$(lines_of "$1")" -eq "$2" ]]; }
logs() {
    kernel_line 6 'GEOBLOCK-ACCEPT-KR: IN=eth0 OUT= SRC=192.0.2.57 DST=198.51.100.1 LEN=60 TOS=0x00 PREC=0x00 TTL=50 ID=4242 DF PROTO=TCP SPT=59248 DPT=22 WINDOW=64240 RES=0x00 SYN URGP=0 '
    kernel_line 4 'GEOBLOCK-DROP-OTHER: IN=eth0 OUT= SRC=203.0.113.9 DST=198.51.100.1 LEN=52 TOS=0x00 PREC=0x00 TTL=117 ID=1 DF PROTO=TCP SPT=443 DPT=40001 WINDOW=501 RES=0x00 ACK PSH FIN URGP=0 '
    until_true 15 has_lines access.jsonl 1 || { echo "no access record"; return 1; }
    until_true 15 has_lines drop.jsonl 1 || { echo "no drop record"; return 1; }
    local modes
    modes="$(box stat -c '%a %U:%G' /var/log/nft-geoblock /var/log/nft-geoblock/access.jsonl \
        /var/log/nft-geoblock/drop.jsonl | tr '\n' ' ')"
    [[ "${modes}" == "750 root:root 640 root:root 640 root:root " ]] || { echo "modes: ${modes}"; return 1; }
    box cat /var/log/nft-geoblock/access.jsonl | js 'd["verdict"] == "ACCEPT"' 'd["cc"] == "KR"' \
        'd["src"] == "192.0.2.57"' 'd["sport"] == 59248' 'd["dport"] == 22' \
        'd["proto"] == "TCP"' 'd["flags"] == ["SYN"]' 'd["iface"] == "eth0"' 'd["len"] == 60' \
        'd["ttl"] == 50' || return 1
    box cat /var/log/nft-geoblock/drop.jsonl | js 'd["verdict"] == "DROP"' 'd["cc"] == "OTHER"' \
        'd["flags"] == ["ACK", "PSH", "FIN"]' || return 1
    box nft-geoblock logs --stream drop --lines 1 | grep -q 'DROP    OTHER  203.0.113.9:443 -> :40001  TCP ACK PSH FIN' \
        || { echo "logs does not show the drop"; return 1; }
    box logrotate -f /etc/logrotate.d/nft-geoblock || return 1
    has_lines drop.jsonl.1 1 && has_lines access.jsonl.1 1 || { echo "no rotated file"; return 1; }
    kernel_line 4 'GEOBLOCK-DROP-OTHER: IN=eth0 OUT= SRC=203.0.113.10 DST=198.51.100.1 LEN=40 TOS=0x00 PREC=0x00 TTL=117 ID=2 PROTO=TCP SPT=443 DPT=40002 WINDOW=0 RES=0x00 RST URGP=0 '
    until_true 15 has_lines drop.jsonl 1 || { echo "syslog-ng did not reopen after the rotation"; return 1; }
    has_lines drop.jsonl.1 1 || { echo "the line after the rotation went to the old file"; return 1; }
    box nft-geoblock logs --stream drop --lines 5 --json | wc -l | grep -qx 2 \
        || { echo "logs does not read the rotated file"; return 1; }
}
if logs > "${work}/logs.log" 2>&1; then
    note logs true "records written, read by logs, rotated to .1, reopened"
else
    note logs false "$(tail -n 3 "${work}/logs.log" | tr '\n' ' ')"
    finish
fi

# doctor
box nft-geoblock doctor --json > "${work}/doctor.json" 2> /dev/null || true
if js 'd["data"]["ok"] is True' 'd["data"]["problems"] == []' < "${work}/doctor.json" > "${work}/doctor.log" 2>&1; then
    note doctor true "ok, no problem"
else
    note doctor false "$(js 'print(json.dumps(d["data"]["problems"])) or True' < "${work}/doctor.json" 2>&1 | head -c 600)"
    finish
fi

# reboot
boot_unit_active() { [[ "$(box systemctl is-active nft-geoblock.service 2> /dev/null)" == active ]]; }
reboot() {
    docker restart -t 30 "${box}" > /dev/null || return 1
    until_true 180 boot_unit_active || { echo "boot unit not active: $(result_of nft-geoblock.service)"; return 1; }
    box journalctl -b -u nft-geoblock.service -o cat --no-pager | grep '"command":"admin boot-restore"' \
        | tail -n 1 | js 'd["ok"] is True' 'd["data"]["mode"] == "full"' \
        'd["data"]["degraded"] is False' || return 1
    [[ "$(box nft list tables)" == "table inet geoblock" ]] || { echo "no table after the boot"; return 1; }
    box nft-geoblock status --json | js 'd["data"]["healthy"] is True' || return 1
    local unit
    for unit in nft-geoblock-reconcile.timer nft-geoblock-update.timer; do
        [[ "$(box systemctl is-active "${unit}")" == active ]] || { echo "${unit} not active"; return 1; }
    done
}
if reboot > "${work}/reboot.log" 2>&1; then
    note reboot true "boot unit applied the whole table: $(result_of nft-geoblock.service)"
else
    note reboot false "$(tail -n 3 "${work}/reboot.log" | tr '\n' ' ')"
    finish
fi

# host
if [[ "$(nft list tables)" == "${host_tables}" ]]; then
    note host true "nft list tables unchanged"
else
    note host false "nft list tables of the host changed"
fi
finish
