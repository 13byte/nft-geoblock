#!/usr/bin/env bash
# Contract: the boot unit on real distributions when no policy can be applied: the rescue table
#   is in place and opens the sshd port (docs/ssh.md, "SSH ports and the rescue table"), and
#   sshd is left alone. Maintainer check for changes to nft-geoblock.service and to how the
#   sshd ports are read; not part of scripts/check.sh (root, Docker and a network).
#   Usage: tests/install/boot-rescue.sh --binary PATH [IMAGE...]
#     --binary   a static nft-geoblock binary (the distributions have older C libraries than the
#                machine that builds)
#     IMAGE      Debian or Ubuntu base images; default: debian:12-slim, debian:trixie-slim,
#                ubuntu:22.04, ubuntu:24.04
#   Per image: a container booted with systemd (own network namespace, not privileged) with
#     openssh-server as the distribution enables it (24.04: ssh.socket) and systemd-networkd,
#     which like any network service brings network.target into the boot: ssh.service waits for
#     that target, and it for nft-geoblock.service. Then `admin install`, the boot unit enabled,
#     and one check after another, each boot being a restart of the container (an empty /run and
#     no table):
#     no-dataset  a boot with a database and no dataset: the unit is active and the rescue table
#                 opens port 22. /run/sshd does not exist yet at that point on Debian 12 and
#                 Ubuntu, and `sshd -T` fails without it;
#     state-lost  the state directory is deleted while the boot unit is active: the reconcile and
#                 update units still run their command, which names the missing directory in its
#                 error (systemd does not fail to set the unit up);
#     logd-alone  still without the state directory, the log daemon starts, listens to its nflog
#                 group and is the same process, never restarted, seconds later;
#     sshd-kept   the unit is stopped and started while sshd runs: /run/sshd is the same
#                 directory with the same mode and content, ssh.service the same process, and
#                 sshd answers new connections after each of the two;
#     absent      a boot without the state directory: as no-dataset;
#     local-port  a boot with `Match LocalPort` in sshd_config and no dataset: as no-dataset.
#   Outputs: one line per check on stderr, then one JSON line on stdout
#     {"suite":"boot-rescue","ok":bool,"checks":[{"image","check","ok","detail"}]}. Exit 0 only
#     when every check holds; 2 for a wrong use; 6 when not root or Docker is missing.
#   Must not: write this host's kernel tables, units or files (every command that writes runs in
#     the container); publish a port; leave a container, an image it built or a base image it
#     pulled behind; wait without a limit.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
if [[ "${1:-}" != --binary || -z "${2:-}" ]]; then
    echo '{"suite":"boot-rescue","ok":false,"error":{"code":"usage"}}'
    exit 2
fi
if [[ "$(id -u)" -ne 0 ]] || ! command -v docker > /dev/null 2>&1; then
    echo '{"suite":"boot-rescue","ok":false,"error":{"code":"needs_root_and_docker"}}'
    exit 6
fi
binary="$(realpath -e -- "$2")"
shift 2
[[ $# -gt 0 ]] || set -- debian:12-slim debian:trixie-slim ubuntu:22.04 ubuntu:24.04

tag="nft-geoblock-boot-rescue-test:$$"
box="ngbt-boot-rescue-$$"
pulled=()
remove_box() {
    docker rm -f "${box}" > /dev/null 2>&1 || true
    docker rmi "${tag}" > /dev/null 2>&1 || true
}
cleanup() {
    local image
    remove_box
    for image in "${pulled[@]}"; do
        docker rmi "${image}" > /dev/null 2>&1 || true
    done
}
trap cleanup EXIT

checks=()
failed=0
image=""
# note <check> <ok: true|false> <detail>
note() {
    printf '%-4s %-20s %-11s %s\n' "$([[ "$2" == true ]] && echo ok || echo FAIL)" "${image}" \
        "$1" "$3" >&2
    checks+=("$(python3 -c 'import json, sys
print(json.dumps({"image": sys.argv[1], "check": sys.argv[2], "ok": sys.argv[3] == "true",
                  "detail": sys.argv[4]}))' "${image}" "$1" "$2" "$3")")
    [[ "$2" == true ]] || failed=1
}
# box <command...>: run inside the container, for at most a minute.
box() { timeout 60 docker exec "${box}" "$@"; }
booted() {
    for _ in $(seq 60); do
        [[ "$(box systemctl is-system-running 2> /dev/null)" =~ ^(running|degraded)$ ]] && return 0
        sleep 1
    done
    echo "systemd did not come up in the ${image} container" >&2
    return 1
}
reboot() {
    timeout 120 docker restart "${box}" > /dev/null
    booted
}
# rescued <check>: the boot unit is active and the rescue table opens port 22.
rescued() {
    local ok=false unit table last
    unit="$(box systemctl is-active nft-geoblock.service || true)"
    table="$(box nft list table inet geoblock 2>&1 || true)"
    last="$(box journalctl -b -o cat -u nft-geoblock.service --no-pager |
        grep -o '"detail":"rescue: [^"]*\|"message":"[^"]*\|Failed to set up.*' | tail -n 1 || true)"
    [[ "${unit}" == active && "${table}" == *'tcp dport 22 accept'* \
        && "${table}" == *nft-geoblock:rescue* ]] && ok=true
    note "$1" "${ok}" "unit ${unit}: ${last}"
}
# sshd_state: what must not change while the boot unit stops and starts.
sshd_state() {
    box sh -c 'stat -c "%i %a %U:%G" /run/sshd; ls -A /run/sshd
systemctl show ssh.service -p MainPID -p ActiveState --value'
}
answers() {
    [[ "$(box timeout 10 bash -c 'exec 3<> /dev/tcp/127.0.0.1/22 && head -c 8 <&3')" == SSH-2.0- ]]
}
sshd_kept() {
    local before after
    answers || { echo "sshd does not answer after the boot"; return 1; }
    box touch /run/sshd/ngbt-marker
    # Under ssh.socket the connection above has started ssh.service: a stable state from here on.
    before="$(sshd_state)"
    for action in stop start; do
        # Without the rescue table a start applies again; with one it only reports the cause.
        [[ "${action}" == stop ]] || box nft delete table inet geoblock
        box systemctl "${action}" nft-geoblock.service || { echo "${action} failed"; return 1; }
        after="$(sshd_state)"
        [[ "${before}" == "${after}" ]] || { echo "${action}: ${before} became ${after}"; return 1; }
        answers || { echo "sshd does not answer after the ${action}"; return 1; }
    done
    echo "unchanged: ${before}"
}
state_lost() {
    local unit status
    box rm -r /var/lib/nft-geoblock
    for unit in reconcile update; do
        box systemctl start "nft-geoblock-${unit}.service" > /dev/null 2>&1 || true
        status="$(box systemctl show "nft-geoblock-${unit}.service" -p ExecMainStatus --value)"
        box journalctl -b -o cat -u "nft-geoblock-${unit}.service" --no-pager |
            grep -q "\"command\":\"${unit}\",\"ok\":false.*/var/lib/nft-geoblock" \
            || { echo "${unit}: exit ${status}, the command did not run"; return 1; }
    done
    echo "both commands ran and named the missing directory"
}
logd_alone() {
    local unit=nft-geoblock-logd.service log=/var/log/nft-geoblock/ops.jsonl
    local before after
    box systemctl start "${unit}" || { echo "the start failed"; return 1; }
    sleep 1
    before="$(box systemctl show "${unit}" -p ActiveState -p MainPID -p NRestarts --value)"
    sleep 5
    after="$(box systemctl show "${unit}" -p ActiveState -p MainPID -p NRestarts -p ExecMainStatus)"
    [[ "${before}" == "$(box systemctl show "${unit}" -p ActiveState -p MainPID -p NRestarts --value)" \
        && "${after}" == *ActiveState=active* && "${after}" == *NRestarts=0* ]] \
        || { echo "it does not stay up: ${after}"; return 1; }
    box grep -q '"command":"logd","step":"listen","ok":true' "${log}" \
        || { echo "it does not listen: ${after}"; return 1; }
    box test ! -e /var/lib/nft-geoblock || { echo "the state directory exists"; return 1; }
    box systemctl stop "${unit}"
    echo "running and listening: ${after}"
}
# judged <check> <function>: a check whose text is its detail.
judged() {
    local text
    if text="$("$2" 2>&1)"; then note "$1" true "${text//$'\n'/ }"; else note "$1" false "${text//$'\n'/ }"; fi
}

apparmor=()
if [[ "$(cat /sys/module/apparmor/parameters/enabled 2> /dev/null)" == Y ]]; then
    # See tests/install/run.sh.
    apparmor=(--security-opt apparmor=unconfined)
fi
for image in "$@"; do
    if ! docker image inspect "${image}" > /dev/null 2>&1; then
        timeout 300 docker pull -q "${image}" > /dev/null
        pulled+=("${image}")
    fi
    timeout 600 docker build -q -t "${tag}" - > /dev/null <<DOCKERFILE
FROM ${image}
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        systemd systemd-sysv nftables openssh-server \
 && rm -rf /var/lib/apt/lists/* \
 && systemctl mask systemd-udevd.service systemd-udevd-kernel.socket \
        systemd-udevd-control.socket systemd-modules-load.service systemd-sysctl.service \
        getty.target console-getty.service systemd-logind.service \
        systemd-networkd-wait-online.service \
 && systemctl enable systemd-networkd.service \
 && printf '#!/bin/sh\nmount -o remount,rw /sys/fs/cgroup\nexec /lib/systemd/systemd\n' \
        > /sbin/ngbt-init \
 && chmod 0755 /sbin/ngbt-init
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/ngbt-init"]
DOCKERFILE
    docker run -d --name "${box}" --cpus 2 --cap-add SYS_ADMIN --cap-add NET_ADMIN \
        --security-opt seccomp=unconfined "${apparmor[@]}" --cgroupns private \
        --tmpfs /run --tmpfs /run/lock --tmpfs /tmp -e container=docker \
        -v "${binary}:/src/nft-geoblock:ro" "${tag}" > /dev/null
    booted
    [[ "$(box readlink /proc/self/ns/net)" != "$(readlink /proc/self/ns/net)" ]]
    box /src/nft-geoblock admin install --json > /dev/null
    box systemctl enable nft-geoblock.service > /dev/null 2>&1

    box nft-geoblock admin migrate-db --json > /dev/null
    reboot
    rescued no-dataset
    judged state-lost state_lost
    judged logd-alone logd_alone
    box nft-geoblock admin migrate-db --json > /dev/null
    judged sshd-kept sshd_kept
    box rm -r /var/lib/nft-geoblock
    reboot
    rescued absent
    box nft-geoblock admin migrate-db --json > /dev/null
    box sh -c 'printf "Match LocalPort 2222\n    X11Forwarding no\n" >> /etc/ssh/sshd_config'
    reboot
    rescued local-port
    remove_box
done
joined="$(IFS=,; printf '%s' "${checks[*]}")"
printf '{"suite":"boot-rescue","ok":%s,"checks":[%s]}\n' \
    "$([[ "${failed}" -eq 0 ]] && echo true || echo false)" "${joined}"
exit "${failed}"
