#!/usr/bin/env bash
# Contract: the README's "Install" (from the binary: `admin install`, upgrading, going back,
#   "Removing"), "First run", "Units" and "Upgrading from 3.0" sections, with the steps
#   docs/install.md gives for them, followed to the letter on a fresh host: a Debian
#   container booted with systemd, with its own network namespace.
#   Maintainer check for changes to the README, the units or the log daemon; not part of
#   scripts/check.sh (it needs root, Docker and a network: Debian packages and the DB-IP
#   dataset are downloaded). The release workflow runs it with each static binary it
#   builds, because a static binary behaves differently under the units' sandbox (it
#   resolves names itself: nft-geoblock-update.service, `SocketBindAllow=udp`).
#   Usage: tests/install/run.sh [--binary PATH] [--keep]
#     --binary  the nft-geoblock binary to install (default target/release/nft-geoblock, built
#               when absent; it must run on Debian 13's glibc, or be a static release binary)
#     --keep    leave the container and the image in place for inspection (names on stderr)
#   Steps:
#     image    build debian:trixie-slim + systemd, nftables, openssh-server, ca-certificates
#              (what "Requirements" lists), plus what only this test needs: iproute2 (a
#              second namespace to send packets from) and syslog-ng-core and logrotate (the
#              host a 3.0 installation ran on).
#     boot     start it with systemd as PID 1. Not privileged: CAP_SYS_ADMIN and CAP_NET_ADMIN
#              are added, /proc/sys stays read-only, so no host-wide setting can change. On a
#              host with AppArmor the container runs without a profile: Docker's default one
#              denies the mounts systemd needs.
#     legacy   what a 3.0 host has: a running syslog-ng with the 3.0 snippet and logrotate
#              file of this tool (tests/install/legacy-3.0, as 3.0 shipped them, placeholders
#              filled in) next to configuration that is not this tool's.
#     install  `admin install` from the binary alone: `--dry-run` writes nothing; the
#              installation puts every row of the README table in place (the configuration
#              template among them) and systemd has reloaded: it accepts the units; no unit
#              is enabled, no table exists; a second run changes nothing; both runs are in
#              the operation log.
#     first    the README command block: config (the installed template is read and leaves
#              every default: KR protected); admin migrate-db; update --no-apply (the real
#              download; still no table; the country index is in the bundle); list (only KR
#              allowed); explain; allow US (the whole table, mode full); allow JP (mode full);
#              status (exit 0, healthy).
#     units    `systemctl enable --now` of the four units as the README gives it; all active;
#              the reconcile and update services started once each end with Result=success
#              under their own sandbox and limits.
#     reinstall  with the units running: `admin install` of another binary switches the
#              release, keeps the previous one and the configuration, and names the log
#              daemon as the one service to restart, on every run until it is restarted;
#              restarted, it runs the new binary, and so does the reconcile unit. The previous release's own `admin install` goes
#              back.
#     upgrade  "Upgrading from 3.0": doctor reports legacy_log_config; `admin
#              remove-legacy-logging` removes the two files and reloads syslog-ng, which keeps
#              running (the same process) with a valid configuration; every other file under
#              /etc/syslog-ng and /etc/logrotate.d is byte-identical; a second run finds
#              nothing.
#     logs     real packets from a second namespace of the container (a veth pair), with
#              sources the dataset gives to an allowed and to a blocked country and one it
#              does not list: the log daemon, under its unit's sandbox, writes access.jsonl
#              and drop.jsonl (0640 root:root in a 0750 directory) with the documented fields,
#              the verdict and the `cc` that `explain` names for the source; `nft-geoblock
#              logs` shows the drop; with `max_file_bytes` lowered in the configuration file
#              and the daemon restarted, the access log rotates to `<file>.1` and
#              `<file>.2.gz`, keeps no more than `keep_files`, and `logs` reads on into `.1`.
#     doctor   `doctor --json`: ok; the only entry is the information that accepted
#              connections are logged without a limit; with both rates set and a reconcile, no entry at all.
#     reboot   restart the container (a new boot and a new, empty network namespace): the boot
#              unit applies the whole table (mode full) before anything else is asked, status
#              is healthy, the log daemon and both timers are active.
#     remove   "Removing": the units are stopped and gone, the table is deleted, the
#              installation, the configuration, the state and the logs are removed, and
#              systemd knows no unit of the tool any more.
#     host     `nft list tables` of this host is the same before and after.
#   Outputs: one line per step on stderr, then one JSON line on stdout
#     {"suite":"install","ok":bool,"steps":[{"name","ok","detail"}]}. Exit 0 only when every
#     step holds; 6 when not root or Docker is missing. The run stops at the first failing step.
#   Must not: write this host's kernel tables, units, state, logs or configuration (every
#     command that writes runs through `box`, inside the container); publish a container port;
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
# field <expression over d>: print one value of the JSON document on stdin.
field() {
    python3 -c 'import json, sys
d = json.load(sys.stdin)
print(eval(sys.argv[1]))' "$1"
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

host_tables="$(nft list tables)"

# image
if docker build -q -t "${tag}" - > "${work}/build.log" 2>&1 <<'DOCKERFILE'
FROM debian:trixie-slim
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        systemd systemd-sysv nftables openssh-server ca-certificates \
        iproute2 syslog-ng-core logrotate \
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
# Docker's default AppArmor profile denies every mount inside a container, the remount of
# its own control group tree by ngbt-init among them: on a host with AppArmor the container
# runs without a profile (as it does on a host without AppArmor).
apparmor=()
if [[ "$(cat /sys/module/apparmor/parameters/enabled 2> /dev/null)" == Y ]]; then
    apparmor=(--security-opt apparmor=unconfined)
fi
docker run -d --name "${box}" --cap-add SYS_ADMIN --cap-add NET_ADMIN \
    --security-opt seccomp=unconfined "${apparmor[@]}" --cgroupns private \
    --tmpfs /run --tmpfs /run/lock --tmpfs /tmp -e container=docker \
    -v "${root}/config:/src/config:ro" -v "${binary}:/src/nft-geoblock:ro" \
    -v "${root}/tests/install:/src/test:ro" \
    "${tag}" > /dev/null
running() { [[ "$(box systemctl is-system-running 2> /dev/null)" =~ ^(running|degraded)$ ]]; }
if until_true 60 running && ! box touch /proc/sys/kernel/sysrq 2> /dev/null \
    && [[ -z "$(box nft list tables)" ]]; then
    note boot true "$(box systemctl --version | head -n 1), /proc/sys read-only, no table"
else
    note boot false "systemd did not come up, or the container is not isolated as expected: $(box systemctl is-system-running 2>&1 | head -n 1); $(docker logs "${box}" 2>&1 | tail -n 6 | tr '\n' ' ')"
    finish
fi

# legacy: the log pipeline of a 3.0 installation, on a host that also uses syslog-ng and
# logrotate for other things (tests/install/legacy-host.sh runs inside the container)
if box sh -e /src/test/legacy-host.sh > "${work}/legacy.log" 2>&1; then
    note legacy true "$(box syslog-ng --version | head -n 1) running with the 3.0 snippet"
else
    note legacy false "$(tail -n 2 "${work}/legacy.log" | tr '\n' ' ')"
    finish
fi
# other_config: a digest of every syslog-ng and logrotate file that is not this tool's.
other_config() {
    box sh -c 'find /etc/syslog-ng /etc/logrotate.d /etc/logrotate.conf -type f \
        ! -path /etc/syslog-ng/conf.d/10-nft-geoblock.conf ! -path /etc/logrotate.d/nft-geoblock \
        | LC_ALL=C sort | xargs sha256sum | sha256sum'
}
other_before="$(other_config)"

# install: `admin install`, from the binary alone
install_step() {
    box /src/nft-geoblock admin install --dry-run --json > "${work}/plan.json" || return 1
    js 'd["ok"] is True' 'd["data"]["dry_run"] is True' 'len(d["data"]["files"]) == 10' \
        'all(f["action"] == "create" for f in d["data"]["files"])' < "${work}/plan.json" || return 1
    box sh -ec '[ ! -e /usr/local/nft-geoblock ]
[ ! -e /usr/local/bin/nft-geoblock ]
[ ! -e /etc/nft-geoblock ]
[ -z "$(ls /etc/systemd/system/nft-geoblock* 2> /dev/null)" ]' \
        || { echo "the dry run wrote something"; return 1; }
    box /src/nft-geoblock admin install --json > "${work}/install.json" || return 1
    js 'd["ok"] is True' 'd["data"]["dry_run"] is False' 'd["data"]["root"] == "/"' \
        'all(f["action"] == "create" for f in d["data"]["files"])' \
        'd["data"]["daemon_reload"] is True' 'd["data"]["restart_needed"] == []' \
        'd["data"]["replaced_release"] is None' < "${work}/install.json" || return 1
    # The rows of the README table, and what systemd makes of the units.
    box sh -ec '
release="$(sha256sum /src/nft-geoblock | cut -d" " -f1)"
cmp /src/nft-geoblock "/usr/local/nft-geoblock/releases/$release/bin/nft-geoblock"
[ "$(readlink /usr/local/nft-geoblock/current)" = "releases/$release" ]
[ "$(readlink /usr/local/bin/nft-geoblock)" = /usr/local/nft-geoblock/current/bin/nft-geoblock ]
[ "$(stat -c "%a %U:%G" /usr/local/nft-geoblock/current/bin/nft-geoblock)" = "755 root:root" ]
for unit in /src/config/systemd/*; do
    cmp "$unit" "/etc/systemd/system/$(basename "$unit")"
    [ "$(stat -c "%a %U:%G" "/etc/systemd/system/$(basename "$unit")")" = "644 root:root" ]
done
cmp /src/config/config.toml /etc/nft-geoblock/config.toml
[ "$(stat -c "%a %U:%G" /etc/nft-geoblock/config.toml)" = "644 root:root" ]
systemd-analyze verify /etc/systemd/system/nft-geoblock*.service /etc/systemd/system/nft-geoblock*.timer
for unit in nft-geoblock.service nft-geoblock-logd.service nft-geoblock-reconcile.timer \
    nft-geoblock-update.timer; do
    [ "$(systemctl is-enabled "$unit")" = disabled ]
    [ "$(systemctl is-active "$unit")" = inactive ]
done
[ -z "$(nft list tables)" ]
[ ! -e /var/lib/nft-geoblock ]' || return 1
    # Again, through the installed command: nothing to do.
    box nft-geoblock admin install --json | js 'd["ok"] is True' \
        '[f["action"] for f in d["data"]["files"]] == ["unchanged"] * 9 + ["keep"]' \
        'd["data"]["restart_needed"] == []' || return 1
    [[ "$(box grep -c '"command":"admin install".*"step":"install","ok":true' /var/log/nft-geoblock/ops.jsonl)" -eq 2 ]] \
        || { echo "the operation log does not hold both installations"; return 1; }
}
if install_step > "${work}/install.log" 2>&1; then
    note install true "admin install: files in place, units accepted by systemd, nothing enabled, no table; repeatable"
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
    box test -s /var/lib/nft-geoblock/dataset-current/country-index.bin \
        || { echo "the published bundle has no country index"; return 1; }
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
        'd["data"]["apply"]["mode"] == "full"' || return 1
    box nft-geoblock status --json | js 'd["data"]["healthy"] is True' || return 1
    box nft-geoblock explain 8.8.8.8 --json | js 'd["data"]["country"] == "US"' \
        'd["data"]["verdict"] == "accept"' || return 1
}
if first > "${work}/first.log" 2>&1; then
    note first true "$(field '"dataset of %d countries, %d + %d ranges" % (d["data"]["countries"], d["data"]["v4_ranges"], d["data"]["v6_ranges"])' < "${work}/update.json")"
else
    note first false "$(tail -n 3 "${work}/first.log" | tr '\n' ' ')"
    finish
fi

# units
result_of() { box systemctl show "$1" -p Result -p ExecMainStatus -p MemoryPeak | tr '\n' ' '; }
units() {
    box systemctl enable --now nft-geoblock.service nft-geoblock-logd.service \
        nft-geoblock-reconcile.timer nft-geoblock-update.timer || return 1
    local unit
    for unit in nft-geoblock.service nft-geoblock-logd.service nft-geoblock-reconcile.timer \
        nft-geoblock-update.timer; do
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
    note units true "boot unit, log daemon and both timers active; reconcile: $(result_of nft-geoblock-reconcile.service); update: $(result_of nft-geoblock-update.service)"
else
    note units false "$(tail -n 3 "${work}/units.log" | tr '\n' ' ')"
    finish
fi

# reinstall: "Upgrading" and going back, with the units running
logd_binary() { box readlink "/proc/$(box systemctl show nft-geoblock-logd.service -p MainPID --value)/exe"; }
# logd_runs <path>: the log daemon's process is that binary. After a restart this is polled:
# `systemctl restart` returns once the process exists, which is before it runs the binary.
logd_runs() { [[ "$(logd_binary 2> /dev/null)" == "$1" ]]; }
reinstall() {
    local first second releases=/usr/local/nft-geoblock/releases
    first="$(field 'd["data"]["release"]' < "${work}/install.json")"
    # Another binary: the same program with one byte after it, so another release.
    box sh -ec 'cp /src/nft-geoblock /var/tmp/nft-geoblock-next
printf x >> /var/tmp/nft-geoblock-next' || return 1
    box /var/tmp/nft-geoblock-next admin install --json > "${work}/reinstall.json" || return 1
    js 'd["ok"] is True' "d['data']['replaced_release'] == '${first}'" \
        "d['data']['release'] != '${first}'" \
        '[f["action"] for f in d["data"]["files"]] == ["create", "replace"] + ["unchanged"] * 7 + ["keep"]' \
        'd["data"]["restart_needed"] == ["nft-geoblock-logd.service"]' \
        < "${work}/reinstall.json" || return 1
    second="$(field 'd["data"]["release"]' < "${work}/reinstall.json")"
    # Nothing was restarted: the log daemon still runs the release it was started from, and
    # a second run, which has nothing to write, still says so.
    [[ "$(logd_binary)" == "${releases}/${first}/bin/nft-geoblock" ]] \
        || { echo "the log daemon was restarted by the installation: $(logd_binary)"; return 1; }
    box /var/tmp/nft-geoblock-next admin install --json | js 'd["ok"] is True' \
        '[f["action"] for f in d["data"]["files"]] == ["unchanged"] * 9 + ["keep"]' \
        'd["data"]["restart_needed"] == ["nft-geoblock-logd.service"]' || return 1
    box systemctl restart nft-geoblock-logd.service || return 1
    until_true 15 logd_runs "${releases}/${second}/bin/nft-geoblock" \
        || { echo "the log daemon does not run the new release: $(logd_binary)"; return 1; }
    box nft-geoblock admin install --json | js 'd["data"]["restart_needed"] == []' || return 1
    box systemctl start nft-geoblock-reconcile.service || { echo "reconcile failed with the new release"; return 1; }
    [[ "$(result_of nft-geoblock-reconcile.service)" == "Result=success ExecMainStatus=0 "* ]] || return 1
    # Back: the installation command of the release to return to.
    box "${releases}/${first}/bin/nft-geoblock" admin install --json | js 'd["ok"] is True' \
        "d['data']['release'] == '${first}'" "d['data']['replaced_release'] == '${second}'" \
        '[f["action"] for f in d["data"]["files"]] == ["unchanged", "replace"] + ["unchanged"] * 7 + ["keep"]' \
        'd["data"]["restart_needed"] == ["nft-geoblock-logd.service"]' || return 1
    box systemctl restart nft-geoblock-logd.service || return 1
    until_true 15 logd_runs "${releases}/${first}/bin/nft-geoblock" \
        || { echo "the log daemon does not run the first release again: $(logd_binary)"; return 1; }
    box test -x "${releases}/${second}/bin/nft-geoblock" || { echo "the other release was removed"; return 1; }
    box nft-geoblock status --json | js 'd["data"]["healthy"] is True' || return 1
}
if reinstall > "${work}/reinstall.log" 2>&1; then
    note reinstall true "another binary installed over a running installation and back; only the log daemon needed a restart"
else
    note reinstall false "$(tail -n 3 "${work}/reinstall.log" | tr '\n' ' ')"
    finish
fi

# upgrade: "Upgrading from 3.0"
upgrade() {
    box nft-geoblock doctor --json | js \
        '[p["severity"] for p in d["data"]["problems"] if p["code"] == "legacy_log_config"] == ["warning"]' \
        'd["data"]["log_pipeline"]["legacy_configs"] == ["/etc/syslog-ng/conf.d/10-nft-geoblock.conf", "/etc/logrotate.d/nft-geoblock"]' \
        || return 1
    local syslog_pid
    syslog_pid="$(box systemctl show syslog-ng.service -p MainPID --value)"
    box nft-geoblock admin remove-legacy-logging --json > "${work}/remove.json" || return 1
    js 'd["ok"] is True' \
        '[(f["path"], f["outcome"]) for f in d["data"]["files"]] == [("/etc/syslog-ng/conf.d/10-nft-geoblock.conf", "removed"), ("/etc/logrotate.d/nft-geoblock", "removed")]' \
        'd["data"]["reloaded"] == ["syslog-ng.service"]' 'd["data"]["reload_errors"] == []' \
        < "${work}/remove.json" || return 1
    box sh -c '! test -e /etc/syslog-ng/conf.d/10-nft-geoblock.conf && ! test -e /etc/logrotate.d/nft-geoblock' \
        || { echo "a legacy file is still there"; return 1; }
    [[ "$(other_config)" == "${other_before}" ]] || { echo "other configuration changed"; return 1; }
    box syslog-ng --syntax-only || { echo "syslog-ng configuration no longer valid"; return 1; }
    # Reloaded, not restarted: the same process, still active.
    [[ "$(box systemctl is-active syslog-ng.service)" == active &&
        "$(box systemctl show syslog-ng.service -p MainPID --value)" == "${syslog_pid}" ]] \
        || { echo "syslog-ng did not survive the reload"; return 1; }
    box logrotate -d /etc/logrotate.conf > /dev/null 2>&1 \
        || { echo "logrotate configuration no longer valid"; return 1; }
    box nft-geoblock admin remove-legacy-logging --json | js 'd["ok"] is True' \
        'all(f["outcome"] == "absent" for f in d["data"]["files"])' 'd["data"]["reloaded"] == []' \
        || return 1
    box nft-geoblock doctor --json | js \
        'not any(p["code"] == "legacy_log_config" for p in d["data"]["problems"])' || return 1
}
if upgrade > "${work}/upgrade.log" 2>&1; then
    note upgrade true "legacy snippet and logrotate file removed, syslog-ng reloaded, the rest untouched"
else
    note upgrade false "$(tail -n 3 "${work}/upgrade.log" | tr '\n' ' ')"
    finish
fi

# logs
log_dir=/var/log/nft-geoblock
lines_of() { box sh -c 'wc -l < "$1" 2> /dev/null || echo 0' sh "${log_dir}/$1"; }
# listens: how often the log daemon has started listening.
listens() { box grep -c '"command":"logd".*"step":"listen"' "${log_dir}/ops.jsonl" 2> /dev/null || true; }
listening() { [[ "$(listens)" -ge "$1" ]]; }
# probe <source>: one TCP SYN from <source>, sent from the second namespace to the container's
# end of the veth pair (port 22, where nothing listens: an accepted SYN is answered by a reset,
# a dropped one by nothing).
probe() {
    box ip -n ngbt-peer route replace 198.18.0.1/32 dev ngbt1 src "$1"
    box nsenter --net=/run/netns/ngbt-peer timeout 2 bash -c 'exec 3<> /dev/tcp/198.18.0.1/22' \
        2> /dev/null || true
}
# record_of <file> <source>: the first record of that source, as JSON.
record_of() {
    box cat "${log_dir}/$1" | python3 -c 'import json, sys
for line in sys.stdin:
    record = json.loads(line)
    if record["src"] == sys.argv[1]:
        print(json.dumps(record))
        sys.exit(0)
sys.exit(1)' "$2"
}
logs() {
    # The sources: 8.8.8.8 (US, allowed above), the first of a few public addresses that the
    # dataset gives to a blocked country, and one of the documentation space; `explain` says
    # what each record must hold.
    local allowed=8.8.8.8 blocked="" unlisted=203.0.113.9 source candidate
    for candidate in 1.0.0.1 1.2.3.4 9.9.9.9; do
        box nft-geoblock explain "${candidate}" --json > "${work}/explain-blocked.json" || return 1
        if js 'd["data"]["matched"] == "country"' 'd["data"]["verdict"] == "drop"' \
            < "${work}/explain-blocked.json" > /dev/null; then
            blocked="${candidate}"
            break
        fi
    done
    [[ -n "${blocked}" ]] || { echo "no candidate source belongs to a blocked country"; return 1; }
    box nft-geoblock explain "${unlisted}" --json > "${work}/explain-unlisted.json" || return 1
    js 'd["data"]["verdict"] == "drop"' 'd["data"]["log_prefix"] == "GEOBLOCK-DROP"' \
        'd["data"]["log_cc"] == "UNKNOWN"' < "${work}/explain-unlisted.json" || return 1
    box sh -e /src/test/peer-namespace.sh "${allowed}" "${blocked}" "${unlisted}" || return 1
    for source in "${allowed}" "${blocked}" "${unlisted}"; do
        probe "${source}"
    done
    until_true 15 record_of access.jsonl "${allowed}" || { echo "no access record"; return 1; }
    until_true 15 record_of drop.jsonl "${blocked}" || { echo "no drop record"; return 1; }
    until_true 15 record_of drop.jsonl "${unlisted}" || { echo "no drop record of the unlisted source"; return 1; }
    local modes
    modes="$(box stat -c '%a %U:%G' "${log_dir}" "${log_dir}/access.jsonl" "${log_dir}/drop.jsonl" | tr '\n' ' ')"
    [[ "${modes}" == "750 root:root 640 root:root 640 root:root " ]] || { echo "modes: ${modes}"; return 1; }
    record_of access.jsonl "${allowed}" | js 'd["verdict"] == "ACCEPT"' 'd["cc"] == "US"' \
        'd["dst"] == "198.18.0.1"' 'd["sport"] > 0' 'd["dport"] == 22' 'd["proto"] == "TCP"' \
        'd["flags"] == ["SYN"]' 'd["iface"] == "ngbt0"' 'd["len"] > 0' 'd["ttl"] > 0' \
        'd["ts"][19] in "+-"' || return 1
    local cc
    cc="$(field 'd["data"]["log_cc"]' < "${work}/explain-blocked.json")"
    [[ "${cc}" =~ ^[A-Z][A-Z]$ ]] || { echo "explain names no country for ${blocked}: ${cc}"; return 1; }
    record_of drop.jsonl "${blocked}" | js 'd["verdict"] == "DROP"' "d['cc'] == '${cc}'" \
        'd["dport"] == 22' 'd["flags"] == ["SYN"]' 'd["iface"] == "ngbt0"' || return 1
    record_of drop.jsonl "${unlisted}" | js 'd["verdict"] == "DROP"' 'd["cc"] == "UNKNOWN"' \
        'd["dport"] == 22' 'd["flags"] == ["SYN"]' 'd["iface"] == "ngbt0"' || return 1
    box nft-geoblock logs --stream drop --lines 20 --src "${unlisted}" \
        | grep -Eq 'DROP    UNKNOWN  203\.0\.113\.9:[0-9]+ -> :22  TCP SYN' \
        || { echo "logs does not show the drop"; return 1; }
    # Rotation, by the daemon, from the configuration file.
    local started
    started="$(listens)"
    box sh -ec 'printf "\n[logging]\nmax_file_bytes = 4096\nkeep_files = 2\n" >> /etc/nft-geoblock/config.toml
systemctl restart nft-geoblock-logd.service' || return 1
    until_true 15 listening "$(( started + 1 ))" || { echo "log daemon did not come back"; return 1; }
    for _ in $(seq 80); do
        probe "${allowed}"
    done
    until_true 15 box test -s "${log_dir}/access.jsonl.2.gz" || { echo "no compressed rotated file"; return 1; }
    sleep 2
    box sh -ec 'cd /var/log/nft-geoblock
test -s access.jsonl.1
! test -e access.jsonl.3.gz
[ "$(stat -c %s access.jsonl.1)" -le 4096 ]
[ "$(stat -c "%a %U:%G" access.jsonl.2.gz)" = "640 root:root" ]
gzip -t access.jsonl.2.gz' || { echo "rotated files are not as documented"; return 1; }
    local current history shown
    current="$(lines_of access.jsonl)"
    history="$(lines_of access.jsonl.1)"
    shown="$(box nft-geoblock logs --stream access --lines 1000 --json | wc -l)"
    [[ "${shown}" -eq $(( current + history )) ]] \
        || { echo "logs shows ${shown} records, the files hold ${current} + ${history}"; return 1; }
    started="$(listens)"
    box sh -ec 'sed -i "/^\[logging\]$/,\$d" /etc/nft-geoblock/config.toml
systemctl restart nft-geoblock-logd.service
ip netns del ngbt-peer' || return 1
    until_true 15 listening "$(( started + 1 ))" || { echo "log daemon did not come back"; return 1; }
    printf '%s\n' "${blocked} ${cc}" > "${work}/blocked.txt"
}
if logs > "${work}/logs.log" 2>&1; then
    note logs true "records of real packets with their country (blocked: $(cat "${work}/blocked.txt")), read by logs, rotated to .1 and .2.gz"
else
    note logs false "$(tail -n 3 "${work}/logs.log" | tr '\n' ' ')"
    finish
fi

# doctor
doctor() {
    box nft-geoblock doctor --json > "${work}/doctor.json" || return 1
    js 'd["data"]["ok"] is True' \
        '[(p["code"], p["severity"]) for p in d["data"]["problems"]] == [("log_rate_unlimited", "info")]' \
        '"(logging.accept_log_rate unlimited)" in d["data"]["problems"][0]["message"]' \
        'd["data"]["log_pipeline"]["drop_log_rate"] == "50/sec"' \
        < "${work}/doctor.json" || return 1
    box sh -ec 'printf "\n[logging]\naccept_log_rate = \"1/min\"\ndrop_log_rate = \"30/min\"\n" >> /etc/nft-geoblock/config.toml' \
        || return 1
    box nft-geoblock reconcile --json | js 'd["data"]["apply"]["mode"] == "full"' \
        '"log settings changed" in d["data"]["apply"]["detail"]' || return 1
    box nft-geoblock doctor --json > "${work}/doctor.json" || return 1
    js 'd["data"]["ok"] is True' 'd["data"]["problems"] == []' < "${work}/doctor.json" || return 1
}
if doctor > "${work}/doctor.log" 2>&1; then
    note doctor true "ok; the unlimited accept log reported as information, nothing once both rates are set"
else
    note doctor false "$(tail -n 2 "${work}/doctor.log" | tr '\n' ' ') $(field 'json.dumps(d["data"]["problems"])' < "${work}/doctor.json" 2>&1 | head -c 600)"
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
    for unit in nft-geoblock-logd.service nft-geoblock-reconcile.timer nft-geoblock-update.timer; do
        [[ "$(box systemctl is-active "${unit}")" == active ]] || { echo "${unit} not active"; return 1; }
    done
}
if reboot > "${work}/reboot.log" 2>&1; then
    note reboot true "boot unit applied the whole table: $(result_of nft-geoblock.service)"
else
    note reboot false "$(tail -n 3 "${work}/reboot.log" | tr '\n' ' ')"
    finish
fi

# remove: "Removing"
remove() {
    box sh -ec '
systemctl disable --now nft-geoblock-reconcile.timer nft-geoblock-update.timer \
    nft-geoblock-logd.service nft-geoblock.service
nft delete table inet geoblock
rm /etc/systemd/system/nft-geoblock*.service /etc/systemd/system/nft-geoblock*.timer
systemctl daemon-reload
rm -r /usr/local/bin/nft-geoblock /usr/local/nft-geoblock
rm -r /etc/nft-geoblock /var/lib/nft-geoblock /var/log/nft-geoblock' || return 1
    [[ -z "$(box nft list tables)" ]] || { echo "a table is left"; return 1; }
    [[ -z "$(box systemctl list-units --all --plain --no-legend 'nft-geoblock*')" ]] \
        || { echo "units are left: $(box systemctl list-units --all --plain --no-legend 'nft-geoblock*')"; return 1; }
    [[ -z "$(box systemctl list-unit-files --plain --no-legend 'nft-geoblock*')" ]] \
        || { echo "unit files are left"; return 1; }
    box sh -c '! command -v nft-geoblock > /dev/null' || { echo "the command is left"; return 1; }
}
if remove > "${work}/remove.log" 2>&1; then
    note remove true "units stopped and gone, table deleted, installation, configuration, state and logs removed"
else
    note remove false "$(tail -n 3 "${work}/remove.log" | tr '\n' ' ')"
    finish
fi

# host
if [[ "$(nft list tables)" == "${host_tables}" ]]; then
    note host true "nft list tables unchanged"
else
    note host false "nft list tables of the host changed"
fi
finish
