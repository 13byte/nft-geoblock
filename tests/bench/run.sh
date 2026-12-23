#!/usr/bin/env bash
# Contract: runs the benchmark (tests/bench/bench.py) in namespaces of its own.
#   Usage (root): tests/bench/run.sh --dataset BUNDLE --binary NAME=PATH [--binary NAME=PATH]
#     [options of bench.py]
#   Outputs: the JSON document of bench.py on stdout, progress on stderr; exit 6 when the
#     namespaces are not private.
#   Must not: change the host's network or its rule set (everything runs in a private network
#     and mount namespace, through tests/netns/run-in-netns.sh).
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ "${NGBT_NETNS_CHILD:-}" != "1" ]]; then
    exec "${here}/../netns/run-in-netns.sh" "${here}/run.sh" "$@"
fi
# shellcheck source=tests/netns/lib.sh
source "${here}/../netns/lib.sh"
# shellcheck source=tests/netns/rust_state.sh
source "${here}/../netns/rust_state.sh"
require_private_netns
require_private_mountns

state="$(mktemp -d /tmp/ngbt-bench.XXXXXX)"
cleanup() {
    fake_host_down
    rm -rf -- "${state}"
}
trap cleanup EXIT
fake_host_up
# The sysfs of this namespace (receive packet steering is set there); the mount is private.
mount -t sysfs -o nosuid,nodev,noexec ngbt-sys /sys
# The systemctl and sshd shims of the suites: no case may reach the host's systemd.
ngbr_setup "${state}" /bin/false
python3 "${here}/bench.py" --state "${state}" "$@"
