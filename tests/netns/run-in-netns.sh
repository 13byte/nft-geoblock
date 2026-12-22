#!/usr/bin/env bash
# Contract: the entry point for everything kernel-changing in tests/netns, except the `kernel`
#   suite, which calls `unshare` itself (tests/netns/kernel/run.sh).
#   Purpose: re-execute `<script> [args...]` in a fresh network AND mount namespace
#     (`unshare --net --mount --propagation private --fork`), so iptables/ipset/nft state,
#     sysctls, interfaces and mounts made by the script die with it and never reach the host.
#   Inputs: $1 = script path (executed with bash), remaining args passed through. Root.
#   Outputs: the script's stdout/stderr and exit status; exit 6 with a JSON error line when
#     not root or when the namespaces could not be made private.
#   Must not: run the script in the host network or mount namespace (both are re-checked in
#     the child before exec); accept a script outside this repository.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "${here}/../.." && pwd)"
# shellcheck source=tests/netns/lib.sh
source "${here}/lib.sh"

if [[ $# -lt 1 ]]; then
    printf '{"ok":false,"error":{"code":"usage","message":"usage: run-in-netns.sh <script> [args...]"}}\n'
    exit 2
fi
script="$(realpath -e -- "$1")" || ngbt_fail usage "script not found"
shift
case "${script}" in
    "${root}"/*) ;;
    *) ngbt_fail usage "script must live inside the repository" ;;
esac

if [[ "${NGBT_NETNS_CHILD:-}" != "1" ]]; then
    if [[ "$(id -u)" -ne 0 ]]; then
        ngbt_fail not_root "namespace suites require root"
    fi
    exec unshare --net --mount --propagation private --fork \
        env NGBT_NETNS_CHILD=1 bash "${BASH_SOURCE[0]}" "${script}" "$@"
fi

require_private_netns
require_private_mountns
exec bash "${script}" "$@"
