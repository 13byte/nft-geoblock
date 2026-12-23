# shellcheck shell=bash
# Contract: shared helpers for the namespace suites (sourced, never executed).
#   Purpose: refuse the host namespaces; build and tear down the "fake host" topology:
#     this namespace (the fake host, where a firewall is applied) plus a peer namespace
#     `peer` joined by a veth pair, from which probes are sent with arbitrary source addresses.
#   Inputs: none besides the environment; callers run under tests/netns/run-in-netns.sh
#     (`unshare --net --mount --propagation private --fork`).
#   Outputs: require_* print one JSON error line on stdout and exit 6 when the precondition
#     fails; fake_host_up/down print nothing on success.
#   Topology (documentation/benchmark space only):
#     fake host: lo, ngbt0 198.18.0.1/30 2001:db8:ffff::1/64 (MAC 02:00:00:00:00:01),
#       default routes v4/v6 via the peer, rp_filter=0, DAD off.
#     peer: ngbt1 198.18.0.2/30 2001:db8:ffff::2/64 (MAC 02:00:00:00:00:02), AnyIP
#       (`local 0.0.0.0/0`, `local ::/0` on lo) with host routes back to the fake host's
#       veth addresses in the local table, net.ipv6.ip_nonlocal_bind=1 (an IPv6 bind checks
#       configured addresses, not routes), router solicitations off.
#     Neighbour entries are permanent on both sides, so no ARP/NDP traffic reaches the
#     filter under test (an NDP packet from a non-static source would move a LOG counter).
#   A kernel that refuses a full apply: ngbt_refuse_apply fills the prerouting hook of IPv4
#     with base chains of a table of its own up to the kernel's limit (1024 per hook), so that
#     no transaction can add another (the chain `early` of the owned table fails with E2BIG; a
#     rescue table, which has none there, does not); ngbt_accept_apply removes them.
#   Must not: run any kernel-changing command before require_private_netns and
#     require_private_mountns passed; write outside the private tmpfs mounts.
set -euo pipefail

NGBT_HOST_IF=ngbt0
NGBT_PEER_IF=ngbt1
NGBT_PEER_NS=peer
NGBT_HOST_MAC=02:00:00:00:00:01
NGBT_PEER_MAC=02:00:00:00:00:02
NGBT_HOST4=198.18.0.1
NGBT_PEER4=198.18.0.2
NGBT_HOST6=2001:db8:ffff::1
NGBT_PEER6=2001:db8:ffff::2

ngbt_fail() {
    # $1 = error code, $2 = message.
    python3 -c 'import json, sys
print(json.dumps({"ok": False, "error": {"code": sys.argv[1], "message": sys.argv[2]}},
                 separators=(",", ":")))' "$1" "$2"
    exit 6
}

require_private_netns() {
    if [[ "$(id -u)" -ne 0 ]]; then
        ngbt_fail not_root "namespace suites require root"
    fi
    local own host
    own="$(readlink /proc/self/ns/net)" || ngbt_fail netns_unreadable "cannot read /proc/self/ns/net"
    host="$(readlink /proc/1/ns/net)" || ngbt_fail netns_unreadable "cannot read /proc/1/ns/net"
    if [[ -z "${own}" || "${own}" == "${host}" ]]; then
        ngbt_fail host_netns "refusing to run in the host network namespace; use tests/netns/run-in-netns.sh"
    fi
}

require_private_mountns() {
    local own host
    own="$(readlink /proc/self/ns/mnt)" || ngbt_fail mountns_unreadable "cannot read /proc/self/ns/mnt"
    host="$(readlink /proc/1/ns/mnt)" || ngbt_fail mountns_unreadable "cannot read /proc/1/ns/mnt"
    if [[ -z "${own}" || "${own}" == "${host}" ]]; then
        ngbt_fail host_mountns "refusing to mount in the host mount namespace; use tests/netns/run-in-netns.sh"
    fi
}

ngbt_sysctl() {
    # Writes /proc/sys/net of the calling process's network namespace only.
    local key="$1" value="$2"
    printf '%s\n' "${value}" > "/proc/sys/${key//.//}"
}

ngbt_peer() {
    ip netns exec "${NGBT_PEER_NS}" "$@"
}

fake_host_up() {
    require_private_netns
    require_private_mountns
    # /run/netns usually does not exist on the host and creating it there would be a host
    # write: a private tmpfs over /run (visible only in this mount namespace) holds it.
    if [[ -d /run/netns ]]; then
        mount -t tmpfs -o mode=0755,size=1m ngbt-netns /run/netns
    else
        mount -t tmpfs -o mode=0755,size=4m ngbt-run /run
        mkdir -p /run/netns
        mount -t tmpfs -o mode=0755,size=1m ngbt-netns /run/netns
    fi

    ip link set lo up
    local key
    for key in all default lo; do
        ngbt_sysctl "net.ipv4.conf.${key}.rp_filter" 0
    done
    for key in all default; do
        ngbt_sysctl "net.ipv6.conf.${key}.accept_dad" 0
        ngbt_sysctl "net.ipv6.conf.${key}.accept_ra" 0
        ngbt_sysctl "net.ipv6.conf.${key}.router_solicitations" 0
    done

    ip netns add "${NGBT_PEER_NS}"
    ip link add "${NGBT_HOST_IF}" address "${NGBT_HOST_MAC}" type veth \
        peer name "${NGBT_PEER_IF}" address "${NGBT_PEER_MAC}" netns "${NGBT_PEER_NS}"

    # Fake host side.
    ngbt_sysctl "net.ipv4.conf.${NGBT_HOST_IF}.rp_filter" 0
    ngbt_sysctl "net.ipv6.conf.${NGBT_HOST_IF}.accept_dad" 0
    ngbt_sysctl "net.ipv6.conf.${NGBT_HOST_IF}.accept_ra" 0
    ngbt_sysctl "net.ipv6.conf.${NGBT_HOST_IF}.router_solicitations" 0
    ip addr add "${NGBT_HOST4}/30" dev "${NGBT_HOST_IF}"
    ip -6 addr add "${NGBT_HOST6}/64" dev "${NGBT_HOST_IF}" nodad
    ip link set "${NGBT_HOST_IF}" up
    ip neigh replace "${NGBT_PEER4}" lladdr "${NGBT_PEER_MAC}" dev "${NGBT_HOST_IF}" nud permanent
    ip -6 neigh replace "${NGBT_PEER6}" lladdr "${NGBT_PEER_MAC}" dev "${NGBT_HOST_IF}" nud permanent
    ip route add default via "${NGBT_PEER4}" dev "${NGBT_HOST_IF}"
    ip -6 route add default via "${NGBT_PEER6}" dev "${NGBT_HOST_IF}"

    # Peer side.
    ngbt_peer ip link set lo up
    ngbt_peer bash -c '
        set -euo pipefail
        w() { printf "%s\n" "$2" > "/proc/sys/${1//.//}"; }
        for key in all default lo '"${NGBT_PEER_IF}"'; do
            w "net.ipv4.conf.${key}.rp_filter" 0
            w "net.ipv6.conf.${key}.accept_dad" 0
            w "net.ipv6.conf.${key}.accept_ra" 0
            w "net.ipv6.conf.${key}.router_solicitations" 0
        done
        w net.ipv6.ip_nonlocal_bind 1
    '
    ngbt_peer ip addr add "${NGBT_PEER4}/30" dev "${NGBT_PEER_IF}"
    ngbt_peer ip -6 addr add "${NGBT_PEER6}/64" dev "${NGBT_PEER_IF}" nodad
    ngbt_peer ip link set "${NGBT_PEER_IF}" up
    ngbt_peer ip neigh replace "${NGBT_HOST4}" lladdr "${NGBT_HOST_MAC}" dev "${NGBT_PEER_IF}" nud permanent
    ngbt_peer ip -6 neigh replace "${NGBT_HOST6}" lladdr "${NGBT_HOST_MAC}" dev "${NGBT_PEER_IF}" nud permanent
    # AnyIP: every address is local to the peer, so a plain socket binds any IPv4 source and
    # receives traffic the fake host sends to it (established probes). The fake host's veth
    # addresses get more specific unicast routes in the same (local) table, or AnyIP would
    # swallow them too.
    ngbt_peer ip route add local 0.0.0.0/0 dev lo
    ngbt_peer ip -6 route add local ::/0 dev lo
    ngbt_peer ip route add "${NGBT_HOST4}/32" dev "${NGBT_PEER_IF}" table local
    ngbt_peer ip -6 route add "${NGBT_HOST6}/128" dev "${NGBT_PEER_IF}" table local
}

fake_host_down() {
    require_private_netns
    require_private_mountns
    ip netns del "${NGBT_PEER_NS}" 2>/dev/null || true
    ip link del "${NGBT_HOST_IF}" 2>/dev/null || true
    umount /run/netns 2>/dev/null || true
    if mountpoint -q /run && [[ "$(findmnt -n -o SOURCE /run 2>/dev/null)" == ngbt-run ]]; then
        umount /run 2>/dev/null || true
    fi
}

ngbt_refuse_apply() {
    local n hook="{ type filter hook prerouting priority 9; }"
    nft add table ip ngbt_full
    # Connection tracking hooks into prerouting while a rule needs it: keep its place taken, or a
    # rescue table could not have it either.
    nft add chain ip ngbt_full keep
    nft add rule ip ngbt_full keep ct state new
    for n in $(seq 1000); do echo "add chain ip ngbt_full c${n} ${hook}"; done | nft -f -
    n=1001
    while nft add chain ip ngbt_full "c${n}" "${hook}" 2> /dev/null; do n=$((n + 1)); done
}

ngbt_accept_apply() {
    nft delete table ip ngbt_full
}

# ngbt_while_applies_are_refused <command...>: its exit status; the kernel accepts applies again
# afterwards.
ngbt_while_applies_are_refused() {
    local status=0
    ngbt_refuse_apply
    "$@" || status=$?
    ngbt_accept_apply
    return "${status}"
}
