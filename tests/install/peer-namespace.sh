#!/bin/sh
# Contract: give the test container of tests/install/run.sh a second network namespace
#   (`ngbt-peer`) joined to it by a veth pair (ngbt0 198.18.0.1/30 here, ngbt1 198.18.0.2/30
#   there), from which packets with the given source addresses can be sent to 198.18.0.1.
#   Inputs: $@ = the source addresses (each is put on the peer's loopback and routed back
#     through the pair).
#   Must not: run anywhere but inside that container: it adds links, addresses and routes, so
#     it refuses to run unless the marker of the container's init (/sbin/ngbt-init, created
#     by the image of run.sh) exists.
set -eu
if [ ! -x /sbin/ngbt-init ]; then
    echo "peer-namespace.sh: not inside the install test container" >&2
    exit 6
fi

ip netns add ngbt-peer
ip link add ngbt0 type veth peer name ngbt1 netns ngbt-peer
ip addr add 198.18.0.1/30 dev ngbt0
ip link set ngbt0 up
ip -n ngbt-peer addr add 198.18.0.2/30 dev ngbt1
ip -n ngbt-peer link set ngbt1 up
ip -n ngbt-peer link set lo up
for source in "$@"; do
    ip -n ngbt-peer addr add "${source}/32" dev lo
    ip route add "${source}/32" via 198.18.0.2
done
