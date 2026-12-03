#!/usr/bin/env bash
# Contract: one geoblock-ops namespace scenario, executed by tests/netns/run-in-netns.sh (fresh
#   `unshare --net --mount`).
#   Inputs: $1 = geoblock-ops `netns` test binary, $2 = exact test name, $3 = work dir under /tmp. Root.
#   Steps: refuse the host namespaces; build the fake host + peer topology (lib.sh); create
#     foreign objects the suite must never change: a DOCKER-like chain with FORWARD rules and a
#     nat DOCKER chain (iptables-nft), an sshguard-like nft table and an extra nft table; then
#     run the test with GEOBLOCK_NETNS_TESTS=1.
#   Outputs: the test's output; its exit status.
#   Must not: run anything kernel-changing before the namespace checks.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=tests/netns/lib.sh
source "${here}/../lib.sh"
require_private_netns
require_private_mountns

bin="$1" name="$2" work="$3"
fake_host_up
trap fake_host_down EXIT

iptables -w -N DOCKER
iptables -w -A DOCKER -d 172.17.0.2/32 ! -i docker0 -o docker0 -p tcp -m tcp --dport 80 -j ACCEPT
iptables -w -A FORWARD -o docker0 -j DOCKER
iptables -w -A FORWARD -i docker0 ! -o docker0 -j ACCEPT
iptables -w -t nat -N DOCKER
iptables -w -t nat -A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER
ip6tables -w -A FORWARD -o docker0 -j ACCEPT
nft -f - <<'NFT'
table inet sshguard {
	set attackers4 {
		type ipv4_addr
		flags interval
	}
	chain blacklist {
		type filter hook input priority filter - 10; policy accept;
		ip saddr @attackers4 drop
	}
}
table inet friends_sandbox {
	chain input {
		type filter hook input priority filter - 10; policy accept;
		iifname "friends0" counter drop
	}
}
NFT

mkdir -p "${work}"
GEOBLOCK_NETNS_TESTS=1 NGBT_OPS_WORK="${work}" \
    "${bin}" --ignored --exact "${name}" --test-threads=1 --nocapture
