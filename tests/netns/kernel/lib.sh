# Contract: shared helpers for geoblock-kernel namespace scripts (sourced, not executed).
# Inputs: none; every function changes kernel state only after `netns_guard` passed.
# Outputs: foreign objects (DOCKER-like iptables chains, sshguard-like and extra nft tables),
# loopback with documentation addresses.
# Invariants: addresses are documentation/benchmark ranges only.
# Must not: be used in the host network namespace (netns_guard exits 6).

netns_guard() {
    if [[ "$(readlink /proc/self/ns/net)" == "$(readlink /proc/1/ns/net)" ]]; then
        echo "refusing: host network namespace" >&2
        exit 6
    fi
}

netns_guard

KERNEL_TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${KERNEL_TESTS_DIR}/../../.." && pwd)"

loopback_up() {
    ip link set lo up
    ip addr add 203.0.113.1/32 dev lo 2>/dev/null || true
    ip addr add 198.51.100.1/32 dev lo 2>/dev/null || true
    ip -6 addr add 2001:db8:1::1/128 dev lo nodad 2>/dev/null || true
}

foreign_setup() {
    iptables -w -N DOCKER
    iptables -w -N DOCKER-USER
    iptables -w -A DOCKER-USER -j RETURN
    iptables -w -A FORWARD -j DOCKER-USER
    iptables -w -A FORWARD -o docker0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
    iptables -w -A FORWARD -o docker0 -j DOCKER
    iptables -w -A DOCKER -d 198.18.0.2/32 ! -i docker0 -o docker0 -p tcp -m tcp --dport 80 -j ACCEPT
    iptables -w -t nat -N DOCKER
    iptables -w -t nat -A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER
    ip6tables -w -N DOCKER
    ip6tables -w -A FORWARD -o docker0 -j DOCKER
    nft -f - <<'EOF'
table ip sshguard {
	set attackers {
		type ipv4_addr
		flags interval
		elements = { 192.0.2.66 }
	}
	chain blacklist {
		type filter hook input priority filter - 10; policy accept;
		ip saddr @attackers drop
	}
}
table ip6 sshguard {
	set attackers {
		type ipv6_addr
		flags interval
	}
	chain blacklist {
		type filter hook input priority filter - 10; policy accept;
		ip6 saddr @attackers drop
	}
}
table inet friends_sandbox {
	chain input {
		type filter hook input priority filter - 10; policy accept;
		iifname "veth-sbx" counter accept
	}
}
EOF
}
