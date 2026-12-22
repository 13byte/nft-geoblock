#!/usr/bin/env bash
# Contract: regenerate crates/geoblock-kernel/tests/fixtures from a private network namespace.
# Inputs: none (run as root via `unshare --net --mount tests/netns/kernel/capture_fixtures.sh`).
# Outputs: netlink reply captures (src4/src6/always4/nosuch/getgen/getset-* .bin, and
# verdicts.bin: a map, whose elements the tool must refuse as those of a set), `nft -j` counters of the owned fixture table after KR traffic.
# Invariants: exits 6 in the host namespace; writes only the fixture directory and /tmp.
# Must not: run in the host namespace.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

out="${REPO_ROOT}/crates/geoblock-kernel/tests/fixtures"
mkdir -p "$out"

loopback_up
nft -f "${KERNEL_TESTS_DIR}/fixtures/owned.nft"
nft -f - <<'EOF'
table inet ngbk_verdicts {
	chain c {
	}
	map verdicts {
		type ipv4_addr : verdict
		flags interval
		elements = { 192.0.2.0/25 : jump c, 192.0.2.128/25 : goto c,
			     198.51.100.0/24 : accept, 203.0.113.0/24 : drop }
	}
}
EOF
python3 "${KERNEL_TESTS_DIR}/capture_netlink.py" "$out" gen \
    elems geoblock src4 elems geoblock src6 elems geoblock always4 \
    elems geoblock nosuch elems ngbk_verdicts verdicts \
    set geoblock src4 set geoblock nosuch
nft delete table inet ngbk_verdicts
# KR traffic over loopback: SYNs to a closed port from 203.0.113.1.
for _ in 1 2 3; do
    timeout 2 bash -c 'exec 3<>/dev/tcp/203.0.113.1/9' 2>/dev/null || true
done
nft -j -t list table inet geoblock | python3 -m json.tool --indent 1 > "$out/owned-counters.json"
nft delete table inet geoblock

ls -l "$out"
