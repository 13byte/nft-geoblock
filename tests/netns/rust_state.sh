# shellcheck shell=bash
# Contract: shared helpers for the Rust side of the namespace suites (sourced, never executed;
#   used by availability.sh and tests/netns/cli/).
#   Purpose: give the real `nft-geoblock` binary a hermetic environment inside a private namespace:
#     every GEOBLOCK_* path under one throwaway state directory, `systemctl`/`systemd-run` shims
#     (selected by GEOBLOCK_SYSTEMCTL and placed first in PATH) that never reach the host's
#     systemd, an `sshd` shim reporting port 22, and fixture bundles published on disk in the
#     on-disk format (datasets/<sha256>/ + relative dataset-current symlink);
#     create foreign objects (ngbr_foreign_setup) and compare the foreign view byte for byte
#     (ngbr_foreign_view, ngbr_foreign_same).
#   Inputs: callers already ran require_private_netns/require_private_mountns (lib.sh);
#     ngbr_setup <state-dir> <nft-geoblock-binary>.
#   Outputs: exported environment (GEOBLOCK_VAR_DIR, GEOBLOCK_LOG_DIR, GEOBLOCK_SYSTEMCTL, GEOBLOCK_SSHD,
#     NGBR_BIN, NGBR_STATE, PATH; every log of the tool lands in <state>/log);
#     files under the state directory only. The systemctl shim
#     appends each invocation to <state>/shim-calls.log and answers `show` with
#     loaded/active/enabled; any other verb exits 1
#     (`systemd-run` always exits 1).
#   Must not: write outside the state directory; let any program reach the host's systemd;
#     create kernel objects other than the foreign objects of ngbr_foreign_setup.
set -euo pipefail

ngbr_setup() {
    local state="$1" bin="$2"
    [[ "${state}" == /tmp/* ]] || { echo "ngbr_setup: state dir must be under /tmp" >&2; return 1; }
    mkdir -p "${state}/var" "${state}/log" "${state}/bin"
    chmod 0700 "${state}" "${state}/var"
    cat > "${state}/bin/systemctl" <<SHIM
#!/usr/bin/env bash
# Contract: test shim for systemctl; never reaches systemd. 'show' answers loaded/active/enabled
# (the units of an installed tool); every other verb exits 1.
printf '%s\n' "systemctl \$*" >> "${state}/shim-calls.log"
if [[ "\${1:-}" == show ]]; then
    printf 'LoadState=loaded\nActiveState=active\nUnitFileState=enabled\n'
    exit 0
fi
exit 1
SHIM
    cat > "${state}/bin/systemd-run" <<SHIM
#!/usr/bin/env bash
# Contract: test shim for systemd-run; never reaches systemd; always refuses (exit 1).
printf '%s\n' "systemd-run \$*" >> "${state}/shim-calls.log"
exit 1
SHIM
    cat > "${state}/bin/sshd" <<'SHIM'
#!/usr/bin/env bash
# Contract: test shim for `sshd -T`: one effective port, 22.
printf 'port 22\naddressfamily any\n'
SHIM
    chmod 0755 "${state}/bin/systemctl" "${state}/bin/systemd-run" "${state}/bin/sshd"

    local name
    for name in $(compgen -e); do
        if [[ "${name}" == GEOBLOCK_* ]]; then
            unset "${name}"
        fi
    done
    export GEOBLOCK_VAR_DIR="${state}/var"
    export GEOBLOCK_LOG_DIR="${state}/log"
    export GEOBLOCK_SYSTEMCTL="${state}/bin/systemctl"
    export GEOBLOCK_SSHD="${state}/bin/sshd"
    export PATH="${state}/bin:${PATH}"
    export NGBR_BIN="${bin}"
    export NGBR_STATE="${state}"
}

# Publish bundle directory $1 (holding country-ranges.json + dataset-meta.json) as dataset $2
# as a publication leaves it, swapping dataset-current atomically.
ngbr_publish_bundle() {
    local source="$1" sha="$2"
    local datasets="${GEOBLOCK_VAR_DIR}/datasets"
    mkdir -p "${datasets}"
    chmod 0700 "${datasets}"
    if [[ ! -d "${datasets}/${sha}" ]]; then
        mkdir -m 0700 "${datasets}/${sha}.tmp"
        local file
        for file in country-ranges.json dataset-meta.json; do
            cp -- "${source}/${file}" "${datasets}/${sha}.tmp/${file}"
            chmod 0600 "${datasets}/${sha}.tmp/${file}"
        done
        mv -T -- "${datasets}/${sha}.tmp" "${datasets}/${sha}"
    fi
    ln -sfn -- "datasets/${sha}" "${GEOBLOCK_VAR_DIR}/dataset-current.tmp"
    mv -T -- "${GEOBLOCK_VAR_DIR}/dataset-current.tmp" "${GEOBLOCK_VAR_DIR}/dataset-current"
}

# Create the foreign objects the namespace suites must never change: a DOCKER-like chain with
# FORWARD rules and a nat DOCKER chain (iptables-nft), sshguard-like tables with set elements
# and an extra inet table hooked into input. None of them decides an INPUT verdict for any
# probe or prober source of the suites (the sshguard elements are 203.0.113.250 and
# 2001:db8:dead::66, which no suite sends from).
ngbr_foreign_setup() {
    iptables -w -N DOCKER
    iptables -w -A DOCKER -d 198.51.100.80/32 ! -i docker0 -o docker0 -p tcp -m tcp --dport 80 -j ACCEPT
    iptables -w -A FORWARD -o docker0 -j DOCKER
    iptables -w -A FORWARD -i docker0 ! -o docker0 -j ACCEPT
    iptables -w -t nat -N DOCKER
    iptables -w -t nat -A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER
    ip6tables -w -N DOCKER
    ip6tables -w -A FORWARD -o docker0 -j DOCKER
    nft -f - <<'NFT'
table ip sshguard {
	set attackers {
		type ipv4_addr
		flags interval
		elements = { 203.0.113.250 }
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
		elements = { 2001:db8:dead::66 }
	}
	chain blacklist {
		type filter hook input priority filter - 10; policy accept;
		ip6 saddr @attackers drop
	}
}
table inet extra_sandbox {
	chain input {
		type filter hook input priority filter - 10; policy accept;
		iifname "veth-sbx" counter accept
	}
}
NFT
}

# The foreign view on stdout: every table except `inet geoblock`, sorted by family and
# name, each listed stateless (`nft -s`: no counters) with its set elements. Read with nft
# directly, independent of the binary under test.
ngbr_foreign_view() {
    local family name
    nft list tables | awk '$1 == "table" {print $2, $3}' | LC_ALL=C sort \
        | while read -r family name; do
            [[ "${family} ${name}" == "inet geoblock" ]] && continue
            printf '# table %s %s\n' "${family}" "${name}"
            # stderr (nft's "managed by iptables-nft" notes, or an error) is part of the view.
            nft -s list table "${family}" "${name}" 2>&1
        done
}

# ngbr_foreign_same <baseline-file>: exit 0 when the current foreign view is byte-identical to
# the baseline; otherwise print a unified diff on stderr and exit 1.
ngbr_foreign_same() {
    local current
    current="$(mktemp "${NGBR_STATE:-/tmp}/foreign.XXXXXX")"
    ngbr_foreign_view > "${current}"
    if cmp -s -- "$1" "${current}"; then
        rm -f -- "${current}"
        return 0
    fi
    diff -u -- "$1" "${current}" >&2 || true
    rm -f -- "${current}"
    return 1
}

# Run the binary with --json; stdout = the envelope; the exit status is returned unchanged.
ngbr() {
    "${NGBR_BIN}" "$@" --json
}

# Print one field of a JSON document on stdin by a Python expression over `d`.
ngbr_get() {
    python3 -c 'import json,sys
d = json.loads(sys.stdin.read() or "null")
v = eval(sys.argv[1], {"d": d})
print(json.dumps(v) if isinstance(v, (dict, list, bool)) or v is None else v)' "$1"
}
