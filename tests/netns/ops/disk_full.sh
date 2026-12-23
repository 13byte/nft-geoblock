#!/usr/bin/env bash
# Contract: `crates/geoblock-dataset/tests/disk_full.rs` on a small private tmpfs.
#   Inputs: run through tests/netns/run-in-netns.sh (private namespaces, root); $1 = the
#     compiled `disk_full` test binary.
#   Outputs: the test binary's output and exit status; exit 6 in the host's namespaces.
#   Must not: mount anything outside the private mount namespace or fill another file system.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=tests/netns/lib.sh
source "${here}/../lib.sh"
require_private_netns
require_private_mountns

bin="$(realpath -e -- "$1")"
work="$(mktemp -d /tmp/geoblock-disk-full.XXXXXX)"
trap 'umount "${work}" 2>/dev/null || true; rmdir "${work}"' EXIT
mount -t tmpfs -o mode=0700,size=8m,nr_inodes=256 ngbt-disk-full "${work}"
TMPDIR="${work}" GEOBLOCK_DISK_FULL_TESTS=1 "${bin}" --include-ignored --test-threads=1
