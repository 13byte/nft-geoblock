#!/usr/bin/env bash
# Contract: the release archive of one target, from a binary that is already built.
#   Usage: scripts/package-release.sh --target TRIPLE --binary PATH --out DIR
#   Output: DIR/nft-geoblock-TRIPLE.tar.gz (its path on stdout) holding one directory,
#     nft-geoblock-VERSION-TRIPLE/: nft-geoblock (the binary, 0755), config/systemd/* and
#     config/config.toml (what the binary itself installs with `admin install`, for reading),
#     README.md, AGENTS.md, CONTRIBUTING.md, PLAN.md, docs/*.md, LICENSE: every document the
#     README links, so no link of the archive leads out of it. VERSION is what the binary
#     reports (`version --json`), so the binary must run on this machine.
#   Invariants: the archive depends only on the binary and the committed files: entries are
#     sorted, owned by 0:0, with fixed modes and the time of the last commit
#     (SOURCE_DATE_EPOCH when set), and gzip stores no name or time. The archive name carries
#     no version, so `releases/latest/download/<name>` always names the newest one.
#   Must not: build anything, need root or a network, write outside DIR and a temporary
#     directory.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
synopsis="scripts/package-release.sh --target TRIPLE --binary PATH --out DIR"
target="" binary="" out=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --target) target="${2:-}"; shift 2 ;;
        --binary) binary="${2:-}"; shift 2 ;;
        --out) out="${2:-}"; shift 2 ;;
        *) echo "${synopsis}" >&2; exit 2 ;;
    esac
done
if [[ -z "${target}" || -z "${binary}" || -z "${out}" ]]; then
    echo "${synopsis}" >&2
    exit 2
fi

version="$("${binary}" version --json | sed -n 's/.*"version":"\([^"]*\)".*/\1/p')"
if [[ -z "${version}" ]]; then
    echo "error: ${binary} does not report a version" >&2
    exit 1
fi
epoch="${SOURCE_DATE_EPOCH:-$(git -C "${root}" log -1 --format=%ct)}"

stage="$(mktemp -d)"
trap 'rm -rf -- "${stage}"' EXIT
name="nft-geoblock-${version}-${target}"
install -D -m 0755 "${binary}" "${stage}/${name}/nft-geoblock"
for file in config/config.toml README.md AGENTS.md CONTRIBUTING.md PLAN.md LICENSE; do
    install -D -m 0644 "${root}/${file}" "${stage}/${name}/${file}"
done
for doc in "${root}"/docs/*.md; do
    install -D -m 0644 "${doc}" "${stage}/${name}/docs/$(basename "${doc}")"
done
for unit in "${root}"/config/systemd/*; do
    install -D -m 0644 "${unit}" "${stage}/${name}/config/systemd/$(basename "${unit}")"
done
find "${stage}/${name}" -type d -exec chmod 0755 {} +

mkdir -p "${out}"
archive="${out}/nft-geoblock-${target}.tar.gz"
tar -C "${stage}" --sort=name --owner=0 --group=0 --numeric-owner --mtime="@${epoch}" \
    --format=ustar -cf - "${name}" | gzip -n -9 > "${archive}"
printf '%s\n' "${archive}"
