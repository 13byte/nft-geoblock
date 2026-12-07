#!/bin/sh
# Contract: install nft-geoblock from a release, on a host without a Rust toolchain.
#   Run:   curl -fsSL https://github.com/13byte/nft-geoblock/releases/latest/download/install.sh | sudo sh
#          sh install.sh [--dry-run] [--root DIR] [--json]      (root, unless --dry-run or --root)
#   Steps: choose the archive of this machine (Linux on x86_64 or aarch64; the binaries are
#     static, so the distribution does not matter); download it and SHA256SUMS from the
#     release; refuse the archive unless its SHA-256 is the one SHA256SUMS lists for it;
#     unpack it into a temporary directory; run its `nft-geoblock admin install` with the
#     arguments of this script. That command copies the binary to
#     /usr/local/nft-geoblock/releases/<sha256>/, selects it, writes the systemd units and
#     (only when there is none) /etc/nft-geoblock/config.toml, and asks systemd to reload.
#   Environment:
#     NFT_GEOBLOCK_VERSION   the release to install, a tag (vX.Y.Z; default: the latest)
#     NFT_GEOBLOCK_BASE_URL  the directory that holds the release files (default: the
#                            release of this repository on github.com); for a mirror
#   Output: stdout is that of `admin install` (one JSON document with --json); progress and
#     the next step go to stderr.
#   Exit status: that of `admin install` (0 installed, 6 not root, ...); 1 when a download,
#     the checksum or the archive fails; 2 on a machine no release is built for.
#   Must not: write anything except a temporary directory (removed on exit) and what `admin
#     install` writes; enable or start a unit; touch the kernel. Nothing is filtered after
#     this script: the table exists only after the first policy command (README, "First run").
set -eu

say() {
    printf '%s\n' "$*" >&2
}

die() {
    say "install.sh: $*"
    exit 1
}

# fetch URL FILE
fetch() {
    if command -v curl > /dev/null 2>&1; then
        curl -fsSL --retry 3 -o "$2" "$1"
    elif command -v wget > /dev/null 2>&1; then
        wget -q -O "$2" "$1"
    else
        die "curl or wget is needed to download $1"
    fi
}

# The whole script is one function called on its last line, so a download that was cut
# short runs nothing.
main() {
    repo="13byte/nft-geoblock"
    if [ "$(uname -s)" != Linux ]; then
        say "install.sh: nft-geoblock runs on Linux only"
        exit 2
    fi
    case "$(uname -m)" in
        x86_64 | amd64) target=x86_64-unknown-linux-musl ;;
        aarch64 | arm64) target=aarch64-unknown-linux-musl ;;
        *)
            say "install.sh: no release is built for $(uname -m); build from source (README, \"Build\")"
            exit 2
            ;;
    esac
    for tool in tar sha256sum awk sed mktemp; do
        command -v "${tool}" > /dev/null 2>&1 || die "${tool} is needed"
    done

    version="${NFT_GEOBLOCK_VERSION:-latest}"
    if [ -n "${NFT_GEOBLOCK_BASE_URL:-}" ]; then
        base="${NFT_GEOBLOCK_BASE_URL%/}"
    elif [ "${version}" = latest ]; then
        base="https://github.com/${repo}/releases/latest/download"
    else
        base="https://github.com/${repo}/releases/download/${version}"
    fi
    archive="nft-geoblock-${target}.tar.gz"

    work="$(mktemp -d)"
    trap 'rm -rf -- "${work}"' EXIT
    say "downloading ${base}/${archive}"
    fetch "${base}/${archive}" "${work}/${archive}" || die "cannot download ${base}/${archive}"
    fetch "${base}/SHA256SUMS" "${work}/SHA256SUMS" || die "cannot download ${base}/SHA256SUMS"

    expected="$(awk -v name="${archive}" '$2 == name || $2 == "*" name { print $1 }' "${work}/SHA256SUMS")"
    case "${expected}" in
        "" | *[!0-9a-f]*) die "SHA256SUMS does not list exactly one checksum for ${archive}" ;;
    esac
    actual="$(sha256sum "${work}/${archive}" | awk '{ print $1 }')"
    if [ "${actual}" != "${expected}" ]; then
        die "checksum mismatch for ${archive}: SHA256SUMS says ${expected}, the download is ${actual}; nothing was installed"
    fi
    say "checksum ok: ${actual}"

    mkdir "${work}/release"
    tar -xzf "${work}/${archive}" -C "${work}/release" --strip-components=1 --no-same-owner \
        || die "cannot unpack ${archive}"
    [ -x "${work}/release/nft-geoblock" ] || die "${archive} holds no nft-geoblock binary"

    status=0
    "${work}/release/nft-geoblock" admin install "$@" || status=$?
    if [ "${status}" -eq 0 ]; then
        say "nft-geoblock $("${work}/release/nft-geoblock" version | sed -n 's/^version: //p'): done. No unit is enabled and nothing is filtered yet."
        say "Next: https://github.com/${repo}#first-run"
    fi
    exit "${status}"
}

main "$@"
