#!/usr/bin/env bash
# Contract: fails (exit 1) when docs/cli-schema.md differs from the text the current binary
# generates with `nft-geoblock schema --markdown`; with --write, regenerates the file instead.
# Inputs: the repository tree. Outputs: a unified diff on failure.
# Must not: touch anything but docs/cli-schema.md (and only with --write).
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"
doc="docs/cli-schema.md"

generated="$(mktemp)"
trap 'rm -f "$generated"' EXIT
cargo +1.100.1 run --quiet -p nft-geoblock -- schema --markdown >"$generated"

if [[ "${1:-}" == "--write" ]]; then
    cp "$generated" "$doc"
    echo "wrote $doc"
    exit 0
fi

if ! diff -u "$doc" "$generated"; then
    echo "error: $doc is stale; run scripts/check-docs.sh --write" >&2
    exit 1
fi
echo "ok: $doc matches nft-geoblock schema --markdown"
