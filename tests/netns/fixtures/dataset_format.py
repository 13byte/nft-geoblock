#!/usr/bin/env python3
"""Contract: the dataset bundle format and product constants, for fixtures (stdlib only).

Purpose: let the namespace suites build dataset bundles from outside the tool. The functions
follow the on-disk format the tool reads
(`crates/geoblock-dataset/src/{encode,meta}.rs`) and are checked against the committed
compatibility vectors on every use, so a drift from the format fails the caller:
  encode_dataset(ranges)   {"countries": {CC: {"4": [...], "6": [...]}}, "schema": 1,
                           "sha256": <SHA-256 of the canonical JSON of "countries">}; each
                           family strict CIDR, deduplicated, sorted by (address, prefix length)
  catalog_stats(countries) {CC: (IPv4 range count, IPv6 range count)}
  catalog_identity(stats)  SHA-256 of the compact JSON of the sorted [CC, n4, n6] rows
  canonical(document)      the canonical JSON text (sorted keys, compact, ASCII)
  write_bundle(out, ranges, source)
                           DIR/<sha256>/country-ranges.json and dataset-meta.json; returns
                           {"sha256", "dir"}

Inputs: crates/geoblock-dataset/tests/vectors/encode.json.
Run as a script it prints {"ok": true, "vectors": N} after the check.

Must not: touch the kernel or the network, or write outside the directory given to
write_bundle.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
ENCODE_VECTORS = REPO / "crates" / "geoblock-dataset" / "tests" / "vectors" / "encode.json"


def canonical(document: object) -> str:
    return json.dumps(document, ensure_ascii=True, sort_keys=True, separators=(",", ":"))


def _family(values: list[str]) -> list[str]:
    networks = {ipaddress.ip_network(value, strict=True) for value in values}
    return [str(net) for net in sorted(networks, key=lambda n: (int(n.network_address), n.prefixlen))]


def encode_dataset(ranges: dict[str, dict[str, list[str]]]) -> dict[str, object]:
    countries = {}
    for code in sorted(ranges):
        if len(code) != 2 or not code.isascii() or not code.isupper() or not code.isalpha():
            raise ValueError(f"invalid country code {code!r}")
        v4, v6 = _family(ranges[code]["4"]), _family(ranges[code]["6"])
        if any(":" in text for text in v4) or any(":" not in text for text in v6):
            raise ValueError(f"range of the wrong family under {code}")
        countries[code] = {"4": v4, "6": v6}
    sha = hashlib.sha256(canonical(countries).encode()).hexdigest()
    return {"countries": countries, "schema": 1, "sha256": sha}


def catalog_stats(countries: dict[str, dict[str, object]]) -> dict[str, tuple[int, int]]:
    return {code: (len(families["4"]), len(families["6"])) for code, families in countries.items()}


def catalog_identity(stats: dict[str, tuple[int, int]]) -> str:
    rows = [[code, counts[0], counts[1]] for code, counts in sorted(stats.items())]
    text = json.dumps(rows, ensure_ascii=True, separators=(",", ":"))
    return hashlib.sha256(text.encode()).hexdigest()


def check_against_vectors() -> int:
    """Encode every committed vector input and compare file bytes, hash and catalog."""
    vectors = json.loads(ENCODE_VECTORS.read_text("utf-8"))
    for vector in vectors:
        ranges = {
            code: {"4": [v for v in values if ":" not in v], "6": [v for v in values if ":" in v]}
            for code, values in vector["input"].items()
        }
        # The vector inputs hold host addresses and netmask spellings: normalize like the
        # converter does before encoding (the encoder itself is strict).
        for families in ranges.values():
            for family in families:
                families[family] = [str(ipaddress.ip_network(v)) for v in families[family]]
        document = encode_dataset(ranges)
        stats = catalog_stats(document["countries"])
        got = (canonical(document) + "\n", document["sha256"],
               [[code, *counts] for code, counts in sorted(stats.items())],
               catalog_identity(stats))
        want = (vector["file"], vector["sha256"], vector["catalog"], vector["catalog_identity"])
        if got != want:
            raise SystemExit(f"dataset_format: vector {vector['name']} does not match")
    return len(vectors)


def write_bundle(out: Path, ranges: dict[str, dict[str, list[str]]], source: str) -> dict:
    document = encode_dataset(ranges)
    stats = catalog_stats(document["countries"])
    sha = document["sha256"]
    metadata = {
        "schema": 1,
        "dataset_sha256": sha,
        "bundle_sha256": sha,
        "catalog_identity": catalog_identity(stats),
        "catalog": [[code, counts[0], counts[1]] for code, counts in sorted(stats.items())],
        "raw_sha256": hashlib.sha256(canonical(document).encode()).hexdigest(),
        "compressed_sha256": "",
        "source_url": source,
        "validators": {},
        "last_check": "",
        "published_at": "2026-01-01T00:00:00Z",
    }
    bundle = out / sha
    bundle.mkdir(parents=True, exist_ok=True)
    (bundle / "country-ranges.json").write_text(canonical(document) + "\n", encoding="utf-8")
    (bundle / "dataset-meta.json").write_text(canonical(metadata) + "\n", encoding="utf-8")
    return {"sha256": sha, "dir": str(bundle)}


VECTORS_CHECKED = check_against_vectors()

if __name__ == "__main__":
    print(json.dumps({"ok": True, "vectors": VECTORS_CHECKED}))
