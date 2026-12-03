#!/usr/bin/env python3
"""Contract: an independent reader of the state database (stdlib sqlite3 only).

Purpose: prove that a database written by the tool is readable through its documented schema
by another program: the effective rule of every
catalog country (`countries`), precedence default (`allow` for the protected country, else
`block`) < `policies` row < the active `overrides` row with the highest id (`expires_at` later
than now, compared as `YYYY-MM-DDTHH:MM:SSZ` text) < forced `allow` for the protected country.

Inputs: argv[1] = database path, argv[2] = now as `YYYY-MM-DDTHH:MM:SSZ` (default: the clock).
Outputs: one line `CC=action,...` sorted by code. Exit 1 when the database cannot be read.
Must not: write the database (opened read-only), touch the kernel.
"""

from __future__ import annotations

import sqlite3
import sys
from datetime import UTC, datetime

PROTECTED = ("KR",)


def main() -> int:
    now = sys.argv[2] if len(sys.argv) > 2 else datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    conn = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True, timeout=30)
    try:
        rules = {code: "allow" if code in PROTECTED else "block"
                 for (code,) in conn.execute("SELECT country_code FROM countries")}
        for code, action in conn.execute("SELECT country_code, action FROM policies"):
            if code in rules:
                rules[code] = action
        for code, action in conn.execute(
            "SELECT country_code, action FROM overrides WHERE expires_at > ? ORDER BY id", (now,)
        ):
            if code in rules:
                rules[code] = action
    finally:
        conn.close()
    for code in PROTECTED:
        if code in rules:
            rules[code] = "allow"
    print(",".join(f"{code}={action}" for code, action in sorted(rules.items())))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
