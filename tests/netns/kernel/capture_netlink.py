#!/usr/bin/env python3
"""Contract: capture raw nfnetlink reply bytes for geoblock-kernel parser fixtures.

Inputs: argv = output directory, then any of: `gen`; `elems <table> <set>` (element dump,
written to `<set>.bin`); `set <table> <set>` (NFT_MSG_GETSET, written to `getset-<set>.bin`).
Outputs: one file per request holding every reply datagram concatenated, exactly as received.
Invariants: request sequence number is fixed to 1 so fixtures are reproducible; read-only
netlink requests only (NFT_MSG_GETGEN, NFT_MSG_GETSET, NFT_MSG_GETSETELEM dump).
Must not: run in the host network namespace (exit 6), send any write request.
"""

from __future__ import annotations

import os
import socket
import struct
import sys
from pathlib import Path

NETLINK_NETFILTER = 12
NFNL_SUBSYS_NFTABLES = 10
NFT_MSG_GETSET = 10
NFT_MSG_GETSETELEM = 13
NFT_MSG_GETGEN = 16
NLM_F_REQUEST = 1
NLM_F_DUMP = 0x300
NLMSG_ERROR = 2
NLMSG_DONE = 3
NFPROTO_INET = 1
NFPROTO_UNSPEC = 0


def guard() -> None:
    if os.readlink("/proc/self/ns/net") == os.readlink("/proc/1/ns/net"):
        print("refusing: host network namespace", file=sys.stderr)
        raise SystemExit(6)


def attr(kind: int, body: bytes) -> bytes:
    length = 4 + len(body)
    return struct.pack("HH", length, kind) + body + b"\0" * ((4 - length % 4) % 4)


def request(sock: socket.socket, msg_type: int, flags: int, family: int, attrs: bytes) -> bytes:
    body = struct.pack("BBH", family, 0, 0) + attrs
    header = struct.pack("IHHII", 16 + len(body), (NFNL_SUBSYS_NFTABLES << 8) | msg_type, flags, 1, 0)
    sock.send(header + body)
    captured = bytearray()
    while True:
        data = sock.recv(1 << 20)
        captured += data
        offset = 0
        while offset < len(data):
            length, kind = struct.unpack_from("IH", data, offset)
            if kind in (NLMSG_DONE, NLMSG_ERROR) or not flags & NLM_F_DUMP:
                return bytes(captured)
            offset += (length + 3) & ~3


def main() -> None:
    guard()
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    args = sys.argv[2:]
    sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_NETFILTER)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
    sock.bind((0, 0))
    index = 0
    while index < len(args):
        if args[index] == "gen":
            data = request(sock, NFT_MSG_GETGEN, NLM_F_REQUEST, NFPROTO_UNSPEC, b"")
            (out / "getgen.bin").write_bytes(data)
            index += 1
            continue
        kind, table, name = args[index], args[index + 1], args[index + 2]
        attrs = attr(1, table.encode() + b"\0") + attr(2, name.encode() + b"\0")
        if kind == "elems":
            data = request(sock, NFT_MSG_GETSETELEM, NLM_F_REQUEST | NLM_F_DUMP, NFPROTO_INET, attrs)
            (out / f"{name}.bin").write_bytes(data)
        elif kind == "set":
            data = request(sock, NFT_MSG_GETSET, NLM_F_REQUEST, NFPROTO_INET, attrs)
            (out / f"getset-{name}.bin").write_bytes(data)
        else:
            raise SystemExit(f"unknown request kind {kind}")
        index += 3


if __name__ == "__main__":
    main()
