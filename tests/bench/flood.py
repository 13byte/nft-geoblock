#!/usr/bin/env python3
"""Contract: packet sender of the benchmark: one process sends prebuilt frames as fast as it can.

Usage: flood.py --kind syn4|syn6|udp4|udp6 --ranges FILE --interface IF --src-mac M --dst-mac M
                --target ADDRESS --port N --seconds S --seed N [--frames N] [--flows]
Input: FILE holds one `first-last` address range per line; every frame has a source address
drawn from these ranges and a source port. IPv4: each address is equally likely, so large
networks are drawn more often, as in a flood from everywhere. IPv6: only global unicast
(2000::/3; a dataset also gives countries to space nobody uses), each range equally likely,
because the size of an IPv6 network says nothing about its hosts. The checksums are right.
Output: one JSON line {"sent": frames the interface took, "seconds": S}.

The frames go to the interface with sendmmsg on a packet socket that bypasses the queueing
discipline, so the interpreter runs once per 1024 frames. Must not: be run outside the private
namespace of tests/bench/run.sh (it needs an interface of the bench topology).
"""

from __future__ import annotations

import argparse
import bisect
import ctypes
import ipaddress
import itertools
import json
import random
import socket
import struct
import time

SOL_PACKET, PACKET_QDISC_BYPASS = 263, 20
BATCH = 1024


class Iovec(ctypes.Structure):
    _fields_ = [("base", ctypes.c_void_p), ("length", ctypes.c_size_t)]


class Msghdr(ctypes.Structure):
    _fields_ = [
        ("name", ctypes.c_void_p), ("namelen", ctypes.c_uint32),
        ("iov", ctypes.POINTER(Iovec)), ("iovlen", ctypes.c_size_t),
        ("control", ctypes.c_void_p), ("controllen", ctypes.c_size_t),
        ("flags", ctypes.c_int),
    ]


class Mmsghdr(ctypes.Structure):
    _fields_ = [("header", Msghdr), ("length", ctypes.c_uint)]


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def transport(kind: str, source: bytes, target: bytes, source_port: int, port: int, seq: int) -> bytes:
    protocol = socket.IPPROTO_TCP if kind.startswith("syn") else socket.IPPROTO_UDP
    if protocol == socket.IPPROTO_TCP:
        # A SYN with the maximum segment size option, as a scanner sends it.
        body = struct.pack("!HHIIBBHHHBBH", source_port, port, seq, 0, 6 << 4, 2, 64240, 0, 0, 2, 4, 1460)
        at = 16
    else:
        body = struct.pack("!HHHH", source_port, port, 8 + 18, 0) + b"x" * 18
        at = 6
    pseudo = source + target + struct.pack("!II", len(body), protocol)
    value = checksum(pseudo + body) or 0xFFFF
    return body[:at] + struct.pack("!H", value) + body[at + 2 :]


def frame(kind: str, ether: bytes, source: bytes, target: bytes, source_port: int, port: int, seq: int) -> bytes:
    body = transport(kind, source, target, source_port, port, seq)
    protocol = socket.IPPROTO_TCP if kind.startswith("syn") else socket.IPPROTO_UDP
    if len(source) == 4:
        head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), seq & 0xFFFF, 0x4000, 64, protocol, 0, source, target)
        head = head[:10] + struct.pack("!H", checksum(head)) + head[12:]
        return ether + b"\x08\x00" + head + body
    head = struct.pack("!IHBB16s16s", 6 << 28, len(body), protocol, 64, source, target)
    return ether + b"\x86\xdd" + head + body


def sources(path: str, width: int, rng: random.Random):
    ranges = []
    for line in open(path):
        first, last = (int(ipaddress.ip_address(text)) for text in line.strip().split("-"))
        if width == 4 or first >> 125 == last >> 125 == 1:
            ranges.append((first, last))
    if width == 16:
        while True:
            yield rng.randint(*rng.choice(ranges)).to_bytes(width, "big")
    ends = list(itertools.accumulate(last - first + 1 for first, last in ranges))
    while True:
        at = rng.randrange(ends[-1])
        index = bisect.bisect_right(ends, at)
        yield (ranges[index][1] - (ends[index] - 1 - at)).to_bytes(width, "big")


def main() -> None:
    parser = argparse.ArgumentParser()
    for name in ("kind", "ranges", "interface", "src-mac", "dst-mac", "target"):
        parser.add_argument(f"--{name}", required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--seconds", type=float, required=True)
    parser.add_argument("--seed", type=int, required=True)
    parser.add_argument("--frames", type=int, default=32768)
    args = parser.parse_args()

    rng = random.Random(args.seed)
    target = ipaddress.ip_address(args.target).packed
    ether = bytes.fromhex(args.dst_mac.replace(":", "")) + bytes.fromhex(args.src_mac.replace(":", ""))
    drawn = sources(args.ranges, len(target), rng)
    frames = [
        frame(args.kind, ether, next(drawn), target, rng.randrange(1024, 65536), args.port, rng.getrandbits(32))
        for _ in range(args.frames)
    ]
    blob = ctypes.create_string_buffer(b"".join(frames))
    size, base = len(frames[0]), ctypes.addressof(blob)
    iovecs = (Iovec * len(frames))(*[Iovec(base + index * size, size) for index in range(len(frames))])
    messages = (Mmsghdr * len(frames))()
    for index in range(len(frames)):
        messages[index].header.iov = ctypes.pointer(iovecs[index])
        messages[index].header.iovlen = 1

    out = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)
    out.setsockopt(SOL_PACKET, PACKET_QDISC_BYPASS, 1)
    out.bind((args.interface, 0))
    sendmmsg = ctypes.CDLL(None, use_errno=True).sendmmsg
    sendmmsg.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint, ctypes.c_int]
    step = ctypes.sizeof(Mmsghdr)
    start_of_messages = ctypes.addressof(messages)
    print("ready", flush=True)
    sent, at, end = 0, 0, time.monotonic() + args.seconds
    while time.monotonic() < end:
        done = sendmmsg(out.fileno(), start_of_messages + at * step, min(BATCH, len(frames) - at), 0)
        if done < 0:
            # ENOBUFS: the interface dropped the frame; it counts as not sent.
            done = 1
            sent -= 1
        sent += done
        at = (at + done) % len(frames)
    print(json.dumps({"sent": sent, "seconds": args.seconds}))


if __name__ == "__main__":
    main()
