#!/usr/bin/env python3
"""Contract: helpers of the availability suite (tests/netns/availability.sh); stdlib only.

Modes:
  bundle   --out DIR --variant a|b: write a small dataset bundle (no two countries overlap, so
           a policy change is a policy-tier apply) in the tool's on-disk format under
           DIR/<sha256>/ (country-ranges.json + dataset-meta.json, built by
           tests/netns/fixtures/dataset_format.py). Variant b adds ranges
           to BR and CN (a dataset change). Prints {"sha256","dir"}.
  listen   --port P: TCP server on 0.0.0.0:P and [::]:P (fake host) answering every connection
           with "SSH-2.0-test\\r\\n" and closing it; prints {"event":"ready"}; runs until killed.
  probe    --src ADDR [--src ADDR...] --dst4 A --dst6 A --port P --interval S --timeout S
           --stop FILE --out FILE: from the peer namespace, every S seconds open one TCP
           connection from the next source (round robin, bound to the source address) to the
           destination of its family and read the banner, each attempt in its own thread so a
           dropped SYN never delays the cadence; one JSON line per attempt
           {"t": start epoch seconds, "src", "ok", "ms", "error"} appended to FILE, until FILE
           --stop exists.
  analyze  --phases FILE --protected FILE --blocked FILE --interval S --probers-alive
           true|false --probers-exit N --out FILE: assign attempts to the windows of the
           phases file by start time and check them (see availability.sh), including that
           the probers ran (alive at the end, exit 0, at least half of the attempts the
           interval allows between the first window start and the last window end) and that
           every non-status window carries a true foreign view check; writes the report,
           prints one summary line, exit 0 when every check holds.

Must not: change kernel state; connect anywhere but the given destination; run longer than
asked (probe stops on the stop file, listen is killed by its caller).
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import socket
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
BANNER = b"SSH-2.0-test\r\n"

RANGES_A: dict[str, dict[str, list[str]]] = {
    "KR": {"4": ["198.18.16.0/21"], "6": ["2001:db8:10::/48"]},
    "US": {"4": ["198.18.32.0/20"], "6": ["2001:db8:20::/48"]},
    "AU": {"4": ["198.18.48.0/24"], "6": ["2001:db8:30::/48"]},
    "BR": {"4": ["198.18.64.0/24"], "6": ["2001:db8:40::/48"]},
    "CN": {"4": ["198.18.80.0/24"], "6": ["2001:db8:50::/48"]},
    "JP": {"4": ["198.18.96.0/24"], "6": ["2001:db8:60::/48"]},
}


def variant(name: str) -> dict[str, dict[str, list[str]]]:
    ranges = json.loads(json.dumps(RANGES_A))
    if name == "b":
        ranges["BR"]["4"].append("198.18.65.0/24")
        ranges["CN"]["6"].append("2001:db8:51::/48")
    return ranges


def write_bundle(out: Path, name: str) -> dict:
    sys.path.insert(0, str(HERE / "fixtures"))
    import dataset_format  # noqa: PLC0415

    return dataset_format.write_bundle(
        out, variant(name), f"fixture://tests/netns/availability_probe.py#{name}")


def listen(port: int) -> None:
    def serve(sock: socket.socket) -> None:
        while True:
            conn, _ = sock.accept()
            with conn:
                try:
                    conn.sendall(BANNER)
                except OSError:
                    pass

    sockets = []
    for family, host in ((socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::")):
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if family == socket.AF_INET6:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        sock.bind((host, port))
        sock.listen(256)
        sockets.append(sock)
        threading.Thread(target=serve, args=(sock,), daemon=True).start()
    print(json.dumps({"event": "ready"}), flush=True)
    while True:
        time.sleep(3600)


def attempt(src: str, dst: str, port: int, timeout: float) -> tuple[bool, str | None]:
    family = socket.AF_INET if ipaddress.ip_address(src).version == 4 else socket.AF_INET6
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind((src, 0))
        sock.connect((dst, port))
        data = b""
        while len(data) < len(BANNER):
            chunk = sock.recv(64)
            if not chunk:
                break
            data += chunk
        if not data.startswith(b"SSH-2.0-test"):
            return False, f"banner {data[:20]!r}"
        return True, None
    except OSError as error:
        return False, type(error).__name__ + (f": {error.strerror}" if error.strerror else "")
    finally:
        sock.close()


def probe(args: argparse.Namespace) -> None:
    """Start one attempt every interval in its own thread, so a dropped SYN (which waits for
    the timeout) never delays the cadence."""
    out = args.out.open("a", encoding="utf-8")
    lock = threading.Lock()
    threads: list[threading.Thread] = []

    def one(src: str, dst: str) -> None:
        started = time.time()
        clock = time.monotonic()
        ok, error = attempt(src, dst, args.port, args.timeout)
        line = json.dumps({"t": started, "src": src, "ok": ok,
                           "ms": round((time.monotonic() - clock) * 1000, 2), "error": error})
        with lock:
            out.write(line + "\n")
            out.flush()

    index = 0
    next_at = time.monotonic()
    while not args.stop.exists():
        src = args.src[index % len(args.src)]
        index += 1
        dst = args.dst4 if ipaddress.ip_address(src).version == 4 else args.dst6
        thread = threading.Thread(target=one, args=(src, dst))
        thread.start()
        threads.append(thread)
        threads = [t for t in threads if t.is_alive()]
        next_at += args.interval
        time.sleep(max(0.0, next_at - time.monotonic()))
    for thread in threads:
        thread.join()
    out.close()


def load_lines(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text("utf-8").splitlines() if line.strip()]


def analyze(args: argparse.Namespace) -> int:
    """Windows come from the phases file, one JSON object per line:
    {"window", "start", "end", "protected": "must"|"free", "blocked": "never"|"always"|"free",
     "exit", "expect_exit", ...}. protected "must": every attempt connects; blocked "never":
    no attempt connects (a healthy table blocks the source); "always": every attempt connects
    (no table at all, or a policy that allows the source); "free": a transition, counted but
    not checked. Steady windows (command null) must contain attempts of every checked prober."""
    windows = load_lines(args.phases)
    protected = load_lines(args.protected)
    blocked = load_lines(args.blocked)
    report = []
    ok = True
    for window in windows:
        inside_p = [a for a in protected if window["start"] <= a["t"] < window["end"]]
        inside_b = [a for a in blocked if window["start"] <= a["t"] < window["end"]]
        p_fail = [a for a in inside_p if not a["ok"]]
        b_conn = [a for a in inside_b if a["ok"]]
        b_fail = [a for a in inside_b if not a["ok"]]
        problems = []
        if window["protected"] == "must" and p_fail:
            problems.append("protected_failed")
        if window["protected"] == "must" and window.get("command") is None and not inside_p:
            problems.append("protected_no_attempts")
        if window["blocked"] == "never" and b_conn:
            problems.append("blocked_connected")
        if window["blocked"] == "always" and b_fail:
            problems.append("blocked_not_connected_while_allowed")
        if window["blocked"] != "free" and window.get("command") is None and not inside_b:
            problems.append("blocked_no_attempts")
        if window.get("exit") != window.get("expect_exit", window.get("exit")):
            problems.append("command_exit")
        if "foreign_equal" in window and window["foreign_equal"] is not True:
            problems.append("foreign_changed")
        if window.get("problems"):
            problems.extend(window["problems"])
        ok = ok and not problems
        report.append({
            "window": window["window"],
            "seconds": round(window["end"] - window["start"], 3),
            "protected": {"rule": window["protected"], "attempts": len(inside_p),
                          "failures": len(p_fail),
                          "errors": sorted({str(a["error"]) for a in p_fail})},
            "blocked": {"rule": window["blocked"], "attempts": len(inside_b),
                        "connected": len(b_conn), "not_connected": len(b_fail)},
            "command": window.get("command"), "exit": window.get("exit"),
            "apply_mode": window.get("apply_mode"), "problems": problems,
        })
    first = min((w["start"] for w in windows), default=0.0)
    unassigned = sum(1 for a in protected if a["t"] >= first and not any(
        w["start"] <= a["t"] < w["end"] for w in windows))
    # Every protected attempt from the first command on counts, also those between windows.
    first_command = min((w["start"] for w in windows if w.get("command")), default=0.0)
    late_failures = sum(1 for a in protected if a["t"] >= first_command and not a["ok"])
    ok = ok and late_failures == 0
    # The probers must really have run: alive at the end, clean exit, and at least half of
    # the attempts their cadence allows over the whole run (each one in its own thread).
    last = max((w["end"] for w in windows), default=first)
    min_attempts = int(0.5 * (last - first) / args.interval) if windows else 1
    run_problems = []
    if not args.probers_alive:
        run_problems.append("prober_not_running")
    if args.probers_exit != 0:
        run_problems.append(f"prober_exit_{args.probers_exit}")
    if not windows:
        run_problems.append("no_windows")
    for name, attempts in (("protected", protected), ("blocked", blocked)):
        if len(attempts) < max(1, min_attempts):
            run_problems.append(f"{name}_too_few_attempts:{len(attempts)}<{min_attempts}")
    foreign_windows = [w for w in windows if w.get("command") != "status"]
    if not foreign_windows or any("foreign_equal" not in w for w in foreign_windows):
        run_problems.append("foreign_view_not_checked")
    ok = ok and not run_problems
    document = {"suite": "netns-availability", "ok": ok, "windows": report,
                "problems": run_problems, "min_attempts": min_attempts,
                "protected_total": len(protected),
                "protected_failures_since_first_command": late_failures,
                "protected_failures_total": sum(1 for a in protected if not a["ok"]),
                "blocked_total": len(blocked), "unassigned_protected": unassigned,
                "foreign_checks": len(foreign_windows)}
    args.out.write_text(json.dumps(document, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"suite": "netns-availability", "ok": ok, "problems": run_problems,
                      "protected_total": len(protected), "blocked_total": len(blocked),
                      "min_attempts": min_attempts,
                      "protected_failures_total": document["protected_failures_total"],
                      "foreign_checks": len(foreign_windows),
                      "windows": [{"window": w["window"], "p": [w["protected"]["attempts"],
                                                                w["protected"]["failures"]],
                                   "b": [w["blocked"]["attempts"], w["blocked"]["connected"]],
                                   "mode": w["apply_mode"], "problems": w["problems"]}
                                  for w in report]}, sort_keys=True))
    return 0 if ok else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="availability suite helpers")
    sub = parser.add_subparsers(dest="mode", required=True)
    b = sub.add_parser("bundle")
    b.add_argument("--out", type=Path, required=True)
    b.add_argument("--variant", choices=("a", "b"), required=True)
    li = sub.add_parser("listen")
    li.add_argument("--port", type=int, required=True)
    p = sub.add_parser("probe")
    p.add_argument("--src", action="append", required=True)
    p.add_argument("--dst4", required=True)
    p.add_argument("--dst6", required=True)
    p.add_argument("--port", type=int, required=True)
    p.add_argument("--interval", type=float, default=0.02)
    p.add_argument("--timeout", type=float, default=0.5)
    p.add_argument("--stop", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    a = sub.add_parser("analyze")
    a.add_argument("--phases", type=Path, required=True)
    a.add_argument("--protected", type=Path, required=True)
    a.add_argument("--blocked", type=Path, required=True)
    a.add_argument("--interval", type=float, required=True)
    a.add_argument("--probers-alive", type=lambda v: v == "true", required=True)
    a.add_argument("--probers-exit", type=int, required=True)
    a.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if args.mode == "bundle":
        print(json.dumps(write_bundle(args.out, args.variant), sort_keys=True))
        return 0
    if args.mode == "listen":
        listen(args.port)
        return 0
    if args.mode == "probe":
        probe(args)
        return 0
    return analyze(args)


if __name__ == "__main__":
    raise SystemExit(main())
