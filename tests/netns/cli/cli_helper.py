#!/usr/bin/env python3
"""Contract: assertion, lock-holder and session helper of the CLI namespace suite (stdlib only).

Modes:
  expect  NAME WANT_EXIT GOT_EXIT FILE [EXPR...]: FILE holds one command's stdout (a geoblock.v1
          envelope, or JSON lines when --lines is given); every EXPR is a Python expression
          over ``d`` (the envelope; for --lines the list of parsed lines) that must be truthy.
          Appends one JSON line {"check","ok","exit","want_exit","failed":[...]} to
          --results and prints it; exit 0 always (the driver counts failures).
  hold-lock --var-dir DIR: take the writer lock as any other writer of the state directory
          does, written here from the lock protocol and not from the tool's code: an exclusive
          flock on DIR/locks/maintenance.lock (the file must exist with mode 0600; it is never
          created or chmod-ed here), then the owner line (one JSON object, sorted keys,
          compact: pid, proc_start_time, boot_id, executable, cgroup, acquired_monotonic_ns,
          lock_dev, lock_ino); print {"held":true,"pid":N}, hold it until stdin reaches EOF,
          release.
  sessions --address ADDR --port PORT: listen on ADDR:PORT (print {"listening":true}) and
          keep every accepted TCP connection open, printing one line
          {"client","client_port","server","server_port"} per connection (the four values sshd would put in SSH_CONNECTION); until stdin
          reaches EOF.
  complete --scenario NAME --steps N [-- STEP...]: append the closing line of a scenario,
          {"check": "scenario-complete:NAME", "ok", "foreign_steps": N,
          "foreign_changed_after": [STEP...]}: ok when N > 0 and no step changed the foreign
          view (the STEPs are the names of the steps after which it differed).
  units   --schema FILE --units DIR: every ExecStart of DIR/*.service runs
          /usr/local/nft-geoblock/current/bin/nft-geoblock with a command `nft-geoblock schema --json`
          (FILE) lists, and flags that command or the global flags accept; prints one result
          line per unit in the expect format (to --results).

Must not: change kernel state (a listening socket aside); touch any path outside --var-dir.
"""

from __future__ import annotations

import argparse
import fcntl
import json
import os
import shlex
import socket
import sys
import threading
import time
from pathlib import Path


def record(results: Path, line: dict) -> None:
    text = json.dumps(line, sort_keys=True)
    with results.open("a", encoding="utf-8") as handle:
        handle.write(text + "\n")
    print(text)


def expect(args: argparse.Namespace) -> int:
    text = Path(args.file).read_text("utf-8")
    failed: list[str] = []
    try:
        if args.lines:
            d = [json.loads(line) for line in text.splitlines() if line.strip()]
        else:
            d = json.loads(text) if text.strip() else None
    except json.JSONDecodeError as error:
        d = None
        failed.append(f"json: {error}")
    if int(args.got_exit) != int(args.want_exit):
        failed.append(f"exit {args.got_exit} != {args.want_exit}")
    for expr in args.exprs:
        try:
            if not eval(expr, {"d": d}):  # noqa: S307 - test expressions written in the suite
                failed.append(expr)
        except Exception as error:  # noqa: BLE001 - any error is a failed assertion
            failed.append(f"{expr} -> {type(error).__name__}: {error}")
    line = {"check": args.name, "ok": not failed, "exit": int(args.got_exit),
            "want_exit": int(args.want_exit), "failed": failed}
    if failed:
        line["output"] = text[:1500]
    record(args.results, line)
    return 0


def hold_lock(args: argparse.Namespace) -> int:
    path = args.var_dir.resolve() / "locks" / "maintenance.lock"
    try:
        fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as error:
        print(json.dumps({"held": False, "error": f"{path}: {error}"}))
        return 2
    deadline = time.monotonic() + 5.0
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            break
        except BlockingIOError:
            if time.monotonic() >= deadline:
                print(json.dumps({"held": False, "error": "lock busy"}))
                return 2
            time.sleep(0.01)
    stat = os.fstat(fd)
    owner = {
        "pid": os.getpid(),
        # Field 22 of /proc/self/stat (the text after the command name's closing bracket).
        "proc_start_time": Path("/proc/self/stat").read_text("utf-8").rsplit(") ", 1)[1].split()[19],
        "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text("utf-8").strip(),
        "executable": os.path.realpath("/proc/self/exe"),
        "cgroup": Path("/proc/self/cgroup").read_text("utf-8").strip(),
        "acquired_monotonic_ns": time.monotonic_ns(),
        "lock_dev": stat.st_dev,
        "lock_ino": stat.st_ino,
    }
    line = json.dumps(owner, sort_keys=True, separators=(",", ":")) + "\n"
    os.ftruncate(fd, 0)
    os.pwrite(fd, line.encode("ascii"), 0)
    os.fsync(fd)
    print(json.dumps({"held": True, "pid": os.getpid()}), flush=True)
    sys.stdin.read()
    fcntl.flock(fd, fcntl.LOCK_UN)
    os.close(fd)
    return 0


def sessions(args: argparse.Namespace) -> int:
    family = socket.AF_INET6 if ":" in args.address else socket.AF_INET
    listener = socket.socket(family, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((args.address, args.port))
    listener.listen(8)
    print(json.dumps({"listening": True}), flush=True)
    held: list[socket.socket] = []

    def accept() -> None:
        while True:
            try:
                connection, peer = listener.accept()
            except OSError:
                return
            held.append(connection)
            print(json.dumps({"client": peer[0], "client_port": peer[1],
                              "server": args.address, "server_port": args.port}), flush=True)

    threading.Thread(target=accept, daemon=True).start()
    sys.stdin.read()
    listener.close()
    return 0


def complete(args: argparse.Namespace) -> int:
    changed = [step for step in args.changed if step != "--"]
    failed = [f"foreign view changed after: {', '.join(changed)}"] if changed else []
    if args.steps <= 0:
        failed.append("no step compared the foreign view")
    record(args.results, {"check": f"scenario-complete:{args.scenario}", "ok": not failed,
                          "exit": 0, "want_exit": 0, "failed": failed,
                          "foreign_steps": args.steps, "foreign_changed_after": changed})
    return 0


def units(args: argparse.Namespace) -> int:
    schema = json.loads(args.schema.read_text("utf-8"))["data"]
    commands = {command["name"]: command for command in schema["commands"]}
    global_flags = {f["name"] for f in schema["global_flags"]}
    for unit in sorted(args.units.glob("*.service")):
        failed: list[str] = []
        execs = [line.split("=", 1)[1] for line in unit.read_text("utf-8").splitlines()
                 if line.startswith("ExecStart=")]
        if len(execs) != 1:
            failed.append(f"{len(execs)} ExecStart lines")
        for value in execs:
            argv = shlex.split(value)
            if argv[0] != "/usr/local/nft-geoblock/current/bin/nft-geoblock":
                failed.append(f"program {argv[0]}")
            words = [a for a in argv[1:] if not a.startswith("-")]
            flags = [a for a in argv[1:] if a.startswith("-")]
            name = " ".join(words)
            if name not in commands:
                failed.append(f"command '{name}' not in schema")
                continue
            accepted = global_flags | {f["name"] for f in commands[name]["flags"]}
            failed.extend(f"flag {flag} not accepted" for flag in flags if flag not in accepted)
        record(args.results, {"check": f"unit:{unit.name}", "ok": not failed, "exit": 0,
                              "want_exit": 0, "failed": failed})
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="CLI suite helper")
    sub = parser.add_subparsers(dest="mode", required=True)
    expect_parser = sub.add_parser("expect")
    expect_parser.add_argument("--results", type=Path, required=True)
    expect_parser.add_argument("--lines", action="store_true")
    expect_parser.add_argument("name")
    expect_parser.add_argument("want_exit")
    expect_parser.add_argument("got_exit")
    expect_parser.add_argument("file")
    expect_parser.add_argument("exprs", nargs="*")
    hold_parser = sub.add_parser("hold-lock")
    hold_parser.add_argument("--var-dir", type=Path, required=True)
    units_parser = sub.add_parser("units")
    units_parser.add_argument("--results", type=Path, required=True)
    units_parser.add_argument("--schema", type=Path, required=True)
    units_parser.add_argument("--units", type=Path, required=True)
    sessions_parser = sub.add_parser("sessions")
    sessions_parser.add_argument("--address", required=True)
    sessions_parser.add_argument("--port", type=int, required=True)
    complete_parser = sub.add_parser("complete")
    complete_parser.add_argument("--results", type=Path, required=True)
    complete_parser.add_argument("--scenario", required=True)
    complete_parser.add_argument("--steps", type=int, required=True)
    complete_parser.add_argument("changed", nargs="*")
    args = parser.parse_args()
    if args.mode == "expect":
        return expect(args)
    if args.mode == "hold-lock":
        return hold_lock(args)
    if args.mode == "sessions":
        return sessions(args)
    if args.mode == "complete":
        return complete(args)
    return units(args)


if __name__ == "__main__":
    raise SystemExit(main())
