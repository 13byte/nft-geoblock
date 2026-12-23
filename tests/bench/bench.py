#!/usr/bin/env python3
"""Contract: the benchmark of nft-geoblock: packet rates of the applied table and the cost of
applying it. It compares any number of binaries under the same conditions.

Usage (through tests/bench/run.sh, which makes the namespaces):
  bench.py --dataset BUNDLE --binary NAME=PATH [--binary NAME=PATH ...]
           [--measure apply,packets,...] [--rounds N] [--seconds S]
           [--receiver CPUS] [--senders CPUS] [--out FILE]
Input: BUNDLE is a directory with country-ranges.json and dataset-meta.json, for example
`<state dir>/dataset-current/` of an installation, or of `nft-geoblock update` in a private
state directory.

Conditions:
- every round measures each binary once, in alternating order; the result is the median;
- topology of tests/netns/lib.sh: a veth pair to the namespace `peer`. The sender processes
  run on --senders and put prebuilt frames on the pair; receive packet steering hands every
  frame to the --receiver CPUs, which do everything from the IP layer up. The senders offer
  more than the receiver can take (`offered`), so the rate is what the receiver can process:
  the packets that the final counters of the table counted, per second (`kept` for a rate that
  is counted elsewhere). A case where the receiver was not saturated is marked `limited_by`;
- packet cases use a policy that allows two countries (KR, JP); the sources of a flood are
  drawn from the ranges of all the others; the log daemon runs, on a sender CPU;
- `allowed-*` are new connections from the two allowed countries (each leaves an access record,
  the default); `established-*` are datagrams of 4,096 flows from there that the host has
  answered once, so connection tracking knows them: the bulk of ordinary traffic. The rate is
  what the host's UDP layer received;
- apply cases time one policy command, `block-all --except ...`, that replaces one allowed
  country: the policy after it allows two (`apply-two`: KR, JP; before: KR, TW) or every second
  one (`apply-half`; before: the same but the last). Each replaces the whole table, compiled
  from the country index. The size of the table before counts too: the kernel frees it before
  the command can end; the memory is the largest resident set
  of any one process (the tool or its nft);
- the machine should be idle otherwise: before each case it waits until the 1-minute load
  average is at most --max-load, and every result carries the load read just before it
  (`load_before`; the benchmark's own earlier rounds are part of it).
Output: one JSON document on stdout (and in --out): per case and binary the rounds and their
median; progress on stderr.

Must not: run outside a private network namespace (checked by the caller and here); write
outside its own directory under /tmp and --out.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import statistics
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
HOST_IF, PEER_IF = "ngbt0", "ngbt1"
HOST_MAC, PEER_MAC = "02:00:00:00:00:01", "02:00:00:00:00:02"
HOST4, HOST6 = "198.18.0.1", "2001:db8:ffff::1"
ALLOWED = ("KR", "JP")
FLOODS = {
    "blocked-syn4": "syn4", "blocked-udp4": "udp4", "blocked-syn6": "syn6", "blocked-udp6": "udp6",
    "established-udp4": "udp4", "established-udp6": "udp6",
    "allowed-syn4": "syn4", "allowed-udp4": "udp4", "allowed-syn6": "syn6", "allowed-udp6": "udp6",
}


def say(text: str) -> None:
    print(text, file=sys.stderr, flush=True)


def cpus(text: str) -> list[int]:
    found: list[int] = []
    for part in text.split(","):
        first, _, last = part.partition("-")
        found += range(int(first), int(last or first) + 1)
    return found


def run(*argv: str, **kwargs) -> str:
    return subprocess.run(argv, check=True, capture_output=True, text=True, **kwargs).stdout


class Tool:
    """One binary with a state directory of its own."""

    def __init__(self, name: str, path: str, bundle: Path, state: Path, countries: list[str]):
        self.name, self.path, self.countries = name, os.path.realpath(path), countries
        self.env = dict(os.environ, GEOBLOCK_VAR_DIR=str(state / "var"), GEOBLOCK_LOG_DIR=str(state / "log"))
        sha = json.loads((bundle / "dataset-meta.json").read_text())["dataset_sha256"]
        target = state / "var" / "datasets" / sha
        target.mkdir(parents=True, mode=0o700)
        (state / "log").mkdir(mode=0o750)
        for directory in (state / "var", target.parent, target):
            directory.chmod(0o700)
        for name in ("country-ranges.json", "dataset-meta.json"):
            (target / name).write_bytes((bundle / name).read_bytes())
            (target / name).chmod(0o600)
        (state / "var" / "dataset-current").symlink_to(f"datasets/{sha}")
        self("admin", "migrate-db")

    def __call__(self, *argv: str) -> dict:
        done = subprocess.run([self.path, *argv, "--json"], capture_output=True, text=True, env=self.env)
        if done.returncode != 0:
            raise SystemExit(f"{self.name}: {argv} exited {done.returncode}: {done.stdout} {done.stderr}")
        return json.loads(done.stdout)

    def command(self, policy: str) -> list[str]:
        """The command that blocks every country but those of `policy`."""
        half = self.countries[::2]
        chosen = {
            "two": ALLOWED, "half": half, "before two": ("KR", "TW"), "before half": half[:-1],
        }[policy]
        return ["block-all", "--allow-lockout", *(part for code in chosen for part in ("--except", code))]

    def allow(self, policy: str) -> None:
        """Puts the table of `policy` (`command`) in force (the index file exists afterwards)."""
        self(*self.command(policy))
        self("reconcile", "--force-full")


def apply_case(tool: Tool, policy: str) -> dict:
    tool.allow(f"before {policy}")
    # The kernel frees the table replaced by the preparation after its transaction, and the next
    # one waits for that.
    time.sleep(2)
    log = Path(tool.env["GEOBLOCK_LOG_DIR"]) / "ops.jsonl"
    earlier = log.stat().st_size
    # GNU time is small: the peak of a process counts what it was before exec, so a child of
    # this interpreter would report the interpreter's own size.
    started = time.monotonic()
    done = subprocess.run(
        ["/usr/bin/time", "--quiet", "-f", "%U %S %M", tool.path, *tool.command(policy), "--json"],
        env=tool.env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    seconds = time.monotonic() - started
    if done.returncode != 0:
        raise SystemExit(f"{tool.name}: the policy command exited {done.returncode}: {done.stderr}")
    user, system, peak = map(float, done.stderr.split()[-3:])
    with log.open("rb") as events:
        events.seek(earlier)
        steps = {event["step"]: event["duration_ms"] for event in map(json.loads, events) if "duration_ms" in event}
    return {"seconds": seconds, "cpu_seconds": user + system,
            "largest_process_mib": peak / 1024, "steps_ms": steps}


def counted() -> int:
    """Packets counted by the last rule of the policy chains: each one judged once."""
    text = run("nft", "list", "table", "inet", "geoblock")
    return sum(int(n) for n in re.findall(r"^\t\tcounter packets (\d+) bytes \d+ (?:accept|drop)", text, re.M))


def delivered() -> int:
    """Datagrams that reached the UDP layer of this namespace, whatever became of them."""
    text = Path("/proc/net/snmp").read_text() + Path("/proc/net/snmp6").read_text()
    names, values = [line.split()[1:] for line in text.splitlines() if line.startswith("Udp:")]
    v4 = dict(zip(names, map(int, values)))
    v6 = dict(line.split() for line in text.splitlines() if line.startswith("Udp6"))
    return sum(v4[name] + int(v6["Udp6" + name]) for name in ("InDatagrams", "NoPorts", "InErrors"))


# Answers every datagram for a while, then only holds the port, so the flows stay established.
ANSWER = """
import socket, sys, time
s = socket.socket(socket.AF_INET6 if ":" in sys.argv[1] else socket.AF_INET, socket.SOCK_DGRAM)
s.bind((sys.argv[1], int(sys.argv[2])))
print("ready", flush=True)
data, client = s.recvfrom(64)
end, answered = time.monotonic() + 3, set()
s.settimeout(0.5)
while time.monotonic() < end:
    if client not in answered:
        answered.add(client)
        s.sendto(b"x", client)
    data, client = s.recvfrom(64)
print(len(answered), flush=True)
time.sleep(3600)
"""


def busy(cpu_list: list[int]) -> dict[int, tuple[int, int]]:
    out = {}
    for line in Path("/proc/stat").read_text().splitlines():
        fields = line.split()
        if fields[0][3:].isdigit() and fields[0].startswith("cpu") and int(fields[0][3:]) in cpu_list:
            times = [int(value) for value in fields[1:9]]
            out[int(fields[0][3:])] = (sum(times) - times[3] - times[4], sum(times))
    return out


def steer(receivers: list[int]) -> None:
    mask = sum(1 << cpu for cpu in receivers)
    words = []
    while mask or not words:
        words.append(f"{mask & 0xFFFFFFFF:08x}")
        mask >>= 32
    Path(f"/sys/class/net/{HOST_IF}/queues/rx-0/rps_cpus").write_text(",".join(reversed(words)))


def flood(kind: str, ranges: Path, port: int, receivers: list[int], senders: list[int], seconds: float,
          established: bool = False) -> dict:
    steer(receivers)
    target = HOST6 if kind.endswith("6") else HOST4
    settle_time, count, holder = 1.0, counted, None
    if established:
        settle_time, count = 4.0, delivered
        holder = subprocess.Popen(["taskset", "-c", str(senders[-1]), sys.executable, "-c", ANSWER, target, str(port)],
                                  stdout=subprocess.PIPE, text=True)
        assert holder.stdout.readline() == "ready\n", "the answering socket did not start"
        senders = senders[:-1]
    processes = [
        subprocess.Popen(
            ["ip", "netns", "exec", "peer", "taskset", "-c", str(cpu), sys.executable, str(HERE / "flood.py"),
             "--kind", kind, "--ranges", str(ranges), "--interface", PEER_IF, "--src-mac", PEER_MAC,
             "--dst-mac", HOST_MAC, "--target", target, "--port", str(port),
             "--seconds", str(settle_time + seconds + 1), "--seed", str(cpu),
             "--frames", str(4096 // len(senders) if established else 32768)],
            stdout=subprocess.PIPE, stdin=subprocess.PIPE, text=True)
        for cpu in senders
    ]
    for process in processes:
        assert process.stdout.readline() == "ready\n", "a sender did not start"
    time.sleep(settle_time)
    before, load, start = count(), busy(receivers), time.monotonic()
    time.sleep(seconds)
    after, load_after, end = count(), busy(receivers), time.monotonic()
    offered = 0
    for process in processes:
        out, _ = process.communicate()
        offered += json.loads(out)["sent"]
    if holder:
        assert int(holder.stdout.readline()) >= 4000, "too few flows were answered"
        holder.kill()
        holder.wait()
    use = [(load_after[c][0] - load[c][0]) / max(1, load_after[c][1] - load[c][1]) for c in receivers]
    return {"packets_per_second": (after - before) / (end - start),
            "offered_per_second": offered / (settle_time + seconds + 1), "receiver_load": min(use)}


def packet_case(tool: Tool, case: str, args, files: dict[str, Path]) -> dict:
    tool.allow("two")
    daemon = subprocess.Popen(["taskset", "-c", str(args.senders[-1]), tool.path, "logd"], env=tool.env,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(0.5)
        kind = FLOODS[case]
        established = case.startswith("established")
        side = "allowed" if established else case.split("-")[0]
        result = flood(kind, files[side + kind[-1]], 9, args.receivers, args.senders[:-1], args.seconds, established)
    finally:
        daemon.terminate()
        daemon.wait()
    if result["receiver_load"] < 0.97:
        result["limited_by"] = "senders"
    return result


def settle(limit: float) -> None:
    """Waits until the 1-minute load average is at most `limit`."""
    while (load := os.getloadavg()[0]) > limit:
        say(f"load {load:.2f}, waiting for {limit}")
        time.sleep(10)


def range_files(bundle: Path, state: Path) -> tuple[list[str], dict[str, Path]]:
    import ipaddress
    countries = json.loads((bundle / "country-ranges.json").read_text())["countries"]
    files = {}
    for family in ("4", "6"):
        for side in ("blocked", "allowed"):
            path = state / f"{side}{family}.txt"
            with path.open("w") as out:
                for code, families in countries.items():
                    if (code in ALLOWED) == (side == "allowed"):
                        for text in families[family]:
                            network = ipaddress.ip_network(text)
                            out.write(f"{network[0]}-{network[-1]}\n")
            files[side + family] = path
    return sorted(countries), files


def main() -> None:
    if os.readlink("/proc/self/ns/net") == os.readlink("/proc/1/ns/net"):
        raise SystemExit("refusing to run in the host network namespace; use tests/bench/run.sh")
    parser = argparse.ArgumentParser()
    parser.add_argument("--dataset", type=Path, required=True)
    parser.add_argument("--binary", action="append", required=True, metavar="NAME=PATH")
    parser.add_argument("--measure", default="apply-two,apply-half," + ",".join(FLOODS))
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--seconds", type=float, default=4)
    parser.add_argument("--receiver", dest="receivers", type=cpus, default=[1])
    parser.add_argument("--senders", type=cpus, default=[2, 3, 4, 5],
                        help="the last one runs the log daemon")
    parser.add_argument("--max-load", type=float, default=4)
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()

    countries, files = range_files(args.dataset, args.state)
    tools = []
    for given in args.binary:
        name, _, path = given.partition("=")
        state = args.state / name
        state.mkdir()
        tools.append(Tool(name, path, args.dataset, state, countries))
    results: dict[str, dict[str, list[dict]]] = {}
    for case in args.measure.split(","):
        settle(args.max_load)
        for number in range(args.rounds):
            for tool in tools if number % 2 == 0 else reversed(tools):
                load = os.getloadavg()[0]
                if case.startswith("apply-"):
                    found = apply_case(tool, case.removeprefix("apply-"))
                else:
                    found = packet_case(tool, case, args, files)
                found["load_before"] = load
                results.setdefault(case, {}).setdefault(tool.name, []).append(found)
                say(f"{case} {tool.name} {json.dumps(found)}")
    summary = {
        case: {
            name: {key: statistics.median(entry[key] for entry in rounds)
                   for key in rounds[0] if isinstance(rounds[0][key], float)}
            for name, rounds in per_tool.items()
        }
        for case, per_tool in results.items()
    }
    document = json.dumps({"median": summary, "rounds": results}, indent=1)
    print(document)
    if args.out:
        args.out.write_text(document + "\n")


if __name__ == "__main__":
    main()
