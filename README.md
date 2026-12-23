# nft-geoblock

Country-based inbound filter for one Linux host, built on native nftables.

A dataset maps source address ranges to countries, a policy allows or blocks each country, and
the tool compiles both into a single nftables table and keeps the kernel equal to it.

- A command-line tool written in Rust. Every command has `--json`; there is no interactive
  mode.
- The repository is written to be operated and maintained by agents:
  [AGENTS.md](AGENTS.md) is the primary document.

## Quick start

On a Linux host with nftables, systemd and sshd (x86_64 or aarch64), as root:

```
curl -fsSL https://github.com/13byte/nft-geoblock/releases/latest/download/install.sh | sh
nft-geoblock admin migrate-db          # creates the policy database
nft-geoblock update --no-apply         # downloads the dataset; the kernel is still untouched
nft-geoblock allow US                  # FIRST policy command: applies the table. From now on
                                       # only KR (protected by default) and US get in
systemctl enable --now nft-geoblock.service nft-geoblock-logd.service \
    nft-geoblock-reconcile.timer nft-geoblock-update.timer
```

> **Put the country you connect from in place of `US`**, or protect it
> (`protected_countries`). From the first policy command on, every country the policy does
> not allow is dropped.

- The first line downloads the release for the machine, checks its SHA-256 and runs
  `nft-geoblock admin install`: the binary, the systemd units and a configuration template
  are put in place. No unit is enabled and nothing is filtered.
- A command that would shut out the SSH session it is run from is refused.
- [Install](#install) and [First run](#first-run) say what each step does.

## What it does

- **Filters inbound traffic** by the country of the source address.
- **Owns one kernel object:** `table inet geoblock`. It never writes any other table, a rule of
  the forward path or sshd's configuration. The table has two base chains:
  - `early` (hook `prerouting`, priority `raw`) drops new TCP connections from a blocked source
    before connection tracking, NAT and routing. It only drops.
  - `input` (hook `input`, priority `filter - 5`) decides every packet that then reaches the
    host itself.
- **A TCP port published with DNAT on an address of the host is filtered too,** for example the
  port of a Docker container, over IPv4 and IPv6. Not filtered: UDP and other protocols to such
  a port, DNAT of an address that is routed to the host but not assigned to it, and traffic
  that is routed through the host without DNAT. A container or VM of this host that has a
  public address and connects to a published TCP port of the host is judged by the country of
  that address too, so allow the host's own country if such connections exist; containers with
  private addresses are not affected.
- **Protected countries** are always accepted and can never be blocked. The default is South
  Korea (`KR`); set `protected_countries` to the country, or countries, you manage the host
  from (see [Configuration](#configuration)). There is always at least one, and a dataset in
  which one of them has no ranges is refused.
- **Always accepted, whatever the policy:** established and related connections (a TCP
  connection that a blocked source opens itself always counts as new; for connections that were
  open before the first apply see [First run](#first-run)), the loopback interface
  and private networks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`,
  `169.254.0.0/16`, `fc00::/7`, `fe80::/10`). Nothing else: Cloudflare's published ranges,
  which 4.1.0 and older also accepted, follow the policy of their country like any address.
- **A new installation blocks every country except the protected ones,** and the first policy
  command already enforces the table. Protect the country you connect from, or make that
  first command the one that allows it (see [First run](#first-run)).
- **No lock-out by accident:** a change that would drop new connections from the source of a
  live SSH session is refused before anything is stored or applied (see
  [The SSH pre-check](#the-ssh-pre-check)).
- **No intermediate state:** every change is one `nft -f` transaction. A timer re-verifies
  the table every minute and repairs drift.
- **The kernel holds only the exceptions:** when most countries are blocked, the allowed
  ranges; when most are allowed, the blocked ones. Everything else, addresses no country
  lists included, falls through to the default verdict.
- **Its own packet logs:** accepted connections and dropped packets go through nflog to the
  tool's log daemon, which adds the country of the source and writes JSON Lines. Nothing goes
  through the kernel log or syslog. An accepted connection that DNAT forwards to a container
  leaves no record; a dropped one does.

## Requirements

- Linux with nftables (`nft`), systemd and root.
- OpenSSH `sshd` (the SSH ports are read from `sshd -T`).
- A kernel with nflog (`nfnetlink_log`, in every distribution kernel), for the packet logs.
  No syslog daemon and no logrotate are needed.
- A kernel with the nftables `fib` expression (`nft_fib_inet`, in every distribution kernel),
  for the chain `early`.
- An x86_64 or aarch64 machine for the released binaries, which are static: they use no
  library of the distribution. Any other machine builds from source with Rust 1.100.1
  (`rust-toolchain.toml`).
- Memory, applying the full DB-IP dataset (the tool and `nft` together, kernel memory
  included):
  - a few countries allowed: about 30 MB at its peak and 0.3 s; about 160 MB and under 1 s when
    the ranges have to be read (the first apply after an upgrade from 4.x, a damaged index);
  - the worst policy, half of the countries on each side: 150 to 170 MB and 2 to 3 s;
  - `update`: about 150 MB. The units allow 2 GB (`MemoryMax=`); the log daemon uses about
    35 MB and is allowed 512 MB.

## Build

```
cargo +1.100.1 build --release --locked -p nft-geoblock
target/release/nft-geoblock version --json
scripts/check.sh            # format, clippy, tests, repository scans
```

## Install

Reference: [docs/install.md](docs/install.md).

### From a release

A release carries a static binary for x86_64 and for aarch64 Linux, `install.sh` and
`SHA256SUMS`. No Rust toolchain is needed. As root:

```
curl -fsSL https://github.com/13byte/nft-geoblock/releases/latest/download/install.sh | sh
```

`install.sh` downloads the archive of the machine, refuses it unless its SHA-256 is the
listed one, and runs its `nft-geoblock admin install`. Choosing another release or temporary
directory, passing arguments, and the same steps by hand:
[docs/install.md](docs/install.md#from-a-release).

### From source

```
cargo +1.100.1 build --release --locked -p nft-geoblock
target/release/nft-geoblock admin install
```

### What `admin install` does

`nft-geoblock admin install` installs the binary it is run from. The units and the
configuration template are inside the binary, so that one file is all it needs. As root:

| Path | What |
|---|---|
| `/usr/local/nft-geoblock/releases/<sha256>/bin/nft-geoblock` | the binary |
| `/usr/local/nft-geoblock/current` | link to that release |
| `/usr/local/bin/nft-geoblock` | link to the binary |
| `/etc/systemd/system/nft-geoblock*.service`, `nft-geoblock*.timer` | the six units |
| `/etc/nft-geoblock/config.toml` | the template, **only when no file is there** |

- Then it runs `systemctl daemon-reload`.
- It enables and starts no unit and does not touch the kernel, the database or the dataset:
  nothing is filtered until [First run](#first-run).
- Running it again changes nothing.
- `--dry-run` reports what would be done and needs no root.

Each path in detail, `--json`, `--root DIR`:
[docs/install.md](docs/install.md#what-admin-install-does).

### Upgrading

The same command from the new binary, or `install.sh` again. Then restart the log daemon:
`systemctl restart nft-geoblock-logd.service`. Going back to a release, and installing over
a binary copied by hand: [docs/install.md](docs/install.md#upgrading).

### Upgrading from 3.0

Version 3.0 logged through syslog-ng and logrotate; `nft-geoblock admin remove-legacy-logging`
retires what it installed. The steps:
[docs/install.md](docs/install.md#upgrading-from-30).

### Removing

There is no uninstall command. The steps by hand:
[docs/install.md](docs/install.md#removing).

## First run

Nothing is filtered until the table exists. The table is created by the first command that
applies:

- any policy command (`allow`, `block`, `remove`, `allow-all`, `block-all`),
- `reconcile`,
- `update` without `--no-apply`,
- the boot unit.

From that moment every country the policy does not allow is dropped. So:

- The country you connect from must be a protected country (`protected_countries` in
  `/etc/nft-geoblock/config.toml`; the default is `KR`), or the first policy command must
  allow it.
- Keep a second session open: established connections stay accepted, new ones are filtered.
- On a host where nothing used connection tracking before (no stateful firewall, no NAT, no
  Docker), the kernel does not know the connections that are open at the first apply. Each is
  judged by its next packet: when that comes from a country the policy blocks, it is dropped,
  and the connection hangs until the host itself sends something on it. This concerns
  connections the host opened to such a country too. Connections with accepted sources go on.

```
nft-geoblock config                    # the effective settings; protected_countries is ["KR"]
                                       # unless /etc/nft-geoblock/config.toml says otherwise
nft-geoblock admin migrate-db          # creates /var/lib/nft-geoblock/rules.db
nft-geoblock update --no-apply         # downloads and publishes the dataset, no kernel change
nft-geoblock list                      # every country: KR allowed, the rest blocked
nft-geoblock explain 203.0.113.5       # the verdict a source address gets from the stored policy
nft-geoblock allow US                  # FIRST policy command: stores the rule and applies the
                                       # whole table (KR and US accepted, the rest dropped)
nft-geoblock allow JP                  # every later change replaces the table in one transaction
nft-geoblock status                    # exit 0 and healthy when kernel and policy agree
systemctl enable --now nft-geoblock.service nft-geoblock-logd.service \
    nft-geoblock-reconcile.timer nft-geoblock-update.timer
```

- Enable the units last, as above: they apply the stored policy without the SSH pre-check.
- To start with several countries in one step, use
  `nft-geoblock block-all --except US --except JP` as the first policy command.

If the first command would shut out the session you run it from, it is refused and tells you
what to do (here: logged in over SSH from a US address, and `allow JP` as the first command):

```
# nft-geoblock allow JP
error[ssh_lockout]: refused: new SSH connections from 203.0.113.5 (US) would be dropped, and a live SSH session of this host comes from there; nothing was changed. Allow the source first (nft-geoblock allow US), or repeat with --allow-lockout to apply anyway (the established session stays open, new connections from there are dropped)
```

## Units

- `nft-geoblock.service`: at boot, restores the policy.
- `nft-geoblock-reconcile.timer`: every minute, verifies and repairs the table.
- `nft-geoblock-update.timer`: monthly, fetches the new dataset.
- `nft-geoblock-logd.service`: always running, writes the packet logs.

When each runs and what it does: [docs/units.md](docs/units.md#units).

## Dataset

`nft-geoblock update` downloads the free DB-IP Country Lite database of the current month and
publishes it under `/var/lib/nft-geoblock/datasets/`. DB-IP's own licence terms apply to that
data. The address and the options: [docs/units.md](docs/units.md#dataset).

## Configuration

Everything has a default. A setting is resolved in this order, the later one winning:

1. the built-in default,
2. the configuration file `/etc/nft-geoblock/config.toml`,
3. the `GEOBLOCK_*` environment variable of the setting.

```toml
protected_countries = ["US", "DE"]     # always accepted, never blockable; at least one

[logging]
drop_log_rate = "30/min"
```

- `nft-geoblock config` prints every effective value with its source; it needs no root.
- The file is strict: an unknown key or an invalid value is an error, and no command that
  reads the file runs until it is fixed; a boot then installs the
  [rescue table](#ssh-ports-and-the-rescue-table).
- Every key, its `GEOBLOCK_*` variable, its default and its meaning:
  [docs/configuration.md](docs/configuration.md).

## Command line

```
nft-geoblock status | doctor [--deep]              # health; exit 3 when unhealthy
nft-geoblock list [--filter TEXT] [--action allow|block]
nft-geoblock allow CC [--duration 30m|24h|7d|1w]   # permanent, or temporary with --duration
nft-geoblock block CC [--duration ...]
nft-geoblock remove CC                             # back to the default
nft-geoblock allow-all | block-all [--except CC]...
nft-geoblock explain IP                            # country, matched rule, verdict, log record
nft-geoblock counters [--nonzero]
nft-geoblock reconcile [--deep] [--force-full]
nft-geoblock update [--no-apply] [--url URL]
nft-geoblock config                                # every setting, its value and its source
nft-geoblock logs [--stream drop|access|ops|update|all] [--lines N] [--follow]
nft-geoblock admin install [--dry-run] [--root DIR]   # install or upgrade the binary and the units
```

`allow`, `block`, `remove`, `allow-all`, `block-all`, `reconcile` and `update` take
`--allow-lockout`, which skips the SSH pre-check.

Exit codes:

- `0` ok
- `1` failed
- `2` usage
- `3` unhealthy
- `4` busy (another writer holds the lock)
- `5` saved but not applied (run `nft-geoblock reconcile` after fixing the cause)
- `6` precondition

The complete reference of commands, flags, JSON output and error codes is
[docs/cli-schema.md](docs/cli-schema.md), generated by `nft-geoblock schema --markdown`;
`nft-geoblock schema --json` is the same content as data.

## Logs

All logs are JSON Lines in `/var/log/nft-geoblock/`:

- `access.jsonl`, `drop.jsonl`: one record per logged packet, with the country of its source.
- `ops.jsonl`, `update.jsonl`: the tool's own operation and update events.

`nft-geoblock logs` reads them (`--follow`, `--json`, `--country`, `--verdict`, `--src`).

By default at most 50 dropped packets per second and address family are recorded
(`logging.drop_log_rate`), so a flood does not push the earlier records out within minutes;
accepted connections are not rate-limited (`logging.accept_log_rate`). Disk use stays bounded
by rotation. The numbers, the record format and lost records: [docs/logs.md](docs/logs.md).

## The SSH pre-check

A change that would drop new connections from the source of a live SSH session fails with
`ssh_lockout` (exit 6) and changes nothing; only an `update` that has already published its
dataset keeps it and fails with `saved_not_applied` (exit 5). `--allow-lockout` skips the
check. What counts as a session and when it is checked:
[docs/ssh.md](docs/ssh.md#the-ssh-pre-check).

## SSH ports and the rescue table

The tool never configures a management port; it reads the ports from `sshd -T`. When boot
cannot apply the stored policy, or cannot read the configuration file, it installs a rescue
table that accepts only the sshd ports, established connections, loopback and the private
networks. After an invalid configuration file that table stays until the file is fixed:
[docs/ssh.md](docs/ssh.md#ssh-ports-and-the-rescue-table).

## Documentation

- [docs/install.md](docs/install.md): installing, upgrading, going back, upgrading from 3.0,
  removing.
- [docs/configuration.md](docs/configuration.md): every setting.
- [docs/units.md](docs/units.md): the units and the dataset.
- [docs/logs.md](docs/logs.md): the log files, log volume, lost records.
- [docs/ssh.md](docs/ssh.md): the SSH pre-check and the rescue table.
- [docs/cli-schema.md](docs/cli-schema.md): commands, flags, JSON output, error and exit
  codes.
- [AGENTS.md](AGENTS.md): ownership, invariants and where they are enforced, operation, code
  map.

## Development

- [CONTRIBUTING.md](CONTRIBUTING.md): git and release rules.
- `scripts/check.sh --netns` adds the namespace suites (root; they never touch the host's
  network namespace). Like the unit, property, golden and compatibility-vector tests of
  `scripts/check.sh`, they need nothing outside this repository.
- A tag `vX.Y.Z` builds and publishes a release (`.github/workflows/release.yml`); see
  [CONTRIBUTING.md](CONTRIBUTING.md#releases), "Releases".

## Licence

MIT, see [LICENSE](LICENSE). The DB-IP dataset the tool downloads is not part of this
repository and comes under DB-IP's own terms.
