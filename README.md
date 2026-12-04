# nft-geoblock

Country-based inbound filter for one Linux host, built on native nftables.

A dataset maps source address ranges to countries, a policy allows or blocks each country, and
the tool compiles both into a single nftables table and keeps the kernel equal to it. It is a
command-line tool written in Rust; every command has `--json`, and there is no interactive
mode. The repository is written to be operated and maintained by agents:
[AGENTS.md](AGENTS.md) is the primary document.

## What it does

- Filters **inbound** traffic by the country of the source address. It owns exactly one kernel
  object, `table inet geoblock` (one base chain on the `input` hook at priority `filter - 5`),
  and never writes any other table, the forward path or sshd's configuration.
- **South Korea (`KR`) is the protected country.** It is always accepted, it can never be
  blocked, and a dataset in which it has no ranges is refused. This is built in, not a setting.
- Always accepted, whatever the policy: established and related connections, the loopback
  interface, private networks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`,
  `169.254.0.0/16`, `fc00::/7`, `fe80::/10`) and Cloudflare's published ranges.
- **A new installation blocks every country except `KR`,** and the first policy command already
  enforces the table. Make that command the one that allows your own country (see "First run").
- Every change is one `nft -f` transaction, so the kernel never holds an intermediate state. A
  timer re-verifies the table every minute and repairs drift.
- Accepted and dropped packets are logged (rate-limited per country) and written as JSON Lines.

## Requirements

- Linux with nftables (`nft`), systemd and root.
- OpenSSH `sshd` (the SSH ports are read from `sshd -T`).
- syslog-ng (configuration version 4.2 or later) and logrotate, for the packet logs.
- Rust 1.100.1 to build (`rust-toolchain.toml`).
- Memory: applying the full DB-IP dataset takes about 1 GB at its peak (the tool and `nft`
  together, kernel memory included); the units allow 2 GB (`MemoryMax=`).

## Build

```
cargo +1.100.1 build --release --locked -p nft-geoblock
target/release/nft-geoblock version --json
scripts/check.sh            # format, clippy, tests, repository scans
```

## Install

There is no installer for a new host; the files are few. As root:

| File | Destination |
|---|---|
| `target/release/nft-geoblock` | `/usr/local/nft-geoblock/current/bin/nft-geoblock` (the path the units start), linked from `/usr/local/bin/nft-geoblock` |
| `config/systemd/*` | `/etc/systemd/system/` |
| `config/syslog-ng-nft-geoblock.conf` | `/etc/syslog-ng/conf.d/10-nft-geoblock.conf`, with `@SYSLOG_NG_SOURCE@` replaced by the name of the syslog-ng source that carries kernel messages |
| `config/logrotate-nft-geoblock` | `/etc/logrotate.d/nft-geoblock`, with `@SYSLOG_NG_REOPEN@` replaced by the command that makes syslog-ng reopen its files (for example `/usr/bin/systemctl kill -s HUP syslog-ng.service`) |

Then `systemctl daemon-reload` and reload syslog-ng. Do not enable the units yet.

## First run

Nothing is filtered until the table exists, and the table is created by the first command that
applies: any policy command (`allow`, `block`, `remove`, `allow-all`, `block-all`),
`reconcile`, `update` without `--no-apply`, or the boot unit. From that moment every country
the policy does not allow is dropped. So the first policy command must allow the country you
connect from, unless that is `KR`. Keep a second session open: established connections stay
accepted, new ones are filtered.

```
nft-geoblock admin migrate-db          # creates /var/lib/nft-geoblock/rules.db
nft-geoblock update --no-apply         # downloads and publishes the dataset, no kernel change
nft-geoblock list                      # every country: KR allowed, the rest blocked
nft-geoblock explain 203.0.113.5       # the verdict a source address gets from the stored policy
nft-geoblock allow US                  # FIRST policy command: stores the rule and applies the
                                       # whole table (KR and US accepted, the rest dropped)
nft-geoblock allow JP                  # later changes rewrite only what changed, at once
nft-geoblock status                    # exit 0 and healthy when kernel and policy agree
systemctl enable --now nft-geoblock.service nft-geoblock-reconcile.timer nft-geoblock-update.timer
```

To start with several countries in one step, use `nft-geoblock block-all --except US --except JP`
as the first policy command.

## Units

| Unit | When | What |
|---|---|---|
| `nft-geoblock.service` | boot, before the network is up | `admin boot-restore`: restores the policy, or the rescue table |
| `nft-geoblock-reconcile.timer` | every minute | `reconcile`: expires temporary rules, verifies the table, applies what is needed |
| `nft-geoblock-update.timer` | monthly, the 2nd at 03:00 (up to 1 h random delay, persistent) | `update`: fetches the new dataset, publishes it, reconciles |

## Dataset

`nft-geoblock update` downloads the free DB-IP Country Lite database of the current month
(`https://download.db-ip.com/free/dbip-country-lite-YYYY-MM.mmdb.gz`), validates it, converts it
and publishes it under `/var/lib/nft-geoblock/datasets/`. DB-IP's own licence terms apply to
that data. `--url URL` fetches from another `https://` location; `--no-apply` publishes without
touching the kernel.

## Configuration

Everything has a default; the units set `GEOBLOCK_VAR_DIR` and `GEOBLOCK_LOG_DIR` explicitly.

| Variable | Default | Meaning |
|---|---|---|
| `GEOBLOCK_VAR_DIR` | `/var/lib/nft-geoblock` | state: `rules.db`, `datasets/`, `dataset-current`, `locks/` |
| `GEOBLOCK_LOG_DIR` | `/var/log/nft-geoblock` with the default state directory, else `<state dir>/logs` | every log file |
| `GEOBLOCK_ACCEPT_LOG_RATE` | `1/min` | rate limit of the accept log rules (`N/sec`, `N/min`, `N/hour`, `N/day`) |
| `GEOBLOCK_RECONCILE_DEEP_INTERVAL` | `86400` | seconds between full element comparisons |
| `GEOBLOCK_RECONCILE_LOCK_TIMEOUT`, `GEOBLOCK_UPDATE_LOCK_TIMEOUT` | `30`, `300` | seconds to wait for the writer lock |
| `GEOBLOCK_KR_MIN_IPV4_THRESHOLD`, `GEOBLOCK_KR_MAX_IPV4_ADDRESSES` | `1000`, `268435456` | a new dataset is refused when `KR` has fewer IPv4 ranges or covers more IPv4 addresses than this |
| `GEOBLOCK_NFT`, `GEOBLOCK_SSHD`, `GEOBLOCK_SYSTEMCTL` | `/usr/sbin/nft`, `/usr/sbin/sshd`, `/usr/bin/systemctl` | program paths |

Individual paths (`GEOBLOCK_DB_PATH`, `GEOBLOCK_DATASETS_DIR`, `GEOBLOCK_LOCK_DIR`,
`GEOBLOCK_OPS_LOG_FILE`, `GEOBLOCK_UPDATE_LOG_FILE`, ...) can be set too; the full list is in
`crates/geoblock-state/src/settings.rs` and `crates/geoblock-kernel/src/programs.rs`.

## Command line

```
nft-geoblock status | doctor [--deep]              # health; exit 3 when unhealthy
nft-geoblock list [--filter TEXT] [--action allow|block]
nft-geoblock allow CC [--duration 30m|24h|7d|1w]   # permanent, or temporary with --duration
nft-geoblock block CC [--duration ...]
nft-geoblock remove CC                             # back to the default
nft-geoblock allow-all | block-all [--except CC]...
nft-geoblock explain IP                            # country, matched rule, verdict, log prefix
nft-geoblock counters [--nonzero]
nft-geoblock reconcile [--deep] [--force-full]
nft-geoblock update [--no-apply] [--url URL]
nft-geoblock logs [--stream drop|access|ops|update|all] [--lines N] [--follow]
```

Exit codes: 0 ok, 1 failed, 2 usage, 3 unhealthy, 4 busy (another writer holds the lock),
5 saved but not applied (run `nft-geoblock reconcile` after fixing the cause), 6 precondition.
The complete reference of commands, flags, JSON output and error codes is
[docs/cli-schema.md](docs/cli-schema.md), generated by `nft-geoblock schema --markdown`;
`nft-geoblock schema --json` is the same content as data.

## Logs

All logs are JSON Lines in `/var/log/nft-geoblock/`:

- `access.jsonl`, `drop.jsonl`: one record per logged packet, written by syslog-ng from the
  kernel log (prefixes `GEOBLOCK-ACCEPT-<TOKEN>: ` and `GEOBLOCK-DROP-<TOKEN>: `) and rotated
  daily by logrotate.
- `ops.jsonl`, `update.jsonl`: the tool's own operation and update events, rotated by the tool.

```json
{"ts":"2026-12-03T00:42:04+09:00","verdict":"ACCEPT","cc":"KR","src":"192.0.2.57","sport":59248,"dst":"198.51.100.1","dport":22,"proto":"TCP","flags":["SYN"],"iface":"eth0","len":60,"ttl":50}
```

`nft-geoblock logs` reads them: a human line per record by default, the stored objects with
`--json`, `--follow` to keep reading, `--country`, `--verdict` and `--src` to select packet
records. The record schema is in [AGENTS.md](AGENTS.md), "Log records".

## SSH ports and the rescue table

The tool never configures a management port. It asks sshd: the effective ports are the `port`
and `listenaddress` lines of `sshd -T`.

In normal operation SSH needs no special rule: a source is accepted or dropped by its country
on every port, and `KR` is always accepted. The ports matter at boot. When
`nft-geoblock.service` cannot apply the stored policy and no table of its own exists, it
installs a rescue table instead: established connections, loopback, the private and Cloudflare
networks and the sshd ports (from any source) are accepted, everything else is dropped,
including `KR` traffic to other ports. `nft-geoblock doctor` reports this state, and
`nft-geoblock reconcile` replaces the rescue table with the policy once the cause is fixed.
When the sshd ports cannot be determined, boot installs nothing and fails, leaving the host
unfiltered rather than unreachable.

## Development

- [AGENTS.md](AGENTS.md): ownership, invariants and where they are enforced, operation, code map.
- [CONTRIBUTING.md](CONTRIBUTING.md): git and release rules.
- [PLAN.md](PLAN.md): design record.
- `scripts/check.sh --netns` adds the namespace suites (root; they never touch the host's
  network namespace). Like the unit, property, golden and compatibility-vector tests of
  `scripts/check.sh`, they need nothing outside this repository.

## Licence

MIT, see [LICENSE](LICENSE). The DB-IP dataset the tool downloads is not part of this
repository and comes under DB-IP's own terms.
