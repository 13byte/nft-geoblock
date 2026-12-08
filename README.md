# nft-geoblock

Country-based inbound filter for one Linux host, built on native nftables.

A dataset maps source address ranges to countries, a policy allows or blocks each country, and
the tool compiles both into a single nftables table and keeps the kernel equal to it. It is a
command-line tool written in Rust; every command has `--json`, and there is no interactive
mode. The repository is written to be operated and maintained by agents:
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

The first line downloads the release for the machine, checks its SHA-256 and runs
`nft-geoblock admin install`: the binary, the systemd units and a configuration template are
put in place, no unit is enabled and nothing is filtered. **Put the country you connect from
in place of `US`**, or protect it (`protected_countries`): from the first policy command on,
every country the policy does not allow is dropped. A command that would shut out the SSH
session it is run from is refused. "Install" and "First run" say what each step does.

## What it does

- Filters **inbound** traffic by the country of the source address. It owns exactly one kernel
  object, `table inet geoblock` (one base chain on the `input` hook at priority `filter - 5`),
  and never writes any other table, the forward path or sshd's configuration.
- **Protected countries** are always accepted and can never be blocked, and a dataset in which
  one of them has no ranges is refused. The default is South Korea (`KR`); set
  `protected_countries` in the configuration file to protect the country, or countries, you
  manage the host from (see "Configuration"). There is always at least one.
- Always accepted, whatever the policy: established and related connections, the loopback
  interface, private networks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`,
  `169.254.0.0/16`, `fc00::/7`, `fe80::/10`) and Cloudflare's published ranges.
- **A new installation blocks every country except the protected ones,** and the first policy
  command already enforces the table. Protect the country you connect from, or make that first
  command the one that allows it (see "First run"). A change that would drop new connections
  from the source of a live SSH session is refused before anything is stored or applied (see
  "The SSH pre-check").
- Every change is one `nft -f` transaction, so the kernel never holds an intermediate state. A
  timer re-verifies the table every minute and repairs drift.
- The kernel holds only the exceptions: when most countries are blocked, the allowed ranges;
  when most are allowed, the blocked ones. Everything else, addresses no country lists
  included, falls through to the default verdict.
- Accepted connections and dropped packets are logged through nflog to the tool's own log
  daemon, which adds the country of the source and writes JSON Lines. Nothing goes through
  the kernel log or syslog.

## Requirements

- Linux with nftables (`nft`), systemd and root.
- OpenSSH `sshd` (the SSH ports are read from `sshd -T`).
- A kernel with nflog (`nfnetlink_log`, in every distribution kernel), for the packet logs.
  No syslog daemon and no logrotate are needed.
- An x86_64 or aarch64 machine for the released binaries, which are static: they use no
  library of the distribution. Any other machine builds from source with Rust 1.100.1
  (`rust-toolchain.toml`).
- Memory: applying the full DB-IP dataset with a few countries allowed takes about 160 MB at
  its peak (the tool and `nft` together, kernel memory included) and well under a second;
  the worst policy, half of the countries on each side, about 340 MB and 3 s. The units allow
  2 GB (`MemoryMax=`); the log daemon uses about 35 MB and is allowed 512 MB.

## Build

```
cargo +1.100.1 build --release --locked -p nft-geoblock
target/release/nft-geoblock version --json
scripts/check.sh            # format, clippy, tests, repository scans
```

## Install

### From a release

A release carries a static binary for x86_64 and for aarch64 Linux, `install.sh` and
`SHA256SUMS`. No Rust toolchain is needed. As root:

```
curl -fsSL https://github.com/13byte/nft-geoblock/releases/latest/download/install.sh | sh
```

`install.sh` chooses the archive of the machine, downloads it and `SHA256SUMS`, refuses an
archive whose SHA-256 is not the listed one, unpacks it into a temporary directory and runs
its `nft-geoblock admin install`. Its arguments go to that command
(`... | sh -s -- --dry-run`). A variable set for the shell that runs it chooses another
release than the latest, or another temporary directory than `/tmp` (the binary is run from
there, so it must not be mounted `noexec`):

```
curl -fsSL https://github.com/13byte/nft-geoblock/releases/latest/download/install.sh \
    | NFT_GEOBLOCK_VERSION=vX.Y.Z TMPDIR=/var/tmp sh
```

The same by hand:

```
base=https://github.com/13byte/nft-geoblock/releases/latest/download
curl -fsSLO "$base/nft-geoblock-x86_64-unknown-linux-musl.tar.gz"     # or aarch64-unknown-linux-musl
curl -fsSLO "$base/SHA256SUMS"
sha256sum -c --ignore-missing SHA256SUMS
tar -xzf nft-geoblock-x86_64-unknown-linux-musl.tar.gz
./nft-geoblock-*/nft-geoblock admin install
```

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
| `/usr/local/nft-geoblock/releases/<sha256>/bin/nft-geoblock` | the binary, in a directory named by its SHA-256 |
| `/usr/local/nft-geoblock/current` | link to that release; the units start `/usr/local/nft-geoblock/current/bin/nft-geoblock` |
| `/usr/local/bin/nft-geoblock` | link to the binary of the current release |
| `/etc/systemd/system/nft-geoblock*.service`, `nft-geoblock*.timer` | the six units of `config/systemd/` |
| `/etc/nft-geoblock/config.toml` | the template `config/config.toml`, root:root 0644, **only when no file is there**: every key is commented out and shows its default (see "Configuration"). An existing file is never touched |

Then it runs `systemctl daemon-reload`. It enables and starts no unit and does not touch the
kernel, the database or the dataset: nothing is filtered until "First run".

- Every file and link is put in place by a rename of a complete copy, so nothing ever reads
  half of one, and running the command again changes nothing (each path is reported
  `unchanged`).
- `--dry-run` reports what would be done and needs no root. `--json` prints the report as
  data: per path `create`, `replace`, `unchanged` or `keep`.
- `--root DIR` installs below `DIR`, for an image or a package: it needs no root, writes
  nothing outside `DIR` and does not ask systemd to reload.
- A path that holds something it cannot replace (a unit masked with `systemctl mask`, a
  directory) fails the command before anything is written.

**Upgrading** is the same command from the new binary, or `install.sh` again. The previous
release stays in `releases/` and the report names it (`replaced_release`). The timers and
the boot unit start the new binary by themselves; the log daemon runs the old one until
`systemctl restart nft-geoblock-logd.service` (the report lists it under `restart_needed`,
on every run until it runs the installed binary).

On a host where the binary was copied to `/usr/local/nft-geoblock/current/bin/` by hand, as
the README of 4.0.0 described, `current` is a directory and the command refuses it. Make
that installation a release once, then install:

```
cd /usr/local/nft-geoblock && mkdir -p releases && mv current releases/by-hand \
    && ln -s releases/by-hand current
```

To go back, run the `admin install` of the release to return to:
`/usr/local/nft-geoblock/releases/<sha256>/bin/nft-geoblock admin install` (4.0.0 and older
have no such command; point the link at such a release instead:
`ln -sfn releases/<sha256> /usr/local/nft-geoblock/current`).

### Removing

There is no uninstall command: removing the table opens the host to every country again, and
that is not something to do in passing. By hand, as root:

```
systemctl disable --now nft-geoblock-reconcile.timer nft-geoblock-update.timer \
    nft-geoblock-logd.service nft-geoblock.service
nft delete table inet geoblock     # the filter ends here: every source is accepted again
rm /etc/systemd/system/nft-geoblock*.service /etc/systemd/system/nft-geoblock*.timer
systemctl daemon-reload
rm -r /usr/local/bin/nft-geoblock /usr/local/nft-geoblock
rm -r /etc/nft-geoblock /var/lib/nft-geoblock /var/log/nft-geoblock   # configuration, state, logs
```

### Upgrading from 3.0

Version 3.0 wrote the packet logs through the kernel log, a syslog-ng snippet and a logrotate
file. They are no longer used. After installing the new binary and units (`admin install`,
as above):

```
systemctl daemon-reload
nft-geoblock reconcile                      # replaces the table; it logs through nflog from now on
systemctl enable --now nft-geoblock-logd.service
nft-geoblock admin remove-legacy-logging    # removes /etc/syslog-ng/conf.d/10-nft-geoblock.conf and
                                            # /etc/logrotate.d/nft-geoblock, reloads syslog-ng
nft-geoblock doctor
```

`admin remove-legacy-logging` removes those two files only, and only when they are the ones
this tool shipped (their first line says so); a file somebody replaced is left in place and
reported. It reloads a running syslog-ng only when it removed the snippet, and changes nothing
else of syslog-ng's or logrotate's configuration. Until it has run, `doctor` reports
`legacy_log_config`. Existing `access.jsonl` and `drop.jsonl` files stay as they are; the log
daemon appends to them and rotates them from now on. syslog-ng and logrotate themselves are
not removed: other software of the host may use them.

## First run

Nothing is filtered until the table exists, and the table is created by the first command that
applies: any policy command (`allow`, `block`, `remove`, `allow-all`, `block-all`),
`reconcile`, `update` without `--no-apply`, or the boot unit. From that moment every country
the policy does not allow is dropped. So the country you connect from must be a protected
country (`protected_countries` in `/etc/nft-geoblock/config.toml`; the default is `KR`), or the
first policy command must allow it. Keep a second session open: established connections stay
accepted, new ones are filtered.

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

Enable the units last, as above: they apply the stored policy without the SSH pre-check.

To start with several countries in one step, use `nft-geoblock block-all --except US --except JP`
as the first policy command.

If the first command would shut out the session you run it from, it is refused and tells you
what to do (here: logged in over SSH from a US address, and `allow JP` as the first command):

```
# nft-geoblock allow JP
error[ssh_lockout]: refused: new SSH connections from 203.0.113.5 (US) would be dropped, and a live SSH session of this host comes from there; nothing was changed. Allow the source first (nft-geoblock allow US), or repeat with --allow-lockout to apply anyway (the established session stays open, new connections from there are dropped)
```

## Units

| Unit | When | What |
|---|---|---|
| `nft-geoblock.service` | boot, before the network is up | `admin boot-restore`: restores the policy, or the rescue table |
| `nft-geoblock-reconcile.timer` | every minute | `reconcile`: expires temporary rules, verifies the table, applies what is needed |
| `nft-geoblock-update.timer` | monthly, the 2nd at 03:00 (up to 1 h random delay, persistent) | `update`: fetches the new dataset, publishes it, reconciles |
| `nft-geoblock-logd.service` | always running | `logd`: receives the packets the table logs, writes `access.jsonl` and `drop.jsonl`, rotates them |

The log daemon only reads the state directory and holds no lock; the table filters the same
whether it runs or not. While it is stopped, logged packets are not recorded (the kernel
discards them), and `doctor` reports the unit.

## Dataset

`nft-geoblock update` downloads the free DB-IP Country Lite database of the current month
(`https://download.db-ip.com/free/dbip-country-lite-YYYY-MM.mmdb.gz`), validates it, converts it
and publishes it under `/var/lib/nft-geoblock/datasets/`. DB-IP's own licence terms apply to
that data. `--url URL` fetches from another `https://` location; `--no-apply` publishes without
touching the kernel.

## Configuration

Everything has a default. A setting is resolved in this order, the later one winning:

1. the built-in default,
2. the configuration file `/etc/nft-geoblock/config.toml` (TOML; `config/config.toml` is a
   template with every key and its default),
3. the `GEOBLOCK_*` environment variable of the setting.

`nft-geoblock config` prints every effective value with its source (`default`, `file` or
`env`); it needs no root. A host without a configuration file behaves exactly as before the
file existed. The units set `GEOBLOCK_VAR_DIR` and `GEOBLOCK_LOG_DIR` explicitly, so those two
cannot be moved by the file alone (the units' sandbox writes nowhere else).

```toml
protected_countries = ["US", "DE"]     # always accepted, never blockable; at least one

[dataset.sanity.US]                    # limits of a new dataset, per protected country
min_ipv4_ranges = 20000
max_ipv4_addresses = 2000000000

[reconcile]
deep_interval = 86400
```

| Key | Variable | Default | Meaning |
|---|---|---|---|
| `protected_countries` | `GEOBLOCK_PROTECTED_COUNTRIES` (codes separated by commas) | `["KR"]` | the countries that are always accepted and cannot be blocked; each needs IPv4 and IPv6 ranges in the dataset |
| `dataset.sanity.<CC>.min_ipv4_ranges`, `dataset.sanity.<CC>.max_ipv4_addresses` | `GEOBLOCK_<CC>_MIN_IPV4_THRESHOLD`, `GEOBLOCK_<CC>_MAX_IPV4_ADDRESSES` | `1000` and `268435456` for `KR`; none for any other country | a new dataset is refused when the protected country `<CC>` has fewer IPv4 ranges or covers more IPv4 addresses than this (the numbers describe one country's address space, so only `KR` has them built in) |
| `logging.accept_log_rate` | `GEOBLOCK_ACCEPT_LOG_RATE` | `unlimited` | accepted connections: at most this many records per source address and source port (`N/sec`, `N/min`, `N/hour`, `N/day`) |
| `logging.drop_log_rate` | `GEOBLOCK_DROP_LOG_RATE` | `unlimited` | dropped packets: at most this many records per address family, with a burst of 10 |
| `logging.nflog_group` | `GEOBLOCK_NFLOG_GROUP` | `4237` | the nflog group the table logs to and the log daemon listens on; change it only when another program uses that group |
| `logging.max_file_bytes`, `logging.keep_files` | `GEOBLOCK_LOG_MAX_BYTES`, `GEOBLOCK_LOG_KEEP_FILES` | `67108864` (64 MiB), `8` | a packet log is rotated before it grows past this size; this many rotated files are kept of each |
| `reconcile.deep_interval` | `GEOBLOCK_RECONCILE_DEEP_INTERVAL` | `86400` | seconds between full element comparisons |
| `reconcile.lock_timeout`, `update.lock_timeout` | `GEOBLOCK_RECONCILE_LOCK_TIMEOUT`, `GEOBLOCK_UPDATE_LOCK_TIMEOUT` | `30`, `300` | seconds to wait for the writer lock (`inf` waits forever) |
| `paths.var_dir` | `GEOBLOCK_VAR_DIR` | `/var/lib/nft-geoblock` | state: `rules.db`, `datasets/`, `dataset-current`, `locks/` |
| `paths.log_dir` | `GEOBLOCK_LOG_DIR` | `/var/log/nft-geoblock` with the default state directory, else `<state dir>/logs` | every log file |
| `programs.nft`, `programs.sshd`, `programs.systemctl` | `GEOBLOCK_NFT`, `GEOBLOCK_SSHD`, `GEOBLOCK_SYSTEMCTL` | `/usr/sbin/nft`, `/usr/sbin/sshd`, `/usr/bin/systemctl` | program paths |

Individual paths (`paths.db_path`, `paths.datasets_dir`, `paths.lock_dir`, `paths.ops_log_file`,
`paths.update_log_file`, ...; `GEOBLOCK_DB_PATH`, ...) can be set too: `nft-geoblock config`
lists every key with its variable.

The file is strict: an unknown table or key, a value of the wrong type, a country code that is
not two upper-case letters, an empty or repeating `protected_countries`, a sanity table of a
country that is not protected, and a relative path are errors (`invalid_config`, exit 1) that
name the file and the key, and no command runs until the file is fixed. It must be a regular
file owned by root (or the user running the command) and not writable by group or others.
`GEOBLOCK_CONFIG` names another file, which must then exist. With a state directory that is
not the default one (`GEOBLOCK_VAR_DIR` set to something else) the file is
`<state dir>/config.toml`, so a second instance or a test never reads the host's `/etc`.

A changed `logging.accept_log_rate`, `logging.drop_log_rate` or `logging.nflog_group` reaches
the kernel with the next `reconcile`, which replaces the table. The log daemon reads its
settings when it starts: after changing `logging.nflog_group`, `logging.max_file_bytes` or
`logging.keep_files`, run `systemctl restart nft-geoblock-logd.service`.

Changing `protected_countries` changes the policy: the next `reconcile` (the timer runs it
every minute) replaces the whole table. A country that is no longer protected follows its own
rule again, and is blocked when it has none; run `nft-geoblock list` after the change. The
error codes of the sanity limits keep the names they got when `KR` was the only protected
country (`dataset_kr_sanity`, `dataset_kr_ceiling`); their messages name the country.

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

Exit codes: 0 ok, 1 failed, 2 usage, 3 unhealthy, 4 busy (another writer holds the lock),
5 saved but not applied (run `nft-geoblock reconcile` after fixing the cause), 6 precondition.
The complete reference of commands, flags, JSON output and error codes is
[docs/cli-schema.md](docs/cli-schema.md), generated by `nft-geoblock schema --markdown`;
`nft-geoblock schema --json` is the same content as data.

## Logs

All logs are JSON Lines in `/var/log/nft-geoblock/`:

- `access.jsonl`, `drop.jsonl`: one record per logged packet. The table sends accepted new
  connections and dropped packets to an nflog group; `nft-geoblock-logd.service` receives
  them, looks up the country of the source address in an index of the active dataset (`cc`: a
  country code, `STATIC` for the private and Cloudflare networks, `UNKNOWN` for an address no
  country lists) and appends the record. It rotates each file by size: `<file>.1`, then
  `<file>.2.gz` and older, compressed.
- `ops.jsonl`, `update.jsonl`: the tool's own operation and update events, rotated by the tool.

```json
{"ts":"2026-12-03T00:42:04+09:00","verdict":"ACCEPT","cc":"KR","src":"192.0.2.57","sport":59248,"dst":"198.51.100.1","dport":22,"proto":"TCP","flags":["SYN"],"iface":"eth0","len":60,"ttl":50}
```

`nft-geoblock logs` reads them: a human line per record by default, the stored objects with
`--json`, `--follow` to keep reading, `--country`, `--verdict` and `--src` to select packet
records. The record schema is in [AGENTS.md](AGENTS.md), "Log records".

**Log volume.** By default nothing is rate-limited: every accepted new connection and every
dropped packet becomes a record of about 170 bytes. A scan or a flood against the host is
therefore written as fast as it arrives: about 17 MB per second at 100,000 packets per second,
and most of one processor core for the daemon at several hundred thousand. Disk use stays
bounded, because each of the two files is rotated at `max_file_bytes` and only `keep_files`
rotated files are kept (with the defaults at most 64 MiB plus eight older files of each,
compressed from the second on); a flood costs disk writes and processor time and pushes older
records out. To bound the volume itself, set `logging.drop_log_rate` (for example `"30/min"`)
and, on a host with many accepted connections, `logging.accept_log_rate`. `doctor` reports
`log_rate_unlimited` (information) while a rate is unlimited.

When packets arrive faster than the daemon reads them, the kernel discards log messages, never
packets: filtering is not affected. The daemon counts what was lost (gaps in the kernel's
sequence numbers, and its buffer-overrun errors) and writes a `lost` event to `ops.jsonl`, at
most every 10 seconds; `doctor` reports `log_records_lost` while such an event is among the
recent operations. On the development host no record was lost up to about 760,000 logged
packets per second, the most the test could send.

## SSH ports and the rescue table

The tool never configures a management port. It asks sshd: the effective ports are the `port`
and `listenaddress` lines of `sshd -T`.

In normal operation SSH needs no special rule: a source is accepted or dropped by its country
on every port, and the protected countries are always accepted. The ports matter at boot. When
`nft-geoblock.service` cannot apply the stored policy and no table of its own exists, it
installs a rescue table instead: established connections, loopback, the private and Cloudflare
networks and the sshd ports (from any source) are accepted, everything else is dropped,
including traffic from a protected country to other ports. `nft-geoblock doctor` reports this state, and
`nft-geoblock reconcile` replaces the rescue table with the policy once the cause is fixed.
When the sshd ports cannot be determined, boot installs nothing and fails, leaving the host
unfiltered rather than unreachable.

## The SSH pre-check

A firewall that filters by country can shut out the person configuring it. Before a change is
stored or applied, the tool looks at the live SSH sessions of the host and judges each
session's source address as a new connection under the table it is about to enforce. When
that table would drop it, the command fails with `ssh_lockout` (exit 6) and changes nothing:
no rule is stored, the kernel is not touched. The message names the address, its country and
the two ways on: allow that country first, or repeat the command with `--allow-lockout`.

- A session is an `SSH_CONNECTION` in the environment of a process of the host whose four
  values (client address and port, server address and port) are an established TCP connection.
  That is what sshd leaves behind for a login: its shell carries the variable whatever runs
  inside it (`sudo`, `su`, a terminal multiplexer). A scanner holding the port open is not a
  session, and neither is the stale variable of a process that outlived its login.
- Checked: every policy command (`allow`, `block`, `remove`, `allow-all`, `block-all`), and
  the apply of `reconcile`, `update` and `admin boot-restore` when it enforces the protected
  countries for the first time: nothing was ever applied on the host, or
  `protected_countries` changed since the table in force was built.
- Refused only when the change is what shuts the session out: a source that the table in force
  already drops (you blocked it on purpose with `--allow-lockout`) does not hold later changes
  back. On a host where nothing is applied yet, every source counts as accepted.
- Never checked: any other apply by `reconcile`, `update` or `admin boot-restore` (an expired
  temporary rule, a new dataset, drift, a reboot). Who is logged in never keeps the kernel
  from following the stored policy.
- The units see no session: their sandbox cannot read the environment of other processes, so
  the timers and the boot unit apply without the check. That is why "First run" enables them
  last, after a command run from your session has applied the table.
- Never locked out: sessions from a protected country, from the private and Cloudflare
  networks, and through the loopback interface.
- The established session itself always stays open (established connections are accepted
  first); what the check protects is the next login.
- The check only refuses. It never chooses or changes the protected countries: an address
  seen in a session may be a VPN or a jump host.

`nft-geoblock doctor` lists the sources of the live sessions with the verdict of the current
policy (`ssh.sessions`) and reports `ssh_session_blocked` for one that could not log in again.

## Development

- [AGENTS.md](AGENTS.md): ownership, invariants and where they are enforced, operation, code map.
- [CONTRIBUTING.md](CONTRIBUTING.md): git and release rules.
- [PLAN.md](PLAN.md): design record.
- `scripts/check.sh --netns` adds the namespace suites (root; they never touch the host's
  network namespace). Like the unit, property, golden and compatibility-vector tests of
  `scripts/check.sh`, they need nothing outside this repository.
- A tag `vX.Y.Z` builds and publishes a release (`.github/workflows/release.yml`); see
  [CONTRIBUTING.md](CONTRIBUTING.md), "Releases".

## Licence

MIT, see [LICENSE](LICENSE). The DB-IP dataset the tool downloads is not part of this
repository and comes under DB-IP's own terms.
