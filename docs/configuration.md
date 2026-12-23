# Configuration

Everything has a default. This page lists every setting: its key in the configuration file,
its environment variable, its default and what it means.

- [Where a value comes from](#where-a-value-comes-from)
- [Example](#example)
- [Settings](#settings)
- [The file is strict](#the-file-is-strict)
- [Which file is read](#which-file-is-read)
- [When a change takes effect](#when-a-change-takes-effect)

## Where a value comes from

A setting is resolved in this order, the later one winning:

1. the built-in default,
2. the configuration file `/etc/nft-geoblock/config.toml` (TOML; `config/config.toml` is a
   template with the common keys and their defaults),
3. the `GEOBLOCK_*` environment variable of the setting. An empty variable of a path or a
   program counts as unset.

`nft-geoblock config` prints every effective value with its source (`default`, `file` or
`env`); it needs no root. `nft-geoblock doctor` reports the file that was read and the
protected countries (`config`).

A host without a configuration file filters as before the file existed, with three exceptions:
Cloudflare's published ranges follow the policy of their country, new TCP connections to ports
published with DNAT are judged by country, and a TCP connection a blocked source opens is
dropped even when connection tracking would call it established or related. What else a new
release changes is in [Upgrading](install.md#upgrading).

The units set `GEOBLOCK_VAR_DIR` and `GEOBLOCK_LOG_DIR` explicitly, so those two cannot be
moved by the file alone (the units' sandbox writes nowhere else).

## Example

```toml
protected_countries = ["US", "DE"]     # always accepted, never blockable; at least one

[dataset.sanity.US]                    # limits of a new dataset, per protected country
min_ipv4_ranges = 20000
max_ipv4_addresses = 2000000000

[reconcile]
deep_interval = 86400
```

## Settings

### Protected countries

**`protected_countries`**

- Variable: `GEOBLOCK_PROTECTED_COUNTRIES` (codes separated by commas)
- Default: `["KR"]`

The countries that are always accepted and cannot be blocked. Each needs IPv4 and IPv6 ranges
in the dataset.

### Dataset sanity limits

**`dataset.sanity.<CC>.min_ipv4_ranges`**, **`dataset.sanity.<CC>.max_ipv4_addresses`**

- Variables: `GEOBLOCK_<CC>_MIN_IPV4_THRESHOLD`, `GEOBLOCK_<CC>_MAX_IPV4_ADDRESSES`
- Defaults: `1000` and `268435456` for `KR`; none for any other country

A new dataset is refused when the protected country `<CC>` has fewer IPv4 ranges or covers
more IPv4 addresses than this. The numbers describe one country's address space, so only `KR`
has them built in.

### Logging

**`logging.accept_log_rate`**

- Variable: `GEOBLOCK_ACCEPT_LOG_RATE`
- Default: `unlimited`

Accepted connections: at most this many records per source address and source port
(`N/sec`, `N/min`, `N/hour`, `N/day`), or `unlimited`. A rate does not bound the total,
because a client's connections normally use different source ports
(see [Log volume](logs.md#log-volume)).

**`logging.drop_log_rate`**

- Variable: `GEOBLOCK_DROP_LOG_RATE`
- Default: `50/sec`

Dropped packets: at most this many records per address family, with a burst of 100, or
`unlimited` for a record of every dropped packet
(see [Log volume](logs.md#log-volume)).

**`logging.nflog_group`**

- Variable: `GEOBLOCK_NFLOG_GROUP`
- Default: `4237`

The nflog group the table logs to and the log daemon listens on. Change it only when another
program uses that group.

**`logging.max_file_bytes`**, **`logging.keep_files`**

- Variables: `GEOBLOCK_LOG_MAX_BYTES`, `GEOBLOCK_LOG_KEEP_FILES`
- Defaults: `67108864` (64 MiB), `8`

A packet log is rotated before it grows past this size; this many rotated files are kept of
each.

What the rates mean for disk and processor use is in [Logs](logs.md#log-volume).

### Reconcile and update

**`reconcile.deep_interval`**

- Variable: `GEOBLOCK_RECONCILE_DEEP_INTERVAL`
- Default: `86400`

Seconds between full element comparisons.

**`reconcile.lock_timeout`**, **`update.lock_timeout`**

- Variables: `GEOBLOCK_RECONCILE_LOCK_TIMEOUT`, `GEOBLOCK_UPDATE_LOCK_TIMEOUT`
- Defaults: `30`, `300`

Seconds to wait for the writer lock (`inf` waits forever).

### Paths

**`paths.var_dir`**

- Variable: `GEOBLOCK_VAR_DIR`
- Default: `/var/lib/nft-geoblock`

State: `rules.db`, `datasets/`, `dataset-current`, `locks/`.

**`paths.log_dir`**

- Variable: `GEOBLOCK_LOG_DIR`
- Default: `/var/log/nft-geoblock` with the default state directory, else `<state dir>/logs`

Every log file.

**`paths.proc_dir`**

- Variable: `GEOBLOCK_PROC_DIR`
- Default: `/proc`

Where the live SSH sessions are read (see [SSH](ssh.md#what-a-session-is)).

Individual paths (`paths.db_path`, `paths.datasets_dir`, `paths.lock_dir`,
`paths.ops_log_file`, `paths.update_log_file`, ...; `GEOBLOCK_DB_PATH`, ...) can be set too:
`nft-geoblock config` lists every key with its variable.

### Programs

**`programs.nft`**, **`programs.sshd`**, **`programs.systemctl`**

- Variables: `GEOBLOCK_NFT`, `GEOBLOCK_SSHD`, `GEOBLOCK_SYSTEMCTL`
- Defaults: `/usr/sbin/nft`, `/usr/sbin/sshd`, `/usr/bin/systemctl`

Program paths.

## The file is strict

These are errors (`invalid_config`, exit 1) that name the file and the key:

- an unknown table or key,
- a value of the wrong type,
- a country code that is not two upper-case letters,
- an empty or repeating `protected_countries`,
- a sanity table of a country that is not protected,
- a negative duration,
- an unusable log rate,
- a relative path.

Until the file is fixed no command that reads it runs, the units included. A table already in
the kernel keeps filtering, but **a boot cannot apply the policy and installs the
[rescue table](ssh.md#ssh-ports-and-the-rescue-table)**. That table stays until the file is
fixed and accepts only the sshd ports, established connections, loopback and the private
networks: a server's other ports are closed to everyone else. Once the file is fixed, the next
`reconcile` replaces it with the policy. Run `nft-geoblock config` after every edit.

For the rescue table boot uses only the valid `paths` and `programs` entries of the file. When
the file leaves unclear which sshd to ask for the ports (an unusable, misspelt or misplaced
`programs.sshd`) and `GEOBLOCK_SSHD` does not say it, boot installs nothing and fails. The exact
rule is in [SSH ports and the rescue table](ssh.md#ssh-ports-and-the-rescue-table).

The file must be a regular file owned by root (or the user running the command) and not
writable by group or others.

The file never falls back to a default. The environment keeps the Python implementation's
lenient fallback for `GEOBLOCK_RECONCILE_DEEP_INTERVAL` (an unusable value means the built-in
default, and `nft-geoblock config` shows it with the source `default`), but an unusable log
rate is an error from either source: a typo must not become "no limit".

## Which file is read

- By default: `/etc/nft-geoblock/config.toml`.
- `GEOBLOCK_CONFIG` names another file, which must then exist.
- With a state directory that is not the default one (`GEOBLOCK_VAR_DIR` set to something
  else) the file is `<state dir>/config.toml`, so a second instance or a test never reads the
  host's `/etc`.

## When a change takes effect

- `logging.accept_log_rate`, `logging.drop_log_rate`, `logging.nflog_group`: a changed value
  reaches the kernel with the next `reconcile`, which replaces the table (`log settings
  changed`).
- `logging.nflog_group`, `logging.max_file_bytes`, `logging.keep_files`: the log daemon reads
  its settings when it starts. After changing one, run
  `systemctl restart nft-geoblock-logd.service`.
- `protected_countries`: changing it changes the policy. The next `reconcile` (the timer runs
  it every minute) replaces the whole table (`protected countries changed`). A country that is
  no longer protected follows its own rule again, and is blocked when it has none. It may well
  have one: `allow-all`, `block-all` and `admin migrate-db` store an allow rule for the
  protected countries. Run `nft-geoblock list` after the change, and
  `nft-geoblock block CC` if the country is to be blocked.

The error codes of the sanity limits keep the names they got when `KR` was the only protected
country (`dataset_kr_sanity`, `dataset_kr_ceiling`); their messages name the country.
