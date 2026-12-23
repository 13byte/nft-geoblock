# Installing, upgrading and removing

The short form is in the [README](../README.md#install). This page is the reference:

- [From a release](#from-a-release)
- [From source](#from-source)
- [What `admin install` does](#what-admin-install-does)
- [Upgrading](#upgrading)
- [Going back](#going-back)
- [Upgrading from 3.0](#upgrading-from-30)
- [Removing](#removing)

## From a release

A release carries a static binary for x86_64 and for aarch64 Linux, `install.sh` and
`SHA256SUMS`. No Rust toolchain is needed. Each archive (`nft-geoblock-<target>.tar.gz`) holds
the binary, `config/` and the documents. As root:

```
curl -fsSL https://github.com/13byte/nft-geoblock/releases/latest/download/install.sh | sh
```

`install.sh`:

1. chooses the archive of the machine,
2. downloads it and `SHA256SUMS`,
3. refuses an archive whose SHA-256 is not the listed one,
4. unpacks it into a temporary directory,
5. runs its `nft-geoblock admin install`.

Its arguments go to that command (`... | sh -s -- --dry-run`).

A variable set for the shell that runs it changes what it uses:

- `NFT_GEOBLOCK_VERSION=vX.Y.Z`: another release than the latest (4.1.0 or newer).
- `TMPDIR=/var/tmp`: another temporary directory than `/tmp`. The binary is run from there,
  so it must not be mounted `noexec`.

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

## From source

```
cargo +1.100.1 build --release --locked -p nft-geoblock
target/release/nft-geoblock admin install
```

## What `admin install` does

`nft-geoblock admin install` installs the binary it is run from. The units and the
configuration template are inside the binary, so that one file is all it needs.

As root, it puts these in place:

- `/usr/local/nft-geoblock/releases/<sha256>/bin/nft-geoblock`
  The binary, in a directory named by its SHA-256.
- `/usr/local/nft-geoblock/current`
  Link to that release. The units start `/usr/local/nft-geoblock/current/bin/nft-geoblock`.
- `/usr/local/bin/nft-geoblock`
  Link to the binary of the current release.
- `/etc/systemd/system/nft-geoblock*.service`, `nft-geoblock*.timer`
  The six units of `config/systemd/`.
- `/etc/nft-geoblock/config.toml`
  The template `config/config.toml`, root:root 0644, **only when no file is there**: every
  key is commented out and shows its default (see [Configuration](configuration.md)). An
  existing file is never touched.

Then it runs `systemctl daemon-reload`, on every run. The run is recorded in `ops.jsonl`
(command `admin install`, step `install`: `release`, `changed`, `daemon_reload`). It takes no
writer lock and never opens the database: it is not a writer of state.

It enables and starts no unit and does not touch the kernel, the database or the dataset:
nothing is filtered until the [first run](../README.md#first-run).

How it writes:

- Every file and link is put in place by a rename of a complete copy, so nothing ever reads
  half of one.
- Running the command again changes nothing: each path is reported `unchanged`, the
  configuration file `keep`.
- A path that holds something it cannot replace (a unit masked with `systemctl mask`, a
  directory where a file or a link belongs, a link to nowhere where a directory belongs) fails
  the command with `install_failed` before anything is written. Another link, or a file where a link belongs, is replaced.

Options:

- `--dry-run` reports what would be done and needs no root. Without `--root` it still asks
  systemd for the log daemon's process.
- `--json` prints the report as data: per path `create`, `replace`, `unchanged` or `keep`.
- `--root DIR` installs below `DIR`, for an image or a package. It needs no root, writes
  nothing outside `DIR`, keeps no operation log and does not ask systemd to reload. A link in
  that tree that leads out of it (`usr/local -> /var/usrlocal`) fails the command before
  anything is written: make it a relative one.

## Upgrading

Upgrading is the same command from the new binary, or `install.sh` again.

- The previous release stays in `releases/`, and the report names it (`replaced_release`).
- The timers and the boot unit start the new binary by themselves.
- The log daemon runs the old binary until `systemctl restart nft-geoblock-logd.service`.
  The report lists it under `restart_needed` while it runs and its process is not the
  installed binary (`systemctl show -p MainPID`, then `/proc/<pid>/exe`), so on every run
  until the restart, and when this run replaced its unit. The command restarts nothing.
- From 4.1.0 or older: those releases also accepted Cloudflare's published ranges whatever
  the policy; this one does not. The policy hash no longer covers them, so the next
  reconcile (the timer's next run, every minute, or `nft-geoblock reconcile`) rebuilds the
  table, and from then on those sources follow the policy of their country. The SSH
  pre-check does not hold this rebuild back: a logged-in session from a Cloudflare address
  in a blocked country keeps its connection but cannot log in again. The dataset's country
  index is rebuilt too (its old file counts them as `STATIC`): once the log daemon is
  restarted, their records name their country. A host that is reached through Cloudflare's
  proxy needs the countries of the proxy addresses allowed, or the proxy is refused.
- From 4.2.0 or older: 4.0.0 to 4.2.0 recorded every dropped packet unless `drop_log_rate`
  was set (3.0 recorded at most 30 per minute for each country); this release records at most
  50 per second and address family, after a burst of 100. The burst of a rate that is set goes
  from 10 to 100. An upgrade keeps the existing `config.toml`, whose commented line
  `# drop_log_rate = "unlimited"` shows the old default and sets nothing. To keep a record of
  every dropped packet, make that line active in the `[logging]` section (the header
  `[logging]` is commented in the template too) before upgrading
  (see [Log volume](logs.md#log-volume)).
- From 4.2.0 or older: a TCP port published with DNAT, for example the port of a Docker
  container, was open to every country. This release filters it by country like the host's own
  ports when it is published on an address of the host, over IPv4 and IPv6, from the next
  reconcile on, which replaces the table (`table layout changed`). There is no exception per
  port: to keep such a port open to a country, allow the country. A container or VM of this
  host that has a public address and connects to a published TCP port of the host is judged by
  the country of that address too, so allow the host's own country if such connections exist;
  containers with private addresses are not affected. UDP and other protocols to a published
  port are still not filtered. The only other difference is that a TCP connection a blocked
  source opens is dropped even when it belongs to one the host started: a simultaneous open no
  longer completes, nor does the data connection of active FTP where a connection tracking
  helper is configured for it.

- From 5.0.1 or older: the table has another layout (4), which decides the same with fewer set
  lookups per packet. The next reconcile replaces the table (`table layout changed`), as a policy
  command does. Until then the old table filters on, and `status` calls it healthy.

### Over an installation made by hand

On a host where the binary was copied to `/usr/local/nft-geoblock/current/bin/` by hand, as
the READMEs of 3.0 and 4.0.0 described, `current` is a directory and the command refuses it;
its message gives these steps. Make that installation a release once, then install:

```
cd /usr/local/nft-geoblock && mkdir -p releases && mv current releases/by-hand \
    && ln -s releases/by-hand current
```

## Going back

Run the `admin install` of the release to return to:

```
/usr/local/nft-geoblock/releases/<sha256>/bin/nft-geoblock admin install
systemctl restart nft-geoblock-logd.service
```

The policy and `config.toml` are kept, and the next reconcile (the timer runs it every minute)
replaces the table by one of that release's layout. To 5.0.1 nothing else changes; until that
reconcile its `status` and `doctor` report `drift`, because they do not know the newer layout.
Going back to 4.x changes more:

- TCP ports published with DNAT are open to every country again.
- Every dropped packet is recorded unless `drop_log_rate` is set (the commented line
  `# drop_log_rate = "50/sec"` of this release's template sets nothing), and a rate that is set
  has a burst of 10.
- 4.1.0 and older accept Cloudflare's published ranges whatever the policy.

4.0.0 has no `admin install`. Point the link at its directory in `releases/` instead
(`by-hand` after the step [above](#over-an-installation-made-by-hand)):

```
ln -sfn releases/by-hand /usr/local/nft-geoblock/current
systemctl restart nft-geoblock-logd.service
```

Do not go back to 3.0 this way: it does not read `config.toml` (only `KR` is protected), has no
SSH pre-check and no log daemon, and logs through the syslog-ng and logrotate files of its own
release.

## Upgrading from 3.0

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

`admin remove-legacy-logging`:

- removes those two files only, and only when they are the ones this tool shipped (their
  first line says so). A file somebody replaced is left in place and reported.
- reloads a running syslog-ng only when it removed the snippet.
- changes nothing else of syslog-ng's or logrotate's configuration.

Until it has run, `doctor` reports `legacy_log_config`.

Existing `access.jsonl` and `drop.jsonl` files stay as they are; the log daemon appends to
them and rotates them from now on. syslog-ng and logrotate themselves are not removed: other
software of the host may use them.

## Removing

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
