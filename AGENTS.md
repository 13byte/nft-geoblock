# AGENTS.md

Primary document of this repository. Readers are AI agents that operate and maintain the tool.

## What this is

`nft-geoblock` is a country-based inbound filter for one Linux host, built on native nftables.
A dataset maps source address ranges to countries; a policy allows or blocks each country;
the tool compiles both into one nftables table and keeps the kernel equal to it.
CLI only. Every command has `--json`. There is no interactive mode.

The protected countries (always accepted, never blockable; `KR` unless configured) and every
other setting come from built-in defaults, then the configuration file, then the environment
(`docs/configuration.md`).

"The Python implementation" in this document is the legacy tool nft-geoblock replaced
(`geoip-firewall` 2.1.0: Python, iptables and ipset). Its sources are not part of this
repository. It matters in two places: its on-disk state stays readable and writable by both
tools, and its per-packet verdicts are the specification of this tool's, except for its
Cloudflare ranges and for what the chain `early` does: TCP SYNs to ports published with DNAT
are judged by country, and a SYN of a blocked source is dropped even when connection tracking
would call it established or related. As the reference of the compatibility tests it is called
the oracle.

## What the tool owns

- Kernel: exactly one object, `table inet geoblock`, with two base chains: `early` (hook
  `prerouting`, priority `raw`) and `input` (hook `input`, priority `filter - 5`). Nothing else
  is ever written. `early` hands every TCP packet that opens a connection to the chain `syn`,
  and `input` hands what comes in through `lo` to the chain `local`.
- Files under `GEOBLOCK_VAR_DIR` (default `/var/lib/nft-geoblock`): `rules.db`,
  `datasets/`, `dataset-current`, `dataset-publication.json`, `locks/`, `candidates/`.
- Every log in one directory, `GEOBLOCK_LOG_DIR` (root:root 0750; default `/var/log/nft-geoblock`
  when the state directory is the default one, else `<state dir>/logs`, so pointing only the
  state directory elsewhere never writes under the host's `/var/log`; the units set both).
  Every file is JSON Lines (`docs/logs.md`):
  - `access.jsonl`, `drop.jsonl` (root:root 0640): one record per packet the table logs
    (`log group N`, nflog), written by the log daemon (`nft-geoblock logd`,
    `nft-geoblock-logd.service`), which also rotates them by size: `<file>.1`, then
    `<file>.2.gz` and older, compressed (`logging.max_file_bytes`, `logging.keep_files`).
  - `ops.jsonl` + `ops.jsonl.1` (0600; override `GEOBLOCK_OPS_LOG_FILE`): the operation log of
    every command that changes something, except `update`, and of the log daemon, written and
    rotated (8 MiB) by the tool itself.
  - `update.jsonl` + `update.jsonl.1` (0600; override `GEOBLOCK_UPDATE_LOG_FILE`): the events of
    `update` (dataset check, download, convert, encode, publish and the reconcile it triggers),
    same format and rotation; absent until the first update. The log daemon's events
    (`listen`, `index`, `lost`) are in `ops.jsonl` under the command `logd`.
  The units create the directory (`LogsDirectory=nft-geoblock`, `LogsDirectoryMode=0750`); the
  tool creates it 0750 when missing and never changes an existing directory's mode.
  `nft-geoblock logs` reads this directory only. The Python implementation's logs
  (`/var/log/iptables/`, `<var>/logs/geoip-update.log`) are neither read nor deleted.
- Units: `nft-geoblock.service` (boot), `nft-geoblock-reconcile.service` + `.timer` (every minute),
  `nft-geoblock-update.service` + `.timer` (monthly: the 2nd at 03:00, up to 1 h random delay,
  persistent), `nft-geoblock-logd.service` (the log daemon, always running, restarted when
  it ends). Each service runs sandboxed (read-only system, system-call filter, no new
  namespaces; boot and reconcile with `IPAddressDeny=any`; no unit may bind a TCP or UDP
  port, except that the update unit may bind UDP sockets, which the resolver of a static
  binary does before it asks for a name). The three commands have
  `MemoryMax=2G` and a `TimeoutStartSec` above the worst case of their own timeouts (boot
  780 s, reconcile 1200 s, update 1800 s). The log daemon has `MemoryMax=512M`, the single
  capability `CAP_NET_ADMIN` (to bind the nflog group), `IPAddressDeny=any`, and no write
  access to the state directory: it only reads the active dataset and writes the log
  directory.
- `/run/sshd`, an empty directory (root:root 0755) that the boot unit creates when it is
  missing and never removes (`RuntimeDirectory=sshd`, `RuntimeDirectoryPreserve=yes`). It is
  sshd's own: `sshd -T`, which names the ports of the rescue table, fails without it, and on
  Debian 12 and Ubuntu only `ssh.service` creates it, after this unit.
- One file per dataset bundle that is not part of the bundle's identity:
  `datasets/<sha256>/country-index.bin`, the country index that the log daemon looks sources
  up in, a full apply compiles the table from (`render` and `check` too), and the SSH
  pre-check and `explain` look addresses up in, so a policy command does not read
  `country-ranges.json`. A command checks the file once, holds it open and reads the addresses
  it needs from there; the index is never in its memory as a whole. It is written at
  publication, and by an apply that found it missing, damaged or of an older format. Then,
  and always for a dataset in which an address belongs to two countries or to a country and a
  private network, all of these read the ranges and validate the whole bundle; the step
  `load_dataset` of the operation log names what was read (`source`: `index` or `ranges`).
  The daemon rebuilds the index in memory from the ranges when the file is absent or damaged. A command that finds the index intact does not
  notice damaged ranges, so `doctor --deep` validates the whole active bundle and reports
  damage as `dataset_unavailable`; the next `update` replaces a damaged bundle. When neither the index nor the ranges can be used, a policy
  command fails with `dataset_bundle_invalid` and stores nothing while a live SSH session
  comes from an address outside the private networks, and `doctor` reports that as
  `ssh_sessions_unknown` (`error`).
- The installation, written only by `admin install` (`docs/install.md`):
  `/usr/local/nft-geoblock/releases/<sha256>/bin/nft-geoblock`, the link
  `/usr/local/nft-geoblock/current`, the link `/usr/local/bin/nft-geoblock`, the six unit
  files in `/etc/systemd/system`, and `/etc/nft-geoblock/config.toml` when there is none.

It reads the configuration file `/etc/nft-geoblock/config.toml` (`docs/configuration.md`) and
never changes one that exists (`admin install` creates it from the template when it is
absent). For the SSH pre-check it reads `/proc` (`<pid>/environ`, `net/tcp`, `net/tcp6`).

It writes nothing outside these, with one exception that exists for upgrades: `admin
remove-legacy-logging` removes the two files the 3.0 log pipeline installed
(`/etc/syslog-ng/conf.d/10-nft-geoblock.conf`, `/etc/logrotate.d/nft-geoblock`), only when
their first line shows they are this tool's, and then lets a running syslog-ng reload. No
other command touches them; `doctor` only reports them (`legacy_log_config`).

It does not own: any other nftables table (`ip filter`, `ip6 filter`, `sshguard`, Docker,
libvirt, anything else), the FORWARD path, sshd, the log analysis tool that reads its output.
A TCP port another table publishes with DNAT on an address of the host is still filtered by
country: its SYN is addressed to the host when `early` sees it. UDP to such a port, DNAT of an
address that is routed to the host but not assigned to it, and traffic routed without DNAT are
not.

## Invariants and where they are enforced

| Invariant | Enforced by |
|---|---|
| Writes name only `inet geoblock` | the full table: `geoblock_kernel::netlink::TableBatch` (only constructor; the one function that starts a message writes the family and the table name from constants, and has no parameter for them; the unit test `every_message_names_only_the_owned_table` decodes every message; `geoblock_kernel::nft::replace` accepts nothing else). The rescue table: `geoblock_core::script::NftScript` (only constructor validates the text; `geoblock_kernel::nft::apply` accepts nothing else) |
| No intermediate kernel state | every change is one kernel transaction: a full table one netlink message in one `sendmsg` (`geoblock_kernel::netlink`), the rescue table one `nft -f` (`geoblock_core::compile::render`); a refused one leaves the previous table (`a_refused_replace_keeps_the_table_and_names_the_object` in the `kernel` suite) |
| The table an apply puts into the kernel is the one `render` and `check` show | `a_native_replace_equals_the_rendered_script` in the `kernel` suite: for both defaults, every log limit and sets that are empty, in several messages or reach either end of the address space, the table sent natively and the one `nft -f` makes of `render_full` have the same `nft -s`, `nft -j` and `nft --debug=netlink` listings, elements and rule handles included |
| Without an `nft` that runs, the kernel is not written; one that runs but cannot list the owned table does not keep the host unfiltered | `geoblock_kernel::nft::replace` (asks `nft --version`, and nothing else, before it sends anything), `a_refused_replace_keeps_the_table_and_names_the_object` in the `kernel` suite, `crates/geoblock-ops/tests/ssh_guard.rs`; `boot::rescue_when_absent_and_untouched_when_present` in the `ops` suite. The first half keeps every test and `tests/systemd/run.sh --online-update`, which replace `nft` by a program that refuses, from writing the kernel they run on |
| The management path stays open | every table variant accepts established, loopback and the protected countries, or (rescue) the sshd ports; `geoblock_core::country::ProtectedCountries` cannot be empty and `TablePlan` cannot be built without ranges of every protected country in both families, nor with a `near4`, which `input` tests before the protected countries, that misses a /16 of one (see the row on `near4`) |
| A protected country can never be blocked | `geoblock_core::country::BlockableCountry` (built only against the configured `ProtectedCountries`), `geoblock_state::store::Mutation` and `PolicyMap`, `geoblock_core::policy::effective` (stored rows are overridden) |
| A change of the protected countries rebuilds the sets | `geoblock_ops::decide::plan` (`FullReason::Protected`: the proof records the set it was compiled for), the policy hash (`always_allow`) |
| No change locks out a live SSH session unasked | `geoblock_ops::sshguard` (every policy command inside the store transaction, the first apply of a protected set in `reconcile_locked`), judged against the table in the kernel (`geoblock_ops::inforce`) and by the data the new table is compiled from (`geoblock_ops::source`), and a source it cannot look up is a refusal, as is a table in force that it cannot read or that is replaced or deleted while it is read; `--allow-lockout` is the only way past; `crates/geoblock-ops/tests/ssh_guard.rs` (one answer from the index and from the ranges), `tests/netns/cli/config.sh` and `tests/netns/cli/ssh-in-force.sh` with real sessions |
| An upgraded host without a configuration file filters as before, with the exceptions of the row "Same verdict as the Python implementation": Cloudflare's ranges follow the policy, TCP SYNs to ports published with DNAT are judged by country, and a SYN of a blocked source is dropped even when connection tracking would call it established or related | `ProtectedCountries::default()` and `SanityLimits::builtin` (`KR`: the oracle's minimum of ranges, and the address ceiling added in 3.0), `NftProof::protected_field` (a default proof keeps its exact form), the committed vectors and goldens |
| The kernel holds only the exceptions to the default verdict, and no address changes its verdict for it (addresses outside the dataset included) | `geoblock_core::compile::plan` (one interval set `src<f>` per family: allowed ranges, the protected ones included, under a drop default; blocked ranges without the protected ones under an accept default; merged; the set `always<f>` of the protected countries comes before `src<f>` in `input` as an independent guarantee), the property tests below (every address class, both defaults), `crates/geoblock-core/tests/model_table.rs` |
| The sets `near4` and `full4` (under a drop default, the /16 networks that touch an address of `always4` or `src4`, outside of which the default verdict follows, and those that lie completely inside `src4`, whose addresses are accepted, both without the exact lookups) change no verdict, counter or record | `geoblock_core::compile::plan`: they are derived from the two sets, and the only constructor of `TablePlan` checks that `near4` holds every /16 a range of either touches (a missing one would drop a protected country) and that every element of `full4` is a whole /16 inside `src4` (a wrong one would accept a blocked source), else no table is built (`uncovered_network`); above `NEAR_LIMIT` networks and under an accept default both are empty and their rules left out; the property test `compiled_plan_equals_reference_model` and `near4_holds_as_many_networks_as_it_may_or_none` (with and without them, every address class, edges of the /16 networks and of the space); the deep check compares them (`a_deep_check_reads_the_network_sets` in the `kernel` suite, `reconcile::tiers_drills_and_failures` in `ops`) |
| A table compiled from the country index equals the one compiled from the ranges | `geoblock_core::ccindex::IndexFile::open` (the one reader of the format: checksum, length, tokens and interval order before anything is used; a later read that fails or is out of order gives no plan, never a smaller one), `geoblock_core::ccindex::TableIndex` (the only input of `compile_index`; made only from an index in which no address has two sources, for a catalog with the same countries and families), `geoblock_ops::source` (the one way `apply`, `render` and `check` get a plan, and the SSH pre-check and `explain` a lookup: dataset SHA-256 and metadata must agree, else the ranges; a plan without the desired policy hash is an error), the property test `the_index_gives_the_plan_of_the_ranges_or_none`, `crates/geoblock-core/tests/index_file.rs` (every file read as the 5.0.1 reader reads it), `crates/geoblock-ops/tests/views.rs`, `reconcile::a_full_apply_reads_the_index_or_the_ranges` in the `ops` suite |
| The chain `early` drops nothing `input` would accept for a new connection, and drops every new TCP connection to the host that `input` would; both count, log and limit in the same chain, and a packet passes only one of them | `geoblock_core::compile::render` (one exact lookup, in `src<f>`; a TCP packet too short to hold flags is judged like a SYN, which is why `early` accepts what is no TCP and what is no SYN, and does not select what is one), the property test `compiled_plan_equals_reference_model` (`common::early` against `common::lookup`, `always<f>` against `src<f>`), `crates/geoblock-ops/tests/netns/early.rs` (real packets, cut TCP headers and the host's own connections among them, both defaults, both families, every counter accounted for) |
| A packet record carries the verdict of the rule that logged it and the country of its source | `geoblock_ops::logd::record` (verdict from the nflog prefix, `cc` from `geoblock_core::ccindex` of the active dataset), `crates/geoblock-core/tests/log_records.rs` (the 3.0 records as vectors), `logd::records_packets_with_their_country` and `tests/netns/cli/logd.sh` (real packets through the applied table) |
| Lost log messages are counted, never silent | `geoblock_kernel::nflog` (sequence numbers per group, `ENOBUFS`), `geoblock_ops::logd` (`lost` events, the last one when it is stopped), `doctor` (`log_records_lost`), `tests/netns/cli/logd-failures.sh` |
| Same verdict as the Python implementation, except its Cloudflare ranges, which are no static networks here (one deployment's setting, not the tool's), and the exceptions the chain `early` makes: TCP SYNs to ports published with DNAT are judged by country, and a SYN of a blocked source is dropped even when connection tracking would call it established or related | `geoblock_core::verdict::decide` (literal model of its rule list), property tests against the kernel-order evaluation of the compiled `TablePlan` (`crates/geoblock-core/tests/common`), the committed verdict vectors; the exceptions of `early`: the property test and the suite of its own row |
| State readable by the Python implementation | vector tests in `geoblock-state` and `geoblock-dataset` (formats recorded from it) |
| Foreign tables never change | the `cli` and `availability` suites compare the foreign view byte for byte after every step, the `kernel` suite and the `reconcile` and `boot` scenarios of `ops` at checkpoints |
| An installation never enables or starts a unit, never touches the kernel or the state, keeps an existing configuration file, and replaces each path whole or not at all | `geoblock_ops::install` (every path examined before the first write, then renamed into place; the only programs it runs are two requests of systemd, the query for the log daemon's process and `daemon-reload`), `crates/geoblock-ops/tests/install.rs`, `tests/release/run.sh`, `tests/install/run.sh` (a real systemd: units disabled, no table) |
| No `unsafe`, no panics in production paths | workspace lints (`unsafe_code = forbid`, clippy `unwrap_used`, `expect_used`, `panic`) |

A change that weakens a row of this table needs a new enforcement of the same strength.

## The one verifying command

```
scripts/check.sh           # fmt, clippy -D warnings, all tests, contract headers, host-data scan,
                           # docs, the release archive installed by install.sh (tests/release)
scripts/check.sh --netns   # plus the namespace suites; needs root
```

One JSON line on stdout: `{"check":"nft-geoblock","ok":true,"steps":[...]}`. Exit 0 only when clean.
Toolchain: Rust 1.100.1 exactly (`rust-toolchain.toml`), edition 2024.

## Namespace suites

Everything that changes a kernel runs inside `unshare --net --mount` (through
`tests/netns/run-in-netns.sh`; the `kernel` suite calls `unshare` itself) and first proves it
is not in the host network namespace (exit 6 otherwise). `scripts/netns-test.sh` runs all of
them:

- `kernel`: netlink dumps, fingerprints, verification, the native replace against `nft -f` of
  the rendered script and against a kernel that refuses it, the foreign view while the owned
  table changes.
- `ops`: apply tiers, drift drills, applies from the country index and from the ranges, rescue,
  state compatibility (a second reader of the database, `tests/netns/ops/state_reader.py`), and
  the log daemon against the applied table (records with their country, a new dataset's index,
  rotation, a second listener refused, a drop-log rate), and the chain `early` (blocked connections dropped before connection
  tracking, published ports, routed traffic, the host's own connections), and publications and
  index writes on a full disk (a small private tmpfs).
- `availability`: a prober connects from a protected-country source during every kind of change.
- `cli`: the boot path and CLI scenarios of the `nft-geoblock` binary in a namespace, the
  README's first run with `block-all --except` as the first policy command among them, and
  the configuration file with other protected countries and the SSH pre-check against real
  sessions (`tests/netns/cli/config.sh`; against a table that is not the stored policy's:
  `tests/netns/cli/ssh-in-force.sh`), and the table, `logd` and `logs` with real packets
  and log rates from the configuration file (`tests/netns/cli/logd.sh`), and the log daemon
  with a full disk, a cut last line and signals (`tests/netns/cli/logd-failures.sh`).

No suite is ever skipped: each one passes or fails, and none needs anything outside this
repository. Dataset bundles for the `availability` and `cli` suites come from
`tests/netns/fixtures/dataset_format.py`, which checks itself against the committed encoder
vectors on every use; the `ops` suite publishes its own through `geoblock-dataset`.

The oracle (the legacy Python implementation this tool replaced) is not part of this
repository and cannot be run any more. What it specified is kept as committed compatibility
vectors (`crates/*/tests/vectors`), tested everywhere. They are fixed data: a vector changes
only by hand, together with a deliberate change of the format it pins, with the reason in the
commit.

## Benchmark

`tests/bench/run.sh` (root) measures packet rates and the cost of an apply for one or more
binaries under the same conditions, in private namespaces:

```
tests/bench/run.sh --dataset <bundle directory> --binary old=<path> --binary new=<path>
```

The bundle must be a full-size one (`country-ranges.json` and `dataset-meta.json`), for example
what `nft-geoblock update` publishes in a private state directory. The conditions, the cases and
what the numbers mean are in the header of `tests/bench/bench.py`. It uses five CPUs and wants
an otherwise idle machine. It belongs to no check: a number depends on the machine, so only two
binaries measured in one run compare.

## Never on a live host

- No `nft`, `iptables`, `ip6tables`, `ipset` writes by hand, and none from tests.
- Never `nft flush ruleset`, never `iptables-restore` without `--noflush`, never delete
  `ip filter` or `ip6 filter`.
- No edits under `/usr/local/nft-geoblock`, `/var/lib/nft-geoblock` or `/var/log/nft-geoblock`,
  no unit edits, no restarts, no `admin install`, without the owner's explicit go. The same
  holds for the host's `/etc/syslog-ng` and `/etc/logrotate.d`.
- Tags and releases are published only on the owner's word.
- Shell text meant for a test container or a namespace never passes through a shell on the
  host (not in a heredoc, not pasted): it lives in a script file that refuses to run
  anywhere else (`tests/install/legacy-host.sh`, `require_private_netns` in
  `tests/netns/lib.sh`).
- Never copy a deployment's database, dataset, addresses or host names into the repository.

Reading live state is fine: `nft-geoblock status --json`, `nft-geoblock doctor --json`, `nft list tables`.

## Operating it

The operator reference is in `docs/`; agents use the same commands with `--json`.

- Commands, flags, JSON documents, error and exit codes: `docs/cli-schema.md`, generated by
  `nft-geoblock schema --markdown` (`scripts/check-docs.sh --write`); `nft-geoblock schema
  --json` is the same content as data. The short form is the README, "Command line".
- Health: `nft-geoblock status --json` and `nft-geoblock doctor --json` (exit 3 when
  unhealthy). `doctor` is one document: version, kernel state and table fingerprint, drift,
  dataset age, lock holder, unit states, foreign tables and hook order, sshd ports, the SSH
  sessions, the log pipeline (the four log files, the nflog group and log rates, files left
  from the 3.0 pipeline), recent operations, and `problems[]` with machine codes.
- A mutation that exits 5 is stored: run `nft-geoblock reconcile` after fixing the cause.
- Installation, upgrades, going back, removal: `docs/install.md`. Configuration:
  `docs/configuration.md`. Units and the dataset: `docs/units.md`. The log files, the packet
  record schema and `nft-geoblock logs`: `docs/logs.md`. The SSH pre-check and the rescue
  table: `docs/ssh.md`.
- Kernel layout (version 4) and transactions: the contracts of `geoblock_core::compile::plan`,
  `geoblock_core::compile::render` and `geoblock_kernel::netlink`; verification tiers:
  `geoblock_ops::{decide,reconcile,deep,apply}`; why the verdicts equal the Python rule list: `geoblock_core::verdict` and
  `crates/geoblock-core/tests/model_table.rs`.

## Where each concern lives

| Concern | Path |
|---|---|
| Domain types, time, canonical JSON, Python-compatible formatting | `crates/geoblock-core/src/{country,action,net,time,duration,canon,pytext}.rs` |
| Effective rules, policy shape, policy hash | `crates/geoblock-core/src/policy/` |
| Reference verdict model (the specification) | `crates/geoblock-core/src/verdict.rs` |
| Interval flattening, table plan, nft script text | `crates/geoblock-core/src/compile/` |
| The full table as one netlink transaction (encoder, expressions, rules, sending it) | `crates/geoblock-kernel/src/netlink/{encode,expr,batch,commit}.rs` |
| What a table is compiled from and addresses are looked up in: the country index file or the validated ranges | `crates/geoblock-ops/src/source.rs` |
| Script type and owned-table validation | `crates/geoblock-core/src/script.rs` |
| Digest of an interval set (compiled plan against kernel dump) | `crates/geoblock-core/src/setdigest.rs` |
| Packet log record (JSONL), packet facts, country index | `crates/geoblock-core/src/{logline,packet,ccindex}.rs` |
| Log rates and the nflog group | `crates/geoblock-core/src/rate.rs` |
| Paths and knobs from the environment | `crates/geoblock-state/src/settings.rs` |
| Configuration file (location, strict parsing, lowering into variables) | `crates/geoblock-state/src/config.rs`; the template `config/config.toml` |
| Live SSH sessions; the SSH pre-check | `crates/geoblock-kernel/src/sessions.rs`; `crates/geoblock-ops/src/sshguard.rs`, `crates/geoblock-ops/src/inforce.rs`; tests read sessions from a private `GEOBLOCK_PROC_DIR` (`geoblock_kernel::sessions::fixture`; `Settings::for_var_dir` sets it) |
| SQLite store, writer lock, operation log | `crates/geoblock-state/src/{store,lock,oplog}.rs` |
| Dataset bundles, publication journal, fetch, MMDB conversion, the country index file | `crates/geoblock-dataset/src/` |
| Running nft, netlink, verification, foreign view | `crates/geoblock-kernel/src/{nft,verify,foreign}.rs`, `crates/geoblock-kernel/src/netlink/` |
| nflog listener (nfnetlink_log over a netlink socket, wire format, interface names) | `crates/geoblock-kernel/src/nflog/` |
| Log daemon (records, files and rotation, loss accounting) | `crates/geoblock-ops/src/logd/` |
| Removal of the 3.0 log pipeline's files | `crates/geoblock-ops/src/legacy.rs` |
| Installation of the binary, the units and the configuration template | `crates/geoblock-ops/src/install.rs` |
| Release archive, installer script, release workflow | `scripts/package-release.sh`, `install.sh`, `.github/workflows/release.yml`; tested by `tests/release/run.sh` |
| Tier decision (pure), apply, reconcile, boot, update, doctor | `crates/geoblock-ops/src/` |
| Arguments, envelope, exit codes, commands, log reading and following, schema | `crates/nft-geoblock/src/` |
| Namespace suites; the benchmark | `tests/netns/`; `tests/bench/` |
| Units and the configuration template | `config/` (unit sandbox and limits tested by `tests/systemd/run.sh`, the log daemon's unit among them; that they keep the directives stated above by the unit tests of `geoblock_ops::install`; timeouts by `geoblock_ops::unit_limits`; the install, upgrade from 3.0 and first run of the README and `docs/install.md` on a fresh host by `tests/install/run.sh`; the boot unit without a usable state on Debian and Ubuntu by `tests/install/boot-rescue.sh`) |
| Documents for the operator | `README.md` (the short form; released versions name its sections "Build", "First run", "Upgrading from 3.0" and "Configuration", which therefore keep their titles), `docs/{install,configuration,units,logs,ssh}.md` (the reference), `docs/cli-schema.md` (generated); the release archive carries them all, and `tests/release/run.sh` fails on a link that leaves it |

Dependency direction: `geoblock-core` <- `geoblock-state` <- `geoblock-dataset`; `geoblock-core` <- `geoblock-kernel`;
all four <- `geoblock-ops` <- `nft-geoblock`. `geoblock-core` does no I/O; `geoblock-kernel` never opens the database;
`nft-geoblock` holds no logic.

## Changing things

- All text in the repository is English: documents, comments, log messages, CLI output, error
  text, data such as country names. Non-English text appears only in test data that reproduces
  the oracle's own output.
- Every source file starts with a `//! Contract:` comment. Keep it true.
- A new setting: a variable in `Settings::from_map` (or `Programs`), its key in
  `geoblock_state::config::KEYS`, its value in `geoblock_ops::config::fixed_value`, a
  commented line in `config/config.toml`, an entry in `docs/configuration.md`. The tests of
  `geoblock_state::config` and `geoblock_ops::config` fail when a key of `KEYS` is not read or
  has no `fixed_value`; no test notices a new key without its line in `config/config.toml` or
  its entry in `docs/configuration.md`.
- A new error: add a variant to that crate's error enum and to its `Code` enum (`as_str` text,
  `ALL`); the compiler then asks for its class in `geoblock_ops::Code::class`. The schema test
  and `docs/cli-schema.md` (`scripts/check-docs.sh --write`) pick it up.
- A simplification of a rule in `early` or `syn` is checked against what a load that fails does:
  the rule does not match, and the packet goes on to the next one. `early.rs` has the case.
- A change to a rule, a set or a chain is made twice: in the text (`compile/render.rs`, what
  `render` and `check` show) and in the netlink form (`netlink/batch.rs` and `expr.rs`, what an
  apply sends). `nft --debug=netlink -c -f` in a private namespace prints the expressions nft
  makes of a rule; the `kernel` suite fails while the two differ.
- A change to rule text or layout: bump `LAYOUT_VERSION` in `geoblock_core::script`, also when
  only rule text changes: `geoblock_ops::decide::plan` trusts a proof of the same layout, so
  without the bump a running host keeps its old table until a reboot or another change forces a
  full apply. (What depends on a log setting can go into `LogSettings::identity` instead.)
  Add the new number to `geoblock_ops::inforce::JUDGED_LAYOUTS` when `src<f>` and the default
  chains still mean the same, or teach that module the difference: the SSH pre-check reads the
  table in the kernel, and after an upgrade that is one of the layout before.
  Re-bless the goldens (`GEOBLOCK_BLESS=1 cargo +1.100.1 test -p geoblock-core --test golden`),
  run `scripts/check.sh --netns`. The table and the log daemon meet in two places that must
  change together: the nflog prefixes (`NFLOG_PREFIX_ACCEPT`, `NFLOG_PREFIX_DROP` in
  `geoblock_core::logline`, from which the daemon takes the verdict) and the group.
- A change to a packet record: the schema in `docs/logs.md` ("Packet records") is a contract
  with the log analysis tool that reads the files. Add keys, never rename or retype one; the vectors in
  `crates/geoblock-core/tests/vectors/logrecords/` are the 3.0 records and stay as they are.
- A unit file (`config/systemd/`) and `config/config.toml` reach a host through the binary,
  which carries them (`geoblock_ops::install`); a new unit file is added to its `UNITS` and
  to `UNITS` of `geoblock_ops::doctor`, which a test compares.
- A change to the release archive, `install.sh` or the release workflow: run
  `tests/release/run.sh` (no root, no network; part of `scripts/check.sh`). The workflow
  itself runs on a pull request that touches it, without publishing.
- A change to a unit file (`config/systemd/`): run `tests/systemd/run.sh` as root, with
  `--dataset <full-size bundle>` when memory is concerned and `--online-update` when the update
  unit's sandbox is. It runs each unit's command under the unit's own directives in a
  throw-away network namespace with a private state directory, so it is safe on a host that
  runs the tool; it is not part of `scripts/check.sh` (root and systemd). A longer timeout in
  the code needs a longer `TimeoutStartSec` (`cargo test -p geoblock-ops unit_limits`).
- A change to `nft-geoblock.service`, to the rescue table's boot path or to how the sshd ports
  are read (`geoblock_kernel::sshd`): run `tests/install/boot-rescue.sh --binary <static
  binary>` as root. It boots Debian 12 and 13 and Ubuntu 22.04 and 24.04 in containers (own
  network namespace, not privileged) without a dataset, without the state directory and with
  `Match LocalPort` in sshd's configuration, and expects the rescue table each time, an
  sshd that a stop and a start of the unit leave alone, and the other services to run their
  command without the state directory. It is not part of `scripts/check.sh` (root, Docker and
  a network).
- A change to the install, upgrade, first-run or removal steps (the README,
  `docs/install.md`), to `admin install`, to a unit's `[Unit]` or `[Install]` section, to the
  log daemon or the configuration template: run `tests/install/run.sh` as root.
  It follows the README on a fresh Debian container booted with systemd (its own network
  namespace, not privileged, `/proc/sys` read-only), installs with `admin install`,
  downloads the real dataset, enables the units, upgrades to another binary and goes back,
  removes a 3.0 log pipeline next to a running syslog-ng, sends real packets from a
  second namespace and reads their records, rotates, restarts the container to see the
  boot unit apply the table, and removes the installation. It is not part of
  `scripts/check.sh` (root, Docker and a network); the release workflow runs it with each
  static binary, which is the build a host gets: run it locally with `--binary` and a
  static binary after a change to a unit's sandbox.
- A change to JSON output: additive fields only within `geoblock.v1`; re-bless
  `crates/nft-geoblock/tests/golden/`.
- The compatibility vectors (`crates/*/tests/vectors`) are never regenerated: see "Namespace
  suites".
- Git and release rules: `CONTRIBUTING.md`.
