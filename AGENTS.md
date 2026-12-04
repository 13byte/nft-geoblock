# AGENTS.md

Primary document of this repository. Readers are AI agents that operate and maintain the tool.

## What this is

`nft-geoblock` is a country-based inbound filter for one Linux host, built on native nftables.
A dataset maps source address ranges to countries; a policy allows or blocks each country;
the tool compiles both into one nftables table and keeps the kernel equal to it.
CLI only. Every command has `--json`. There is no interactive mode.

The protected countries (always accepted, never blockable; `KR` unless configured) and every
other setting come from built-in defaults, then the configuration file, then the environment
(see "Configuration").

"The Python implementation" in this document is the legacy tool nft-geoblock replaced
(`geoip-firewall` 2.1.0: Python, iptables and ipset). Its sources are not part of this
repository. It matters in two places: its on-disk state stays readable and writable by both
tools, and its per-packet verdicts are the specification of this tool's. As the reference of
the compatibility tests it is called the oracle.

## What the tool owns

- Kernel: exactly one object, `table inet geoblock`. Nothing else is ever written.
- Files under `GEOBLOCK_VAR_DIR` (default `/var/lib/nft-geoblock`): `rules.db`,
  `datasets/`, `dataset-current`, `dataset-publication.json`, `locks/`, `candidates/`.
- Every log in one directory, `GEOBLOCK_LOG_DIR` (root:root 0750; default `/var/log/nft-geoblock`
  when the state directory is the default one, else `<state dir>/logs`, so pointing only the
  state directory elsewhere never writes under the host's `/var/log`; the units set both).
  Every file is JSON Lines (see "Log records"):
  - `access.jsonl`, `drop.jsonl` (root:root 0640): one record per kernel log line with prefix
    `GEOBLOCK-ACCEPT-<TOKEN>: ` or `GEOBLOCK-DROP-<TOKEN>: `, converted and routed by syslog-ng
    (`config/syslog-ng-nft-geoblock.conf`, installed as `/etc/syslog-ng/conf.d/10-nft-geoblock.conf`
    with `@SYSLOG_NG_SOURCE@` filled in) and rotated daily by logrotate to `<file>.1`, then
    `<file>.N.gz` (`config/logrotate-nft-geoblock`, installed as `/etc/logrotate.d/nft-geoblock`
    with `@SYSLOG_NG_REOPEN@` filled in).
  - `ops.jsonl` + `ops.jsonl.1` (0600; override `GEOBLOCK_OPS_LOG_FILE`): the operation log of
    every command except `update`, written and rotated (8 MiB) by the tool itself.
  - `update.jsonl` + `update.jsonl.1` (0600; override `GEOBLOCK_UPDATE_LOG_FILE`): the events of
    `update` (dataset check, download, convert, encode, publish and the reconcile it triggers),
    same format and rotation; absent until the first update.
  The units create the directory (`LogsDirectory=nft-geoblock`, `LogsDirectoryMode=0750`); the
  tool creates it 0750 when missing and never changes an existing directory's mode.
  `nft-geoblock logs` reads this directory only. The Python implementation's logs
  (`/var/log/iptables/`, `<var>/logs/geoip-update.log`) are neither read nor deleted.
- Units: `nft-geoblock.service` (boot), `nft-geoblock-reconcile.service` + `.timer` (every minute),
  `nft-geoblock-update.service` + `.timer` (monthly: the 2nd at 03:00, up to 1 h random delay,
  persistent). Each service runs sandboxed (read-only system, system-call filter, no new
  namespaces, `MemoryMax=2G`; boot and reconcile with `IPAddressDeny=any`) and with a
  `TimeoutStartSec` above the worst case of its command's own timeouts (boot 780 s, reconcile
  1200 s, update 1800 s).

It reads, and never writes, the configuration file `/etc/nft-geoblock/config.toml` (see
"Configuration") and, for the SSH pre-check, `/proc` (`<pid>/environ`, `net/tcp`, `net/tcp6`).

It does not own: any other nftables table (`ip filter`, `ip6 filter`, `sshguard`, Docker,
libvirt, anything else), the FORWARD path, sshd, the log analysis tool that reads its output.

## Invariants and where they are enforced

| Invariant | Enforced by |
|---|---|
| Writes name only `inet geoblock` | `geoblock_core::script::NftScript` (only constructor validates the text; `geoblock_kernel::nft::apply` accepts nothing else) |
| No intermediate kernel state | every change is one `nft -f` transaction (`geoblock_core::compile::render`) |
| The management path stays open | every table variant accepts established, loopback and the protected countries, or (rescue) the sshd ports; `geoblock_core::country::ProtectedCountries` cannot be empty and `TablePlan` cannot be built without ranges of every protected country in both families |
| A protected country can never be blocked | `geoblock_core::country::BlockableCountry` (built only against the configured `ProtectedCountries`), `geoblock_state::store::Mutation` and `PolicyMap`, `geoblock_core::policy::effective` (stored rows are overridden) |
| A change of the protected countries rebuilds the maps | `geoblock_ops::decide::plan` (`FullReason::Protected`: the proof records the set it was compiled for, another set is never a policy apply), the policy hash (`always_allow`) |
| No change locks out a live SSH session unasked | `geoblock_ops::sshguard` (every policy command inside the store transaction, the first apply of a protected set in `reconcile_locked`); `--allow-lockout` is the only way past; `tests/netns/cli/config.sh` with real sessions |
| An upgraded host without a configuration file behaves as before | `ProtectedCountries::default()` and `SanityLimits::builtin` (`KR`, the oracle's limits), `NftProof::protected_field` (a default proof keeps its exact form), the committed vectors and goldens |
| Same verdict as the Python implementation | `geoblock_core::verdict::decide` (literal model of its rule list), property tests against the kernel-order evaluation of the compiled `TablePlan` (`crates/geoblock-core/tests/common`), the committed verdict vectors |
| State readable by the Python implementation | vector tests in `geoblock-state` and `geoblock-dataset` (formats recorded from it) |
| Foreign tables never change | namespace suites compare the foreign view byte for byte around every step |
| No `unsafe`, no panics in production paths | workspace lints (`unsafe_code = forbid`, clippy `unwrap_used`, `expect_used`, `panic`) |

A change that weakens a row of this table needs a new enforcement of the same strength.

## The one verifying command

```
scripts/check.sh           # fmt, clippy -D warnings, all tests, contract headers, host-data scan,
                           # docs
scripts/check.sh --netns   # plus the namespace suites; needs root
```

One JSON line on stdout: `{"check":"nft-geoblock","ok":true,"steps":[...]}`. Exit 0 only when clean.
Toolchain: Rust 1.100.1 exactly (`rust-toolchain.toml`), edition 2024.

## Namespace suites

Everything that changes a kernel runs inside `unshare --net --mount` through
`tests/netns/run-in-netns.sh` and first proves it is not in the host network namespace
(exit 6 otherwise). `scripts/netns-test.sh` runs all of them:

- `kernel`: netlink dumps, fingerprints, verification, the foreign view while the owned table
  changes.
- `ops`: apply tiers, drift drills, rescue, state compatibility (a second reader of the
  database, `tests/netns/ops/state_reader.py`).
- `availability`: a prober connects from a protected-country source during every kind of change.
- `cli`: the boot path and CLI scenarios of the `nft-geoblock` binary in a namespace, the
  README's first run with `block-all --except` as the first policy command among them, and
  the configuration file with other protected countries and the SSH pre-check against real
  sessions (`tests/netns/cli/config.sh`).

No suite is ever skipped: each one passes or fails, and none needs anything outside this
repository. Dataset bundles for the suites come from `tests/netns/fixtures/dataset_format.py`,
which checks itself against the committed encoder vectors on every use.

The oracle (the legacy Python implementation this tool replaced) is not part of this
repository and cannot be run any more. What it specified is kept as committed compatibility
vectors (`crates/*/tests/vectors`), tested everywhere. They are fixed data: a vector changes
only by hand, together with a deliberate change of the format it pins, with the reason in the
commit.

## Never on a live host

- No `nft`, `iptables`, `ip6tables`, `ipset` writes by hand, and none from tests.
- Never `nft flush ruleset`, never `iptables-restore` without `--noflush`, never delete
  `ip filter` or `ip6 filter`.
- No edits under `/usr/local/nft-geoblock`, `/var/lib/nft-geoblock` or `/var/log/nft-geoblock`,
  no unit edits, no restarts, without the owner's explicit go.
- Never copy a deployment's database, dataset, addresses or host names into the repository.

Reading live state is fine: `nft-geoblock status --json`, `nft-geoblock doctor --json`, `nft list tables`.

## Operating it

- Health: `nft-geoblock status --json` (exit 3 when unhealthy), `nft-geoblock doctor --json` (one document:
  kernel state, drift, dataset age, lock holder, unit states, hooks, the four log files, recent
  operations, `problems[]` with machine codes).
- Policy: `nft-geoblock allow|block CC [--duration 30m|24h|7d|1w]`, `nft-geoblock remove CC`, `nft-geoblock allow-all`,
  `nft-geoblock block-all [--except CC]`, `nft-geoblock list --json [--filter TEXT]`; each writer takes
  `--allow-lockout` (see "The SSH pre-check").
- Configuration: `nft-geoblock config --json` (every setting, its value, its source; no root).
- Why a packet is treated as it is: `nft-geoblock explain <address> --json`; counters:
  `nft-geoblock counters --json`.
- Logs: `nft-geoblock logs [--json] --stream drop|access|ops|update|all --lines N [--follow]`
  (from `GEOBLOCK_LOG_DIR` only; see "Log records").
- Repair: `nft-geoblock reconcile` (add `--deep` to compare every map element, `--force-full` to
  rebuild the table). A deep mismatch is repaired by one full apply (`deep.repaired`), which is
  dumped again in the same run; when it still differs, drift is recorded and reconcile fails
  with `deep_repair_unverified` (exit 3). Exit 3 with `ok:true` means the deep check stopped on
  an error (`deep.error_code`) while the applied table verified.
- The full command, flag, error-code and exit-code reference is `docs/cli-schema.md`,
  generated by `nft-geoblock schema --markdown` (`scripts/check-docs.sh --write`); `nft-geoblock schema --json`
  is the same content as data.

Exit codes: 0 ok, 1 failed, 2 usage, 3 unhealthy, 4 busy (writer lock), 5 saved but not applied,
6 precondition. A mutation that exits 5 is stored; run `nft-geoblock reconcile` after fixing the cause.
A command that needs root refuses a non-root caller with exit 6 before it opens anything. An
`install-transaction` marker in `GEOBLOCK_VAR_DIR` blocks every writer of this tool (exit 6,
`install_transaction_pending`; the Python implementation lets some phases through), with one
exception: at boot, with the marker present and no owned table, `admin boot-restore` installs
the rescue table (when the sshd ports are known) and reports `degraded`.

## Configuration

Resolution order, later wins: built-in default, the configuration file, the `GEOBLOCK_*`
variable. The file is a strict TOML front end to the variables (`geoblock_state::config`
lowers each key into its variable; `Settings::from_map` and `Programs::from_map` resolve the
merged map), so a setting has one meaning whatever its source.

- File: `GEOBLOCK_CONFIG` when set (it must exist); else `/etc/nft-geoblock/config.toml` with
  the default state directory, else `<state dir>/config.toml` (as for the logs: pointing only
  the state directory elsewhere never reads the host's `/etc`). Absent = every default. It
  must be a regular file owned by root or the effective user, not writable by group or
  others. `config/config.toml` is the template (every key commented out with its default;
  `geoblock_state::config` tests that it says the truth).
- Keys: `protected_countries` (array of codes; at least one, none twice;
  `GEOBLOCK_PROTECTED_COUNTRIES`, comma-separated); `[dataset.sanity.<CC>]` `min_ipv4_ranges`,
  `max_ipv4_addresses` for a protected `<CC>` (`GEOBLOCK_<CC>_MIN_IPV4_THRESHOLD`,
  `GEOBLOCK_<CC>_MAX_IPV4_ADDRESSES`; only `KR` has built-in limits, 1000 and 268435456);
  `[logging] accept_log_rate`; `[reconcile] deep_interval`, `lock_timeout`; `[update]
  lock_timeout`; `[paths]` and `[programs]`, one key per path variable
  (`geoblock_state::config::KEYS` is the table).
- Strict: an unknown key, a wrong type, an invalid, repeated or missing country code, a sanity
  table of a country the file does not protect, a negative duration, an unusable rate, a
  relative path: `invalid_config` (exit 1) naming the file and the key, for every command
  that reads settings. The environment keeps the oracle's lenient fallbacks (an unusable deep
  interval or accept-log rate falls back to its default); the file never falls back.
- The units set `GEOBLOCK_VAR_DIR` and `GEOBLOCK_LOG_DIR` (their sandbox writes nowhere else),
  so the file cannot move those two for the units.
- A change of `protected_countries` is a policy change: the next reconcile applies in full
  (`protected countries changed`). A country that left the set follows its stored rule, or
  the default block.
- Error codes `dataset_kr_sanity` and `dataset_kr_ceiling` keep their names (codes never
  change); they report the sanity limits of whichever protected country failed.

## The SSH pre-check

`geoblock_ops::sshguard`. A live session is an `SSH_CONNECTION` in some process environment
whose four values are an ESTABLISHED connection in `net/tcp`/`net/tcp6`
(`geoblock_kernel::sessions`; a peer that never logged in, a stale variable and another
namespace's session are not sessions). Its source is judged as a new connection by
`verdict::decide` over the active dataset.

- Policy commands: the check runs inside the store transaction, on the rows as they would be
  committed; a refusal (`ssh_lockout`, exit 6) rolls the transaction back. Refused when the
  new shape drops a source the shape in force accepts (any source, when nothing was ever
  applied: no `active_policy_hash`).
- `reconcile`, `update`, `admin boot-restore`: checked only before an apply that enforces the
  configured protected countries for the first time (nothing ever applied, or the proof was
  compiled for another set), against the shape in force in the same way. Any other apply
  (expiry, new dataset, drift, reboot) is never held back by who is logged in. At boot a
  refusal installs nothing, not even the rescue table.
- `--allow-lockout` skips the check. The units never pass it and do not need to: their
  sandbox (capability bounding set, `ProtectProc=invisible`) cannot read other processes'
  environments, so they see no session. Enable them after a command run from a session has
  applied the table, as the README's first run does.
- Exempt: loopback sessions (a loopback source or the host's own address), static networks,
  protected countries. The dataset is loaded only when a source needs a country lookup.
- The check never selects a protected country from a session's address.
- `GEOBLOCK_PROC_DIR` (`paths.proc_dir`, default `/proc`) is where sessions are read; tests
  point it at a private directory (`geoblock_kernel::sessions::fixture`) so the sessions of
  the machine running them are never seen. `Settings::for_var_dir` does that by itself.
- `doctor`: `ssh.sessions` (source, country, verdict under the desired policy) and the
  problem `ssh_session_blocked`; `config` (the file that was read, the protected countries).

## Log records

`access.jsonl` and `drop.jsonl` hold one JSON object per line, written by syslog-ng's
`format-json` from the kernel's `KEY=VALUE` list (fields of a bracketed nested header, as in
ICMP errors, are not read; MAC, TOS, PREC, ID, WINDOW, RES, URGP, OUT, TC, FLOWLBL, TYPE, CODE,
SEQ are dropped). Key order is syslog-ng's; readers must not depend on it.

| Key | Type | Value | Absent when |
|---|---|---|---|
| `ts` | string | message time, RFC 3339 local time with numeric offset (`2026-12-03T00:42:04+09:00`) | never |
| `verdict` | string | `ACCEPT` or `DROP`, from the prefix | never |
| `cc` | string | the prefix token: a country code, `STATIC`, `OTHER`, `UNKNOWN` | never |
| `src`, `dst` | string | addresses as the kernel prints them (IPv6 in full: `2001:0db8:0000:...`) | never for IP packets |
| `sport`, `dport` | number | `SPT=`, `DPT=` | the protocol has no ports (ICMP, ICMPv6, ...) |
| `proto` | string | the first word of `PROTO=` (`TCP`, `UDP`, `ICMP`, `ICMPv6`, or a number) | never for IP packets |
| `flags` | array of strings | TCP flag words in kernel order (`CWR ECE URG ACK PSH RST SYN FIN`); IP flags such as `DF` are not included | not TCP, or no flag set |
| `iface` | string | `IN=` | `IN=` is empty |
| `len` | number | the first `LEN=` (IP length; UDP repeats the key for its own length) | never for IP packets |
| `ttl` | number | `TTL=` (IPv4) or `HOPLIMIT=` (IPv6) | never for IP packets |

```json
{"ts":"2026-12-03T00:42:04+09:00","verdict":"ACCEPT","cc":"KR","src":"192.0.2.57","sport":59248,"dst":"198.51.100.1","dport":22,"proto":"TCP","flags":["SYN"],"iface":"eth0","len":60,"ttl":50}
```

`ops.jsonl` and `update.jsonl` hold `geoblock.op.v1` events, keys in this order:
`schema`, `ts` (same convention as above; the offset comes from the system time zone, `TZ`
else `/etc/localtime`, read by `jiff`; `+00:00` when it cannot be determined), `op_id`, `seq`, `command`, `step`, `ok`, `duration_ms`,
`detail` (an object, its keys in alphabetical order; one shape per step, `StepDetail` in
`crates/geoblock-ops/src/steplog.rs`). Logging never fails a command.

`nft-geoblock logs` prints, per selected stream in the order drop, access, ops, update, the
newest `--lines` records (continuing into `<file>.1`), then with `--follow` new ones (rotation by
rename and copy-truncate are followed; a file rotated away is still read until it has been quiet
for 10 s, because its writer appends to it until it reopens; following ends, exit 0, as soon as
the reader of stdout is gone, also while the logs are quiet). Without `--json` each record is one human line, the stored
wall-clock time unconverted:

```
2026-12-03 00:42:04  ACCEPT  KR  192.0.2.57:59248 -> :22  TCP SYN
2026-12-03 00:42:08  DROP    OTHER  203.0.113.5 -> 198.51.100.1  ICMP
2026-12-03 03:00:12  update  end  ok  8123 ms  op=0123456789abcdef  {"error_code":null}
```

(an IPv6 source with a port is bracketed; the destination shows its port, or its address for a
packet without ports; an event shows `FAILED` for `ok:false` and omits an empty detail). With
`--json` each record is printed exactly as stored, one object per line, no envelope.
`--country`, `--verdict` and `--src` (a prefix of the stored `src` text) select kernel records
and hide every event. A line that is not a record of its stream (for example a pre-JSON
`drop.log` line, a cut line, an event whose `schema` is not `geoblock.op.v1`) is skipped and
counted on stderr.

## Kernel layout (layout version 1)

`table inet geoblock`, base chain `input` at `filter - 5` (after sshguard at
`filter - 10`, before iptables-nft `filter` at 0), policy accept:

1. `ct state established,related accept`
2. `ip saddr vmap @always4` / `ip6 saddr vmap @always6` (protected countries)
3. `iifname "lo" accept`
4. `ip saddr vmap @src4` / `ip6 saddr vmap @src6` (static networks, then countries)
5. `goto dflt4` / `goto dflt6`

Each target chain (`c4_<CC>`, `c6_<CC>`, `c4_STATIC`, `dflt4`, ...) is a rate-limited log
rule followed by `accept` or `drop`. Why this equals the Python rule list, and the known
differences, is in `PLAN.md` section 2.3. A dataset change replaces the whole table; a policy
change rewrites only the target chains.

Verification tiers: generation id (quick), listing fingerprint + element counts (shallow, every
minute), full element dump (deep, daily and after a full apply, about 18 s of kernel time).

Rescue: when boot cannot apply the policy and no owned table exists, `admin boot-restore`
installs a rescue table that accepts established, `lo`, the static networks (private,
Cloudflare) and the sshd ports. It does so only when the sshd ports are known; when they are
not, boot installs nothing and fails, leaving the kernel open, as the Python implementation
does.

## Where each concern lives

| Concern | Path |
|---|---|
| Domain types, time, canonical JSON, Python-compatible formatting | `crates/geoblock-core/src/{country,action,net,time,duration,canon,pytext}.rs` |
| Effective rules, policy shape, policy hash | `crates/geoblock-core/src/policy/` |
| Reference verdict model (the specification) | `crates/geoblock-core/src/verdict.rs` |
| Interval flattening, table plan, nft script text | `crates/geoblock-core/src/compile/` |
| Script type and owned-table validation | `crates/geoblock-core/src/script.rs` |
| Kernel log record (JSONL) | `crates/geoblock-core/src/logline.rs` |
| Paths and knobs from the environment | `crates/geoblock-state/src/settings.rs` |
| Configuration file (location, strict parsing, lowering into variables) | `crates/geoblock-state/src/config.rs`; the template `config/config.toml` |
| Live SSH sessions; the SSH pre-check | `crates/geoblock-kernel/src/sessions.rs`; `crates/geoblock-ops/src/sshguard.rs` |
| SQLite store, writer lock, operation log | `crates/geoblock-state/src/{store,lock,oplog}.rs` |
| Dataset bundles, publication journal, fetch, MMDB conversion | `crates/geoblock-dataset/src/` |
| Running nft, netlink reads, verification, foreign view | `crates/geoblock-kernel/src/{nft,verify,foreign}.rs`, `crates/geoblock-kernel/src/netlink/` |
| Tier decision (pure), apply, reconcile, boot, update, doctor | `crates/geoblock-ops/src/` |
| Arguments, envelope, exit codes, commands, log reading and following, schema | `crates/nft-geoblock/src/` |
| Namespace suites | `tests/netns/` |
| Units and log pipeline configuration | `config/` (syslog-ng snippet tested by `tests/syslog-ng/run.sh`; unit sandbox and limits by `tests/systemd/run.sh`, timeouts by `geoblock_ops::unit_limits`; the README's install and first run on a fresh host by `tests/install/run.sh`) |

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
  commented line in `config/config.toml`, a row in the README table. The tests of
  `geoblock_state::config` and `geoblock_ops::config` fail when one of them is missing.
- A new error: add a variant to that crate's error enum and to its `Code` enum (`as_str` text,
  `ALL`); the compiler then asks for its class in `geoblock_ops::Code::class`. The schema test
  and `docs/cli-schema.md` (`scripts/check-docs.sh --write`) pick it up.
- A change to rule text or layout: bump `LAYOUT_VERSION` in `geoblock_core::script` when the set of
  objects changes, re-bless the goldens (`GEOBLOCK_BLESS=1 cargo +1.100.1 test -p geoblock-core --test golden`),
  run `scripts/check.sh --netns`. Kernel log prefixes (`GEOBLOCK-ACCEPT-<TOKEN>: `,
  `GEOBLOCK-DROP-<TOKEN>: `) and rate limits are a contract with the log analysis tool: do not
  change them.
- A change to a unit file (`config/systemd/`): run `tests/systemd/run.sh` as root, with
  `--dataset <full-size bundle>` when memory is concerned and `--online-update` when the update
  unit's sandbox is. It runs each unit's command under the unit's own directives in a
  throw-away network namespace with a private state directory, so it is safe on a host that
  runs the tool; it is not part of `scripts/check.sh` (root and systemd). A longer timeout in
  the code needs a longer `TimeoutStartSec` (`cargo test -p geoblock-ops unit_limits`).
- A change to the README's install or first-run steps, to a unit's `[Unit]` or `[Install]`
  section, to the syslog-ng snippet, the logrotate file or the configuration template: run
  `tests/install/run.sh` as root.
  It follows the README on a fresh Debian container booted with systemd (its own network
  namespace, not privileged, `/proc/sys` read-only), downloads the real dataset, enables the
  units, sends kernel-format lines through the log pipeline, rotates, and restarts the
  container to see the boot unit apply the table. It is not part of `scripts/check.sh`
  (root, Docker and a network).
- A change to JSON output: additive fields only within `geoblock.v1`; re-bless
  `crates/nft-geoblock/tests/golden/`.
- The compatibility vectors (`crates/*/tests/vectors`) are never regenerated: see "Namespace
  suites".
- Git and release rules: `CONTRIBUTING.md`. Design record: `PLAN.md`.
