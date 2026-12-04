# PLAN: nft-geoblock, a country-based inbound filter on native nftables, in Rust (3.0)

Status: plan of record of the 3.0 rewrite. Readers and maintainers are AI agents.
The Python 2.1.0 implementation (the legacy tool this work replaced; its sources are not part
of this repository) is the behavioural oracle.

## 0. Premises

1. Operated and maintained by agents: CLI only, no TUI, bare `nft-geoblock` prints help.
2. Every command has `--json` (stable versioned envelope), stable error codes, documented exit codes.
3. Everything the old TUI did is a subcommand.
4. Operation log as JSON lines. Kernel LOG prefix tokens, levels and rate limits are unchanged
   (the prefix word is `GEOBLOCK-` instead of `GEOIP-`, section 11).
5. Invariants live in types and tests.
6. Small modules with contract comments, explicit error enums, deterministic ordering,
   `unsafe` forbidden, clippy warnings are errors.
7. `AGENTS.md` is the primary document.
8. Same policy + same dataset => same per-packet verdict as the Python implementation.
9. Rust pinned to exactly 1.100.1, edition 2024.

## 1. Facts this plan relies on (checked 2026-12-02)

- The host's `ip filter INPUT` and `ip6 filter INPUT` chains have policy ACCEPT and no rule
  that drops. A packet this tool accepts is therefore accepted by the host, and one it drops is
  dropped. `doctor` reports any rule in those chains as a warning (`foreign_input_rule`).
- Input hooks today: `sshguard` and `friends_sandbox` at `filter - 10`, iptables-nft `filter` at 0.
- Dataset: 251 countries, about 0.60 M IPv4 and 0.81 M IPv6 CIDRs.
- Measured in a throwaway namespace (nft 1.1.7, kernel 7.3): atomic full replace of a table with two
  interval verdict maps and 504 chains: 10.9 s before range merging, 5.5 s after (the `nft`
  process peaks at about 620 MB); rewrite of all 504 policy
  chains in one transaction: 0.16 s; `nft -s -t list table`: 0.01 s (elements omitted).
- `nft list`/`nft -j` of the map elements is unusable (10 s to 60 s); elements are read over netlink.
- `nf_log_all_netns=0` on the host and is not changed: tests prove log behaviour with rule counters.
- nftables: `drop` is final across base chains, `accept` ends only the current base chain.
- Python 3.14 is on the host, so the Python implementation runs as the oracle in a namespace.

## 2. Kernel design

### 2.1 Ownership

The tool owns exactly one nftables object: `table inet geoblock`. It never names another
table in a write.

### 2.2 Table layout

```
table inet geoblock {
  set acc4 { type ipv4_addr . inet_service; flags dynamic,timeout; timeout 1m; size 65536; }
  set acc6 { type ipv6_addr . inet_service; flags dynamic,timeout; timeout 1m; size 65536; }
  map always4 { type ipv4_addr : verdict; flags interval; elements = { <KR ranges> : goto c4_KR } }
  map always6 { ... }
  map src4 { type ipv4_addr : verdict; flags interval; elements = { <range> : goto c4_<TARGET>, ... } }
  map src6 { ... }
  chain c4_<CC> / c6_<CC> / c4_STATIC / c6_STATIC / dflt4 / dflt6 { <log rule>; <verdict rule> }
  chain input {
    type filter hook input priority filter - 5; policy accept;
    ct state established,related accept comment "nft-geoblock:dataset=<sha256> layout=1"
    ip saddr vmap @always4
    ip6 saddr vmap @always6
    iifname "lo" accept
    ip saddr vmap @src4
    ip6 saddr vmap @src6
    meta nfproto ipv4 goto dflt4
    goto dflt6
  }
}
```

Rule bodies (family 4 shown; family 6 uses `ip6 daddr != ff00::/8`, `ip6 saddr`, `acc6`):

- accept chain (`c4_KR`, `c4_STATIC`, an allowed country, or `dflt4` when the default is accept):
  `ip daddr != 224.0.0.0/4 ct state new update @acc4 { ip saddr . th sport limit rate <ACCEPT_LOG_RATE> burst 1 packets } counter log prefix "GEOBLOCK-ACCEPT-<TOKEN>: " level info`
  then `counter accept`
- drop chain (a blocked country, or `dflt4` when the default is drop):
  `limit rate 30/minute burst 10 packets counter log prefix "GEOBLOCK-DROP-<TOKEN>: "` then `counter drop`
- the verdict rule of `dflt4`/`dflt6` carries `comment "nft-geoblock:policy=<64hex> family=<4|6>"`.

Tokens: the country code, `STATIC`, `OTHER` (default accept), `UNKNOWN` (default drop).

### 2.3 Mapping from the Python rule list (why verdicts are equal)

Python order per family: always-allowed (KR) log+accept, established/related accept, `lo` accept,
static networks (private then Cloudflare) log+accept, country sets sorted by code, default.

- Established/related first: the KR accept-log requires `ct state new`, so an established packet
  from KR is accepted without a log in both orders. Verdict and log are unchanged.
- `always` maps before `lo`, `lo` before `src` maps: identical to Python.
- `src` maps are a flattened, disjoint, merged interval map with precedence
  `STATIC > participating countries by ascending code`, which is first-match over Python's order.
- Shape: `allowed = protected ∪ {allow rules}`, `blocked = catalog − allowed`; if
  `|allowed| <= |blocked|` the default is drop and every catalog country participates, otherwise
  the default is accept and only protected + blocked countries participate. A non-participating
  country logs as `OTHER`, as in Python.
- When no two countries overlap (always true for MMDB-derived data) the `src` maps contain every
  country and do not depend on the policy; a non-participant's chain is rendered with the default
  (`OTHER`) body. When countries overlap, only participants are in the map and every policy change
  is a full apply (`TablePlan::map_depends_on_policy`).
  Considered and rejected: making cross-country overlap a dataset validation error. It is
  simpler, but the oracle accepts such datasets (first matching rule wins), so refusing them
  would break premise 8; the participant rule plus the linear reference model reproduces it.
- A country with no range in a family has no chain and no element in that family.
- Per-family chains keep Python's per-family rate-limit buckets. `acc4`/`acc6` reproduce the
  hashlimit tables `gfwacc4`/`gfwacc6` (key source address + source port, 1 per minute, burst 1,
  65536 entries, idle expiry equal to the rate period).
- Known, accepted differences (documented in AGENTS.md, covered by tests where observable):
  for port-less protocols the dedup key uses the first two transport bytes instead of zero;
  rules carry counters; the hook is a separate base chain at `filter - 5` instead of a jump at
  INPUT position 1; a full apply resets `acc4`/`acc6`; when `acc4`/`acc6` is full the accept
  log is skipped and the packet is still accepted, where the Python rule would drop it; a packet
  whose transport header cannot be read is accepted without an accept log line.
- Only INPUT is filtered, as today. Docker-published ports stay outside the policy (not a goal).

### 2.4 Transactions

All writes go through `nft -f -` with a script produced by `geoblock-core::compile::render`:

- full: `add table inet geoblock` / `delete table inet geoblock` / `table inet geoblock { ... }`
  in one file, hence one atomic kernel transaction. Used for first apply, dataset change,
  drift, layout change, a changed accept-log rate (`GEOBLOCK_ACCEPT_LOG_RATE`), overlapping
  datasets, and after a policy apply that was not the only commit since the generation id was
  read.
- policy: for every policy chain `flush chain` + `add rule` in one transaction. Maps untouched.
- rescue (boot only, when no policy can be built): the same table with one chain: established,
  `lo`, private + Cloudflare sources, `tcp dport { <sshd ports> }`, counter drop. No logs.
  It is installed only when the sshd ports are known; when they are not, boot installs nothing
  and fails (the kernel stays open, as with the Python implementation). Its `nft -f` runs with
  a 30 s timeout (the table is tiny), so a boot that ends in the rescue, after a full apply that
  ran into its 120 s timeout, stays within 340 s of step timeouts plus the dataset load and
  compile, well below the boot unit's `TimeoutStartSec=780s` (section 10).
- delete: `delete table inet geoblock` (tests only).

There is no intermediate state: the kernel switches generations atomically. The SSH invariant is
therefore a property of each generated table: every variant accepts established, `lo`, and either
the protected country (full) or the management ports (rescue). The compiler refuses a dataset in
which a protected country lacks ranges in either family.

### 2.5 Verification tiers

- quick: netlink `NFT_MSG_GETGEN`; if the generation id equals the recorded one, the recorded
  boot id (`/proc/sys/kernel/random/boot_id`) and network-namespace inode also match (a generation
  id is unique only per boot and namespace), and the recorded proof matches the desired policy
  hash and dataset, the kernel is unchanged.
- shallow: `nft -s -t list table inet geoblock`; its SHA-256 must equal the fingerprint
  recorded right after the last apply, and the dataset and policy markers must match. That
  recording reads the generation id after the apply, then the listing and the counts, then the
  generation id again; when it moved, the read-back is repeated once and then the apply fails
  without a proof, so a listing is never recorded under a generation it does not belong to. The
  fingerprint is of the kernel's own listing, so an nftables upgrade causes one re-apply, not a loop.
  The shallow tier also compares the element count the kernel reports for each map with the
  count recorded after the apply (the analogue of the oracle's `ipset list -t` check).
- deep: netlink dump of `always4/6` and `src4/6`, reconstructed to intervals and compared (count and
  SHA-256) with the compiled plan. A dump of the full maps costs about 18 s of kernel CPU
  (measured with merged intervals: 7.4 s for 363 k IPv4 and 11.1 s for 370 k IPv6), so it
  runs without the writer lock, once after a full apply and then when the last deep proof is
  older than `GEOBLOCK_RECONCILE_DEEP_INTERVAL` (default 86400 s), or on `doctor --deep` /
  `reconcile --deep`. A generation change during the dump only marks it interrupted: a dump
  whose digest equals the plan is accepted as is, and only a mismatching interrupted dump is
  retried. A map whose elements are not a valid interval map (a catch-all element, a
  non-verdict value, inconsistent intervals) counts as a mismatch, retried like any other when
  its dump was interrupted; a reply that cannot be decoded at all (overrun, unexpected message,
  truncation) is a dump failure. The proof is updated under
  the lock afterwards, and only if it still describes the same apply: a match stamps `deep_at`;
  a mismatch records drift, drops the proof and runs one full apply (`deep.repaired`); when that
  apply fails, the drift record stays, with the apply failure as `last_error`. The repaired table
  is dumped again in the same run (without the lock): a match stamps `deep_at`; a table that
  still differs records drift, drops the proof and fails the run with `deep_repair_unverified`
  (exit 3), so a repair that does not hold is never reported as success and is not repeated
  silently. A failure
  of the dump, the lock, the recording or the repair never discards the phase-1 result: it is
  reported in `deep.error_code` and `reconcile` exits 3. Considered and rejected: splitting the maps into shards to make dumps fast; it
  adds a second lookup to the packet path for a verification-only gain.

States: `healthy`, `drift` (table present, differs), `unattached` (table absent), `rescue`,
`unknown` (kernel unreadable, or a table whose markers match but no verified apply is
recorded: markers alone never prove `healthy`). `runtime_state.firewall_status` keeps Python's vocabulary
(`healthy|unattached|drift|unknown`); `rescue` is stored as `drift` with a detail string.

## 3. CLI surface

Binary: `nft-geoblock`. Global flag: `--json`. Bare `nft-geoblock` prints help, exit 0; `help`, `version`
and `schema` never read the environment. A command that needs root refuses a non-root caller
with `not_root` (exit 6) before anything is opened.

| Command | Purpose |
|---|---|
| `status` | policy counts, revision, dataset, shallow kernel state |
| `doctor [--deep]` | one document: version, table fingerprint, drift, dataset age, lock holder, unit states, foreign tables, hook order, sshd ports, log pipeline (the four log files and the syslog-ng snippet), last operations |
| `list [--filter TEXT] [--action allow\|block] [--kind default\|permanent\|override]` | countries with effective action, kind, expiry, counts, names; filter matches code or name |
| `allow CC [--duration D] [--reason T]`, `block CC [--duration D] [--reason T]` | permanent, or temporary with `--duration` (`Nm|Nh|Nd|Nw`); `--reason` needs `--duration` |
| `remove CC [--keep-overrides]` | drop the permanent rule and, unless kept, overrides |
| `allow-all`, `block-all [--except CC]...` | bulk policies; protected countries stay allowed |
| `explain IP` | country, matched rule, verdict and log prefix for a source address (pure) |
| `counters [--nonzero]` | per-chain packet counters from the kernel |
| `render [--full\|--policy] [--include-script]`, `check` | print the nft script; validate it with `nft -c` (a rejected script is `data.ok=false` with nft's stderr, exit 3) |
| `reconcile [--deep] [--force-full]` | expire overrides, verify, apply what is needed; exit 3 when the deep check stopped on an error (`deep.error_code`) |
| `update [--no-apply] [--url URL]` | fetch, validate and publish a dataset, then reconcile |
| `logs [--stream drop\|access\|ops\|update\|all] [--lines N] [--follow] [--country CC] [--verdict V] [--src PREFIX] [--since-start]` | kernel log records and operation events, one human line each; `--json`: the stored JSON objects |
| `schema` | machine-readable list of commands, flags, error codes, exit codes, schema versions |
| `version` | version, toolchain, layout version |
| `help [COMMAND]...` | help for `nft-geoblock` or one command (also `--help`, `-h`) |
| `admin boot-restore`, `admin recover-publication`, `admin migrate-db`, `admin probe-tcp`, `admin foreign-view` | boot path and support commands |

Envelope (`--json`, one document on stdout; `logs` emits the stored objects, one per line, instead):

```json
{"schema":"geoblock.v1","command":"allow","ok":true,"data":{...}}
{"schema":"geoblock.v1","command":"allow","ok":false,"error":{"code":"protected_country","message":"KR is always allowed","exit_code":2,"detail":{}}}
```

Mutations return `revision_old`, `revision_new`, `policy_hash_old`, `policy_hash_new`, `changed`,
`apply {mode: none|policy|full, duration_ms, kernel_state}`, and the affected countries.
Without `--json`: short `key: value` lines on stdout, errors as `error[<code>]: <message>` on stderr.

Exit codes (tested, listed by `nft-geoblock schema`):

| Code | Meaning |
|---|---|
| 0 | success |
| 1 | operation failed (I/O, kernel, network) |
| 2 | usage or validation error (unknown flag, bad country, bad duration, protected country, refused fetch URL) |
| 3 | unhealthy: the `status`/`doctor`/`check` report says unhealthy or the `reconcile` deep check stopped on an error (the document is still `ok:true`), or an apply left a table that does not verify (`kernel_unhealthy`) |
| 4 | busy: writer lock held by another process |
| 5 | a policy change or a published dataset was saved but its apply or verification failed |
| 6 | precondition: missing database or dataset, not root, installer transaction pending, a change refused by the SSH pre-check (section 12) |

Error codes are lower snake case, unique, defined in one enum per crate with `code()`, and listed
by `nft-geoblock schema`. A test asserts the documented table equals the code.

## 4. State compatibility

Unchanged formats, written and read by both implementations (paths under `GEOBLOCK_VAR_DIR`,
default `/var/lib/nft-geoblock`; the Python implementation keeps `GEOIP_VAR_DIR`, default
`/var/lib/geoip-firewall`, and names the database `geoip-rules.db`):

- `rules.db`: SQLite, WAL, `user_version=1`, tables `countries`, `policies`, `overrides`,
  `runtime_state`, `policy_revision` exactly as the oracle's `store.py`. Protected countries
  are materialised as `allow` rows. `runtime_state.value` is JSON text with sorted keys.
  Keys written by Rust: `firewall_status`, `firewall_detail`, `active_policy_hash`,
  `expired_overrides`, `last_error`, `catalog_identity`, `dataset_freshness` (Python meanings),
  and the new `nft_proof` `{at, genid, boot_id, netns_inode, dataset_sha256, policy_hash, fingerprint, elements {always4,
  always6, src4, src6: {count, sha256}}, kernel_counts, deep_at, layout, overlap_free,
  accept_log_rate}`. Python's `deep_proof`,
  `active_chains`, `active_sets` are left untouched.
- `datasets/<sha256>/country-ranges.json` and `dataset-meta.json`, `dataset-current` symlink
  (relative target), `dataset-publication.json` journal: byte-compatible, including the canonical
  JSON used for `sha256`, `catalog_identity` and the policy hash (Python `json.dumps` with
  `sort_keys`, `separators=(",",":")`, `ensure_ascii`). Addresses are printed as Python's
  `ipaddress` prints them.
- Modes: directories this tool creates (the state directory, `datasets/`, `candidates/`) are
  0700, the log directory 0750, and a new database is 0600 (its WAL and SHM files too);
  existing modes are kept, so the Python implementation, running as root, still reads them.
- `locks/maintenance.lock`: the same `flock` and owner JSON line, so Python and Rust exclude each other.
  A present `install-transaction` marker blocks every writer of this tool
  (`install_transaction_pending`; the Python implementation lets some phases through), except
  `admin boot-restore` when no owned table exists: it installs the rescue table (when the sshd
  ports are known) and reports `degraded`.
- Dataset fetch: `https://` only, with no proxy and https-only redirects (plain `http://` only to
  a loopback IP literal, for tests); anything else is `fetch_url_refused` (usage, exit 2) before
  any request.
  The download is capped at 64 MiB compressed and 256 MiB decompressed (`fetch_too_large`) and
  one MMDB conversion at 32,000,000 tree positions (networks with and without data, IPv4
  aliases included) and 6,000,000 networks with data (`mmdb_too_many_networks`). A publish is
  refused (`dataset_kr_ceiling`) when the protected country's distinct IPv4 address count exceeds
  `GEOBLOCK_KR_MAX_IPV4_ADDRESSES` (default 268435456).
- Kernel log lines: prefix `GEOBLOCK-(ACCEPT|DROP)-<TOKEN>: ` (the Python implementation's
  `GEOIP-` word replaced; tokens, levels and rate limits unchanged), plain `log` (printk), no log
  flags, accept at level info, drop at the default level. Unit names are new (section 11).
- Log layout (new in 3.0; the Python paths are neither reused nor removed): every log lives in one directory,
  `GEOBLOCK_LOG_DIR` (default `/var/log/nft-geoblock` when the state directory is the default
  one, `<state dir>/logs` for any other state directory, so a test or harness that only moves
  the state directory never writes under the host's `/var/log`; the units set both
  explicitly), root:root 0750, created by the units
  (`LogsDirectory=nft-geoblock`, `LogsDirectoryMode=0750`), by syslog-ng (`create-dirs`,
  `dir-perm(0750)`) or by the tool when missing. Every file is JSON Lines with `ts` in RFC 3339
  local time with numeric offset (record schema: AGENTS.md, "Log records"):
  `access.jsonl` and `drop.jsonl` (root:root 0640, one object per kernel log line, built by
  syslog-ng's own parsers and `format-json` in `config/syslog-ng-nft-geoblock.conf`, tested
  against a private syslog-ng by `tests/syslog-ng/run.sh`, rotated daily to `<file>.1` then
  `<file>.N.gz` by `config/logrotate-nft-geoblock`), `ops.jsonl` (+ `.1`, 0600,
  `GEOBLOCK_OPS_LOG_FILE`, self-rotated at 8 MiB: every command except `update`) and
  `update.jsonl` (+ `.1`, 0600, `GEOBLOCK_UPDATE_LOG_FILE`, self-rotated at 8 MiB: the update's
  steps, check, download, convert, encode, publish, and the reconcile it triggers). The local
  offset of `ts` comes from the system time zone (`TZ`, else `/etc/localtime`) through `jiff`,
  `+00:00` when it cannot be determined. `GEOIP_IPTABLES_LOG_DIR` and `GEOIP_UPDATE_LOG_FILE`
  are not read; `nft-geoblock logs` reads the new directory only; the Python implementation's
  files (`/var/log/iptables/`, `logs/geoip-update.log`) are never deleted.

The policy hash is the Python function (`desired_policy_hash`), so `active_policy_hash` and the
kernel marker are comparable across implementations.

## 5. Code layout

Cargo workspace (virtual manifest at the root, `resolver = "3"`, edition 2024,
`rust-version = "1.100.1"`, `rust-toolchain.toml` pins `1.100.1` with `rustfmt`, `clippy`).
Crate boundaries are the layering rules; the compiler enforces them.

| Crate | Owns | May not |
|---|---|---|
| `crates/geoblock-core` | domain types, time, duration, country names, canonical JSON, policy shape and hash, reference verdict model, interval compiler, nft script renderer, kernel log record type | do I/O, read the clock or the environment |
| `crates/geoblock-state` | `Settings` (every path and knob from env), SQLite store, writer lock, runtime-state keys, operation log | spawn processes, touch the kernel |
| `crates/geoblock-dataset` | bundle load/validate, canonical encode, publication journal and pointer swap, recovery, MMDB conversion, HTTP fetch | touch the kernel |
| `crates/geoblock-kernel` | program paths (`Programs`, from `GEOBLOCK_NFT` etc.), process runner, `nft` wrapper bound to the owned table, netlink (generation id, element dump), verification, foreign view, `sshd -T`, systemd unit state (read only), namespace check | open the database |
| `crates/geoblock-ops` | orchestration over the crates above: desired state, apply (full, policy, rescue), reconcile tiers, mutate-and-apply, status, doctor, boot restore, update | parse arguments, print, or exit |
| `crates/nft-geoblock` (bin `nft-geoblock`) | argument parser, JSON envelope, exit codes, one module per command, log following, schema | contain policy, kernel or orchestration logic of its own |

Rules for every source file:

- starts with a contract comment: `//! Contract:` inputs, outputs, invariants, must-not.
- `#![forbid(unsafe_code)]` in every crate; workspace lints: `clippy::all`, `clippy::pedantic`
  selections as errors, `warnings` denied in `scripts/check.sh` and CI.
- errors: one explicit `enum` per crate (`CoreError`, `StateError`, `DatasetError`,
  `KernelError`, `OpsError`, `CliError`), hand-written `Display`, `code() -> &'static str`; no `anyhow`,
  no `thiserror`, no `Box<dyn Error>`.
- no `dyn Trait` or generic strategy injection for control flow; side effects are reached through
  concrete structs that take `&Settings`. Tests substitute programs by path (`GEOBLOCK_NFT`, ...) or
  run in a namespace.
- deterministic output: `BTreeMap`/sorted vectors; never iterate a `HashMap` into output.
- macros: `serde` derives for data shapes and the test-only `proptest!` are allowed; no macro
  that hides control flow, no `clap` derive (arguments are parsed with `lexopt` in one explicit `match`).
- dependencies (minimal, all pinned by `Cargo.lock`): `serde`, `serde_json`, `sha2`, `rusqlite`
  (`bundled`), `rustix` (geoblock-state: symlink-free opens, owner checks, monotonic clock), `jiff`
  (geoblock-state: the local UTC offset of log timestamps), `lexopt`,
  `ureq`, `flate2`, `maxminddb`, `netlink-sys`, `socket2` (geoblock-kernel: netlink socket options,
  TCP probe); dev: `proptest`.

Rust 1.100.1 usage (from the release notes 1.85 to 1.100.1, read 2026-12-02):

- edition 2024, `resolver = "3"`, `[workspace.lints]` with `lints.workspace = true` in members,
  `rustfmt.toml` with `style_edition = "2024"`.
- std file locking (`File::lock`, `try_lock` with `TryLockError::WouldBlock`, 1.89) for the
  writer lock; no `fs2`/`libc`.
- let chains (1.88) and `if let` match guards (1.95) where they flatten nesting; `strict_*`
  integer operations (1.91) or `checked_*` for address arithmetic, never wrapping by accident;
  `is_multiple_of`, `Duration::from_mins` (1.91), `Ipv4Addr::from_octets`/`Ipv6Addr::from_octets`
  (1.91), `u32::from(Ipv4Addr)`/`to_bits`, `Vec::extract_if`, `Path::file_prefix`,
  `fmt::from_fn` (1.93), `Result::flatten` (1.89), `assert_matches!` (1.96).
- avoided: `std::i32::MAX`-style legacy modules, `std::char` free functions, `env::set_var`
  (unsafe in 2024; configuration is passed as a `Settings` value, never by mutating the
  environment), `static mut`, mixed lifetime elision styles (`mismatched_lifetime_syntaxes`).
- `!` is a stable type (1.100) and never-type fallback is `!`: annotate `()` where inference
  could otherwise pick `!`.

Invariants as types:

- `OwnedTable` is the only way to build an nft write; scripts are `NftScript` values produced by
  `render_*`; `nft::apply` accepts only `NftScript`. A test parses every rendered script and
  rejects any command that names another table or `flush ruleset`.
- `BlockableCountry::new` fails for a protected country; `Mutation::Block*` takes `BlockableCountry`.
  `EffectiveRules` forces protected countries to allow regardless of stored rows.
- `TablePlan` cannot be built without ranges for every protected country in both families.
- Kernel-changing test entry points call `netns::require_private()` first (compares
  `/proc/self/ns/net` with `/proc/1/ns/net`), exit 6 otherwise.

## 6. Tests and the one verifying command

`scripts/check.sh` runs, in order, and prints one JSON summary line
(`{"check":"nft-geoblock","ok":bool,"steps":[{"name","ok","seconds"}]}`), exit non-zero on any failure:
`cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`,
`cargo test --workspace`, the syslog-ng snippet against a private syslog-ng
(`tests/syslog-ng/run.sh`), golden freshness, docs/schema consistency, secret/host-data scan of the
tree. `scripts/check.sh --netns` adds the namespace suites (root required).

- unit tests per module; property tests (`proptest`): interval flatten/merge equals the linear
  reference model for random overlapping datasets, policies and addresses (including range
  edges, `0.0.0.0`, `255.255.255.255`, `::`, all-ones); canonical JSON; time round-trips;
  protected countries are never blocked for any stored rows.
- golden tests: every script variant (`full` drop-default, `full` accept-default, overlapping
  dataset, `policy`, `rescue`, `delete`) and every JSON envelope, under `tests/golden/`;
  `GEOBLOCK_BLESS=1` rewrites them. `nft -c` validates each golden script when `nft` is present.
- compatibility vectors (`crates/*/tests/vectors`): policy hash, dataset hash and bytes, catalog
  identity, bundle validation, MMDB conversion, address and time formatting, database schema
  and runtime values, as recorded from the oracle. They are fixed data: the oracle cannot be
  run any more, so a vector changes only by hand, together with a deliberate change of the
  format it pins.
- namespace suites (`tests/netns/`, each in a fresh `unshare --net --mount` and refusing the host
  namespace; none needs the oracle):
  1. `kernel`: netlink dumps, fingerprints and verification of the owned table against the real
     kernel; the foreign view (a DOCKER-like chain with FORWARD rules in `ip filter`, an
     sshguard-like table and an extra table) stays byte-identical while the owned table changes.
  2. `ops`: drift drills (rule deleted, chain flushed, element swapped with equal count, table
     deleted, foreign rule added) heal on the expected tier; expiry, dataset change, a failing
     `nft`, interleaved commits, the boot rescue; verdicts proven with real connections.
  3. `availability`: a prober connects to the management port from a protected-country source
     every 20 ms through full apply, policy change, dataset change and drift repair: zero failures.
  4. `cli`: the binary end to end, including the boot path.
- `cargo test` alone never changes a kernel: namespace suites run only with `GEOBLOCK_NETNS_TESTS=1`.

## 7. Git rules (also written to CONTRIBUTING.md)

- `main` is always releasable; no direct pushes, no force-push, no history rewrite.
- Branches: `feat/<topic>`, `fix/<topic>`, `docs/<topic>`, `chore/<topic>`, `test/<topic>`.
- Commits: Conventional Commits `type(scope): subject` (`feat|fix|docs|test|refactor|chore|ci|build`),
  scope = crate or area; imperative, lower case, no trailing period; body says why and names
  the invariant or test. One logical change per commit; generated goldens go with the change
  that causes them; no work-in-progress commits on a PR branch at merge time.
- Before every push: `scripts/check.sh` clean. Before a PR that changes `geoblock-kernel`,
  `geoblock-core::compile`, `geoblock-ops` or `tests/netns`: `scripts/check.sh --netns`
  clean. Fixes that need isolation are developed in git worktrees under `target/wt/` and reach
  the branch by cherry-pick.
- PRs: title is a Conventional Commit subject; body lists what changed, how it was verified
  (commands and results), and the line "Merging does not deploy". Merge by merge commit when
  every commit is clean, otherwise squash. The author may merge when CI is green and the
  required local suites passed. Branch deleted after merge.
- Releases: SemVer tags `vX.Y.Z` on `main`, annotated; pre-releases `vX.Y.Z-rc.N`.
- Never commit: secrets, dataset bundles, databases, real addresses or host names of any
  deployment (examples use `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`),
  anything under `target/`.
- CI (`.github/workflows/ci.yml`): `scripts/check.sh` on push and PR with the pinned toolchain;
  actions pinned to commit SHAs, checkout without persisted credentials.
  No automated dependency-update service: a dependency or action changes only by an ordinary
  commit under these rules.

## 8. Documentation

- `AGENTS.md`: what the tool owns, invariants and where each is enforced, the verifying command,
  namespace suites, what must not be touched on a live host, map of concerns to files, error and
  exit codes, how to change the layout or the JSON schema.
- `README.md` and `CONTRIBUTING.md`: short, point to `AGENTS.md`.
- `docs/cli-schema.md` (generated from `nft-geoblock schema`, checked by a test).
- Removed: every Python-era file and text (`src/geoip_firewall`, `tests/` Python suites,
  `install.sh`, `pyproject.toml`, `uv.lock`, the old README).

## 9. Work breakdown

Wave 0 (lead): workspace scaffold, shared types and signatures that other crates compile against.
Wave 1 (parallel, one owner per crate): `geoblock-core`; `geoblock-state`; `geoblock-dataset`; `geoblock-kernel`;
log parsing and following.
Wave 2 (parallel): orchestration + CLI commands; namespace suites; documents, CI,
`scripts/check.sh`, unit files.
Wave 3: independent review (correctness, security, invariants), fixes, second review pass on the
fixes, PR, merge.

## 10. Open risks

- The element dump is slow in the kernel (about 18 s for the full maps) and is therefore a daily
  tier; the per-minute tier relies on the listing fingerprint and the kernel's element counts.
- The MMDB conversion reproduces Python's output byte for byte: converting the month file behind
  the deployed dataset gave the same dataset hash (`crates/geoblock-dataset/examples/parity.rs`).
- A full apply takes several seconds and several hundred MB in the `nft` process: a unit's
  cgroup peaks at about 930 MB with the full dataset (the tool, `nft` and the new table's
  kernel memory; `tests/systemd/run.sh --dataset <bundle>`), against `MemoryMax=2G`. A unit
  that reaches the limit loses its `nft` before the transaction commits: the table stays the
  old one (at boot: the rescue path).
- Unit limits (`TimeoutStartSec`) against the worst-case sum of the tool's own timeouts (nft apply 120 s,
  rescue apply 30 s, nft listing 30 s, `sshd -T` 30 s, one netlink request 10 s, writer lock
  30 s, 300 s for update, HTTP HEAD 30 s and GET 300 s; an element dump has only the 10 s
  silence bound per receive and takes about 18 s, so dumps are not in the sums, nor are the
  dataset load, compile and conversion or SQLite busy waits. A read-back after a full apply is
  generation id, listing, four element counts, generation id = 90 s, after a policy apply
  (no counts) 50 s, and each runs once more when the generation moved; the shallow check is a
  listing and four counts = 70 s; a failed phase 1 ends with one observation listing, 30 s).
  Phase 1 after its lock, on its longest path (generation id 10 + shallow check 70 + policy
  apply 120 + read-back 50 + full apply after an interleaved commit 120 + read-back 90), is
  460 s, 600 s with both read-backs repeated, 630 s when it then fails:
  - boot, 780 s: the rescue path after a full apply that did not commit is presence listing
    30 + lock 30 + generation id 10 + apply 120 + observation 30 + presence 30 + `sshd -T` 30 +
    rescue apply 30 + rescue listing 30 = 340 s, plus loading and compiling the dataset, so it
    fits. A committed apply reaches the rescue only when something else deletes the table
    before its read-back (generation id and listing, +40 s = 380 s). With
    the table absent, a committed apply whose read-back runs twice is 30 + 30 + 10 + 120 + 180
    = 370 s (430 s when it then fails: observation and presence); with the table present, boot
    is presence 30 + lock 30 + phase 1 = 520 s (660 s, 690 s).
  - reconcile, 1200 s: lock 30 + phase 1 = 490 s (630 s with both read-backs repeated, 660 s
    when it then fails). A deep mismatch adds lock 30 + the repair's
    generation id 10 + full apply 120 + read-back 90 + lock 30 = 770 s, plus two element dumps;
    with every read-back repeated (or a repair that fails after them) up to 1000 s.
  - update, 1800 s: recovery lock 300 + HEAD 30 + GET 300 + publication lock 300 + the
    fallback phase 1 under that lock after a failed publication 460 = 1390 s (1530 s with
    read-back reruns, 1560 s when it then fails). A busy lock or a pending install transaction
    ends the run at once (exit 4 or 6), without a fallback reconcile.
  Every limit is above the worst-case sum of its command plus an allowance for the work no
  timeout bounds (60 s; 120 s more for the two dumps of a deep repair): the test
  `geoblock_ops::unit_limits` computes the sums from the constants and reads the unit files, so
  a longer timeout in the code fails until the unit follows. A systemd kill would still be
  safe: an nft transaction is atomic (the table is the old or the new
  one), the kernel releases the `flock` with the process, and a proof is written only after
  verification, so the next run re-verifies (a killed update's candidate files are removed by a
  later update once older than an hour).

## 11. Names

The tool was first called geoip-firewall (CLI `geoip`), the name the Python implementation keeps.
It is now nft-geoblock, so both can be named on one host without ambiguity. Map, old -> new:

| Old | New |
|---|---|
| binary and crate `geoip` (`crates/geoip`) | `nft-geoblock` (`crates/nft-geoblock`, library `nft_geoblock`) |
| crates `gfw-core`, `gfw-state`, `gfw-dataset`, `gfw-kernel`, `gfw-ops` | `geoblock-core`, `geoblock-state`, `geoblock-dataset`, `geoblock-kernel`, `geoblock-ops` |
| environment prefix `GEOIP_` | `GEOBLOCK_` |
| state directory `/var/lib/geoip-firewall`, database `geoip-rules.db` | `/var/lib/nft-geoblock`, `rules.db` (same format) |
| install prefix `/usr/local/geoip-firewall`, link `/usr/local/bin/geoip` | `/usr/local/nft-geoblock`, `/usr/local/bin/nft-geoblock` |
| `table inet geoip_firewall`, markers `geoip-firewall:{dataset,policy,rescue}` | `table inet geoblock`, `nft-geoblock:{dataset,policy,rescue}` (layout 1) |
| log prefixes `GEOIP-ACCEPT-<TOKEN>: `, `GEOIP-DROP-<TOKEN>: ` | `GEOBLOCK-ACCEPT-<TOKEN>: `, `GEOBLOCK-DROP-<TOKEN>: ` |
| schemas `geoip.v1`, `geoip.log.v1`, `geoip.op.v1` | `geoblock.v1`, `geoblock.op.v1`; no log wrapper schema (`logs --json` emits the stored objects as they are) |
| logs `$GEOIP_LOG_DIR/geoip-firewall` (`GEOIP_FIREWALL_LOG_DIR`) | one directory `GEOBLOCK_LOG_DIR`, default `/var/log/nft-geoblock`, `<state dir>/logs` for any other state directory |
| Python log files `/var/log/iptables/access.log`, `drop.log` (syslog text), `<var>/logs/geoip-update.log` | `access.jsonl`, `drop.jsonl`, `ops.jsonl`, `update.jsonl` in `GEOBLOCK_LOG_DIR` (JSON Lines, section 4); the Python files stay and are not read |
| units `geoip-firewall.service`, `geoip-reconcile.*`, `geoip-update.*` | `nft-geoblock.service`, `nft-geoblock-reconcile.*`, `nft-geoblock-update.*` |
| `config/syslog-ng-geoip.conf`, `config/logrotate-geoip` | `config/syslog-ng-nft-geoblock.conf`, `config/logrotate-nft-geoblock` |
| test artifacts `gfwt*`, `GFWT_*` (veth links, tmpfs mounts, temp directories), helpers `gfwr`, `gfwk` | `ngbt*`, `NGBT_*`, `ngbr`, `ngbk` |

Keep-list rule: a name that belongs to the Python implementation keeps its old spelling forever,
because it names what that implementation wrote or read: its paths
(`/var/lib/geoip-firewall`, `geoip-rules.db`), its `GEOIP_*` variables, its
`GEOIP-ACCEPT-`/`GEOIP-DROP-` prefixes and its Python package `geoip_firewall`. A rename never touches these by substring: search for `geoip` and `gfw` and decide
each hit.

## 12. Configuration file and SSH pre-check (added after 3.0.1)

Sections 0 to 11 describe 3.0, where `KR` was a compile-time constant. This section records
what changed to make the tool usable where `KR` is not the operator's country, and why.

**Protected countries are a value, not a constant.** `geoblock_core::country::ProtectedCountries`
(at least one code, ascending, no duplicates; default `[KR]`) is carried by `Settings` and
passed to everything that used the constant: `BlockableCountry::new`, `PolicyMap::new`,
`effective_rules`, `policy_shape` (the `PolicyShape` keeps the set it was built for, so
`decide`, `shape_hash` and the chain builder need no extra argument), `compile`,
`compile_policy`, `check_preconditions`. With the default set every vector, golden and hash is
unchanged.

- *Not empty.* Every table variant keeps the management path open through the protected
  countries (section 2.2: the `always` maps precede everything but `established`), and
  `TablePlan` cannot be built without their ranges. An empty set would turn that invariant
  into "nobody is safe by construction"; an operator who wants no country always accepted
  still has to name the one they manage the host from. Several countries are allowed.
- *A change of the set is a full apply.* The set decides which ranges are in `always4/6` and
  which in `src4/6`; a policy apply rewrites chains only. The proof records the set it was
  compiled for (`NftProof::protected`, absent for the default so a default proof keeps its
  3.0 form and an upgraded host does not re-apply), and `decide::plan` answers
  `Full(Protected)` for any other set.
- *Sanity limits belong to a country.* The oracle's "KR has at least 1000 IPv4 ranges" and the
  3.0 ceiling of 2^28 addresses describe one country's address space: the United States alone
  covers several times that ceiling. So the limits are per protected country
  (`dataset.sanity.<CC>`, `GEOBLOCK_<CC>_MIN_IPV4_THRESHOLD`, `GEOBLOCK_<CC>_MAX_IPV4_ADDRESSES`:
  the existing `KR` variables are the `KR` case of the pattern), only `KR` has built-in
  values, and any other country is checked only for having ranges in both families until its
  limits are configured. The error codes keep their names.

**The configuration file is a front end to the variables.** `/etc/nft-geoblock/config.toml` is
parsed strictly (`geoblock_state::config`) and lowered into the same `GEOBLOCK_*` names and
texts the environment uses; `Settings::from_map` and `Programs::from_map` resolve the merged
map. One resolution path gives the precedence default < file < environment for free and
keeps a setting's meaning independent of its source. Strictness lives in the file parser
only: the environment keeps the oracle's lenient fallbacks, which hosts may rely on. The
default path follows the rule of the log directory: `/etc` only for the default state
directory, `<state dir>/config.toml` otherwise, so tests and second instances are hermetic
without a variable of their own. The file must be root-owned (or the caller's) and not group-
or world-writable, like a program override: it decides who is always accepted.

**The SSH pre-check refuses; it never configures.** Deriving the protected country from the
client address was rejected: the address may be a VPN or a jump host. Instead a change that
would drop new connections from the source of a live session is refused before it is stored
or applied (`geoblock_ops::sshguard`), with `--allow-lockout` as the explicit way past.

- *What a session is.* An `SSH_CONNECTION` in a process environment whose four values are an
  established connection in `/proc/net/tcp{,6}`. The variable alone can be stale (a terminal
  multiplexer, a daemon started from a login); the socket table alone counts every scanner
  that holds the port open, which on an internet-facing host would make the check refuse at
  random and teach operators to always pass the override. The intersection is the set of
  authenticated, live logins, needs no sshd port and no login manager, and is empty in
  another network namespace (the namespace suites) and inside the units' sandbox.
- *Where it runs.* Policy commands: inside the store transaction, on the rows as they would
  be committed, so the judged policy is exactly the stored one and a refusal stores nothing.
  `reconcile`, `update`, boot: only before the first apply of a protected set (nothing ever
  applied, or the proof was compiled for another set). Every other apply must follow the
  stored policy whoever is logged in: an expired temporary rule that stayed in force because
  its beneficiary kept a session open would be a hole.
- *What is refused.* Only a transition: the source is accepted by the shape in force and
  dropped by the new one. A session that an earlier, deliberate change shut out does not
  turn every later command into a refusal.
- *Limits.* The established session itself is never at risk (rule 1 of the layout). The
  units cannot read other processes' environments, so an apply by a unit is unchecked: the
  README enables the units after the first command. A login without any process (`ssh -N`)
  is not seen.
