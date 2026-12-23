//! Contract: every state path and knob of the tool, resolved once from `GEOBLOCK_*` variables
//! (program paths are resolved by `geoblock-kernel` from the same map). The configuration file
//! is not read here: `config` lowers it into the same variables, below the environment's.
//! An empty path variable counts as unset.
//! Inputs: a map of variable names to values (`from_map`, pure).
//! Outputs: `Settings` with public fields; defaults and derivations follow the oracle's
//! `settings.py`, `locking.py`, `policy.py` and `main.py` (a derived default follows the
//! *resolved* value of the path it is derived from, as in Python), except the deep interval, the
//! log rates, the IPv4 address ceiling and the log layout, which are this tool's own: every log
//! lives in one directory, `GEOBLOCK_LOG_DIR`; no `GEOIP_*` variable of the oracle is read.
//! Invariants: numbers are Rust `f64`/`i64`/`u64` text after trimming whitespace (`inf` and
//! `nan` included); an unusable lock timeout, threshold, ceiling or protected-country list is
//! `InvalidSetting`, an unusable deep interval falls back to its default. The log settings:
//! `GEOBLOCK_ACCEPT_LOG_RATE` and `GEOBLOCK_DROP_LOG_RATE` are a rate (`N/sec|min|hour|day`) or
//! `unlimited`; unset they are the rates of `LogSettings::default()` (accept `unlimited`, drop
//! `50/sec`), and anything else is `InvalidSetting` (a typo never becomes "no limit");
//! `GEOBLOCK_NFLOG_GROUP` is 0..=65535 (default 4237); `GEOBLOCK_LOG_MAX_BYTES` (4096 or more,
//! default 64 MiB) and `GEOBLOCK_LOG_KEEP_FILES` (1..=1000, default 8) rotate the packet logs.
//! `GEOBLOCK_PROTECTED_COUNTRIES` is a comma-separated list of country codes (two upper-case
//! letters each, at least one, none twice; default `KR`). The dataset sanity limits are per
//! protected country (`GEOBLOCK_<CC>_MIN_IPV4_THRESHOLD`, `GEOBLOCK_<CC>_MAX_IPV4_ADDRESSES`);
//! only `KR` has built-in limits (the oracle's 1000 ranges, and 2^28 addresses), any other
//! country has none until they are set; a limit variable of a country that is not protected
//! is ignored. Without
//! `GEOBLOCK_LOG_DIR` the log directory is `/var/log/nft-geoblock` only when the state
//! directory is the default one, else `<state dir>/logs`: pointing only the state directory
//! elsewhere (a test, a harness) can never write under the host's `/var/log`.
//! Must not: mutate the environment, touch the file system, read the clock.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::path::PathBuf;
use std::time::Duration;

use geoblock_core::country::{CountryCode, KR, ProtectedCountries};
use geoblock_core::rate::{LogRate, LogSettings};

use crate::error::StateError;

/// Default of `GEOBLOCK_VAR_DIR`.
pub const DEFAULT_VAR_DIR: &str = "/var/lib/nft-geoblock";
/// What the 3.0 log pipeline installed outside this tool's directories: the syslog-ng snippet
/// and the logrotate configuration. This tool neither reads nor writes them; doctor reports
/// the ones still present so they get removed.
pub const LEGACY_LOG_CONFIGS: [&str; 2] = [
    "/etc/syslog-ng/conf.d/10-nft-geoblock.conf",
    "/etc/logrotate.d/nft-geoblock",
];
/// Default of `GEOBLOCK_LOG_MAX_BYTES`: a packet log is rotated before it grows past 64 MiB.
pub const DEFAULT_LOG_MAX_BYTES: u64 = 64 << 20;
/// Smallest `GEOBLOCK_LOG_MAX_BYTES`.
pub const MIN_LOG_MAX_BYTES: u64 = 4096;
/// Default of `GEOBLOCK_LOG_KEEP_FILES`: rotated generations kept per packet log.
pub const DEFAULT_LOG_KEEP_FILES: u32 = 8;
/// Largest `GEOBLOCK_LOG_KEEP_FILES`.
pub const MAX_LOG_KEEP_FILES: u32 = 1000;
/// Default of `GEOBLOCK_LOG_DIR` when the state directory is `DEFAULT_VAR_DIR`.
pub const DEFAULT_LOG_DIR: &str = "/var/log/nft-geoblock";
/// Name of the log directory inside a state directory that is not `DEFAULT_VAR_DIR` (the
/// default of `GEOBLOCK_LOG_DIR` there).
pub const STATE_LOG_DIR_NAME: &str = "logs";
/// File name of the writer lock inside `lock_dir`.
pub const LOCK_FILE_NAME: &str = "maintenance.lock";
/// Default of `GEOBLOCK_RECONCILE_DEEP_INTERVAL`, seconds (the oracle used 600; a full element dump
/// of the 733 k intervals of layout 1 cost about 18 s of kernel time).
pub const DEFAULT_DEEP_INTERVAL_SECONDS: f64 = 86_400.0;
/// Default of `GEOBLOCK_KR_MIN_IPV4_THRESHOLD` (the oracle's).
pub const DEFAULT_KR_MIN_IPV4_THRESHOLD: i64 = 1000;
/// Default of `GEOBLOCK_KR_MAX_IPV4_ADDRESSES`: 2^28 addresses, about 2.4 times what KR held when
/// this ceiling was introduced.
pub const DEFAULT_KR_MAX_IPV4_ADDRESSES: u64 = 268_435_456;
/// Default of `GEOBLOCK_PROC_DIR`.
pub const DEFAULT_PROC_DIR: &str = "/proc";
/// The variable holding the seconds between two deep checks.
pub const DEEP_INTERVAL_VAR: &str = "GEOBLOCK_RECONCILE_DEEP_INTERVAL";
/// The variable holding the protected countries.
pub const PROTECTED_COUNTRIES_VAR: &str = "GEOBLOCK_PROTECTED_COUNTRIES";

/// Name of the variable holding the least IPv4 ranges `code` must have in a new dataset.
#[must_use]
pub fn min_ipv4_threshold_var(code: CountryCode) -> String {
    format!("GEOBLOCK_{code}_MIN_IPV4_THRESHOLD")
}

/// Name of the variable holding the most IPv4 addresses `code` may cover in a new dataset.
#[must_use]
pub fn max_ipv4_addresses_var(code: CountryCode) -> String {
    format!("GEOBLOCK_{code}_MAX_IPV4_ADDRESSES")
}

/// What a new dataset must hold for one protected country; `None` = not checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SanityLimits {
    /// Least IPv4 ranges (Python `int`: may be negative, which never fails).
    pub min_ipv4_ranges: Option<i64>,
    /// Most IPv4 addresses the country may cover.
    pub max_ipv4_addresses: Option<u64>,
}

impl SanityLimits {
    /// The built-in limits of `code`: for `KR` the oracle's minimum of ranges and this tool's
    /// own address ceiling, none for any other country (the numbers describe one country's
    /// address space and say nothing about another's).
    #[must_use]
    pub fn builtin(code: CountryCode) -> Self {
        if code == KR {
            Self {
                min_ipv4_ranges: Some(DEFAULT_KR_MIN_IPV4_THRESHOLD),
                max_ipv4_addresses: Some(DEFAULT_KR_MAX_IPV4_ADDRESSES),
            }
        } else {
            Self::default()
        }
    }
}

/// How the log daemon rotates `access.jsonl` and `drop.jsonl`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogRotation {
    /// A file is rotated before it would grow beyond this many bytes.
    pub max_bytes: u64,
    /// Rotated generations kept (`<file>.1` .. `<file>.<keep>`), at least 1.
    pub keep: u32,
}

impl Default for LogRotation {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_LOG_MAX_BYTES,
            keep: DEFAULT_LOG_KEEP_FILES,
        }
    }
}

/// Resolved configuration. Built once per process and passed by reference.
#[derive(Debug, Clone, PartialEq)]
pub struct Settings {
    pub var_dir: PathBuf,
    pub candidates_dir: PathBuf,
    pub db_path: PathBuf,
    pub datasets_dir: PathBuf,
    pub dataset_current: PathBuf,
    pub publication_journal: PathBuf,
    pub install_transaction: PathBuf,
    pub dataset_file: PathBuf,
    pub dataset_meta_file: PathBuf,
    /// `GEOBLOCK_LOG_DIR`: the one directory holding `access.jsonl`, `drop.jsonl`, the operation
    /// log and the update log. Default `/var/log/nft-geoblock` with the default state directory,
    /// else `<var_dir>/logs`.
    pub log_dir: PathBuf,
    /// `<log_dir>/drop.jsonl`, written by the log daemon.
    pub drop_log_file: PathBuf,
    /// `<log_dir>/access.jsonl`, written by the log daemon.
    pub access_log_file: PathBuf,
    pub lock_dir: PathBuf,
    /// `<lock_dir>/maintenance.lock`.
    pub lock_file: PathBuf,
    /// `GEOBLOCK_OPS_LOG_FILE` (default `<log_dir>/ops.jsonl`), written by this tool: the events
    /// of every command that changes something, except `update`, and of the log daemon.
    pub ops_log_file: PathBuf,
    /// `GEOBLOCK_UPDATE_LOG_FILE` (default `<log_dir>/update.jsonl`), written by this tool: the
    /// events of `update`.
    pub update_log_file: PathBuf,
    /// `GEOBLOCK_NFLOG_GROUP`, `GEOBLOCK_ACCEPT_LOG_RATE`, `GEOBLOCK_DROP_LOG_RATE`: what the
    /// table's log rules are rendered with (unset: `LogSettings::default()`).
    pub logging: LogSettings,
    /// `GEOBLOCK_LOG_MAX_BYTES`, `GEOBLOCK_LOG_KEEP_FILES`: rotation of the packet logs.
    pub log_rotation: LogRotation,
    /// Seconds a deep proof stays valid; may be `+inf` like Python's `float("inf")`.
    pub reconcile_deep_interval: f64,
    /// `None` waits forever (Python `float("inf")`).
    pub reconcile_lock_timeout: Option<Duration>,
    /// `None` waits forever (Python `float("inf")`).
    pub update_lock_timeout: Option<Duration>,
    /// `GEOBLOCK_PROTECTED_COUNTRIES`: always accepted, never blockable (default `KR`).
    pub protected: ProtectedCountries,
    /// The dataset sanity limits of every protected country (one entry each).
    pub sanity: BTreeMap<CountryCode, SanityLimits>,
    /// The files of the 3.0 log pipeline doctor looks for: `LEGACY_LOG_CONFIGS` with the
    /// default state directory, none otherwise (a state directory pointed elsewhere never
    /// reads the host's `/etc`).
    pub legacy_log_configs: Vec<PathBuf>,
    /// `GEOBLOCK_PROC_DIR` (default `/proc`): where the SSH pre-check reads the live sessions.
    pub proc_dir: PathBuf,
}

/// The path `name` holds; an unset or empty variable is `default`.
fn path_or(
    env: &BTreeMap<String, String>,
    name: &str,
    default: impl FnOnce() -> PathBuf,
) -> PathBuf {
    env.get(name)
        .filter(|path| !path.is_empty())
        .map_or_else(default, PathBuf::from)
}

/// The text of the process variable `name`; one that is not UTF-8 is `InvalidSetting`.
pub fn variable_text(name: &str, value: &OsStr) -> Result<String, StateError> {
    value
        .to_str()
        .map(str::to_owned)
        .ok_or_else(|| invalid(name, &value.to_string_lossy()))
}

fn invalid(name: &str, value: &str) -> StateError {
    StateError::InvalidSetting {
        name: name.to_owned(),
        value: value.to_owned(),
    }
}

/// The deep interval `raw` sets, in seconds; `None` when it is unusable (the built-in default
/// then applies, whatever the file says).
#[must_use]
pub fn deep_interval(raw: &str) -> Option<f64> {
    raw.trim().parse::<f64>().ok().filter(|value| *value >= 0.0)
}

/// Default of `GEOBLOCK_RECONCILE_LOCK_TIMEOUT`.
pub const RECONCILE_LOCK_TIMEOUT: Duration = Duration::from_secs(30);
/// Default of `GEOBLOCK_UPDATE_LOCK_TIMEOUT`.
pub const UPDATE_LOCK_TIMEOUT: Duration = Duration::from_secs(300);

/// A lock timeout in seconds: unparsable, negative or NaN values are `InvalidSetting`; `inf`
/// and any other number beyond the range of `Duration` wait forever.
fn lock_timeout(
    env: &BTreeMap<String, String>,
    name: &str,
    default: Duration,
) -> Result<Option<Duration>, StateError> {
    let Some(raw) = env.get(name) else {
        return Ok(Some(default));
    };
    let value = raw.trim().parse::<f64>().map_err(|_| invalid(name, raw))?;
    match Duration::try_from_secs_f64(value) {
        Ok(timeout) => Ok(Some(timeout)),
        Err(_) if value > 0.0 => Ok(None),
        Err(_) => Err(invalid(name, raw)),
    }
}

/// `GEOBLOCK_PROTECTED_COUNTRIES`: codes separated by commas, blanks around them ignored.
fn protected_countries(env: &BTreeMap<String, String>) -> Result<ProtectedCountries, StateError> {
    let Some(raw) = env.get(PROTECTED_COUNTRIES_VAR) else {
        return Ok(ProtectedCountries::default());
    };
    let codes = raw
        .split(',')
        .map(|item| CountryCode::from_canonical(item.trim_matches([' ', '\t'])))
        .collect::<Result<Vec<CountryCode>, _>>()
        .map_err(|_| invalid(PROTECTED_COUNTRIES_VAR, raw))?;
    ProtectedCountries::new(codes.iter().copied())
        .filter(|set| set.as_slice().len() == codes.len())
        .ok_or_else(|| invalid(PROTECTED_COUNTRIES_VAR, raw))
}

/// A log rate: `default` when the variable is unset; set, it is a rate or `unlimited` (`None`).
fn log_rate(
    env: &BTreeMap<String, String>,
    name: &str,
    default: Option<LogRate>,
) -> Result<Option<LogRate>, StateError> {
    match env.get(name) {
        None => Ok(default),
        Some(raw) => LogRate::parse_optional(raw).map_err(|_| invalid(name, raw)),
    }
}

/// A whole number within `range`, or `default` when the variable is unset.
fn bounded<T>(
    env: &BTreeMap<String, String>,
    name: &str,
    default: T,
    range: std::ops::RangeInclusive<T>,
) -> Result<T, StateError>
where
    T: std::str::FromStr + PartialOrd,
{
    match env.get(name) {
        None => Ok(default),
        Some(raw) => raw
            .trim()
            .parse::<T>()
            .ok()
            .filter(|value| range.contains(value))
            .ok_or_else(|| invalid(name, raw)),
    }
}

fn number<T: std::str::FromStr>(
    env: &BTreeMap<String, String>,
    name: &str,
    builtin: Option<T>,
) -> Result<Option<T>, StateError> {
    match env.get(name) {
        None => Ok(builtin),
        Some(raw) => raw
            .trim()
            .parse::<T>()
            .map(Some)
            .map_err(|_| invalid(name, raw)),
    }
}

impl Settings {
    /// The sanity limits of `code` (none for a country that is not protected).
    #[must_use]
    pub fn sanity_limits(&self, code: CountryCode) -> SanityLimits {
        self.sanity.get(&code).copied().unwrap_or_default()
    }

    /// Resolve from an explicit variable map (pure).
    pub fn from_map(env: &BTreeMap<String, String>) -> Result<Self, StateError> {
        let var_dir = path_or(env, "GEOBLOCK_VAR_DIR", || PathBuf::from(DEFAULT_VAR_DIR));
        let candidates_dir = path_or(env, "GEOBLOCK_CANDIDATES_DIR", || {
            var_dir.join("candidates")
        });
        let db_path = path_or(env, "GEOBLOCK_DB_PATH", || var_dir.join("rules.db"));
        let datasets_dir = path_or(env, "GEOBLOCK_DATASETS_DIR", || var_dir.join("datasets"));
        let dataset_current = path_or(env, "GEOBLOCK_DATASET_CURRENT", || {
            var_dir.join("dataset-current")
        });
        let publication_journal = path_or(env, "GEOBLOCK_PUBLICATION_JOURNAL", || {
            var_dir.join("dataset-publication.json")
        });
        let install_transaction = path_or(env, "GEOBLOCK_INSTALL_TRANSACTION", || {
            var_dir.join("install-transaction")
        });
        let dataset_file = path_or(env, "GEOBLOCK_DATASET_FILE", || {
            dataset_current.join("country-ranges.json")
        });
        let dataset_meta_file = path_or(env, "GEOBLOCK_DATASET_META_FILE", || {
            dataset_current.join("dataset-meta.json")
        });
        let log_dir = path_or(env, "GEOBLOCK_LOG_DIR", || {
            if var_dir == std::path::Path::new(DEFAULT_VAR_DIR) {
                PathBuf::from(DEFAULT_LOG_DIR)
            } else {
                var_dir.join(STATE_LOG_DIR_NAME)
            }
        });
        let lock_dir = path_or(env, "GEOBLOCK_LOCK_DIR", || var_dir.join("locks"));
        let ops_log_file = path_or(env, "GEOBLOCK_OPS_LOG_FILE", || log_dir.join("ops.jsonl"));
        let update_log_file = path_or(env, "GEOBLOCK_UPDATE_LOG_FILE", || {
            log_dir.join("update.jsonl")
        });

        let defaults = LogSettings::default();
        let logging = LogSettings {
            group: bounded(env, "GEOBLOCK_NFLOG_GROUP", defaults.group, 0..=u16::MAX)?,
            accept_rate: log_rate(env, "GEOBLOCK_ACCEPT_LOG_RATE", defaults.accept_rate)?,
            drop_rate: log_rate(env, "GEOBLOCK_DROP_LOG_RATE", defaults.drop_rate)?,
        };
        let log_rotation = LogRotation {
            max_bytes: bounded(
                env,
                "GEOBLOCK_LOG_MAX_BYTES",
                DEFAULT_LOG_MAX_BYTES,
                MIN_LOG_MAX_BYTES..=u64::MAX,
            )?,
            keep: bounded(
                env,
                "GEOBLOCK_LOG_KEEP_FILES",
                DEFAULT_LOG_KEEP_FILES,
                1..=MAX_LOG_KEEP_FILES,
            )?,
        };
        let reconcile_deep_interval = env
            .get(DEEP_INTERVAL_VAR)
            .and_then(|raw| deep_interval(raw))
            .unwrap_or(DEFAULT_DEEP_INTERVAL_SECONDS);
        let reconcile_lock_timeout = lock_timeout(
            env,
            "GEOBLOCK_RECONCILE_LOCK_TIMEOUT",
            RECONCILE_LOCK_TIMEOUT,
        )?;
        let update_lock_timeout =
            lock_timeout(env, "GEOBLOCK_UPDATE_LOCK_TIMEOUT", UPDATE_LOCK_TIMEOUT)?;
        let protected = protected_countries(env)?;
        let mut sanity = BTreeMap::new();
        for code in protected.iter() {
            let builtin = SanityLimits::builtin(code);
            let limits = SanityLimits {
                min_ipv4_ranges: number(
                    env,
                    &min_ipv4_threshold_var(code),
                    builtin.min_ipv4_ranges,
                )?,
                max_ipv4_addresses: number(
                    env,
                    &max_ipv4_addresses_var(code),
                    builtin.max_ipv4_addresses,
                )?,
            };
            sanity.insert(code, limits);
        }

        Ok(Self {
            drop_log_file: log_dir.join("drop.jsonl"),
            access_log_file: log_dir.join("access.jsonl"),
            lock_file: lock_dir.join(LOCK_FILE_NAME),
            proc_dir: path_or(env, "GEOBLOCK_PROC_DIR", || PathBuf::from(DEFAULT_PROC_DIR)),
            legacy_log_configs: if var_dir == std::path::Path::new(DEFAULT_VAR_DIR) {
                LEGACY_LOG_CONFIGS.iter().map(PathBuf::from).collect()
            } else {
                Vec::new()
            },
            var_dir,
            candidates_dir,
            db_path,
            datasets_dir,
            dataset_current,
            publication_journal,
            install_transaction,
            dataset_file,
            dataset_meta_file,
            log_dir,
            lock_dir,
            ops_log_file,
            update_log_file,
            logging,
            log_rotation,
            reconcile_deep_interval,
            reconcile_lock_timeout,
            update_lock_timeout,
            protected,
            sanity,
        })
    }

    /// Hermetic settings for tests and harnesses: every state path under `var_dir`, every
    /// log in `<var_dir>/logs` and the session view in `<var_dir>/proc` (no host session is
    /// ever seen), set explicitly (even for `DEFAULT_VAR_DIR`).
    pub fn for_var_dir(var_dir: &std::path::Path) -> Result<Self, StateError> {
        let var = var_dir.to_string_lossy().into_owned();
        let below = |name: &str| var_dir.join(name).to_string_lossy().into_owned();
        let map = BTreeMap::from([
            ("GEOBLOCK_VAR_DIR".to_owned(), var),
            ("GEOBLOCK_LOG_DIR".to_owned(), below(STATE_LOG_DIR_NAME)),
            ("GEOBLOCK_PROC_DIR".to_owned(), below("proc")),
        ]);
        Self::from_map(&map)
    }
}

#[cfg(test)]
mod tests {
    use super::{LogRotation, SanityLimits, Settings};
    use crate::error::Code;
    use geoblock_core::country::{CountryCode, KR};
    use geoblock_core::rate::LogSettings;
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use std::time::Duration;

    fn map(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    fn path(text: &str) -> PathBuf {
        PathBuf::from(text)
    }

    #[test]
    fn var_dir_alone_moves_every_derived_state_path() {
        let settings = Settings::from_map(&map(&[("GEOBLOCK_VAR_DIR", "/tmp/v")])).unwrap();
        assert_eq!(settings.db_path, path("/tmp/v/rules.db"));
        assert_eq!(settings.lock_file, path("/tmp/v/locks/maintenance.lock"));
        assert_eq!(
            settings.dataset_file,
            path("/tmp/v/dataset-current/country-ranges.json")
        );
        assert_eq!(settings.candidates_dir, path("/tmp/v/candidates"));
        // A state directory that is not the default one keeps its logs: never the host's /var/log.
        assert_eq!(settings.log_dir, path("/tmp/v/logs"));
        assert_eq!(settings.drop_log_file, path("/tmp/v/logs/drop.jsonl"));
        assert_eq!(settings.access_log_file, path("/tmp/v/logs/access.jsonl"));
        assert_eq!(settings.ops_log_file, path("/tmp/v/logs/ops.jsonl"));
        assert_eq!(settings.update_log_file, path("/tmp/v/logs/update.jsonl"));
    }

    #[test]
    fn an_empty_path_variable_is_as_good_as_unset() {
        for key in crate::config::rescue_keys() {
            let settings = Settings::from_map(&map(&[(key.var, "")])).unwrap();
            let unset = Settings::from_map(&map(&[])).unwrap();
            assert_eq!(settings, unset, "{}", key.var);
        }
    }

    #[test]
    fn only_the_default_state_dir_or_an_explicit_setting_reaches_var_log() {
        for var in [
            "/var/lib/nft-geoblock",
            "/var/lib/nft-geoblock/",
            "/var/lib//nft-geoblock",
        ] {
            let settings = Settings::from_map(&map(&[("GEOBLOCK_VAR_DIR", var)])).unwrap();
            assert_eq!(settings.log_dir, path("/var/log/nft-geoblock"), "{var}");
        }
        for var in [
            "/var/lib/nft-geoblock/sub",
            "/var/lib/geoip-firewall",
            "relative",
            "/",
        ] {
            let settings = Settings::from_map(&map(&[("GEOBLOCK_VAR_DIR", var)])).unwrap();
            for path in [
                &settings.log_dir,
                &settings.drop_log_file,
                &settings.access_log_file,
                &settings.ops_log_file,
                &settings.update_log_file,
            ] {
                assert!(path.starts_with(var), "{var}: {}", path.display());
                assert!(!path.starts_with("/var/log"), "{var}: {}", path.display());
            }
        }
        let settings = Settings::from_map(&map(&[
            ("GEOBLOCK_VAR_DIR", "/tmp/v"),
            ("GEOBLOCK_LOG_DIR", "/var/log/nft-geoblock"),
        ]))
        .unwrap();
        assert_eq!(
            settings.ops_log_file,
            path("/var/log/nft-geoblock/ops.jsonl")
        );
        let settings = Settings::from_map(&map(&[("GEOBLOCK_LOG_DIR", "/x/log")])).unwrap();
        assert_eq!(settings.var_dir, path("/var/lib/nft-geoblock"));
        assert_eq!(settings.drop_log_file, path("/x/log/drop.jsonl"));
    }

    #[test]
    fn derived_defaults_follow_overridden_parents() {
        let settings = Settings::from_map(&map(&[
            ("GEOBLOCK_DATASET_CURRENT", "/x/cur"),
            ("GEOBLOCK_LOG_DIR", "/x/log"),
            ("GEOBLOCK_LOCK_DIR", "/x/lk"),
        ]))
        .unwrap();
        assert_eq!(settings.dataset_file, path("/x/cur/country-ranges.json"));
        assert_eq!(settings.dataset_meta_file, path("/x/cur/dataset-meta.json"));
        assert_eq!(settings.access_log_file, path("/x/log/access.jsonl"));
        assert_eq!(settings.ops_log_file, path("/x/log/ops.jsonl"));
        assert_eq!(settings.lock_file, path("/x/lk/maintenance.lock"));
    }

    #[test]
    fn explicit_overrides_win() {
        let settings = Settings::from_map(&map(&[
            ("GEOBLOCK_VAR_DIR", "/v"),
            ("GEOBLOCK_DB_PATH", "/d/rules.db"),
            ("GEOBLOCK_OPS_LOG_FILE", "/o.jsonl"),
            ("GEOBLOCK_UPDATE_LOG_FILE", "/u.jsonl"),
        ]))
        .unwrap();
        assert_eq!(settings.db_path, path("/d/rules.db"));
        assert_eq!(settings.ops_log_file, path("/o.jsonl"));
        assert_eq!(settings.update_log_file, path("/u.jsonl"));
        assert_eq!(settings.lock_dir, path("/v/locks"));
    }

    #[test]
    fn deep_interval_falls_back_like_the_oracle() {
        for (raw, expected) in [
            ("12.5", 12.5),
            (" 7 ", 7.0),
            ("-1", 86_400.0),
            ("abc", 86_400.0),
            ("", 86_400.0),
            ("nan", 86_400.0),
            ("0", 0.0),
            ("1e3", 1000.0),
        ] {
            let settings =
                Settings::from_map(&map(&[("GEOBLOCK_RECONCILE_DEEP_INTERVAL", raw)])).unwrap();
            assert!(
                (settings.reconcile_deep_interval - expected).abs() < 1e-9,
                "{raw}"
            );
        }
        let settings =
            Settings::from_map(&map(&[("GEOBLOCK_RECONCILE_DEEP_INTERVAL", "inf")])).unwrap();
        assert!(settings.reconcile_deep_interval.is_infinite());
    }

    #[test]
    fn lock_timeouts_parse_like_python_float_and_reject_what_python_crashes_on() {
        let settings = Settings::from_map(&map(&[
            ("GEOBLOCK_RECONCILE_LOCK_TIMEOUT", "0.5"),
            ("GEOBLOCK_UPDATE_LOCK_TIMEOUT", "inf"),
        ]))
        .unwrap();
        assert_eq!(
            settings.reconcile_lock_timeout,
            Some(Duration::from_millis(500))
        );
        assert_eq!(settings.update_lock_timeout, None);
        for raw in ["", "x", "-1", "1__0", "nan"] {
            let error =
                Settings::from_map(&map(&[("GEOBLOCK_RECONCILE_LOCK_TIMEOUT", raw)])).unwrap_err();
            assert_eq!(error.code(), Code::InvalidSetting, "{raw}");
        }
    }

    #[test]
    fn threshold_parses_like_python_int() {
        for (raw, expected) in [("5", 5), (" +1000 ", 1000), ("-3", -3), ("007", 7)] {
            let settings =
                Settings::from_map(&map(&[("GEOBLOCK_KR_MIN_IPV4_THRESHOLD", raw)])).unwrap();
            assert_eq!(
                settings.sanity_limits(KR).min_ipv4_ranges,
                Some(expected),
                "{raw}"
            );
        }
        for raw in ["", "1.0", "1e3", "_1", "1_", "--1", "0x10"] {
            assert!(
                Settings::from_map(&map(&[("GEOBLOCK_KR_MIN_IPV4_THRESHOLD", raw)])).is_err(),
                "{raw}"
            );
        }
    }

    #[test]
    fn kr_ceiling_is_a_non_negative_python_int() {
        for (raw, expected) in [
            ("0", 0),
            (" 16777216 ", 16_777_216),
            ("4294967296", 1 << 32),
        ] {
            let settings =
                Settings::from_map(&map(&[("GEOBLOCK_KR_MAX_IPV4_ADDRESSES", raw)])).unwrap();
            assert_eq!(
                settings.sanity_limits(KR).max_ipv4_addresses,
                Some(expected),
                "{raw}"
            );
        }
        for raw in ["", "-1", "1.0", "x"] {
            let error =
                Settings::from_map(&map(&[("GEOBLOCK_KR_MAX_IPV4_ADDRESSES", raw)])).unwrap_err();
            assert_eq!(error.code(), Code::InvalidSetting, "{raw}");
        }
    }

    #[test]
    fn the_default_protects_kr_with_the_oracle_limits() {
        let settings = Settings::from_map(&map(&[])).unwrap();
        assert_eq!(settings.protected.as_slice(), [KR]);
        assert_eq!(
            settings.sanity,
            BTreeMap::from([(
                KR,
                SanityLimits {
                    min_ipv4_ranges: Some(1000),
                    max_ipv4_addresses: Some(268_435_456),
                }
            )])
        );
        assert_eq!(settings.proc_dir, path("/proc"));
    }

    #[test]
    fn protected_countries_are_a_strict_list() {
        let cc = |text: &str| CountryCode::from_canonical(text).unwrap();
        let settings =
            Settings::from_map(&map(&[("GEOBLOCK_PROTECTED_COUNTRIES", "US, DE")])).unwrap();
        assert_eq!(settings.protected.as_slice(), [cc("DE"), cc("US")]);
        // Limits belong to a country: another country starts without any, and KR's variables
        // are ignored once KR is not protected.
        assert_eq!(settings.sanity_limits(cc("US")), SanityLimits::default());
        assert_eq!(settings.sanity_limits(KR), SanityLimits::default());
        let settings = Settings::from_map(&map(&[
            ("GEOBLOCK_PROTECTED_COUNTRIES", "KR,US"),
            ("GEOBLOCK_US_MIN_IPV4_THRESHOLD", "20000"),
            ("GEOBLOCK_US_MAX_IPV4_ADDRESSES", "2000000000"),
            ("GEOBLOCK_KR_MIN_IPV4_THRESHOLD", "5"),
            (
                "GEOBLOCK_JP_MIN_IPV4_THRESHOLD",
                "not a number, and not protected",
            ),
        ]))
        .unwrap();
        assert_eq!(
            settings.sanity_limits(cc("US")),
            SanityLimits {
                min_ipv4_ranges: Some(20_000),
                max_ipv4_addresses: Some(2_000_000_000),
            }
        );
        assert_eq!(
            settings.sanity_limits(KR),
            SanityLimits {
                min_ipv4_ranges: Some(5),
                max_ipv4_addresses: Some(268_435_456),
            }
        );
        for raw in ["", "kr", "KR,", "KR,KR", "KOR", "KR US", "KR;US", ","] {
            let error =
                Settings::from_map(&map(&[("GEOBLOCK_PROTECTED_COUNTRIES", raw)])).unwrap_err();
            assert_eq!(error.code(), Code::InvalidSetting, "{raw}");
        }
        let error = Settings::from_map(&map(&[
            ("GEOBLOCK_PROTECTED_COUNTRIES", "US"),
            ("GEOBLOCK_US_MAX_IPV4_ADDRESSES", "-1"),
        ]))
        .unwrap_err();
        assert_eq!(error.code(), Code::InvalidSetting);
    }

    #[test]
    fn unset_log_rates_are_the_defaults_and_a_bad_rate_is_refused() {
        let settings = Settings::from_map(&map(&[])).unwrap();
        assert_eq!(settings.logging, LogSettings::default());
        assert_eq!(settings.logging.accept_rate, None);
        assert_eq!(
            settings
                .logging
                .drop_rate
                .map(|rate| rate.as_python())
                .as_deref(),
            Some("50/sec")
        );
        let settings = Settings::from_map(&map(&[
            ("GEOBLOCK_ACCEPT_LOG_RATE", "2/ hours"),
            ("GEOBLOCK_DROP_LOG_RATE", "30/min"),
            ("GEOBLOCK_NFLOG_GROUP", " 7 "),
        ]))
        .unwrap();
        assert_eq!(
            settings.logging.identity(),
            "group=7 accept=2/hour drop=30/min burst=100"
        );
        let settings = Settings::from_map(&map(&[
            ("GEOBLOCK_ACCEPT_LOG_RATE", "unlimited"),
            ("GEOBLOCK_DROP_LOG_RATE", "Unlimited"),
        ]))
        .unwrap();
        assert_eq!(settings.logging.accept_rate, None);
        assert_eq!(settings.logging.drop_rate, None);
        for (name, value) in [
            ("GEOBLOCK_ACCEPT_LOG_RATE", "garbage"),
            ("GEOBLOCK_ACCEPT_LOG_RATE", ""),
            ("GEOBLOCK_DROP_LOG_RATE", "0/min"),
            ("GEOBLOCK_NFLOG_GROUP", "65536"),
            ("GEOBLOCK_NFLOG_GROUP", "-1"),
            ("GEOBLOCK_NFLOG_GROUP", "x"),
        ] {
            let error = Settings::from_map(&map(&[(name, value)])).unwrap_err();
            assert_eq!(error.code(), Code::InvalidSetting, "{name}={value}");
        }
    }

    #[test]
    fn the_legacy_log_configuration_is_looked_for_only_with_the_default_state_directory() {
        let settings = Settings::from_map(&map(&[])).unwrap();
        assert_eq!(
            settings.legacy_log_configs,
            [
                path("/etc/syslog-ng/conf.d/10-nft-geoblock.conf"),
                path("/etc/logrotate.d/nft-geoblock")
            ]
        );
        let settings = Settings::from_map(&map(&[("GEOBLOCK_VAR_DIR", "/tmp/v")])).unwrap();
        assert!(settings.legacy_log_configs.is_empty());
        let settings = Settings::for_var_dir(std::path::Path::new("/var/lib/nft-geoblock"));
        assert!(!settings.unwrap().legacy_log_configs.is_empty());
    }

    #[test]
    fn log_rotation_has_bounds() {
        let settings = Settings::from_map(&map(&[])).unwrap();
        assert_eq!(settings.log_rotation, LogRotation::default());
        assert_eq!(
            (settings.log_rotation.max_bytes, settings.log_rotation.keep),
            (64 << 20, 8)
        );
        let settings = Settings::from_map(&map(&[
            ("GEOBLOCK_LOG_MAX_BYTES", "4096"),
            ("GEOBLOCK_LOG_KEEP_FILES", "1000"),
        ]))
        .unwrap();
        assert_eq!(
            (settings.log_rotation.max_bytes, settings.log_rotation.keep),
            (4096, 1000)
        );
        for (name, value) in [
            ("GEOBLOCK_LOG_MAX_BYTES", "4095"),
            ("GEOBLOCK_LOG_MAX_BYTES", "1e6"),
            ("GEOBLOCK_LOG_KEEP_FILES", "0"),
            ("GEOBLOCK_LOG_KEEP_FILES", "1001"),
        ] {
            let error = Settings::from_map(&map(&[(name, value)])).unwrap_err();
            assert_eq!(error.code(), Code::InvalidSetting, "{name}={value}");
        }
    }

    #[test]
    fn for_var_dir_keeps_every_mutable_path_inside() {
        let settings = Settings::for_var_dir(std::path::Path::new("/tmp/t")).unwrap();
        for path in [
            &settings.db_path,
            &settings.lock_file,
            &settings.drop_log_file,
            &settings.ops_log_file,
            &settings.update_log_file,
            &settings.proc_dir,
        ] {
            assert!(path.starts_with("/tmp/t"), "{}", path.display());
        }
    }
}
