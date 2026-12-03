//! Contract: every state path and knob of the tool, resolved once from `GEOBLOCK_*` variables
//! (program paths are resolved by `geoblock-kernel` from the same map).
//! Inputs: a map of variable names to values (`from_map`, pure).
//! Outputs: `Settings` with public fields; defaults and derivations follow the oracle's
//! `settings.py`, `locking.py`, `policy.py` and `main.py` exactly (a derived default follows the
//! *resolved* value of the path it is derived from, as in Python), except the log layout, which
//! is this tool's own: every log lives in one directory, `GEOBLOCK_LOG_DIR`; no `GEOIP_*`
//! variable of the oracle is read.
//! Invariants: numbers are Rust `f64`/`i64`/`u64` text after trimming whitespace (`inf` and
//! `nan` included); an unusable lock timeout, threshold or ceiling is `InvalidSetting`, an
//! unusable deep interval or accept-log rate falls back to its default. Without
//! `GEOBLOCK_LOG_DIR` the log directory is `/var/log/nft-geoblock` only when the state
//! directory is the default one, else `<state dir>/logs`: pointing only the state directory
//! elsewhere (a test, a harness) can never write under the host's `/var/log`.
//! Must not: mutate the environment, touch the file system, read the clock.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use geoblock_core::rate::AcceptLogRate;

use crate::error::StateError;

/// Default of `GEOBLOCK_VAR_DIR`.
pub const DEFAULT_VAR_DIR: &str = "/var/lib/nft-geoblock";
/// Default of `GEOBLOCK_SYSLOG_NG_CONFIG`.
pub const DEFAULT_SYSLOG_NG_CONFIG: &str = "/etc/syslog-ng/conf.d/10-nft-geoblock.conf";
/// Default of `GEOBLOCK_LOG_DIR` when the state directory is `DEFAULT_VAR_DIR`.
pub const DEFAULT_LOG_DIR: &str = "/var/log/nft-geoblock";
/// Name of the log directory inside a state directory that is not `DEFAULT_VAR_DIR` (the
/// default of `GEOBLOCK_LOG_DIR` there).
pub const STATE_LOG_DIR_NAME: &str = "logs";
/// File name of the writer lock inside `lock_dir`.
pub const LOCK_FILE_NAME: &str = "maintenance.lock";
/// Default of `GEOBLOCK_RECONCILE_DEEP_INTERVAL`, seconds (the oracle used 600; a full element dump
/// costs about 18 s of kernel time here, see PLAN.md section 2.5).
pub const DEFAULT_DEEP_INTERVAL_SECONDS: f64 = 86_400.0;
/// Default of `GEOBLOCK_KR_MAX_IPV4_ADDRESSES`: 2^28 addresses, about 2.4 times what KR held when
/// this ceiling was introduced.
pub const DEFAULT_KR_MAX_IPV4_ADDRESSES: u64 = 268_435_456;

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
    /// `<log_dir>/drop.jsonl`, written by syslog-ng.
    pub drop_log_file: PathBuf,
    /// `<log_dir>/access.jsonl`, written by syslog-ng.
    pub access_log_file: PathBuf,
    pub lock_dir: PathBuf,
    /// `<lock_dir>/maintenance.lock`.
    pub lock_file: PathBuf,
    /// `GEOBLOCK_OPS_LOG_FILE` (default `<log_dir>/ops.jsonl`), written by this tool: the events
    /// of every command except `update`.
    pub ops_log_file: PathBuf,
    /// `GEOBLOCK_UPDATE_LOG_FILE` (default `<log_dir>/update.jsonl`), written by this tool: the
    /// events of `update`.
    pub update_log_file: PathBuf,
    pub accept_log_rate: AcceptLogRate,
    /// Seconds a deep proof stays valid; may be `+inf` like Python's `float("inf")`.
    pub reconcile_deep_interval: f64,
    /// `None` waits forever (Python `float("inf")`).
    pub reconcile_lock_timeout: Option<Duration>,
    /// `None` waits forever (Python `float("inf")`).
    pub update_lock_timeout: Option<Duration>,
    /// Python `int`: may be negative.
    pub kr_min_ipv4_threshold: i64,
    /// New in 3.0: most IPv4 addresses KR may cover in a dataset being published.
    pub kr_max_ipv4_addresses: u64,
    /// `GEOBLOCK_SYSLOG_NG_CONFIG`: the installed syslog-ng snippet doctor reports on.
    pub syslog_ng_config: PathBuf,
}

fn path_or(
    env: &BTreeMap<String, String>,
    name: &str,
    default: impl FnOnce() -> PathBuf,
) -> PathBuf {
    env.get(name).map_or_else(default, PathBuf::from)
}

fn invalid(name: &str, value: &str) -> StateError {
    StateError::InvalidSetting {
        name: name.to_owned(),
        value: value.to_owned(),
    }
}

/// Default of `GEOBLOCK_RECONCILE_LOCK_TIMEOUT`.
pub const RECONCILE_LOCK_TIMEOUT: Duration = Duration::from_secs(30);
/// Default of `GEOBLOCK_UPDATE_LOCK_TIMEOUT`.
pub const UPDATE_LOCK_TIMEOUT: Duration = Duration::from_secs(300);

/// A lock timeout in seconds: unparsable, negative or NaN values are `InvalidSetting`; `inf`
/// waits forever.
fn lock_timeout(
    env: &BTreeMap<String, String>,
    name: &str,
    default: Duration,
) -> Result<Option<Duration>, StateError> {
    let Some(raw) = env.get(name) else {
        return Ok(Some(default));
    };
    let value = raw.trim().parse::<f64>().map_err(|_| invalid(name, raw))?;
    if value.is_infinite() && value > 0.0 {
        return Ok(None);
    }
    Duration::try_from_secs_f64(value)
        .map(Some)
        .map_err(|_| invalid(name, raw))
}

impl Settings {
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

        let accept_log_rate = AcceptLogRate::parse_or_default(
            env.get("GEOBLOCK_ACCEPT_LOG_RATE").map(String::as_str),
        );
        let reconcile_deep_interval = env
            .get("GEOBLOCK_RECONCILE_DEEP_INTERVAL")
            .map_or(Some(DEFAULT_DEEP_INTERVAL_SECONDS), |raw| {
                raw.trim().parse::<f64>().ok()
            })
            .filter(|value| *value >= 0.0)
            .unwrap_or(DEFAULT_DEEP_INTERVAL_SECONDS);
        let reconcile_lock_timeout = lock_timeout(
            env,
            "GEOBLOCK_RECONCILE_LOCK_TIMEOUT",
            RECONCILE_LOCK_TIMEOUT,
        )?;
        let update_lock_timeout =
            lock_timeout(env, "GEOBLOCK_UPDATE_LOCK_TIMEOUT", UPDATE_LOCK_TIMEOUT)?;
        let kr_min_ipv4_threshold = match env.get("GEOBLOCK_KR_MIN_IPV4_THRESHOLD") {
            None => 1000,
            Some(raw) => raw
                .trim()
                .parse::<i64>()
                .map_err(|_| invalid("GEOBLOCK_KR_MIN_IPV4_THRESHOLD", raw))?,
        };
        let kr_max_ipv4_addresses = match env.get("GEOBLOCK_KR_MAX_IPV4_ADDRESSES") {
            None => DEFAULT_KR_MAX_IPV4_ADDRESSES,
            Some(raw) => raw
                .trim()
                .parse::<u64>()
                .map_err(|_| invalid("GEOBLOCK_KR_MAX_IPV4_ADDRESSES", raw))?,
        };

        Ok(Self {
            drop_log_file: log_dir.join("drop.jsonl"),
            access_log_file: log_dir.join("access.jsonl"),
            lock_file: lock_dir.join(LOCK_FILE_NAME),
            syslog_ng_config: path_or(env, "GEOBLOCK_SYSLOG_NG_CONFIG", || {
                PathBuf::from(DEFAULT_SYSLOG_NG_CONFIG)
            }),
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
            accept_log_rate,
            reconcile_deep_interval,
            reconcile_lock_timeout,
            update_lock_timeout,
            kr_min_ipv4_threshold,
            kr_max_ipv4_addresses,
        })
    }

    /// Hermetic settings for tests and harnesses: every state path under `var_dir` and every
    /// log in `<var_dir>/logs`, set explicitly (even for `DEFAULT_VAR_DIR`).
    pub fn for_var_dir(var_dir: &std::path::Path) -> Result<Self, StateError> {
        let var = var_dir.to_string_lossy().into_owned();
        let logs = var_dir
            .join(STATE_LOG_DIR_NAME)
            .to_string_lossy()
            .into_owned();
        let map = BTreeMap::from([
            ("GEOBLOCK_VAR_DIR".to_owned(), var),
            ("GEOBLOCK_LOG_DIR".to_owned(), logs),
        ]);
        Self::from_map(&map)
    }
}

#[cfg(test)]
mod tests {
    use super::Settings;
    use crate::error::Code;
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
            ("GEOBLOCK_SYSLOG_NG_CONFIG", "/s.conf"),
        ]))
        .unwrap();
        assert_eq!(settings.db_path, path("/d/rules.db"));
        assert_eq!(settings.ops_log_file, path("/o.jsonl"));
        assert_eq!(settings.update_log_file, path("/u.jsonl"));
        assert_eq!(settings.syslog_ng_config, path("/s.conf"));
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
            assert_eq!(settings.kr_min_ipv4_threshold, expected, "{raw}");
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
            assert_eq!(settings.kr_max_ipv4_addresses, expected, "{raw}");
        }
        for raw in ["", "-1", "1.0", "x"] {
            let error =
                Settings::from_map(&map(&[("GEOBLOCK_KR_MAX_IPV4_ADDRESSES", raw)])).unwrap_err();
            assert_eq!(error.code(), Code::InvalidSetting, "{raw}");
        }
    }

    #[test]
    fn accept_log_rate_is_normalised_or_defaulted() {
        let settings =
            Settings::from_map(&map(&[("GEOBLOCK_ACCEPT_LOG_RATE", "2/ hours")])).unwrap();
        assert_eq!(settings.accept_log_rate.as_nft(), "2/hour");
        let settings =
            Settings::from_map(&map(&[("GEOBLOCK_ACCEPT_LOG_RATE", "garbage")])).unwrap();
        assert_eq!(settings.accept_log_rate.as_nft(), "1/minute");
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
        ] {
            assert!(path.starts_with("/tmp/t"), "{}", path.display());
        }
    }
}
