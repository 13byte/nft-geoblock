//! Contract: `config`: the effective configuration and where each value comes from.
//! Inputs: a `Ctx` (its settings, programs and `Origin`).
//! Outputs: `ConfigReport`: the file's path and whether it exists, then one entry per setting
//! in documentation order (`protected_countries`, the two sanity limits of every protected
//! country, the fixed keys of `geoblock_state::config::KEYS`), each with its file key, its
//! variable, its effective value and its source (`default`, `file` or `env`).
//! Invariants: the values are read from the `Ctx` every command resolves, so the report
//! cannot disagree with what the tool does (an invalid file or variable fails before any
//! command, this one included, gets its `Ctx`); an unset sanity limit is `null`, an endless
//! timeout `"inf"`; an unusable deep interval in the environment sets nothing, so its value is
//! `default`; `file` is `null` for a `Ctx` that was built without looking for a file.
//! Must not: read the environment or any file, open the database, touch the kernel.

use std::path::Path;
use std::time::Duration;

use geoblock_core::rate::LogRate;
use geoblock_state::config::{KEYS, PROTECTED_COUNTRIES_KEY, Source, sanity_keys};
use geoblock_state::settings::PROTECTED_COUNTRIES_VAR;
use serde::Serialize;
use serde_json::{Value, json};

use crate::ctx::Ctx;

/// One setting.
#[derive(Clone, PartialEq, Debug, Serialize)]
pub struct ConfigEntry {
    /// The key in the configuration file (`paths.var_dir`).
    pub key: String,
    /// The variable that overrides it.
    pub env: String,
    pub value: Value,
    pub source: Source,
}

#[derive(Clone, PartialEq, Debug, Serialize)]
pub struct ConfigReport {
    /// Where the configuration file is looked for.
    pub file: Option<String>,
    pub file_present: bool,
    pub entries: Vec<ConfigEntry>,
}

fn path(path: &Path) -> Value {
    Value::from(path.display().to_string())
}

fn seconds(value: f64) -> Value {
    if value.is_finite() {
        json!(value)
    } else {
        Value::from("inf")
    }
}

fn timeout(value: Option<Duration>) -> Value {
    value.map_or_else(|| Value::from("inf"), |d| json!(d.as_secs_f64()))
}

/// The effective value of the fixed key that sets `var`.
fn fixed_value(ctx: &Ctx, var: &str) -> Value {
    let s = &ctx.settings;
    match var {
        "GEOBLOCK_ACCEPT_LOG_RATE" => Value::from(LogRate::text_of(s.logging.accept_rate)),
        "GEOBLOCK_DROP_LOG_RATE" => Value::from(LogRate::text_of(s.logging.drop_rate)),
        "GEOBLOCK_NFLOG_GROUP" => json!(s.logging.group),
        "GEOBLOCK_LOG_MAX_BYTES" => json!(s.log_rotation.max_bytes),
        "GEOBLOCK_LOG_KEEP_FILES" => json!(s.log_rotation.keep),
        "GEOBLOCK_RECONCILE_DEEP_INTERVAL" => seconds(s.reconcile_deep_interval),
        "GEOBLOCK_RECONCILE_LOCK_TIMEOUT" => timeout(s.reconcile_lock_timeout),
        "GEOBLOCK_UPDATE_LOCK_TIMEOUT" => timeout(s.update_lock_timeout),
        "GEOBLOCK_VAR_DIR" => path(&s.var_dir),
        "GEOBLOCK_LOG_DIR" => path(&s.log_dir),
        "GEOBLOCK_DB_PATH" => path(&s.db_path),
        "GEOBLOCK_DATASETS_DIR" => path(&s.datasets_dir),
        "GEOBLOCK_DATASET_CURRENT" => path(&s.dataset_current),
        "GEOBLOCK_DATASET_FILE" => path(&s.dataset_file),
        "GEOBLOCK_DATASET_META_FILE" => path(&s.dataset_meta_file),
        "GEOBLOCK_CANDIDATES_DIR" => path(&s.candidates_dir),
        "GEOBLOCK_PUBLICATION_JOURNAL" => path(&s.publication_journal),
        "GEOBLOCK_INSTALL_TRANSACTION" => path(&s.install_transaction),
        "GEOBLOCK_LOCK_DIR" => path(&s.lock_dir),
        "GEOBLOCK_OPS_LOG_FILE" => path(&s.ops_log_file),
        "GEOBLOCK_UPDATE_LOG_FILE" => path(&s.update_log_file),
        "GEOBLOCK_PROC_DIR" => path(&s.proc_dir),
        "GEOBLOCK_NFT" => path(&ctx.programs.nft),
        "GEOBLOCK_SSHD" => path(&ctx.programs.sshd),
        "GEOBLOCK_SYSTEMCTL" => path(&ctx.programs.systemctl),
        _ => Value::Null,
    }
}

/// The effective configuration (see the module contract).
#[must_use]
pub fn config_report(ctx: &Ctx) -> ConfigReport {
    let entry = |key: String, var: &str, value: Value| ConfigEntry {
        key,
        env: var.to_owned(),
        value,
        source: ctx.origin.source(var),
    };
    let mut entries = vec![entry(
        PROTECTED_COUNTRIES_KEY.to_owned(),
        PROTECTED_COUNTRIES_VAR,
        json!(ctx.settings.protected),
    )];
    for code in ctx.settings.protected.iter() {
        let limits = ctx.settings.sanity_limits(code);
        let [(min_key, min_var), (max_key, max_var)] = sanity_keys(code);
        entries.push(entry(min_key, &min_var, json!(limits.min_ipv4_ranges)));
        entries.push(entry(max_key, &max_var, json!(limits.max_ipv4_addresses)));
    }
    entries.extend(
        KEYS.iter()
            .map(|spec| entry(spec.dotted(), spec.var, fixed_value(ctx, spec.var))),
    );
    ConfigReport {
        file: ctx
            .origin
            .file
            .as_ref()
            .map(|path| path.display().to_string()),
        file_present: ctx.origin.file_present,
        entries,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use geoblock_kernel::programs::PROGRAM_KEYS;
    use geoblock_state::config::{KEYS, Source};
    use serde_json::{Value, json};

    use super::{ConfigReport, config_report};
    use crate::ctx::Ctx;
    use crate::error::OpsError;

    fn report(env: &BTreeMap<String, String>) -> Result<ConfigReport, OpsError> {
        Ctx::load(env).map(|ctx| config_report(&ctx))
    }

    fn state_dir(test: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("geoblock-ops-config-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Write a configuration file with the mode an administrator gives it, whatever the
    /// umask of the test run.
    fn write_config(path: &std::path::Path, text: &str) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(path, text).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
    }

    fn env(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    fn find<'a>(report: &'a ConfigReport, key: &str) -> (&'a Value, Source) {
        let entry = report.entries.iter().find(|entry| entry.key == key);
        let entry = entry.unwrap_or_else(|| panic!("no entry {key}"));
        (&entry.value, entry.source)
    }

    #[test]
    fn without_a_file_every_value_is_todays_default() {
        let dir = state_dir("defaults");
        let var = dir.display().to_string();
        let report = report(&env(&[("GEOBLOCK_VAR_DIR", &var)])).unwrap();
        assert_eq!(report.file, Some(format!("{var}/config.toml")));
        assert!(!report.file_present);
        // The protected list, KR's two limits and every fixed key, each exactly once.
        assert_eq!(report.entries.len(), 1 + 2 + KEYS.len());
        assert_eq!(
            find(&report, "protected_countries"),
            (&json!(["KR"]), Source::Default)
        );
        assert_eq!(
            find(&report, "dataset.sanity.KR.min_ipv4_ranges"),
            (&json!(1000), Source::Default)
        );
        assert_eq!(
            find(&report, "dataset.sanity.KR.max_ipv4_addresses"),
            (&json!(268_435_456), Source::Default)
        );
        for (key, value) in [
            ("logging.accept_log_rate", json!("unlimited")),
            ("logging.drop_log_rate", json!("50/sec")),
            ("logging.nflog_group", json!(4237)),
            ("logging.max_file_bytes", json!(67_108_864)),
            ("logging.keep_files", json!(8)),
        ] {
            assert_eq!(find(&report, key), (&value, Source::Default), "{key}");
        }
        assert_eq!(
            find(&report, "reconcile.deep_interval"),
            (&json!(86400.0), Source::Default)
        );
        assert_eq!(
            find(&report, "reconcile.lock_timeout"),
            (&json!(30.0), Source::Default)
        );
        assert_eq!(
            find(&report, "update.lock_timeout"),
            (&json!(300.0), Source::Default)
        );
        assert_eq!(find(&report, "paths.var_dir"), (&json!(var), Source::Env));
        assert_eq!(
            find(&report, "paths.log_dir"),
            (&json!(format!("{var}/logs")), Source::Default)
        );
        assert_eq!(
            find(&report, "paths.proc_dir"),
            (&json!("/proc"), Source::Default)
        );
        assert_eq!(
            find(&report, "programs.nft"),
            (&json!("/usr/sbin/nft"), Source::Default)
        );
        // Every value is known: no key of the table is left without one.
        for entry in &report.entries {
            assert!(!entry.value.is_null(), "{}", entry.key);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn every_program_variable_is_a_key_of_the_file() {
        for (var, _) in PROGRAM_KEYS {
            assert!(
                KEYS.iter()
                    .any(|spec| spec.table == "programs" && spec.var == var),
                "{var}"
            );
        }
        assert_eq!(
            KEYS.iter().filter(|spec| spec.table == "programs").count(),
            PROGRAM_KEYS.len()
        );
    }

    #[test]
    fn the_file_overrides_defaults_and_the_environment_overrides_the_file() {
        let dir = state_dir("precedence");
        let var = dir.display().to_string();
        write_config(
            &dir.join("config.toml"),
            "protected_countries = [\"US\", \"DE\"]\n\
             [dataset.sanity.US]\nmin_ipv4_ranges = 20000\n\
             [reconcile]\ndeep_interval = 3600\nlock_timeout = inf\n\
             [logging]\naccept_log_rate = \"5/sec\"\ndrop_log_rate = \"30/min\"\n\
             keep_files = 3\n",
        );
        let from_file = report(&env(&[("GEOBLOCK_VAR_DIR", &var)])).unwrap();
        assert!(from_file.file_present);
        assert_eq!(
            find(&from_file, "protected_countries"),
            (&json!(["DE", "US"]), Source::File)
        );
        // Limits exist for the configured countries only; unset ones are null defaults.
        assert_eq!(
            find(&from_file, "dataset.sanity.US.min_ipv4_ranges"),
            (&json!(20000), Source::File)
        );
        assert_eq!(
            find(&from_file, "dataset.sanity.US.max_ipv4_addresses"),
            (&Value::Null, Source::Default)
        );
        assert_eq!(
            find(&from_file, "dataset.sanity.DE.min_ipv4_ranges"),
            (&Value::Null, Source::Default)
        );
        assert!(
            from_file
                .entries
                .iter()
                .all(|entry| !entry.key.starts_with("dataset.sanity.KR"))
        );
        assert_eq!(
            find(&from_file, "reconcile.deep_interval"),
            (&json!(3600.0), Source::File)
        );
        assert_eq!(
            find(&from_file, "reconcile.lock_timeout"),
            (&json!("inf"), Source::File)
        );
        assert_eq!(
            find(&from_file, "logging.accept_log_rate"),
            (&json!("5/sec"), Source::File)
        );
        assert_eq!(
            find(&from_file, "logging.drop_log_rate"),
            (&json!("30/min"), Source::File)
        );
        assert_eq!(
            find(&from_file, "logging.keep_files"),
            (&json!(3), Source::File)
        );

        let with_env = report(&env(&[
            ("GEOBLOCK_VAR_DIR", &var),
            ("GEOBLOCK_DROP_LOG_RATE", "unlimited"),
            ("GEOBLOCK_PROTECTED_COUNTRIES", "KR"),
            ("GEOBLOCK_KR_MIN_IPV4_THRESHOLD", "7"),
            ("GEOBLOCK_RECONCILE_DEEP_INTERVAL", "60"),
        ]))
        .unwrap();
        assert_eq!(
            find(&with_env, "protected_countries"),
            (&json!(["KR"]), Source::Env)
        );
        assert_eq!(
            find(&with_env, "dataset.sanity.KR.min_ipv4_ranges"),
            (&json!(7), Source::Env)
        );
        assert_eq!(
            find(&with_env, "dataset.sanity.KR.max_ipv4_addresses"),
            (&json!(268_435_456), Source::Default)
        );
        assert_eq!(
            find(&with_env, "reconcile.deep_interval"),
            (&json!(60.0), Source::Env)
        );
        assert_eq!(
            find(&with_env, "logging.accept_log_rate"),
            (&json!("5/sec"), Source::File)
        );
        // The environment can lift a limit the file sets.
        assert_eq!(
            find(&with_env, "logging.drop_log_rate"),
            (&json!("unlimited"), Source::Env)
        );

        // An empty variable of a path or a program leaves the value and the source of the file.
        write_config(
            &dir.join("config.toml"),
            "[paths]\nlog_dir = \"/srv/logs\"\n[programs]\nnft = \"/bin/false\"\n",
        );
        let empty = report(&env(&[
            ("GEOBLOCK_VAR_DIR", &var),
            ("GEOBLOCK_LOG_DIR", ""),
            ("GEOBLOCK_LOCK_DIR", ""),
            ("GEOBLOCK_NFT", ""),
        ]))
        .unwrap();
        assert_eq!(
            find(&empty, "paths.log_dir"),
            (&json!("/srv/logs"), Source::File)
        );
        assert_eq!(
            find(&empty, "paths.lock_dir"),
            (&json!(format!("{var}/locks")), Source::Default)
        );
        assert_eq!(
            find(&empty, "programs.nft"),
            (&json!("/bin/false"), Source::File)
        );

        // A broken file is the error of every command, with the file and the key.
        write_config(&dir.join("config.toml"), "protected_countries = [\"us\"]\n");
        let error = report(&env(&[("GEOBLOCK_VAR_DIR", &var)])).unwrap_err();
        // Without looking for a file there is none to name, and every set variable is `env`.
        let plain = config_report(&Ctx::from_map(&env(&[("GEOBLOCK_VAR_DIR", &var)])).unwrap());
        assert_eq!((plain.file.as_deref(), plain.file_present), (None, false));
        assert_eq!(find(&plain, "paths.var_dir").1, Source::Env);
        assert_eq!(error.code().as_str(), "invalid_config");
        let text = error.to_string();
        assert!(
            text.contains("config.toml: protected_countries[0]"),
            "{text}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_unusable_deep_interval_is_not_the_source_of_its_default() {
        let dir = state_dir("unusable");
        let var = dir.display().to_string();
        let shown = report(&env(&[
            ("GEOBLOCK_VAR_DIR", &var),
            // Unusable, which means the default (docs/configuration.md).
            ("GEOBLOCK_RECONCILE_DEEP_INTERVAL", "soon"),
        ]))
        .unwrap();
        assert_eq!(
            find(&shown, "reconcile.deep_interval"),
            (&json!(86400.0), Source::Default)
        );
        // The value of the file does not count either: the default is the built-in one.
        write_config(
            &dir.join("config.toml"),
            "[reconcile]\ndeep_interval = 3600\n",
        );
        for (text, value, source) in [
            ("soon", 86400.0, Source::Default),
            ("-1", 86400.0, Source::Default),
            (" 60 ", 60.0, Source::Env),
        ] {
            let shown = report(&env(&[
                ("GEOBLOCK_VAR_DIR", &var),
                ("GEOBLOCK_RECONCILE_DEEP_INTERVAL", text),
            ]))
            .unwrap();
            assert_eq!(
                find(&shown, "reconcile.deep_interval"),
                (&json!(value), source),
                "{text}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
