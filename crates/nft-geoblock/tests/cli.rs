//! Contract: end-to-end tests of the `nft-geoblock` binary that need no kernel: help, version, schema,
//! usage errors, validation before any state is touched, `list` over a fixture state
//! directory, the database precondition, `logs` over a fixture operation log, and
//! `logs --follow` ending when its reader goes away.
//! Inputs: the built binary (`CARGO_BIN_EXE_nft-geoblock`), private directories under the temp dir.
//! Invariants: the child environment is cleared except `PATH` and the `GEOBLOCK_*` variables set
//! here, so the host's state, logs, configuration file (looked for in the state directory, as
//! for every state directory that is not the default one) and SSH sessions (a private proc
//! directory) are never read; nothing outside the temp dir is written.
//! Must not: run as a kernel test (no command here reaches `nft`).

#![allow(clippy::unwrap_used, clippy::panic)]

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use geoblock_core::canon::Sha256Hex;
use geoblock_core::country::KR;
use geoblock_core::time::UtcSecond;
use geoblock_dataset::{RawCountry, SourceInfo, encode_dataset, publish};
use geoblock_state::{Settings, Store, WriterLock};
use serde_json::Value;

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "nft-geoblock-cli-e2e-{}-{}-{name}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Run the binary with a hermetic environment: logs and state under `dir` when given.
fn nft_geoblock(args: &[&str], dir: Option<&Path>) -> Output {
    nft_geoblock_with(args, dir, &[])
}

/// `nft-geoblock` with `extra` variables set.
fn nft_geoblock_with(args: &[&str], dir: Option<&Path>, extra: &[(&str, &OsStr)]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_nft-geoblock"));
    command.env_clear().args(args).envs(extra.iter().copied());
    if let Ok(path) = std::env::var("PATH") {
        command.env("PATH", path);
    }
    let base = dir.map_or_else(
        || std::env::temp_dir().join("nft-geoblock-cli-e2e-none"),
        Path::to_path_buf,
    );
    command
        .env("GEOBLOCK_VAR_DIR", &base)
        .env("GEOBLOCK_LOG_DIR", base.join("logs"))
        .env("GEOBLOCK_PROC_DIR", base.join("proc"));
    command.output().unwrap()
}

/// Write a configuration file with the mode an administrator gives it, whatever the umask of
/// the test run (a group-writable file would be refused).
fn write_config(path: &Path, text: &str) {
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
}

fn code(output: &Output) -> i32 {
    output.status.code().unwrap()
}

/// The single stdout line as JSON.
fn document(output: &Output) -> Value {
    let text = String::from_utf8(output.stdout.clone()).unwrap();
    assert_eq!(text.lines().count(), 1, "exactly one line: {text}");
    serde_json::from_str(&text).unwrap()
}

fn error_code(output: &Output) -> String {
    let doc = document(output);
    assert_eq!(doc["schema"], "geoblock.v1");
    assert_eq!(doc["ok"], false);
    assert_eq!(
        doc["error"]["exit_code"].as_i64(),
        Some(i64::from(code(output)))
    );
    doc["error"]["code"].as_str().unwrap().to_owned()
}

fn is_root() -> bool {
    geoblock_kernel::effective_uid() == 0
}

#[test]
fn bare_nft_geoblock_prints_help_and_exits_zero() {
    for args in [&[][..], &["help"], &["--help"], &["-h"]] {
        let output = nft_geoblock(args, None);
        assert_eq!(code(&output), 0);
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(text.contains("Usage: nft-geoblock"), "{text}");
        assert!(text.contains("admin boot-restore"));
    }
    let output = nft_geoblock(&["allow", "--help"], None);
    assert_eq!(code(&output), 0);
    assert!(
        String::from_utf8(output.stdout)
            .unwrap()
            .starts_with("Usage: nft-geoblock allow CC")
    );
}

#[test]
fn version_and_schema_are_json_documents() {
    let output = nft_geoblock(&["version", "--json"], None);
    assert_eq!(code(&output), 0);
    let doc = document(&output);
    assert_eq!(doc["command"], "version");
    assert_eq!(doc["data"]["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(doc["data"]["layout"], 4);
    let keys: Vec<&String> = doc.as_object().unwrap().keys().collect();
    assert_eq!(keys.len(), 4);

    let output = nft_geoblock(&["--json", "schema"], None);
    assert_eq!(code(&output), 0);
    let schema = document(&output);
    assert_eq!(schema["data"]["schema_versions"]["envelope"], "geoblock.v1");
    assert_eq!(schema["data"]["exit_codes"].as_array().unwrap().len(), 7);
    let commands = schema["data"]["commands"].as_array().unwrap();
    assert!(commands.iter().any(|c| c["name"] == "admin probe-tcp"));
    let markdown = nft_geoblock(&["schema", "--markdown", "--json"], None);
    assert!(
        String::from_utf8(markdown.stdout)
            .unwrap()
            .starts_with("# nft-geoblock")
    );
}

#[test]
fn unknown_command_is_a_usage_error_in_both_modes() {
    let output = nft_geoblock(&["nosuch"], None);
    assert_eq!(code(&output), 2);
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.starts_with("error[unknown_command]: "), "{stderr}");

    let output = nft_geoblock(&["nosuch", "--json"], None);
    assert_eq!(code(&output), 2);
    assert_eq!(error_code(&output), "unknown_command");
    assert_eq!(document(&output)["command"], "nft-geoblock");
}

#[test]
fn protected_country_is_refused_before_touching_anything() {
    let dir = TempDir::new("block-kr");
    let state = dir.path().join("state");
    // Which country is protected is configuration, so the command needs root like every
    // writer; either way it fails before anything exists.
    let refused = if is_root() {
        (2, "protected_country")
    } else {
        (6, "not_root")
    };
    let output = nft_geoblock(&["block", "KR", "--json"], Some(&state));
    assert_eq!((code(&output), error_code(&output).as_str()), refused);
    assert_eq!(document(&output)["command"], "block");
    // The configured protected countries are the ones refused.
    let us: &[(&str, &OsStr)] = &[("GEOBLOCK_PROTECTED_COUNTRIES", OsStr::new("US,DE"))];
    for country in ["US", "de"] {
        let output = nft_geoblock_with(&["block", country, "--json"], Some(&state), us);
        assert_eq!((code(&output), error_code(&output).as_str()), refused);
    }
    assert!(!state.exists(), "nothing was created");
    assert_eq!(
        std::fs::read_dir(dir.path()).unwrap().count(),
        0,
        "no log either"
    );
    // KR is an ordinary country there: the request gets as far as the missing database.
    if is_root() {
        let output = nft_geoblock_with(&["block", "KR", "--json"], Some(&state), us);
        assert_eq!(
            (code(&output), error_code(&output).as_str()),
            (6, "database_unavailable")
        );
    }
}

#[test]
fn bad_duration_is_a_usage_error() {
    let output = nft_geoblock(&["allow", "US", "--duration", "3x", "--json"], None);
    assert_eq!(code(&output), 2);
    assert_eq!(error_code(&output), "invalid_duration");
}

#[test]
fn status_without_a_database_is_a_precondition_failure() {
    let dir = TempDir::new("status-empty");
    let expected = if is_root() {
        "database_unavailable"
    } else {
        "not_root"
    };
    let output = nft_geoblock(&["status", "--json"], Some(dir.path()));
    assert_eq!(code(&output), 6);
    assert_eq!(error_code(&output), expected);
    let text = nft_geoblock(&["status"], Some(dir.path()));
    assert_eq!(code(&text), 6);
    assert!(text.stdout.is_empty());
    assert!(
        String::from_utf8(text.stderr)
            .unwrap()
            .starts_with(&format!("error[{expected}]: "))
    );
}

/// `nft-geoblock` as an unprivileged user: directly when not root, else a copy run by `setpriv`
/// (the build directory may not be reachable for that user). `None` when that is impossible.
fn nft_geoblock_unprivileged(args: &[&str], dir: &Path) -> Option<Output> {
    if !is_root() {
        return Some(nft_geoblock(args, Some(dir)));
    }
    let bin = dir.join("nft-geoblock");
    std::fs::copy(env!("CARGO_BIN_EXE_nft-geoblock"), &bin).unwrap();
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o777)).unwrap();
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    let bin = bin.to_string_lossy().into_owned();
    let mut command = Command::new("setpriv");
    command
        .args(["--reuid=65534", "--regid=65534", "--clear-groups", "--"])
        .arg(&bin)
        .args(args)
        .env_clear()
        .env("GEOBLOCK_VAR_DIR", dir.join("state"))
        .env("GEOBLOCK_LOG_DIR", dir.join("state").join("logs"));
    command.output().ok()
}

#[test]
fn commands_that_need_root_refuse_a_non_root_caller_before_touching_anything() {
    for line in [
        &["allow", "US", "--json"][..],
        &["reconcile", "--json"],
        &["status", "--json"],
        &["doctor", "--json"],
        &["admin", "foreign-view", "--json"],
        // Into the running system; refused long before the first path is looked at.
        &["admin", "install", "--json"],
    ] {
        let dir = TempDir::new("not-root");
        let state = dir.path().join("state");
        let Some(output) = nft_geoblock_unprivileged(line, dir.path()) else {
            return;
        };
        assert_eq!(code(&output), 6, "{line:?}");
        assert_eq!(error_code(&output), "not_root", "{line:?}");
        assert!(!state.exists(), "{line:?}: nothing was created");
    }
}

#[test]
fn admin_install_below_a_root_needs_no_root_and_is_complete_and_repeatable() {
    let dir = TempDir::new("install");
    let root = dir.path().join("root");
    let root_text = root.to_str().unwrap().to_owned();
    let state = dir.path().join("state");
    let install = |extra: &[&'static str]| {
        let mut args = vec!["admin", "install", "--root", root_text.as_str(), "--json"];
        args.extend_from_slice(extra);
        args
    };

    // The plan, as an unprivileged user: every file would be created, nothing is.
    let Some(output) = nft_geoblock_unprivileged(&install(&["--dry-run"]), dir.path()) else {
        return;
    };
    assert_eq!(code(&output), 0, "{output:?}");
    let plan = document(&output);
    assert_eq!(plan["command"], "admin install");
    assert_eq!(plan["data"]["dry_run"], true);
    assert_eq!(plan["data"]["daemon_reload"], false);
    let files = plan["data"]["files"].as_array().unwrap();
    assert_eq!(files.len(), 10);
    assert!(files.iter().all(|file| file["action"] == "create"));
    assert!(!root.exists() && !state.exists());

    // The installation, under a umask that would make everything private.
    let mut command = Command::new("sh");
    command
        .args(["-c", "umask 077 && exec \"$0\" \"$@\""])
        .arg(env!("CARGO_BIN_EXE_nft-geoblock"))
        .args(install(&[]))
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("GEOBLOCK_VAR_DIR", &state)
        .env("GEOBLOCK_LOG_DIR", state.join("logs"))
        .env("GEOBLOCK_PROC_DIR", state.join("proc"));
    let output = command.output().unwrap();
    assert_eq!(code(&output), 0, "{output:?}");
    let done = document(&output);
    assert_eq!(done["data"]["dry_run"], false);
    assert_eq!(done["data"]["files"], plan["data"]["files"]);
    let release = done["data"]["release"].as_str().unwrap();
    let mode = |relative: &str| {
        std::fs::metadata(root.join(relative))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777
    };
    let binary = format!("usr/local/nft-geoblock/releases/{release}/bin/nft-geoblock");
    assert_eq!(mode(&binary), 0o755);
    assert_eq!(mode("usr/local/nft-geoblock/releases"), 0o755);
    assert_eq!(mode("etc/systemd/system"), 0o755);
    assert_eq!(mode("etc/systemd/system/nft-geoblock-logd.service"), 0o644);
    assert_eq!(mode("etc/nft-geoblock/config.toml"), 0o644);
    assert_eq!(
        std::fs::read_link(root.join("usr/local/bin/nft-geoblock")).unwrap(),
        Path::new("/usr/local/nft-geoblock/current/bin/nft-geoblock")
    );
    // The copy behind `current` is this binary: it runs, and says the same version.
    let installed = Command::new(root.join("usr/local/nft-geoblock/current/bin/nft-geoblock"))
        .args(["version", "--json"])
        .env_clear()
        .output()
        .unwrap();
    assert_eq!(
        document(&installed)["data"],
        document(&nft_geoblock(&["version", "--json"], None))["data"]
    );
    // A tree nobody runs from: no operation log, no state.
    assert!(!state.exists());

    // Again, in text mode: nothing to do, said per file.
    let mut args = install(&[]);
    args.retain(|arg| *arg != "--json");
    let output = nft_geoblock(&args, Some(&state));
    assert_eq!(code(&output), 0, "{output:?}");
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains(&format!("release: {release}\n")), "{text}");
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(
        lines.iter().filter(|l| l.starts_with("unchanged ")).count(),
        9,
        "{text}"
    );
    assert_eq!(
        lines.iter().filter(|l| l.starts_with("keep ")).count(),
        1,
        "{text}"
    );
    assert!(
        text.ends_with("daemon_reload: false\nrestart_needed: -\n"),
        "{text}"
    );
}

#[test]
fn commands_without_settings_ignore_a_broken_environment() {
    let bad = OsStr::from_bytes(b"/tmp/\xff");
    let env = [("GEOBLOCK_ACCEPT_LOG_RATE", bad)];
    for args in [
        &[][..],
        &["help"],
        &["version", "--json"],
        &["schema", "--json"],
    ] {
        let output = nft_geoblock_with(args, None, &env);
        assert_eq!(code(&output), 0, "{args:?}");
    }
    let dir = TempDir::new("bad-env");
    let output = nft_geoblock_with(&["list", "--json"], Some(dir.path()), &env);
    assert_eq!(code(&output), 1);
    assert_eq!(error_code(&output), "invalid_setting");
}

/// A stand-in `nft` that reads the script, prints `stderr` and exits with `status`.
fn fake_nft(dir: &Path, name: &str, status: i32, stderr: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(
        &path,
        format!("#!/bin/sh\ncat >/dev/null\nprintf '%s\\n' '{stderr}' >&2\nexit {status}\n"),
    )
    .unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

#[test]
fn check_reports_a_rejected_script_and_fails_when_nft_cannot_run() {
    if !is_root() {
        return;
    }
    let dir = TempDir::new("check");
    fixture(dir.path());
    let rejected = "/dev/stdin:1:1-5: Error: syntax error";
    let rejecting = fake_nft(dir.path(), "nft-rejects", 1, rejected);
    let output = nft_geoblock_with(
        &["check", "--json"],
        Some(dir.path()),
        &[("GEOBLOCK_NFT", rejecting.as_os_str())],
    );
    assert_eq!(code(&output), 3);
    let doc = document(&output);
    assert_eq!(doc["ok"], true);
    assert_eq!(doc["data"]["ok"], false);
    assert_eq!(doc["data"]["stderr"], rejected);
    let denied = fake_nft(
        dir.path(),
        "nft-denied",
        1,
        "netlink: Error: cache initialization failed: Operation not permitted",
    );
    let output = nft_geoblock_with(
        &["check", "--json"],
        Some(dir.path()),
        &[("GEOBLOCK_NFT", denied.as_os_str())],
    );
    assert_eq!(code(&output), 1);
    assert_eq!(error_code(&output), "program_failed");
}

#[test]
fn config_shows_every_setting_and_where_it_comes_from() {
    let dir = TempDir::new("config");
    let var = dir.path().display().to_string();
    let entry = |doc: &Value, key: &str| -> (Value, String) {
        let entries = doc["data"]["entries"].as_array().unwrap();
        let found = entries.iter().find(|entry| entry["key"] == key);
        let found = found.unwrap_or_else(|| panic!("no entry {key}: {doc}"));
        (
            found["value"].clone(),
            found["source"].as_str().unwrap().to_owned(),
        )
    };
    let json = |text: &str| -> Value { serde_json::from_str(text).unwrap() };

    // No file: the defaults of an installation that was never configured. No root needed.
    let output = nft_geoblock(&["config", "--json"], Some(dir.path()));
    assert_eq!(
        code(&output),
        0,
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let doc = document(&output);
    assert_eq!(doc["command"], "config");
    assert_eq!(doc["data"]["file"], format!("{var}/config.toml"));
    assert_eq!(doc["data"]["file_present"], false);
    assert_eq!(
        entry(&doc, "protected_countries"),
        (json(r#"["KR"]"#), "default".to_owned())
    );
    assert_eq!(
        entry(&doc, "dataset.sanity.KR.min_ipv4_ranges"),
        (json("1000"), "default".to_owned())
    );
    assert_eq!(
        entry(&doc, "dataset.sanity.KR.max_ipv4_addresses"),
        (json("268435456"), "default".to_owned())
    );
    assert_eq!(
        entry(&doc, "paths.var_dir"),
        (Value::from(var.clone()), "env".to_owned())
    );
    assert_eq!(
        entry(&doc, "paths.proc_dir"),
        (Value::from(format!("{var}/proc")), "env".to_owned())
    );

    // The file, then the environment over the file.
    write_config(
        &dir.path().join("config.toml"),
        "protected_countries = [\"US\", \"DE\"]\n\n[dataset.sanity.US]\nmin_ipv4_ranges = 20000\n\
         \n[logging]\naccept_log_rate = \"5/sec\"\n",
    );
    let doc = document(&nft_geoblock(&["config", "--json"], Some(dir.path())));
    assert_eq!(doc["data"]["file_present"], true);
    assert_eq!(
        entry(&doc, "protected_countries"),
        (json(r#"["DE","US"]"#), "file".to_owned())
    );
    assert_eq!(
        entry(&doc, "dataset.sanity.US.min_ipv4_ranges"),
        (json("20000"), "file".to_owned())
    );
    assert_eq!(
        entry(&doc, "dataset.sanity.DE.max_ipv4_addresses"),
        (Value::Null, "default".to_owned())
    );
    assert_eq!(
        entry(&doc, "logging.accept_log_rate"),
        (Value::from("5/sec"), "file".to_owned())
    );
    let over: &[(&str, &OsStr)] = &[
        ("GEOBLOCK_PROTECTED_COUNTRIES", OsStr::new("JP")),
        ("GEOBLOCK_ACCEPT_LOG_RATE", OsStr::new("2/hour")),
    ];
    let doc = document(&nft_geoblock_with(
        &["config", "--json"],
        Some(dir.path()),
        over,
    ));
    assert_eq!(
        entry(&doc, "protected_countries"),
        (json(r#"["JP"]"#), "env".to_owned())
    );
    assert_eq!(
        entry(&doc, "logging.accept_log_rate"),
        (Value::from("2/hour"), "env".to_owned())
    );

    // Text: the file line, then one aligned row per setting.
    let text = nft_geoblock(&["config"], Some(dir.path()));
    let text = String::from_utf8(text.stdout).unwrap();
    let mut lines = text.lines();
    assert_eq!(
        lines.next(),
        Some(format!("config file: {var}/config.toml").as_str())
    );
    assert!(lines.next().unwrap().starts_with("KEY "), "{text}");
    let row: Vec<&str> = lines.next().unwrap().split_whitespace().collect();
    assert_eq!(
        row,
        [
            "protected_countries",
            r#"["DE","US"]"#,
            "file",
            "GEOBLOCK_PROTECTED_COUNTRIES"
        ]
    );

    // A file named explicitly wins over the one beside the state.
    let other = dir.path().join("other.toml");
    write_config(&other, "protected_countries = [\"FR\"]\n");
    let named: &[(&str, &OsStr)] = &[("GEOBLOCK_CONFIG", other.as_os_str())];
    let doc = document(&nft_geoblock_with(
        &["config", "--json"],
        Some(dir.path()),
        named,
    ));
    assert_eq!(doc["data"]["file"], other.display().to_string());
    assert_eq!(
        entry(&doc, "protected_countries"),
        (json(r#"["FR"]"#), "file".to_owned())
    );
}

#[test]
fn an_invalid_configuration_fails_every_command_and_names_the_key() {
    let dir = TempDir::new("config-invalid");
    let file = dir.path().join("config.toml");
    for (content, needle) in [
        (
            "protected_countries = [\"kr\"]\n",
            "protected_countries[0]: \"kr\" is not a country code",
        ),
        ("protected_countries = []\n", "at least one country"),
        ("protected = [\"KR\"]\n", "unknown key protected"),
        ("[paths]\nstate = \"/x\"\n", "unknown key paths.state"),
        (
            "[dataset.sanity.US]\nmin_ipv4_ranges = 1\n",
            "US is not in protected_countries",
        ),
        ("protected_countries = [\"KR\"\n", "line 1: "),
    ] {
        write_config(&file, content);
        // Commands that need no root: the configuration is read before anything else.
        for args in [
            &["config", "--json"][..],
            &["list", "--json"],
            &["explain", "192.0.2.1", "--json"],
        ] {
            let output = nft_geoblock(args, Some(dir.path()));
            assert_eq!(
                (code(&output), error_code(&output).as_str()),
                (1, "invalid_config"),
                "{content:?} {args:?}"
            );
            let message = document(&output)["error"]["message"]
                .as_str()
                .unwrap()
                .to_owned();
            assert!(message.contains(needle), "{content:?}: {message}");
            assert!(message.contains(&file.display().to_string()), "{message}");
        }
    }
    // Commands that never read the configuration still work.
    for args in [&["version", "--json"][..], &["schema", "--json"], &["help"]] {
        assert_eq!(code(&nft_geoblock(args, Some(dir.path()))), 0, "{args:?}");
    }
    // An invalid variable is refused like before.
    std::fs::remove_file(&file).unwrap();
    let bad: &[(&str, &OsStr)] = &[("GEOBLOCK_PROTECTED_COUNTRIES", OsStr::new("kr"))];
    let output = nft_geoblock_with(&["config", "--json"], Some(dir.path()), bad);
    assert_eq!(
        (code(&output), error_code(&output).as_str()),
        (1, "invalid_setting")
    );
    // A file that others can write is not trusted.
    std::fs::write(&file, "").unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o666)).unwrap();
    let output = nft_geoblock(&["config", "--json"], Some(dir.path()));
    assert_eq!(error_code(&output), "invalid_config");
    let message = document(&output)["error"]["message"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(message.contains("writable by group or others"), "{message}");
}

#[test]
fn the_protected_countries_of_the_configuration_lead_the_list() {
    let dir = TempDir::new("list-protected");
    fixture(dir.path());
    write_config(
        &dir.path().join("config.toml"),
        "protected_countries = [\"DE\"]\n",
    );
    let doc = document(&nft_geoblock(&["list", "--json"], Some(dir.path())));
    let rows = doc["data"]["countries"].as_array().unwrap();
    let view: Vec<(&str, &str)> = rows
        .iter()
        .map(|row| {
            (
                row["code"].as_str().unwrap(),
                row["action"].as_str().unwrap(),
            )
        })
        .collect();
    // DE is always allowed now and KR an ordinary, blocked country.
    assert_eq!(view, [("DE", "allow"), ("KR", "block"), ("US", "block")]);
    let explain = |address: &str| {
        let output = nft_geoblock(&["explain", address, "--json"], Some(dir.path()));
        let data = document(&output)["data"].clone();
        (
            data["matched"].as_str().unwrap().to_owned(),
            data["verdict"].as_str().unwrap().to_owned(),
            format!(
                "{} {}",
                data["log_prefix"].as_str().unwrap(),
                data["log_cc"].as_str().unwrap()
            ),
        )
    };
    let triple = |a: &str, b: &str, c: &str| (a.to_owned(), b.to_owned(), c.to_owned());
    assert_eq!(
        explain("198.51.100.9"),
        triple("protected", "accept", "GEOBLOCK-ACCEPT DE")
    );
    assert_eq!(
        explain("203.0.113.9"),
        triple("country", "drop", "GEOBLOCK-DROP KR")
    );
    // A protected country must have ranges in both families, whichever country it is: US
    // has no IPv6 range in this dataset.
    let us: &[(&str, &OsStr)] = &[("GEOBLOCK_PROTECTED_COUNTRIES", OsStr::new("US"))];
    let output = nft_geoblock_with(&["explain", "198.18.0.9", "--json"], Some(dir.path()), us);
    assert_eq!(
        (code(&output), error_code(&output).as_str()),
        (1, "protected_country_without_ranges")
    );
}

fn raw(entries: &[(&str, &[&str], &[&str])]) -> BTreeMap<String, RawCountry> {
    entries
        .iter()
        .map(|(code, v4, v6)| {
            let country = RawCountry {
                v4: v4.iter().map(|s| (*s).to_owned()).collect(),
                v6: v6.iter().map(|s| (*s).to_owned()).collect(),
            };
            ((*code).to_owned(), country)
        })
        .collect()
}

/// A state directory with a database and a published dataset of KR, DE and US.
fn fixture(dir: &Path) {
    let mut settings = Settings::for_var_dir(dir).unwrap();
    settings.sanity.entry(KR).or_default().min_ipv4_ranges = Some(1);
    Store::create_or_migrate(&settings.db_path, false).unwrap();
    let mut store = Store::open(&settings).unwrap();
    let lock = WriterLock::acquire(&settings, Some(Duration::ZERO)).unwrap();
    let dataset = encode_dataset(raw(&[
        ("KR", &["203.0.113.0/25"], &["2001:db8:1::/48"]),
        (
            "DE",
            &["198.51.100.0/24", "192.0.2.0/24"],
            &["2001:db8:2::/48"],
        ),
        ("US", &["198.18.0.0/15"], &[]),
    ]))
    .unwrap();
    let zero = Sha256Hex::parse(&"0".repeat(64)).unwrap();
    let source = SourceInfo {
        source_url: "https://example.invalid/dbip-country-lite.mmdb.gz".to_owned(),
        validators: geoblock_dataset::Validators::default(),
        raw_sha256: zero.clone(),
        compressed_sha256: Some(zero),
        last_check: "{}".to_owned(),
    };
    let now = UtcSecond::from_unix(1_790_000_000).unwrap();
    publish(&settings, &mut store, &lock, &dataset, &source, now).unwrap();
}

#[test]
fn list_reads_the_fixture_state() {
    let dir = TempDir::new("list");
    fixture(dir.path());
    let output = nft_geoblock(&["list", "--json"], Some(dir.path()));
    assert_eq!(
        code(&output),
        0,
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let doc = document(&output);
    assert_eq!(doc["command"], "list");
    let rows = doc["data"]["countries"].as_array().unwrap();
    let codes: Vec<&str> = rows.iter().filter_map(|row| row["code"].as_str()).collect();
    assert_eq!(codes, ["KR", "DE", "US"], "protected first, then by code");
    assert_eq!(rows[0]["action"], "allow");
    assert_eq!(rows[1]["ipv4_ranges"], 2);
    assert_eq!(rows[2]["ipv6_ranges"], 0);

    let filtered = nft_geoblock(&["list", "--json", "--filter", "us"], Some(dir.path()));
    let doc = document(&filtered);
    assert_eq!(doc["data"]["countries"].as_array().unwrap().len(), 1);

    let by_name = nft_geoblock(
        &["list", "--json", "--filter", " GERMAN "],
        Some(dir.path()),
    );
    let doc = document(&by_name);
    let rows = doc["data"]["countries"].as_array().unwrap();
    assert_eq!(rows.len(), 1, "{doc}");
    assert_eq!(
        (&rows[0]["code"], &rows[0]["name"]),
        (&"DE".into(), &"Germany".into())
    );

    let text = nft_geoblock(&["list"], Some(dir.path()));
    let text = String::from_utf8(text.stdout).unwrap();
    assert!(text.starts_with("CODE  ACTION"), "{text}");
    assert_eq!(text.lines().count(), 4);
}

#[test]
fn allow_of_a_country_outside_the_catalog_is_refused() {
    let dir = TempDir::new("allow-zz");
    fixture(dir.path());
    let output = nft_geoblock(&["allow", "ZZ", "--json"], Some(dir.path()));
    let code_text = error_code(&output);
    if is_root() {
        assert_eq!((code(&output), code_text.as_str()), (2, "unknown_country"));
    } else {
        assert!(
            [(2, "unknown_country"), (6, "not_root")]
                .contains(&(code(&output), code_text.as_str())),
            "{code_text}"
        );
    }
}

#[test]
fn logs_json_prints_the_newest_stored_events_as_written() {
    let dir = TempDir::new("logs");
    let logs = dir.path().join("logs");
    std::fs::create_dir_all(&logs).unwrap();
    let events: Vec<String> = (0..7)
        .map(|seq| {
            format!(
                "{{\"schema\":\"geoblock.op.v1\",\"ts\":\"2026-12-03T00:42:04+09:00\",\
                 \"op_id\":\"0123456789abcdef\",\"seq\":{seq},\"command\":\"update\",\
                 \"step\":\"s\",\"ok\":true,\"duration_ms\":1,\"detail\":{{\"n\": {seq}}}}}"
            )
        })
        .collect();
    std::fs::write(logs.join("update.jsonl"), events.join("\n") + "\n").unwrap();
    let output = nft_geoblock(
        &["logs", "--json", "--lines", "5", "--stream", "update"],
        Some(dir.path()),
    );
    assert_eq!(
        code(&output),
        0,
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).unwrap();
    assert_eq!(text, events[2..].join("\n") + "\n");
    // A symlinked log is refused.
    std::fs::rename(logs.join("update.jsonl"), logs.join("real")).unwrap();
    std::os::unix::fs::symlink(logs.join("real"), logs.join("update.jsonl")).unwrap();
    let output = nft_geoblock(&["logs", "--stream", "update", "--json"], Some(dir.path()));
    assert_eq!(code(&output), 1);
    assert_eq!(error_code(&output), "log_file_unsafe");
}

#[test]
fn logs_follow_on_quiet_logs_exits_when_its_reader_goes_away() {
    let dir = TempDir::new("logs-follow-closed");
    std::fs::create_dir_all(dir.path().join("logs")).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_nft-geoblock"))
        .env_clear()
        .args(["logs", "--follow", "--stream", "ops"])
        .env("GEOBLOCK_VAR_DIR", dir.path())
        .env("GEOBLOCK_LOG_DIR", dir.path().join("logs"))
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    // Let it reach the follow loop, then close the read end. Nothing is ever appended to the
    // log, so no write can report the closed pipe: only the wait between two polls can.
    std::thread::sleep(Duration::from_millis(300));
    drop(child.stdout.take());
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if std::time::Instant::now() >= deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("logs --follow kept running after its reader was gone");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(status.code(), Some(0));
}

/// `nft-geoblock` with `stdout` as its standard output: the exit code and stderr.
fn with_stdout(args: &[&str], stdout: std::process::Stdio) -> (i32, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_nft-geoblock"))
        .env_clear()
        .args(args)
        .stdout(stdout)
        .stderr(std::process::Stdio::piped())
        .output()
        .unwrap();
    (code(&output), String::from_utf8(output.stderr).unwrap())
}

#[test]
fn a_reader_that_is_gone_is_no_error_and_changes_no_exit_code() {
    for (args, expected) in [
        (&["version"][..], 0),
        (&["schema", "--json"], 0),
        (&["nosuch", "--json"], 2),
    ] {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let (code, stderr) = with_stdout(args, writer.into());
        assert_eq!((code, stderr.as_str()), (expected, ""), "{args:?}");
    }
}

#[test]
fn a_result_that_cannot_be_written_fails_the_command() {
    let full = || {
        std::fs::File::options()
            .write(true)
            .open("/dev/full")
            .unwrap()
    };
    let (code, stderr) = with_stdout(&["version"], full().into());
    assert_eq!(code, 1);
    assert!(stderr.starts_with("error[output_failed]: "), "{stderr}");
    // With --json the error document cannot be written either: only the exit code tells.
    let (code, _) = with_stdout(&["version", "--json"], full().into());
    assert_eq!(code, 1);
}
