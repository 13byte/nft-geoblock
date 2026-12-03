//! Contract: end-to-end tests of the `nft-geoblock` binary that need no kernel: help, version, schema,
//! usage errors, validation before any state is touched, `list` over a fixture state
//! directory, the database precondition, `logs` over a fixture operation log, and
//! `logs --follow` ending when its reader goes away.
//! Inputs: the built binary (`CARGO_BIN_EXE_nft-geoblock`), private directories under the temp dir.
//! Invariants: the child environment is cleared except `PATH` and the `GEOBLOCK_*` variables set
//! here, so the host's state and logs are never read; nothing outside the temp dir is written.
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
        .env("GEOBLOCK_LOG_DIR", base.join("logs"));
    command.output().unwrap()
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
    assert_eq!(doc["data"]["layout"], 1);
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
    let output = nft_geoblock(&["block", "KR", "--json"], Some(&state));
    assert_eq!(code(&output), 2);
    assert_eq!(error_code(&output), "protected_country");
    assert_eq!(document(&output)["command"], "block");
    assert!(!state.exists(), "nothing was created");
    assert_eq!(
        std::fs::read_dir(dir.path()).unwrap().count(),
        0,
        "no log either"
    );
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
    settings.kr_min_ipv4_threshold = 1;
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
