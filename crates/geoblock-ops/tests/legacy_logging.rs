//! Contract: `remove_legacy_logging` against real files and a recorded `systemctl`, without
//! root: only files that carry this repository's contract header are removed, syslog-ng is
//! asked to reload only after its snippet went away, and nothing else in the directories is
//! touched.
//! Inputs: a temporary directory standing in for `/etc`; `systemctl` replaced by a script
//! that lists two active syslog-ng units, fails the reload of one and records every call.
//! Outputs: assertions on the report, the directory and the recorded calls.
//! Must not: touch the real `/etc`, or run the real `systemctl`.

#![expect(
    clippy::unwrap_used,
    reason = "the setup helper fails the test on any error"
)]

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use geoblock_ops::{Ctx, LegacyOutcome, remove_legacy_logging};
use geoblock_state::OpLog;

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The first lines of the two files as 3.0 shipped them.
const SNIPPET: &str = "# Contract: route the kernel log lines of nft-geoblock (prefix `GEOBLOCK-ACCEPT-<TOKEN>: ` or\n# ...\nlog { source(s_local); };\n";
const LOGROTATE: &str = "# Contract: rotate the kernel logs that syslog-ng writes for nft-geoblock (access.jsonl,\n/var/log/nft-geoblock/access.jsonl {\n}\n";

struct Host {
    dir: Dir,
    ctx: Ctx,
    snippet: PathBuf,
    logrotate: PathBuf,
    calls: PathBuf,
}

fn host(label: &str) -> Host {
    let dir = Dir(std::env::temp_dir().join(format!(
        "geoblock-ops-legacy-{label}-{}",
        std::process::id()
    )));
    let _ = std::fs::remove_dir_all(&dir.0);
    let conf_d = dir.0.join("etc/syslog-ng/conf.d");
    let logrotate_d = dir.0.join("etc/logrotate.d");
    std::fs::create_dir_all(&conf_d).unwrap();
    std::fs::create_dir_all(&logrotate_d).unwrap();
    // Files of other services, next to ours.
    std::fs::write(conf_d.join("20-other.conf"), "log { };\n").unwrap();
    std::fs::write(logrotate_d.join("nginx"), "/var/log/nginx/*.log { }\n").unwrap();
    let calls = dir.0.join("systemctl-calls");
    let systemctl = dir.0.join("systemctl");
    std::fs::write(
        &systemctl,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> {calls}\ncase \"$1\" in\n  list-units) printf 'syslog-ng@default.service loaded active running Logger\\nsyslog-ng.service loaded active running Logger\\n' ;;\n  reload) [ \"$2\" = syslog-ng.service ] && {{ echo 'Job failed' >&2; exit 1; }} ;;\nesac\nexit 0\n",
            calls = calls.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&systemctl, std::fs::Permissions::from_mode(0o755)).unwrap();
    let var = dir.0.join("var");
    let env = BTreeMap::from([
        ("GEOBLOCK_VAR_DIR".to_owned(), var.display().to_string()),
        (
            "GEOBLOCK_SYSTEMCTL".to_owned(),
            systemctl.display().to_string(),
        ),
    ]);
    let mut ctx = Ctx::from_map(&env).unwrap();
    // A state directory outside the default looks for nothing in /etc.
    assert!(ctx.settings.legacy_log_configs.is_empty());
    let snippet = conf_d.join("10-nft-geoblock.conf");
    let logrotate = logrotate_d.join("nft-geoblock");
    ctx.settings.legacy_log_configs = vec![snippet.clone(), logrotate.clone()];
    Host {
        dir,
        ctx,
        snippet,
        logrotate,
        calls,
    }
}

fn run(host: &Host) -> geoblock_ops::LegacyLoggingReport {
    let mut log = OpLog::start(&host.ctx.settings, "admin remove-legacy-logging");
    let report = remove_legacy_logging(&host.ctx, &mut log).unwrap();
    log.finish(true, None);
    report
}

fn calls(host: &Host) -> Vec<String> {
    std::fs::read_to_string(&host.calls)
        .unwrap_or_default()
        .lines()
        .map(str::to_owned)
        .collect()
}

fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

#[test]
fn the_installed_files_are_removed_and_syslog_ng_reloads_once() {
    let host = host("installed");
    std::fs::write(&host.snippet, SNIPPET).unwrap();
    std::fs::write(&host.logrotate, LOGROTATE).unwrap();
    let report = run(&host);
    let outcomes: Vec<LegacyOutcome> = report.files.iter().map(|file| file.outcome).collect();
    assert_eq!(outcomes, [LegacyOutcome::Removed, LegacyOutcome::Removed]);
    // Both active units were asked; the one whose reload failed is reported, not fatal.
    assert_eq!(report.reloaded, ["syslog-ng@default.service"]);
    assert_eq!(report.reload_errors.len(), 1);
    assert!(
        report.reload_errors[0].starts_with("syslog-ng.service: "),
        "{:?}",
        report.reload_errors
    );
    assert_eq!(
        calls(&host),
        [
            "list-units --type=service --state=active --plain --no-legend syslog-ng.service syslog-ng@*.service",
            "reload syslog-ng@default.service",
            "reload syslog-ng.service",
        ]
    );
    // Only our two files are gone.
    assert_eq!(names(host.snippet.parent().unwrap()), ["20-other.conf"]);
    assert_eq!(names(host.logrotate.parent().unwrap()), ["nginx"]);

    // Again: nothing to do, nothing reloaded.
    let again = run(&host);
    assert!(
        again
            .files
            .iter()
            .all(|file| file.outcome == LegacyOutcome::Absent)
    );
    assert!(again.reloaded.is_empty() && again.reload_errors.is_empty());
    assert_eq!(calls(&host).len(), 3);
    drop(host.dir);
}

#[test]
fn a_file_someone_else_put_there_is_kept() {
    let host = host("foreign");
    // Same paths, other content: the administrator's own files.
    std::fs::write(&host.snippet, "log { source(s_mine); };\n").unwrap();
    std::fs::write(&host.logrotate, "# Contract: rotate my own logs\n/x { }\n").unwrap();
    let report = run(&host);
    for file in &report.files {
        assert_eq!(file.outcome, LegacyOutcome::Kept, "{file:?}");
        assert!(
            file.reason
                .as_deref()
                .unwrap()
                .contains("no contract header"),
            "{file:?}"
        );
    }
    assert!(host.snippet.exists() && host.logrotate.exists());
    assert!(calls(&host).is_empty(), "nothing removed, nothing reloaded");

    // A symlink at the path is not followed, whatever it points to.
    std::fs::remove_file(&host.snippet).unwrap();
    let target = host.dir.0.join("elsewhere.conf");
    std::fs::write(&target, SNIPPET).unwrap();
    std::os::unix::fs::symlink(&target, &host.snippet).unwrap();
    let report = run(&host);
    assert_eq!(report.files[0].outcome, LegacyOutcome::Kept);
    assert_eq!(
        report.files[0].reason.as_deref(),
        Some("not a regular file")
    );
    assert!(target.exists());
}

#[test]
fn removing_only_the_logrotate_file_reloads_nothing() {
    let host = host("logrotate-only");
    std::fs::write(&host.logrotate, LOGROTATE).unwrap();
    let report = run(&host);
    let outcomes: Vec<LegacyOutcome> = report.files.iter().map(|file| file.outcome).collect();
    assert_eq!(outcomes, [LegacyOutcome::Absent, LegacyOutcome::Removed]);
    assert!(report.reloaded.is_empty());
    assert!(calls(&host).is_empty());
}
