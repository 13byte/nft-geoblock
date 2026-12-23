//! Contract: `install` against a temporary root and a recorded `systemctl`, without root:
//! the layout, the modes, what a second run and an upgrade do, what is refused before
//! anything is written, and when systemd is asked to reload.
//! Inputs: a temporary directory standing in for `/`; the running test executable standing
//! in for the binary; `systemctl` replaced by a script that records every call, names the
//! main process of the log daemon (none until the test starts one: a process directory in a
//! private proc directory whose `exe` link the test sets) and can be told to fail
//! `daemon-reload`.
//! Outputs: assertions on the report, the tree, the operation log and the recorded calls.
//! Must not: write outside the temporary directory, or run the real `systemctl`.

#![expect(
    clippy::unwrap_used,
    reason = "the setup helper fails the test on any error"
)]

mod common;

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use common::{TempDir, write_program};
use geoblock_core::canon::sha256_hex;
use geoblock_ops::{
    Ctx, INSTALLED_BINARY, InstallAction, InstallKind, InstallOptions, InstallReport, OpsError,
    install,
};
use geoblock_state::OpLog;

struct Host {
    dir: TempDir,
    ctx: Ctx,
    root: PathBuf,
    calls: PathBuf,
    /// `daemon-reload` fails while this file exists.
    broken: PathBuf,
}

/// The process id the recorded `systemctl` reports for a running log daemon.
const DAEMON_PID: u32 = 4242;

const LOG_DAEMON: &str = "nft-geoblock-logd.service";

fn host(label: &str) -> Host {
    let dir = TempDir::new(&format!("install-{label}"));
    let calls = dir.0.join("systemctl-calls");
    let broken = dir.0.join("reload-fails");
    let pid = dir.0.join("daemon-pid");
    let systemctl = dir.0.join("systemctl");
    write_program(
        &systemctl,
        &format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> {calls}\ncase \"$1\" in\n  show) cat {pid} 2>/dev/null || echo 0 ;;\n  daemon-reload) [ -e {broken} ] && {{ echo 'Failed to reload daemon' >&2; exit 1; }} ;;\nesac\nexit 0\n",
            calls = calls.display(),
            pid = pid.display(),
            broken = broken.display(),
        ),
    );
    let env = BTreeMap::from([
        (
            "GEOBLOCK_VAR_DIR".to_owned(),
            dir.0.join("var").display().to_string(),
        ),
        (
            "GEOBLOCK_SYSTEMCTL".to_owned(),
            systemctl.display().to_string(),
        ),
        (
            "GEOBLOCK_PROC_DIR".to_owned(),
            dir.0.join("proc").display().to_string(),
        ),
    ]);
    let ctx = Ctx::from_map(&env).unwrap();
    let root = dir.0.join("root");
    Host {
        dir,
        ctx,
        root,
        calls,
        broken,
    }
}

impl Host {
    /// An installation into a tree no systemd runs from (`--root`).
    fn staged(&self, dry_run: bool) -> Result<InstallReport, OpsError> {
        let options = InstallOptions {
            root: self.root.clone(),
            dry_run,
            reload: false,
        };
        install(&self.ctx, &options, None)
    }

    /// An installation into the running system, recorded in the operation log.
    fn live(&self) -> Result<InstallReport, OpsError> {
        let options = InstallOptions {
            root: self.root.clone(),
            dry_run: false,
            reload: true,
        };
        let mut log = OpLog::start(&self.ctx.settings, "admin install");
        let result = install(&self.ctx, &options, Some(&mut log));
        log.finish(result.is_ok(), None);
        result
    }

    fn calls(&self) -> Vec<String> {
        std::fs::read_to_string(&self.calls)
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    fn path(&self, relative: &str) -> PathBuf {
        self.root.join(relative)
    }

    /// The log daemon is running, and `executable` is what its process runs.
    fn daemon_runs(&self, executable: &Path) {
        let process = self.dir.0.join("proc").join(DAEMON_PID.to_string());
        std::fs::create_dir_all(&process).unwrap();
        let _ = std::fs::remove_file(process.join("exe"));
        std::os::unix::fs::symlink(executable, process.join("exe")).unwrap();
        std::fs::write(self.dir.0.join("daemon-pid"), format!("{DAEMON_PID}\n")).unwrap();
    }
}

fn mode(path: &Path) -> u32 {
    std::fs::symlink_metadata(path)
        .unwrap()
        .permissions()
        .mode()
        & 0o7777
}

fn actions(report: &InstallReport) -> Vec<InstallAction> {
    report.files.iter().map(|file| file.action).collect()
}

/// Every path below `dir`, sorted (links are not followed).
fn tree(dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(next) = pending.pop() {
        for entry in std::fs::read_dir(&next).unwrap() {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_dir() {
                pending.push(entry.path());
            }
            found.push(entry.path());
        }
    }
    found.sort();
    found
}

#[test]
fn a_fresh_root_gets_the_whole_layout_and_a_second_run_changes_nothing() {
    let host = host("fresh");
    let binary = std::fs::read(std::env::current_exe().unwrap()).unwrap();
    let release = sha256_hex(&binary);

    // The plan first: the same report, and not even the root directory is created.
    let plan = host.staged(true).unwrap();
    assert!(plan.dry_run);
    assert!(!host.root.exists());

    let report = host.staged(false).unwrap();
    assert_eq!(actions(&report), actions(&plan));
    assert_eq!(report.files, plan.files);
    assert!(actions(&report).iter().all(|a| *a == InstallAction::Create));
    assert_eq!(report.release, release);
    assert_eq!(report.version, env!("CARGO_PKG_VERSION"));
    assert_eq!(report.replaced_release, None);
    assert!(!report.daemon_reload && report.restart_needed.is_empty());
    let kinds: Vec<InstallKind> = report.files.iter().map(|file| file.kind).collect();
    assert_eq!(
        kinds[..3],
        [InstallKind::Binary, InstallKind::Link, InstallKind::Link]
    );
    assert_eq!(kinds[3..9], [InstallKind::Unit; 6]);
    assert_eq!(kinds[9..], [InstallKind::Config]);

    let prefix = host.path("usr/local/nft-geoblock");
    let installed = prefix.join(format!("releases/{release}/bin/nft-geoblock"));
    assert_eq!(report.files[0].path, installed.display().to_string());
    assert!(std::fs::read(&installed).unwrap() == binary);
    assert_eq!(mode(&installed), 0o755);
    assert_eq!(
        std::fs::read_link(prefix.join("current")).unwrap(),
        PathBuf::from(format!("releases/{release}"))
    );
    // Through the link: the binary the units start.
    assert!(std::fs::read(prefix.join("current/bin/nft-geoblock")).unwrap() == binary);
    assert_eq!(
        std::fs::read_link(host.path("usr/local/bin/nft-geoblock")).unwrap(),
        PathBuf::from(INSTALLED_BINARY)
    );
    let repository = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config");
    let mut units: Vec<String> = std::fs::read_dir(host.path("etc/systemd/system"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    units.sort();
    let mut shipped: Vec<String> = std::fs::read_dir(repository.join("systemd"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    shipped.sort();
    assert_eq!(units, shipped, "every unit of config/systemd, nothing else");
    for unit in &units {
        let path = host.path("etc/systemd/system").join(unit);
        assert_eq!(
            std::fs::read(&path).unwrap(),
            std::fs::read(repository.join("systemd").join(unit)).unwrap(),
            "{unit}"
        );
        assert_eq!(mode(&path), 0o644, "{unit}");
    }
    let config = host.path("etc/nft-geoblock/config.toml");
    assert_eq!(
        std::fs::read(&config).unwrap(),
        std::fs::read(repository.join("config.toml")).unwrap()
    );
    assert_eq!(mode(&config), 0o644);
    for dir in [
        "usr",
        "usr/local/nft-geoblock/releases",
        "usr/local/bin",
        "etc/systemd/system",
        "etc/nft-geoblock",
    ] {
        assert_eq!(mode(&host.path(dir)), 0o755, "{dir}");
    }
    let before = tree(&host.root);
    assert!(
        before
            .iter()
            .all(|path| !path.to_string_lossy().contains(".install-")),
        "no temporary is left: {before:?}"
    );

    // Again: every file as it is, the configuration kept, nothing written.
    let again = host.staged(false).unwrap();
    let mut expected = vec![InstallAction::Unchanged; 9];
    expected.push(InstallAction::Keep);
    assert_eq!(actions(&again), expected);
    assert_eq!(again.replaced_release, None);
    assert_eq!(tree(&host.root), before);
    // A tree nobody runs from: systemd was never asked anything, nothing was logged.
    assert!(host.calls().is_empty());
    assert!(!host.dir.0.join("var").exists());
}

#[test]
fn an_upgrade_switches_the_release_keeps_the_old_one_and_the_configuration() {
    let host = host("upgrade");
    // What an earlier version left: its release, selected; a unit of that version; the
    // administrator's configuration; the command copied into place by hand.
    let old = "0".repeat(64);
    let prefix = host.path("usr/local/nft-geoblock");
    let old_binary = prefix.join(format!("releases/{old}/bin/nft-geoblock"));
    std::fs::create_dir_all(old_binary.parent().unwrap()).unwrap();
    std::fs::write(&old_binary, "old").unwrap();
    std::os::unix::fs::symlink(format!("releases/{old}"), prefix.join("current")).unwrap();
    std::fs::create_dir_all(host.path("usr/local/bin")).unwrap();
    std::fs::write(host.path("usr/local/bin/nft-geoblock"), "copied").unwrap();
    let units = host.path("etc/systemd/system");
    std::fs::create_dir_all(&units).unwrap();
    std::fs::write(units.join(LOG_DAEMON), "[Unit]\nDescription=old\n").unwrap();
    std::fs::write(units.join("other.service"), "[Unit]\n").unwrap();
    let config = host.path("etc/nft-geoblock/config.toml");
    std::fs::create_dir_all(config.parent().unwrap()).unwrap();
    std::fs::write(&config, "protected_countries = [\"US\"]\n").unwrap();
    host.daemon_runs(&old_binary);

    let report = host.live().unwrap();
    assert_eq!(report.replaced_release.as_deref(), Some(old.as_str()));
    let by_path = |suffix: &str| {
        report
            .files
            .iter()
            .find(|file| file.path.ends_with(suffix))
            .unwrap()
            .action
    };
    assert_eq!(by_path("/bin/nft-geoblock"), InstallAction::Create);
    assert_eq!(by_path("/current"), InstallAction::Replace);
    assert_eq!(
        by_path("usr/local/bin/nft-geoblock"),
        InstallAction::Replace
    );
    assert_eq!(by_path(LOG_DAEMON), InstallAction::Replace);
    assert_eq!(by_path("nft-geoblock.service"), InstallAction::Create);
    assert_eq!(by_path("config.toml"), InstallAction::Keep);
    assert_eq!(
        std::fs::read_to_string(&config).unwrap(),
        "protected_countries = [\"US\"]\n"
    );
    assert_eq!(std::fs::read_to_string(&old_binary).unwrap(), "old");
    assert_eq!(
        std::fs::read_link(prefix.join("current")).unwrap(),
        PathBuf::from(format!("releases/{}", report.release))
    );
    assert_eq!(
        std::fs::read_link(host.path("usr/local/bin/nft-geoblock")).unwrap(),
        PathBuf::from(INSTALLED_BINARY)
    );
    assert_eq!(
        std::fs::read_to_string(units.join("other.service")).unwrap(),
        "[Unit]\n"
    );
    // The running log daemon still has the old binary: said, not restarted.
    assert!(report.daemon_reload);
    assert_eq!(report.restart_needed, [LOG_DAEMON]);
    let query = format!("show {LOG_DAEMON} -p MainPID --value");
    assert_eq!(host.calls(), [query.as_str(), "daemon-reload"]);
    let log = std::fs::read_to_string(&host.ctx.settings.ops_log_file).unwrap();
    let step = log
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .find(|event| event["step"] == "install")
        .unwrap();
    assert_eq!(step["command"], "admin install");
    assert_eq!(step["ok"], true);
    assert_eq!(step["detail"]["release"], report.release.as_str());
    assert_eq!(step["detail"]["daemon_reload"], true);
    assert_eq!(step["detail"]["changed"].as_array().unwrap().len(), 9);

    // Again on the running system: nothing to write, and systemd reloads all the same. The
    // daemon was not restarted, so it still runs the old release, and that is still said.
    let again = host.live().unwrap();
    assert!(
        again
            .files
            .iter()
            .all(|file| matches!(file.action, InstallAction::Unchanged | InstallAction::Keep))
    );
    assert_eq!(again.replaced_release, None);
    assert_eq!(again.restart_needed, [LOG_DAEMON]);
    assert_eq!(host.calls()[2..], [query.as_str(), "daemon-reload"]);

    // Restarted: it runs the binary behind `current`, and nothing is left to do.
    host.daemon_runs(&prefix.join(format!("releases/{}/bin/nft-geoblock", report.release)));
    assert!(host.live().unwrap().restart_needed.is_empty());
}

#[test]
fn a_destination_of_the_wrong_type_is_refused_before_anything_is_written() {
    let host = host("refused");
    // A masked unit: the administrator's decision, not overwritten.
    let units = host.path("etc/systemd/system");
    std::fs::create_dir_all(&units).unwrap();
    std::os::unix::fs::symlink("/dev/null", units.join("nft-geoblock-update.timer")).unwrap();
    let before = tree(&host.root);
    let error = host.live().unwrap_err();
    assert_eq!(error.code().as_str(), "install_failed");
    let text = error.to_string();
    assert!(text.contains("nft-geoblock-update.timer"), "{text}");
    assert!(text.contains("nothing was changed"), "{text}");
    assert_eq!(tree(&host.root), before);
    assert!(host.calls().is_empty(), "systemd was not asked to reload");

    // A directory where the command link belongs.
    std::fs::remove_file(units.join("nft-geoblock-update.timer")).unwrap();
    std::fs::create_dir_all(host.path("usr/local/bin/nft-geoblock")).unwrap();
    let before = tree(&host.root);
    let error = host.staged(false).unwrap_err();
    assert!(error.to_string().contains("is a directory"), "{error}");
    assert_eq!(tree(&host.root), before);
}

#[test]
fn an_installation_copied_into_current_by_hand_is_refused_with_the_way_on() {
    let host = host("by-hand");
    // What the 4.0.0 README described: the binary copied to current/bin, no releases.
    let prefix = host.path("usr/local/nft-geoblock");
    std::fs::create_dir_all(prefix.join("current/bin")).unwrap();
    std::fs::write(prefix.join("current/bin/nft-geoblock"), "4.0.0").unwrap();
    let before = tree(&host.root);
    let error = host.staged(false).unwrap_err();
    assert_eq!(error.code().as_str(), "install_failed");
    let text = error.to_string();
    assert!(
        text.contains(&format!(
            "cd {} && mkdir -p releases && mv current releases/by-hand && ln -s \
             releases/by-hand current",
            prefix.display()
        )),
        "{text}"
    );
    assert!(text.contains("nothing was changed"), "{text}");
    assert_eq!(tree(&host.root), before);

    // The steps the message gives, then the same command: the old binary is a release.
    std::fs::create_dir_all(prefix.join("releases")).unwrap();
    std::fs::rename(prefix.join("current"), prefix.join("releases/by-hand")).unwrap();
    std::os::unix::fs::symlink("releases/by-hand", prefix.join("current")).unwrap();
    let report = host.staged(false).unwrap();
    assert_eq!(report.replaced_release.as_deref(), Some("by-hand"));
    assert_eq!(
        std::fs::read_to_string(prefix.join("releases/by-hand/bin/nft-geoblock")).unwrap(),
        "4.0.0"
    );
    assert_eq!(
        std::fs::read_link(prefix.join("current")).unwrap(),
        PathBuf::from(format!("releases/{}", report.release))
    );
}

#[test]
fn a_failed_reload_fails_the_command_and_the_next_run_completes_it() {
    let host = host("reload");
    // A log daemon started from somewhere else is running.
    host.daemon_runs(Path::new(
        "/usr/local/nft-geoblock/releases/old/bin/nft-geoblock",
    ));
    std::fs::write(&host.broken, "").unwrap();
    let error = host.live().unwrap_err();
    assert_eq!(error.code().as_str(), "install_failed");
    // The report is not printed with the error, so the error says what matters of it.
    let text = error.to_string();
    assert!(text.contains("the files are installed (release "), "{text}");
    assert!(
        text.contains(&format!("({LOG_DAEMON} then needs a restart)")),
        "{text}"
    );
    assert!(host.path("usr/local/nft-geoblock/current").exists());
    let log = std::fs::read_to_string(&host.ctx.settings.ops_log_file).unwrap();
    assert!(log.contains("\"step\":\"install\",\"ok\":false"), "{log}");

    std::fs::remove_file(&host.broken).unwrap();
    let report = host.live().unwrap();
    assert!(
        report
            .files
            .iter()
            .all(|file| matches!(file.action, InstallAction::Unchanged | InstallAction::Keep))
    );
    assert_eq!(host.calls().last().unwrap(), "daemon-reload");
    // Nothing was written by this run, and the daemon still needs its restart.
    assert_eq!(report.restart_needed, [LOG_DAEMON]);
}

#[test]
fn only_an_installation_into_the_running_system_changes_the_host() {
    let options = |dry_run, reload| InstallOptions {
        root: PathBuf::from("/"),
        dry_run,
        reload,
    };
    assert!(options(false, true).changes_host());
    assert!(!options(true, true).changes_host());
    assert!(!options(false, false).changes_host());
}

/// `usr/local` of the root leads to `target`.
fn link_usr_local(host: &Host, target: &Path) {
    std::fs::create_dir_all(host.path("usr")).unwrap();
    std::os::unix::fs::symlink(target, host.path("usr/local")).unwrap();
}

#[test]
fn a_root_with_an_absolute_link_is_never_left() {
    // An image tree whose `/usr/local` links to `/var/usrlocal`: absolute, so meant inside the
    // image, but followed from here it leads out of the root.
    let host = host("escape");
    let outside = host.dir.0.join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    link_usr_local(&host, &outside);
    let before = tree(&host.root);
    let result = host.staged(false);
    assert_eq!(
        tree(&outside),
        Vec::<PathBuf>::new(),
        "written outside the root: {result:?}"
    );
    let error = result.unwrap_err();
    assert_eq!(error.code().as_str(), "install_failed");
    let text = error.to_string();
    assert!(
        text.contains("usr/local") && text.contains("nothing was changed"),
        "{text}"
    );
    assert_eq!(tree(&host.root), before);
}

#[test]
fn a_root_with_a_link_that_stays_below_it_is_installed_to() {
    let host = host("inside");
    std::fs::create_dir_all(host.path("var/usrlocal")).unwrap();
    link_usr_local(&host, Path::new("../var/usrlocal"));
    host.staged(false).unwrap();
    assert!(host.path("var/usrlocal/nft-geoblock/current").exists());
}

#[test]
fn a_directory_link_that_leads_nowhere_is_refused_before_anything_is_written() {
    let host = host("dangling");
    std::fs::create_dir_all(host.path("etc")).unwrap();
    std::os::unix::fs::symlink("missing", host.path("etc/nft-geoblock")).unwrap();
    let before = tree(&host.root);
    let error = host.staged(false).unwrap_err();
    assert_eq!(error.code().as_str(), "install_failed");
    assert_eq!(tree(&host.root), before, "{error}");
}

#[test]
fn a_directory_where_the_configuration_file_belongs_is_refused() {
    let host = host("config-dir");
    std::fs::create_dir_all(host.path("etc/nft-geoblock/config.toml")).unwrap();
    let before = tree(&host.root);
    let result = host.staged(false);
    assert_eq!(tree(&host.root), before);
    assert_eq!(result.unwrap_err().code().as_str(), "install_failed");
}

#[test]
fn a_restarted_daemon_is_current_when_the_prefix_is_reached_through_a_link() {
    let host = host("linked-prefix");
    std::fs::create_dir_all(host.path("var/usrlocal")).unwrap();
    link_usr_local(&host, Path::new("../var/usrlocal"));
    let report = host.live().unwrap();
    // What `/proc/<pid>/exe` says: the kernel's path of the installed binary, links resolved.
    let installed =
        std::fs::canonicalize(host.path("usr/local/nft-geoblock/current/bin/nft-geoblock"))
            .unwrap();
    assert!(
        installed
            .to_string_lossy()
            .contains(report.release.as_str())
    );
    host.daemon_runs(&installed);
    assert_eq!(host.live().unwrap().restart_needed, Vec::<String>::new());
}
