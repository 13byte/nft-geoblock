//! Contract: `admin install`: put the running binary, the systemd units it carries and the
//! configuration template where an installation has them, so that one binary is all a host
//! needs.
//! Inputs: `Ctx` (the `systemctl` program, the proc directory), `InstallOptions` (the root
//! directory, dry run, whether that root is the running system), the running executable, an
//! `OpLog` when the caller records the operation.
//! Outputs: `InstallReport`: the release (the SHA-256 of the binary), each file with what was
//! done to it (`create`, `replace`, `unchanged`, `keep`), the release `current` named before
//! when it was switched, whether systemd reloads, and the log daemon when it is running and
//! does not run what is installed: another binary than this release (read from its process,
//! so a later run still says so), or a unit this run replaced. With `dry_run` the same
//! report, and nothing written.
//! Layout below the root, the one the units start (`UNITS`, `config/systemd/`):
//! `usr/local/nft-geoblock/releases/<sha256>/bin/nft-geoblock` (0755),
//! `usr/local/nft-geoblock/current` -> `releases/<sha256>`,
//! `usr/local/bin/nft-geoblock` -> `/usr/local/nft-geoblock/current/bin/nft-geoblock`,
//! `etc/systemd/system/<unit>` (0644), `etc/nft-geoblock/config.toml` (0644).
//! Invariants: everything is examined before anything is written. Where a file belongs,
//! anything but a regular file (a masked unit, a directory) fails the command with nothing
//! changed; where a link belongs, a directory does (a `current` directory is an installation
//! copied there by hand: the message says how to make it a release), while another link or
//! a file is replaced. A directory that is a link to nowhere, or out of the root, fails the
//! command too.
//! A file or link is replaced by a rename of a complete, synced temporary in the same
//! directory, so a reader sees the old or the new one, never a part;
//! the release directory is named by the content of its binary; a configuration file (or
//! a link in its place) that exists, whatever it holds, is kept; older releases are never
//! removed; directories this command creates are 0755, file modes do not depend on the umask;
//! running it again with
//! the same binary reports every file `unchanged`. Only when the root is the running system
//! are programs run, two requests of systemd: the query for the log daemon's main process
//! (also in a dry run) and, after the files are in place, `systemctl daemon-reload`; when
//! that fails the command fails and a second run completes it.
//! Must not: enable, start, stop or restart a unit; touch the kernel, the database, the
//! datasets or the logs; write outside the root.

use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io::{self, ErrorKind, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::time::Instant;

use geoblock_core::canon::{Sha256Hex, sha256_hex};
use geoblock_kernel::systemd;
use geoblock_state::OpLog;
use geoblock_state::config::DEFAULT_CONFIG_PATH;
use serde::Serialize;

use crate::ctx::Ctx;
use crate::error::OpsError;
use crate::steplog::StepDetail;

/// The installation directory, relative to the root.
const PREFIX: &str = "usr/local/nft-geoblock";
/// The link `PATH` finds, relative to the root.
const BIN_LINK: &str = "usr/local/bin/nft-geoblock";
/// What the units start and `BIN_LINK` names: the binary of the current release.
pub const INSTALLED_BINARY: &str = "/usr/local/nft-geoblock/current/bin/nft-geoblock";
/// Where systemd reads the units, relative to the root.
const UNIT_DIR: &str = "etc/systemd/system";
/// The only unit whose process outlives its command, and so keeps running the old binary.
const LOG_DAEMON_UNIT: &str = "nft-geoblock-logd.service";
const BINARY_MODE: u32 = 0o755;
const FILE_MODE: u32 = 0o644;
const DIR_MODE: u32 = 0o755;

/// The units of `config/systemd/`, as this binary installs them.
pub const UNITS: [(&str, &str); 6] = [
    (
        "nft-geoblock.service",
        include_str!("../../../config/systemd/nft-geoblock.service"),
    ),
    (
        LOG_DAEMON_UNIT,
        include_str!("../../../config/systemd/nft-geoblock-logd.service"),
    ),
    (
        "nft-geoblock-reconcile.service",
        include_str!("../../../config/systemd/nft-geoblock-reconcile.service"),
    ),
    (
        "nft-geoblock-reconcile.timer",
        include_str!("../../../config/systemd/nft-geoblock-reconcile.timer"),
    ),
    (
        "nft-geoblock-update.service",
        include_str!("../../../config/systemd/nft-geoblock-update.service"),
    ),
    (
        "nft-geoblock-update.timer",
        include_str!("../../../config/systemd/nft-geoblock-update.timer"),
    ),
];
/// `config/config.toml`: every key commented out, so installing it changes no setting.
const CONFIG_TEMPLATE: &str = include_str!("../../../config/config.toml");

/// How to install.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct InstallOptions {
    /// The directory the layout is created below: `/`, or the tree of an image or a package.
    pub root: PathBuf,
    /// Report what would be done and write nothing (with `reload`, systemd is still asked
    /// for the log daemon's process: a query).
    pub dry_run: bool,
    /// The root is the running system: its systemd reloads, and its active services are
    /// looked at.
    pub reload: bool,
}

impl InstallOptions {
    /// True when this installation changes the running system (and so needs root and is
    /// recorded in the operation log).
    #[must_use]
    pub fn changes_host(&self) -> bool {
        self.reload && !self.dry_run
    }
}

/// What one path of the installation is.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum InstallKind {
    Binary,
    Link,
    Unit,
    Config,
}

impl InstallKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Binary => "binary",
            Self::Link => "link",
            Self::Unit => "unit",
            Self::Config => "config",
        }
    }
}

/// What is done to one path (with `dry_run`: what would be).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum InstallAction {
    /// Nothing was there.
    Create,
    /// Something else was there.
    Replace,
    /// Already as this binary installs it.
    Unchanged,
    /// The administrator's configuration file, left as it is.
    Keep,
}

impl InstallAction {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Replace => "replace",
            Self::Unchanged => "unchanged",
            Self::Keep => "keep",
        }
    }

    const fn writes(self) -> bool {
        matches!(self, Self::Create | Self::Replace)
    }
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize)]
pub struct InstallFile {
    pub path: String,
    pub kind: InstallKind,
    pub action: InstallAction,
    /// Where a link points.
    pub target: Option<String>,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize)]
pub struct InstallReport {
    pub dry_run: bool,
    pub root: String,
    /// The version of the installed binary.
    pub version: &'static str,
    /// The SHA-256 of the installed binary, which names its release directory.
    pub release: Sha256Hex,
    /// The release `current` named before, when this run switched it (it stays on disk: to go
    /// back, point `current` at it again).
    pub replaced_release: Option<String>,
    pub files: Vec<InstallFile>,
    /// `systemctl daemon-reload` is part of this installation.
    pub daemon_reload: bool,
    /// Running services that do not run what is installed until they are restarted.
    pub restart_needed: Vec<String>,
}

/// What a path receives.
enum Payload<'a> {
    File { bytes: &'a [u8], mode: u32 },
    Link { target: PathBuf },
}

/// Which part of the layout a path is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Slot {
    Binary,
    /// `current`, the link that selects the release.
    Current,
    /// The link in `usr/local/bin`.
    Command,
    Unit(&'static str),
    Config,
}

impl Slot {
    const fn kind(self) -> InstallKind {
        match self {
            Self::Binary => InstallKind::Binary,
            Self::Current | Self::Command => InstallKind::Link,
            Self::Unit(_) => InstallKind::Unit,
            Self::Config => InstallKind::Config,
        }
    }
}

struct Item<'a> {
    slot: Slot,
    path: PathBuf,
    payload: Payload<'a>,
    action: InstallAction,
}

/// A destination that cannot be installed to; found before anything is written.
fn refused(path: &Path, why: &str) -> OpsError {
    OpsError::InstallFailed(format!("{} {why}; nothing was changed", path.display()))
}

/// A write that failed after the examination passed.
fn interrupted(path: &Path, error: &io::Error) -> OpsError {
    OpsError::InstallFailed(format!(
        "cannot write {}: {error}; what was written before it stays in place, and running \
         the command again completes the installation",
        path.display()
    ))
}

/// Why a `current` directory is refused, and the way on: it holds an installation copied
/// there by hand (the 4.0.0 README put the binary at `current/bin`), which becomes a release
/// of its own.
fn by_hand(current: &Path) -> String {
    let prefix = current.parent().unwrap_or(current).display();
    format!(
        "is a directory where a link belongs: an installation copied there by hand. Make it \
         a release and run the command again (cd {prefix} && mkdir -p releases && mv current \
         releases/by-hand && ln -s releases/by-hand current)"
    )
}

/// Refuse `path` when its directories cannot be created or entered as they are: a link among
/// them leads nowhere, or out of `root` (an absolute link in the tree of an image is meant
/// inside the image, but is followed from here).
fn check_directories(root: &Path, path: &Path) -> Result<(), OpsError> {
    let resolve = |dir: &Path| match fs::canonicalize(dir) {
        Ok(real) => Ok(Some(real)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(refused(dir, &format!("cannot be examined ({error})"))),
    };
    let real_root = resolve(root)?;
    for dir in path.ancestors().skip(1) {
        let Some(real) = resolve(dir)? else {
            if fs::symlink_metadata(dir).is_ok() {
                return Err(refused(dir, "is a link that leads nowhere"));
            }
            continue;
        };
        // Without the root there is no link below it either.
        return match real_root {
            Some(real_root) if !real.starts_with(&real_root) => Err(refused(
                dir,
                &format!(
                    "leads to {}, outside the root {}; make the link a relative one",
                    real.display(),
                    root.display()
                ),
            )),
            _ => Ok(()),
        };
    }
    Ok(())
}

/// What installing `payload` at `path` takes, from what is there now.
fn action(path: &Path, slot: Slot, payload: &Payload<'_>) -> Result<InstallAction, OpsError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(InstallAction::Create),
        Err(error) => return Err(refused(path, &format!("cannot be examined ({error})"))),
    };
    let file_type = meta.file_type();
    if slot == Slot::Config {
        return if file_type.is_file() || file_type.is_symlink() {
            Ok(InstallAction::Keep)
        } else {
            Err(refused(path, "is not a file"))
        };
    }
    match payload {
        Payload::Link { target } => {
            if file_type.is_dir() && slot == Slot::Current {
                return Err(refused(path, &by_hand(path)));
            }
            if file_type.is_dir() {
                return Err(refused(path, "is a directory where a link belongs"));
            }
            let same =
                file_type.is_symlink() && fs::read_link(path).is_ok_and(|found| found == *target);
            Ok(if same {
                InstallAction::Unchanged
            } else {
                InstallAction::Replace
            })
        }
        Payload::File { bytes, mode } => {
            if !file_type.is_file() {
                return Err(refused(
                    path,
                    "is not a regular file (a masked unit is a link to /dev/null); remove it \
                     and run the command again",
                ));
            }
            let found = fs::read(path)
                .map_err(|error| refused(path, &format!("cannot be read ({error})")))?;
            let same = found == *bytes && meta.permissions().mode() & 0o7777 == *mode;
            Ok(if same {
                InstallAction::Unchanged
            } else {
                InstallAction::Replace
            })
        }
    }
}

/// Create `dir` and its missing parents, each 0755 whatever the umask.
fn make_dirs(dir: &Path) -> io::Result<()> {
    if dir.is_dir() {
        return Ok(());
    }
    if let Some(parent) = dir.parent() {
        make_dirs(parent)?;
    }
    match DirBuilder::new().mode(DIR_MODE).create(dir) {
        Ok(()) => fs::set_permissions(dir, Permissions::from_mode(DIR_MODE)),
        Err(error) if error.kind() == ErrorKind::AlreadyExists && dir.is_dir() => Ok(()),
        Err(error) => Err(error),
    }
}

fn write_new(path: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)?;
    file.write_all(bytes)?;
    file.set_permissions(Permissions::from_mode(mode))?;
    file.sync_all()
}

/// Put the payload of `item` at its path: a complete temporary next to it, then a rename.
fn put(item: &Item<'_>) -> io::Result<()> {
    let (Some(dir), Some(name)) = (item.path.parent(), item.path.file_name()) else {
        return Err(io::Error::other("not a path below a directory"));
    };
    make_dirs(dir)?;
    let mut temporary_name = std::ffi::OsString::from(".");
    temporary_name.push(name);
    temporary_name.push(format!(".install-{}", std::process::id()));
    let temporary = dir.join(temporary_name);
    // Left behind by a run of the same process id that was killed.
    let _ = fs::remove_file(&temporary);
    let written = match &item.payload {
        Payload::File { bytes, mode } => write_new(&temporary, bytes, *mode),
        Payload::Link { target } => symlink(target, &temporary),
    }
    .and_then(|()| fs::rename(&temporary, &item.path))
    .and_then(|()| File::open(dir)?.sync_all());
    if written.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    written
}

/// Every path of the installation below `root`, with what installing it takes, in the order
/// it is written: the release, the links that select it, the units, the configuration.
fn plan<'a>(root: &Path, binary: &'a [u8], release: &Sha256Hex) -> Result<Vec<Item<'a>>, OpsError> {
    let prefix = root.join(PREFIX);
    let release_dir = Path::new("releases").join(release.as_str());
    let config = Path::new(DEFAULT_CONFIG_PATH);
    let mut targets = vec![
        (
            prefix.join(&release_dir).join("bin/nft-geoblock"),
            Slot::Binary,
            Payload::File {
                bytes: binary,
                mode: BINARY_MODE,
            },
        ),
        (
            prefix.join("current"),
            Slot::Current,
            Payload::Link {
                target: release_dir,
            },
        ),
        (
            root.join(BIN_LINK),
            Slot::Command,
            Payload::Link {
                target: PathBuf::from(INSTALLED_BINARY),
            },
        ),
    ];
    for (name, text) in UNITS {
        targets.push((
            root.join(UNIT_DIR).join(name),
            Slot::Unit(name),
            Payload::File {
                bytes: text.as_bytes(),
                mode: FILE_MODE,
            },
        ));
    }
    targets.push((
        root.join(config.strip_prefix("/").unwrap_or(config)),
        Slot::Config,
        Payload::File {
            bytes: CONFIG_TEMPLATE.as_bytes(),
            mode: FILE_MODE,
        },
    ));
    targets
        .into_iter()
        .map(|(path, slot, payload)| {
            check_directories(root, &path)?;
            let action = action(&path, slot, &payload)?;
            Ok(Item {
                slot,
                path,
                payload,
                action,
            })
        })
        .collect()
}

/// The release a `current` link that is about to be replaced names.
fn replaced_release(items: &[Item<'_>]) -> Option<String> {
    let current = items
        .iter()
        .find(|item| item.slot == Slot::Current && item.action == InstallAction::Replace)?;
    let target = fs::read_link(&current.path).ok()?;
    Some(target.file_name()?.to_string_lossy().into_owned())
}

/// Whether a running log daemon does not run what is installed (pure). `running` is the
/// executable of its process when that can be read: then the answer does not depend on
/// which run switched the release. Otherwise this run's own switch decides.
fn stale(
    running: Option<&Path>,
    installed: &Path,
    unit_written: bool,
    release_switched: bool,
) -> bool {
    unit_written || running.map_or(release_switched, |executable| executable != installed)
}

/// The log daemon when it is running and must be restarted to run what is installed.
fn restart_needed(ctx: &Ctx, items: &[Item<'_>]) -> Vec<String> {
    let Some(pid) = systemd::main_pid(&ctx.programs, LOG_DAEMON_UNIT) else {
        return Vec::new();
    };
    let written = |slot: Slot| {
        items
            .iter()
            .any(|item| item.slot == slot && item.action.writes())
    };
    let running = fs::read_link(ctx.settings.proc_dir.join(pid.to_string()).join("exe")).ok();
    let needed = items
        .iter()
        .find(|item| item.slot == Slot::Binary)
        .is_some_and(|binary| {
            stale(
                running.as_deref(),
                // The kernel names the executable with every link resolved. A binary that is
                // not there yet is not running either.
                &fs::canonicalize(&binary.path).unwrap_or_else(|_| binary.path.clone()),
                written(Slot::Unit(LOG_DAEMON_UNIT)),
                written(Slot::Binary) || written(Slot::Current),
            )
        });
    if needed {
        vec![LOG_DAEMON_UNIT.to_owned()]
    } else {
        Vec::new()
    }
}

fn write(
    ctx: &Ctx,
    options: &InstallOptions,
    items: &[Item<'_>],
    report: &InstallReport,
) -> Result<(), OpsError> {
    for item in items.iter().filter(|item| item.action.writes()) {
        put(item).map_err(|error| interrupted(&item.path, &error))?;
    }
    if options.reload {
        systemd::daemon_reload(&ctx.programs).map_err(|error| {
            // The report is not printed with an error: say what it would have.
            let replaced = report
                .replaced_release
                .as_ref()
                .map(|release| format!(", in place of {release}"))
                .unwrap_or_default();
            let restart = if report.restart_needed.is_empty() {
                String::new()
            } else {
                format!(
                    " ({} then needs a restart)",
                    report.restart_needed.join(", ")
                )
            };
            OpsError::InstallFailed(format!(
                "the files are installed (release {}{replaced}), but systemd did not reload \
                 its units: {error}; it keeps the units it had loaded until the command is \
                 run again and succeeds{restart}",
                report.release
            ))
        })?;
    }
    Ok(())
}

/// Install the running binary below `options.root` (see the module contract).
///
/// # Errors
/// `InstallFailed`: the running executable cannot be read, a destination is of the wrong
/// type, a write failed, or systemd did not reload.
pub fn install(
    ctx: &Ctx,
    options: &InstallOptions,
    oplog: Option<&mut OpLog>,
) -> Result<InstallReport, OpsError> {
    let started = Instant::now();
    let binary = std::env::current_exe()
        .and_then(fs::read)
        .map_err(|error| {
            OpsError::InstallFailed(format!(
                "the running executable cannot be read: {error}; nothing was changed"
            ))
        })?;
    let release = sha256_hex(&binary);
    let items = plan(&options.root, &binary, &release)?;
    let report = InstallReport {
        dry_run: options.dry_run,
        root: options.root.display().to_string(),
        version: env!("CARGO_PKG_VERSION"),
        replaced_release: replaced_release(&items),
        files: items
            .iter()
            .map(|item| InstallFile {
                path: item.path.display().to_string(),
                kind: item.slot.kind(),
                action: item.action,
                target: match &item.payload {
                    Payload::Link { target } => Some(target.display().to_string()),
                    Payload::File { .. } => None,
                },
            })
            .collect(),
        daemon_reload: options.reload,
        restart_needed: if options.reload {
            restart_needed(ctx, &items)
        } else {
            Vec::new()
        },
        release,
    };
    if options.dry_run {
        return Ok(report);
    }
    let written = write(ctx, options, &items, &report);
    if let Some(oplog) = oplog {
        let changed: Vec<&str> = report
            .files
            .iter()
            .filter(|file| file.action.writes())
            .map(|file| file.path.as_str())
            .collect();
        match &written {
            Ok(()) => oplog.step(
                "install",
                true,
                started.elapsed(),
                &StepDetail::Installed {
                    changed: &changed,
                    daemon_reload: report.daemon_reload,
                    release: &report.release,
                },
            ),
            Err(error) => oplog.step(
                "install",
                false,
                started.elapsed(),
                &StepDetail::failed(error.code().as_str(), error),
            ),
        }
    }
    written.map(|()| report)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::{
        CONFIG_TEMPLATE, INSTALLED_BINARY, InstallAction, Item, LOG_DAEMON_UNIT, PREFIX, Payload,
        Slot, UNITS, put, stale,
    };

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "geoblock-ops-install-unit-{name}-{}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn item(path: &Path, payload: Payload<'static>) -> Item<'static> {
        Item {
            slot: Slot::Binary,
            path: path.to_owned(),
            payload,
            action: InstallAction::Replace,
        }
    }

    #[test]
    fn a_reader_sees_the_old_file_or_the_new_one_and_never_a_part() {
        static OLD: [u8; 1 << 20] = [b'o'; 1 << 20];
        static NEW: [u8; 1 << 20] = [b'n'; 1 << 20];
        let dir = TempDir::new("whole");
        let path = dir.0.join("nft-geoblock");
        fs::write(&path, OLD).unwrap();
        let done = AtomicBool::new(false);
        std::thread::scope(|scope| {
            let reader = scope.spawn(|| {
                while !done.load(Ordering::Relaxed) {
                    let found = fs::read(&path).unwrap();
                    assert!(found == OLD || found == NEW, "{} bytes", found.len());
                }
            });
            let written = [&NEW, &OLD]
                .into_iter()
                .cycle()
                .take(40)
                .try_for_each(|bytes| put(&item(&path, Payload::File { bytes, mode: 0o644 })));
            done.store(true, Ordering::Relaxed);
            written.unwrap();
            reader.join().unwrap();
        });
    }

    #[test]
    fn a_failed_write_leaves_no_temporary() {
        let dir = TempDir::new("failed");
        // A directory with an entry: nothing can be renamed over it.
        let path = dir.0.join("nft-geoblock");
        fs::create_dir_all(path.join("entry")).unwrap();
        for payload in [
            Payload::File {
                bytes: b"new",
                mode: 0o644,
            },
            Payload::Link {
                target: PathBuf::from("releases/new"),
            },
        ] {
            assert!(put(&item(&path, payload)).is_err());
            let names: Vec<_> = fs::read_dir(&dir.0)
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect();
            assert_eq!(names, ["nft-geoblock"]);
        }
    }

    /// The values of the directive `name` in the `[Service]` section of `unit`, in order.
    fn directive<'a>(unit: &'a str, name: &str) -> Vec<&'a str> {
        let service = unit.split("[Service]\n").nth(1).unwrap();
        service
            .lines()
            .take_while(|line| !line.starts_with('['))
            .filter_map(|line| line.strip_prefix(name)?.strip_prefix('='))
            .collect()
    }

    #[test]
    fn every_service_keeps_the_sandbox_and_the_limits_agents_md_states() {
        const BOOT: &str = "nft-geoblock.service";
        const RECONCILE: &str = "nft-geoblock-reconcile.service";
        const UPDATE: &str = "nft-geoblock-update.service";
        let services: Vec<(&str, &str)> = UNITS
            .into_iter()
            .filter(|(name, _)| name.ends_with(".service"))
            .collect();
        assert_eq!(services.len(), 4);
        for (name, unit) in services {
            let is = |key: &str, values: &[&str]| {
                assert_eq!(directive(unit, key), values, "{name}: {key}");
            };
            is("ProtectSystem", &["strict"]);
            is("RestrictNamespaces", &["true"]);
            is("NoNewPrivileges", &["true"]);
            is("SocketBindDeny", &["any"]);
            let filter = directive(unit, "SystemCallFilter");
            assert_eq!(
                filter[..2],
                ["@system-service", "~@privileged @resources"],
                "{name}"
            );
            match name {
                BOOT | RECONCILE | UPDATE => {
                    is("MemoryMax", &["2G"]);
                    is("CapabilityBoundingSet", &["CAP_NET_ADMIN CAP_NET_RAW"]);
                    is("ReadWritePaths", &["-/var/lib/nft-geoblock"]);
                    assert_eq!(filter[2..], ["@chown"], "{name}");
                }
                LOG_DAEMON_UNIT => {
                    is("MemoryMax", &["512M"]);
                    is("CapabilityBoundingSet", &["CAP_NET_ADMIN"]);
                    is("ReadWritePaths", &[]);
                    assert!(filter[2..].is_empty(), "{name}");
                }
                other => panic!("no expectation for {other}"),
            }
            // Only the update asks the network for anything.
            if name == UPDATE {
                is("IPAddressDeny", &[]);
                is("SocketBindAllow", &["udp"]);
            } else {
                is("IPAddressDeny", &["any"]);
                is("SocketBindAllow", &[]);
            }
        }
    }

    #[test]
    fn a_running_daemon_is_stale_by_what_it_runs_not_by_which_run_switched() {
        let installed = Path::new("/usr/local/nft-geoblock/releases/b/bin/nft-geoblock");
        let other = Path::new("/usr/local/nft-geoblock/releases/a/bin/nft-geoblock");
        // Its process can be read: only the binary it runs and its own unit count.
        assert!(stale(Some(other), installed, false, false));
        assert!(!stale(Some(installed), installed, false, true));
        assert!(stale(Some(installed), installed, true, false));
        // It cannot: this run's switch is all that is known.
        assert!(stale(None, installed, false, true));
        assert!(!stale(None, installed, false, false));
    }

    #[test]
    fn the_units_are_the_ones_doctor_reports_and_start_the_installed_binary() {
        let installed: BTreeSet<&str> = UNITS.iter().map(|(name, _)| *name).collect();
        let reported: BTreeSet<&str> = crate::doctor::UNITS.into_iter().collect();
        assert_eq!(installed, reported);
        assert_eq!(installed.len(), UNITS.len());
        assert!(INSTALLED_BINARY.starts_with(&format!("/{PREFIX}/current/")));
        for (name, text) in UNITS {
            let starts: Vec<&str> = text
                .lines()
                .filter_map(|line| line.strip_prefix("ExecStart="))
                .collect();
            if name.ends_with(".service") {
                assert_eq!(starts.len(), 1, "{name}");
                assert!(
                    starts[0].starts_with(&format!("{INSTALLED_BINARY} ")),
                    "{name}: {}",
                    starts[0]
                );
            } else {
                assert!(starts.is_empty(), "{name}");
            }
        }
    }

    #[test]
    fn the_configuration_template_sets_nothing() {
        assert!(
            CONFIG_TEMPLATE
                .lines()
                .all(|line| line.is_empty() || line.starts_with('#')),
            "an installed template must leave every default"
        );
    }
}
