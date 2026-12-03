//! Contract: the operation log, JSON lines appended to `Settings::update_log_file` for the
//! `update` command and to `Settings::ops_log_file` for every other command.
//! Inputs: a command name, steps (name, ok, duration, detail), the clock.
//! Outputs: lines `{"schema":"geoblock.op.v1","ts","op_id","seq","command","step","ok",
//! "duration_ms","detail"}` (keys in this order, compact; `ts` is local time with its numeric
//! offset, `clock::local_rfc3339`), one `OpEvent` each; `read_tail` returns the newest events
//! of the ops log's `<file>.1` then `<file>`.
//! Invariants: logging never fails an operation (failures are counted in `write_errors`); every
//! line is written on an `O_APPEND` descriptor created `0600` (a missing directory is created
//! `0750` whatever the umask; an existing directory keeps its mode), under an
//! exclusive `flock` of the file so rotation (rename to `<file>.1` once the file exceeds 8 MiB) is
//! coordinated between processes and threads; a failed write is truncated away, and a file that
//! does not end in a newline (an appender died mid-line) gets one before the next line, so a
//! fragment never swallows the next line; `seq` increases by one per line of an operation;
//! the first line is step `start`, the last (from `finish`) step `end`.
//! Must not: panic, block for longer than another appender's single write, read the database.

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, FileExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::clock;
use crate::error::StateError;
use crate::settings::Settings;

/// Value of the `schema` key of every line.
pub const SCHEMA: &str = "geoblock.op.v1";
/// The command whose events go to the update log.
pub const UPDATE_COMMAND: &str = "update";
/// Size above which the file is renamed to `<file>.1` before the next append.
pub const ROTATE_BYTES: u64 = 8 * 1024 * 1024;
/// Mode of a log directory this module creates (root:root 0750, as systemd's
/// `LogsDirectoryMode=` and syslog-ng's `dir-perm()` make it).
pub const LOG_DIR_MODE: u32 = 0o750;

/// One line of the operation log, fields in the stored key order.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct OpEvent {
    pub schema: String,
    /// Local wall-clock time with its numeric offset (`clock::local_rfc3339`).
    pub ts: String,
    pub op_id: String,
    pub seq: u64,
    pub command: String,
    pub step: String,
    pub ok: bool,
    pub duration_ms: u64,
    pub detail: Value,
}

/// One operation being logged.
#[derive(Debug)]
pub struct OpLog {
    path: PathBuf,
    id: String,
    command: String,
    seq: u64,
    started: Instant,
    write_errors: u64,
}

fn rotated_path(path: &Path) -> PathBuf {
    path.with_added_extension("1")
}

fn random_id() -> String {
    let mut bytes = [0_u8; 8];
    let random = File::open("/dev/urandom").and_then(|mut file| file.read_exact(&mut bytes));
    let value = match random {
        Ok(()) => u64::from_be_bytes(bytes),
        Err(_) => {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let low = u64::try_from(nanos & u128::from(u64::MAX)).unwrap_or(0);
            low ^ u64::from(std::process::id()).rotate_left(32)
        }
    };
    format!("{value:016x}")
}

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

fn open_append(path: &Path) -> std::io::Result<File> {
    OpenOptions::new()
        .read(true)
        .append(true)
        .create(true)
        .mode(0o600)
        .open(path)
}

/// Create `dir` `0750` when it is missing (missing ancestors `0700`, as before); only a directory
/// created here gets its mode set, so the umask cannot narrow it and an existing one is left
/// alone.
fn create_log_dir(dir: &Path) -> std::io::Result<()> {
    if std::fs::symlink_metadata(dir).is_ok() {
        return Ok(());
    }
    if let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)?;
    }
    match std::fs::DirBuilder::new().mode(LOG_DIR_MODE).create(dir) {
        Ok(()) => std::fs::set_permissions(dir, std::fs::Permissions::from_mode(LOG_DIR_MODE)),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(error),
    }
}

/// Append one line: lock, make sure the path still names the locked file, rotate if needed,
/// write it whole or not at all.
fn append(path: &Path, line: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        create_log_dir(parent)?;
    }
    for _ in 0..4 {
        let mut file = open_append(path)?;
        file.lock()?;
        let opened = file.metadata()?;
        let current = match std::fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        if (current.dev(), current.ino()) != (opened.dev(), opened.ino()) {
            continue; // rotated between our open and our lock
        }
        if opened.len() > ROTATE_BYTES {
            std::fs::rename(path, rotated_path(path))?;
            continue;
        }
        return write_line(&mut file, opened.len(), line);
    }
    Err(std::io::Error::other(
        "operation log kept changing under the appender",
    ))
}

/// Write `line` at the end of the locked file of length `length`, first ending a torn last line;
/// on failure, cut the file back to `length`.
fn write_line(file: &mut File, length: u64, line: &str) -> std::io::Result<()> {
    let mut last = [0_u8; 1];
    let torn = match length.checked_sub(1) {
        Some(offset) => {
            file.read_exact_at(&mut last, offset)?;
            last[0] != b'\n'
        }
        None => false,
    };
    let mut bytes = Vec::with_capacity(line.len().saturating_add(1));
    if torn {
        bytes.push(b'\n');
    }
    bytes.extend_from_slice(line.as_bytes());
    file.write_all(&bytes).inspect_err(|_| {
        let _ = file.set_len(length);
    })
}

impl OpLog {
    /// Begin an operation and write its `start` line (detail: `pid`) to the log of `command`.
    /// Never fails.
    #[must_use]
    pub fn start(settings: &Settings, command: &str) -> OpLog {
        let path = if command == UPDATE_COMMAND {
            &settings.update_log_file
        } else {
            &settings.ops_log_file
        };
        let mut log = OpLog {
            path: path.clone(),
            id: random_id(),
            command: command.to_owned(),
            seq: 0,
            started: Instant::now(),
            write_errors: 0,
        };
        log.write(
            "start",
            true,
            Duration::ZERO,
            json!({"pid": std::process::id()}),
        );
        log
    }

    /// Record one step.
    pub fn step(&mut self, name: &str, ok: bool, duration: Duration, detail: Value) {
        self.write(name, ok, duration, detail);
    }

    /// Write the `end` line (duration since `start`, detail `error_code`) and return the number
    /// of lines that could not be written.
    pub fn finish(mut self, ok: bool, error_code: Option<&str>) -> u64 {
        let elapsed = self.started.elapsed();
        self.write("end", ok, elapsed, json!({"error_code": error_code}));
        self.write_errors
    }

    fn write(&mut self, step: &str, ok: bool, duration: Duration, detail: Value) {
        let event = OpEvent {
            schema: SCHEMA.to_owned(),
            ts: clock::local_rfc3339(clock::now()),
            op_id: self.id.clone(),
            seq: self.seq,
            command: self.command.clone(),
            step: step.to_owned(),
            ok,
            duration_ms: millis(duration),
            detail,
        };
        self.seq = self.seq.saturating_add(1);
        let written = serde_json::to_string(&event)
            .map_err(std::io::Error::from)
            .and_then(|mut line| {
                line.push('\n');
                append(&self.path, &line)
            });
        if written.is_err() {
            self.write_errors = self.write_errors.saturating_add(1);
        }
    }
}

fn read_lines(path: &Path, out: &mut Vec<OpEvent>) -> Result<(), StateError> {
    let text = match std::fs::read(path) {
        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(StateError::io(path, &error)),
    };
    // A torn or foreign line is skipped, not fatal: the log is diagnostic.
    out.extend(
        text.lines()
            .filter_map(|line| serde_json::from_str::<OpEvent>(line).ok()),
    );
    Ok(())
}

/// The newest `max_lines` events, oldest first, from `<file>.1` then `<file>`.
pub fn read_tail(settings: &Settings, max_lines: usize) -> Result<Vec<OpEvent>, StateError> {
    let mut lines = Vec::new();
    read_lines(&rotated_path(&settings.ops_log_file), &mut lines)?;
    read_lines(&settings.ops_log_file, &mut lines)?;
    let skip = lines.len().saturating_sub(max_lines);
    lines.drain(..skip);
    Ok(lines)
}

#[cfg(test)]
mod tests {
    use super::{LOG_DIR_MODE, OpLog, ROTATE_BYTES, read_tail, rotated_path};
    use crate::error::Code;
    use crate::testutil::TempDir;
    use serde_json::{Value, json};
    use std::collections::BTreeMap;
    use std::os::unix::fs::PermissionsExt;
    use std::time::Duration;

    #[test]
    fn lines_have_the_documented_shape_and_key_order() {
        let dir = TempDir::new("oplog-shape");
        let settings = dir.settings();
        let mut log = OpLog::start(&settings, "allow");
        log.step(
            "apply",
            true,
            Duration::from_millis(1234),
            json!({"mode": "policy", "n": 2}),
        );
        assert_eq!(log.finish(false, Some("kernel_apply_failed")), 0);

        let text = std::fs::read_to_string(&settings.ops_log_file).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3);
        let start: Value = serde_json::from_str(lines[0]).unwrap();
        let id = start["op_id"].as_str().unwrap();
        assert_eq!(id.len(), 16);
        assert!(
            id.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
        let ts = clock_shape(lines[1]);
        assert_eq!(
            lines[1],
            format!(
                "{{\"schema\":\"geoblock.op.v1\",\"ts\":\"{ts}\",\"op_id\":\"{id}\",\"seq\":1,\
                 \"command\":\"allow\",\"step\":\"apply\",\"ok\":true,\"duration_ms\":1234,\
                 \"detail\":{{\"mode\":\"policy\",\"n\":2}}}}"
            )
        );
        assert_eq!(start["step"], "start");
        assert_eq!(start["seq"], 0);
        assert_eq!(start["detail"]["pid"], std::process::id());
        let end: Value = serde_json::from_str(lines[2]).unwrap();
        assert_eq!(
            (end["step"].as_str(), end["ok"].as_bool()),
            (Some("end"), Some(false))
        );
        assert_eq!(end["seq"], 2);
        assert_eq!(end["detail"], json!({"error_code": "kernel_apply_failed"}));
        let mode = std::fs::metadata(&settings.ops_log_file)
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    /// The `ts` value of a line, checked to be local time with a numeric offset
    /// (`YYYY-MM-DDTHH:MM:SS+HH:MM`) naming the current instant.
    fn clock_shape(line: &str) -> String {
        let value: Value = serde_json::from_str(line).unwrap();
        let ts = value["ts"].as_str().unwrap().to_owned();
        let offset = ts.get(19..).unwrap_or_default();
        assert!(
            offset.len() == 6 && (offset.starts_with('+') || offset.starts_with('-')),
            "{ts}"
        );
        let at = geoblock_core::time::UtcSecond::parse_expiry(&ts).unwrap();
        assert!((crate::clock::now().unix() - at.unix()).abs() < 60, "{ts}");
        ts
    }

    #[test]
    fn update_events_go_to_the_update_log_and_the_rest_to_the_ops_log() {
        let dir = TempDir::new("oplog-update");
        let settings = dir.settings();
        OpLog::start(&settings, "update").finish(true, None);
        OpLog::start(&settings, "reconcile").finish(true, None);
        let commands = |path: &std::path::Path| -> Vec<String> {
            std::fs::read_to_string(path)
                .unwrap()
                .lines()
                .map(|line| {
                    let value: Value = serde_json::from_str(line).unwrap();
                    value["command"].as_str().unwrap().to_owned()
                })
                .collect()
        };
        assert_eq!(commands(&settings.update_log_file), ["update", "update"]);
        assert_eq!(commands(&settings.ops_log_file), ["reconcile", "reconcile"]);
        let mode = std::fs::metadata(&settings.update_log_file)
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn oversized_file_is_rotated_before_the_next_append() {
        let dir = TempDir::new("oplog-rotate");
        let settings = dir.settings();
        std::fs::create_dir_all(settings.ops_log_file.parent().unwrap()).unwrap();
        std::fs::write(rotated_path(&settings.ops_log_file), b"old rotated\n").unwrap();
        let big = std::fs::File::create(&settings.ops_log_file).unwrap();
        big.set_len(ROTATE_BYTES).unwrap();
        drop(big);

        // Exactly the limit is not rotated ...
        let log = OpLog::start(&settings, "a");
        assert!(std::fs::metadata(&settings.ops_log_file).unwrap().len() > ROTATE_BYTES);
        let old = std::fs::read_to_string(rotated_path(&settings.ops_log_file)).unwrap();
        assert_eq!(old, "old rotated\n");
        // ... one byte more is, before the next line.
        log.finish(true, None);
        let rotated = std::fs::metadata(rotated_path(&settings.ops_log_file)).unwrap();
        assert!(
            rotated.len() > ROTATE_BYTES,
            "the old file replaced the previous .1"
        );
        let current = std::fs::read_to_string(&settings.ops_log_file).unwrap();
        assert_eq!(
            current.lines().count(),
            1,
            "only the line after rotation: {current}"
        );
        OpLog::start(&settings, "b").finish(true, None);

        let tail = read_tail(&settings, 10).unwrap();
        let commands: Vec<&str> = tail.iter().map(|event| event.command.as_str()).collect();
        // The NUL padding has no final newline: "start a" begins a line of its own.
        assert_eq!(
            commands,
            ["a", "a", "b", "b"],
            ".1 first, then the current file"
        );
        let steps: Vec<&str> = tail.iter().map(|event| event.step.as_str()).collect();
        assert_eq!(steps, ["start", "end", "start", "end"]);
        assert_eq!(read_tail(&settings, 1).unwrap().len(), 1);
    }

    #[test]
    fn concurrent_appenders_keep_every_line_intact() {
        let dir = TempDir::new("oplog-race");
        let settings = dir.settings();
        let workers: Vec<_> = (0..2)
            .map(|n| {
                let settings = settings.clone();
                std::thread::spawn(move || {
                    let mut log = OpLog::start(&settings, &format!("worker{n}"));
                    for i in 0..400 {
                        log.step(
                            "s",
                            true,
                            Duration::ZERO,
                            json!({"i": i, "pad": "x".repeat(300)}),
                        );
                    }
                    assert_eq!(log.finish(true, None), 0);
                })
            })
            .collect();
        for worker in workers {
            worker.join().unwrap();
        }
        let text = std::fs::read_to_string(&settings.ops_log_file).unwrap();
        let mut seqs: BTreeMap<String, Vec<u64>> = BTreeMap::new();
        for line in text.lines() {
            let value: Value = serde_json::from_str(line).unwrap();
            seqs.entry(value["op_id"].as_str().unwrap().to_owned())
                .or_default()
                .push(value["seq"].as_u64().unwrap());
        }
        assert_eq!(seqs.len(), 2);
        for list in seqs.values() {
            assert_eq!(*list, (0..402).collect::<Vec<u64>>());
        }
    }

    #[test]
    fn a_torn_last_line_does_not_swallow_the_next_line() {
        let dir = TempDir::new("oplog-torn");
        let settings = dir.settings();
        std::fs::create_dir_all(settings.ops_log_file.parent().unwrap()).unwrap();
        std::fs::write(
            &settings.ops_log_file,
            b"{\"schema\":\"geoblock.op.v1\",\"ts\"",
        )
        .unwrap();
        OpLog::start(&settings, "after").finish(true, None);
        let tail = read_tail(&settings, 10).unwrap();
        let steps: Vec<&str> = tail.iter().map(|event| event.step.as_str()).collect();
        assert_eq!(steps, ["start", "end"]);
        let text = std::fs::read_to_string(&settings.ops_log_file).unwrap();
        assert_eq!(text.lines().count(), 3, "{text}");
    }

    #[test]
    fn a_created_log_directory_is_0750_whatever_the_umask_and_an_existing_one_keeps_its_mode() {
        let dir = TempDir::new("oplog-mode");
        let settings = dir.settings();
        let log_dir = settings.ops_log_file.parent().unwrap().to_path_buf();
        let mode =
            |path: &std::path::Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        let previous = rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o077));
        OpLog::start(&settings, "x").finish(true, None);
        rustix::process::umask(previous);
        assert_eq!(mode(&log_dir), LOG_DIR_MODE);
        assert_eq!(mode(&settings.ops_log_file), 0o600);
        for existing in [0o700, 0o755] {
            std::fs::set_permissions(&log_dir, std::fs::Permissions::from_mode(existing)).unwrap();
            OpLog::start(&settings, "x").finish(true, None);
            assert_eq!(mode(&log_dir), existing);
        }
    }

    #[test]
    fn unwritable_log_is_counted_not_fatal() {
        let dir = TempDir::new("oplog-fail");
        let mut settings = dir.settings();
        std::fs::write(dir.path().join("file"), b"").unwrap();
        settings.ops_log_file = dir.path().join("file/inside/ops.jsonl");
        let mut log = OpLog::start(&settings, "x");
        log.step("s", true, Duration::ZERO, json!({}));
        assert_eq!(log.finish(true, None), 3);
        assert!(read_tail(&settings, 5).is_err_and(|e| e.code() == Code::Io));
    }
}
