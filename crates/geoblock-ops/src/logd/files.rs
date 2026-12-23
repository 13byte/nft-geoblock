//! Contract: one packet log file (`access.jsonl`, `drop.jsonl`) as the log daemon writes it:
//! appended, rotated by size, older generations compressed.
//! Inputs: the file path, `LogRotation` (size limit, generations kept).
//! Outputs: on disk `<file>` (root 0640, the mode the 3.0 pipeline used), `<file>.1` (the
//! previous generation, uncompressed: `nft-geoblock logs` continues into it), then
//! `<file>.2.gz` .. `<file>.<keep>.gz`.
//! Invariants:
//! - a record batch is never split across two files: the file is rotated before a batch that
//!   would take it past the limit (an empty file is never rotated, so a batch larger than the
//!   limit is still written);
//! - a missing log directory is created `0750`, at open and at `check` (its mode is never changed
//!   when it exists);
//! - a line is never cut for good: a write that fails half way (a full disk) is cut back to its
//!   last whole record, and a file that does not end in a newline (the daemon was killed in a
//!   write) gets one before the next record, so a fragment never swallows that record;
//! - rotation is renames only (`.N` to `.N+1` below the first free number, else the oldest is
//!   removed first, then `<file>` to `<file>.1`), so the receive loop is held up only by
//!   the compression the previous rotation began, and a rotation that failed half way costs no
//!   further generation when it is tried again; the path must still name the open file, else that file is reopened and nothing moves;
//! - `<file>.2` is compressed by a background thread, which the next rotation waits for,
//!   but only until `stop` returns true: the batch then goes to the file as it is, past the
//!   limit, and the rotation is left to the next start; nothing waits for the thread when the
//!   value is dropped; an uncompressed `<file>.N` with N above 1 (a crash, a stop, a
//!   compression that failed for want of room) is compressed after the next rotation or at the
//!   next open, which also removes a `*.gz.tmp`;
//! - generations beyond `keep` (a lowered setting, files of the 3.0 logrotate configuration)
//!   are removed at open;
//! - `check` reopens the file when the path no longer names the open one (deleted or replaced
//!   from outside), so records never go to an unlinked file for long, and takes over the size of
//!   a file truncated from outside, so an emptied file is not rotated early.
//!
//! Must not: follow a rename by another program as its own rotation; write outside the
//! directory of the file.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::Duration;

use flate2::Compression;
use flate2::write::GzEncoder;
use geoblock_state::oplog::create_log_dir;
use geoblock_state::settings::LogRotation;

/// Mode of a packet log file.
const FILE_MODE: u32 = 0o640;
/// How often `stop` is asked while a rotation waits for a compression.
const STOP_POLL: Duration = Duration::from_millis(100);

pub(crate) struct LogFile {
    path: PathBuf,
    file: File,
    size: u64,
    identity: (u64, u64),
    /// The file does not end in a newline: the next record needs one before it.
    torn: bool,
    rotation: LogRotation,
    /// Disconnected when the compression that was begun last has ended.
    compressor: Option<Receiver<()>>,
}

fn generation(path: &Path, number: u32, gz: bool) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".{number}"));
    if gz {
        name.push(".gz");
    }
    PathBuf::from(name)
}

fn temporary(gz: &Path) -> PathBuf {
    let mut name = gz.as_os_str().to_owned();
    name.push(".tmp");
    PathBuf::from(name)
}

fn ignore_missing(result: io::Result<()>) -> io::Result<()> {
    match result {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

/// True when nothing (not even a dangling link) is at `path`.
fn absent(path: &Path) -> bool {
    matches!(fs::symlink_metadata(path), Err(error) if error.kind() == io::ErrorKind::NotFound)
}

/// True when the last of the `size` bytes of `file` is not a newline (or cannot be read: a
/// blank line is no harm).
fn torn(file: &File, size: u64) -> bool {
    let mut last = [0_u8; 1];
    size.checked_sub(1)
        .is_some_and(|offset| file.read_exact_at(&mut last, offset).is_err() || last != *b"\n")
}

fn open_append(path: &Path) -> io::Result<(File, u64, (u64, u64))> {
    if let Some(dir) = path.parent() {
        create_log_dir(dir)?;
    }
    let file = OpenOptions::new()
        .read(true)
        .append(true)
        .create(true)
        .mode(FILE_MODE)
        .open(path)?;
    let meta = file.metadata()?;
    Ok((file, meta.len(), (meta.dev(), meta.ino())))
}

/// Compress `plain` to `<plain>.gz` and remove it; on failure the plain file stays.
fn compress(plain: &Path) -> io::Result<()> {
    let gz = {
        let mut name = plain.as_os_str().to_owned();
        name.push(".gz");
        PathBuf::from(name)
    };
    let partial = temporary(&gz);
    let written = (|| {
        let mut source = File::open(plain)?;
        let target = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(FILE_MODE)
            .open(&partial)?;
        let mut encoder = GzEncoder::new(target, Compression::default());
        io::copy(&mut source, &mut encoder)?;
        encoder.finish()?.sync_all()?;
        fs::rename(&partial, &gz)
    })();
    if written.is_err() {
        let _ = fs::remove_file(&partial);
        return written;
    }
    fs::remove_file(plain)
}

/// The generation number of a directory entry `<base>.<N>[.gz][.tmp]`.
fn generation_of(base: &str, name: &str) -> Option<u32> {
    let rest = name.strip_prefix(base)?.strip_prefix('.')?;
    let rest = rest.strip_suffix(".tmp").unwrap_or(rest);
    let rest = rest.strip_suffix(".gz").unwrap_or(rest);
    rest.parse().ok().filter(|_| !rest.starts_with('+'))
}

impl LogFile {
    /// Open (or create) the file and tidy its generations (see the module contract).
    pub(crate) fn open(path: &Path, rotation: LogRotation) -> io::Result<LogFile> {
        let (file, size, identity) = open_append(path)?;
        let mut log = LogFile {
            path: path.to_path_buf(),
            torn: torn(&file, size),
            file,
            size,
            identity,
            rotation,
            compressor: None,
        };
        log.tidy();
        Ok(log)
    }

    /// Remove surplus generations and partial archives, and compress what a crash left
    /// uncompressed. Best effort: the log itself works without it.
    fn tidy(&mut self) {
        let (Some(dir), Some(base)) = (
            self.path.parent(),
            self.path.file_name().and_then(|name| name.to_str()),
        ) else {
            return;
        };
        for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let Some(number) = generation_of(base, name) else {
                continue;
            };
            let path = entry.path();
            if name.ends_with(".tmp") || number == 0 || number > self.rotation.keep {
                let _ = fs::remove_file(&path);
            }
        }
        self.compress_older();
    }

    /// Compress every generation above 1 that is not compressed yet, in the background.
    fn compress_older(&mut self) {
        let pending: Vec<PathBuf> = (2..=self.rotation.keep)
            .map(|number| generation(&self.path, number, false))
            .filter(|plain| plain.is_file())
            .collect();
        if !pending.is_empty() {
            let (running, ended) = mpsc::channel();
            // Without a thread the closure is dropped, and `running` with it.
            let _ = std::thread::Builder::new()
                .name("logd-compress".to_owned())
                .spawn(move || {
                    let _running = running;
                    for plain in pending {
                        let _ = compress(&plain);
                    }
                });
            self.compressor = Some(ended);
        }
    }

    /// Wait for a compression under way; false when `stop` returned true first.
    fn compressed(&mut self, stop: &dyn Fn() -> bool) -> bool {
        while let Some(ended) = &self.compressor {
            match ended.recv_timeout(STOP_POLL) {
                Err(RecvTimeoutError::Timeout) if stop() => return false,
                Err(RecvTimeoutError::Timeout) => {}
                Ok(()) | Err(RecvTimeoutError::Disconnected) => self.compressor = None,
            }
        }
        true
    }

    fn reopen(&mut self) -> io::Result<()> {
        let (file, size, identity) = open_append(&self.path)?;
        self.torn = torn(&file, size);
        (self.file, self.size, self.identity) = (file, size, identity);
        Ok(())
    }

    fn rotate(&mut self, stop: &dyn Fn() -> bool) -> io::Result<()> {
        if !self.compressed(stop) {
            return Ok(());
        }
        let keep = self.rotation.keep.max(1);
        let free = (1..=keep).find(|number| {
            [false, true]
                .into_iter()
                .all(|gz| absent(&generation(&self.path, *number, gz)))
        });
        if free.is_none() {
            for gz in [false, true] {
                ignore_missing(fs::remove_file(generation(&self.path, keep, gz)))?;
            }
        }
        for number in (1..free.unwrap_or(keep)).rev() {
            for gz in [false, true] {
                ignore_missing(fs::rename(
                    generation(&self.path, number, gz),
                    generation(&self.path, number + 1, gz),
                ))?;
            }
        }
        fs::rename(&self.path, generation(&self.path, 1, false))?;
        self.reopen()?;
        self.compress_older();
        Ok(())
    }

    /// True when `length` more bytes would take the file past the limit.
    fn full(&self, length: u64) -> bool {
        self.size > 0 && self.size.saturating_add(length) > self.rotation.max_bytes
    }

    /// Append `bytes` (whole record lines), rotating first when they would not fit. The bytes
    /// are written even when the rotation failed, or was given up because `stop` returned true;
    /// the first error is returned.
    pub(crate) fn append(&mut self, bytes: &[u8], stop: &dyn Fn() -> bool) -> io::Result<()> {
        let length = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        let mut rotated = Ok(());
        if self.full(length) {
            rotated = self.check();
            if rotated.is_ok() && self.full(length) {
                rotated = self.rotate(stop);
            }
        }
        if self.torn {
            self.write(b"\n")?;
            self.torn = false;
        }
        self.write(bytes)?;
        rotated
    }

    /// Write `bytes`; when that fails half way, cut the file back to the last whole record.
    fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
        let mut rest = bytes;
        let failed = loop {
            if rest.is_empty() {
                break None;
            }
            match self.file.write(rest) {
                Ok(0) => break Some(io::ErrorKind::WriteZero.into()),
                Ok(count) => rest = rest.get(count..).unwrap_or_default(),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => break Some(error),
            }
        };
        let written = bytes.get(..bytes.len() - rest.len()).unwrap_or_default();
        let whole = written
            .iter()
            .rposition(|byte| *byte == b'\n')
            .map_or(0, |index| index + 1);
        let fragment = if failed.is_some() {
            written.len() - whole
        } else {
            0
        };
        self.size = self
            .size
            .saturating_add(u64::try_from(written.len()).unwrap_or(u64::MAX));
        if fragment > 0 {
            // From the file's own length: `size` may be behind a truncation from outside.
            let fragment = u64::try_from(fragment).unwrap_or(u64::MAX);
            let cut = self.file.metadata().and_then(|meta| {
                let end = meta.len().saturating_sub(fragment);
                self.file.set_len(end).map(|()| end)
            });
            match cut {
                Ok(end) => self.size = end,
                Err(_) => self.torn = true,
            }
        }
        failed.map_or(Ok(()), Err)
    }

    /// Reopen the file when the path no longer names the open one, else take over its size.
    pub(crate) fn check(&mut self) -> io::Result<()> {
        match fs::metadata(&self.path) {
            Ok(meta) if (meta.dev(), meta.ino()) == self.identity => {
                if meta.len() != self.size {
                    self.size = meta.len();
                    self.torn = torn(&self.file, self.size);
                }
                Ok(())
            }
            _ => self.reopen(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::Read;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};

    use flate2::read::GzDecoder;

    use geoblock_state::settings::LogRotation;

    use super::{LogFile, generation_of};

    /// Not stopped.
    const GO: &dyn Fn() -> bool = &|| false;

    struct Dir(PathBuf);

    impl Dir {
        fn new(name: &str) -> Dir {
            let dir = std::env::temp_dir()
                .join(format!("geoblock-logd-files-{}-{name}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Dir(dir)
        }

        fn names(&self) -> Vec<String> {
            let mut names: Vec<String> = fs::read_dir(&self.0)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            names
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn gunzip(path: &Path) -> String {
        let mut text = String::new();
        GzDecoder::new(fs::File::open(path).unwrap())
            .read_to_string(&mut text)
            .unwrap();
        text
    }

    fn rotation(max_bytes: u64, keep: u32) -> LogRotation {
        LogRotation { max_bytes, keep }
    }

    #[test]
    fn generations_shift_the_oldest_goes_and_older_ones_are_compressed() {
        let dir = Dir::new("shift");
        let path = dir.0.join("drop.jsonl");
        let mut log = LogFile::open(&path, rotation(10, 3)).unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o640
        );
        for batch in ["aaaaaa\n", "bbbbbb\n", "cccccc\n", "dddddd\n", "eeeeee\n"] {
            log.append(batch.as_bytes(), GO).unwrap();
        }
        assert!(log.compressed(GO));
        assert_eq!(
            dir.names(),
            [
                "drop.jsonl",
                "drop.jsonl.1",
                "drop.jsonl.2.gz",
                "drop.jsonl.3.gz"
            ]
        );
        assert_eq!(fs::read_to_string(&path).unwrap(), "eeeeee\n");
        assert_eq!(
            fs::read_to_string(dir.0.join("drop.jsonl.1")).unwrap(),
            "dddddd\n"
        );
        assert_eq!(gunzip(&dir.0.join("drop.jsonl.2.gz")), "cccccc\n");
        assert_eq!(gunzip(&dir.0.join("drop.jsonl.3.gz")), "bbbbbb\n");
        assert_eq!(
            fs::metadata(dir.0.join("drop.jsonl.2.gz"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o640
        );
    }

    #[test]
    fn a_batch_is_never_split_and_an_oversized_batch_is_still_written() {
        let dir = Dir::new("split");
        let path = dir.0.join("access.jsonl");
        let mut log = LogFile::open(&path, rotation(8, 1)).unwrap();
        log.append(b"123456789012\n", GO).unwrap();
        assert_eq!(dir.names(), ["access.jsonl"]);
        log.append(b"x\n", GO).unwrap();
        assert!(log.compressed(GO));
        assert_eq!(dir.names(), ["access.jsonl", "access.jsonl.1"]);
        assert_eq!(fs::read_to_string(&path).unwrap(), "x\n");
        assert_eq!(
            fs::read_to_string(dir.0.join("access.jsonl.1")).unwrap(),
            "123456789012\n"
        );
    }

    /// The live file was removed from outside just before it was full: the batches until the
    /// next `check` must not push the older generations out one by one.
    #[test]
    fn a_vanished_live_file_costs_no_older_generation() {
        let dir = Dir::new("vanished");
        let path = dir.0.join("drop.jsonl");
        let mut log = LogFile::open(&path, rotation(10, 3)).unwrap();
        for batch in ["aaaaaaaa\n", "bbbbbbbb\n", "cccccccc\n", "dddddddd\n"] {
            log.append(batch.as_bytes(), GO).unwrap();
        }
        fs::remove_file(&path).unwrap();
        for _ in 0..4 {
            log.append(b"e\n", GO).unwrap();
        }
        assert!(log.compressed(GO));
        assert_eq!(
            dir.names(),
            [
                "drop.jsonl",
                "drop.jsonl.1",
                "drop.jsonl.2.gz",
                "drop.jsonl.3.gz"
            ]
        );
        assert_eq!(fs::read_to_string(&path).unwrap(), "e\ne\ne\ne\n");
        assert_eq!(
            fs::read_to_string(dir.0.join("drop.jsonl.1")).unwrap(),
            "cccccccc\n"
        );
        assert_eq!(gunzip(&dir.0.join("drop.jsonl.3.gz")), "aaaaaaaa\n");
    }

    /// A rotation that fails at its last steps is tried again with every batch: only the first
    /// try may cost the oldest generation.
    #[test]
    fn a_rotation_that_keeps_failing_removes_one_generation_at_most() {
        let dir = Dir::new("failing");
        let path = dir.0.join("drop.jsonl");
        let mut log = LogFile::open(&path, rotation(10, 3)).unwrap();
        for batch in ["aaaaaaaa\n", "bbbbbbbb\n", "cccccccc\n", "dddddddd\n"] {
            log.append(batch.as_bytes(), GO).unwrap();
        }
        fs::remove_file(&path).unwrap();
        for _ in 0..5 {
            log.rotate(GO).unwrap_err();
        }
        assert!(log.compressed(GO));
        assert_eq!(dir.names(), ["drop.jsonl.2", "drop.jsonl.3.gz"]);
        assert_eq!(gunzip(&dir.0.join("drop.jsonl.3.gz")), "bbbbbbbb\n");
    }

    #[test]
    fn open_tidies_what_a_crash_or_an_older_configuration_left() {
        let dir = Dir::new("tidy");
        let path = dir.0.join("drop.jsonl");
        fs::write(&path, "now\n").unwrap();
        fs::write(dir.0.join("drop.jsonl.1"), "one\n").unwrap();
        fs::write(dir.0.join("drop.jsonl.2"), "two\n").unwrap();
        fs::write(dir.0.join("drop.jsonl.2.gz.tmp"), "partial").unwrap();
        fs::write(dir.0.join("drop.jsonl.7.gz"), "old").unwrap();
        fs::write(dir.0.join("drop.jsonl.9"), "old").unwrap();
        // Not generations of this file: left alone.
        fs::write(dir.0.join("drop.jsonl.bak"), "keep").unwrap();
        fs::write(dir.0.join("drop.jsonlx.2"), "keep").unwrap();
        fs::write(dir.0.join("access.jsonl.2"), "keep").unwrap();
        let mut log = LogFile::open(&path, rotation(1 << 20, 3)).unwrap();
        assert!(log.compressed(GO));
        assert_eq!(
            dir.names(),
            [
                "access.jsonl.2",
                "drop.jsonl",
                "drop.jsonl.1",
                "drop.jsonl.2.gz",
                "drop.jsonl.bak",
                "drop.jsonlx.2"
            ]
        );
        assert_eq!(gunzip(&dir.0.join("drop.jsonl.2.gz")), "two\n");
        assert_eq!(fs::read_to_string(&path).unwrap(), "now\n");
    }

    #[test]
    fn an_existing_file_is_continued_and_a_deleted_one_is_recreated() {
        let dir = Dir::new("reopen");
        let path = dir.0.join("drop.jsonl");
        fs::write(&path, "old\n").unwrap();
        let mut log = LogFile::open(&path, rotation(1 << 20, 2)).unwrap();
        log.append(b"new\n", GO).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "old\nnew\n");
        log.check().unwrap();
        fs::remove_file(&path).unwrap();
        log.append(b"lost\n", GO).unwrap();
        log.check().unwrap();
        log.append(b"again\n", GO).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "again\n");
        // Replaced from outside (a foreign rotation): the new file is taken up.
        fs::rename(&path, dir.0.join("moved")).unwrap();
        fs::write(&path, "").unwrap();
        log.check().unwrap();
        log.append(b"after\n", GO).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "after\n");
    }

    /// An operator empties the live file to free space: an empty file is never rotated.
    #[test]
    fn a_file_truncated_from_outside_is_not_rotated_early() {
        let dir = Dir::new("truncated");
        let path = dir.0.join("drop.jsonl");
        let mut log = LogFile::open(&path, rotation(10, 2)).unwrap();
        log.append(b"aaaaaaa\n", GO).unwrap();
        fs::write(&path, "").unwrap();
        log.append(b"bbbbbbb\n", GO).unwrap();
        assert_eq!(dir.names(), ["drop.jsonl"], "an empty file was rotated");
        assert_eq!(fs::read_to_string(&path).unwrap(), "bbbbbbb\n");
        // Found by the regular check as well, long before the file would be full.
        fs::write(&path, "").unwrap();
        log.check().unwrap();
        assert_eq!(log.size, 0);
    }

    /// The daemon was killed in a write (or the machine lost power): the first record after the
    /// cut line stays a record of its own.
    #[test]
    fn a_torn_last_line_does_not_swallow_the_next_record() {
        let dir = Dir::new("torn");
        let path = dir.0.join("drop.jsonl");
        fs::write(&path, "whole\nto").unwrap();
        let mut log = LogFile::open(&path, rotation(1 << 20, 2)).unwrap();
        log.append(b"next\n", GO).unwrap();
        log.append(b"last\n", GO).unwrap();
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "whole\nto\nnext\nlast\n"
        );
        assert_eq!(log.size, 19);
    }

    /// A compression that failed (a full disk) is made up for once there is room again.
    #[test]
    fn a_failed_compression_is_made_up_for_at_the_next_rotation() {
        let dir = Dir::new("uncompressed");
        let path = dir.0.join("drop.jsonl");
        let mut log = LogFile::open(&path, rotation(10, 4)).unwrap();
        // No partial archive can be written while this is in the way.
        let obstacle = dir.0.join("drop.jsonl.2.gz.tmp");
        fs::create_dir(&obstacle).unwrap();
        for batch in ["aaaaaa\n", "bbbbbb\n", "cccccc\n"] {
            log.append(batch.as_bytes(), GO).unwrap();
        }
        assert!(log.compressed(GO));
        assert!(dir.0.join("drop.jsonl.2").exists());
        fs::remove_dir(&obstacle).unwrap();
        log.append(b"dddddd\n", GO).unwrap();
        assert!(log.compressed(GO));
        assert_eq!(
            dir.names(),
            [
                "drop.jsonl",
                "drop.jsonl.1",
                "drop.jsonl.2.gz",
                "drop.jsonl.3.gz"
            ]
        );
        assert_eq!(gunzip(&dir.0.join("drop.jsonl.3.gz")), "aaaaaa\n");
    }

    /// The operation log may lie elsewhere, so nothing else creates the directory.
    #[test]
    fn a_missing_log_directory_is_created() {
        let dir = Dir::new("missing");
        let logs = dir.0.join("logs");
        let path = logs.join("drop.jsonl");
        let mut log = LogFile::open(&path, rotation(1 << 20, 2)).unwrap();
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&logs), 0o750);
        // Removed while the daemon runs, too; an existing directory keeps its mode.
        fs::remove_dir_all(&logs).unwrap();
        log.check().unwrap();
        fs::set_permissions(&logs, fs::Permissions::from_mode(0o700)).unwrap();
        fs::remove_file(&path).unwrap();
        log.check().unwrap();
        log.append(b"x\n", GO).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "x\n");
        assert_eq!(mode(&logs), 0o700);
    }

    /// A compression can take long: a daemon told to stop writes what it has and leaves the
    /// rotation to the next start.
    #[test]
    fn a_stop_ends_the_wait_for_a_compression_and_keeps_the_batch() {
        let dir = Dir::new("stop");
        let path = dir.0.join("drop.jsonl");
        let mut log = LogFile::open(&path, rotation(10, 4)).unwrap();
        log.append(b"aaaaaa\n", GO).unwrap();
        log.append(b"bbbbbb\n", GO).unwrap();
        // The next compression hangs: nobody reads from the FIFO it writes to.
        let fifo = dir.0.join("drop.jsonl.2.gz.tmp");
        let made = std::process::Command::new("mkfifo").arg(&fifo).status();
        assert!(made.unwrap().success());
        log.append(b"cccccc\n", GO).unwrap();
        log.append(b"dddddd\n", &|| true).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "cccccc\ndddddd\n");
        assert_eq!(
            fs::read_to_string(dir.0.join("drop.jsonl.2")).unwrap(),
            "aaaaaa\n"
        );
        // Its thread ends with an error once somebody does (a FIFO cannot be synced).
        std::io::copy(&mut fs::File::open(&fifo).unwrap(), &mut std::io::sink()).unwrap();
        assert!(log.compressed(GO));
        let mut log = LogFile::open(&path, rotation(10, 4)).unwrap();
        log.append(b"eeeeee\n", GO).unwrap();
        assert!(log.compressed(GO));
        assert_eq!(
            dir.names(),
            [
                "drop.jsonl",
                "drop.jsonl.1",
                "drop.jsonl.2.gz",
                "drop.jsonl.3.gz"
            ]
        );
        assert_eq!(gunzip(&dir.0.join("drop.jsonl.3.gz")), "aaaaaa\n");
    }

    #[test]
    fn generation_names() {
        assert_eq!(generation_of("drop.jsonl", "drop.jsonl.1"), Some(1));
        assert_eq!(generation_of("drop.jsonl", "drop.jsonl.12.gz"), Some(12));
        assert_eq!(generation_of("drop.jsonl", "drop.jsonl.2.gz.tmp"), Some(2));
        for other in [
            "drop.jsonl",
            "drop.jsonl.",
            "drop.jsonl.gz",
            "drop.jsonl.+1",
            "drop.jsonl.1.bz2",
            "access.jsonl.1",
            "drop.jsonl.-1",
        ] {
            assert_eq!(generation_of("drop.jsonl", other), None, "{other}");
        }
    }
}
