//! Contract: follow one log file by polling, like `tail -F` but line-exact.
//! Inputs: the stream, its live path, an optional resume point (from `tail::history`).
//! Outputs: every complete new line, passed to the caller's `emit` in file order.
//! Invariants: the path is re-checked on every poll: a different inode (rotation by rename +
//! create) or a removed path retires the old handle and starts the file now at the path, if
//! any, at offset 0; a retired handle is still read on every poll, before the live file,
//! because a writer may keep appending to the old inode until it reopens its files (the log
//! daemon finishes the batch it is writing; an external rotation tells the writer only after
//! the rename), and is closed once it has not grown for
//! `RETIRE_QUIET_POLLS` polls, when its final unterminated line is emitted; a path that names
//! a retired inode again continues that handle where it stopped; a size below the read offset
//! (copy-truncate) restarts at offset 0 and drops the pending partial line; a line is emitted
//! only once its newline is read, except that a line reaching `LINE_CAP` bytes is emitted at
//! the cap and the rest of it is skipped; files are opened with `open::open` (no symlinks,
//! regular files only).
//! Must not: write files, seek backwards except on truncation, or busy-loop.

use std::fs::File;
use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::error::CliError;
use crate::logs::open::{Opened, identity, open};
use crate::logs::tail::Resume;
use crate::logs::{LINE_CAP, Stream};

/// Poll interval of `nft-geoblock logs --follow`.
pub const POLL_INTERVAL: Duration = Duration::from_millis(500);

/// Polls without growth after which a rotated-away file is closed (10 s at `POLL_INTERVAL`):
/// longer than any writer takes to reopen after a rotation.
pub const RETIRE_QUIET_POLLS: u32 = 20;

const CHUNK: usize = 64 * 1024;

/// Why following stops.
#[derive(Debug)]
pub enum Stop {
    /// The reader of stdout went away (EPIPE): a clean end.
    Closed,
    Failed(CliError),
}

impl From<CliError> for Stop {
    fn from(error: CliError) -> Self {
        Self::Failed(error)
    }
}

fn read_failed(path: &Path, error: &std::io::Error) -> Stop {
    Stop::Failed(CliError::LogReadFailed {
        path: path.to_path_buf(),
        message: error.to_string(),
    })
}

/// One open file: where reading continues and the line being assembled.
#[derive(Debug)]
struct Reader {
    file: File,
    dev: u64,
    ino: u64,
    offset: u64,
    partial: Vec<u8>,
    /// Inside a line that already reached the cap: drop bytes up to its newline.
    skipping: bool,
}

impl Reader {
    fn new(file: File, dev: u64, ino: u64, offset: u64) -> Self {
        Self {
            file,
            dev,
            ino,
            offset,
            partial: Vec::new(),
            skipping: false,
        }
    }

    fn reset_line(&mut self) {
        self.partial.clear();
        self.skipping = false;
    }

    /// Split `bytes` into lines, emitting each complete (or capped) one.
    fn feed(
        &mut self,
        stream: Stream,
        mut bytes: &[u8],
        emit: &mut impl FnMut(Stream, &[u8]) -> Result<(), Stop>,
    ) -> Result<(), Stop> {
        while !bytes.is_empty() {
            let newline = bytes.iter().position(|byte| *byte == b'\n');
            let (segment, rest) = match newline {
                Some(index) => (
                    bytes.get(..index).unwrap_or_default(),
                    bytes.get(index.saturating_add(1)..).unwrap_or_default(),
                ),
                None => (bytes, &[][..]),
            };
            bytes = rest;
            if !self.skipping {
                let room = LINE_CAP.saturating_sub(self.partial.len());
                self.partial
                    .extend_from_slice(segment.get(..room).unwrap_or(segment));
                if self.partial.len() >= LINE_CAP && (newline.is_none() || segment.len() > room) {
                    emit(stream, &self.partial)?;
                    self.partial.clear();
                    self.skipping = true;
                } else if newline.is_some() {
                    emit(stream, &self.partial)?;
                    self.partial.clear();
                }
            }
            if newline.is_some() {
                self.skipping = false;
            }
        }
        Ok(())
    }

    /// Read from the offset to the end of the file; true when anything was read.
    fn drain(
        &mut self,
        stream: Stream,
        path: &Path,
        chunk: &mut [u8],
        emit: &mut impl FnMut(Stream, &[u8]) -> Result<(), Stop>,
    ) -> Result<bool, Stop> {
        let mut grew = false;
        loop {
            let read = self
                .file
                .read_at(chunk, self.offset)
                .map_err(|error| read_failed(path, &error))?;
            if read == 0 {
                return Ok(grew);
            }
            grew = true;
            self.offset = self.offset.saturating_add(u64::try_from(read).unwrap_or(0));
            self.feed(stream, chunk.get(..read).unwrap_or_default(), emit)?;
        }
    }

    /// Emit the final line of a file that will not be read again, when it has no newline.
    fn finish(
        &mut self,
        stream: Stream,
        emit: &mut impl FnMut(Stream, &[u8]) -> Result<(), Stop>,
    ) -> Result<(), Stop> {
        if !self.partial.is_empty() && !self.skipping {
            emit(stream, &self.partial)?;
        }
        self.reset_line();
        Ok(())
    }
}

/// A file that is no longer at the path, and for how many polls it has not grown.
#[derive(Debug)]
struct Retired {
    reader: Reader,
    quiet_polls: u32,
}

/// The follow state of one stream.
#[derive(Debug)]
pub struct Tracker {
    pub stream: Stream,
    path: PathBuf,
    current: Option<Reader>,
    /// Oldest first.
    retired: Vec<Retired>,
    chunk: Box<[u8]>,
}

impl Tracker {
    /// Follow `path`, continuing at `resume` when the file is already open.
    #[must_use]
    pub fn new(stream: Stream, path: PathBuf, resume: Option<Resume>) -> Self {
        Self {
            stream,
            path,
            current: resume
                .map(|resume| Reader::new(resume.file, resume.dev, resume.ino, resume.offset)),
            retired: Vec::new(),
            chunk: vec![0_u8; CHUNK].into_boxed_slice(),
        }
    }

    /// Read every retired file to its end and close the ones that stayed quiet long enough.
    fn poll_retired(
        &mut self,
        emit: &mut impl FnMut(Stream, &[u8]) -> Result<(), Stop>,
    ) -> Result<(), Stop> {
        for mut old in std::mem::take(&mut self.retired) {
            let grew = old
                .reader
                .drain(self.stream, &self.path, &mut self.chunk, emit)?;
            old.quiet_polls = if grew {
                0
            } else {
                old.quiet_polls.saturating_add(1)
            };
            if old.quiet_polls >= RETIRE_QUIET_POLLS {
                old.reader.finish(self.stream, emit)?;
            } else {
                self.retired.push(old);
            }
        }
        Ok(())
    }

    /// The reader of the file now at the path: a retired one when the path names its inode
    /// again, else a new one at offset 0.
    fn open_at_path(&mut self, now: (u64, u64)) -> Result<Option<Reader>, Stop> {
        if let Some(index) = self
            .retired
            .iter()
            .position(|old| (old.reader.dev, old.reader.ino) == now)
        {
            return Ok(Some(self.retired.remove(index).reader));
        }
        Ok(match open(&self.path)? {
            Opened::File { file, dev, ino } => Some(Reader::new(file, dev, ino, 0)),
            Opened::Missing => None,
        })
    }

    /// One poll: detect rotation/truncation/appearance and emit what is new.
    pub fn poll(
        &mut self,
        emit: &mut impl FnMut(Stream, &[u8]) -> Result<(), Stop>,
    ) -> Result<(), Stop> {
        self.poll_retired(emit)?;
        let now = identity(&self.path)?;
        let same = self
            .current
            .as_ref()
            .is_some_and(|current| now == Some((current.dev, current.ino)));
        if !same {
            if let Some(mut old) = self.current.take() {
                // Rotated or removed: its writer may still append to it for a moment.
                old.drain(self.stream, &self.path, &mut self.chunk, emit)?;
                self.retired.push(Retired {
                    reader: old,
                    quiet_polls: 0,
                });
            }
            if let Some(now) = now {
                self.current = self.open_at_path(now)?;
            }
        }
        let Some(current) = self.current.as_mut() else {
            return Ok(());
        };
        let size = current
            .file
            .metadata()
            .map(|meta| meta.len())
            .map_err(|error| read_failed(&self.path, &error))?;
        if size < current.offset {
            current.offset = 0;
            current.reset_line();
        }
        current.drain(self.stream, &self.path, &mut self.chunk, emit)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::path::Path;

    use super::{RETIRE_QUIET_POLLS, Stop, Tracker};
    use crate::logs::testdir::TempDir;
    use crate::logs::{LINE_CAP, Stream};

    fn append(path: &Path, bytes: &[u8]) {
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(path)
            .unwrap();
        file.write_all(bytes).unwrap();
    }

    fn poll(tracker: &mut Tracker) -> Vec<String> {
        let mut lines = Vec::new();
        tracker
            .poll(&mut |_, bytes: &[u8]| {
                lines.push(String::from_utf8_lossy(bytes).into_owned());
                Ok(())
            })
            .unwrap();
        lines
    }

    #[test]
    fn missing_file_partial_lines_and_rotation_by_rename() {
        let dir = TempDir::new("follow-rotate");
        let path = dir.path().join("drop.jsonl");
        let mut tracker = Tracker::new(Stream::Drop, path.clone(), None);
        assert!(poll(&mut tracker).is_empty(), "waits for the file");
        append(&path, b"one\ntw");
        assert_eq!(poll(&mut tracker), ["one"]);
        append(&path, b"o\nthr");
        assert_eq!(poll(&mut tracker), ["two"]);
        // Rotate: the old file gets one more line, then a new file appears.
        append(&path, b"ee\n");
        std::fs::rename(&path, dir.path().join("drop.jsonl.1")).unwrap();
        append(&path, b"four\n");
        assert_eq!(poll(&mut tracker), ["three", "four"]);
        // Removed with an unterminated line: read on, and finished once it stayed quiet.
        append(&path, b"five");
        std::fs::remove_file(&path).unwrap();
        for _ in 0..RETIRE_QUIET_POLLS {
            assert!(poll(&mut tracker).is_empty(), "the writer may still append");
        }
        assert_eq!(poll(&mut tracker), ["five"], "the old handle is finished");
        assert!(poll(&mut tracker).is_empty());
        append(&path, b"six\n");
        assert_eq!(poll(&mut tracker), ["six"]);
    }

    #[test]
    fn lines_written_to_the_rotated_file_before_the_writer_reopens_are_not_lost() {
        let dir = TempDir::new("follow-late");
        let path = dir.path().join("drop.jsonl");
        let rotated = dir.path().join("drop.jsonl.1");
        append(&path, b"one\n");
        let mut tracker = Tracker::new(Stream::Drop, path.clone(), None);
        assert_eq!(poll(&mut tracker), ["one"]);
        // A rotation: rename, create; the writer still holds the old inode.
        std::fs::rename(&path, &rotated).unwrap();
        append(&path, b"");
        assert!(poll(&mut tracker).is_empty(), "switched to the new file");
        append(&rotated, b"late-1\nlate-");
        assert_eq!(poll(&mut tracker), ["late-1"]);
        // The writer reopens: the rest of its line went to the old file, new lines to the new.
        append(&rotated, b"2\n");
        append(&path, b"new\n");
        assert_eq!(poll(&mut tracker), ["late-2", "new"], "old file first");
        // A second rotation while the first old file is still open.
        std::fs::rename(&path, dir.path().join("drop.jsonl.0")).unwrap();
        append(&path, b"newest\n");
        append(&dir.path().join("drop.jsonl.0"), b"late-3\n");
        assert_eq!(poll(&mut tracker), ["late-3", "newest"]);
        // Quiet files are closed: nothing is read from them any more.
        for _ in 0..RETIRE_QUIET_POLLS {
            assert!(poll(&mut tracker).is_empty());
        }
        append(&rotated, b"ignored\n");
        assert!(poll(&mut tracker).is_empty());
    }

    #[test]
    fn a_path_that_names_the_old_file_again_continues_it() {
        let dir = TempDir::new("follow-back");
        let path = dir.path().join("ops.jsonl");
        let aside = dir.path().join("ops.jsonl.aside");
        append(&path, b"a\nb");
        let mut tracker = Tracker::new(Stream::Ops, path.clone(), None);
        assert_eq!(poll(&mut tracker), ["a"]);
        std::fs::rename(&path, &aside).unwrap();
        assert!(poll(&mut tracker).is_empty());
        std::fs::rename(&aside, &path).unwrap();
        append(&path, b"c\n");
        assert_eq!(
            poll(&mut tracker),
            ["bc"],
            "no line twice, the partial line kept"
        );
    }

    #[test]
    fn copy_truncate_restarts_at_zero() {
        let dir = TempDir::new("follow-truncate");
        let path = dir.path().join("access.jsonl");
        append(&path, b"a\nb\n");
        let mut tracker = Tracker::new(Stream::Access, path.clone(), None);
        assert_eq!(poll(&mut tracker), ["a", "b"]);
        append(&path, b"pending");
        assert!(poll(&mut tracker).is_empty());
        std::fs::write(&path, b"").unwrap();
        append(&path, b"c\n");
        assert_eq!(
            poll(&mut tracker),
            ["c"],
            "partial dropped, new content from 0"
        );
    }

    #[test]
    fn long_lines_are_capped_and_the_rest_skipped() {
        let dir = TempDir::new("follow-cap");
        let path = dir.path().join("ops.jsonl");
        let mut tracker = Tracker::new(Stream::Ops, path.clone(), None);
        append(&path, &vec![b'x'; LINE_CAP - 1]);
        assert!(poll(&mut tracker).is_empty());
        append(&path, b"yyyy");
        let lines = poll(&mut tracker);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].len(), LINE_CAP);
        assert!(lines[0].ends_with("xy"));
        append(&path, b"zzz\nnext\n");
        assert_eq!(poll(&mut tracker), ["next"]);
        // Exactly the cap followed by a newline is one ordinary line.
        let exact = vec![b'e'; LINE_CAP];
        append(&path, &exact);
        append(&path, b"\nafter\n");
        let lines = poll(&mut tracker);
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].len(), LINE_CAP);
        assert_eq!(lines[1], "after");
    }

    #[test]
    fn emit_failure_stops_the_poll() {
        let dir = TempDir::new("follow-stop");
        let path = dir.path().join("drop.jsonl");
        append(&path, b"a\nb\n");
        let mut tracker = Tracker::new(Stream::Drop, path, None);
        let mut seen = 0;
        let result = tracker.poll(&mut |_, _: &[u8]| {
            seen += 1;
            Err(Stop::Closed)
        });
        assert!(matches!(result, Err(Stop::Closed)));
        assert_eq!(seen, 1);
    }
}
