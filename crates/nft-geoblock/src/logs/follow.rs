//! Contract: follow one log file by polling, like `tail -F` but line-exact.
//! Inputs: the stream, its live path, an optional resume point (from `tail::history`).
//! Outputs: every complete new line, passed to the caller's `emit` in file order.
//! Invariants: the path is re-checked on every poll: a different inode (rotation by rename +
//! create) finishes the old handle to its end (a final unterminated line is emitted) and
//! starts the new file at offset 0; a removed path finishes the old handle and waits for the
//! file to reappear; a size below the read offset (copy-truncate) restarts at offset 0 and
//! drops the pending partial line; a line is emitted only once its newline is read, except that
//! a line reaching `LINE_CAP` bytes is emitted at the cap and the rest of it is skipped; files
//! are opened with `open::open` (no symlinks, regular files only).
//! Must not: write files, seek backwards except on truncation, or busy-loop.

use std::fs::File;
use std::os::unix::fs::FileExt as _;
use std::path::PathBuf;
use std::time::Duration;

use crate::error::CliError;
use crate::logs::open::{Opened, identity, open};
use crate::logs::tail::Resume;
use crate::logs::{LINE_CAP, Stream};

/// Poll interval of `nft-geoblock logs --follow`.
pub const POLL_INTERVAL: Duration = Duration::from_millis(500);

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

/// The follow state of one stream.
#[derive(Debug)]
pub struct Tracker {
    pub stream: Stream,
    path: PathBuf,
    current: Option<Resume>,
    partial: Vec<u8>,
    /// Inside a line that already reached the cap: drop bytes up to its newline.
    skipping: bool,
}

impl Tracker {
    /// Follow `path`, continuing at `resume` when the file is already open.
    #[must_use]
    pub fn new(stream: Stream, path: PathBuf, resume: Option<Resume>) -> Self {
        Self {
            stream,
            path,
            current: resume,
            partial: Vec::new(),
            skipping: false,
        }
    }

    fn read_failed(&self, error: &std::io::Error) -> Stop {
        Stop::Failed(CliError::LogReadFailed {
            path: self.path.clone(),
            message: error.to_string(),
        })
    }

    fn reset_line(&mut self) {
        self.partial.clear();
        self.skipping = false;
    }

    /// Split `bytes` into lines, emitting each complete (or capped) one.
    fn feed(
        &mut self,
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
                    emit(self.stream, &self.partial)?;
                    self.partial.clear();
                    self.skipping = true;
                } else if newline.is_some() {
                    emit(self.stream, &self.partial)?;
                    self.partial.clear();
                }
            }
            if newline.is_some() {
                self.skipping = false;
            }
        }
        Ok(())
    }

    /// Read the open file from its offset to its end.
    fn drain(
        &mut self,
        emit: &mut impl FnMut(Stream, &[u8]) -> Result<(), Stop>,
    ) -> Result<(), Stop> {
        let mut chunk = vec![0_u8; CHUNK];
        loop {
            let Some(current) = self.current.as_mut() else {
                return Ok(());
            };
            let read = match current.file.read_at(&mut chunk, current.offset) {
                Ok(read) => read,
                Err(error) => return Err(self.read_failed(&error)),
            };
            if read == 0 {
                return Ok(());
            }
            current.offset = current
                .offset
                .saturating_add(u64::try_from(read).unwrap_or(0));
            self.feed(chunk.get(..read).unwrap_or_default(), emit)?;
        }
    }

    fn open_new(&mut self) -> Result<(), Stop> {
        if let Opened::File { file, dev, ino } = open(&self.path)? {
            self.current = Some(Resume {
                file,
                dev,
                ino,
                offset: 0,
            });
            self.reset_line();
        }
        Ok(())
    }

    fn size(&self, file: &File) -> Result<u64, Stop> {
        file.metadata()
            .map(|meta| meta.len())
            .map_err(|error| self.read_failed(&error))
    }

    /// One poll: detect rotation/truncation/appearance and emit what is new.
    pub fn poll(
        &mut self,
        emit: &mut impl FnMut(Stream, &[u8]) -> Result<(), Stop>,
    ) -> Result<(), Stop> {
        let now = identity(&self.path)?;
        let same = self
            .current
            .as_ref()
            .is_some_and(|current| now == Some((current.dev, current.ino)));
        if same {
            if let Some(current) = &self.current {
                let size = self.size(&current.file)?;
                if size < current.offset {
                    if let Some(current) = self.current.as_mut() {
                        current.offset = 0;
                    }
                    self.reset_line();
                }
            }
            return self.drain(emit);
        }
        if self.current.is_some() {
            // Rotated or removed: finish the old file, including an unterminated last line.
            self.drain(emit)?;
            if !self.partial.is_empty() && !self.skipping {
                emit(self.stream, &self.partial)?;
            }
            self.reset_line();
            self.current = None;
        }
        if now.is_some() {
            self.open_new()?;
            self.drain(emit)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::path::Path;

    use super::{Stop, Tracker};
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
        // Removed with an unterminated line: finished, then wait for a new file.
        append(&path, b"five");
        std::fs::remove_file(&path).unwrap();
        assert_eq!(poll(&mut tracker), ["five"], "the old handle is finished");
        assert!(poll(&mut tracker).is_empty());
        append(&path, b"six\n");
        assert_eq!(poll(&mut tracker), ["six"]);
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
