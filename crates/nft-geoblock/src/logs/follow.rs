//! Contract: follow one log file by polling, like `tail -F` but line-exact.
//! Inputs: a `Source` (its stream, live path and `<file>.1`), an optional resume point (from
//! `tail::history`).
//! Outputs: every complete new line, passed to the caller's `emit` in file order.
//! Invariants: the path is re-checked on every poll: a different inode (rotation by rename +
//! create) or a removed path retires the old handle and starts the file now at the path, if
//! any, at offset 0; a retired handle is still read on every poll, before the live file,
//! because a writer may keep appending to the old inode until it reopens its files (the log
//! daemon finishes the batch it is writing; an external rotation tells the writer only after
//! the rename), and is closed once it has not grown for
//! `RETIRE_QUIET_POLLS` polls, when its final unterminated line is emitted; a path that names
//! a retired inode again continues that handle where it stopped; when the file is found rotated
//! away and `<file>.1` is neither it nor the file that was there before (all of them kept open,
//! so an inode tells them apart), a rotation was missed between two polls and `<file>.1` is read from offset 0, before the live file (a file that got
//! further than `<file>.1` in that time is compressed or about to be, and is not read); a size
//! below the start of the line being read (copy-truncate) restarts at offset 0; a line without
//! its newline is read again from its start on every poll, because a writer whose disk is full
//! cuts away the part of a record it could write and may write another in its place: neither is
//! a line repeated for it, nor are the two joined; a line is emitted only once its newline is
//! read, except that a line longer than `LINE_CAP` bytes is emitted at the cap and the rest of
//! it is skipped; files are opened with `open::open` (no symlinks, regular files only).
//! Must not: write files, seek backwards except to the start of the line being read and on
//! truncation, or busy-loop.

use std::fs::File;
use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::error::CliError;
use crate::logs::open::{Opened, identity, open};
use crate::logs::tail::Resume;
use crate::logs::{LINE_CAP, Source, Stream};

/// Poll interval of `nft-geoblock logs --follow`.
pub const POLL_INTERVAL: Duration = Duration::from_millis(500);

/// Polls without growth after which a rotated-away file is closed (10 s at `POLL_INTERVAL`):
/// longer than any writer takes to reopen after a rotation.
pub const RETIRE_QUIET_POLLS: u32 = 20;

/// Bytes of one read: a line at the cap and its newline.
const CHUNK: usize = LINE_CAP + 1;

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

/// One open file and the line that is read next. An incomplete line is not kept: it is read
/// again from its start, because the writer may have cut it away and written another.
#[derive(Debug)]
struct Reader {
    file: File,
    dev: u64,
    ino: u64,
    /// Start of the first line that was not emitted, or not to its end.
    offset: u64,
    /// Bytes of that line passed after it was emitted at the cap; 0 when it was not.
    skipped: u64,
    /// Bytes of that line found by the last read, its newline missing.
    pending: usize,
}

impl Reader {
    fn new(file: File, dev: u64, ino: u64, offset: u64) -> Self {
        Self {
            file,
            dev,
            ino,
            offset,
            skipped: 0,
            pending: 0,
        }
    }

    /// The file is `size` bytes long: start again at the line, or at 0 when the file is cut
    /// below it.
    fn shrink_to(&mut self, size: u64) {
        if size < self.offset {
            self.offset = 0;
            self.skipped = 0;
        } else if size < self.offset.saturating_add(self.skipped) {
            self.skipped = 0;
        }
    }

    fn read<'a>(&self, path: &Path, chunk: &'a mut [u8]) -> Result<&'a [u8], Stop> {
        let read = self
            .file
            .read_at(chunk, self.offset.saturating_add(self.skipped))
            .map_err(|error| read_failed(path, &error))?;
        Ok(chunk.get(..read).unwrap_or_default())
    }

    /// Emit every complete (or capped) line from the offset on; true when the file grew.
    fn drain(
        &mut self,
        stream: Stream,
        path: &Path,
        chunk: &mut [u8],
        emit: &mut impl FnMut(Stream, &[u8]) -> Result<(), Stop>,
    ) -> Result<bool, Stop> {
        let count = |bytes: usize| u64::try_from(bytes).unwrap_or(0);
        let before = (self.offset, self.skipped, self.pending);
        loop {
            let bytes = self.read(path, chunk)?;
            self.pending = 0;
            if self.skipped > 0 {
                if let Some(end) = bytes.iter().position(|byte| *byte == b'\n') {
                    self.offset += self.skipped + count(end) + 1;
                    self.skipped = 0;
                } else if bytes.is_empty() {
                    break;
                } else {
                    self.skipped += count(bytes.len());
                }
            } else if let Some(end) = bytes.iter().rposition(|byte| *byte == b'\n') {
                for line in bytes.get(..end).unwrap_or_default().split(|b| *b == b'\n') {
                    emit(stream, line)?;
                }
                self.offset += count(end) + 1;
            } else if let Some((line, [_, ..])) = bytes.split_at_checked(LINE_CAP) {
                emit(stream, line)?;
                self.skipped = count(bytes.len());
            } else {
                self.pending = bytes.len();
                break;
            }
        }
        Ok((self.offset, self.skipped, self.pending) != before)
    }

    /// Emit the final line of a file that will not be read again, when it has no newline.
    fn finish(
        &self,
        stream: Stream,
        path: &Path,
        chunk: &mut [u8],
        emit: &mut impl FnMut(Stream, &[u8]) -> Result<(), Stop>,
    ) -> Result<(), Stop> {
        if self.pending > 0 {
            let bytes = self.read(path, chunk)?;
            emit(stream, bytes.get(..self.pending).unwrap_or(bytes))?;
        }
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
    /// `<file>.1`, and the file it named before the last rotation that was seen: kept open, so
    /// that no other file gets its inode.
    previous: PathBuf,
    known_previous: Opened,
    current: Option<Reader>,
    /// Oldest first.
    retired: Vec<Retired>,
    chunk: Box<[u8]>,
}

impl Tracker {
    /// Follow the live file of `source` from its start.
    #[must_use]
    pub fn new(source: &Source) -> Self {
        Self {
            stream: source.stream,
            path: source.path.clone(),
            previous: source.previous.clone(),
            known_previous: open(&source.previous).unwrap_or(Opened::Missing),
            current: None,
            retired: Vec::new(),
            chunk: vec![0_u8; CHUNK].into_boxed_slice(),
        }
    }

    /// Continue in a file that is open already. (`new` comes before the history is read, so a
    /// rotation meanwhile is one that following sees.)
    pub fn resume(&mut self, resume: Resume) {
        self.current = Some(Reader::new(
            resume.file,
            resume.dev,
            resume.ino,
            resume.offset,
        ));
    }

    /// After the live file was found rotated away: read `<file>.1` when it is a file that came
    /// and went at the live path since the last poll.
    fn read_missed(
        &mut self,
        emit: &mut impl FnMut(Stream, &[u8]) -> Result<(), Stop>,
    ) -> Result<(), Stop> {
        let Opened::File { file, dev, ino } = open(&self.previous)? else {
            return Ok(());
        };
        let found = (dev, ino);
        let read_before = self
            .retired
            .iter()
            .any(|old| (old.reader.dev, old.reader.ino) == found);
        if read_before || self.known_previous.identity() == Some(found) {
            return Ok(());
        }
        let mut reader = Reader::new(file, dev, ino, 0);
        reader.drain(self.stream, &self.previous, &mut self.chunk, emit)?;
        self.retired.push(Retired {
            reader,
            quiet_polls: 0,
        });
        Ok(())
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
                old.reader
                    .finish(self.stream, &self.path, &mut self.chunk, emit)?;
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
        // Looked at before the live path: if that still names the same file, this is what
        // `<file>.1` was before the next rotation.
        let previous = identity(&self.previous).ok().flatten();
        let changed = (previous != self.known_previous.identity())
            .then(|| open(&self.previous).unwrap_or(Opened::Missing));
        let now = identity(&self.path)?;
        let same = self
            .current
            .as_ref()
            .is_some_and(|current| now == Some((current.dev, current.ino)));
        if same {
            if let Some(previous) = changed {
                self.known_previous = previous;
            }
        } else {
            if let Some(mut old) = self.current.take() {
                // Rotated or removed: its writer may still append to it for a moment.
                old.drain(self.stream, &self.path, &mut self.chunk, emit)?;
                self.retired.push(Retired {
                    reader: old,
                    quiet_polls: 0,
                });
                self.read_missed(emit)?;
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
        current.shrink_to(size);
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
    use crate::logs::{LINE_CAP, Source, Stream};

    fn append(path: &Path, bytes: &[u8]) {
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(path)
            .unwrap();
        file.write_all(bytes).unwrap();
    }

    fn tracker(stream: Stream, path: &Path) -> Tracker {
        Tracker::new(&Source {
            stream,
            previous: path.with_added_extension("1"),
            path: path.to_path_buf(),
        })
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
        let mut tracker = tracker(Stream::Drop, &path);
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
        let mut tracker = tracker(Stream::Drop, &path);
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
        let mut tracker = tracker(Stream::Ops, &path);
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
        let mut tracker = tracker(Stream::Access, &path);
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

    fn cut(path: &Path, len: u64) {
        let file = std::fs::OpenOptions::new().write(true).open(path).unwrap();
        file.set_len(len).unwrap();
    }

    /// A writer whose disk is full takes the part of a record it could write away again.
    #[test]
    fn a_partial_line_cut_away_repeats_no_line() {
        let dir = TempDir::new("follow-cut");
        let path = dir.path().join("drop.jsonl");
        append(&path, b"one\ntwo\nAAAA");
        let mut tracker = tracker(Stream::Drop, &path);
        assert_eq!(poll(&mut tracker), ["one", "two"]);
        cut(&path, 8);
        assert!(poll(&mut tracker).is_empty(), "no line twice");
        append(&path, b"three\nAAAA");
        assert_eq!(poll(&mut tracker), ["three"]);
    }

    /// Cut away and written on within one poll interval, past the point read before.
    #[test]
    fn a_partial_line_cut_away_is_not_joined_to_the_next_record() {
        let dir = TempDir::new("follow-join");
        let path = dir.path().join("drop.jsonl");
        append(&path, b"one\nAAAA");
        let mut tracker = tracker(Stream::Drop, &path);
        assert_eq!(poll(&mut tracker), ["one"]);
        cut(&path, 4);
        append(&path, b"BBBBBBBB\nAAAA");
        assert_eq!(poll(&mut tracker), ["BBBBBBBB"], "not half of each");
        // The same just before a rotation; what was cut away is not the last line of the file.
        cut(&path, 13);
        append(&path, b"CCCCCCCC\nAAAA");
        std::fs::rename(&path, dir.path().join("drop.jsonl.1")).unwrap();
        assert_eq!(poll(&mut tracker), ["CCCCCCCC"]);
        cut(&dir.path().join("drop.jsonl.1"), 22);
        for _ in 0..=RETIRE_QUIET_POLLS {
            assert!(poll(&mut tracker).is_empty());
        }
    }

    #[test]
    fn long_lines_are_capped_and_the_rest_skipped() {
        let dir = TempDir::new("follow-cap");
        let path = dir.path().join("ops.jsonl");
        let mut tracker = tracker(Stream::Ops, &path);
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

    /// The files are small, or the reader of stdout paused.
    #[test]
    fn two_rotations_between_two_polls_lose_no_line() {
        let dir = TempDir::new("follow-twice");
        let path = dir.path().join("drop.jsonl");
        let first = dir.path().join("drop.jsonl.1");
        let second = dir.path().join("drop.jsonl.2");
        let rotate = || {
            if first.exists() {
                std::fs::rename(&first, &second).unwrap();
            }
            std::fs::rename(&path, &first).unwrap();
        };
        append(&first, b"before\n");
        append(&path, b"one\n");
        let mut tracker = tracker(Stream::Drop, &path);
        assert_eq!(poll(&mut tracker), ["one"]);
        append(&path, b"end of one\n");
        rotate();
        append(&path, b"two\n");
        rotate();
        append(&path, b"three\n");
        assert_eq!(poll(&mut tracker), ["end of one", "two", "three"]);
        assert!(poll(&mut tracker).is_empty(), "each line once");
        // One rotation, and a live file that is only removed: `<file>.1` is no missed file.
        rotate();
        append(&path, b"four\n");
        assert_eq!(poll(&mut tracker), ["four"]);
        for _ in 0..=RETIRE_QUIET_POLLS {
            assert!(poll(&mut tracker).is_empty());
        }
        std::fs::remove_file(&path).unwrap();
        append(&path, b"five\n");
        assert_eq!(poll(&mut tracker), ["five"]);
    }

    /// Only `<file>.1` is kept, so each rotation removes the file before it, and the file system
    /// may give the inode of a removed file to the next one (ext4 does at once).
    #[test]
    fn a_missed_rotation_is_seen_when_an_inode_is_used_again() {
        let dir = TempDir::new("follow-inode");
        let path = dir.path().join("ops.jsonl");
        let first = dir.path().join("ops.jsonl.1");
        append(&first, b"before\n");
        append(&path, b"one\n");
        let mut tracker = tracker(Stream::Ops, &path);
        assert_eq!(poll(&mut tracker), ["one"]);
        std::fs::rename(&path, &first).unwrap();
        // Whatever the file system does: the inode is in use as long as the file is open.
        let removed = format!("{} (deleted)", first.display());
        let held = std::fs::read_dir("/proc/self/fd").unwrap().any(|fd| {
            std::fs::read_link(fd.unwrap().path())
                .is_ok_and(|target| target.to_string_lossy() == removed)
        });
        append(&path, b"two\n");
        std::fs::rename(&path, &first).unwrap();
        append(&path, b"three\n");
        assert_eq!(poll(&mut tracker), ["two", "three"]);
        assert!(held, "the inode of the removed file was free");
    }

    #[test]
    fn emit_failure_stops_the_poll() {
        let dir = TempDir::new("follow-stop");
        let path = dir.path().join("drop.jsonl");
        append(&path, b"a\nb\n");
        let mut tracker = tracker(Stream::Drop, &path);
        let mut seen = 0;
        let result = tracker.poll(&mut |_, _: &[u8]| {
            seen += 1;
            Err(Stop::Closed)
        });
        assert!(matches!(result, Err(Stop::Closed)));
        assert_eq!(seen, 1);
    }
}
