//! Contract: history of a log stream: its newest kept lines, read backwards in blocks.
//! Inputs: an open file and its length, how many kept lines are wanted, a `keep` function that
//! formats a line or rejects it (filters, malformed lines); a `Source` for the stream-level
//! history.
//! Outputs: kept lines oldest first, and the offset just after the last complete line (where
//! following continues, so a partial last line is emitted once it is completed).
//! Invariants: only complete (newline-terminated) lines are returned; a line longer than
//! `LINE_CAP` is cut to its first `LINE_CAP` bytes; memory is bounded by the wanted lines plus
//! one block and one capped line; `want == 0` reads only back to the last newline; a file
//! that became shorter since its length was taken is read from its new end; a stream's
//! history continues into `<file>.1` when the live file has too few kept lines; both files are
//! opened before a line is read, and again when a rotation came between, so a rotation while the
//! history is read neither repeats nor skips a line.
//! Must not: read forward through a whole file, or write anything.

use std::fs::File;
use std::io::ErrorKind;
use std::os::unix::fs::FileExt as _;
use std::path::Path;

use crate::error::CliError;
use crate::logs::open::{Opened, identity, open};
use crate::logs::{LINE_CAP, Source};

const BLOCK: usize = 64 * 1024;
/// How often the two files are opened until no rotation came between.
const OPEN_ATTEMPTS: u32 = 10;

/// `head ++ tail`, cut to `LINE_CAP` bytes.
fn join(head: &[u8], tail: &[u8]) -> Vec<u8> {
    let first = head.get(..LINE_CAP).unwrap_or(head);
    let room = LINE_CAP.saturating_sub(first.len());
    let second = tail.get(..room).unwrap_or(tail);
    let mut joined = Vec::with_capacity(first.len().saturating_add(second.len()));
    joined.extend_from_slice(first);
    joined.extend_from_slice(second);
    joined
}

/// The newest `want` lines of `file[..len]` that `keep` accepts, oldest first, and the offset
/// after the last complete line (0 when there is none).
pub fn tail(
    file: &File,
    len: u64,
    want: usize,
    mut keep: impl FnMut(&[u8]) -> Option<String>,
) -> std::io::Result<(Vec<String>, u64)> {
    let mut kept = Vec::new();
    // Bytes between the current block and the next newline already seen (a line's start).
    let mut carry: Vec<u8> = Vec::new();
    let mut end: Option<u64> = None;
    let mut pos = len;
    let mut block = vec![0_u8; BLOCK];
    'blocks: while pos > 0 && (end.is_none() || kept.len() < want) {
        let start = pos.saturating_sub(u64::try_from(BLOCK).unwrap_or(u64::MAX));
        let size = usize::try_from(pos.saturating_sub(start)).unwrap_or(BLOCK);
        let buf = block.get_mut(..size).unwrap_or_default();
        match file.read_exact_at(buf, start) {
            // Shorter than a moment ago: its writer took a partial record back (a full disk).
            // Nothing was kept yet, so begin at the new end.
            Err(error) if error.kind() == ErrorKind::UnexpectedEof && end.is_none() => {
                pos = pos.min(file.metadata()?.len());
                continue;
            }
            read => read?,
        }
        let mut slice_end = size;
        while let Some(index) = buf
            .get(..slice_end)
            .and_then(|bytes| bytes.iter().rposition(|byte| *byte == b'\n'))
        {
            let piece = buf
                .get(index.saturating_add(1)..slice_end)
                .unwrap_or_default();
            if end.is_none() {
                // Bytes after the last newline are a partial line: left for following.
                end = Some(
                    start
                        .saturating_add(u64::try_from(index).unwrap_or(0))
                        .saturating_add(1),
                );
            } else if let Some(text) = keep(&join(piece, &carry)) {
                kept.push(text);
            }
            carry.clear();
            slice_end = index;
            if kept.len() >= want {
                break 'blocks;
            }
        }
        if end.is_some() {
            carry = join(buf.get(..slice_end).unwrap_or_default(), &carry);
        }
        pos = start;
    }
    if pos == 0
        && end.is_some()
        && kept.len() < want
        && let Some(text) = keep(&carry)
    {
        kept.push(text);
    }
    kept.reverse();
    Ok((kept, end.unwrap_or(0)))
}

/// Where following a live file continues after its history.
#[derive(Debug)]
pub struct Resume {
    pub file: File,
    pub dev: u64,
    pub ino: u64,
    pub offset: u64,
}

fn read_failed(path: &Path, error: &std::io::Error) -> CliError {
    CliError::LogReadFailed {
        path: path.to_path_buf(),
        message: error.to_string(),
    }
}

fn file_tail(
    path: &Path,
    opened: Opened,
    want: usize,
    keep: impl FnMut(&[u8]) -> Option<String>,
) -> Result<Option<(Vec<String>, Resume)>, CliError> {
    let Opened::File { file, dev, ino } = opened else {
        return Ok(None);
    };
    let len = file.metadata().map_err(|e| read_failed(path, &e))?.len();
    let (lines, offset) = tail(&file, len, want, keep).map_err(|e| read_failed(path, &e))?;
    Ok(Some((
        lines,
        Resume {
            file,
            dev,
            ino,
            offset,
        },
    )))
}

/// The live file and `<file>.1` as they belong together: opened again while the live path
/// changes its file in between (after `OPEN_ATTEMPTS` the last pair is taken). An error of
/// `<file>.1` is left for the caller, who may not need the file.
fn open_pair(source: &Source) -> Result<(Opened, Result<Opened, CliError>), CliError> {
    let mut attempt = 1;
    loop {
        let live = open(&source.path)?;
        let previous = open(&source.previous);
        if attempt >= OPEN_ATTEMPTS || identity(&source.path)? == live.identity() {
            return Ok((live, previous));
        }
        attempt += 1;
    }
}

/// The newest `want` lines of a stream that `keep` accepts (live file, then `<file>.1`) and
/// where to resume following the live file (`None` when it does not exist).
pub fn history(
    source: &Source,
    want: usize,
    mut keep: impl FnMut(&[u8]) -> Option<String>,
) -> Result<(Vec<String>, Option<Resume>), CliError> {
    let (live, previous) = open_pair(source)?;
    let (mut lines, resume) = match file_tail(&source.path, live, want, &mut keep)? {
        Some((lines, resume)) => (lines, Some(resume)),
        None => (Vec::new(), None),
    };
    if lines.len() < want
        && let Some((mut older, _)) = file_tail(
            &source.previous,
            previous?,
            want.saturating_sub(lines.len()),
            keep,
        )?
    {
        older.append(&mut lines);
        lines = older;
    }
    Ok((lines, resume))
}

#[cfg(test)]
mod tests {
    use std::fs::File;

    use super::{history, tail};
    use crate::logs::testdir::TempDir;
    use crate::logs::{LINE_CAP, Source, Stream};

    fn run(content: &[u8], want: usize) -> (Vec<String>, u64) {
        let dir = TempDir::new("tail");
        let path = dir.path().join("f.log");
        std::fs::write(&path, content).unwrap();
        let file = File::open(&path).unwrap();
        let len = file.metadata().unwrap().len();
        tail(&file, len, want, |bytes| {
            Some(String::from_utf8_lossy(bytes).into_owned()).filter(|s| !s.is_empty())
        })
        .unwrap()
    }

    #[test]
    fn newest_complete_lines_oldest_first() {
        assert_eq!(run(b"a\nb\nc\n", 2), (vec!["b".into(), "c".into()], 6));
        assert_eq!(
            run(b"a\nb\nc\n", 9),
            (vec!["a".into(), "b".into(), "c".into()], 6)
        );
        // A partial last line is not history; following resumes before it.
        assert_eq!(run(b"a\nb\npart", 5), (vec!["a".into(), "b".into()], 4));
        assert_eq!(run(b"no newline", 5), (vec![], 0));
        assert_eq!(run(b"", 5), (vec![], 0));
        assert_eq!(run(b"a\nb\n", 0), (vec![], 4));
    }

    #[test]
    fn lines_spanning_blocks_are_joined_and_capped() {
        let long = "x".repeat(150_000);
        let content = format!("first\n{long}\nlast\n");
        let (lines, end) = run(content.as_bytes(), 3);
        assert_eq!(end, u64::try_from(content.len()).unwrap());
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0], "first");
        assert_eq!(lines[1].len(), LINE_CAP);
        assert_eq!(lines[2], "last");
        // A line just across one block boundary keeps every byte.
        let mid = format!("{}\n{}\n", "a".repeat(65_530), "b".repeat(20));
        let (lines, _) = run(mid.as_bytes(), 2);
        assert_eq!(lines, vec!["a".repeat(65_530), "b".repeat(20)]);
    }

    /// The writer took a partial record back between the look at the length and the read.
    #[test]
    fn a_file_that_became_shorter_is_read_to_its_new_end() {
        let dir = TempDir::new("tail-cut");
        let path = dir.path().join("f.log");
        std::fs::write(&path, "one\ntwo\n").unwrap();
        let file = File::open(&path).unwrap();
        let (lines, end) = tail(&file, 8 + 100, 5, |bytes| {
            Some(String::from_utf8_lossy(bytes).into_owned()).filter(|s| !s.is_empty())
        })
        .unwrap();
        assert_eq!((lines, end), (vec!["one".into(), "two".into()], 8));
    }

    /// The log daemon rotates after the live file was read, before `<file>.1` is.
    #[test]
    fn a_rotation_while_the_history_is_read_repeats_and_skips_no_line() {
        let dir = TempDir::new("tail-rotate");
        let path = dir.path().join("drop.jsonl");
        let previous = dir.path().join("drop.jsonl.1");
        std::fs::write(&previous, "older-1\nolder-2\n").unwrap();
        std::fs::write(&path, "live-1\nlive-2\n").unwrap();
        let source = Source {
            stream: Stream::Drop,
            previous: previous.clone(),
            path: path.clone(),
        };
        let mut rotated = false;
        let (lines, resume) = history(&source, 10, |bytes| {
            if !rotated {
                rotated = true;
                std::fs::rename(&previous, dir.path().join("drop.jsonl.2")).unwrap();
                std::fs::rename(&path, &previous).unwrap();
                std::fs::write(&path, "new\n").unwrap();
            }
            Some(String::from_utf8_lossy(bytes).into_owned()).filter(|s| !s.is_empty())
        })
        .unwrap();
        assert_eq!(lines, ["older-1", "older-2", "live-1", "live-2"]);
        // Following continues at the end of the file that was read, now `<file>.1`.
        assert_eq!(resume.unwrap().offset, 14);
    }

    #[test]
    fn rejected_lines_do_not_count() {
        let dir = TempDir::new("tail-filter");
        let path = dir.path().join("f.log");
        let content: String = (0..5000).map(|n| format!("line {n}\n")).collect();
        std::fs::write(&path, content).unwrap();
        let file = File::open(&path).unwrap();
        let len = file.metadata().unwrap().len();
        let (lines, _) = tail(&file, len, 3, |bytes| {
            let text = String::from_utf8_lossy(bytes).into_owned();
            text.ends_with('7').then_some(text)
        })
        .unwrap();
        assert_eq!(lines, ["line 4977", "line 4987", "line 4997"]);
    }
}
