//! Contract: open a log file for reading with `O_NOFOLLOW` semantics.
//! Inputs: a path. Outputs: `Opened::File` (handle, device, inode), `Opened::Missing`, or
//! `CliError::LogFileUnsafe` / `LogReadFailed`.
//! Invariants: the open passes `O_NOFOLLOW` (a symlink is refused) and `O_NONBLOCK` (a FIFO
//! cannot block the reader); the handle is a regular file by `fstat`, and its identity is the
//! one returned.
//! Must not: create, write or follow anything.

use std::fs::{File, Metadata};
use std::io::ErrorKind;
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
use std::path::Path;

use rustix::fs::{Mode, OFlags};
use rustix::io::Errno;

use crate::error::CliError;

/// Result of opening a log path.
#[derive(Debug)]
pub enum Opened {
    File { file: File, dev: u64, ino: u64 },
    Missing,
}

impl Opened {
    /// Device and inode of the open file.
    #[must_use]
    pub fn identity(&self) -> Option<(u64, u64)> {
        match self {
            Self::File { dev, ino, .. } => Some((*dev, *ino)),
            Self::Missing => None,
        }
    }
}

fn unsafe_file(path: &Path, reason: &str) -> CliError {
    CliError::LogFileUnsafe {
        path: path.to_path_buf(),
        reason: reason.to_owned(),
    }
}

fn read_failed(path: &Path, error: &std::io::Error) -> CliError {
    CliError::LogReadFailed {
        path: path.to_path_buf(),
        message: error.to_string(),
    }
}

/// Refuses anything but a regular file.
fn regular(path: &Path, meta: &Metadata) -> Result<(), CliError> {
    let kind = meta.file_type();
    if kind.is_file() {
        return Ok(());
    }
    let what = if kind.is_symlink() {
        "a symbolic link"
    } else if kind.is_fifo() {
        "a FIFO"
    } else {
        "not a regular file"
    };
    Err(unsafe_file(path, &format!("it is {what}")))
}

/// The identity (device, inode) of the regular file at `path`, `None` when absent.
pub fn identity(path: &Path) -> Result<Option<(u64, u64)>, CliError> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(read_failed(path, &error)),
    };
    regular(path, &meta)?;
    Ok(Some((meta.dev(), meta.ino())))
}

/// Open `path` for reading if it is a regular file (not a symlink).
pub fn open(path: &Path) -> Result<Opened, CliError> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let file = match rustix::fs::open(path, flags, Mode::empty()) {
        Ok(fd) => File::from(fd),
        Err(Errno::NOENT) => return Ok(Opened::Missing),
        Err(Errno::LOOP) => return Err(unsafe_file(path, "it is a symbolic link")),
        Err(errno) => return Err(read_failed(path, &errno.into())),
    };
    let meta = file.metadata().map_err(|error| read_failed(path, &error))?;
    regular(path, &meta)?;
    Ok(Opened::File {
        dev: meta.dev(),
        ino: meta.ino(),
        file,
    })
}

#[cfg(test)]
mod tests {
    use super::{Opened, open};
    use crate::error::Code;
    use crate::logs::testdir::TempDir;

    #[test]
    fn regular_files_open_and_missing_files_are_reported() {
        let dir = TempDir::new("open");
        let path = dir.path().join("drop.jsonl");
        assert!(matches!(open(&path), Ok(Opened::Missing)));
        std::fs::write(&path, b"x\n").unwrap();
        assert!(matches!(open(&path), Ok(Opened::File { .. })));
    }

    #[test]
    fn symlinks_and_directories_are_refused() {
        let dir = TempDir::new("open-unsafe");
        let target = dir.path().join("real.log");
        std::fs::write(&target, b"x\n").unwrap();
        let link = dir.path().join("link.log");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let error = open(&link).unwrap_err();
        assert_eq!(error.code(), Code::LogFileUnsafe);
        assert!(error.to_string().contains("symbolic link"));
        assert_eq!(open(dir.path()).unwrap_err().code(), Code::LogFileUnsafe);
    }

    #[test]
    fn a_fifo_is_refused_without_blocking() {
        let dir = TempDir::new("open-fifo");
        let fifo = dir.path().join("drop.jsonl");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &fifo,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        let error = open(&fifo).unwrap_err();
        assert_eq!(error.code(), Code::LogFileUnsafe);
        assert!(error.to_string().contains("FIFO"));
    }
}
