//! Contract: small durable file-system primitives shared by bundle staging, the publication
//! journal and the active pointer, each matching one helper of the oracle `main.py`.
//! Inputs: paths chosen by callers. Outputs: files written with mode 0600 and fsynced, missing
//! directories created 0700 (existing ones keep their mode), fsynced directories, atomically replaced symlinks, Python-compatible `os.path.relpath` text.
//! Invariants: every write that publication relies on is followed by fsync of the file and its
//! parent directory; symlink replacement is a rename over the old link (never unlink + create).
//! Must not: follow symlinks when deleting, or write outside the directory it is given.

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Component, Path, PathBuf};

use rustix::fs::{CWD, RenameFlags, renameat_with};

use crate::error::DatasetError;

/// `os.fsync` of a directory (oracle `_fsync_directory`).
pub(crate) fn fsync_dir(path: &Path) -> Result<(), DatasetError> {
    File::open(path)
        .and_then(|dir| dir.sync_all())
        .map_err(|error| DatasetError::io("cannot fsync directory", path, error))
}

/// Oracle `_write_json`: create or truncate, write bytes, `fchmod 0600`, flush, fsync.
pub(crate) fn write_synced(path: &Path, bytes: &[u8]) -> Result<(), DatasetError> {
    let wrap = |error| DatasetError::io("cannot write", path, error);
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(wrap)?;
    file.write_all(bytes).map_err(wrap)?;
    file.set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(wrap)?;
    file.sync_all().map_err(wrap)
}

/// `rename(2)` with a contextual error.
pub(crate) fn rename(from: &Path, to: &Path) -> Result<(), DatasetError> {
    fs::rename(from, to).map_err(|error| DatasetError::io("cannot rename to", to, error))
}

/// Swap two directories of one file system in one step (`renameat2`, `RENAME_EXCHANGE`): there
/// is no moment at which either name is missing.
pub(crate) fn exchange(one: &Path, other: &Path) -> Result<(), DatasetError> {
    renameat_with(CWD, one, CWD, other, RenameFlags::EXCHANGE)
        .map_err(|error| DatasetError::io("cannot exchange with", other, error.into()))
}

/// Write `bytes` durably to `path` through its sibling `temporary` and a rename. A failure
/// removes the temporary file: it may hold the last free blocks of a full disk.
pub(crate) fn replace_file(
    path: &Path,
    temporary: &Path,
    bytes: &[u8],
) -> Result<(), DatasetError> {
    if let Err(error) = write_synced(temporary, bytes).and_then(|()| rename(temporary, path)) {
        // The write is what failed; its error is the one to report.
        let _ = fs::remove_file(temporary);
        return Err(error);
    }
    fsync_dir(parent_of(path))
}

/// `unlink` that ignores an absent file (Python `unlink(missing_ok=True)`).
pub(crate) fn remove_file_if_present(path: &Path) -> Result<(), DatasetError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(DatasetError::io("cannot remove", path, error)),
    }
}

/// `shutil.rmtree` (does not follow symlinks inside the tree).
pub(crate) fn remove_tree(path: &Path) -> Result<(), DatasetError> {
    fs::remove_dir_all(path).map_err(|error| DatasetError::io("cannot remove", path, error))
}

/// True when `path` itself is a symlink (`Path.is_symlink`).
pub(crate) fn is_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink())
}

/// True when `path` exists without following a final symlink (`exists() or is_symlink()`).
pub(crate) fn lexists(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

/// `os.readlink` as UTF-8 text; `None` when the path is not a readable symlink.
pub(crate) fn read_link_text(path: &Path) -> Option<String> {
    fs::read_link(path)
        .ok()
        .and_then(|target| target.into_os_string().into_string().ok())
}

/// Atomically point `link` at `target` (text taken verbatim) through `temporary`:
/// `symlink(target, temporary)`, `rename(temporary, link)`, fsync of the parent directory.
pub(crate) fn replace_symlink(
    link: &Path,
    temporary: &Path,
    target: &str,
) -> Result<(), DatasetError> {
    remove_file_if_present(temporary)?;
    symlink(target, temporary)
        .map_err(|error| DatasetError::io("cannot create symlink", temporary, error))?;
    rename(temporary, link)?;
    fsync_dir(parent_of(link))
}

/// Parent directory, `.` for a bare file name.
pub(crate) fn parent_of(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

/// A sibling path `.<name><suffix>` next to `path` (oracle temporary names).
pub(crate) fn hidden_sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut name = OsString::from(".");
    name.push(path.file_name().unwrap_or_default());
    name.push(suffix);
    parent_of(path).join(name)
}

/// Python `posixpath.abspath`: join with the working directory and normalise lexically.
pub(crate) fn abspath(path: &Path) -> Result<PathBuf, DatasetError> {
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|error| DatasetError::io("cannot read working directory", path, error))?
            .join(path)
    };
    let mut parts: Vec<&std::ffi::OsStr> = Vec::new();
    for component in joined.components() {
        match component {
            Component::Normal(part) => parts.push(part),
            Component::ParentDir => {
                parts.pop();
            }
            Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
        }
    }
    let mut normal = PathBuf::from("/");
    normal.extend(parts);
    Ok(normal)
}

/// Python `os.path.relpath(path, start)` (lexical, symlinks are not resolved).
pub(crate) fn relpath(path: &Path, start: &Path) -> Result<String, DatasetError> {
    let path = abspath(path)?;
    let start = abspath(start)?;
    let path_parts: Vec<_> = path.components().skip(1).collect();
    let start_parts: Vec<_> = start.components().skip(1).collect();
    let common = path_parts
        .iter()
        .zip(&start_parts)
        .take_while(|(a, b)| a == b)
        .count();
    let mut relative = PathBuf::new();
    for _ in common..start_parts.len() {
        relative.push("..");
    }
    for part in &path_parts[common..] {
        relative.push(part);
    }
    if relative.as_os_str().is_empty() {
        return Ok(".".to_owned());
    }
    relative
        .into_os_string()
        .into_string()
        .map_err(|_| DatasetError::invalid("bundle path is not valid UTF-8"))
}

/// Characters of Python `tempfile` names.
const TEMP_CHARS: &[u8; 37] = b"abcdefghijklmnopqrstuvwxyz0123456789_";

/// Eight random `tempfile` characters from `/dev/urandom`.
pub(crate) fn random_token() -> Result<String, DatasetError> {
    let source = Path::new("/dev/urandom");
    let mut bytes = [0_u8; 8];
    File::open(source)
        .and_then(|mut file| file.read_exact(&mut bytes))
        .map_err(|error| DatasetError::io("cannot read", source, error))?;
    Ok(bytes
        .iter()
        .map(|byte| char::from(TEMP_CHARS[usize::from(*byte) % TEMP_CHARS.len()]))
        .collect())
}

/// Python `tempfile.mkdtemp(prefix=prefix, dir=dir)`: a fresh 0700 directory.
pub(crate) fn make_temp_dir(dir: &Path, prefix: &str) -> Result<PathBuf, DatasetError> {
    loop {
        let candidate = dir.join(format!("{prefix}{}", random_token()?));
        match fs::DirBuilder::new().mode(0o700).create(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(DatasetError::io("cannot create", &candidate, error)),
        }
    }
}

/// Python `tempfile.mkstemp(prefix, suffix, dir)`: a fresh empty 0600 file.
pub(crate) fn make_temp_file(
    dir: &Path,
    prefix: &str,
    suffix: &str,
) -> Result<PathBuf, DatasetError> {
    loop {
        let candidate = dir.join(format!("{prefix}{}{suffix}", random_token()?));
        match create_exclusive(&candidate) {
            Ok(_) => return Ok(candidate),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(DatasetError::io("cannot create", &candidate, error)),
        }
    }
}

/// `os.open(path, O_CREAT | O_EXCL | O_WRONLY, 0o600)`.
pub(crate) fn create_exclusive(path: &Path) -> std::io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

/// `mkdir -p -m 0700` with a contextual error.
pub(crate) fn create_dir_all(path: &Path) -> Result<(), DatasetError> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .map_err(|error| DatasetError::io("cannot create", path, error))
}

#[cfg(test)]
mod tests {
    use super::{abspath, create_dir_all, relpath};
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    #[test]
    fn created_directories_are_private_whatever_the_umask_and_existing_ones_keep_their_mode() {
        let mode =
            |path: &Path| std::fs::metadata(path).expect("meta").permissions().mode() & 0o777;
        let root =
            std::env::temp_dir().join(format!("geoblock-fsutil-mode-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir(&root).expect("root");
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o750)).expect("chmod");
        let previous = rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o022));
        let created = create_dir_all(&root.join("a/b"));
        rustix::process::umask(previous);
        created.expect("create");
        assert_eq!(mode(&root), 0o750);
        assert_eq!(mode(&root.join("a")), 0o700);
        assert_eq!(mode(&root.join("a/b")), 0o700);
        std::fs::remove_dir_all(&root).expect("remove");
    }

    #[test]
    fn relpath_matches_python_posixpath() {
        let cases = [
            ("/var/lib/g/datasets/abc", "/var/lib/g", "datasets/abc"),
            ("/var/lib/g/datasets/abc", "/var/lib/g/", "datasets/abc"),
            ("/var/lib/x/abc", "/var/lib/g", "../x/abc"),
            ("/var/lib/g", "/var/lib/g", "."),
            ("/a/./b/../c", "/a", "c"),
            ("/a", "/a/b/c", "../.."),
            ("/", "/a", ".."),
        ];
        for (path, start, expected) in cases {
            assert_eq!(
                relpath(Path::new(path), Path::new(start)).ok().as_deref(),
                Some(expected),
                "{path} from {start}"
            );
        }
        assert_eq!(abspath(Path::new("/../a/..//b")).ok(), Some("/b".into()));
    }
}
