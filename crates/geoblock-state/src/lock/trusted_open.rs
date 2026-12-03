//! Contract: no-follow, ancestor-validated opening of the writer lock file (port of the oracle's
//! `_open_trusted_directory` / `_open_stable_lock`).
//! Inputs: an absolute lock file path and whether missing parts may be created.
//! Outputs: the open lock file (`O_RDWR|O_CLOEXEC|O_NOFOLLOW`) and its `(st_dev, st_ino)`.
//! Invariants: every directory from `/` down is opened relative to its validated parent with
//! `O_NOFOLLOW`, so no symlink is ever traversed; each must be a directory owned by root or the
//! effective uid, without group/other write unless it is a root-owned sticky directory; missing
//! directories are created `0700`; the lock file must be a regular file owned by the effective
//! uid, without group/other write, with exactly one link; it is created `0600`.
//! Must not: follow symlinks, chmod or chown anything, lock the file.

use std::ffi::OsStr;
use std::fs::File;
use std::os::fd::OwnedFd;
use std::path::{Component, Path};

use rustix::fs::{FileType, Mode, OFlags, Stat};
use rustix::io::Errno;

/// Why a trusted open failed.
#[derive(Debug)]
pub(crate) enum OpenError {
    /// A component does not exist and `create` was false.
    NotFound,
    /// Validation or access failed; the text is the oracle's diagnostic.
    Unsafe(String),
}

/// An opened, validated lock file.
pub(crate) struct Opened {
    pub file: File,
    pub identity: (u64, u64),
}

const DIR_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOFOLLOW);

fn validate_directory(stat: &Stat) -> Result<(), OpenError> {
    let euid = rustix::process::geteuid().as_raw();
    let mode = stat.st_mode;
    let safe_sticky_root = stat.st_uid == 0 && mode & 0o1000 != 0;
    if FileType::from_raw_mode(mode) != FileType::Directory
        || (stat.st_uid != 0 && stat.st_uid != euid)
        || (mode & 0o022 != 0 && !safe_sticky_root)
    {
        return Err(OpenError::Unsafe(
            "lock ancestor has unsafe owner, mode, or type".to_owned(),
        ));
    }
    Ok(())
}

fn not_accessible(error: Errno) -> OpenError {
    OpenError::Unsafe(format!("lock directory is not accessible: {error}"))
}

fn open_child(parent: &OwnedFd, name: &OsStr, create: bool) -> Result<OwnedFd, OpenError> {
    match rustix::fs::openat(parent, name, DIR_FLAGS, Mode::empty()) {
        Ok(child) => Ok(child),
        Err(Errno::NOENT) if !create => Err(OpenError::NotFound),
        Err(Errno::NOENT) => {
            match rustix::fs::mkdirat(parent, name, Mode::from_raw_mode(0o700)) {
                // A concurrent creator won the race: open what it made (validated below).
                Ok(()) | Err(Errno::EXIST) => {}
                Err(error) => return Err(not_accessible(error)),
            }
            rustix::fs::openat(parent, name, DIR_FLAGS, Mode::empty()).map_err(not_accessible)
        }
        Err(error) => Err(not_accessible(error)),
    }
}

/// Open `directory` component by component from `/`, validating each level.
pub(crate) fn open_trusted_directory(directory: &Path, create: bool) -> Result<OwnedFd, OpenError> {
    if !directory.is_absolute() {
        return Err(OpenError::Unsafe(
            "lock directory must be absolute".to_owned(),
        ));
    }
    let mut current = rustix::fs::open("/", DIR_FLAGS, Mode::empty()).map_err(not_accessible)?;
    validate_directory(&rustix::fs::fstat(&current).map_err(not_accessible)?)?;
    for component in directory.components() {
        let name: &OsStr = match component {
            Component::Normal(name) => name,
            Component::ParentDir => OsStr::new(".."),
            Component::RootDir | Component::CurDir | Component::Prefix(_) => continue,
        };
        current = open_child(&current, name, create)?;
        validate_directory(&rustix::fs::fstat(&current).map_err(not_accessible)?)?;
    }
    Ok(current)
}

/// Open the lock file at `path` through a trusted parent.
pub(crate) fn open_lock(path: &Path, create: bool) -> Result<Opened, OpenError> {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(OpenError::Unsafe(
            "lock path has no parent or file name".to_owned(),
        ));
    };
    let directory = open_trusted_directory(parent, create)?;
    let mut flags = OFlags::RDWR | OFlags::CLOEXEC | OFlags::NOFOLLOW;
    if create {
        flags |= OFlags::CREATE;
    }
    let fd = match rustix::fs::openat(&directory, name, flags, Mode::from_raw_mode(0o600)) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Err(OpenError::NotFound),
        Err(error) => {
            return Err(OpenError::Unsafe(format!(
                "lock file is not accessible: {error}"
            )));
        }
    };
    let stat = rustix::fs::fstat(&fd)
        .map_err(|error| OpenError::Unsafe(format!("lock file is not accessible: {error}")))?;
    let euid = rustix::process::geteuid().as_raw();
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
        || stat.st_uid != euid
        || stat.st_mode & 0o022 != 0
        || stat.st_nlink != 1
    {
        return Err(OpenError::Unsafe(
            "lock has unsafe owner, mode, type, or links".to_owned(),
        ));
    }
    Ok(Opened {
        file: File::from(fd),
        identity: (stat.st_dev, stat.st_ino),
    })
}

#[cfg(test)]
mod tests {
    use super::{OpenError, open_lock};
    use crate::testutil::TempDir;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

    #[test]
    fn creates_missing_directories_0700_and_file_0600() {
        let dir = TempDir::new("trusted-open-create");
        let root = dir.path();
        let path = root.join("a/b/maintenance.lock");
        assert!(matches!(open_lock(&path, false), Err(OpenError::NotFound)));
        let opened = open_lock(&path, true).unwrap();
        let meta = std::fs::metadata(&path).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o600);
        assert_eq!((meta.dev(), meta.ino()), opened.identity);
        assert_eq!(
            std::fs::metadata(root.join("a")).unwrap().mode() & 0o777,
            0o700
        );
    }

    #[test]
    fn refuses_symlinks_writable_ancestors_hard_links_and_group_writable_files() {
        let dir = TempDir::new("trusted-open-unsafe");
        let root = dir.path();
        let real = root.join("real");
        std::fs::create_dir(&real).unwrap();
        symlink(&real, root.join("link")).unwrap();
        assert!(matches!(
            open_lock(&root.join("link/x.lock"), true),
            Err(OpenError::Unsafe(_))
        ));

        std::fs::write(real.join("target"), b"").unwrap();
        symlink(real.join("target"), real.join("sym.lock")).unwrap();
        assert!(matches!(
            open_lock(&real.join("sym.lock"), true),
            Err(OpenError::Unsafe(_))
        ));

        std::fs::write(real.join("hard.lock"), b"").unwrap();
        std::fs::hard_link(real.join("hard.lock"), real.join("hard2")).unwrap();
        assert!(matches!(
            open_lock(&real.join("hard.lock"), true),
            Err(OpenError::Unsafe(_))
        ));

        std::fs::write(real.join("gw.lock"), b"").unwrap();
        std::fs::set_permissions(real.join("gw.lock"), std::fs::Permissions::from_mode(0o620))
            .unwrap();
        assert!(matches!(
            open_lock(&real.join("gw.lock"), true),
            Err(OpenError::Unsafe(_))
        ));

        let open_dir = root.join("open");
        std::fs::create_dir(&open_dir).unwrap();
        std::fs::set_permissions(&open_dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(matches!(
            open_lock(&open_dir.join("x.lock"), true),
            Err(OpenError::Unsafe(_))
        ));

        assert!(matches!(
            open_lock(std::path::Path::new("relative/x.lock"), true),
            Err(OpenError::Unsafe(_))
        ));
    }
}
