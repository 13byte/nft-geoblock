//! Contract: resolved paths of every external program this crate runs.
//! Inputs: a map of environment-style overrides (`GEOBLOCK_NFT`, `GEOBLOCK_SSHD`, ...); the caller
//! (`geoblock-state::Settings`) reads the real environment, this crate never does; the metadata of
//! each override's file and the effective uid.
//! Outputs: `Programs`, one absolute path per tool, or `InvalidProgramPath` naming the first
//! override (in `PROGRAM_KEYS` order) that is refused, and why.
//! Invariants: an absent or empty override falls back to the production default path; an
//! override is honoured only when it is an absolute path to a regular file (symlinks followed)
//! owned by root or by the effective user and not writable by group or others, so a
//! privileged run never executes a file another user can replace (e.g. `sudo -E` with
//! `GEOBLOCK_NFT=/tmp/x`); every path in a `Programs` is absolute.
//! Must not: read the process environment or search `PATH`.

use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::error::KernelError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Programs {
    pub nft: PathBuf,
    pub sshd: PathBuf,
    pub systemctl: PathBuf,
}

/// Environment key and production default for every program, in field order.
pub const PROGRAM_KEYS: [(&str, &str); 3] = [
    ("GEOBLOCK_NFT", "/usr/sbin/nft"),
    ("GEOBLOCK_SSHD", "/usr/sbin/sshd"),
    ("GEOBLOCK_SYSTEMCTL", "/usr/bin/systemctl"),
];

/// The effective uid of this process.
#[must_use]
pub fn effective_uid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// Why an override's file may not be run, from its metadata (pure); `None` when it may.
pub(crate) fn refusal(is_file: bool, owner: u32, mode: u32, euid: u32) -> Option<String> {
    if !is_file {
        return Some("the program is not a regular file".to_owned());
    }
    if owner != 0 && owner != euid {
        return Some(format!(
            "the program is owned by uid {owner}, neither root nor the effective user"
        ));
    }
    if mode & 0o022 != 0 {
        return Some(format!(
            "the program is writable by group or others (mode {:o})",
            mode & 0o7777
        ));
    }
    None
}

/// Why `value` may not be honoured as a program override; `None` when it may.
fn override_refusal(value: &str, euid: u32) -> Option<String> {
    if !Path::new(value).is_absolute() {
        return Some("a program path must be absolute".to_owned());
    }
    match std::fs::metadata(value) {
        Ok(meta) => refusal(meta.is_file(), meta.uid(), meta.mode(), euid),
        Err(error) => Some(format!("the program cannot be inspected: {error}")),
    }
}

impl Programs {
    /// Builds the program table from overrides; keys not in `PROGRAM_KEYS` are ignored.
    ///
    /// # Errors
    /// `InvalidProgramPath` for a non-empty override that is not an absolute path to a regular
    /// file owned by root or the effective user and writable by its owner only.
    pub fn from_map(overrides: &BTreeMap<String, String>) -> Result<Self, KernelError> {
        let mut paths = PROGRAM_KEYS.map(|(_, default)| PathBuf::from(default));
        let euid = effective_uid();
        for ((key, _), path) in PROGRAM_KEYS.iter().zip(paths.iter_mut()) {
            if let Some(value) = overrides.get(*key)
                && !value.is_empty()
            {
                if let Some(reason) = override_refusal(value, euid) {
                    return Err(KernelError::InvalidProgramPath {
                        name: (*key).to_owned(),
                        value: value.clone(),
                        reason,
                    });
                }
                *path = PathBuf::from(value);
            }
        }
        Ok(Self::from_paths(paths))
    }

    fn from_paths(paths: [PathBuf; PROGRAM_KEYS.len()]) -> Self {
        let [nft, sshd, systemctl] = paths;
        Self {
            nft,
            sshd,
            systemctl,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::Code;

    /// A fresh directory under the system temp dir holding `name` with `mode`.
    fn program(test: &str, name: &str, mode: u32) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let dir =
            std::env::temp_dir().join(format!("geoblock-programs-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(name);
        std::fs::write(&path, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    #[test]
    fn overrides_replace_defaults_and_empty_or_unknown_keys_do_not() {
        let shim = program("fields", "sshd", 0o755);
        let mut map = BTreeMap::new();
        map.insert("GEOBLOCK_SSHD".to_owned(), shim.display().to_string());
        map.insert("GEOBLOCK_SYSTEMCTL".to_owned(), String::new());
        map.insert("UNRELATED".to_owned(), "/x".to_owned());
        let programs = Programs::from_map(&map).unwrap();
        assert_eq!(programs.sshd, shim);
        assert_eq!(programs.nft, PathBuf::from("/usr/sbin/nft"));
        assert_eq!(programs.systemctl, PathBuf::from("/usr/bin/systemctl"));
    }

    #[test]
    fn relative_overrides_are_refused() {
        let sshd = program("relative", "sshd", 0o755);
        for value in ["nft", "./nft", "bin/nft", "../sbin/nft"] {
            let map = BTreeMap::from([
                ("GEOBLOCK_SSHD".to_owned(), sshd.display().to_string()),
                ("GEOBLOCK_NFT".to_owned(), value.to_owned()),
            ]);
            assert_eq!(
                Programs::from_map(&map).unwrap_err(),
                KernelError::InvalidProgramPath {
                    name: "GEOBLOCK_NFT".into(),
                    value: value.into(),
                    reason: "a program path must be absolute".into(),
                }
            );
        }
    }

    #[test]
    fn overrides_another_user_could_replace_are_refused() {
        for (test, mode) in [("group", 0o775), ("others", 0o757)] {
            let path = program(test, "nft", mode);
            let map = BTreeMap::from([("GEOBLOCK_NFT".to_owned(), path.display().to_string())]);
            let error = Programs::from_map(&map).unwrap_err();
            assert_eq!(error.code(), Code::InvalidProgramPath);
            let text = error.to_string();
            assert!(
                text.contains("GEOBLOCK_NFT") && text.contains("writable"),
                "{text}"
            );
        }
        let missing = std::env::temp_dir().join("geoblock-programs-missing-nft-no-such-file");
        let map = BTreeMap::from([("GEOBLOCK_NFT".to_owned(), missing.display().to_string())]);
        let text = Programs::from_map(&map).unwrap_err().to_string();
        assert!(text.contains("cannot be inspected"), "{text}");
        let dir = std::env::temp_dir();
        let map = BTreeMap::from([("GEOBLOCK_NFT".to_owned(), dir.display().to_string())]);
        let text = Programs::from_map(&map).unwrap_err().to_string();
        assert!(text.contains("not a regular file"), "{text}");
    }

    #[test]
    fn only_root_or_the_effective_user_may_own_an_override() {
        assert_eq!(refusal(true, 0, 0o100_755, 1000), None);
        assert_eq!(refusal(true, 1000, 0o100_755, 1000), None);
        let other = refusal(true, 1000, 0o100_755, 0).unwrap();
        assert!(other.contains("uid 1000"), "{other}");
        assert!(refusal(true, 0, 0o100_775, 0).is_some());
        assert!(refusal(false, 0, 0o040_755, 0).is_some());
    }
}
