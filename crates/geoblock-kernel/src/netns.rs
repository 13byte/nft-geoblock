//! Contract: identity of the current network namespace and boot.
//! Inputs: `/proc/self/ns/net`, `/proc/1/ns/net`, `/proc/sys/kernel/random/boot_id`.
//! Outputs: whether this process shares init's network namespace, the namespace inode, the
//! boot id; `require_private` for kernel-changing test entry points.
//! Invariants: a namespace that cannot be compared is never reported as private.
//! Must not: change any namespace.

use std::os::unix::fs::MetadataExt;
use std::path::Path;

use crate::error::KernelError;

const SELF_NET: &str = "/proc/self/ns/net";
const INIT_NET: &str = "/proc/1/ns/net";
const BOOT_ID: &str = "/proc/sys/kernel/random/boot_id";

fn link(path: &str) -> Result<String, KernelError> {
    std::fs::read_link(Path::new(path))
        .map(|target| target.display().to_string())
        .map_err(|error| KernelError::io(format!("readlink {path}"), &error))
}

/// True when this process is in the same network namespace as PID 1.
///
/// # Errors
/// `Io` when either link cannot be read (for example without permission on `/proc/1`).
pub fn is_host_netns() -> Result<bool, KernelError> {
    Ok(link(SELF_NET)? == link(INIT_NET)?)
}

/// Inode number of this process's network namespace.
///
/// # Errors
/// `Io` when `/proc/self/ns/net` cannot be stat'ed.
pub fn netns_inode() -> Result<u64, KernelError> {
    std::fs::metadata(SELF_NET)
        .map(|meta| meta.ino())
        .map_err(|error| KernelError::io(format!("stat {SELF_NET}"), &error))
}

/// The kernel boot id (a lower-case UUID), trimmed.
///
/// # Errors
/// `Io` when unreadable, `OutputParse` when not a UUID.
pub fn boot_id() -> Result<String, KernelError> {
    let text = std::fs::read_to_string(BOOT_ID)
        .map_err(|error| KernelError::io(format!("read {BOOT_ID}"), &error))?;
    parse_boot_id(&text)
}

fn parse_boot_id(text: &str) -> Result<String, KernelError> {
    let value = text.trim();
    let groups: Vec<&str> = value.split('-').collect();
    let lengths: Vec<usize> = groups.iter().map(|group| group.len()).collect();
    let hex = value
        .chars()
        .all(|c| c == '-' || c.is_ascii_digit() || matches!(c, 'a'..='f'));
    if lengths != [8, 4, 4, 4, 12] || !hex {
        return Err(KernelError::parse(
            "boot id",
            format!("{value:?} is not a UUID"),
        ));
    }
    Ok(value.to_owned())
}

/// Succeeds only in a private network namespace; kernel-changing tests call it first.
///
/// # Errors
/// `HostNetnsRefused` in the host namespace (or when it cannot be proven private).
pub fn require_private() -> Result<(), KernelError> {
    match is_host_netns() {
        Ok(false) => Ok(()),
        Ok(true) | Err(_) => Err(KernelError::HostNetnsRefused),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boot_id_parses_uuid_only() {
        assert_eq!(
            parse_boot_id("0f0e5a30-8c2e-4d7c-9d4b-2f1a0c9e7b11\n").unwrap(),
            "0f0e5a30-8c2e-4d7c-9d4b-2f1a0c9e7b11"
        );
        assert!(parse_boot_id("").is_err());
        assert!(parse_boot_id("0F0E5A30-8C2E-4D7C-9D4B-2F1A0C9E7B11").is_err());
        assert!(parse_boot_id("0f0e5a30-8c2e-4d7c-9d4b").is_err());
    }
}
