//! Contract: tell whether any process holds an `flock` on the writer lock file without taking
//! one, from the kernel's lock table (`/proc/locks`).
//! Inputs: the open lock file and its `(st_dev, st_ino)`; `/proc/self/fdinfo/<fd>`,
//! `/proc/self/mountinfo` and `/proc/locks` text.
//! Outputs: `held` = the table lists a granted (not waiting) `FLOCK` entry on the file's inode.
//! Invariants: the table names a file by its superblock device, which is not always `st_dev`
//! (btrfs subvolumes report their own device to `stat`), so both `st_dev` and the device of the
//! file's mount (`mountinfo`) are accepted next to the inode number; text that does not parse is
//! ignored line by line. The kernel serves the table one page per read and resumes by record
//! index, so a lock taken or released anywhere while a longer table is read can hide a line:
//! a listing is conclusive, an absence only once two consecutive reads are identical (at most
//! `TABLE_READS` reads, then the last answer stands).
//! Must not: lock, write or chmod anything (a probe that locks makes a concurrent fail-fast
//! writer of either implementation report busy).

use std::fs::File;
use std::os::fd::AsRawFd;
use std::path::Path;

use crate::error::StateError;

const PROC_LOCKS: &str = "/proc/locks";
/// Most reads of `/proc/locks` per probe.
const TABLE_READS: usize = 8;

/// True when `/proc/locks` lists a granted `flock` on `file`.
pub(crate) fn flock_held(file: &File, identity: (u64, u64)) -> Result<bool, StateError> {
    let mut devices = vec![(rustix::fs::major(identity.0), rustix::fs::minor(identity.0))];
    let fdinfo = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", file.as_raw_fd())).ok();
    let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").ok();
    if let (Some(fdinfo), Some(mountinfo)) = (fdinfo, mountinfo)
        && let Some(device) = mount_device(&fdinfo, &mountinfo)
        && !devices.contains(&device)
    {
        devices.push(device);
    }
    listed_in_settled_table(
        || {
            std::fs::read_to_string(PROC_LOCKS)
                .map_err(|error| StateError::io(Path::new(PROC_LOCKS), &error))
        },
        &devices,
        identity.1,
    )
}

/// `flock_listed` over successive reads of the table: true at the first read that lists the
/// lock, false once two consecutive reads are identical or after `TABLE_READS` reads.
fn listed_in_settled_table(
    mut read: impl FnMut() -> Result<String, StateError>,
    devices: &[(u32, u32)],
    ino: u64,
) -> Result<bool, StateError> {
    let mut previous: Option<String> = None;
    for _ in 0..TABLE_READS {
        let table = read()?;
        if flock_listed(&table, devices, ino) {
            return Ok(true);
        }
        if previous.as_deref() == Some(table.as_str()) {
            break;
        }
        previous = Some(table);
    }
    Ok(false)
}

/// `major:minor` of the mount named by the `mnt_id:` line of an fdinfo text.
fn mount_device(fdinfo: &str, mountinfo: &str) -> Option<(u32, u32)> {
    let mount_id = fdinfo
        .lines()
        .find_map(|line| line.strip_prefix("mnt_id:"))?
        .trim();
    mountinfo.lines().find_map(|line| {
        let mut fields = line.split_whitespace();
        if fields.next()? != mount_id {
            return None;
        }
        let (major, minor) = fields.nth(1)?.split_once(':')?;
        Some((major.parse().ok()?, minor.parse().ok()?))
    })
}

/// Whether the lock table lists a granted `FLOCK` on inode `ino` of one of `devices`.
/// Line shape: `1: FLOCK  ADVISORY  WRITE 1234 fd:01:131 0 EOF` (device in hex, inode in
/// decimal); a waiter's line has `->` after the id and is not a holder.
fn flock_listed(table: &str, devices: &[(u32, u32)], ino: u64) -> bool {
    table.lines().any(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let (Some(&"FLOCK"), Some(location)) = (fields.get(1), fields.get(5)) else {
            return false;
        };
        let mut parts = location.split(':');
        let (Some(major), Some(minor), Some(inode), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return false;
        };
        let device = u32::from_str_radix(major, 16)
            .ok()
            .zip(u32::from_str_radix(minor, 16).ok());
        inode.parse::<u64>().ok() == Some(ino) && device.is_some_and(|d| devices.contains(&d))
    })
}

#[cfg(test)]
mod tests {
    use super::{TABLE_READS, flock_listed, listed_in_settled_table, mount_device};

    /// Reads served from `tables` in order (the last one repeats), and how many were made.
    fn settled(tables: &[&str]) -> (bool, usize) {
        let mut reads = 0;
        let held = listed_in_settled_table(
            || {
                let table = tables[reads.min(tables.len() - 1)];
                reads += 1;
                Ok(table.to_owned())
            },
            &[(0xfd, 1)],
            131,
        )
        .unwrap();
        (held, reads)
    }

    #[test]
    fn a_line_hidden_by_a_changing_table_is_found_by_a_later_read() {
        let held = "2: FLOCK  ADVISORY  WRITE 11 fd:01:131 0 EOF\n";
        let other = "1: POSIX  ADVISORY  WRITE 10 fd:01:7 0 EOF\n";
        let shorter = "";
        assert_eq!(settled(&[other, shorter, held]), (true, 3));
        assert_eq!(settled(&[other, other]), (false, 2), "a settled table");
        assert_eq!(settled(&[other, shorter, shorter]), (false, 3));
        let changing: Vec<String> = (0..20).map(|n| format!("{n}: POSIX\n")).collect();
        let changing: Vec<&str> = changing.iter().map(String::as_str).collect();
        assert_eq!(settled(&changing), (false, TABLE_READS), "bounded");
    }

    #[test]
    fn only_granted_flocks_on_the_same_device_and_inode_count() {
        let table = "1: POSIX  ADVISORY  WRITE 10 fd:01:131 0 EOF\n\
                     2: FLOCK  ADVISORY  WRITE 11 00:2d:131 0 EOF\n\
                     2: -> FLOCK  ADVISORY  WRITE 12 fd:01:131 0 EOF\n\
                     3: OFDLCK ADVISORY  READ  -1 fd:01:131 0 EOF\n";
        assert!(
            !flock_listed(table, &[(0xfd, 1)], 131),
            "posix, ofd, waiter"
        );
        assert!(flock_listed(table, &[(0xfd, 1), (0, 0x2d)], 131));
        assert!(!flock_listed(table, &[(0, 0x2d)], 13), "inode differs");
        let read = "7: FLOCK  ADVISORY  READ 99 103:02:5 0 EOF\n";
        assert!(flock_listed(read, &[(0x103, 2)], 5));
        assert!(!flock_listed("", &[(0x103, 2)], 5));
        assert!(!flock_listed("garbage FLOCK\n", &[(0x103, 2)], 5));
    }

    #[test]
    fn mount_device_follows_the_fdinfo_mount_id() {
        let fdinfo = "pos:\t0\nflags:\t02100002\nmnt_id:\t48\nino:\t131\n";
        let mountinfo = "23 1 0:25 / / rw shared:1 - btrfs /dev/vda2 rw\n\
                         48 23 0:46 /var /var rw shared:5 - btrfs /dev/vda2 rw\n";
        assert_eq!(mount_device(fdinfo, mountinfo), Some((0, 46)));
        assert_eq!(mount_device("pos:\t0\n", mountinfo), None);
        assert_eq!(mount_device(fdinfo, "23 1 0:25 / / rw - x y rw\n"), None);
    }
}
