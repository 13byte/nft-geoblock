//! Contract: tell which processes hold an `flock` on the writer lock file without taking
//! one, from the kernel's lock table (`/proc/locks`).
//! Inputs: the open lock file and its `(st_dev, st_ino)`; `/proc/self/fdinfo/<fd>`,
//! `/proc/self/mountinfo` and `/proc/locks` text.
//! Outputs: the pid of every granted (not waiting) `FLOCK` entry on the file's inode, as the
//! table names it (0 when it names none); none = nobody holds the lock.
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

/// The pids `/proc/locks` lists with a granted `flock` on `file`.
pub(crate) fn flock_holders(file: &File, identity: (u64, u64)) -> Result<Vec<u32>, StateError> {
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

/// `listed_holders` over successive reads of the table: those of the first read that lists the
/// lock, none once two consecutive reads are identical or after `TABLE_READS` reads.
fn listed_in_settled_table(
    mut read: impl FnMut() -> Result<String, StateError>,
    devices: &[(u32, u32)],
    ino: u64,
) -> Result<Vec<u32>, StateError> {
    let mut previous: Option<String> = None;
    for _ in 0..TABLE_READS {
        let table = read()?;
        let holders = listed_holders(&table, devices, ino);
        if !holders.is_empty() {
            return Ok(holders);
        }
        if previous.as_deref() == Some(table.as_str()) {
            break;
        }
        previous = Some(table);
    }
    Ok(Vec::new())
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

/// The pid of every granted `FLOCK` the lock table lists on inode `ino` of one of `devices`.
/// Line shape: `1: FLOCK  ADVISORY  WRITE 1234 fd:01:131 0 EOF` (device in hex, inode in
/// decimal); a waiter's line has `->` after the id and is not a holder.
fn listed_holders(table: &str, devices: &[(u32, u32)], ino: u64) -> Vec<u32> {
    let holder = |line: &str| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let (Some(&"FLOCK"), Some(pid), Some(location)) =
            (fields.get(1), fields.get(4), fields.get(5))
        else {
            return None;
        };
        let mut parts = location.split(':');
        let (Some(major), Some(minor), Some(inode), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return None;
        };
        let device = u32::from_str_radix(major, 16)
            .ok()
            .zip(u32::from_str_radix(minor, 16).ok());
        (inode.parse::<u64>().ok() == Some(ino) && device.is_some_and(|d| devices.contains(&d)))
            .then(|| pid.parse().unwrap_or(0))
    };
    table.lines().filter_map(holder).collect()
}

#[cfg(test)]
mod tests {
    use super::{TABLE_READS, listed_holders, listed_in_settled_table, mount_device};

    /// Reads served from `tables` in order (the last one repeats), and how many were made.
    fn settled(tables: &[&str]) -> (Vec<u32>, usize) {
        let mut reads = 0;
        let holders = listed_in_settled_table(
            || {
                let table = tables[reads.min(tables.len() - 1)];
                reads += 1;
                Ok(table.to_owned())
            },
            &[(0xfd, 1)],
            131,
        )
        .unwrap();
        (holders, reads)
    }

    #[test]
    fn a_line_hidden_by_a_changing_table_is_found_by_a_later_read() {
        let held = "2: FLOCK  ADVISORY  WRITE 11 fd:01:131 0 EOF\n";
        let other = "1: POSIX  ADVISORY  WRITE 10 fd:01:7 0 EOF\n";
        let shorter = "";
        assert_eq!(settled(&[other, shorter, held]), (vec![11], 3));
        assert_eq!(settled(&[other, other]), (vec![], 2), "a settled table");
        assert_eq!(settled(&[other, shorter, shorter]), (vec![], 3));
        let changing: Vec<String> = (0..20).map(|n| format!("{n}: POSIX\n")).collect();
        let changing: Vec<&str> = changing.iter().map(String::as_str).collect();
        assert_eq!(settled(&changing), (vec![], TABLE_READS), "bounded");
    }

    #[test]
    fn only_granted_flocks_on_the_same_device_and_inode_count() {
        let table = "1: POSIX  ADVISORY  WRITE 10 fd:01:131 0 EOF\n\
                     2: FLOCK  ADVISORY  WRITE 11 00:2d:131 0 EOF\n\
                     2: -> FLOCK  ADVISORY  WRITE 12 fd:01:131 0 EOF\n\
                     3: OFDLCK ADVISORY  READ  -1 fd:01:131 0 EOF\n";
        let none: [u32; 0] = [];
        assert_eq!(
            listed_holders(table, &[(0xfd, 1)], 131),
            none,
            "posix, ofd, waiter"
        );
        assert_eq!(listed_holders(table, &[(0xfd, 1), (0, 0x2d)], 131), [11]);
        assert_eq!(
            listed_holders(table, &[(0, 0x2d)], 13),
            none,
            "inode differs"
        );
        let shared = "7: FLOCK  ADVISORY  READ 99 103:02:5 0 EOF\n\
                      8: FLOCK  ADVISORY  READ ? 103:02:5 0 EOF\n";
        assert_eq!(listed_holders(shared, &[(0x103, 2)], 5), [99, 0]);
        assert_eq!(listed_holders("", &[(0x103, 2)], 5), none);
        assert_eq!(listed_holders("garbage FLOCK\n", &[(0x103, 2)], 5), none);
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
