//! Contract: the single writer lock, interoperable with the oracle's `locking.py`.
//! Inputs: `Settings` (`lock_file`, `install_transaction`), a timeout.
//! Outputs: `WriterLock` (exclusive `flock` on `<lock_dir>/maintenance.lock`, released on drop)
//! and `lock_status` (a probe for `doctor` that never locks: `probe` reads the kernel's lock
//! table). Both name a holder only when that table lists the pid of the owner line.
//! Invariants: the lock file is opened through `trusted_open` (no symlink anywhere, validated owners and
//! modes); acquisition polls `try_lock` every 10 ms until the deadline like the oracle (a timeout
//! beyond the range of `Instant` waits forever, like `None`); after
//! acquisition the path is re-opened and must still name the locked inode; the owner line is then
//! truncated, written and fsynced; an install-transaction marker fences writers before and after
//! acquisition; a process never holds the same lock twice (nested acquisition is refused before
//! any wait, so it cannot deadlock).
//! Must not: unlink or chmod the lock file; block without a deadline unless asked to (`None`).

mod owner;
mod probe;
mod trusted_open;

use std::collections::BTreeSet;
use std::fs::{File, TryLockError};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

pub use owner::LockOwner;

use crate::error::StateError;
use crate::settings::Settings;
use trusted_open::{OpenError, Opened, open_lock};

/// Poll period of a waiting acquisition (oracle: `time.sleep(0.01)`).
const POLL: Duration = Duration::from_millis(10);

/// `(st_dev, st_ino)` of every writer lock this process holds.
static HELD: Mutex<BTreeSet<(u64, u64)>> = Mutex::new(BTreeSet::new());

fn held_set() -> std::sync::MutexGuard<'static, BTreeSet<(u64, u64)>> {
    HELD.lock().unwrap_or_else(PoisonError::into_inner)
}

fn open_error(path: &Path, error: OpenError) -> StateError {
    match error {
        OpenError::NotFound => StateError::unsafe_lock(path, "lock directory is not accessible"),
        OpenError::Unsafe(reason) => StateError::unsafe_lock(path, reason),
    }
}

/// Writers are fenced while an installer transaction marker exists (file or dangling symlink).
fn check_fence(settings: &Settings) -> Result<(), StateError> {
    let path = &settings.install_transaction;
    match std::fs::symlink_metadata(path) {
        Ok(_) => Err(StateError::InstallTransactionPending { path: path.clone() }),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(StateError::io(path, &error)),
    }
}

/// The recorded owner of the busy lock `file`, when the kernel names it as a holder: a holder
/// that wrote no line leaves that of an earlier one.
fn holder(mut file: &File, identity: (u64, u64), path: &Path) -> Option<LockOwner> {
    let holders = probe::flock_holders(file, identity).ok()?;
    let owner = read_owner(&mut file, identity, path).ok()?;
    owner.filter(|owner| holders.contains(&owner.pid))
}

/// The last owner recorded in the lock file, if its line is complete and names this file.
fn read_owner(
    file: &mut impl Read,
    identity: (u64, u64),
    path: &Path,
) -> Result<Option<LockOwner>, StateError> {
    let mut text = String::new();
    file.read_to_string(&mut text)
        .map_err(|e| StateError::io(path, &e))?;
    Ok(LockOwner::parse(&text, identity))
}

/// An `flock` held on the lock file; unlocks and deregisters on drop.
#[derive(Debug)]
struct Held {
    file: File,
    identity: (u64, u64),
}

impl Drop for Held {
    fn drop(&mut self) {
        // Closing the descriptor releases the flock anyway; unlock first like the oracle.
        let _ = self.file.unlock();
        held_set().remove(&self.identity);
    }
}

/// The process-wide writer lock. Dropping it releases the lock.
#[derive(Debug)]
pub struct WriterLock {
    /// Kept for its `Drop`, which releases the flock.
    _held: Held,
}

impl WriterLock {
    /// Acquire the writer lock. `Some(Duration::ZERO)` tries once, `None` waits forever.
    pub fn acquire(settings: &Settings, timeout: Option<Duration>) -> Result<Self, StateError> {
        check_fence(settings)?;
        let path = settings.lock_file.clone();
        let Opened { file, identity } = open_lock(&path, true).map_err(|e| open_error(&path, e))?;
        if held_set().contains(&identity) {
            return Err(StateError::LockNested { path });
        }
        // A timeout too large to be an `Instant` is a wait without deadline, as in the oracle.
        let deadline = timeout.and_then(|t| Instant::now().checked_add(t));
        loop {
            match file.try_lock() {
                Ok(()) => break,
                Err(TryLockError::WouldBlock) => {
                    if deadline.is_some_and(|d| Instant::now() >= d) {
                        let holder_pid = holder(&file, identity, &path).map(|owner| owner.pid);
                        return Err(StateError::LockBusy { path, holder_pid });
                    }
                    std::thread::sleep(POLL);
                }
                Err(TryLockError::Error(error)) => return Err(StateError::io(&path, &error)),
            }
        }
        // flock excludes other descriptors, so no other thread of this process holds it now.
        let registered = held_set().insert(identity);
        debug_assert!(registered, "{} registered twice", path.display());
        let mut held = Held { file, identity };
        assert_pinned(&path, identity)?;
        let owner = LockOwner::current(identity, &path)?;
        write_owner(&mut held.file, &owner.line(&path)?).map_err(|e| StateError::io(&path, &e))?;
        let lock = Self { _held: held };
        check_fence(settings)?;
        Ok(lock)
    }
}

fn assert_pinned(path: &Path, identity: (u64, u64)) -> Result<(), StateError> {
    match open_lock(path, false) {
        Ok(opened) if opened.identity == identity => Ok(()),
        Ok(_) => Err(StateError::unsafe_lock(path, "lock path was replaced")),
        Err(_) => Err(StateError::unsafe_lock(path, "lock path is unavailable")),
    }
}

fn write_owner(file: &mut File, line: &str) -> std::io::Result<()> {
    file.seek(SeekFrom::Start(0))?;
    file.set_len(0)?;
    file.write_all(line.as_bytes())?;
    file.sync_all()
}

/// Result of a `lock_status` probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockStatus {
    /// Some process (possibly this one) holds the lock right now.
    pub held: bool,
    /// The last owner line written: the current holder when `held` (`None` when the holder is
    /// another process than the line names), otherwise the previous one.
    pub owner: Option<LockOwner>,
}

/// Probe the writer lock without locking it: the last owner line, and whether the kernel's lock
/// table lists an `flock` on the lock file. A missing lock file or directory is "not held".
pub fn lock_status(settings: &Settings) -> Result<LockStatus, StateError> {
    let path = &settings.lock_file;
    let Opened { mut file, identity } = match open_lock(path, false) {
        Ok(opened) => opened,
        Err(OpenError::NotFound) => {
            return Ok(LockStatus {
                held: false,
                owner: None,
            });
        }
        Err(error) => return Err(open_error(path, error)),
    };
    let holders = probe::flock_holders(&file, identity)?;
    let held = !holders.is_empty();
    let owner = read_owner(&mut file, identity, path)?;
    Ok(LockStatus {
        held,
        owner: owner.filter(|owner| !held || holders.contains(&owner.pid)),
    })
}

#[cfg(test)]
mod tests;
