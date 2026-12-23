//! Contract: tests of the writer lock: exclusion, the owner line, the install-transaction fence
//! and the refusal of unsafe lock files.

use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

use super::{LockOwner, WriterLock, lock_status};
use crate::error::Code;
use crate::testutil::TempDir;

fn raw_hold(path: &std::path::Path) -> std::fs::File {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap();
    file.lock().unwrap();
    file
}

#[test]
fn acquire_records_the_owner_line_and_status_reports_it() {
    let dir = TempDir::new("lock-owner");
    let settings = dir.settings();
    assert_eq!(
        lock_status(&settings).unwrap(),
        super::LockStatus {
            held: false,
            owner: None
        }
    );
    let lock = WriterLock::acquire(&settings, Some(Duration::ZERO)).unwrap();
    let text = std::fs::read_to_string(&settings.lock_file).unwrap();
    let meta = std::fs::metadata(&settings.lock_file).unwrap();
    let identity = (
        std::os::unix::fs::MetadataExt::dev(&meta),
        std::os::unix::fs::MetadataExt::ino(&meta),
    );
    let owner = LockOwner::parse(&text, identity).unwrap();
    assert_eq!(owner.pid, std::process::id());
    // Only the owner line: `held` comes from /proc/locks, where a lock taken or released
    // concurrently anywhere on the host can hide a line of a table longer than one read.
    assert_eq!(lock_status(&settings).unwrap().owner, Some(owner));

    // O_CLOEXEC: the descriptor must not leak into children (oracle asserts the same).
    let fdinfo =
        std::fs::read_to_string(format!("/proc/self/fdinfo/{}", lock._held.file.as_raw_fd()))
            .unwrap();
    let flags = fdinfo
        .lines()
        .find_map(|l| l.strip_prefix("flags:"))
        .unwrap()
        .trim();
    assert_ne!(
        u32::from_str_radix(flags, 8).unwrap() & 0o2_000_000,
        0,
        "flags {flags}"
    );

    drop(lock);
    let status = lock_status(&settings).unwrap();
    assert!(!status.held);
    assert_eq!(
        status.owner.map(|o| o.pid),
        Some(std::process::id()),
        "last owner is kept"
    );
    WriterLock::acquire(&settings, Some(Duration::ZERO)).unwrap();
}

#[test]
fn nested_acquisition_is_refused_instead_of_deadlocking() {
    let dir = TempDir::new("lock-nest");
    let settings = dir.settings();
    let _outer = WriterLock::acquire(&settings, None).unwrap();
    for timeout in [None, Some(Duration::ZERO), Some(Duration::from_secs(5))] {
        let started = Instant::now();
        let error = WriterLock::acquire(&settings, timeout).unwrap_err();
        assert_eq!(error.code(), Code::LockNested);
        assert!(started.elapsed() < Duration::from_secs(1));
    }
}

#[test]
fn contention_times_out_after_the_deadline_and_names_the_recorded_holder() {
    let dir = TempDir::new("lock-busy");
    let settings = dir.settings();
    drop(WriterLock::acquire(&settings, Some(Duration::ZERO)).unwrap());
    let foreign = raw_hold(&settings.lock_file);

    let started = Instant::now();
    let error = WriterLock::acquire(&settings, Some(Duration::from_millis(80))).unwrap_err();
    assert!(started.elapsed() >= Duration::from_millis(80));
    assert_eq!(error.code(), Code::LockBusy);
    // The file still carries the line of our earlier (released) acquisition.
    assert_eq!(
        error,
        crate::StateError::LockBusy {
            path: settings.lock_file.clone(),
            holder_pid: Some(std::process::id())
        }
    );

    let started = Instant::now();
    let error = WriterLock::acquire(&settings, Some(Duration::ZERO)).unwrap_err();
    assert_eq!(error.code(), Code::LockBusy);
    assert!(started.elapsed() < Duration::from_millis(50), "fail fast");
    assert!(lock_status(&settings).unwrap().held);

    // A waiter succeeds as soon as the holder lets go.
    let waiter = {
        let settings = settings.clone();
        std::thread::spawn(move || WriterLock::acquire(&settings, None).map(|_| ()))
    };
    std::thread::sleep(Duration::from_millis(50));
    drop(foreign);
    waiter.join().unwrap().unwrap();
}

#[test]
fn a_holder_that_wrote_no_owner_line_is_not_reported_as_the_previous_owner() {
    let dir = TempDir::new("lock-stale-owner");
    let settings = dir.settings();
    drop(WriterLock::acquire(&settings, Some(Duration::ZERO)).unwrap());
    // The line of an owner that is gone: a pid above the kernel's largest (4194304).
    let line = std::fs::read_to_string(&settings.lock_file).unwrap();
    let own = format!("\"pid\":{},", std::process::id());
    assert!(line.contains(&own));
    std::fs::write(&settings.lock_file, line.replace(&own, "\"pid\":4194305,")).unwrap();
    // Held by something that writes no line (flock(1), or a writer that has not written yet).
    let foreign = raw_hold(&settings.lock_file);
    let status = lock_status(&settings).unwrap();
    assert!(status.held);
    assert_eq!(status.owner, None);
    assert_eq!(
        WriterLock::acquire(&settings, Some(Duration::ZERO)).unwrap_err(),
        crate::StateError::LockBusy {
            path: settings.lock_file.clone(),
            holder_pid: None
        }
    );
    // Free again, the line tells the previous owner.
    drop(foreign);
    let owner = lock_status(&settings).unwrap().owner;
    assert_eq!(owner.map(|owner| owner.pid), Some(4_194_305));
}

#[test]
fn a_timeout_beyond_the_clock_waits_instead_of_failing_fast() {
    let dir = TempDir::new("lock-overflow");
    let settings = dir.settings();
    drop(WriterLock::acquire(&settings, Some(Duration::ZERO)).unwrap());
    let foreign = raw_hold(&settings.lock_file);
    let waiter = {
        let settings = settings.clone();
        std::thread::spawn(move || {
            WriterLock::acquire(&settings, Some(Duration::MAX)).map(|_| Instant::now())
        })
    };
    std::thread::sleep(Duration::from_millis(100));
    let released = Instant::now();
    drop(foreign);
    let acquired = waiter.join().unwrap().unwrap();
    assert!(acquired >= released, "acquired before the holder let go");
}

#[test]
fn status_reports_a_holder_in_another_open_file_without_locking() {
    let dir = TempDir::new("lock-probe");
    let settings = dir.settings();
    drop(WriterLock::acquire(&settings, Some(Duration::ZERO)).unwrap());
    assert!(!lock_status(&settings).unwrap().held);
    let foreign = raw_hold(&settings.lock_file);
    assert!(lock_status(&settings).unwrap().held);
    drop(foreign);
    // A shared holder is a holder too; a probe that took a shared flock itself would miss it.
    let shared = std::fs::File::open(&settings.lock_file).unwrap();
    shared.lock_shared().unwrap();
    assert!(lock_status(&settings).unwrap().held);
    drop(shared);
    assert!(!lock_status(&settings).unwrap().held);
    WriterLock::acquire(&settings, Some(Duration::ZERO)).unwrap();
}

#[test]
fn unsafe_lock_directory_is_refused() {
    let dir = TempDir::new("lock-unsafe");
    let settings = dir.settings();
    std::fs::create_dir_all(&settings.lock_dir).unwrap();
    let mode = <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o777);
    std::fs::set_permissions(&settings.lock_dir, mode).unwrap();
    let error = WriterLock::acquire(&settings, Some(Duration::ZERO)).unwrap_err();
    assert_eq!(error.code(), Code::LockUnsafe);
    assert_eq!(lock_status(&settings).unwrap_err().code(), Code::LockUnsafe);
}

#[test]
fn install_transaction_fences_writers_before_creating_the_lock() {
    let dir = TempDir::new("lock-fence");
    let settings = dir.settings();
    std::fs::create_dir_all(&settings.var_dir).unwrap();
    std::fs::write(&settings.install_transaction, b"armed\n").unwrap();
    let error = WriterLock::acquire(&settings, Some(Duration::ZERO)).unwrap_err();
    assert_eq!(error.code(), Code::InstallTransactionPending);
    assert!(!settings.lock_file.exists());

    std::fs::remove_file(&settings.install_transaction).unwrap();
    std::os::unix::fs::symlink("/nonexistent-target", &settings.install_transaction).unwrap();
    let error = WriterLock::acquire(&settings, Some(Duration::ZERO)).unwrap_err();
    assert_eq!(
        error.code(),
        Code::InstallTransactionPending,
        "a dangling symlink also fences"
    );
}

#[test]
fn fence_is_rechecked_after_waiting_and_the_lock_is_released() {
    let dir = TempDir::new("lock-refence");
    let settings = dir.settings();
    drop(WriterLock::acquire(&settings, Some(Duration::ZERO)).unwrap());
    let foreign = raw_hold(&settings.lock_file);
    let waiter = {
        let settings = settings.clone();
        std::thread::spawn(move || WriterLock::acquire(&settings, None).map(|_| ()))
    };
    std::thread::sleep(Duration::from_millis(50));
    std::fs::write(&settings.install_transaction, b"armed\n").unwrap();
    drop(foreign);
    let error = waiter.join().unwrap().unwrap_err();
    assert_eq!(error.code(), Code::InstallTransactionPending);
    assert!(
        !lock_status(&settings).unwrap().held,
        "the fenced acquisition released the flock"
    );
}
