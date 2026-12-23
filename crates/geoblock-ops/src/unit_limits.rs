//! Contract: the units' `TimeoutStartSec` against the worst case of the tool's own timeouts.
//! Inputs: the timeout constants of the crates and `config/systemd/*.service`.
//! Outputs: tests only. Each unit must outlast the longest path of its command in which every
//! program, request and lock wait runs into its full timeout (the sums below),
//! plus an allowance for the work no timeout bounds (dataset load, compile and conversion,
//! SQLite, element dumps, the kernel's work on a transaction), so systemd never kills a run
//! that would still have ended by itself.
//! The reads of the owned table by the SSH pre-check are not counted: they need a live session,
//! and the units see none (their sandbox hides other processes).
//! Must not: hold production code.

use std::time::Duration;

use geoblock_dataset::fetch::{GET_TOTAL_TIMEOUT, HEAD_TIMEOUT};
use geoblock_kernel::netlink::RECV_TIMEOUT;
use geoblock_kernel::nft::{READ_TIMEOUT, RESCUE_APPLY_TIMEOUT, VERSION_TIMEOUT};
use geoblock_kernel::sshd::SSHD_TIMEOUT;
use geoblock_state::settings::{RECONCILE_LOCK_TIMEOUT, UPDATE_LOCK_TIMEOUT};

use crate::mutate::MUTATION_LOCK_TIMEOUT;

const fn secs(duration: Duration) -> u64 {
    duration.as_secs()
}

const GENID: u64 = secs(RECV_TIMEOUT);
const LISTING: u64 = secs(READ_TIMEOUT);
/// The kernel's element counts of the four sets, one netlink request each.
const COUNTS: u64 = 4 * secs(RECV_TIMEOUT);
/// The kernel's work on the transaction of a full apply (seconds with a full-size dataset). It
/// happens inside one system call that no timeout can end; this is an allowance.
const TRANSACTION: u64 = 100;
/// A full apply: `nft --version`, the transaction, the wait for its answer.
const APPLY: u64 = secs(VERSION_TIMEOUT) + TRANSACTION + secs(RECV_TIMEOUT);
/// Generation id, listing, counts, generation id.
const READ_BACK: u64 = GENID + LISTING + COUNTS + GENID;
const SHALLOW: u64 = LISTING + COUNTS;
/// The observation listing a failed phase 1 ends with.
const OBSERVATION: u64 = LISTING;
/// Phase 1 after its lock: generation id, shallow check, the apply and its read-back, repeated
/// because the generation moved; then failing.
const PHASE1: u64 = GENID + SHALLOW + APPLY + 2 * READ_BACK + OBSERVATION;

/// Boot with the table present: presence listing, lock, phase 1.
const BOOT_PRESENT: u64 = LISTING + secs(MUTATION_LOCK_TIMEOUT) + PHASE1;
/// Boot ending in the rescue after a committed apply whose table something else deleted:
/// presence, lock, generation id, apply, generation id and listing of the read-back,
/// observation, presence, `sshd -T`, rescue apply, rescue listing. The rescue without a usable
/// configuration (`boot_rescue`) is a part of this path: presence, lock, presence, `sshd -T`,
/// rescue apply, rescue listing.
const BOOT_RESCUE: u64 = LISTING
    + secs(MUTATION_LOCK_TIMEOUT)
    + GENID
    + APPLY
    + GENID
    + LISTING
    + OBSERVATION
    + LISTING
    + secs(SSHD_TIMEOUT)
    + secs(RESCUE_APPLY_TIMEOUT)
    + LISTING;
/// Reconcile with a deep repair: lock, phase 1 that succeeds (no observation), then the deep
/// phase's lock, the repair's generation id, full apply and repeated read-back, and the lock
/// of the recording.
const RECONCILE: u64 = secs(RECONCILE_LOCK_TIMEOUT)
    + (PHASE1 - OBSERVATION)
    + secs(RECONCILE_LOCK_TIMEOUT)
    + GENID
    + APPLY
    + 2 * READ_BACK
    + secs(RECONCILE_LOCK_TIMEOUT);
/// Update: recovery lock, HEAD, GET, publication lock, the fallback phase 1 after a failed
/// publication.
const UPDATE: u64 = secs(UPDATE_LOCK_TIMEOUT)
    + secs(HEAD_TIMEOUT)
    + secs(GET_TOTAL_TIMEOUT)
    + secs(UPDATE_LOCK_TIMEOUT)
    + PHASE1;

/// Dataset load, compile and conversion, SQLite: seconds on a full-size dataset.
const UNBOUNDED_WORK: u64 = 60;
/// The two element dumps of a deep check with a repair: about 18 s each, bounded only by the
/// silence timeout of one receive.
const DUMPS: u64 = 2 * 60;

fn timeout_start(unit: &str) -> u64 {
    unit.lines()
        .find_map(|line| line.strip_prefix("TimeoutStartSec="))
        .and_then(|value| value.strip_suffix('s'))
        .and_then(|value| value.parse().ok())
        .unwrap_or(0)
}

#[test]
fn every_unit_outlasts_the_worst_case_of_its_command() {
    let boot = timeout_start(include_str!("../../../config/systemd/nft-geoblock.service"));
    let reconcile = timeout_start(include_str!(
        "../../../config/systemd/nft-geoblock-reconcile.service"
    ));
    let update = timeout_start(include_str!(
        "../../../config/systemd/nft-geoblock-update.service"
    ));
    let boot_worst = BOOT_PRESENT.max(BOOT_RESCUE) + UNBOUNDED_WORK;
    assert!(boot >= boot_worst, "boot {boot} s < {boot_worst} s");
    let reconcile_worst = RECONCILE + DUMPS + UNBOUNDED_WORK;
    assert!(
        reconcile >= reconcile_worst,
        "reconcile {reconcile} s < {reconcile_worst} s"
    );
    let update_worst = UPDATE + UNBOUNDED_WORK;
    assert!(
        update >= update_worst,
        "update {update} s < {update_worst} s"
    );
}
