//! Contract: `boot_restore` in a private namespace. Table absent: any failure on the way to a
//! policy table (missing database, missing dataset, leftover install transaction) installs
//! the rescue table and succeeds degraded; a busy writer lock installs nothing. Table present:
//! a failure leaves it untouched and returns the error. A working state replaces the rescue
//! table with the policy. Unknown sshd ports install nothing and fail the boot. A failure after
//! the full apply committed keeps the committed table.

use std::process::{Child, Command};

use geoblock_core::canon::Sha256Hex;
use geoblock_dataset::error::Code as DatasetCode;
use geoblock_kernel::nft;
use geoblock_ops::{ApplyMode, BootReport, Code, Ctx, OpsError, boot_restore, foreign_view};
use geoblock_state::error::Code as StateCode;
use geoblock_state::runtime::{FIREWALL_DETAIL, FIREWALL_STATUS};
use geoblock_state::{Store, clock};

use crate::reconcile::DATASET_A;
use crate::support::{Env, at, enabled, listen, reachable, sh};

fn boot(env: &Env) -> Result<BootReport, OpsError> {
    boot_with(env, &env.ctx)
}

fn boot_with(env: &Env, ctx: &Ctx) -> Result<BootReport, OpsError> {
    let mut log = env.oplog("boot-restore");
    let result = boot_restore(ctx, &mut log, clock::now());
    log.finish(
        result.is_ok(),
        result.as_ref().err().map(|error| error.code().as_str()),
    );
    result
}

fn owned(ctx: &Ctx) -> Option<Sha256Hex> {
    nft::list_owned(&ctx.programs)
        .unwrap()
        .map(|l| l.fingerprint)
}

/// Asserts a degraded rescue caused by `code` and that the rescue table is in place.
fn assert_rescue(ctx: &Ctx, report: &BootReport, code: &str) {
    assert_eq!(
        (report.mode, report.degraded),
        (ApplyMode::Rescue, true),
        "{report:#?}"
    );
    assert!(
        report.detail.starts_with(&format!("rescue: {code}: ")),
        "{report:#?}"
    );
    assert_eq!(report.ssh_ports, vec![22, 2222]);
    let listing = nft::list_owned(&ctx.programs).unwrap().unwrap();
    assert!(nft::markers(&listing.text).rescue);
}

fn drop_table() {
    sh("nft delete table inet geoblock");
}

/// Another process holding the writer lock (exclusive `flock`, like the oracle's).
fn hold_lock(ctx: &Ctx) -> Child {
    // The holder execs into `sleep`, so killing that one pid releases the lock.
    let script = format!(
        "exec 9<{}; flock -x 9; exec sleep 120",
        ctx.settings.lock_file.display()
    );
    let child = Command::new("bash").args(["-c", &script]).spawn().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(300));
    child
}

#[test]
#[ignore = "kernel-changing: run through tests/netns/ops/run.sh"]
fn rescue_when_absent_and_untouched_when_present() {
    if !enabled() {
        return;
    }
    let env = Env::new("boot");
    let ctx = &env.ctx;
    listen();
    let foreign = foreign_view(ctx, false).unwrap();
    assert!(owned(ctx).is_none());

    // (b) No database at all: rescue; nothing can be recorded, the boot still succeeds.
    let db = ctx.settings.db_path.clone();
    sh(&format!("rm -f {0} {0}-wal {0}-shm", db.display()));
    assert_rescue(ctx, &boot(&env).unwrap(), "database_unavailable");
    assert!(
        reachable("10.1.2.3"),
        "static sources pass the rescue table"
    );
    assert!(
        !reachable("198.18.16.10"),
        "the rescue table has no country exception"
    );
    drop_table();
    Store::create_or_migrate(&db, false).unwrap();

    // No dataset: rescue, recorded as drift.
    assert_rescue(ctx, &boot(&env).unwrap(), "dataset_missing");
    let store = Store::open(&ctx.settings).unwrap();
    assert_eq!(
        store.runtime_get(FIREWALL_STATUS).unwrap(),
        Some(serde_json::json!("drift"))
    );
    let detail: serde_json::Value = store.runtime_get(FIREWALL_DETAIL).unwrap().unwrap();
    assert!(
        detail
            .as_str()
            .unwrap_or("")
            .starts_with("rescue: dataset_missing: "),
        "{detail}"
    );
    drop(store);
    // A table is present now: a failing boot leaves it untouched and reports the error.
    let rescue = owned(ctx);
    assert_eq!(
        boot(&env).unwrap_err().code(),
        Code::Dataset(DatasetCode::DatasetMissing)
    );
    assert_eq!(owned(ctx), rescue);
    assert_eq!(foreign_view(ctx, false).unwrap(), foreign);
    drop_table();

    // (c) Absent table, lock held by another process: no rescue, lock_busy.
    env.publish(&DATASET_A, "a", at(clock::now().unix()));
    let mut holder = hold_lock(ctx);
    let busy = boot(&env);
    let _ = holder.kill();
    let _ = holder.wait();
    assert_eq!(busy.unwrap_err().code(), Code::State(StateCode::LockBusy));
    assert!(
        owned(ctx).is_none(),
        "a busy writer must not be raced by a rescue"
    );

    // (a) Absent table, good dataset, leftover install transaction: rescue, Ok.
    let marker = ctx.settings.install_transaction.clone();
    std::fs::write(&marker, b"{}").unwrap();
    assert_rescue(ctx, &boot(&env).unwrap(), "install_transaction_pending");
    std::fs::remove_file(&marker).unwrap();

    // A working state replaces the rescue table with the policy.
    let restored = boot(&env).unwrap();
    assert_eq!(
        (restored.mode, restored.degraded),
        (ApplyMode::Full, false),
        "{restored:#?}"
    );
    assert!(reachable("198.18.16.10"));
    assert!(!reachable("198.18.32.10"));

    // (d) Healthy table + leftover install transaction: table untouched, error returned.
    let healthy = owned(ctx);
    std::fs::write(&marker, b"{}").unwrap();
    assert_eq!(
        boot(&env).unwrap_err().code(),
        Code::State(StateCode::InstallTransactionPending)
    );
    assert_eq!(owned(ctx), healthy);
    std::fs::remove_file(&marker).unwrap();
    assert_eq!(foreign_view(ctx, false).unwrap(), foreign);

    // (e) Absent table, failing state and unknown sshd ports: nothing is installed (no rescue
    // table without a management port) and the boot fails.
    drop_table();
    std::fs::write(&marker, b"{}").unwrap();
    let mut blind = ctx.clone();
    blind.programs.sshd = "/bin/false".into();
    assert_eq!(
        boot_with(&env, &blind).unwrap_err().code(),
        Code::RescueFailed
    );
    assert!(
        owned(ctx).is_none(),
        "no rescue table without a management port"
    );
    std::fs::remove_file(&marker).unwrap();
    assert_eq!(foreign_view(ctx, false).unwrap(), foreign);

    // (f) Absent table, the full apply commits, then reading it back fails: the committed
    // table is kept (no rescue over it) and the error returned.
    let real_nft = sh("command -v nft").trim().to_owned();
    let applied = env.dir.join("applied");
    let shim = env.dir.join("bin/nft-list-fails");
    std::fs::write(
        &shim,
        format!(
            "#!/bin/bash\nfor a in \"$@\"; do [[ $a == -f ]] && {{ touch {applied}; exec {real_nft} \"$@\"; }}; done\n[[ -e {applied} ]] && {{ echo 'shim: list fails after apply' >&2; exit 1; }}\nexec {real_nft} \"$@\"\n",
            applied = applied.display(),
        ),
    )
    .unwrap();
    sh(&format!("chmod 0755 {}", shim.display()));
    let mut flaky = ctx.clone();
    flaky.programs.nft = shim;
    let failed = boot_with(&env, &flaky).unwrap_err();
    assert_ne!(failed.code(), Code::RescueFailed, "{failed}");
    let listing = nft::list_owned(&ctx.programs).unwrap().unwrap();
    let markers = nft::markers(&listing.text);
    assert!(
        !markers.rescue && markers.dataset_sha256.is_some(),
        "the committed policy table must stay: {}",
        listing.text
    );
    assert!(reachable("198.18.16.10"));
    assert_eq!(foreign_view(ctx, false).unwrap(), foreign);
    eprintln!("ok: rescue paths, busy writer, untouched present table, restore over rescue");
    let _ = std::fs::remove_dir_all(&env.dir);
}
