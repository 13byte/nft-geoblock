//! Contract: `boot_restore` in a private namespace. Table absent: any failure on the way to a
//! policy table (missing database, missing dataset, leftover install transaction, a full apply
//! the kernel refuses) installs the rescue table and succeeds degraded; a busy writer lock installs nothing. Table present:
//! a failure leaves it untouched and returns the error. A working state replaces the rescue
//! table with the policy. Unknown sshd ports install nothing and fail the boot. A failure after
//! the full apply committed keeps the committed table, also with an `nft` that cannot list the
//! table at all. A first apply that would lock out a
//! live SSH session installs nothing at all (neither the policy nor the rescue table); once a
//! table was applied, a boot never looks at sessions. `boot_rescue` (the configuration could
//! not be loaded; the context comes from the invalid file and the environment): the same rescue
//! table with nothing recorded in the policy database; a busy lock in the lock directory the
//! file names and a table that is present, at the first look or only under the lock, return the
//! configuration error with nothing installed or changed.

use std::ffi::OsString;
use std::os::unix::fs::PermissionsExt;
use std::process::{Child, Command};
use std::time::Duration;

use geoblock_core::canon::Sha256Hex;
use geoblock_dataset::error::Code as DatasetCode;
use geoblock_kernel::nft;
use geoblock_ops::{
    ApplyMode, BootReport, Code, Ctx, OpsError, boot_rescue, boot_restore, foreign_view,
};
use geoblock_state::error::Code as StateCode;
use geoblock_state::runtime::{FIREWALL_DETAIL, FIREWALL_STATUS};
use geoblock_state::{StateError, Store, WriterLock, clock};

use geoblock_kernel::sessions::SshSession;
use geoblock_kernel::sessions::fixture::write_live;

use crate::reconcile::DATASET_A;
use crate::support::{Env, HOST4, at, enabled, listen, reachable, sh};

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

/// The boot of a host whose configuration file cannot be used.
fn boot_unconfigured(env: &Env, ctx: &Ctx) -> Result<BootReport, OpsError> {
    let mut log = env.oplog("boot-restore");
    let error = OpsError::from(StateError::InvalidConfig {
        path: "/x/config.toml".into(),
        message: "unknown key x".to_owned(),
    });
    let result = boot_rescue(ctx, &mut log, error);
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
    let shim = env.dir.join("bin/nft-list-fails");
    std::fs::write(
        &shim,
        format!(
            "#!/bin/bash\n{real_nft} list table inet geoblock >/dev/null 2>&1 && {{ echo 'shim: list fails after apply' >&2; exit 1; }}\nexec {real_nft} \"$@\"\n",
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

    // (g) Absent table, the kernel refuses the full apply: the rescue table, then the policy
    // once the kernel takes it.
    drop_table();
    env.refuse_applies(true);
    let refused = boot(&env).unwrap();
    env.refuse_applies(false);
    assert_rescue(ctx, &refused, "netlink_error");
    assert!(refused.detail.contains("chain early"), "{}", refused.detail);
    assert!(reachable("10.1.2.3") && !reachable("198.18.16.10"));
    assert_eq!(foreign_view(ctx, false).unwrap(), foreign);
    assert_eq!(boot(&env).unwrap().mode, ApplyMode::Full);
    assert!(reachable("198.18.16.10"));
    assert_eq!(foreign_view(ctx, false).unwrap(), foreign);

    // (h) An nft that runs but can never list the owned table: the boot fails, with the policy
    // table installed and not an unfiltered host.
    drop_table();
    let shim = env.dir.join("bin/nft-never-lists");
    std::fs::write(
        &shim,
        format!(
            "#!/bin/bash\n[[ \"$*\" == *'list table inet geoblock'* ]] && {{ echo 'shim: no listing' >&2; exit 1; }}\nexec {real_nft} \"$@\"\n",
        ),
    )
    .unwrap();
    sh(&format!("chmod 0755 {}", shim.display()));
    let mut unlisted = ctx.clone();
    unlisted.programs.nft = shim;
    let failed = boot_with(&env, &unlisted).unwrap_err();
    assert_ne!(failed.code(), Code::RescueFailed, "{failed}");
    assert!(failed.to_string().contains("no listing"), "{failed}");
    let listing = nft::list_owned(&ctx.programs).unwrap().unwrap();
    let markers = nft::markers(&listing.text);
    assert!(!markers.rescue && markers.dataset_sha256.is_some());
    assert!(reachable("198.18.16.10") && !reachable("198.18.32.10"));
    assert_eq!(foreign_view(ctx, false).unwrap(), foreign);
    eprintln!("ok: rescue paths, busy writer, untouched present table, restore over rescue");
    let _ = std::fs::remove_dir_all(&env.dir);
}

#[test]
#[ignore = "kernel-changing: run through tests/netns/ops/run.sh"]
fn a_boot_without_a_configuration_installs_the_rescue_table_only() {
    if !enabled() {
        return;
    }
    let env = Env::new("boot-unconfigured");
    listen();
    let foreign = foreign_view(&env.ctx, false).unwrap();
    // An invalid file that names a lock directory of its own; the rest from the environment.
    let locks = env.dir.join("file-locks");
    let config = env.dir.join("var/config.toml");
    let text = format!(
        "[paths]\nlock_dir = \"{}\"\n[logging]\nkeep_file = 3\n",
        locks.display()
    );
    std::fs::write(&config, text).unwrap();
    std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o644)).unwrap();
    let vars: Vec<(OsString, OsString)> = [
        ("GEOBLOCK_VAR_DIR", &env.ctx.settings.var_dir),
        ("GEOBLOCK_PROC_DIR", &env.ctx.settings.proc_dir),
        ("GEOBLOCK_NFT", &env.ctx.programs.nft),
        ("GEOBLOCK_SSHD", &env.ctx.programs.sshd),
    ]
    .map(|(name, value)| (name.into(), value.into()))
    .to_vec();
    let ctx = Ctx::for_boot_rescue(&vars).unwrap();
    assert_eq!(ctx.settings.lock_file.parent(), Some(locks.as_path()));
    assert_eq!(ctx.settings.db_path, env.ctx.settings.db_path);
    let invalid = Code::State(StateCode::InvalidConfig);

    // Another writer holds the lock of that directory: nothing is installed, and the
    // configuration is the error.
    env.publish(&DATASET_A, "a", at(clock::now().unix()));
    drop(WriterLock::acquire(&ctx.settings, Some(Duration::ZERO)).unwrap());
    let mut holder = hold_lock(&ctx);
    let busy = boot_unconfigured(&env, &ctx);
    let _ = holder.kill();
    let _ = holder.wait();
    assert_eq!(busy.unwrap_err().code(), invalid);
    assert!(owned(&ctx).is_none(), "a busy writer must not be raced");

    // Unknown sshd ports: nothing is installed and the boot fails.
    let mut blind = ctx.clone();
    blind.programs.sshd = "/bin/false".into();
    let failed = boot_unconfigured(&env, &blind).unwrap_err();
    assert_eq!(failed.code(), Code::RescueFailed);
    assert!(failed.to_string().contains("invalid_config: "), "{failed}");
    assert!(owned(&ctx).is_none());

    // A table that appears between the first look and the lock belongs to another writer.
    let seen = env.dir.join("seen");
    env.hook(&format!(
        "if [[ -e {seen} ]]; then {nft} add table inet geoblock; else touch {seen}; fi\n",
        seen = seen.display(),
        nft = env.real_nft,
    ));
    let raced = boot_unconfigured(&env, &ctx);
    env.unhook();
    assert_eq!(raced.unwrap_err().code(), invalid);
    let listing = nft::list_owned(&ctx.programs).unwrap().unwrap();
    assert!(!nft::markers(&listing.text).rescue, "{}", listing.text);
    drop_table();

    // The rescue table, and a second boot that leaves it alone.
    assert_rescue(
        &ctx,
        &boot_unconfigured(&env, &ctx).unwrap(),
        "invalid_config",
    );
    assert!(reachable("10.1.2.3") && !reachable("198.18.16.10"));
    let rescue = owned(&ctx);
    assert_eq!(boot_unconfigured(&env, &ctx).unwrap_err().code(), invalid);
    assert_eq!(owned(&ctx), rescue);
    // Unlike `boot_restore`, it recorded nothing in the database.
    let store = Store::open(&ctx.settings).unwrap();
    assert_eq!(
        store
            .runtime_get::<serde_json::Value>(FIREWALL_STATUS)
            .unwrap(),
        None
    );
    drop(store);

    // The policy table is left alone too, and so is a kernel that cannot be read.
    boot(&env).unwrap();
    let policy = owned(&ctx);
    assert_ne!(policy, rescue);
    assert_eq!(boot_unconfigured(&env, &ctx).unwrap_err().code(), invalid);
    assert_eq!(owned(&ctx), policy);
    drop_table();
    let mut unreadable = ctx.clone();
    unreadable.programs.nft = "/bin/false".into();
    let error = boot_unconfigured(&env, &unreadable).unwrap_err();
    assert_eq!(error.code(), invalid);
    assert!(owned(&ctx).is_none());

    assert_eq!(foreign_view(&ctx, false).unwrap(), foreign);
    let _ = std::fs::remove_dir_all(&env.dir);
}

#[test]
#[ignore = "kernel-changing: run through tests/netns/ops/run.sh"]
fn a_first_boot_is_not_forced_past_a_live_session() {
    if !enabled() {
        return;
    }
    let env = Env::new("boot-guard");
    let ctx = &env.ctx;
    listen();
    let foreign = foreign_view(ctx, false).unwrap();
    env.publish(&DATASET_A, "a", at(clock::now().unix()));
    assert!(owned(ctx).is_none());

    // Nothing was ever applied here, and an operator is logged in from a US source: the
    // default policy (KR only) would shut the next login out.
    let session = SshSession {
        client: "198.18.32.5".parse().unwrap(),
        client_port: 50_000,
        server: HOST4.parse().unwrap(),
        server_port: 22,
    };
    write_live(&ctx.settings.proc_dir, &[session]).unwrap();
    let error = boot(&env).unwrap_err();
    assert_eq!(error.code(), Code::SshLockout, "{error}");
    assert!(
        owned(ctx).is_none(),
        "neither the policy nor the rescue table is installed"
    );
    assert!(reachable("198.18.32.10") && reachable("198.19.1.1"));
    let store = Store::open(&ctx.settings).unwrap();
    assert_eq!(
        store.runtime_get(FIREWALL_STATUS).unwrap(),
        Some(serde_json::json!("unattached"))
    );
    drop(store);
    assert_eq!(foreign_view(ctx, false).unwrap(), foreign);

    // Without the session the same boot applies the policy.
    std::fs::remove_dir_all(&ctx.settings.proc_dir).unwrap();
    let report = boot(&env).unwrap();
    assert_eq!(
        (report.mode, report.degraded),
        (ApplyMode::Full, false),
        "{report:#?}"
    );
    assert!(reachable("198.18.16.10") && !reachable("198.18.32.10"));

    // Once a table was applied on this host, a boot restores it whoever is logged in (after
    // a reboot no table exists, and leaving the host open is not an option).
    write_live(&ctx.settings.proc_dir, &[session]).unwrap();
    drop_table();
    let report = boot(&env).unwrap();
    assert_eq!(
        (report.mode, report.degraded),
        (ApplyMode::Full, false),
        "{report:#?}"
    );
    assert!(!reachable("198.18.32.10"));
    assert_eq!(foreign_view(ctx, false).unwrap(), foreign);
}
