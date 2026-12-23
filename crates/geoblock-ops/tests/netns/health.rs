//! Contract: what `doctor` says about a table that lacks the configured log settings, in a
//! private namespace.
//! Invariants: log settings the table does not have are reported: as pending (`warning`), and as
//! an `error` once an apply has failed; a table that has them raises no problem.

use geoblock_core::rate::LogRate;
use geoblock_ops::{Ctx, ReconcileOptions, Severity, doctor, reconcile};
use geoblock_state::clock;

use crate::reconcile::DATASET_A;
use crate::support::{Env, at, enabled};

/// The kernel problems `doctor` reports.
fn kernel_problems(ctx: &Ctx) -> Vec<(String, Severity)> {
    doctor(ctx, false, clock::now())
        .problems
        .into_iter()
        .filter(|problem| problem.code.starts_with("kernel_"))
        .map(|problem| (problem.code, problem.severity))
        .collect()
}

#[test]
#[ignore = "kernel-changing: run through tests/netns/ops/run.sh"]
fn log_settings_that_cannot_be_applied_are_reported() {
    if !enabled() {
        return;
    }
    let env = Env::new("health-logging");
    env.publish(&DATASET_A, "a", at(clock::now().unix()));
    let mut log = env.oplog("reconcile");
    let options = ReconcileOptions::default();
    reconcile(&env.ctx, &mut log, options, clock::now()).unwrap();

    // The operator moves the nflog group and the drop rate; the table does not have them yet.
    let mut ctx = env.ctx.clone();
    ctx.settings.logging.group = 4242;
    ctx.settings.logging.drop_rate = LogRate::parse("1/min").ok();
    let pending = |severity| vec![("kernel_settings_pending".to_owned(), severity)];
    assert_eq!(kernel_problems(&env.ctx), []);
    assert_eq!(kernel_problems(&ctx), pending(Severity::Warning));

    env.refuse_applies(true);
    let error = reconcile(&ctx, &mut log, options, clock::now()).unwrap_err();
    assert!(
        error.to_string().contains("replace of table inet geoblock"),
        "{error}"
    );
    let report = doctor(&ctx, false, clock::now());
    assert_eq!(report.kernel.settings_match_desired, Some(false));
    assert!(!report.ok);
    assert_eq!(kernel_problems(&ctx), pending(Severity::Error));

    env.refuse_applies(false);
    reconcile(&ctx, &mut log, options, clock::now()).unwrap();
    log.finish(true, None);
    assert_eq!(kernel_problems(&ctx), []);
    let _ = std::fs::remove_dir_all(&env.dir);
}
