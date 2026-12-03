//! Contract: problem derivation from synthetic doctor sections.

use geoblock_kernel::systemd::UnitState;
use geoblock_kernel::verify::KernelState;

use super::{DATASET_STALE_SECONDS, derive};
use crate::doctor::DoctorReport;
use crate::doctor::sections::FileFacts;
use crate::report::Severity;

fn unit(name: &str, active: &str) -> UnitState {
    UnitState {
        name: name.to_owned(),
        load_state: "loaded".to_owned(),
        active_state: active.to_owned(),
        unit_file_state: "enabled".to_owned(),
    }
}

fn file(name: &str, exists: bool) -> FileFacts {
    FileFacts {
        name: name.to_owned(),
        path: format!("/tmp/{name}"),
        exists,
        size: None,
        mtime: None,
    }
}

fn healthy() -> DoctorReport {
    let mut report = DoctorReport::default();
    report.dataset.age_seconds = Some(86_400);
    report.dataset.catalog_bound = Some(true);
    report.kernel.state = KernelState::Healthy;
    report.kernel.policy_matches_desired = Some(true);
    report.hooks.owned_priority = Some(-5);
    report.units.units = super::super::UNITS
        .iter()
        .map(|u| unit(u, "active"))
        .collect();
    report.log_pipeline.files = vec![
        file("drop_log", true),
        file("access_log", true),
        file("ops_log", true),
        // Absent until the first update: not a problem.
        file("update_log", false),
    ];
    report.log_pipeline.syslog_ng_config = file("syslog_ng_config", true);
    report
}

fn codes(report: &DoctorReport) -> Vec<(String, Severity)> {
    derive(report)
        .into_iter()
        .map(|p| (p.code, p.severity))
        .collect()
}

fn one(code: &str, severity: Severity) -> Vec<(String, Severity)> {
    vec![(code.to_owned(), severity)]
}

#[test]
fn a_healthy_host_has_no_problems() {
    assert!(derive(&healthy()).is_empty());
}

#[test]
fn boundaries_raise_no_problem() {
    let mut r = healthy();
    r.dataset.age_seconds = Some(DATASET_STALE_SECONDS);
    assert!(codes(&r).is_empty());
    r.dataset.age_seconds = Some(DATASET_STALE_SECONDS + 1);
    assert_eq!(codes(&r), one("dataset_stale", Severity::Warning));
    // Oneshot services triggered by timers are normally inactive.
    let mut r = healthy();
    r.units.units[1] = unit("nft-geoblock-reconcile.service", "inactive");
    assert!(codes(&r).is_empty());
}

#[test]
fn a_pending_policy_after_a_failed_apply_is_an_error() {
    let mut r = healthy();
    r.kernel.policy_matches_desired = Some(false);
    r.kernel.last_error = Some("nft -f failed".to_owned());
    assert_eq!(codes(&r), one("kernel_policy_pending", Severity::Error));
    let mut r = healthy();
    r.kernel.last_error = Some("nft -f failed".to_owned());
    assert!(codes(&r).is_empty(), "a stale error alone is no problem");
}
