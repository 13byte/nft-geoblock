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
    report.kernel.settings_match_desired = Some(true);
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
    report.log_pipeline.nflog_group = 4237;
    report.log_pipeline.accept_log_rate = "1/min".to_owned();
    report.log_pipeline.drop_log_rate = "30/min".to_owned();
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
    r.units.units[2] = unit("nft-geoblock-reconcile.service", "inactive");
    assert!(codes(&r).is_empty());
}

#[test]
fn the_log_daemon_must_run() {
    let mut r = healthy();
    assert_eq!(r.units.units[1].name, "nft-geoblock-logd.service");
    r.units.units[1] = unit("nft-geoblock-logd.service", "failed");
    let problems = derive(&r);
    assert_eq!(codes(&r), one("unit_inactive", Severity::Warning));
    assert_eq!(problems[0].message, "nft-geoblock-logd.service is failed");
}

#[test]
fn log_settings_and_leftovers_are_reported() {
    // No limit on either rate: named so that it is a decision.
    let mut r = healthy();
    r.log_pipeline.accept_log_rate = "unlimited".to_owned();
    r.log_pipeline.drop_log_rate = "unlimited".to_owned();
    let problems = derive(&r);
    assert_eq!(codes(&r), one("log_rate_unlimited", Severity::Info));
    assert!(
        problems[0]
            .message
            .contains("(logging.accept_log_rate, logging.drop_log_rate unlimited)"),
        "{}",
        problems[0].message
    );
    r.log_pipeline.accept_log_rate = "1/min".to_owned();
    assert!(
        derive(&r)[0]
            .message
            .contains("(logging.drop_log_rate unlimited)")
    );
    // The defaults: only the accept rate has no limit.
    r.log_pipeline.accept_log_rate = "unlimited".to_owned();
    r.log_pipeline.drop_log_rate = "50/sec".to_owned();
    assert_eq!(codes(&r), one("log_rate_unlimited", Severity::Info));
    assert!(
        derive(&r)[0]
            .message
            .contains("(logging.accept_log_rate unlimited)")
    );

    // What 3.0 installed for syslog-ng and logrotate is still there.
    let mut r = healthy();
    r.log_pipeline.legacy_configs = vec!["/etc/logrotate.d/nft-geoblock".to_owned()];
    let problems = derive(&r);
    assert_eq!(codes(&r), one("legacy_log_config", Severity::Warning));
    assert!(
        problems[0]
            .message
            .contains("/etc/logrotate.d/nft-geoblock")
    );
}

#[test]
fn a_lost_event_of_the_log_daemon_among_the_recent_operations_is_a_warning() {
    use geoblock_state::oplog::OpEvent;
    let event = |command: &str, step: &str, ts: &str| OpEvent {
        schema: "geoblock.op.v1".to_owned(),
        ts: ts.to_owned(),
        op_id: "0123456789abcdef".to_owned(),
        seq: 3,
        command: command.to_owned(),
        step: step.to_owned(),
        ok: false,
        duration_ms: 10_000,
        detail: serde_json::json!({"lost": 12, "malformed": 0, "overruns": 1, "write_errors": 0}),
    };
    let mut r = healthy();
    r.operations.events = vec![
        event("logd", "lost", "2026-12-03T00:00:00+09:00"),
        event("logd", "lost", "2026-12-03T00:00:10+09:00"),
        event("logd", "index", "2026-12-03T00:00:20+09:00"),
        event("reconcile", "lost", "2026-12-03T00:00:30+09:00"),
    ];
    let problems = derive(&r);
    assert_eq!(codes(&r), one("log_records_lost", Severity::Warning));
    // The newest one is named.
    assert!(
        problems[0].message.contains("00:00:10"),
        "{}",
        problems[0].message
    );
    assert!(
        problems[0].message.contains("\"lost\":12"),
        "{}",
        problems[0].message
    );
    r.operations.events.clear();
    assert!(derive(&r).is_empty());
}

#[test]
fn a_pending_policy_or_setting_after_a_failed_apply_is_an_error() {
    type Change = fn(&mut DoctorReport);
    let pending: [(&str, Change); 2] = [
        ("kernel_policy_pending", |r| {
            r.kernel.policy_matches_desired = Some(false);
        }),
        ("kernel_settings_pending", |r| {
            r.kernel.settings_match_desired = Some(false);
        }),
    ];
    for (code, change) in pending {
        let mut r = healthy();
        change(&mut r);
        assert_eq!(codes(&r), one(code, Severity::Warning));
        r.kernel.last_error = Some("nft -f failed".to_owned());
        assert_eq!(codes(&r), one(code, Severity::Error));
        assert!(derive(&r)[0].message.ends_with("nft -f failed"));
    }
    let mut r = healthy();
    r.kernel.last_error = Some("nft -f failed".to_owned());
    assert!(codes(&r).is_empty(), "a stale error alone is no problem");
}
