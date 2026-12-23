//! Contract: golden files for the JSON envelope and the text rendering of every command that
//! prints a report, built from fixed report values (no state, no kernel, no clock).
//! Inputs: `geoblock-ops`/`geoblock-kernel` report structs constructed here; goldens under
//! `tests/golden/<case>.json` (one envelope line) and `<case>.txt` (text mode).
//! Invariants: each case checks both modes and the exit code; `GEOBLOCK_BLESS=1` rewrites the
//! files instead of comparing; every documented command except `help`, `schema`, `logs`
//! (whose output is the help text, the generated schema document checked by
//! `scripts/check-docs.sh`, and JSON lines tested in the crate) and `logd` (which runs until it
//! is stopped and prints no document) has a case.
//! Must not: depend on the host, the time or the environment (besides `GEOBLOCK_BLESS`).

#![allow(clippy::unwrap_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use geoblock_core::action::{Action, RuleKind, Verdict};
use geoblock_core::canon::Sha256Hex;
use geoblock_core::compile::plan::SetName;
use geoblock_core::country::CountryCode;
use geoblock_core::time::UtcSecond;
use geoblock_dataset::JournalRecovery;
use geoblock_kernel::foreign::{ForeignTable, ForeignView};
use geoblock_kernel::nft::{ChainCounters, RuleCounter};
use geoblock_kernel::probe::ProbeResult;
use geoblock_kernel::verify::KernelState;
use geoblock_ops::{
    ApplyMode, ApplyReport, BootReport, CheckReport, CountryRow, DatasetStatus, DeepReport,
    Explanation, InstallAction, InstallFile, InstallKind, InstallReport, KernelStatus, LegacyFile,
    LegacyLoggingReport, LegacyOutcome, MatchedRule, MigrateDbReport, MutationReport, Problem,
    Publication, ReconcileReport, RecoverReport, Severity, StatusReport, StepReport, UpdateReport,
    VerifyTier,
};
use nft_geoblock::cli::output;
use nft_geoblock::cmd::{self, Body, Out, Reply};
use nft_geoblock::error::{CliError, UsageCode};
use nft_geoblock::exit::ExitStatus;

fn hex(c: char) -> Sha256Hex {
    Sha256Hex::parse(&c.to_string().repeat(64)).unwrap()
}

fn cc(code: &str) -> CountryCode {
    CountryCode::from_canonical(code).unwrap()
}

fn at(seconds: i64) -> UtcSecond {
    UtcSecond::from_unix(seconds).unwrap()
}

fn golden_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("golden")
        .join(name)
}

fn compare(name: &str, actual: &str) {
    let path = golden_path(name);
    if std::env::var_os("GEOBLOCK_BLESS").is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, actual).unwrap();
        return;
    }
    let expected = std::fs::read_to_string(&path)
        .unwrap_or_else(|_| panic!("missing {}; run with GEOBLOCK_BLESS=1", path.display()));
    assert_eq!(
        actual, expected,
        "{name} differs from its golden; rerun with GEOBLOCK_BLESS=1 if the change is intended"
    );
}

fn body(reply: &Reply) -> String {
    match &reply.body {
        Body::Text(text) => text.clone(),
        Body::Script(script) => script.as_str().to_owned(),
        Body::Empty => String::new(),
    }
}

/// Check one case in both modes.
fn case(
    seen: &mut BTreeSet<&'static str>,
    name: &str,
    command: &'static str,
    exit: u8,
    render: impl Fn(Out) -> Reply,
) {
    seen.insert(command);
    for json in [true, false] {
        let reply = render(Out { json, command });
        assert_eq!(reply.exit.code(), exit, "{name}");
        let mut text = body(&reply);
        if json {
            let value: serde_json::Value = serde_json::from_str(&text).unwrap();
            assert_eq!(value["command"], command);
            assert_eq!(value["ok"], true);
            text.push('\n');
        }
        compare(
            &format!("{name}.{}", if json { "json" } else { "txt" }),
            &text,
        );
    }
}

fn apply() -> ApplyReport {
    ApplyReport {
        mode: ApplyMode::Full,
        tier: VerifyTier::None,
        kernel_state: KernelState::Healthy,
        detail: String::new(),
        policy_hash: hex('b'),
        dataset_sha256: hex('d'),
        duration_ms: 160,
        steps: vec![
            StepReport {
                name: "lock".into(),
                ok: true,
                duration_ms: 1,
            },
            StepReport {
                name: "apply".into(),
                ok: true,
                duration_ms: 150,
            },
        ],
    }
}

fn reconcile(matches: Option<bool>) -> ReconcileReport {
    ReconcileReport {
        revision: 7,
        expired_overrides: 1,
        apply: apply(),
        deep: DeepReport {
            ran: matches.is_some(),
            matches,
            duration_ms: 0,
            mismatched: if matches == Some(false) {
                vec![SetName::Src4]
            } else {
                vec![]
            },
            // geoblock-ops returns a mismatching deep check only after the full apply repaired it.
            repaired: matches == Some(false),
            error_code: None,
            error: None,
        },
    }
}

fn mutation(countries: &[&str], expires: Option<i64>) -> MutationReport {
    MutationReport {
        revision_old: 6,
        revision_new: 7,
        policy_hash_old: Some(hex('a')),
        policy_hash_new: hex('b'),
        changed: true,
        countries: countries.iter().map(|c| cc(c)).collect(),
        policies: 3,
        overrides: u64::from(expires.is_some()),
        expires_at: expires.map(at),
        apply: apply(),
    }
}

fn status(healthy: bool) -> StatusReport {
    StatusReport {
        healthy,
        revision: 7,
        countries: 3,
        allowed: 2,
        blocked: 1,
        overrides_active: 0,
        default_verdict: Verdict::Drop,
        dataset: DatasetStatus {
            ok: true,
            sha256: Some(hex('d')),
            published_at: Some(at(1_790_000_000)),
            age_seconds: Some(3600),
            source_url: Some("https://example.invalid/dbip.mmdb.gz".into()),
            error: None,
        },
        kernel: KernelStatus {
            state: if healthy {
                KernelState::Healthy
            } else {
                KernelState::Drift
            },
            detail: if healthy { "" } else { "fingerprint differs" }.into(),
            tier: VerifyTier::Shallow,
            policy_hash: Some(hex('b')),
            deep_at: None,
        },
        policy_hash_desired: Some(hex('b')),
        last_error: None,
    }
}

/// A host that protects two countries: one from the file, limits from every source.
fn config_report() -> geoblock_ops::ConfigReport {
    use geoblock_state::config::Source;
    let entry =
        |key: &str, env: &str, value: serde_json::Value, source| geoblock_ops::ConfigEntry {
            key: key.into(),
            env: env.into(),
            value,
            source,
        };
    geoblock_ops::ConfigReport {
        file: Some("/etc/nft-geoblock/config.toml".into()),
        file_present: true,
        entries: vec![
            entry(
                "protected_countries",
                "GEOBLOCK_PROTECTED_COUNTRIES",
                serde_json::json!(["KR", "US"]),
                Source::File,
            ),
            entry(
                "dataset.sanity.KR.min_ipv4_ranges",
                "GEOBLOCK_KR_MIN_IPV4_THRESHOLD",
                serde_json::json!(1000),
                Source::Default,
            ),
            entry(
                "dataset.sanity.US.max_ipv4_addresses",
                "GEOBLOCK_US_MAX_IPV4_ADDRESSES",
                serde_json::Value::Null,
                Source::Default,
            ),
            entry(
                "reconcile.lock_timeout",
                "GEOBLOCK_RECONCILE_LOCK_TIMEOUT",
                serde_json::json!("inf"),
                Source::File,
            ),
            entry(
                "paths.var_dir",
                "GEOBLOCK_VAR_DIR",
                serde_json::json!("/var/lib/nft-geoblock"),
                Source::Env,
            ),
        ],
    }
}

fn policy_cases(seen: &mut BTreeSet<&'static str>) {
    case(seen, "allow", "allow", 0, |out| {
        out.plain(&mutation(&["US"], Some(1_790_007_200)), ExitStatus::Success)
    });
    case(seen, "block", "block", 0, |out| {
        out.plain(&mutation(&["CN"], None), ExitStatus::Success)
    });
    case(seen, "remove", "remove", 0, |out| {
        out.plain(&mutation(&["DE"], None), ExitStatus::Success)
    });
    case(seen, "allow-all", "allow-all", 0, |out| {
        out.plain(&mutation(&[], None), ExitStatus::Success)
    });
    case(seen, "block-all", "block-all", 0, |out| {
        out.plain(&mutation(&[], None), ExitStatus::Success)
    });
}

fn read_cases(seen: &mut BTreeSet<&'static str>) {
    case(seen, "status", "status", 0, |out| {
        cmd::status::reply(out, &status(true))
    });
    case(seen, "status-unhealthy", "status", 3, |out| {
        cmd::status::reply(out, &status(false))
    });
    let rows = vec![
        CountryRow {
            code: cc("KR"),
            name: "Korea (Republic of)".into(),
            action: Action::Allow,
            kind: RuleKind::Permanent,
            expires_at: None,
            ipv4_ranges: 1,
            ipv6_ranges: 1,
        },
        CountryRow {
            code: cc("US"),
            name: "United States".into(),
            action: Action::Allow,
            kind: RuleKind::Override,
            expires_at: Some(at(1_790_007_200)),
            ipv4_ranges: 12,
            ipv6_ranges: 0,
        },
        CountryRow {
            code: cc("CN"),
            name: "China".into(),
            action: Action::Block,
            kind: RuleKind::Default,
            expires_at: None,
            ipv4_ranges: 300,
            ipv6_ranges: 40,
        },
    ];
    case(seen, "list", "list", 0, |out| {
        cmd::list::reply(
            out,
            &cmd::list::ListDoc {
                countries: rows.clone(),
            },
        )
    });
    case(seen, "config", "config", 0, |out| {
        cmd::config::reply(out, &config_report())
    });
    case(seen, "explain", "explain", 0, |out| {
        out.plain(
            &Explanation {
                address: "198.51.100.7".into(),
                family: 4,
                country: Some(cc("CN")),
                matched: MatchedRule::Country,
                verdict: Verdict::Drop,
                log_prefix: Some("GEOBLOCK-DROP".into()),
                log_cc: Some("CN".into()),
                policy_hash: hex('b'),
                dataset_sha256: hex('d'),
            },
            ExitStatus::Success,
        )
    });
    let chains = vec![ChainCounters {
        chain: "dflt4".into(),
        rules: vec![
            RuleCounter {
                packets: 12,
                bytes: 720,
                log_prefix: Some("GEOBLOCK-DROP".into()),
                verdict: None,
                comment: None,
            },
            RuleCounter {
                packets: 40,
                bytes: 2400,
                log_prefix: None,
                verdict: Some("drop".into()),
                comment: None,
            },
        ],
    }];
    case(seen, "counters", "counters", 0, |out| {
        cmd::counters::reply(
            out,
            &cmd::counters::CountersDoc {
                chains: chains.clone(),
            },
        )
    });
    case(seen, "render", "render", 0, |out| {
        let script = geoblock_core::compile::render::render_delete().unwrap();
        cmd::render::reply(out, script, false)
    });
    case(seen, "check", "check", 0, |out| {
        cmd::check::reply(
            out,
            &CheckReport {
                ok: true,
                script_bytes: 47_000_000,
                duration_ms: 900,
                stderr: None,
            },
        )
    });
    case(seen, "check-rejected", "check", 3, |out| {
        cmd::check::reply(
            out,
            &CheckReport {
                ok: false,
                script_bytes: 47_000_000,
                duration_ms: 40,
                stderr: Some("/dev/stdin:3:1-4: Error: syntax error".into()),
            },
        )
    });
    case(seen, "version", "version", 0, |out| {
        out.plain(&cmd::info::version_doc(), ExitStatus::Success)
    });
}

fn writer_cases(seen: &mut BTreeSet<&'static str>) {
    case(seen, "reconcile", "reconcile", 0, |out| {
        cmd::reconcile::reply(out, &reconcile(None))
    });
    case(seen, "reconcile-deep-repaired", "reconcile", 0, |out| {
        cmd::reconcile::reply(out, &reconcile(Some(false)))
    });
    case(seen, "reconcile-deep-failed", "reconcile", 3, |out| {
        let error = geoblock_ops::OpsError::State(geoblock_state::StateError::LockBusy {
            path: "/tmp/state/locks/maintenance.lock".into(),
            holder_pid: Some(4242),
        });
        let mut report = reconcile(None);
        report.deep.error_code = Some(error.code());
        report.deep.error = Some(error.to_string());
        cmd::reconcile::reply(out, &report)
    });
    case(seen, "update", "update", 0, |out| {
        out.plain(
            &UpdateReport {
                outcome: Publication::Published,
                dataset_sha256: hex('d'),
                prior: Some(hex('c')),
                countries: Some(251),
                v4_ranges: Some(600_000),
                v6_ranges: Some(810_000),
                source_url: Some("https://example.invalid/dbip.mmdb.gz".into()),
                steps: vec![StepReport {
                    name: "fetch".into(),
                    ok: true,
                    duration_ms: 2000,
                }],
                reconcile: Some(reconcile(None)),
            },
            ExitStatus::Success,
        )
    });
    case(seen, "admin-boot-restore", "admin boot-restore", 0, |out| {
        out.plain(
            &BootReport {
                mode: ApplyMode::Rescue,
                degraded: true,
                detail: "dataset missing".into(),
                apply: None,
                ssh_ports: vec![22, 2222],
            },
            ExitStatus::Success,
        )
    });
    case(
        seen,
        "admin-recover-publication",
        "admin recover-publication",
        0,
        |out| {
            out.plain(
                &RecoverReport {
                    journal: JournalRecovery::RolledForward,
                    catalog_rewritten: true,
                },
                ExitStatus::Success,
            )
        },
    );
    case(
        seen,
        "admin-remove-legacy-logging",
        "admin remove-legacy-logging",
        0,
        |out| {
            out.plain(
                &LegacyLoggingReport {
                    files: vec![
                        LegacyFile {
                            path: "/etc/syslog-ng/conf.d/10-nft-geoblock.conf".into(),
                            outcome: LegacyOutcome::Removed,
                            reason: None,
                        },
                        LegacyFile {
                            path: "/etc/logrotate.d/nft-geoblock".into(),
                            outcome: LegacyOutcome::Kept,
                            reason: Some(
                                "not a file nft-geoblock installed (no contract header)".into(),
                            ),
                        },
                    ],
                    reloaded: vec!["syslog-ng@default.service".into()],
                    reload_errors: vec![],
                },
                ExitStatus::Success,
            )
        },
    );
    case(seen, "admin-migrate-db", "admin migrate-db", 0, |out| {
        out.plain(
            &MigrateDbReport {
                legacy_tables: vec!["ledger".into()],
                dropped_legacy: false,
                protected_added: vec![cc("KR")],
            },
            ExitStatus::Success,
        )
    });
    case(seen, "admin-install", "admin install", 0, |out| {
        let file = |path: &str, kind, action, target: Option<&str>| InstallFile {
            path: path.into(),
            kind,
            action,
            target: target.map(str::to_owned),
        };
        let release = "b".repeat(64);
        cmd::admin::install_reply(
            out,
            &InstallReport {
                dry_run: false,
                root: "/".into(),
                version: "1.2.3",
                release: hex('b'),
                replaced_release: Some("a".repeat(64)),
                files: vec![
                    file(
                        &format!("/usr/local/nft-geoblock/releases/{release}/bin/nft-geoblock"),
                        InstallKind::Binary,
                        InstallAction::Create,
                        None,
                    ),
                    file(
                        "/usr/local/nft-geoblock/current",
                        InstallKind::Link,
                        InstallAction::Replace,
                        Some(&format!("releases/{release}")),
                    ),
                    file(
                        "/usr/local/bin/nft-geoblock",
                        InstallKind::Link,
                        InstallAction::Unchanged,
                        Some("/usr/local/nft-geoblock/current/bin/nft-geoblock"),
                    ),
                    file(
                        "/etc/systemd/system/nft-geoblock-logd.service",
                        InstallKind::Unit,
                        InstallAction::Replace,
                        None,
                    ),
                    file(
                        "/etc/nft-geoblock/config.toml",
                        InstallKind::Config,
                        InstallAction::Keep,
                        None,
                    ),
                ],
                daemon_reload: true,
                restart_needed: vec!["nft-geoblock-logd.service".into()],
            },
        )
    });
    case(seen, "admin-probe-tcp", "admin probe-tcp", 0, |out| {
        out.plain(
            &ProbeResult {
                connected: true,
                banner: Some("SSH-2.0-OpenSSH_9.9".into()),
                matched: true,
                error: None,
                elapsed_ms: 3,
            },
            ExitStatus::Success,
        )
    });
    case(seen, "admin-foreign-view", "admin foreign-view", 0, |out| {
        out.plain(
            &ForeignView {
                tables: vec![ForeignTable {
                    family: "ip".into(),
                    name: "filter".into(),
                    sha256: hex('e'),
                    strict_sha256: Some(hex('d')),
                    text: "table ip filter {\n}\n".into(),
                }],
                digest: hex('f'),
                full_digest: hex('c'),
            },
            ExitStatus::Success,
        )
    });
}

#[test]
fn every_command_report_matches_its_goldens() {
    let mut seen = BTreeSet::new();
    policy_cases(&mut seen);
    read_cases(&mut seen);
    writer_cases(&mut seen);
    doctor_case(&mut seen);
    let documented: BTreeSet<&str> = nft_geoblock::cli::spec::COMMANDS
        .iter()
        .map(|spec| spec.name)
        // `logs` streams and `logd` runs until it is stopped: neither prints a document.
        .filter(|name| !["help", "schema", "logs", "logd"].contains(name))
        .collect();
    assert_eq!(seen, documented);
}

#[test]
fn error_envelopes_match_their_goldens() {
    let usage = CliError::usage(
        UsageCode::UnknownFlag,
        "unknown flag --bogus for nft-geoblock status",
    );
    let busy = CliError::Ops(geoblock_ops::OpsError::State(
        geoblock_state::StateError::LockBusy {
            path: "/tmp/state/locks/maintenance.lock".into(),
            holder_pid: Some(4242),
        },
    ));
    let saved = CliError::Ops(geoblock_ops::OpsError::SavedNotApplied {
        revision: 8,
        dataset_sha256: None,
        cause_code: geoblock_ops::Code::Kernel(geoblock_kernel::error::Code::ProgramFailed),
        cause: "nft exited with status 1".into(),
    });
    let lockout = CliError::Ops(geoblock_ops::OpsError::SshLockout {
        sessions: vec![geoblock_ops::LockedOutSession {
            address: "203.0.113.5".into(),
            country: Some(cc("US")),
            log_prefix: Some("GEOBLOCK-DROP".into()),
        }],
        unread: None,
    });
    let config = CliError::Ops(geoblock_ops::OpsError::State(
        geoblock_state::StateError::InvalidConfig {
            path: "/etc/nft-geoblock/config.toml".into(),
            message: "protected_countries[0]: \"kr\" is not a country code (two upper-case \
                      letters, such as \"KR\")"
                .into(),
        },
    ));
    let mut text = String::new();
    for (command, error, exit) in [
        ("status", &usage, 2),
        ("allow", &busy, 4),
        ("block", &saved, 5),
        ("block-all", &lockout, 6),
        ("status", &config, 1),
    ] {
        assert_eq!(error.exit().code(), exit);
        text.push_str(&output::failure(command, error));
        text.push('\n');
        text.push_str(&output::error_text(error));
        text.push('\n');
    }
    compare("errors.txt", &text);
}

fn doctor_case(seen: &mut BTreeSet<&'static str>) {
    let report: geoblock_ops::DoctorReport = doctor_report();
    case(seen, "doctor", "doctor", 3, |out| {
        cmd::doctor::reply(out, &report)
    });
}

fn doctor_report() -> geoblock_ops::DoctorReport {
    use geoblock_ops::{
        ConfigSection, DatabaseSection, DatasetSection, DoctorReport, FileFacts,
        ForeignTablesSection, HooksSection, KernelSection, LockSection, LogPipelineSection,
        OperationsSection, PathEntry, PathsSection, PerFamily, PolicySection, SessionVerdict,
        SshSection, UnitsSection, VersionSection,
    };
    let file = |name: &str, path: &str| FileFacts {
        name: name.into(),
        path: path.into(),
        exists: false,
        size: None,
        mtime: None,
    };
    DoctorReport {
        ok: false,
        problems: vec![
            Problem {
                code: "kernel_drift".into(),
                severity: Severity::Error,
                message: "the owned table differs from the recorded fingerprint".into(),
            },
            Problem {
                code: "ssh_session_blocked".into(),
                severity: Severity::Warning,
                message: "a live SSH session comes from 203.0.113.5 (US); the policy drops new \
                          connections from there"
                    .into(),
            },
        ],
        version: VersionSection {
            ok: true,
            error: None,
            version: "5.0.1".into(),
            layout: 1,
            toolchain: "1.100.1".into(),
        },
        config: ConfigSection {
            ok: true,
            error: None,
            file: Some("/etc/nft-geoblock/config.toml".into()),
            protected_countries: vec![cc("KR")],
        },
        paths: PathsSection {
            ok: true,
            error: None,
            paths: vec![PathEntry {
                name: "var_dir".into(),
                path: "/tmp/state".into(),
                exists: true,
            }],
        },
        database: DatabaseSection {
            ok: true,
            error: None,
            path: "/tmp/state/rules.db".into(),
            revision: Some(7),
            countries: Some(3),
            policies: Some(3),
            overrides: Some(0),
            integrity: Some("ok".into()),
        },
        dataset: DatasetSection {
            ok: true,
            error: None,
            sha256: Some(hex('d')),
            published_at: Some(at(1_790_000_000)),
            age_seconds: Some(3600),
            source_url: None,
            countries: Some(3),
            v4_ranges: Some(4),
            v6_ranges: Some(2),
            journal_pending: false,
            catalog_bound: Some(true),
        },
        policy: PolicySection {
            ok: true,
            error: None,
            countries: 3,
            allowed: 2,
            blocked: 1,
            overrides_active: 0,
            default_verdict: Some(Verdict::Drop),
            desired_hash: Some(hex('b')),
        },
        kernel: KernelSection {
            ok: false,
            error: None,
            state: KernelState::Drift,
            detail: "fingerprint differs".into(),
            markers: None,
            fingerprint_recorded: Some(hex('1')),
            fingerprint_observed: Some(hex('2')),
            genid_recorded: Some(10),
            genid_observed: Some(11),
            counts_recorded: BTreeMap::from([(SetName::Src4, 4)]),
            counts_observed: BTreeMap::from([(SetName::Src4, 4)]),
            proof_at: Some(at(1_790_000_000)),
            proof_age_seconds: Some(60.5),
            deep_at: None,
            policy_matches_desired: Some(true),
            settings_match_desired: Some(true),
            last_error: Some("kernel firewall is drift: fingerprint differs".into()),
            deep: None,
        },
        hooks: HooksSection {
            ok: true,
            error: None,
            input_hooks: vec![],
            owned_priority: Some(-5),
            filter_input_rules: PerFamily::default(),
        },
        foreign_tables: ForeignTablesSection {
            ok: true,
            error: None,
            digest: Some(hex('f')),
            tables: vec![],
        },
        lock: LockSection {
            ok: true,
            error: None,
            held: false,
            owner: None,
        },
        units: UnitsSection {
            ok: true,
            error: None,
            units: vec![],
        },
        ssh: SshSection {
            ok: true,
            error: None,
            ports: vec![22],
            sessions: vec![
                SessionVerdict {
                    address: "192.0.2.57".into(),
                    country: Some(cc("KR")),
                    verdict: Verdict::Accept,
                },
                SessionVerdict {
                    address: "203.0.113.5".into(),
                    country: Some(cc("US")),
                    verdict: Verdict::Drop,
                },
            ],
            sessions_error: None,
        },
        log_pipeline: LogPipelineSection {
            ok: true,
            error: None,
            files: vec![
                file("drop_log", "/tmp/logs/drop.jsonl"),
                file("access_log", "/tmp/logs/access.jsonl"),
                file("ops_log", "/tmp/logs/ops.jsonl"),
                file("update_log", "/tmp/logs/update.jsonl"),
            ],
            nflog_group: 4237,
            accept_log_rate: "unlimited".into(),
            drop_log_rate: "30/min".into(),
            legacy_configs: vec!["/etc/logrotate.d/nft-geoblock".into()],
        },
        operations: OperationsSection {
            ok: true,
            error: None,
            events: vec![],
        },
    }
}
