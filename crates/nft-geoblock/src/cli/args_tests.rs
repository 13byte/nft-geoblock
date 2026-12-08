//! Contract: table-driven tests of the argument parser: every command, flag order, global
//! flags in any position, help forms, and every usage error code.
//! Must not: touch files or the environment.

use std::ffi::OsString;

use geoblock_core::action::{Action, RuleKind, Verdict};
use geoblock_core::country::CountryCode;
use geoblock_core::duration::DurationSpec;
use geoblock_core::error::Code as CoreCode;
use geoblock_ops::{Code as OpsCode, InstallOptions, PolicyRequest};

use crate::cli::args::parse;
use crate::cli::command::{Command, GlobalOptions, Invocation};
use crate::cli::spec::COMMANDS;
use crate::error::{Code, UsageCode};
use crate::logs::{Filter, LogsOptions, Stream, StreamSelect};

fn args(line: &str) -> Vec<OsString> {
    line.split_whitespace().map(OsString::from).collect()
}

fn ok(line: &str) -> Invocation {
    match parse(args(line)) {
        Ok(invocation) => invocation,
        Err(failure) => panic!("{line}: {}", failure.error),
    }
}

fn command(line: &str) -> Command {
    ok(line).command
}

fn code(line: &str) -> (Code, bool, &'static str) {
    match parse(args(line)) {
        Ok(invocation) => panic!("{line}: parsed as {invocation:?}"),
        Err(failure) => (failure.error.code(), failure.json, failure.command),
    }
}

fn policy(request: PolicyRequest) -> Command {
    Command::Policy {
        request,
        allow_lockout: false,
    }
}

fn cc(text: &str) -> CountryCode {
    CountryCode::from_canonical(text).unwrap()
}

#[test]
fn every_command_parses_with_its_minimal_arguments() {
    let table: Vec<(&str, Command)> = vec![
        ("status", Command::Status),
        ("doctor", Command::Doctor { deep: false }),
        ("doctor --deep", Command::Doctor { deep: true }),
        (
            "list",
            Command::List {
                filter: None,
                action: None,
                kind: None,
            },
        ),
        (
            "list --kind override --action block --filter kor",
            Command::List {
                filter: Some("kor".into()),
                action: Some(Action::Block),
                kind: Some(RuleKind::Override),
            },
        ),
        (
            "allow us",
            policy(PolicyRequest::Allow {
                country: cc("US"),
                duration: None,
                reason: String::new(),
            }),
        ),
        (
            "allow --duration 2h US --reason travel",
            policy(PolicyRequest::Allow {
                country: cc("US"),
                duration: Some(DurationSpec { seconds: 7200 }),
                reason: "travel".into(),
            }),
        ),
        (
            "block CN --duration=1w",
            policy(PolicyRequest::Block {
                country: cc("CN"),
                duration: Some(DurationSpec { seconds: 604_800 }),
                reason: String::new(),
            }),
        ),
        (
            "remove DE --keep-overrides",
            policy(PolicyRequest::Remove {
                country: cc("DE"),
                keep_overrides: true,
            }),
        ),
        ("allow-all", policy(PolicyRequest::AllowAll)),
        (
            "block-all",
            policy(PolicyRequest::BlockAll { except: vec![] }),
        ),
        (
            "block-all --except us --except DE",
            policy(PolicyRequest::BlockAll {
                except: vec![cc("US"), cc("DE")],
            }),
        ),
        (
            "explain 2001:db8::1",
            Command::Explain {
                address: "2001:db8::1".into(),
            },
        ),
        ("counters --nonzero", Command::Counters { nonzero: true }),
        (
            "render",
            Command::Render {
                include_script: false,
            },
        ),
        (
            "render --include-script",
            Command::Render {
                include_script: true,
            },
        ),
        ("check", Command::Check),
        (
            "reconcile --force-full --deep",
            Command::Reconcile {
                deep: true,
                force_full: true,
                allow_lockout: false,
            },
        ),
        (
            "reconcile --allow-lockout",
            Command::Reconcile {
                deep: false,
                force_full: false,
                allow_lockout: true,
            },
        ),
        (
            "update --no-apply --url http://192.0.2.1/x.mmdb.gz",
            Command::Update {
                apply: false,
                allow_lockout: false,
                url: Some("http://192.0.2.1/x.mmdb.gz".into()),
            },
        ),
        (
            "update --allow-lockout",
            Command::Update {
                apply: true,
                allow_lockout: true,
                url: None,
            },
        ),
        ("config", Command::Config),
        (
            "block-all --except us --allow-lockout",
            Command::Policy {
                request: PolicyRequest::BlockAll {
                    except: vec![cc("US")],
                },
                allow_lockout: true,
            },
        ),
        (
            // Whether a country is protected is the configuration's to say, not the parser's.
            "block KR --allow-lockout",
            Command::Policy {
                request: PolicyRequest::Block {
                    country: cc("KR"),
                    duration: None,
                    reason: String::new(),
                },
                allow_lockout: true,
            },
        ),
        ("logs", Command::Logs(LogsOptions::default())),
        ("logd", Command::Logd),
        (
            "logs --stream update",
            Command::Logs(LogsOptions {
                streams: StreamSelect::One(Stream::Update),
                ..LogsOptions::default()
            }),
        ),
        (
            "logs --stream drop --lines 0 --follow --country cn --verdict drop --src 198.51. --since-start",
            Command::Logs(LogsOptions {
                streams: StreamSelect::One(Stream::Drop),
                lines: 0,
                follow: true,
                since_start: true,
                filter: Filter {
                    country: Some(cc("CN")),
                    verdict: Some(Verdict::Drop),
                    src: Some("198.51.".into()),
                },
            }),
        ),
        ("schema --markdown", Command::Schema { markdown: true }),
        ("version", Command::Version),
        ("help", Command::Help { topic: None }),
        ("admin boot-restore", Command::AdminBootRestore),
        (
            "admin recover-publication",
            Command::AdminRecoverPublication,
        ),
        (
            "admin remove-legacy-logging",
            Command::AdminRemoveLegacyLogging,
        ),
        (
            "admin migrate-db --database /tmp/x.db --drop-legacy",
            Command::AdminMigrateDb {
                database: Some("/tmp/x.db".into()),
                drop_legacy: true,
            },
        ),
        (
            "admin probe-tcp --target 192.0.2.1:22",
            Command::AdminProbeTcp {
                target: "192.0.2.1:22".parse().unwrap(),
                source: None,
                timeout_ms: 3000,
                expect_prefix: None,
            },
        ),
        (
            "admin probe-tcp --target [2001:db8::1]:22 --source 2001:db8::2 --timeout-ms 250 --expect-prefix SSH-",
            Command::AdminProbeTcp {
                target: "[2001:db8::1]:22".parse().unwrap(),
                source: Some("2001:db8::2".parse().unwrap()),
                timeout_ms: 250,
                expect_prefix: Some("SSH-".into()),
            },
        ),
        (
            "admin foreign-view --elements",
            Command::AdminForeignView { elements: true },
        ),
        (
            "admin install",
            Command::AdminInstall(InstallOptions {
                root: "/".into(),
                dry_run: false,
                reload: true,
            }),
        ),
        (
            "admin install --dry-run --root /mnt/image",
            Command::AdminInstall(InstallOptions {
                root: "/mnt/image".into(),
                dry_run: true,
                reload: false,
            }),
        ),
        (
            // Naming / is still a tree nobody asked systemd about (an image being built).
            "admin install --root /",
            Command::AdminInstall(InstallOptions {
                root: "/".into(),
                dry_run: false,
                reload: false,
            }),
        ),
    ];
    for (line, expected) in table {
        assert_eq!(command(line), expected, "{line}");
    }
}

/// A valid invocation of every documented command, built from the spec alone.
fn minimal(name: &str) -> String {
    let extra = match name {
        "allow" | "block" | "remove" => " FR",
        "explain" => " 192.0.2.1",
        "admin probe-tcp" => " --target 192.0.2.1:22",
        _ => "",
    };
    format!("{name}{extra}")
}

#[test]
fn every_documented_flag_is_accepted_and_global_flags_go_anywhere() {
    for spec in COMMANDS {
        for flag in spec.flags {
            if minimal(spec.name).contains(flag.name) {
                continue;
            }
            let value = match (spec.name, flag.name) {
                (_, "--duration") => " 1h",
                (_, "--reason") => " x --duration 1h",
                (_, "--except" | "--country") => " US",
                ("list", "--action") => " allow",
                ("list", "--kind") => " permanent",
                ("logs", "--stream") => " ops",
                ("logs", "--lines" | "--timeout-ms") | ("admin probe-tcp", "--timeout-ms") => " 5",
                ("logs", "--verdict") => " accept",
                ("admin probe-tcp", "--target") => " 192.0.2.1:22",
                ("admin probe-tcp", "--source") => " 192.0.2.2",
                ("admin install", "--root") => " /mnt/image",
                (_, _) if flag.value.is_some() => " x",
                (_, _) => "",
            };
            let line = format!("{} {}{value}", minimal(spec.name), flag.name);
            assert_eq!(ok(&line).spec.name, spec.name, "{line}");
            let globals = ok(&format!("--json {line}")).globals;
            assert_eq!(globals, GlobalOptions { json: true });
        }
    }
}

#[test]
fn help_forms_print_help() {
    for (line, topic) in [
        ("", None),
        ("--help", None),
        ("-h", None),
        ("help", None),
        ("--json help", None),
        ("help allow", Some("allow")),
        ("allow --help", Some("allow")),
        ("allow -h", Some("allow")),
        ("block KR --help", Some("block")),
        ("help admin", Some("admin")),
        ("admin --help", Some("admin")),
        ("help admin probe-tcp", Some("admin probe-tcp")),
        ("admin probe-tcp --help", Some("admin probe-tcp")),
        ("admin foreign-view -h", Some("admin foreign-view")),
    ] {
        assert_eq!(command(line), Command::Help { topic }, "{line:?}");
    }
}

#[test]
fn usage_errors_have_stable_codes() {
    for (line, expected) in [
        ("nosuch", Code::Usage(UsageCode::UnknownCommand)),
        ("help nosuch", Code::Usage(UsageCode::UnknownCommand)),
        ("admin nosuch", Code::Usage(UsageCode::UnknownCommand)),
        ("admin", Code::Usage(UsageCode::MissingArgument)),
        ("--bogus status", Code::Usage(UsageCode::UnknownFlag)),
        ("status --bogus", Code::Usage(UsageCode::UnknownFlag)),
        ("status -x", Code::Usage(UsageCode::UnknownFlag)),
        (
            "doctor --deep=yes",
            Code::Usage(UsageCode::UnexpectedArgument),
        ),
        ("status extra", Code::Usage(UsageCode::UnexpectedArgument)),
        ("allow", Code::Usage(UsageCode::MissingArgument)),
        ("allow US DE", Code::Usage(UsageCode::UnexpectedArgument)),
        (
            "allow US --duration",
            Code::Usage(UsageCode::MissingArgument),
        ),
        (
            "allow US --reason travel",
            Code::Usage(UsageCode::MissingArgument),
        ),
        (
            "block CN --reason travel",
            Code::Usage(UsageCode::MissingArgument),
        ),
        (
            "allow US --duration 1h --duration 2h",
            Code::Usage(UsageCode::UnexpectedArgument),
        ),
        // Every change replaces the table: there is one script, and no flag to choose one.
        ("render --full", Code::Usage(UsageCode::UnknownFlag)),
        ("render --policy", Code::Usage(UsageCode::UnknownFlag)),
        ("logd --group 7", Code::Usage(UsageCode::UnknownFlag)),
        ("logs --stream nope", Code::Usage(UsageCode::InvalidValue)),
        ("logs --lines -1", Code::Usage(UsageCode::InvalidValue)),
        ("logs --verdict maybe", Code::Usage(UsageCode::InvalidValue)),
        ("admin probe-tcp", Code::Usage(UsageCode::MissingArgument)),
        (
            "admin probe-tcp --target 192.0.2.1",
            Code::Usage(UsageCode::InvalidValue),
        ),
        (
            "admin probe-tcp --target 192.0.2.1:22 --timeout-ms 0",
            Code::Usage(UsageCode::InvalidValue),
        ),
        (
            "admin probe-tcp --target 192.0.2.1:22 --source host",
            Code::Usage(UsageCode::InvalidValue),
        ),
        ("admin probe-tcp", Code::Usage(UsageCode::MissingArgument)),
        ("list --kind other", Code::Usage(UsageCode::InvalidValue)),
        (
            "admin install --root image",
            Code::Usage(UsageCode::InvalidValue),
        ),
        (
            "admin install /mnt",
            Code::Usage(UsageCode::UnexpectedArgument),
        ),
        // Validation through the geoblock-core types, before any state is touched.
        (
            "allow ZZZ",
            Code::Ops(OpsCode::Core(CoreCode::InvalidCountryCode)),
        ),
        (
            "allow US --duration 0m",
            Code::Ops(OpsCode::Core(CoreCode::InvalidDuration)),
        ),
        (
            "allow US --duration 5y",
            Code::Ops(OpsCode::Core(CoreCode::InvalidDuration)),
        ),
        (
            "allow US --duration 999999999w",
            Code::Ops(OpsCode::Core(CoreCode::DurationOutOfRange)),
        ),
        (
            "block-all --except KOR",
            Code::Ops(OpsCode::Core(CoreCode::InvalidCountryCode)),
        ),
        (
            "logs --country 12",
            Code::Ops(OpsCode::Core(CoreCode::InvalidCountryCode)),
        ),
        (
            "list --action deny",
            Code::Ops(OpsCode::Core(CoreCode::InvalidAction)),
        ),
    ] {
        assert_eq!(code(line).0, expected, "{line}");
    }
}

#[test]
fn failures_know_json_mode_and_the_command() {
    assert_eq!(
        code("nosuch --json"),
        (Code::Usage(UsageCode::UnknownCommand), true, "nft-geoblock")
    );
    assert_eq!(
        code("--json allow"),
        (Code::Usage(UsageCode::MissingArgument), true, "allow")
    );
    assert_eq!(
        code("block ZZZ"),
        (
            Code::Ops(OpsCode::Core(CoreCode::InvalidCountryCode)),
            false,
            "block"
        )
    );
    assert_eq!(
        code("admin probe-tcp --json"),
        (
            Code::Usage(UsageCode::MissingArgument),
            true,
            "admin probe-tcp"
        )
    );
    // After `--` the word is a value, not the flag.
    assert_eq!(
        code("status -- --json"),
        (Code::Usage(UsageCode::UnexpectedArgument), false, "status")
    );
}
