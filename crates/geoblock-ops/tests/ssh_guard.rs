//! Contract: the SSH pre-check of every writer, without a kernel: a policy change, a first
//! apply and the first apply of other protected countries are refused (`ssh_lockout`) while a
//! live SSH session comes from a source the new table would drop, nothing is stored or applied
//! then, and `--allow-lockout` (`allow_lockout`) waives it. The answer is the same from the
//! country index file and from the ranges; the ranges are not read while the index is intact,
//! and are when it is missing, damaged or cannot stand for them; when neither can be used the
//! request fails and stores nothing. `doctor` shows the sessions with their verdicts, and says
//! so when they cannot be looked up.
//! Inputs: a temporary state directory with a published dataset, a private proc directory
//! holding the "live sessions" (`geoblock_kernel::sessions::fixture`), `nft` and `sshd`
//! replaced by `/bin/false`: an apply that is not refused fails at `nft`, so a request that
//! passed the check ends as `saved_not_applied` and a reconcile as `program_failed`.
//! Outputs: assertions on the error codes and on what the store holds.
//! Must not: write outside the temporary directory, read the real `/proc` or run a
//! kernel-changing program.

#![expect(
    clippy::unwrap_used,
    clippy::panic,
    reason = "the setup helpers and the assertions fail the test on any error"
)]

mod common;

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use common::{TempDir, now, publish_dataset, state_ctx, write_program};
use geoblock_core::action::{Action, Verdict};
use geoblock_core::canon::Sha256Hex;
use geoblock_core::country::CountryCode;
use geoblock_core::script::LAYOUT_VERSION;
use geoblock_kernel::sessions::SshSession;
use geoblock_kernel::sessions::fixture::write_live;
use geoblock_ops::{
    Ctx, OpsError, PolicyRequest, ReconcileOptions, Severity, apply_request, doctor, reconcile,
    update,
};
use geoblock_state::oplog::OpEvent;
use geoblock_state::runtime::{ACTIVE_POLICY_HASH, NFT_PROOF, NftProof};
use geoblock_state::{OpLog, Store};

/// The host's own address in every fixture session.
const HOST: &str = "198.18.0.1";
const KR_SOURCE: &str = "192.0.2.57";
const US_SOURCE: &str = "203.0.113.5";
const JP_SOURCE: &str = "2001:db8:4::9";
/// In no country of the dataset.
const NOWHERE: &str = "198.18.200.1";

struct State {
    _dir: TempDir,
    ctx: Ctx,
}

fn cc(text: &str) -> CountryCode {
    CountryCode::from_canonical(text).unwrap()
}

impl State {
    /// A database and a published dataset of KR, US, JP and DE; `extra` variables on top.
    fn new(label: &str, extra: &[(&str, &str)]) -> State {
        let dir = TempDir::new(&format!("ssh-guard-{label}"));
        let ctx = state_ctx(
            &dir.0.join("var"),
            &dir.0.join("proc"),
            Path::new("/bin/false"),
            extra,
        );
        publish_dataset(
            &ctx,
            &[
                ("KR", "192.0.2.0/24", "2001:db8:1::/48"),
                ("US", "203.0.113.0/24", "2001:db8:3::/48"),
                ("JP", "198.51.100.0/24", "2001:db8:4::/48"),
                ("DE", "198.18.7.0/24", "2001:db8:2::/48"),
            ],
            "fixture",
            "a",
            now(),
        );
        State { _dir: dir, ctx }
    }

    /// Make exactly these sources the live SSH sessions of the host.
    fn sessions(&self, sources: &[&str]) {
        let proc_dir = &self.ctx.settings.proc_dir;
        let _ = std::fs::remove_dir_all(proc_dir);
        let sessions: Vec<SshSession> = sources
            .iter()
            .zip(50_000_u16..)
            .map(|(source, port)| {
                let client: IpAddr = source.parse().unwrap();
                let server: IpAddr = if client.is_ipv6() {
                    "2001:db8:ffff::1"
                } else {
                    HOST
                }
                .parse()
                .unwrap();
                SshSession {
                    client,
                    client_port: port,
                    server,
                    server_port: 22,
                }
            })
            .collect();
        write_live(proc_dir, &sessions).unwrap();
    }

    /// The path of a file of the active bundle.
    fn bundle(&self, file: &str) -> PathBuf {
        self.ctx.settings.dataset_current.join(file)
    }

    fn store(&self) -> Store {
        Store::open(&self.ctx.settings).unwrap()
    }

    /// Record that a table was applied on this host before.
    fn applied_before(&self) {
        let hash = "b".repeat(64);
        self.store()
            .runtime_set(ACTIVE_POLICY_HASH, &hash, now())
            .unwrap();
    }

    fn request(&self, request: &PolicyRequest, allow_lockout: bool) -> Result<(), OpsError> {
        let mut oplog = OpLog::start(&self.ctx.settings, "request");
        let result = apply_request(&self.ctx, &mut oplog, request, allow_lockout, now());
        oplog.finish(result.is_ok(), None);
        result.map(|_| ())
    }

    fn reconcile(&self, allow_lockout: bool) -> OpsError {
        let mut oplog = OpLog::start(&self.ctx.settings, "reconcile");
        let options = ReconcileOptions {
            allow_lockout,
            ..ReconcileOptions::default()
        };
        let error = reconcile(&self.ctx, &mut oplog, options, now()).unwrap_err();
        oplog.finish(false, None);
        error
    }
}

fn allow(code: &str) -> PolicyRequest {
    PolicyRequest::Allow {
        country: cc(code),
        duration: None,
        reason: String::new(),
    }
}

fn block(code: &str) -> PolicyRequest {
    PolicyRequest::Block {
        country: cc(code),
        duration: None,
        reason: String::new(),
    }
}

fn code(result: &Result<(), OpsError>) -> &'static str {
    result
        .as_ref()
        .map_or_else(|e| e.code().as_str(), |()| "ok")
}

/// The addresses a lockout refusal names.
fn refused(result: &Result<(), OpsError>) -> Vec<(String, Option<CountryCode>)> {
    match result {
        Err(OpsError::SshLockout { sessions, .. }) => sessions
            .iter()
            .map(|session| (session.address.clone(), session.country))
            .collect(),
        other => panic!("expected ssh_lockout, got {other:?}"),
    }
}

/// The request passed the check: it was stored, and only the fake `nft` stopped it.
const PASSED: &str = "saved_not_applied";

#[test]
fn the_first_policy_command_is_refused_until_it_allows_the_operators_country() {
    let state = State::new("first-command", &[]);
    state.sessions(&[US_SOURCE]);
    let before = state.store().snapshot().unwrap();

    // Nothing is filtered yet; any first command would create the table that drops US.
    let result = state.request(&allow("JP"), false);
    assert_eq!(
        refused(&result),
        [(US_SOURCE.to_owned(), Some(cc("US")))],
        "{result:?}"
    );
    let text = result.unwrap_err().to_string();
    assert!(text.contains("nft-geoblock allow US"), "{text}");
    assert!(text.contains("--allow-lockout"), "{text}");
    for request in [
        block("DE"),
        PolicyRequest::BlockAll {
            except: vec![cc("JP")],
        },
        PolicyRequest::Remove {
            country: cc("JP"),
            keep_overrides: false,
        },
    ] {
        assert_eq!(code(&state.request(&request, false)), "ssh_lockout");
    }
    assert_eq!(
        state.store().snapshot().unwrap(),
        before,
        "a refused request stores nothing and does not move the revision"
    );

    // The command the refusal names passes, and so does one that keeps US allowed.
    assert_eq!(code(&state.request(&allow("US"), false)), PASSED);
    let except_us = PolicyRequest::BlockAll {
        except: vec![cc("US")],
    };
    assert_eq!(code(&state.request(&except_us, false)), PASSED);
    assert_eq!(
        code(&state.request(&PolicyRequest::AllowAll, false)),
        PASSED
    );
    assert_eq!(
        state.store().snapshot().unwrap().policies.get(&cc("US")),
        Some(&Action::Allow)
    );
}

#[test]
fn a_change_is_refused_only_when_it_is_what_shuts_the_session_out() {
    let state = State::new("change", &[]);
    state.sessions(&[US_SOURCE, KR_SOURCE]);
    assert_eq!(code(&state.request(&allow("US"), false)), PASSED);
    state.applied_before();

    // US is allowed and in force: every way of blocking it is refused, naming only US.
    for request in [
        block("US"),
        PolicyRequest::Block {
            country: cc("US"),
            duration: Some(geoblock_core::duration::DurationSpec { seconds: 3600 }),
            reason: String::new(),
        },
        PolicyRequest::Remove {
            country: cc("US"),
            keep_overrides: false,
        },
        PolicyRequest::BlockAll { except: vec![] },
    ] {
        let result = state.request(&request, false);
        assert_eq!(
            refused(&result),
            [(US_SOURCE.to_owned(), Some(cc("US")))],
            "{request:?}"
        );
    }
    // A change that leaves US alone is not held back.
    assert_eq!(code(&state.request(&allow("JP"), false)), PASSED);
    assert_eq!(code(&state.request(&block("DE"), false)), PASSED);

    // The operator insists: stored. Whether the kernel drops US by now cannot be read here
    // (`nft` is `/bin/false`), and what is stored does not prove it: later changes are refused,
    // and say why.
    assert_eq!(code(&state.request(&block("US"), true)), PASSED);
    let before = state.store().snapshot().unwrap();
    assert_eq!(before.policies.get(&cc("US")), Some(&Action::Block));
    for request in [block("JP"), allow("DE")] {
        let result = state.request(&request, false);
        assert_eq!(refused(&result), [(US_SOURCE.to_owned(), Some(cc("US")))]);
        let text = result.unwrap_err().to_string();
        assert!(
            text.contains("The table in force could not be read"),
            "{text}"
        );
        assert!(text.contains("/bin/false"), "the cause is named: {text}");
    }
    assert_eq!(state.store().snapshot().unwrap(), before);
    // Both ways out stay open, and a change that shuts nobody out never asks the kernel.
    assert_eq!(code(&state.request(&allow("DE"), true)), PASSED);
    assert_eq!(code(&state.request(&allow("US"), false)), PASSED);
    assert_eq!(code(&state.request(&block("JP"), false)), PASSED);
}

/// An `nft` whose table has the handle in the file `table` (no file: no table), drops by default
/// and holds no address: `get element` runs the file `during`, then answers as nft 1.1.7 does for
/// an absent element, which is also its answer for any address when the table goes away after
/// nft has read its cache (seen by stopping it before the request). The file `handles` runs
/// after a listing with handles.
const TABLE_NFT: &str = r##"#!/bin/sh
cd "${0%/*}" || exit 1
case "$*" in
*"list table inet geoblock")
    [ -e broken ] && { echo "Error: broken" >&2; exit 1; }
    [ -e table ] || { . ./handles; printf 'Error: No such file or directory\nlist table inet geoblock\n' >&2; exit 1; }
    case " $* " in *" -a "*) echo "# handle $(cat table)" ;; esac
    cat listing
    case " $* " in *" -a "*) . ./handles ;; esac ;;
"get element inet geoblock "*)
    . ./during
    printf 'Error: Could not process rule: No such file or directory\n%s\n' "$*" >&2
    exit 1 ;;
*) exit 1 ;;
esac
"##;

#[test]
fn an_absent_element_counts_only_in_a_table_that_stayed() {
    let dir = TempDir::new("ssh-guard-moving-nft");
    let nft = dir.0.join("nft");
    write_program(&nft, TABLE_NFT);
    let file = |name: &str, text: &str| std::fs::write(dir.0.join(name), text).unwrap();
    let hash = "b".repeat(64);
    file(
        "listing",
        &format!(
            "\t\tcounter drop comment \"nft-geoblock:policy={hash} family=4\"\n\
             \t\tcounter drop comment \"nft-geoblock:policy={hash} family=6\"\n\
             \t\taccept comment \"nft-geoblock:dataset={hash} layout={LAYOUT_VERSION}\"\n"
        ),
    );
    let state = State::new("moving", &[("GEOBLOCK_NFT", &nft.display().to_string())]);
    state.sessions(&[US_SOURCE, JP_SOURCE]);
    let shut_out = [
        (US_SOURCE.to_owned(), Some(cc("US"))),
        (JP_SOURCE.to_owned(), Some(cc("JP"))),
    ];

    // Both are dropped already, by a table that is the same before and after: nothing to refuse.
    file("table", "7");
    file("handles", ":\n");
    file("during", ":\n");
    assert_eq!(code(&state.request(&allow("DE"), false)), PASSED);

    // Without the table both are accepted; made again it is another one, whatever it holds; and
    // one that cannot be listed any more proves nothing.
    let before = state.store().snapshot().unwrap();
    for (during, cause) in [
        ("rm table\n", "it changed while it was read"),
        ("echo 8 > table\n", "it changed while it was read"),
        ("touch broken\n", "Error: broken"),
    ] {
        file("table", "7");
        file("during", during);
        let result = state.request(&block("DE"), false);
        assert_eq!(refused(&result), shut_out, "{during}");
        let text = result.unwrap_err().to_string();
        assert!(
            text.contains("The table in force could not be read") && text.contains(cause),
            "{text}"
        );
        assert_eq!(state.store().snapshot().unwrap(), before);
    }

    // No table, then one that is there for the listing only: none before and none after is not
    // a table that stayed.
    std::fs::remove_file(dir.0.join("broken")).unwrap();
    std::fs::remove_file(dir.0.join("table")).unwrap();
    file("handles", "echo 9 > table\n");
    file("during", "rm table\necho : > handles\n");
    let result = state.request(&block("DE"), false);
    assert_eq!(refused(&result), shut_out);
    assert_eq!(state.store().snapshot().unwrap(), before);
}

#[test]
fn sources_that_no_country_rule_decides_are_never_locked_out() {
    let state = State::new("exempt", &[]);
    // A private network, the loopback interface, the host's own address, the protected
    // country: accepted by every table.
    state.sessions(&["10.1.2.3", "127.0.0.1", HOST, "fd00::7", KR_SOURCE]);
    assert_eq!(code(&state.request(&block("US"), false)), PASSED);
    assert_eq!(
        code(&state.request(&PolicyRequest::BlockAll { except: vec![] }, false)),
        PASSED
    );

    // A source outside every country follows the default: dropped by a drop default (and it
    // has no country to allow), accepted by an accept default.
    state.sessions(&[NOWHERE, JP_SOURCE]);
    let result = state.request(&allow("JP"), false);
    assert_eq!(refused(&result), [(NOWHERE.to_owned(), None)], "{result:?}");
    let text = result.unwrap_err().to_string();
    assert!(text.contains("198.18.200.1 (no country)"), "{text}");
    assert!(!text.contains("nft-geoblock allow"), "{text}");
    assert_eq!(
        code(&state.request(&PolicyRequest::AllowAll, false)),
        PASSED
    );
    // IPv6 sources are judged like IPv4 ones.
    state.applied_before();
    let result = state.request(&block("JP"), false);
    assert_eq!(
        refused(&result),
        [(JP_SOURCE.to_owned(), Some(cc("JP")))],
        "{result:?}"
    );
}

#[test]
fn a_first_apply_by_reconcile_or_update_is_refused_and_a_later_one_never() {
    let state = State::new("reconcile", &[]);
    state.sessions(&[US_SOURCE]);
    // Fresh install: `reconcile` would create the table with the default policy (KR only).
    let error = state.reconcile(false);
    assert_eq!(error.code().as_str(), "ssh_lockout", "{error}");
    // The refusal is recorded like every failed reconcile.
    let last_error: Option<String> = state.store().runtime_get("last_error").unwrap();
    assert!(
        last_error
            .unwrap()
            .starts_with("refused: new SSH connections from 203.0.113.5")
    );
    // `update` reconciles the same way: an http:// source is refused before any download, and
    // the reconcile that keeps the firewall on the existing dataset is this first apply.
    let mut oplog = OpLog::start(&state.ctx.settings, "update");
    let refused_url = "http://example.invalid/x.mmdb.gz";
    let error = update(
        &state.ctx,
        &mut oplog,
        true,
        false,
        Some(refused_url),
        now(),
    )
    .unwrap_err();
    assert_eq!(error.code().as_str(), "fetch_url_refused", "{error}");
    let last_error: Option<String> = state.store().runtime_get("last_error").unwrap();
    assert!(
        last_error
            .unwrap()
            .starts_with("refused: new SSH connections")
    );
    drop(oplog);

    // Waived: the apply is attempted (and fails at the fake nft).
    assert_eq!(state.reconcile(true).code().as_str(), "program_failed");

    // Once a table was applied here, a reconcile never looks at who is logged in: an expired
    // rule, a new dataset or drift must be applied whatever sessions exist.
    state.applied_before();
    assert_eq!(state.reconcile(false).code().as_str(), "program_failed");
}

#[test]
fn the_first_apply_of_other_protected_countries_is_checked_again() {
    // The table in force was compiled for KR; the configuration now protects US instead.
    let state = State::new(
        "protected-change",
        &[("GEOBLOCK_PROTECTED_COUNTRIES", "US")],
    );
    state.applied_before();
    let sha = Sha256Hex::parse(&"a".repeat(64)).unwrap();
    let proof = NftProof {
        at: 1.0,
        genid: 1,
        boot_id: "not-this-boot".to_owned(),
        netns_inode: 1,
        dataset_sha256: sha.clone(),
        policy_hash: sha.clone(),
        fingerprint: sha,
        elements: BTreeMap::new(),
        kernel_counts: BTreeMap::new(),
        deep_at: None,
        layout: geoblock_core::script::LAYOUT_VERSION,
        logging: geoblock_core::rate::LogSettings::default().identity(),
        protected: None,
    };
    state.store().runtime_set(NFT_PROOF, &proof, now()).unwrap();

    // KR is an ordinary, blocked country now: a session from there would be locked out.
    state.sessions(&[KR_SOURCE, US_SOURCE]);
    let error = state.reconcile(false);
    match &error {
        OpsError::SshLockout { sessions, .. } => {
            assert_eq!(sessions.len(), 1, "{error}");
            assert_eq!(sessions[0].address, KR_SOURCE);
            assert_eq!(sessions[0].country, Some(cc("KR")));
            assert_eq!(sessions[0].log_prefix.as_deref(), Some("GEOBLOCK-DROP"));
        }
        other => panic!("expected ssh_lockout, got {other:?}"),
    }
    // A policy command is judged against the table in force too, not against the new
    // configuration: it would be the apply that shuts KR out.
    let before = state.store().snapshot().unwrap();
    let result = state.request(&allow("JP"), false);
    assert_eq!(
        refused(&result),
        [(KR_SOURCE.to_owned(), Some(cc("KR")))],
        "{result:?}"
    );
    assert_eq!(state.store().snapshot().unwrap(), before);
    // A session the table in force already shut out does not hold the change back: JP is
    // blocked under both protected sets.
    state.sessions(&[JP_SOURCE, US_SOURCE]);
    assert_eq!(state.reconcile(false).code().as_str(), "program_failed");
    // The timer and the boot unit see no session: a kernel that cannot be read holds nothing
    // back there.
    state.sessions(&[]);
    assert_eq!(state.reconcile(false).code().as_str(), "program_failed");
    // Allowing KR first is the way through; then only the fake nft stops the apply.
    state.sessions(&[KR_SOURCE, US_SOURCE]);
    assert_eq!(code(&state.request(&allow("KR"), false)), PASSED);
    assert_eq!(state.reconcile(false).code().as_str(), "program_failed");

    // A proof that already describes the configured set is no first apply.
    let state = State::new("protected-same", &[("GEOBLOCK_PROTECTED_COUNTRIES", "US")]);
    state.applied_before();
    let proof = NftProof {
        protected: Some(vec![cc("US")]),
        ..proof
    };
    state.store().runtime_set(NFT_PROOF, &proof, now()).unwrap();
    state.sessions(&[KR_SOURCE]);
    assert_eq!(state.reconcile(false).code().as_str(), "program_failed");
}

/// The table of 3.0 (or of the Python implementation) protects `KR`, and what it recorded is no
/// proof this version can read. An upgraded host whose new configuration protects US instead is
/// about to enforce that set for the first time.
#[test]
fn other_protected_countries_are_checked_after_an_upgrade_without_a_readable_proof() {
    let state = State::new(
        "protected-upgrade",
        &[("GEOBLOCK_PROTECTED_COUNTRIES", "US")],
    );
    state.applied_before();
    state
        .store()
        .runtime_set(NFT_PROOF, &serde_json::json!({"layout": 1}), now())
        .unwrap();
    state.sessions(&[KR_SOURCE, US_SOURCE]);
    let result = state.request(&allow("JP"), false);
    let reconciled = state.reconcile(false);
    assert_eq!(
        (code(&result), reconciled.code().as_str()),
        ("ssh_lockout", "ssh_lockout"),
        "a live session from KR is shut out unasked: {result:?}; {reconciled}"
    );
}

#[test]
fn the_check_gives_one_answer_from_the_index_and_from_the_ranges() {
    let state = State::new("source", &[]);
    let (index, ranges) = (
        state.bundle("country-index.bin"),
        state.bundle("country-ranges.json"),
    );
    let good_index = std::fs::read(&index).unwrap();
    let good_ranges = std::fs::read(&ranges).unwrap();
    // Every request is refused (a source in no country is dropped by all of them), so nothing
    // is stored and no apply writes the index again.
    let answers = || {
        let mut answers = Vec::new();
        for sources in [
            &[NOWHERE][..],
            &[NOWHERE, US_SOURCE, JP_SOURCE],
            &[NOWHERE, KR_SOURCE, "10.1.2.3", HOST, "2001:db8:ffff::9"],
        ] {
            state.sessions(sources);
            for request in [
                allow("US"),
                allow("JP"),
                PolicyRequest::BlockAll { except: vec![] },
                PolicyRequest::BlockAll {
                    except: vec![cc("US")],
                },
            ] {
                answers.push(refused(&state.request(&request, false)));
            }
            let ssh = doctor(&state.ctx, false, now()).ssh;
            assert_eq!(ssh.sessions_error, None);
            let sessions = ssh.sessions.into_iter();
            answers.push(
                sessions
                    .map(|s| (format!("{} {}", s.address, s.verdict.as_nft()), s.country))
                    .collect(),
            );
        }
        answers
    };
    let expected = answers();
    let locked_out = |source: &str, country| (source.to_owned(), country);
    assert_eq!(
        expected[6],
        [
            locked_out(NOWHERE, None),
            locked_out(US_SOURCE, Some(cc("US")))
        ]
    );
    assert_eq!(
        expected[7],
        [
            locked_out(NOWHERE, None),
            locked_out(US_SOURCE, Some(cc("US"))),
            locked_out(JP_SOURCE, Some(cc("JP")))
        ]
    );

    std::fs::write(&ranges, b"damaged").unwrap();
    assert_eq!(answers(), expected, "index only");
    std::fs::write(&ranges, &good_ranges).unwrap();
    std::fs::write(&index, &good_index[..good_index.len() - 1]).unwrap();
    assert_eq!(answers(), expected, "damaged index");
    std::fs::remove_file(&index).unwrap();
    assert_eq!(answers(), expected, "no index");
    assert!(!index.exists(), "a refused request writes nothing");

    // Neither can be used: an unanswered check is a refusal.
    std::fs::write(&ranges, b"damaged").unwrap();
    state.sessions(&[US_SOURCE]);
    let result = state.request(&allow("US"), false);
    assert_eq!(code(&result), "dataset_bundle_invalid");
    assert!(state.store().snapshot().unwrap().policies.is_empty());

    // With the index the whole command never needs the ranges: the check passes, the policy
    // is stored and its table compiled.
    std::fs::write(&index, &good_index).unwrap();
    assert_eq!(code(&state.request(&allow("US"), false)), PASSED);
    let log = std::fs::read_to_string(&state.ctx.settings.ops_log_file).unwrap();
    let steps: Vec<(String, bool)> = log
        .lines()
        .map(|line| serde_json::from_str::<OpEvent>(line).unwrap())
        .filter(|event| ["load_dataset", "compile", "render"].contains(&event.step.as_str()))
        .map(|event| {
            (
                format!("{} {}", event.step, event.detail["source"]),
                event.ok,
            )
        })
        .collect();
    assert_eq!(
        steps,
        [
            ("load_dataset \"index\"".to_owned(), true),
            ("compile null".to_owned(), true),
            ("render null".to_owned(), true)
        ]
    );
}

#[test]
fn a_dataset_whose_countries_overlap_is_looked_up_in_its_ranges() {
    let state = State::new("overlap", &[]);
    // CN lists a part of US and a part of KR; the index names CN for both.
    publish_dataset(
        &state.ctx,
        &[
            ("CN", "192.0.2.0/25", "2001:db8:3:8000::/49"),
            ("KR", "192.0.2.0/24", "2001:db8:1::/48"),
            ("US", "203.0.113.0/24", "2001:db8:3::/48"),
            ("DE", "198.18.7.0/24", "2001:db8:2::/48"),
        ],
        "fixture",
        "overlap",
        now(),
    );
    assert!(state.bundle("country-index.bin").exists());
    state.sessions(&[KR_SOURCE, "2001:db8:3:8000::5"]);
    // The protected country is asked first, whoever else lists the address.
    let result = state.request(&PolicyRequest::BlockAll { except: vec![] }, false);
    assert_eq!(
        refused(&result),
        [("2001:db8:3:8000::5".to_owned(), Some(cc("CN")))]
    );
    std::fs::write(state.bundle("country-ranges.json"), b"damaged").unwrap();
    let result = state.request(&allow("US"), false);
    assert_eq!(code(&result), "dataset_bundle_invalid");
}

#[test]
fn doctor_shows_every_session_with_its_verdict() {
    let state = State::new("doctor", &[]);
    state.sessions(&[US_SOURCE, KR_SOURCE, "10.1.2.3"]);
    let report = doctor(&state.ctx, false, now());
    let sessions: Vec<(&str, Option<CountryCode>, Verdict)> = report
        .ssh
        .sessions
        .iter()
        .map(|session| (session.address.as_str(), session.country, session.verdict))
        .collect();
    assert_eq!(
        sessions,
        [
            ("10.1.2.3", None, Verdict::Accept),
            (KR_SOURCE, Some(cc("KR")), Verdict::Accept),
            (US_SOURCE, Some(cc("US")), Verdict::Drop),
        ]
    );
    let blocked: Vec<&str> = report
        .problems
        .iter()
        .filter(|problem| problem.code == "ssh_session_blocked")
        .map(|problem| problem.message.as_str())
        .collect();
    assert_eq!(
        blocked,
        [
            "a live SSH session comes from 203.0.113.5 (US); the policy drops new connections \
          from there"
        ]
    );
    assert_eq!(report.config.protected_countries, [cc("KR")]);
    assert_eq!(report.config.file, None);

    // No session, no finding.
    state.sessions(&[]);
    let report = doctor(&state.ctx, false, now());
    assert!(report.ssh.sessions.is_empty());
    assert!(
        report
            .problems
            .iter()
            .all(|problem| problem.code != "ssh_session_blocked")
    );
}

#[test]
fn doctor_reports_sessions_it_cannot_look_up_in_a_damaged_dataset() {
    let dir = TempDir::new("ssh-guard-doctor-sshd");
    let sshd = dir.0.join("sshd");
    write_program(&sshd, "#!/bin/sh\necho 'port 22'\n");
    let sshd = sshd.display().to_string();
    let state = State::new("doctor-damaged", &[("GEOBLOCK_SSHD", &sshd)]);
    let unknown = || {
        let report = doctor(&state.ctx, false, now());
        assert!(report.policy.ok, "{:?}", report.policy.error);
        assert_eq!(report.ssh.ports, [22]);
        let problems: Vec<(Severity, String)> = report
            .problems
            .into_iter()
            .filter(|problem| problem.code == "ssh_sessions_unknown")
            .map(|problem| (problem.severity, problem.message))
            .collect();
        (report.ssh, problems)
    };

    state.sessions(&[US_SOURCE]);
    let (ssh, problems) = unknown();
    assert!(ssh.ok && ssh.sessions_error.is_none(), "{ssh:?}");
    assert_eq!(ssh.sessions.len(), 1);
    assert!(problems.is_empty(), "{problems:?}");

    // Damaged ranges next to an intact index: the lookup does not need them.
    std::fs::write(state.bundle("country-ranges.json"), b"damaged").unwrap();
    let (ssh, problems) = unknown();
    assert!(ssh.ok && ssh.sessions.len() == 1, "{ssh:?}");
    assert!(problems.is_empty(), "{problems:?}");

    // The metadata is intact, so there is a policy; the lookup has nothing left to read.
    std::fs::write(state.bundle("country-index.bin"), b"damaged").unwrap();
    let (ssh, problems) = unknown();
    assert!(!ssh.ok && ssh.error.is_none(), "{ssh:?}");
    assert!(ssh.sessions.is_empty(), "{ssh:?}");
    let cause = ssh.sessions_error.unwrap();
    // The very error a policy command fails with.
    let refused = state.request(&allow("US"), false);
    assert_eq!(code(&refused), "dataset_bundle_invalid");
    assert_eq!(
        cause,
        format!("dataset_bundle_invalid: {}", refused.unwrap_err())
    );
    assert_eq!(problems.len(), 1);
    assert_eq!(problems[0].0, Severity::Error);
    assert!(
        problems[0].1.contains("policy command") && problems[0].1.ends_with(&cause),
        "{problems:?}"
    );

    // A session that needs no lookup is judged without the ranges.
    state.sessions(&["10.1.2.3"]);
    let (ssh, problems) = unknown();
    assert!(ssh.ok && ssh.sessions.len() == 1, "{ssh:?}");
    assert!(problems.is_empty(), "{problems:?}");
}
