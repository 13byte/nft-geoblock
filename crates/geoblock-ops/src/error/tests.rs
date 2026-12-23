//! Contract: error codes, classes, details and messages, and the inner-code unwrapping.
use std::path::PathBuf;

use geoblock_core::canon::Sha256Hex;
use geoblock_core::country::{CountryCode, KR};
use geoblock_core::error::{Code as CoreCode, CoreError};
use geoblock_dataset::DatasetError;
use geoblock_kernel::KernelError;
use geoblock_kernel::error::Code as KernelCode;
use geoblock_kernel::verify::KernelState;
use geoblock_state::StateError;
use geoblock_state::error::Code as StateCode;
use serde_json::json;

use super::{Code, ErrorClass, OpsError};
use crate::sshguard::LockedOutSession;

#[test]
fn classes_follow_the_contract() {
    let busy = OpsError::State(StateError::LockBusy {
        path: PathBuf::from("/tmp/x"),
        holder_pid: Some(42),
    });
    assert_eq!(busy.code().class(), ErrorClass::Busy);
    assert_eq!(busy.detail()["holder_pid"], json!(42));
    let cases = [
        (
            OpsError::from(CoreError::ProtectedCountry(KR)),
            ErrorClass::Usage,
        ),
        (
            OpsError::from(CoreError::InvalidDuration("x".into())),
            ErrorClass::Usage,
        ),
        (
            OpsError::from(StateError::UnknownCountry(KR)),
            ErrorClass::Usage,
        ),
        (OpsError::UnknownExceptCountry(vec![KR]), ErrorClass::Usage),
        (
            OpsError::from(DatasetError::FetchUrlRefused(
                "http://example.invalid/".into(),
            )),
            ErrorClass::Usage,
        ),
        (
            OpsError::from(StateError::DatabaseNeedsMigration {
                path: PathBuf::new(),
            }),
            ErrorClass::Precondition,
        ),
        (
            OpsError::from(StateError::InstallTransactionPending {
                path: PathBuf::new(),
            }),
            ErrorClass::Precondition,
        ),
        (
            OpsError::from(DatasetError::DatasetMissing),
            ErrorClass::Precondition,
        ),
        (
            OpsError::from(KernelError::HostNetnsRefused),
            ErrorClass::Precondition,
        ),
        (OpsError::NotRoot, ErrorClass::Precondition),
        (OpsError::EmptyCatalog, ErrorClass::Precondition),
        (
            OpsError::KernelUnhealthy {
                state: KernelState::Drift,
                detail: String::new(),
            },
            ErrorClass::Unhealthy,
        ),
        (
            OpsError::SavedNotApplied {
                revision: 3,
                dataset_sha256: None,
                cause_code: Code::Kernel(KernelCode::ProgramFailed),
                cause: String::new(),
            },
            ErrorClass::SavedNotApplied,
        ),
        (OpsError::RescueFailed(String::new()), ErrorClass::Failed),
        (OpsError::InstallFailed(String::new()), ErrorClass::Failed),
        (
            OpsError::DeepRepairUnverified(vec![geoblock_core::compile::plan::SetName::Src4]),
            ErrorClass::Unhealthy,
        ),
        (OpsError::from(KernelError::TableAbsent), ErrorClass::Failed),
        (
            OpsError::from(StateError::InvalidConfig {
                path: PathBuf::new(),
                message: String::new(),
            }),
            ErrorClass::Failed,
        ),
        (
            OpsError::SshLockout {
                sessions: Vec::new(),
                unread: None,
            },
            ErrorClass::Precondition,
        ),
    ];
    for (error, class) in cases {
        assert_eq!(error.code().class(), class, "{}", error.code().as_str());
    }
}

#[test]
fn a_lockout_refusal_names_the_sessions_and_both_ways_out() {
    let session = |address: &str, country: Option<&str>| LockedOutSession {
        address: address.to_owned(),
        country: country.map(|code| CountryCode::from_canonical(code).unwrap()),
        log_prefix: Some("GEOBLOCK-DROP".to_owned()),
    };
    let error = OpsError::SshLockout {
        sessions: vec![session("203.0.113.5", Some("US"))],
        unread: None,
    };
    assert_eq!(error.code().as_str(), "ssh_lockout");
    assert_eq!(
        error.to_string(),
        "refused: new SSH connections from 203.0.113.5 (US) would be dropped, and a live SSH \
         session of this host comes from there; nothing was changed. Allow the source first \
         (nft-geoblock allow US), or repeat with --allow-lockout to apply anyway (the \
         established session stays open, new connections from there are dropped)"
    );
    assert_eq!(
        error.detail(),
        json!({"sessions": [{
            "address": "203.0.113.5",
            "country": "US",
            "log_prefix": "GEOBLOCK-DROP",
        }]})
    );
    // Several sessions: each address once, each country's command once; an address outside
    // every country can only be overridden.
    let error = OpsError::SshLockout {
        sessions: vec![
            session("203.0.113.5", Some("US")),
            session("2001:db8::7", Some("JP")),
            session("203.0.113.9", Some("US")),
        ],
        unread: None,
    };
    let text = error.to_string();
    assert!(
        text.contains("from 203.0.113.5 (US), 2001:db8::7 (JP), 203.0.113.9 (US) would be"),
        "{text}"
    );
    assert!(
        text.contains("(nft-geoblock allow JP, nft-geoblock allow US), or repeat"),
        "{text}"
    );
    let error = OpsError::SshLockout {
        sessions: vec![session("198.18.0.1", None)],
        unread: None,
    };
    let text = error.to_string();
    assert!(text.contains("198.18.0.1 (no country)"), "{text}");
    assert!(
        text.contains("nothing was changed. repeat with --allow-lockout"),
        "{text}"
    );
}

#[test]
fn a_lockout_refusal_says_when_the_table_in_force_could_not_be_read() {
    let error = OpsError::SshLockout {
        sessions: vec![LockedOutSession {
            address: "203.0.113.5".to_owned(),
            country: Some(CountryCode::from_canonical("US").unwrap()),
            log_prefix: Some("GEOBLOCK-DROP".to_owned()),
        }],
        unread: Some("nft exited with status 1".to_owned()),
    };
    let note = "The table in force could not be read, so it counts as accepting them now (nft \
                exited with status 1). Allow the source first";
    let text = error.to_string();
    assert!(
        text.contains(&format!("nothing was changed. {note}")),
        "{text}"
    );
    let published = OpsError::saved_not_applied(8, None, &error).to_string();
    assert!(
        published.contains(&format!("comes from there. {note}")),
        "{published}"
    );
}

#[test]
fn a_refused_apply_of_something_stored_does_not_say_that_nothing_was_changed() {
    let refusal = OpsError::SshLockout {
        sessions: vec![LockedOutSession {
            address: "203.0.113.5".to_owned(),
            country: Some(CountryCode::from_canonical("US").unwrap()),
            log_prefix: Some("GEOBLOCK-DROP".to_owned()),
        }],
        unread: None,
    };
    let sha = Sha256Hex::parse(&"d".repeat(64)).unwrap();
    let error = OpsError::saved_not_applied(8, Some(sha.clone()), &refusal);
    assert_eq!(
        error.to_string(),
        format!(
            "dataset {sha} published (revision 8) but not applied: refused: new SSH connections \
             from 203.0.113.5 (US) would be dropped, and a live SSH session of this host comes \
             from there. Allow the source first (nft-geoblock allow US), or repeat with \
             --allow-lockout to apply anyway (the established session stays open, new \
             connections from there are dropped); fix the cause and run nft-geoblock reconcile \
             (nft-geoblock status shows what the kernel enforces)"
        )
    );
    assert_eq!(error.detail()["cause_code"], "ssh_lockout");
    // Any other cause keeps its own text.
    let error = OpsError::saved_not_applied(8, None, &OpsError::from(KernelError::TableAbsent));
    assert!(
        error.to_string().contains(&format!(
            "policy saved (revision 8) but not applied: {}; fix",
            KernelError::TableAbsent
        )),
        "{error}"
    );
}

#[test]
fn dataset_wrappers_are_unwrapped_to_the_inner_code() {
    let core = OpsError::from(DatasetError::Core(CoreError::InvalidCidr("x".into())));
    assert_eq!(core.code(), Code::Core(CoreCode::InvalidCidr));
    assert_eq!(core.code().class(), ErrorClass::Usage);
    let state = OpsError::from(DatasetError::State(StateError::LockBusy {
        path: PathBuf::new(),
        holder_pid: None,
    }));
    assert_eq!(state.code(), Code::State(StateCode::LockBusy));
    assert_eq!(state.code().class(), ErrorClass::Busy);
}
