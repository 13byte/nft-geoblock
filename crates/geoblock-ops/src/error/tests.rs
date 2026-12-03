//! Contract: error codes, classes, details and messages, and the inner-code unwrapping.
use std::path::PathBuf;

use geoblock_core::country::KR;
use geoblock_core::error::{Code as CoreCode, CoreError};
use geoblock_dataset::DatasetError;
use geoblock_kernel::KernelError;
use geoblock_kernel::error::Code as KernelCode;
use geoblock_kernel::verify::KernelState;
use geoblock_state::StateError;
use geoblock_state::error::Code as StateCode;
use serde_json::json;

use super::{Code, ErrorClass, OpsError};

#[test]
fn classes_follow_the_contract() {
    let busy = OpsError::State(StateError::LockBusy {
        path: PathBuf::from("/tmp/x"),
        holder_pid: Some(42),
    });
    assert_eq!(busy.class(), ErrorClass::Busy);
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
        (
            OpsError::DeepRepairUnverified(vec![geoblock_core::compile::plan::MapName::Src4]),
            ErrorClass::Unhealthy,
        ),
        (OpsError::from(KernelError::TableAbsent), ErrorClass::Failed),
    ];
    for (error, class) in cases {
        assert_eq!(error.class(), class, "{}", error.code().as_str());
    }
}

#[test]
fn dataset_wrappers_are_unwrapped_to_the_inner_code() {
    let core = OpsError::from(DatasetError::Core(CoreError::InvalidCidr("x".into())));
    assert_eq!(core.code(), Code::Core(CoreCode::InvalidCidr));
    assert_eq!(core.class(), ErrorClass::Usage);
    let state = OpsError::from(DatasetError::State(StateError::LockBusy {
        path: PathBuf::new(),
        holder_pid: None,
    }));
    assert_eq!(state.code(), Code::State(StateCode::LockBusy));
    assert_eq!(state.class(), ErrorClass::Busy);
}
