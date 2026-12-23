//! Contract: named points of the publication protocol where tests inject a failure or a crash.
//! Inputs: a `Step`. Outputs: `Ok(())` in every non-test build; under `cfg(test)` an injected
//! error (`Mode::Fail`) or an unwinding crash (`Mode::Crash`) when the thread's failpoint matches.
//! Invariants: production code calls `checkpoint` at the same points tests target; a non-test
//! build compiles it to nothing.
//! Must not: carry state across threads or change behaviour outside tests.

/// A point in `publish` or its rollback.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Step {
    /// Bundle files written in the staging directory, before the rename.
    StageWritten,
    /// Staged bundle swapped with a damaged `datasets/<sha256>`, before the damaged one, now
    /// under the staging name, is removed.
    DamagedReplaced,
    /// Bundle in place as `datasets/<sha256>`.
    Staged,
    /// Publication journal durable, before the pointer switch.
    JournalWritten,
    /// Pointer switched, before the catalog replacement.
    PointerSwitched,
    /// Inside `replace_countries` of the new catalog (fails the call itself).
    CatalogReplace,
    /// New catalog committed, before the journal is cleared.
    CatalogReplaced,
    /// Journal cleared, before freshness and pruning.
    JournalCleared,
    /// Recording `dataset_freshness`.
    Freshness,
    /// Pruning old bundles.
    Prune,
    /// Rollback: restoring the prior pointer.
    RollbackPointer,
    /// Rollback: restoring the prior catalog.
    RollbackCatalog,
}

#[cfg(not(test))]
#[inline]
pub(crate) fn checkpoint(_step: Step) -> Result<(), crate::error::DatasetError> {
    Ok(())
}

#[cfg(test)]
pub(crate) use injection::{Mode, checkpoint, inject};

#[cfg(test)]
mod injection {
    use std::cell::RefCell;

    use super::Step;
    use crate::error::DatasetError;

    /// What an armed failpoint does.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub(crate) enum Mode {
        /// Return an error from the step (normal failure path, rollback runs).
        Fail,
        /// Unwind out of the whole operation (simulated process death, no rollback).
        Crash,
    }

    thread_local! {
        static ARMED: RefCell<Vec<(Step, Mode)>> = const { RefCell::new(Vec::new()) };
    }

    /// Arm failpoints for the current thread (each fires every time its step is reached);
    /// an empty slice disarms.
    pub(crate) fn inject(points: &[(Step, Mode)]) {
        ARMED.with(|armed| *armed.borrow_mut() = points.to_vec());
    }

    pub(crate) fn checkpoint(step: Step) -> Result<(), DatasetError> {
        let mode = ARMED.with(|armed| {
            armed
                .borrow()
                .iter()
                .find(|(armed, _)| *armed == step)
                .map(|(_, mode)| *mode)
        });
        match mode {
            Some(Mode::Fail) => Err(DatasetError::io(
                "injected failure at",
                std::path::Path::new(&format!("{step:?}")),
                std::io::Error::other("failpoint"),
            )),
            Some(Mode::Crash) => panic!("injected crash at {step:?}"),
            None => Ok(()),
        }
    }
}
