//! Contract: crate root of `geoblock-state`: settings, the configuration file, the SQLite policy
//! store, the writer lock,
//! runtime-state keys and the operation log (PLAN.md sections 4 and 5).
//! Inputs/outputs: see each module. Invariants: on-disk formats are the oracle's,
//! so either implementation can read what the other wrote; the clock is only read in `clock`.
//! Must not: spawn processes (tests excepted, to run the oracle), touch the kernel.

#![forbid(unsafe_code)]

pub mod clock;
pub mod config;
pub mod error;
pub mod lock;
pub mod oplog;
pub mod runtime;
pub mod settings;
pub mod store;

#[cfg(test)]
mod testutil;

pub use error::StateError;
pub use lock::{LockOwner, LockStatus, WriterLock, lock_status};
pub use oplog::OpLog;
pub use settings::{SanityLimits, Settings};
pub use store::{
    MigrationReport, Mutation, MutationOutcome, OverrideRow, PolicyMap, PolicySnapshot, Store,
};
