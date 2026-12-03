//! Contract: the policy layer: effective per-country rules from stored rows (`effective`), the
//! oracle's default/exception shape (`shape`) and its policy hash (`hash`).
//! Inputs: catalog, stored rules, overrides, the current instant (passed in, never read).
//! Outputs: pure values; see each module.
//! Must not: read the clock, the database or the dataset file.

pub mod effective;
pub mod hash;
pub mod shape;
