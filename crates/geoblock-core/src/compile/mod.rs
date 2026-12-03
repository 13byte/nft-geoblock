//! Contract: the table compiler: interval flattening (`intervals`), the compiled plan (`plan`)
//! and nft script rendering (`render`).
//! Inputs: dataset ranges or catalog, effective actions, accept-log rate.
//! Outputs: `TablePlan`, `PolicyPlan`, `NftScript`.
//! Must not: execute nft or read files.

pub mod intervals;
pub mod plan;
pub mod render;
