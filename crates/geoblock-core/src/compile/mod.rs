//! Contract: the table compiler: interval flattening (`intervals`), the compiled plan (`plan`)
//! and nft script rendering (`render`).
//! Inputs: dataset ranges or the country index of a dataset, effective actions, the protected countries, the log settings.
//! Outputs: `TablePlan`, `NftScript`.
//! Must not: execute nft or read files.

pub mod intervals;
pub mod plan;
pub mod render;
