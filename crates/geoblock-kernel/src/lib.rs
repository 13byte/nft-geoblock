//! Contract: crate root of `geoblock-kernel`: process runner, the `nft` wrapper bound to the owned
//! table, netlink reads, the nflog listener, verification, foreign view, sshd ports, live SSH
//! sessions, systemd unit
//! states, TCP probe and namespace checks. See PLAN.md sections 2 and 5.
//! Inputs: `Programs` (paths of external tools), typed scripts and names from `geoblock-core`.
//! Outputs: typed kernel observations and `KernelError`.
//! Invariants: nftables is written only by `nft::apply` with an `NftScript`.
//! Must not: open the database, read the process environment, use `unsafe`.

#![forbid(unsafe_code)]

pub mod error;
pub mod exec;
pub mod foreign;
pub mod netlink;
pub mod netns;
pub mod nflog;
pub mod nft;
pub mod probe;
pub mod programs;
pub mod sessions;
pub mod sshd;
pub mod systemd;
pub mod verify;

pub use error::KernelError;
pub use programs::{Programs, effective_uid};
