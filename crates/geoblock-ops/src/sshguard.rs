//! Contract: the SSH pre-check: which live SSH sessions of this host a table would lock out.
//! Inputs: `Ctx` (the proc directory and the active dataset), the policy shape about to be
//! enforced and, when one is enforced already, that shape.
//! Outputs: `SshGuard` (the sessions' sources, read once), `SshGuard::check` (`ssh_lockout`
//! naming every session the new shape would refuse), `session_verdicts` for `doctor`.
//! Invariants: a session is what `geoblock_kernel::sessions` reports (authenticated, its
//! connection established); its source is judged as a NEW connection, by the reference model
//! `verdict::decide` over the active dataset: the established session itself always survives
//! (`ct state established accept`), what is at stake is the next login. A source is locked
//! out when the new shape drops it and nothing enforced so far did: a change never fails for
//! a session an earlier, deliberate change already shut out. A session through the loopback
//! interface (a loopback source, or the host's own address) is never filtered by country and
//! is never locked out. The dataset is loaded only when a source needs a country lookup (one
//! outside the always-accepted static networks). The protected country is never derived from
//! a session: the check only refuses, it configures nothing.
//! Must not: write anything, touch the kernel, or treat a peer that is not an authenticated
//! session as one.

use std::collections::BTreeMap;

use geoblock_core::action::Verdict;
use geoblock_core::country::CountryCode;
use geoblock_core::dataset::DatasetRanges;
use geoblock_core::net::{Addr, parse_addr};
use geoblock_core::policy::shape::PolicyShape;
use geoblock_core::statics::{static_ranges4, static_ranges6};
use geoblock_core::verdict::decide;
use geoblock_dataset::load_active_dataset;
use geoblock_kernel::sessions::live_ssh_sessions;
use serde::Serialize;

use crate::ctx::Ctx;
use crate::error::OpsError;
use crate::explain::{containing_country, log_prefix, new_connection};

/// A live SSH session whose source the new table refuses as a new connection.
#[derive(Clone, PartialEq, Eq, Debug, Serialize)]
pub struct LockedOutSession {
    pub address: String,
    /// The first catalog country (by code) containing the address.
    pub country: Option<CountryCode>,
    /// The kernel log prefix of the drop (`GEOBLOCK-DROP-US: `).
    pub log_prefix: Option<String>,
}

/// The source of a live SSH session and what the desired policy does with a new connection
/// from it.
#[derive(Clone, PartialEq, Eq, Debug, Serialize)]
pub struct SessionVerdict {
    pub address: String,
    pub country: Option<CountryCode>,
    pub verdict: Verdict,
}

/// How a session's source reaches the table.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Path {
    /// Through the loopback interface: accepted before any country rule.
    Loopback,
    /// In a static network: accepted whatever the dataset says.
    Static,
    /// Decided by its country.
    Country,
}

/// The distinct sources of the live SSH sessions, and the dataset when one needs a lookup.
#[derive(Debug)]
pub(crate) struct SshGuard {
    sources: BTreeMap<Addr, Path>,
    dataset: Option<DatasetRanges>,
}

fn is_static(src: Addr) -> bool {
    match src {
        Addr::V4(a) => static_ranges4().iter().any(|r| r.contains(a)),
        Addr::V6(a) => static_ranges6().iter().any(|r| r.contains(a)),
    }
}

impl SshGuard {
    /// Read the live sessions (see the module contract).
    ///
    /// # Errors
    /// The dataset error when a source needs a country lookup and the active dataset cannot
    /// be loaded: an unanswered check is a refusal, not a pass.
    pub(crate) fn observe(ctx: &Ctx) -> Result<SshGuard, OpsError> {
        let mut sources: BTreeMap<Addr, Path> = BTreeMap::new();
        for session in live_ssh_sessions(&ctx.settings.proc_dir) {
            let Ok(src) = parse_addr(&session.client.to_string()) else {
                continue;
            };
            let path = if session.client.is_loopback() || session.client == session.server {
                Path::Loopback
            } else if is_static(src) {
                Path::Static
            } else {
                Path::Country
            };
            // One address seen both ways is judged by its country.
            let known = sources.entry(src).or_insert(path);
            if path == Path::Country {
                *known = path;
            }
        }
        let dataset = if sources.values().any(|path| *path == Path::Country) {
            Some(load_active_dataset(&ctx.settings)?)
        } else {
            None
        };
        Ok(SshGuard { sources, dataset })
    }

    /// Number of distinct session sources.
    pub(crate) fn sessions(&self) -> usize {
        self.sources.len()
    }

    /// The sources decided by their country, with the dataset.
    fn by_country(&self) -> impl Iterator<Item = (Addr, &DatasetRanges)> {
        self.dataset.iter().flat_map(|dataset| {
            self.sources
                .iter()
                .filter(|(_, path)| **path == Path::Country)
                .map(move |(src, _)| (*src, dataset))
        })
    }

    /// The sessions `next` locks out; `enforced` is the shape in force so far (`None` when
    /// nothing is enforced yet).
    pub(crate) fn locked_out(
        &self,
        enforced: Option<&PolicyShape>,
        next: &PolicyShape,
    ) -> Vec<LockedOutSession> {
        self.by_country()
            .filter_map(|(src, dataset)| {
                let packet = new_connection(src);
                let decision = decide(dataset, next, &packet);
                let accepted_so_far = enforced
                    .is_none_or(|shape| decide(dataset, shape, &packet).verdict == Verdict::Accept);
                (decision.verdict == Verdict::Drop && accepted_so_far).then(|| LockedOutSession {
                    address: src.to_string(),
                    country: containing_country(dataset, src),
                    log_prefix: decision.log_token.as_deref().map(log_prefix),
                })
            })
            .collect()
    }

    /// `ssh_lockout` when `next` locks a session out (see `locked_out`).
    pub(crate) fn check(
        &self,
        enforced: Option<&PolicyShape>,
        next: &PolicyShape,
    ) -> Result<(), OpsError> {
        let sessions = self.locked_out(enforced, next);
        if sessions.is_empty() {
            Ok(())
        } else {
            Err(OpsError::SshLockout { sessions })
        }
    }

    /// Every session source with the verdict `shape` gives a new connection from it.
    pub(crate) fn verdicts(&self, shape: &PolicyShape) -> Vec<SessionVerdict> {
        self.sources
            .iter()
            .map(|(src, path)| {
                let judged = self
                    .dataset
                    .as_ref()
                    .filter(|_| *path == Path::Country)
                    .map(|dataset| decide(dataset, shape, &new_connection(*src)).verdict);
                SessionVerdict {
                    address: src.to_string(),
                    country: self
                        .dataset
                        .as_ref()
                        .and_then(|dataset| containing_country(dataset, *src)),
                    verdict: judged.unwrap_or(Verdict::Accept),
                }
            })
            .collect()
    }
}
