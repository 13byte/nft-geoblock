//! Contract: which live SSH sessions a change shuts out, judged against the table that is in
//! the kernel now.
//! Inputs: `Ctx`, the sessions the next table would drop (from `sshguard`).
//! Outputs: `check`: `ssh_lockout` naming those of them that the kernel accepts so far, which are
//! the ones the change would shut out; `Ok` when there is none.
//! Invariants: the owned table is read only when the next table drops a session, so a change
//! that shuts nobody out costs no kernel read, and a caller that sees no session (the units) is
//! never held back, whatever the kernel says. No table, and the rescue table (it accepts the
//! sshd ports from every source), accept every session. The table of a policy is asked itself:
//! the verdict of its default chain, and whether its `src<f>` set (the exceptions to the
//! default) holds the address. That reading holds for every layout in `JUDGED_LAYOUTS`: 5.0.1
//! wrote layout 3, and the first command after an upgrade finds its table. What layout 4 added
//! decides nothing of its own (an address outside `near4` is in no other set, one in a network of
//! `full4` is in `src4`), so it is not asked. The stored policy is not consulted, because it may
//! differ from the table: a temporary rule has expired, a dataset was published without an
//! apply, an apply failed. That a session is shut out already counts only when there was a
//! table before the first question and the same one, with the same chains, rules and sets by
//! their handles, is there after the last: nft answers for a table that went away in between as
//! for an address it does not hold. (An edit of elements, or one undone in between, is not
//! noticed; the kernel did drop the source then.) When the table changed, the kernel cannot be
//! read, or its table is of any other layout, whose sets may mean something else, every session
//! counts as accepted, and the refusal says why.
//! Must not: write anything, or take a session for shut out already without the kernel's word.

use geoblock_core::action::Verdict;
use geoblock_core::compile::plan::SetName;
use geoblock_core::net::{Addr, Family, parse_addr};
use geoblock_kernel::nft;

use crate::ctx::Ctx;
use crate::error::OpsError;
use crate::sshguard::LockedOutSession;

/// The layouts whose `src<f>` sets and default chains mean what this module reads in them. A
/// new layout is added after checking that, an older one leaves when it does not hold.
const JUDGED_LAYOUTS: [u32; 2] = [3, 4];

/// What the kernel does with a new SSH connection.
enum InForce {
    /// No table of this tool, or the rescue table: every source is accepted.
    Open,
    /// The table of a policy, with the verdict of its default chain per family.
    Policy { v4: Verdict, v6: Verdict },
}

/// The table in the kernel, or why it cannot be judged.
fn observe(ctx: &Ctx) -> Result<InForce, String> {
    let Some(listing) = nft::list_owned(&ctx.programs).map_err(|error| error.to_string())? else {
        return Ok(InForce::Open);
    };
    let markers = nft::markers(&listing.text);
    if markers.rescue {
        return Ok(InForce::Open);
    }
    match markers.layout {
        Some(layout) if JUDGED_LAYOUTS.contains(&layout) => {}
        Some(layout) => return Err(format!("this version does not know its layout {layout}")),
        None => return Err("it does not name its layout".to_owned()),
    }
    let default = |family| {
        nft::default_verdict(&listing.text, family)
            .ok_or_else(|| "its default verdict is not recognised".to_owned())
    };
    Ok(InForce::Policy {
        v4: default(Family::V4)?,
        v6: default(Family::V6)?,
    })
}

impl InForce {
    fn accepts(&self, ctx: &Ctx, address: &str) -> Result<bool, String> {
        let src = parse_addr(address).map_err(|error| error.to_string())?;
        let (default, set) = match (self, src) {
            (Self::Open, _) => return Ok(true),
            (Self::Policy { v4, .. }, Addr::V4(_)) => (*v4, SetName::Src4),
            (Self::Policy { v6, .. }, Addr::V6(_)) => (*v6, SetName::Src6),
        };
        let excepted =
            nft::owned_set_holds(&ctx.programs, set, src).map_err(|error| error.to_string())?;
        Ok((default == Verdict::Accept) != excepted)
    }
}

/// The table with its handles (`nft::list_owned_handles`).
fn handles(ctx: &Ctx) -> Result<Option<String>, String> {
    nft::list_owned_handles(&ctx.programs).map_err(|error| error.to_string())
}

/// Whether the kernel accepts each of `sessions` now, or why it cannot be told.
fn accepted(ctx: &Ctx, sessions: &[LockedOutSession]) -> Result<Vec<bool>, String> {
    let Some(before) = handles(ctx)? else {
        return Ok(vec![true; sessions.len()]);
    };
    let in_force = observe(ctx)?;
    let accepted = sessions
        .iter()
        .map(|session| in_force.accepts(ctx, &session.address))
        .collect::<Result<Vec<bool>, String>>()?;
    if accepted.contains(&false) && handles(ctx)?.as_ref() != Some(&before) {
        return Err("it changed while it was read".to_owned());
    }
    Ok(accepted)
}

/// Refuse the change when it shuts out one of `dropped`, the sessions the next table drops (see
/// the module contract).
///
/// # Errors
/// `SshLockout` with the sessions the kernel accepts so far, or with all of them when that cannot
/// be told.
pub(crate) fn check(ctx: &Ctx, dropped: Vec<LockedOutSession>) -> Result<(), OpsError> {
    if dropped.is_empty() {
        return Ok(());
    }
    let (sessions, unread) = match accepted(ctx, &dropped) {
        Ok(accepted) => {
            let mut accepted = accepted.into_iter();
            let mut sessions = dropped;
            sessions.retain(|_| accepted.next() != Some(false));
            (sessions, None)
        }
        Err(cause) => (dropped, Some(cause)),
    };
    if sessions.is_empty() {
        return Ok(());
    }
    Err(OpsError::SshLockout { sessions, unread })
}
