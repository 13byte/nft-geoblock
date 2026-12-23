//! Contract: which live SSH sessions a change shuts out, judged against the table that is in
//! the kernel now.
//! Inputs: `Ctx`, the sessions the next table would drop (from `sshguard`).
//! Outputs: `accepted_now`: those of them that the kernel accepts so far, which are the ones the
//! change would shut out; `None` when the kernel cannot tell.
//! Invariants: the owned table is read only when the next table drops a session, so a change
//! that shuts nobody out costs no kernel read. No table, and the rescue table (it accepts the
//! sshd ports from every source), accept every session. The table of a policy is asked itself:
//! the verdict of its default chain, and whether its `src<f>` set (the exceptions to the
//! default) holds the address. That reading holds for every layout in `JUDGED_LAYOUTS`: 5.0.1
//! wrote layout 3, and the first command after an upgrade finds its table. What layout 4 added
//! decides nothing of its own (an address outside `near4` is in no other set, one in a network of
//! `full4` is in `src4`), so it is not asked. The stored policy is not consulted, because it may differ from
//! the table: a temporary rule has expired, a dataset was published without an apply, an apply
//! failed. `None` for a kernel that cannot be read and for a table of any other layout, whose
//! sets may mean something else: the caller then falls back to the stored policy.
//! Must not: write anything.

use geoblock_core::action::Verdict;
use geoblock_core::compile::plan::SetName;
use geoblock_core::net::{Addr, Family, parse_addr};
use geoblock_kernel::nft;

use crate::ctx::Ctx;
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

fn observe(ctx: &Ctx) -> Option<InForce> {
    let Some(listing) = nft::list_owned(&ctx.programs).ok()? else {
        return Some(InForce::Open);
    };
    let markers = nft::markers(&listing.text);
    if markers.rescue {
        return Some(InForce::Open);
    }
    if !markers
        .layout
        .is_some_and(|layout| JUDGED_LAYOUTS.contains(&layout))
    {
        return None;
    }
    Some(InForce::Policy {
        v4: nft::default_verdict(&listing.text, Family::V4)?,
        v6: nft::default_verdict(&listing.text, Family::V6)?,
    })
}

impl InForce {
    fn accepts(&self, ctx: &Ctx, src: Addr) -> Option<bool> {
        let (default, set) = match (self, src) {
            (Self::Open, _) => return Some(true),
            (Self::Policy { v4, .. }, Addr::V4(_)) => (*v4, SetName::Src4),
            (Self::Policy { v6, .. }, Addr::V6(_)) => (*v6, SetName::Src6),
        };
        let excepted = nft::owned_set_holds(&ctx.programs, set, src).ok()?;
        Some((default == Verdict::Accept) != excepted)
    }
}

/// The sessions of `dropped` that the kernel accepts so far (see the module contract).
pub(crate) fn accepted_now(
    ctx: &Ctx,
    dropped: &[LockedOutSession],
) -> Option<Vec<LockedOutSession>> {
    if dropped.is_empty() {
        return Some(Vec::new());
    }
    let table = observe(ctx)?;
    let mut shut_out = Vec::new();
    for session in dropped {
        if table.accepts(ctx, parse_addr(&session.address).ok()?)? {
            shut_out.push(session.clone());
        }
    }
    Some(shut_out)
}
