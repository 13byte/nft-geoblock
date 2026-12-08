//! Contract: a policy request is validated against the catalog of the ACTIVE dataset: when the
//! store catalog is not bound to it (a publication interrupted between the pointer switch and
//! the catalog rewrite), `apply_request` repairs the catalog first, as the oracle's
//! `repair_active_catalog`.
//! Inputs: a temporary state directory, two published datasets, `nft` and `sshd` replaced by
//! `/bin/false` (the kernel is never written; the apply fails and the change is saved), an
//! absent proc directory (no session of the machine running the test is ever seen).
//! Outputs: assertions on the stored policies.
//! Must not: write outside the temporary directory or run a kernel-changing program.

mod common;

use std::path::Path;

use common::{TempDir, now, publish_dataset, state_ctx};
use geoblock_core::action::Action;
use geoblock_core::country::CountryCode;
use geoblock_ops::{PolicyRequest, apply_request};
use geoblock_state::{OpLog, Store};

#[test]
fn a_request_is_validated_against_the_repaired_catalog() {
    let dir = TempDir::new("mutate-catalog");
    let var = dir.0.join("var");
    let ctx = state_ctx(&var, &var.join("proc"), Path::new("/bin/false"), &[]);
    let now = now();
    let kr = ("KR", "198.18.0.0/24", "2001:db8:1::/48");
    let jp = ("JP", "198.51.100.0/24", "2001:db8:2::/48");
    let us = ("US", "203.0.113.0/24", "2001:db8:3::/48");

    publish_dataset(&ctx, &[kr, jp], "fixture-a", "a", now);
    let old_catalog = Store::open(&ctx.settings)
        .unwrap()
        .list_countries()
        .unwrap();
    publish_dataset(&ctx, &[kr, jp, us], "fixture-b", "b", now);
    // The pointer names the new bundle, the store still holds the old catalog.
    Store::open(&ctx.settings)
        .unwrap()
        .replace_countries(&old_catalog)
        .unwrap();

    let mut oplog = OpLog::start(&ctx.settings, "allow-all");
    let result = apply_request(&ctx, &mut oplog, &PolicyRequest::AllowAll, false, now);
    assert_eq!(
        result
            .as_ref()
            .map(|_| "ok")
            .unwrap_or_else(|e| e.code().as_str()),
        "saved_not_applied",
        "{result:?}"
    );
    let policies = Store::open(&ctx.settings)
        .unwrap()
        .snapshot()
        .unwrap()
        .policies;
    let us = CountryCode::from_canonical("US").unwrap();
    assert_eq!(
        policies.get(&us),
        Some(&Action::Allow),
        "a country new in the active dataset must be covered: {policies:?}"
    );
    drop(oplog);
}
