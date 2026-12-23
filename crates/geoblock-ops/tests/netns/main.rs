//! Contract: namespace integration suite of `geoblock-ops` (drives the public API against the real
//! kernel). Inputs: `GEOBLOCK_NETNS_TESTS=1`, root, a private network namespace prepared by
//! `tests/netns/ops/scenario.sh`. Outputs: pass/fail per test.
//! Invariants: every test is `#[ignore]`d, returns early without `GEOBLOCK_NETNS_TESTS=1`, and
//! exits 6 before touching the kernel in the host namespace.
//! Must not: run kernel-changing commands in the host namespace; write outside /tmp.
#![cfg(test)]

mod boot;
mod early;
mod health;
mod logd;
mod reconcile;
mod support;
