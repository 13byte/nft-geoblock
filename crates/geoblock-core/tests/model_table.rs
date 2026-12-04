//! Contract: hand-written expected decisions for a small readable fixture; documents the
//! verdict semantics (PLAN 2.3) and checks both the reference model (`verdict::decide`) and
//! the compiled plan (`common::lookup`) against them.
//! Inputs: the fixture below (documentation addresses, Cloudflare and private constants).
//! Outputs: test failures naming the row.
//! Must not: derive an expectation from either implementation.

mod common;

use common::{cc, dataset, packet, rules};
use geoblock_core::action::{Action, Verdict};
use geoblock_core::compile::plan::compile;
use geoblock_core::country::{KR, ProtectedCountries};
use geoblock_core::dataset::DatasetRanges;
use geoblock_core::policy::shape::policy_shape;
use geoblock_core::rate::AcceptLogRate;
use geoblock_core::verdict::{CtState, Matched, Packet, decide};

/// KR has a Cloudflare /24; US has another one. CA/GB and DE/FR overlap.
fn fixture() -> DatasetRanges {
    dataset(
        "model-table",
        &[
            (
                "KR",
                &["203.0.113.0/24", "104.16.0.0/24"],
                &["2001:db8:1::/48"],
            ),
            ("CA", &["198.18.0.0/24"], &[]),
            ("DE", &["192.0.2.0/24"], &[]),
            ("FR", &["192.0.2.128/25"], &["2001:db8:4::/48"]),
            ("GB", &["198.18.0.128/25"], &[]),
            ("JP", &["198.51.100.0/25"], &["2001:db8:3::/48"]),
            (
                "US",
                &["198.51.100.128/25", "104.17.0.0/24"],
                &["2001:db8:2::/48"],
            ),
        ],
    )
}

/// allowed {KR, CA, FR} (3) <= blocked {DE, GB, JP, US} (4): default drop.
/// The `KR = block` row tries to block the protected country and must be inert.
fn drop_rules() -> std::collections::BTreeMap<geoblock_core::country::CountryCode, Action> {
    rules(&[
        ("CA", Action::Allow),
        ("FR", Action::Allow),
        ("KR", Action::Block),
    ])
}

/// allowed {KR, CA, FR, JP} (4) > blocked {DE, GB, US} (3): default accept.
fn accept_rules() -> std::collections::BTreeMap<geoblock_core::country::CountryCode, Action> {
    rules(&[
        ("CA", Action::Allow),
        ("FR", Action::Allow),
        ("JP", Action::Allow),
        ("KR", Action::Block),
    ])
}

struct Row {
    what: &'static str,
    packet: Packet,
    verdict: Verdict,
    token: Option<&'static str>,
    matched: Matched,
}

fn row(what: &'static str, packet: Packet, token: Option<&'static str>, matched: Matched) -> Row {
    let verdict = if token.is_some_and(|t| t.starts_with("DROP-")) {
        Verdict::Drop
    } else {
        Verdict::Accept
    };
    Row {
        what,
        packet,
        verdict,
        token,
        matched,
    }
}

fn lo(mut p: Packet) -> Packet {
    p.iif_lo = true;
    p
}

fn multicast(mut p: Packet) -> Packet {
    p.dst_multicast = true;
    p
}

/// Rows whose expectation is the same under both shapes.
fn common_rows() -> Vec<Row> {
    use CtState::{Established, New, Other};
    vec![
        row(
            "KR new",
            packet("203.0.113.7", New),
            Some("ACCEPT-KR"),
            Matched::Protected(KR),
        ),
        row(
            "KR v6 new",
            packet("2001:db8:1::5", New),
            Some("ACCEPT-KR"),
            Matched::Protected(KR),
        ),
        row(
            "KR invalid",
            packet("203.0.113.7", Other),
            None,
            Matched::Protected(KR),
        ),
        row(
            "blocked established",
            packet("198.51.100.200", Established),
            None,
            Matched::Established,
        ),
        row(
            "lo from blocked",
            lo(packet("198.51.100.200", New)),
            None,
            Matched::Loopback,
        ),
        row(
            "lo from KR new",
            lo(packet("203.0.113.9", New)),
            Some("ACCEPT-KR"),
            Matched::Protected(KR),
        ),
        row(
            "private source",
            packet("10.0.0.1", New),
            Some("ACCEPT-STATIC"),
            Matched::Static,
        ),
        row(
            "link-local v6",
            packet("fe80::1", New),
            Some("ACCEPT-STATIC"),
            Matched::Static,
        ),
        row(
            "Cloudflare under KR",
            packet("104.16.0.9", New),
            Some("ACCEPT-KR"),
            Matched::Protected(KR),
        ),
        row(
            "Cloudflare under blocked US",
            packet("104.17.0.9", New),
            Some("ACCEPT-STATIC"),
            Matched::Static,
        ),
        row(
            "multicast dst from KR",
            multicast(packet("203.0.113.7", New)),
            None,
            Matched::Protected(KR),
        ),
        row(
            "blocked invalid logs",
            packet("198.51.100.200", Other),
            Some("DROP-US"),
            Matched::Country(cc("US")),
        ),
        row(
            "blocked multicast logs",
            multicast(packet("2001:db8:2::1", New)),
            Some("DROP-US"),
            Matched::Country(cc("US")),
        ),
        row(
            "DE/FR overlap: DE is first",
            packet("192.0.2.200", New),
            Some("DROP-DE"),
            Matched::Country(cc("DE")),
        ),
        row(
            "DE alone",
            packet("192.0.2.1", New),
            Some("DROP-DE"),
            Matched::Country(cc("DE")),
        ),
    ]
}

fn drop_rows() -> Vec<Row> {
    use CtState::New;
    vec![
        row(
            "unknown source",
            packet("198.19.0.1", New),
            Some("DROP-UNKNOWN"),
            Matched::Default,
        ),
        row(
            "unknown v6 source",
            packet("2001:db8:ff::1", New),
            Some("DROP-UNKNOWN"),
            Matched::Default,
        ),
        row(
            "blocked JP",
            packet("198.51.100.5", New),
            Some("DROP-JP"),
            Matched::Country(cc("JP")),
        ),
        row(
            "allowed FR v6",
            packet("2001:db8:4::1", New),
            Some("ACCEPT-FR"),
            Matched::Country(cc("FR")),
        ),
        row(
            "CA/GB overlap: CA first",
            packet("198.18.0.200", New),
            Some("ACCEPT-CA"),
            Matched::Country(cc("CA")),
        ),
        row(
            "allowed CA established",
            packet("198.18.0.1", CtState::Established),
            None,
            Matched::Established,
        ),
    ]
}

fn accept_rows() -> Vec<Row> {
    use CtState::New;
    vec![
        row(
            "unknown source",
            packet("198.19.0.1", New),
            Some("ACCEPT-OTHER"),
            Matched::Default,
        ),
        row(
            "unknown multicast",
            multicast(packet("198.19.0.1", New)),
            None,
            Matched::Default,
        ),
        row(
            "allowed non-exception JP",
            packet("198.51.100.5", New),
            Some("ACCEPT-OTHER"),
            Matched::Default,
        ),
        row(
            "allowed non-exception FR v6",
            packet("2001:db8:4::1", New),
            Some("ACCEPT-OTHER"),
            Matched::Default,
        ),
        // CA is allowed in both shapes, but under an accept default it has no set of its own,
        // so the blocked GB set catches the shared address (oracle first match).
        row(
            "CA/GB overlap: GB wins",
            packet("198.18.0.200", New),
            Some("DROP-GB"),
            Matched::Country(cc("GB")),
        ),
        row(
            "CA alone",
            packet("198.18.0.1", New),
            Some("ACCEPT-OTHER"),
            Matched::Default,
        ),
    ]
}

fn check(
    name: &str,
    dataset: &DatasetRanges,
    rows: &[Row],
    rule_map: &std::collections::BTreeMap<geoblock_core::country::CountryCode, Action>,
    default: Verdict,
) {
    let catalog = dataset.catalog();
    let shape = policy_shape(rule_map, &catalog, &ProtectedCountries::default())
        .unwrap_or_else(|e| unreachable_shape(&e));
    assert_eq!(shape.default, default, "{name}");
    let plan = compile(
        dataset,
        rule_map,
        &ProtectedCountries::default(),
        AcceptLogRate::DEFAULT,
    );
    let plan = plan.unwrap_or_else(|e| unreachable_plan(&e));
    assert!(
        !plan.overlap_free(),
        "{name}: the fixture overlaps on purpose"
    );
    for r in rows {
        let model = decide(dataset, &shape, &r.packet);
        let compiled = common::lookup(&plan, &r.packet);
        for (side, got) in [("model", &model), ("plan", &compiled)] {
            assert_eq!(got.verdict, r.verdict, "{name} {side}: {}", r.what);
            assert_eq!(
                got.log_token.as_deref(),
                r.token,
                "{name} {side}: {}",
                r.what
            );
        }
        assert_eq!(model.matched, r.matched, "{name} model: {}", r.what);
        assert_eq!(compiled.matched, r.matched, "{name} plan: {}", r.what);
    }
}

fn unreachable_shape(
    error: &geoblock_core::error::CoreError,
) -> geoblock_core::policy::shape::PolicyShape {
    unreachable!("fixture shape: {error}")
}

fn unreachable_plan(
    error: &geoblock_core::error::CoreError,
) -> geoblock_core::compile::plan::TablePlan {
    unreachable!("fixture plan: {error}")
}

#[test]
fn drop_default_table() {
    let mut rows = common_rows();
    rows.extend(drop_rows());
    check("drop", &fixture(), &rows, &drop_rules(), Verdict::Drop);
}

#[test]
fn accept_default_table() {
    let mut rows = common_rows();
    rows.extend(accept_rows());
    check(
        "accept",
        &fixture(),
        &rows,
        &accept_rules(),
        Verdict::Accept,
    );
}

/// The only place the two orders differ: the oracle's KR accept rule precedes the
/// established rule, the kernel table checks established first. Verdict and log are equal;
/// only the deciding rule (and so which counter moves) differs.
#[test]
fn established_from_kr_is_decided_by_different_rules() {
    let data = fixture();
    let rule_map = drop_rules();
    let shape = policy_shape(&rule_map, &data.catalog(), &ProtectedCountries::default())
        .unwrap_or_else(|e| unreachable_shape(&e));
    let plan = compile(
        &data,
        &rule_map,
        &ProtectedCountries::default(),
        AcceptLogRate::DEFAULT,
    )
    .unwrap_or_else(|e| unreachable_plan(&e));
    let p = packet("203.0.113.7", CtState::Established);
    let model = decide(&data, &shape, &p);
    let compiled = common::lookup(&plan, &p);
    assert_eq!(
        (model.verdict, model.log_token.clone()),
        (Verdict::Accept, None)
    );
    assert_eq!(
        (compiled.verdict, compiled.log_token),
        (Verdict::Accept, None)
    );
    assert_eq!(model.matched, Matched::Protected(KR));
    assert_eq!(compiled.matched, Matched::Established);
}
