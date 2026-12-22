//! Contract: hand-written expected decisions for a small readable fixture; documents the
//! verdict semantics (the Python implementation's rule list) and checks the reference model (`verdict::decide`: verdict,
//! the oracle's log token, the deciding rule), the compiled plan (`common::lookup`: verdict and
//! whether a log rule fires; `common::early`: the new unicast connections it drops) and the country index (the `cc` a record of the packet carries)
//! against them.
//! Inputs: the fixture below (documentation addresses and private networks).
//! Outputs: test failures naming the row.
//! Must not: derive an expectation from either implementation.

mod common;

use common::{cc, dataset, packet, rules, v4, v6};
use geoblock_core::action::{Action, Verdict};
use geoblock_core::ccindex::CountryIndex;
use geoblock_core::compile::plan::compile;
use geoblock_core::country::{KR, ProtectedCountries};
use geoblock_core::dataset::DatasetRanges;
use geoblock_core::policy::shape::policy_shape;
use geoblock_core::rate::LogSettings;
use geoblock_core::verdict::{CtState, Matched, Packet, decide};

/// KR lists a private /24; US lists another one. CA/GB and DE/FR overlap.
fn fixture() -> DatasetRanges {
    dataset(
        "model-table",
        &[
            (
                "KR",
                &["203.0.113.0/24", "10.9.0.0/24"],
                &["2001:db8:1::/48"],
            ),
            ("CA", &["198.18.0.0/24"], &[]),
            ("DE", &["192.0.2.0/24"], &[]),
            ("FR", &["192.0.2.128/25"], &["2001:db8:4::/48"]),
            ("GB", &["198.18.0.128/25"], &[]),
            ("JP", &["198.51.100.0/25"], &["2001:db8:3::/48"]),
            (
                "US",
                &["198.51.100.128/25", "10.8.0.0/24"],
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
    /// The oracle's log token (`None`: no log rule fires).
    token: Option<&'static str>,
    matched: Matched,
    /// The `cc` of the packet's record, when it is not the code in `token`.
    cc: Option<&'static str>,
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
        cc: None,
    }
}

/// `row` whose record carries `cc` where the oracle's token said something else.
fn row_cc(
    what: &'static str,
    packet: Packet,
    token: Option<&'static str>,
    matched: Matched,
    cc: &'static str,
) -> Row {
    Row {
        cc: Some(cc),
        ..row(what, packet, token, matched)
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
        // The kernel accepts it as a protected source; the record names the static network.
        row_cc(
            "private under KR",
            packet("10.9.0.9", New),
            Some("ACCEPT-KR"),
            Matched::Protected(KR),
            "STATIC",
        ),
        row(
            "private under blocked US",
            packet("10.8.0.9", New),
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
        row_cc(
            "unknown source",
            packet("198.19.0.1", New),
            Some("ACCEPT-OTHER"),
            Matched::Default,
            "UNKNOWN",
        ),
        row(
            "unknown multicast",
            multicast(packet("198.19.0.1", New)),
            None,
            Matched::Default,
        ),
        // The oracle logged a country without a set of its own as OTHER; the record names it.
        row_cc(
            "allowed non-exception JP",
            packet("198.51.100.5", New),
            Some("ACCEPT-OTHER"),
            Matched::Default,
            "JP",
        ),
        row_cc(
            "allowed non-exception FR v6",
            packet("2001:db8:4::1", New),
            Some("ACCEPT-OTHER"),
            Matched::Default,
            "FR",
        ),
        // CA is allowed in both shapes, but under an accept default it has no set of its own,
        // so the blocked GB set catches the shared address (oracle first match). The index
        // does not know the policy: the record names the first country that lists the address.
        row_cc(
            "CA/GB overlap: GB wins",
            packet("198.18.0.200", New),
            Some("DROP-GB"),
            Matched::Country(cc("GB")),
            "CA",
        ),
        row_cc(
            "CA alone",
            packet("198.18.0.1", New),
            Some("ACCEPT-OTHER"),
            Matched::Default,
            "CA",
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
        LogSettings::default(),
    );
    let plan = plan.unwrap_or_else(|e| unreachable_plan(&e));
    let index = CountryIndex::build(dataset);
    for r in rows {
        let model = decide(dataset, &shape, &r.packet);
        assert_eq!(model.verdict, r.verdict, "{name} model: {}", r.what);
        assert_eq!(
            model.log_token.as_deref(),
            r.token,
            "{name} model: {}",
            r.what
        );
        assert_eq!(model.matched, r.matched, "{name} model: {}", r.what);
        let compiled = common::lookup(&plan, &r.packet);
        assert_eq!(compiled.verdict, r.verdict, "{name} plan: {}", r.what);
        assert_eq!(
            compiled.logged,
            r.token.is_some(),
            "{name} plan: {}",
            r.what
        );
        // As a TCP SYN the packet is dropped early exactly when it is a dropped new one to an
        // address of the host.
        if r.packet.ct == CtState::New {
            assert_eq!(
                common::early(&plan, &r.packet).is_some(),
                r.verdict == Verdict::Drop && !r.packet.dst_multicast,
                "{name} early: {}",
                r.what
            );
        }
        // The record's country: the code of the oracle's token unless the row says otherwise.
        if let Some(token) = r.token {
            let code = token.split_once('-').map_or(token, |(_, code)| code);
            assert_eq!(
                index.token(r.packet.src),
                r.cc.unwrap_or(code),
                "{name} index: {}",
                r.what
            );
        }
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
/// only the deciding rule differs.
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
        LogSettings::default(),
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
        (compiled.verdict, compiled.logged),
        (Verdict::Accept, false)
    );
    assert_eq!(model.matched, Matched::Protected(KR));
}

/// Under a drop default nothing a blocked country owns is in the kernel; under an accept
/// default nothing an allowed country owns is, the protected one's own set aside.
#[test]
fn only_the_exceptions_to_the_default_are_compiled() {
    use geoblock_core::compile::plan::ChainKind;
    let data = fixture();
    let kr = ProtectedCountries::default();
    let dropping = compile(&data, &drop_rules(), &kr, LogSettings::default())
        .unwrap_or_else(|e| unreachable_plan(&e));
    // The private networks (KR's 10.9.0.0/24 is inside one), CA and KR; FR's 192.0.2.128/25
    // belongs to DE, which lists it first.
    assert_eq!(
        dropping.src4(),
        [
            v4("10.0.0.0/8"),
            v4("169.254.0.0/16"),
            v4("172.16.0.0/12"),
            v4("192.168.0.0/16"),
            v4("198.18.0.0/24"),
            v4("203.0.113.0/24"),
        ]
    );
    assert_eq!(
        dropping.src6(),
        [
            v6("2001:db8:1::/48"),
            v6("2001:db8:4::/48"),
            v6("fc00::/7"),
            v6("fe80::/10"),
        ]
    );
    assert_eq!(dropping.exception_kind(), ChainKind::Allow);
    assert!(dropping.chains().iter().all(|c| c.kind != ChainKind::Deny));
    let accepting = compile(&data, &accept_rules(), &kr, LogSettings::default())
        .unwrap_or_else(|e| unreachable_plan(&e));
    // DE, GB, and US outside the private networks.
    assert_eq!(
        accepting.src4(),
        [
            v4("192.0.2.0/24"),
            v4("198.18.0.128/25"),
            v4("198.51.100.128/25"),
        ]
    );
    assert_eq!(accepting.src6(), [v6("2001:db8:2::/48")]);
    assert_eq!(accepting.exception_kind(), ChainKind::Deny);
    for plan in [&dropping, &accepting] {
        assert_eq!(plan.always4(), [v4("10.9.0.0/24"), v4("203.0.113.0/24")]);
        assert_eq!(plan.always6(), [v6("2001:db8:1::/48")]);
    }
}
