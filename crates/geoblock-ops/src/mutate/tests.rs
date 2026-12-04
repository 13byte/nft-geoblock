//! Contract: request -> mutation translation against the oracle's `cli.py` behaviours.

use std::collections::{BTreeMap, BTreeSet};

use geoblock_core::action::Action;
use geoblock_core::country::{BlockableCountry, CountryCode, KR, ProtectedCountries};
use geoblock_core::duration::DurationSpec;
use geoblock_core::time::UtcSecond;
use geoblock_state::{Mutation, PolicyMap};

use super::{PolicyRequest, Translation, translate};
use crate::error::OpsError;

fn cc(text: &str) -> CountryCode {
    CountryCode::from_canonical(text).unwrap()
}

fn kr() -> ProtectedCountries {
    ProtectedCountries::default()
}

fn catalog(codes: &[&str]) -> BTreeSet<CountryCode> {
    codes.iter().map(|c| cc(c)).collect()
}

fn now() -> UtcSecond {
    UtcSecond::from_unix(1_800_000_000).unwrap()
}

fn code_of(result: Result<Translation, OpsError>) -> &'static str {
    result.map(|_| "ok").unwrap_or_else(|e| e.code().as_str())
}

#[test]
fn permanent_and_temporary_single_country_rules() {
    let cat = catalog(&["KR", "US", "JP"]);
    let allow = PolicyRequest::Allow {
        country: cc("US"),
        duration: None,
        reason: String::new(),
    };
    assert_eq!(
        translate(&allow, &cat, &kr(), now()).unwrap(),
        Translation {
            mutations: vec![Mutation::SetAllow(cc("US"))],
            countries: vec![cc("US")],
            expires_at: None
        }
    );
    let blockable = BlockableCountry::new(cc("JP"), &kr()).unwrap();
    let block = PolicyRequest::Block {
        country: cc("JP"),
        duration: None,
        reason: String::new(),
    };
    assert_eq!(
        translate(&block, &cat, &kr(), now()).unwrap().mutations,
        vec![Mutation::SetBlock(blockable)]
    );

    let day = DurationSpec { seconds: 86_400 };
    let expires = UtcSecond::from_unix(1_800_086_400).unwrap();
    let temp = PolicyRequest::Block {
        country: cc("JP"),
        duration: Some(day),
        reason: "abuse".into(),
    };
    assert_eq!(
        translate(&temp, &cat, &kr(), now()).unwrap(),
        Translation {
            mutations: vec![Mutation::AddOverrideBlock {
                country: blockable,
                expires_at: expires,
                reason: "abuse".into()
            }],
            countries: vec![cc("JP")],
            expires_at: Some(expires),
        }
    );
    let temp = PolicyRequest::Allow {
        country: KR,
        duration: Some(day),
        reason: String::new(),
    };
    assert_eq!(
        translate(&temp, &cat, &kr(), now()).unwrap().mutations,
        vec![Mutation::AddOverrideAllow {
            country: KR,
            expires_at: expires,
            reason: String::new()
        }]
    );
    let huge = PolicyRequest::Allow {
        country: cc("US"),
        duration: Some(DurationSpec {
            seconds: u64::MAX / 2,
        }),
        reason: String::new(),
    };
    assert_eq!(
        code_of(translate(&huge, &cat, &kr(), now())),
        "duration_out_of_range"
    );
}

#[test]
fn countries_outside_the_catalog_are_refused() {
    let cat = catalog(&["KR", "US"]);
    let block = PolicyRequest::Block {
        country: cc("ZZ"),
        duration: None,
        reason: String::new(),
    };
    assert_eq!(
        code_of(translate(&block, &cat, &kr(), now())),
        "unknown_country"
    );
    let unknown = PolicyRequest::Allow {
        country: cc("ZZ"),
        duration: None,
        reason: String::new(),
    };
    assert_eq!(
        code_of(translate(&unknown, &cat, &kr(), now())),
        "unknown_country"
    );
    let remove = PolicyRequest::Remove {
        country: cc("ZZ"),
        keep_overrides: false,
    };
    assert_eq!(
        code_of(translate(&remove, &cat, &kr(), now())),
        "unknown_country"
    );
}

#[test]
fn remove_drops_overrides_unless_kept() {
    let cat = catalog(&["KR", "US"]);
    let remove = PolicyRequest::Remove {
        country: cc("US"),
        keep_overrides: false,
    };
    assert_eq!(
        translate(&remove, &cat, &kr(), now()).unwrap().mutations,
        vec![
            Mutation::RemovePolicy(cc("US")),
            Mutation::RemoveOverrides(cc("US"))
        ]
    );
    let keep = PolicyRequest::Remove {
        country: cc("US"),
        keep_overrides: true,
    };
    assert_eq!(
        translate(&keep, &cat, &kr(), now()).unwrap().mutations,
        vec![Mutation::RemovePolicy(cc("US"))]
    );
    // Removing the protected country's row is allowed (it stays allowed by construction).
    let remove_kr = PolicyRequest::Remove {
        country: KR,
        keep_overrides: true,
    };
    assert_eq!(
        translate(&remove_kr, &cat, &kr(), now()).unwrap().countries,
        vec![KR]
    );
}

#[test]
fn bulk_requests_follow_the_oracle() {
    let cat = catalog(&["KR", "US", "JP", "DE"]);
    let all = translate(&PolicyRequest::AllowAll, &cat, &kr(), now()).unwrap();
    let every_allow: BTreeMap<CountryCode, Action> =
        cat.iter().map(|c| (*c, Action::Allow)).collect();
    assert_eq!(
        all.mutations,
        vec![
            Mutation::ClearOverrides,
            Mutation::ReplacePolicies(PolicyMap::new(every_allow, &kr()).unwrap())
        ]
    );
    assert_eq!(all.countries, cat.iter().copied().collect::<Vec<_>>());

    let except = PolicyRequest::BlockAll {
        except: vec![cc("JP")],
    };
    let expected = BTreeMap::from([
        (cc("DE"), Action::Block),
        (cc("JP"), Action::Allow),
        (KR, Action::Allow),
        (cc("US"), Action::Block),
    ]);
    let blocked = translate(&except, &cat, &kr(), now()).unwrap();
    assert_eq!(blocked.countries, vec![cc("DE"), cc("JP"), KR, cc("US")]);
    assert_eq!(
        blocked.mutations,
        vec![
            Mutation::ClearOverrides,
            Mutation::ReplacePolicies(PolicyMap::new(expected, &kr()).unwrap())
        ]
    );
    // KR named explicitly in --except changes nothing.
    let with_kr = PolicyRequest::BlockAll {
        except: vec![KR, cc("JP")],
    };
    assert_eq!(
        translate(&with_kr, &cat, &kr(), now()).unwrap(),
        translate(&except, &cat, &kr(), now()).unwrap()
    );

    let unknown = PolicyRequest::BlockAll {
        except: vec![cc("ZZ"), cc("AA"), cc("JP")],
    };
    match translate(&unknown, &cat, &kr(), now()) {
        Err(OpsError::UnknownExceptCountry(codes)) => assert_eq!(codes, vec![cc("AA"), cc("ZZ")]),
        other => panic!("unexpected {other:?}"),
    }
    // The oracle always adds KR to the kept set: a catalog without KR reports it unknown.
    match translate(
        &PolicyRequest::BlockAll { except: vec![] },
        &catalog(&["US"]),
        &kr(),
        now(),
    ) {
        Err(OpsError::UnknownExceptCountry(codes)) => assert_eq!(codes, vec![KR]),
        other => panic!("unexpected {other:?}"),
    }
    let empty = BTreeSet::new();
    assert_eq!(
        code_of(translate(&PolicyRequest::AllowAll, &empty, &kr(), now())),
        "empty_catalog"
    );
    let block_all = PolicyRequest::BlockAll {
        except: vec![cc("ZZ")],
    };
    assert_eq!(
        code_of(translate(&block_all, &empty, &kr(), now())),
        "empty_catalog"
    );
}

#[test]
fn the_configured_protected_countries_are_the_ones_refused_and_kept() {
    let cat = catalog(&["KR", "US", "JP", "DE"]);
    let protected = ProtectedCountries::new([cc("US"), cc("DE")]).unwrap();
    let block = |code: &str| PolicyRequest::Block {
        country: cc(code),
        duration: None,
        reason: String::new(),
    };
    for code in ["US", "DE"] {
        assert_eq!(
            code_of(translate(&block(code), &cat, &protected, now())),
            "protected_country"
        );
    }
    // KR is an ordinary country under this configuration.
    assert_eq!(
        translate(&block("KR"), &cat, &protected, now())
            .unwrap()
            .countries,
        vec![KR]
    );
    assert_eq!(
        code_of(translate(&block("KR"), &cat, &kr(), now())),
        "protected_country"
    );
    // block-all keeps the protected countries and the exceptions, and nothing else.
    let except = PolicyRequest::BlockAll {
        except: vec![cc("JP")],
    };
    let expected = BTreeMap::from([
        (cc("DE"), Action::Allow),
        (cc("JP"), Action::Allow),
        (KR, Action::Block),
        (cc("US"), Action::Allow),
    ]);
    assert_eq!(
        translate(&except, &cat, &protected, now())
            .unwrap()
            .mutations,
        vec![
            Mutation::ClearOverrides,
            Mutation::ReplacePolicies(PolicyMap::new(expected, &protected).unwrap())
        ]
    );
    // A protected country the catalog lacks is reported like an unknown exception.
    match translate(&except, &catalog(&["KR", "JP", "US"]), &protected, now()) {
        Err(OpsError::UnknownExceptCountry(codes)) => assert_eq!(codes, vec![cc("DE")]),
        other => panic!("unexpected {other:?}"),
    }
}
