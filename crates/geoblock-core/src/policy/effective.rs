//! Contract: effective rule per catalog country, a pure port of `store.py`
//! `get_effective_rules` (action) and `list_countries_with_status` (kind, expiry).
//! Inputs: the catalog (the `countries` table), permanent policies, overrides, the protected
//! countries, `now`.
//! Outputs: one `EffectiveRule` per catalog country, nothing else (rows naming a country outside
//! the catalog are ignored, as the oracle's `if code in rules` does).
//! Invariants: precedence is default (`allow` for protected, else `block`) < permanent policy <
//! active override (`expires_at > now`, ascending id, last wins) < forced `allow` for protected
//! countries; a protected country always reports kind `Default` and no expiry, whatever rows
//! exist (oracle order of the `kind` branches).
//! Must not: read the clock; let any stored row block a protected country.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::action::{Action, RuleKind};
use crate::country::{CountryCode, ProtectedCountries};
use crate::time::UtcSecond;

/// One stored override row.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct OverrideInput {
    pub id: i64,
    pub country: CountryCode,
    pub action: Action,
    pub expires_at: UtcSecond,
}

/// The rule in force for one country.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize)]
pub struct EffectiveRule {
    pub action: Action,
    pub kind: RuleKind,
    pub expires_at: Option<UtcSecond>,
}

/// Effective rule of every catalog country (see the module contract).
#[must_use]
pub fn effective_rules(
    catalog: &BTreeSet<CountryCode>,
    policies: &BTreeMap<CountryCode, Action>,
    overrides: &[OverrideInput],
    protected: &ProtectedCountries,
    now: UtcSecond,
) -> BTreeMap<CountryCode, EffectiveRule> {
    let mut active: Vec<&OverrideInput> = overrides
        .iter()
        .filter(|o| o.expires_at > now && catalog.contains(&o.country))
        .collect();
    // `ORDER BY id`; ids are unique primary keys, the stable sort keeps input order otherwise.
    active.sort_by_key(|o| o.id);
    let mut latest: BTreeMap<CountryCode, &OverrideInput> = BTreeMap::new();
    for row in active {
        latest.insert(row.country, row);
    }
    catalog
        .iter()
        .map(|&code| {
            let rule = if protected.contains(code) {
                EffectiveRule {
                    action: Action::Allow,
                    kind: RuleKind::Default,
                    expires_at: None,
                }
            } else if let Some(row) = latest.get(&code) {
                EffectiveRule {
                    action: row.action,
                    kind: RuleKind::Override,
                    expires_at: Some(row.expires_at),
                }
            } else if let Some(&action) = policies.get(&code) {
                EffectiveRule {
                    action,
                    kind: RuleKind::Permanent,
                    expires_at: None,
                }
            } else {
                EffectiveRule {
                    action: Action::Block,
                    kind: RuleKind::Default,
                    expires_at: None,
                }
            };
            (code, rule)
        })
        .collect()
}

/// Only the actions (`get_effective_rules`), the input of `policy_shape` and `compile`.
#[must_use]
pub fn actions(rules: &BTreeMap<CountryCode, EffectiveRule>) -> BTreeMap<CountryCode, Action> {
    rules
        .iter()
        .map(|(&code, rule)| (code, rule.action))
        .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::{EffectiveRule, OverrideInput, actions, effective_rules};
    use crate::action::{Action, RuleKind};
    use crate::country::{CountryCode, KR, ProtectedCountries};
    use crate::time::UtcSecond;

    fn cc(text: &str) -> CountryCode {
        CountryCode::from_canonical(text).unwrap_or(KR)
    }

    fn at(seconds: i64) -> UtcSecond {
        UtcSecond::from_unix(seconds).unwrap_or(UtcSecond::MIN)
    }

    fn rule(action: Action, kind: RuleKind, expires_at: Option<i64>) -> EffectiveRule {
        EffectiveRule {
            action,
            kind,
            expires_at: expires_at.map(at),
        }
    }

    #[test]
    fn precedence_and_protection() {
        let catalog: BTreeSet<CountryCode> = ["KR", "US", "JP", "DE", "FR"]
            .iter()
            .map(|c| cc(c))
            .collect();
        let policies = BTreeMap::from([
            (KR, Action::Block),
            (cc("US"), Action::Allow),
            (cc("JP"), Action::Allow),
            (cc("XX"), Action::Allow),
        ]);
        let overrides = [
            OverrideInput {
                id: 7,
                country: cc("JP"),
                action: Action::Block,
                expires_at: at(200),
            },
            OverrideInput {
                id: 3,
                country: cc("JP"),
                action: Action::Allow,
                expires_at: at(300),
            },
            OverrideInput {
                id: 9,
                country: KR,
                action: Action::Block,
                expires_at: at(500),
            },
            OverrideInput {
                id: 1,
                country: cc("DE"),
                action: Action::Allow,
                expires_at: at(100),
            },
            OverrideInput {
                id: 2,
                country: cc("XX"),
                action: Action::Block,
                expires_at: at(900),
            },
        ];
        let protected = ProtectedCountries::default();
        let rules = effective_rules(&catalog, &policies, &overrides, &protected, at(100));
        let expected = BTreeMap::from([
            (KR, rule(Action::Allow, RuleKind::Default, None)),
            (cc("US"), rule(Action::Allow, RuleKind::Permanent, None)),
            // Highest id wins even though its expiry is earlier.
            (cc("JP"), rule(Action::Block, RuleKind::Override, Some(200))),
            // expires_at == now is expired.
            (cc("DE"), rule(Action::Block, RuleKind::Default, None)),
            (cc("FR"), rule(Action::Block, RuleKind::Default, None)),
        ]);
        assert_eq!(rules, expected);
        let plain = actions(&rules);
        assert_eq!(plain.get(&KR), Some(&Action::Allow));
        assert_eq!(plain.len(), 5);
        assert!(!plain.contains_key(&cc("XX")));

        // Another protected set: its stored block is overridden, and KR follows its own rows.
        let protected = ProtectedCountries::new([cc("JP")]).unwrap_or_default();
        let rules = effective_rules(&catalog, &policies, &overrides, &protected, at(100));
        assert_eq!(
            rules.get(&cc("JP")),
            Some(&rule(Action::Allow, RuleKind::Default, None))
        );
        assert_eq!(
            rules.get(&KR),
            Some(&rule(Action::Block, RuleKind::Override, Some(500)))
        );
    }
}
