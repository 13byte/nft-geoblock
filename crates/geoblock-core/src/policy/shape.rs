//! Contract: the oracle's policy shape (`firewall.py` `_policy_shape` with
//! `_always_allowed_countries`).
//! Inputs: effective actions per country, the dataset catalog, the protected countries.
//! Outputs: `PolicyShape` (it carries the protected set it was built for).
//! Invariants: `allowed = protected ∪ {code: rules[code] == allow}` over catalog codes,
//! `blocked = catalog − allowed`; default `Drop` with `exceptions = allowed` when
//! `|allowed| <= |blocked|`, otherwise default `Accept` with `exceptions = blocked`; exceptions
//! are sorted ascending; a protected country is allowed by every shape. Errors in the oracle's
//! order: a protected country without IPv4 or IPv6 ranges first, then a rule for a country
//! outside the catalog.
//! Must not: let a stored `block` for a protected country make it blocked.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::action::{Action, Verdict};
use crate::country::{CountryCode, ProtectedCountries};
use crate::dataset::CatalogCounts;
use crate::error::CoreError;
use crate::net::Family;

/// Default verdict plus the countries that deviate from it.
#[derive(Clone, PartialEq, Eq, Debug, Serialize)]
pub struct PolicyShape {
    pub default: Verdict,
    /// Sorted ascending: allowed countries (default drop) or blocked countries (default accept).
    pub exceptions: Vec<CountryCode>,
    /// The countries accepted before the shape is consulted.
    pub protected: ProtectedCountries,
}

impl PolicyShape {
    /// True when the shape allows `code` (protected countries are always exceptions of a drop
    /// shape and never exceptions of an accept shape).
    #[must_use]
    pub fn is_allowed(&self, code: CountryCode) -> bool {
        let listed = self.exceptions.binary_search(&code).is_ok();
        match self.default {
            Verdict::Drop => listed,
            Verdict::Accept => !listed,
        }
    }

    /// True when the oracle would give `code` (a catalog country) a country set of its own
    /// after the protected ones: every non-protected country under a drop default, only the
    /// exceptions under an accept default (`_policy_set_codes`).
    #[must_use]
    pub fn participates(&self, code: CountryCode) -> bool {
        !self.protected.contains(code)
            && match self.default {
                Verdict::Drop => true,
                Verdict::Accept => self.exceptions.binary_search(&code).is_ok(),
            }
    }

    /// Verdict the shape gives `code`.
    #[must_use]
    pub fn verdict(&self, code: CountryCode) -> Verdict {
        if self.is_allowed(code) {
            Verdict::Accept
        } else {
            Verdict::Drop
        }
    }
}

/// `_always_allowed_countries`: every protected country needs ranges in both families.
fn check_protected(
    catalog: &CatalogCounts,
    protected: &ProtectedCountries,
) -> Result<(), CoreError> {
    for code in protected.iter() {
        if !Family::ALL.iter().all(|&f| catalog.has_family(code, f)) {
            return Err(CoreError::ProtectedCountryWithoutRanges(code));
        }
    }
    Ok(())
}

/// The oracle's `_policy_shape` (see the module contract).
pub fn policy_shape(
    rules: &BTreeMap<CountryCode, Action>,
    catalog: &CatalogCounts,
    protected: &ProtectedCountries,
) -> Result<PolicyShape, CoreError> {
    check_protected(catalog, protected)?;
    if let Some(&unknown) = rules.keys().find(|c| !catalog.counts.contains_key(c)) {
        return Err(CoreError::PolicyCountryNotInDataset(unknown));
    }
    let (allowed, blocked): (Vec<CountryCode>, Vec<CountryCode>) = catalog
        .counts
        .keys()
        .partition(|&&code| protected.contains(code) || rules.get(&code) == Some(&Action::Allow));
    Ok(if allowed.len() <= blocked.len() {
        PolicyShape {
            default: Verdict::Drop,
            exceptions: allowed,
            protected: protected.clone(),
        }
    } else {
        PolicyShape {
            default: Verdict::Accept,
            exceptions: blocked,
            protected: protected.clone(),
        }
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{PolicyShape, policy_shape};
    use crate::action::{Action, Verdict};
    use crate::country::{CountryCode, KR, ProtectedCountries};
    use crate::dataset::CatalogCounts;
    use crate::error::CoreError;

    fn cc(text: &str) -> CountryCode {
        CountryCode::from_canonical(text).unwrap_or(KR)
    }

    fn kr() -> ProtectedCountries {
        ProtectedCountries::default()
    }

    fn catalog(rows: &[(&str, u64, u64)]) -> CatalogCounts {
        rows.iter().map(|&(c, a, b)| (cc(c), a, b)).collect()
    }

    #[test]
    fn shapes_and_ties() {
        let cat = catalog(&[("KR", 1, 1), ("US", 1, 0), ("JP", 0, 1), ("DE", 1, 1)]);
        let rules = BTreeMap::from([(KR, Action::Block), (cc("US"), Action::Allow)]);
        // allowed {KR, US} == blocked {DE, JP}: a tie is a drop default.
        assert_eq!(
            policy_shape(&rules, &cat, &kr()),
            Ok(PolicyShape {
                default: Verdict::Drop,
                exceptions: vec![KR, cc("US")],
                protected: kr(),
            })
        );
        let rules = BTreeMap::from([(cc("US"), Action::Allow), (cc("JP"), Action::Allow)]);
        let shape = policy_shape(&rules, &cat, &kr());
        assert_eq!(
            shape,
            Ok(PolicyShape {
                default: Verdict::Accept,
                exceptions: vec![cc("DE")],
                protected: kr(),
            })
        );
        let shape = shape.unwrap_or(PolicyShape {
            default: Verdict::Drop,
            exceptions: vec![],
            protected: kr(),
        });
        assert!(shape.is_allowed(KR) && shape.is_allowed(cc("US")) && !shape.is_allowed(cc("DE")));
        assert!(!shape.participates(KR) && shape.participates(cc("DE")));
        assert!(!shape.participates(cc("US")));
    }

    #[test]
    fn errors_in_oracle_order() {
        let missing_v6 = catalog(&[("KR", 1, 0), ("US", 1, 1)]);
        let unknown = BTreeMap::from([(cc("ZZ"), Action::Allow)]);
        assert_eq!(
            policy_shape(&unknown, &missing_v6, &kr()),
            Err(CoreError::ProtectedCountryWithoutRanges(KR))
        );
        let fine = catalog(&[("KR", 1, 1)]);
        assert_eq!(
            policy_shape(&unknown, &fine, &kr()),
            Err(CoreError::PolicyCountryNotInDataset(cc("ZZ")))
        );
        assert_eq!(
            policy_shape(&BTreeMap::new(), &catalog(&[("US", 1, 1)]), &kr()),
            Err(CoreError::ProtectedCountryWithoutRanges(KR))
        );
    }

    #[test]
    fn a_configured_protected_set_takes_the_place_of_kr() {
        let cat = catalog(&[("KR", 1, 1), ("US", 1, 1), ("JP", 1, 1), ("DE", 1, 1)]);
        let protected = ProtectedCountries::new([cc("US"), cc("DE")]).unwrap_or_default();
        // A stored block of a protected country is ignored; KR is blocked like any other.
        let rules = BTreeMap::from([(cc("US"), Action::Block)]);
        let shape = policy_shape(&rules, &cat, &protected);
        assert_eq!(
            shape,
            Ok(PolicyShape {
                default: Verdict::Drop,
                exceptions: vec![cc("DE"), cc("US")],
                protected: protected.clone(),
            })
        );
        let shape = shape.unwrap_or(PolicyShape {
            default: Verdict::Accept,
            exceptions: vec![],
            protected: kr(),
        });
        assert!(shape.is_allowed(cc("US")) && shape.is_allowed(cc("DE")));
        assert!(!shape.is_allowed(KR) && shape.participates(KR));
        assert!(!shape.participates(cc("US")) && !shape.participates(cc("DE")));
        // Every protected country needs both families, the first missing one is named.
        let missing = catalog(&[("KR", 1, 1), ("US", 1, 1), ("DE", 0, 1)]);
        assert_eq!(
            policy_shape(&BTreeMap::new(), &missing, &protected),
            Err(CoreError::ProtectedCountryWithoutRanges(cc("DE")))
        );
    }
}
