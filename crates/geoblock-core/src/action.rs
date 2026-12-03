//! Contract: rule actions, rule kinds and kernel verdicts.
//! Inputs: user or stored text. Outputs: `Action`, `RuleKind`, `Verdict` and their spellings.
//! Invariants: `Action::parse` normalises like `store.py::_action` (Python `strip().lower()`,
//! then `allow|block`); serde forms are the lowercase words used by the database and JSON output,
//! and a `Verdict` is also read as `ACCEPT`/`DROP` (the kernel log records).
//! Must not: accept any other spelling.

use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::pytext::py_strip;

/// What a rule asks for a country.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Allow,
    Block,
}

impl Action {
    /// Python `str(value).strip().lower()` must be `allow` or `block`.
    pub fn parse(text: &str) -> Result<Self, CoreError> {
        match py_strip(text).to_lowercase().as_str() {
            "allow" => Ok(Self::Allow),
            "block" => Ok(Self::Block),
            _ => Err(CoreError::InvalidAction(text.to_owned())),
        }
    }

    /// Accept only the canonical stored form: exactly `allow` or `block`.
    pub fn from_canonical(text: &str) -> Result<Self, CoreError> {
        match text {
            "allow" => Ok(Self::Allow),
            "block" => Ok(Self::Block),
            _ => Err(CoreError::InvalidAction(text.to_owned())),
        }
    }

    /// `allow` or `block`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Block => "block",
        }
    }
}

/// Where a country's effective action comes from.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleKind {
    Default,
    Permanent,
    Override,
}

impl RuleKind {
    /// `default`, `permanent` or `override`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Permanent => "permanent",
            Self::Override => "override",
        }
    }
}

/// The kernel decision for a packet. Serialized lower case; also read in the upper case the
/// kernel log records use (`ACCEPT`, `DROP`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    #[serde(alias = "ACCEPT")]
    Accept,
    #[serde(alias = "DROP")]
    Drop,
}

impl Verdict {
    /// nft spelling: `accept` or `drop`.
    #[must_use]
    pub fn as_nft(self) -> &'static str {
        match self {
            Self::Accept => "accept",
            Self::Drop => "drop",
        }
    }

    /// iptables target spelling used by the oracle: `ACCEPT` or `DROP`.
    #[must_use]
    pub fn as_python(self) -> &'static str {
        match self {
            Self::Accept => "ACCEPT",
            Self::Drop => "DROP",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Action, RuleKind, Verdict};
    use crate::error::CoreError;

    #[test]
    fn action_parse_normalises_like_the_oracle() {
        assert_eq!(Action::parse(" ALLOW\t"), Ok(Action::Allow));
        assert_eq!(Action::parse("Block"), Ok(Action::Block));
        // Python lowercases the Kelvin sign to `k`.
        assert_eq!(Action::parse("bloc\u{212a}"), Ok(Action::Block));
        for bad in ["", "deny", "allowed", "al low", "accept"] {
            assert_eq!(
                Action::parse(bad),
                Err(CoreError::InvalidAction(bad.into()))
            );
        }
    }

    #[test]
    fn serde_uses_the_as_str_spelling() {
        for action in [Action::Allow, Action::Block] {
            let json = serde_json::to_string(&action).ok();
            assert_eq!(json, Some(format!("\"{}\"", action.as_str())));
            assert_eq!(
                serde_json::from_str::<Action>(&format!("\"{}\"", action.as_str())).ok(),
                Some(action)
            );
        }
        for kind in [RuleKind::Default, RuleKind::Permanent, RuleKind::Override] {
            assert_eq!(
                serde_json::to_string(&kind).ok(),
                Some(format!("\"{}\"", kind.as_str()))
            );
        }
        for verdict in [Verdict::Accept, Verdict::Drop] {
            assert_eq!(
                serde_json::to_string(&verdict).ok(),
                Some(format!("\"{}\"", verdict.as_nft()))
            );
        }
        assert!(serde_json::from_str::<Action>("\"ALLOW\"").is_err());
    }
}
