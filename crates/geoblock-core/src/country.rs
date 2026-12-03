//! Contract: ISO-3166 alpha-2 country codes and the protected-country invariant.
//! Inputs: user or stored text. Outputs: `CountryCode` (always two ASCII uppercase letters) and
//! `BlockableCountry` (a code that is not protected).
//! Invariants: `CountryCode::parse` normalises exactly like `store.py::_country_code`
//! (Python `str(value).strip().upper()` then `^[A-Z]{2}$`); `BlockableCountry` can only be built
//! by `BlockableCountry::new`, which refuses every code in `PROTECTED_COUNTRIES`
//! (mirrors `settings.DEFAULT_ALLOWED_COUNTRIES`).
//! Must not: deserialize a `BlockableCountry`, or accept a code outside `A-Z`.

use core::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::CoreError;
use crate::pytext::py_strip;

/// Two ASCII uppercase letters. Ordered like the string.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct CountryCode([u8; 2]);

/// The always-allowed country (Republic of Korea).
pub const KR: CountryCode = CountryCode(*b"KR");

/// Countries that are always allowed, in oracle order (`settings.DEFAULT_ALLOWED_COUNTRIES`).
pub const PROTECTED_COUNTRIES: [CountryCode; 1] = [KR];

impl CountryCode {
    /// Normalise user text like the oracle: Python `strip()`, Unicode `upper()`, then exactly two
    /// letters `A-Z`. The error carries the original text.
    pub fn parse(text: &str) -> Result<Self, CoreError> {
        let upper = py_strip(text).to_uppercase();
        Self::from_canonical(&upper).map_err(|_| CoreError::InvalidCountryCode(text.to_owned()))
    }

    /// Accept only the canonical stored form: exactly two ASCII uppercase letters.
    pub fn from_canonical(text: &str) -> Result<Self, CoreError> {
        match *text.as_bytes() {
            [a, b] if a.is_ascii_uppercase() && b.is_ascii_uppercase() => Ok(Self([a, b])),
            _ => Err(CoreError::InvalidCountryCode(text.to_owned())),
        }
    }

    /// The two-letter text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        // Both bytes are ASCII letters by construction, so this never takes the fallback.
        core::str::from_utf8(&self.0).unwrap_or("??")
    }

    /// True for a code in `PROTECTED_COUNTRIES`.
    #[must_use]
    pub fn is_protected(self) -> bool {
        PROTECTED_COUNTRIES.contains(&self)
    }
}

impl fmt::Display for CountryCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for CountryCode {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for CountryCode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::from_canonical(&text).map_err(serde::de::Error::custom)
    }
}

/// A country that may be blocked: never one of `PROTECTED_COUNTRIES`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct BlockableCountry(CountryCode);

impl BlockableCountry {
    /// Fails with `ProtectedCountry` for a protected code.
    pub fn new(code: CountryCode) -> Result<Self, CoreError> {
        if code.is_protected() {
            Err(CoreError::ProtectedCountry(code))
        } else {
            Ok(Self(code))
        }
    }

    /// The wrapped code.
    #[must_use]
    pub fn get(self) -> CountryCode {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{BlockableCountry, CountryCode, KR};
    use crate::error::CoreError;

    #[test]
    fn parse_normalises_like_the_oracle() {
        assert_eq!(
            CountryCode::parse(" kr\n").map(|c| c.to_string()),
            Ok("KR".to_owned())
        );
        assert_eq!(
            CountryCode::parse("Us").map(|c| c.to_string()),
            Ok("US".to_owned())
        );
        // Python `"ß".upper() == "SS"` and `"\u{131}".upper() == "I"`.
        assert_eq!(
            CountryCode::parse("ß").map(|c| c.to_string()),
            Ok("SS".to_owned())
        );
        assert_eq!(
            CountryCode::parse("k\u{131}").map(|c| c.to_string()),
            Ok("KI".to_owned())
        );
        assert_eq!(
            CountryCode::parse("\u{1c}de\u{3000}").map(|c| c.to_string()),
            Ok("DE".into())
        );
        for bad in ["", "K", "KOR", "K1", "K R", "é", "ÉS", "\u{200b}KR"] {
            assert_eq!(
                CountryCode::parse(bad),
                Err(CoreError::InvalidCountryCode(bad.into()))
            );
        }
    }

    #[test]
    fn canonical_form_is_strict() {
        assert!(CountryCode::from_canonical("KR").is_ok());
        assert!(CountryCode::from_canonical("kr").is_err());
        assert!(CountryCode::from_canonical(" KR").is_err());
    }

    #[test]
    fn protected_countries_cannot_be_blocked() {
        assert!(KR.is_protected());
        assert_eq!(
            BlockableCountry::new(KR),
            Err(CoreError::ProtectedCountry(KR))
        );
        let us = CountryCode::from_canonical("US").map(BlockableCountry::new);
        assert_eq!(
            us.map(|b| b.map(|b| b.get().to_string())),
            Ok(Ok("US".to_owned()))
        );
    }

    #[test]
    fn serde_round_trip_and_validation() {
        let code = CountryCode::from_canonical("JP");
        let json = code.map(|c| serde_json::to_string(&c).ok());
        assert_eq!(json, Ok(Some("\"JP\"".to_owned())));
        assert!(serde_json::from_str::<CountryCode>("\"JP\"").is_ok());
        assert!(serde_json::from_str::<CountryCode>("\"jp\"").is_err());
        assert!(serde_json::from_str::<CountryCode>("\"JPN\"").is_err());
    }

    proptest! {
        #[test]
        fn parse_is_idempotent(text in "\\PC{0,4}") {
            if let Ok(code) = CountryCode::parse(&text) {
                prop_assert_eq!(CountryCode::parse(code.as_str()), Ok(code));
                prop_assert_eq!(CountryCode::from_canonical(code.as_str()), Ok(code));
            }
        }

        #[test]
        fn every_letter_pair_parses_in_any_case(a in b'A'..=b'Z', b in b'A'..=b'Z', lower in any::<bool>()) {
            let text: String = [a, b].iter().map(|&x| {
                let c = char::from(x);
                if lower { c.to_ascii_lowercase() } else { c }
            }).collect();
            let code = CountryCode::parse(&text);
            prop_assert_eq!(code.map(|c| c.to_string()), Ok(text.to_ascii_uppercase()));
        }
    }
}
