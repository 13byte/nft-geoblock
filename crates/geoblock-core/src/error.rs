//! Contract: the single error enum of `geoblock-core`.
//! Inputs: none (value type). Outputs: `CoreError` values with a short English `Display`
//! message and a `code()`: one `Code` per variant, whose `as_str` is lower snake case.
//! Invariants: `Code::ALL` lists every code; code texts never change once published because
//! `nft-geoblock schema` lists them.
//! Must not: carry I/O errors, wrap foreign error types, or format host data beyond the
//! offending input text.

use core::fmt;

use serde::{Serialize, Serializer};

use crate::action::Verdict;
use crate::country::CountryCode;

/// Every failure `geoblock-core` can report. Matched explicitly by callers (no `non_exhaustive`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoreError {
    /// Text that does not normalise to two ASCII letters.
    InvalidCountryCode(String),
    /// A block was requested for a country that is always allowed.
    ProtectedCountry(CountryCode),
    /// Text that is neither `allow` nor `block`.
    InvalidAction(String),
    /// Text that is not `<N>(m|h|d|w)` with `N >= 1`.
    InvalidDuration(String),
    /// A syntactically valid duration whose length or expiry leaves the calendar range.
    DurationOutOfRange(String),
    /// Text or a second count that is not a valid instant in years 1..=9999.
    InvalidTimestamp(String),
    /// Text that is not a strict CIDR network of the expected family.
    InvalidCidr(String),
    /// Text that is not an IP address.
    InvalidAddress(String),
    /// Text that is not 64 lowercase hexadecimal digits.
    InvalidSha256(String),
    /// Text that is not an accept-log rate `<count>/<unit>`.
    InvalidRate(String),
    /// An nft script command that does not address only the owned table.
    ForeignTableInScript(String),
    /// Two set intervals overlap; the text names both.
    OverlappingIntervals(String),
    /// A protected country lacks IPv4 or IPv6 ranges in the dataset (oracle
    /// `_always_allowed_countries`); no table may be built without them.
    ProtectedCountryWithoutRanges(CountryCode),
    /// This /16 network of the compiled sets `near4` and `full4` does not agree with `always4` and
    /// `src4`: the table would give the verdict `given` to addresses that get the other one.
    UncoveredNetwork { network: String, given: Verdict },
    /// A policy rule names a country that is not in the dataset catalog (oracle `_policy_shape`).
    PolicyCountryNotInDataset(CountryCode),
}

/// The stable machine-readable identity of a `CoreError` (one per variant).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Code {
    InvalidCountryCode,
    ProtectedCountry,
    InvalidAction,
    InvalidDuration,
    DurationOutOfRange,
    InvalidTimestamp,
    InvalidCidr,
    InvalidAddress,
    InvalidSha256,
    InvalidRate,
    ForeignTableInScript,
    OverlappingIntervals,
    ProtectedCountryWithoutRanges,
    UncoveredNetwork,
    PolicyCountryNotInDataset,
}

impl Code {
    /// Every code, in declaration order.
    pub const ALL: [Code; 15] = [
        Self::InvalidCountryCode,
        Self::ProtectedCountry,
        Self::InvalidAction,
        Self::InvalidDuration,
        Self::DurationOutOfRange,
        Self::InvalidTimestamp,
        Self::InvalidCidr,
        Self::InvalidAddress,
        Self::InvalidSha256,
        Self::InvalidRate,
        Self::ForeignTableInScript,
        Self::OverlappingIntervals,
        Self::ProtectedCountryWithoutRanges,
        Self::UncoveredNetwork,
        Self::PolicyCountryNotInDataset,
    ];

    /// Lower snake case text, listed by `nft-geoblock schema`; never changes once published.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidCountryCode => "invalid_country_code",
            Self::ProtectedCountry => "protected_country",
            Self::InvalidAction => "invalid_action",
            Self::InvalidDuration => "invalid_duration",
            Self::DurationOutOfRange => "duration_out_of_range",
            Self::InvalidTimestamp => "invalid_timestamp",
            Self::InvalidCidr => "invalid_cidr",
            Self::InvalidAddress => "invalid_address",
            Self::InvalidSha256 => "invalid_sha256",
            Self::InvalidRate => "invalid_rate",
            Self::ForeignTableInScript => "foreign_table_in_script",
            Self::OverlappingIntervals => "overlapping_intervals",
            Self::ProtectedCountryWithoutRanges => "protected_country_without_ranges",
            Self::UncoveredNetwork => "uncovered_network",
            Self::PolicyCountryNotInDataset => "policy_country_not_in_dataset",
        }
    }
}

impl Serialize for Code {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl CoreError {
    /// The machine-readable code of this variant.
    #[must_use]
    pub fn code(&self) -> Code {
        match self {
            Self::InvalidCountryCode(_) => Code::InvalidCountryCode,
            Self::ProtectedCountry(_) => Code::ProtectedCountry,
            Self::InvalidAction(_) => Code::InvalidAction,
            Self::InvalidDuration(_) => Code::InvalidDuration,
            Self::DurationOutOfRange(_) => Code::DurationOutOfRange,
            Self::InvalidTimestamp(_) => Code::InvalidTimestamp,
            Self::InvalidCidr(_) => Code::InvalidCidr,
            Self::InvalidAddress(_) => Code::InvalidAddress,
            Self::InvalidSha256(_) => Code::InvalidSha256,
            Self::InvalidRate(_) => Code::InvalidRate,
            Self::ForeignTableInScript(_) => Code::ForeignTableInScript,
            Self::OverlappingIntervals(_) => Code::OverlappingIntervals,
            Self::ProtectedCountryWithoutRanges(_) => Code::ProtectedCountryWithoutRanges,
            Self::UncoveredNetwork { .. } => Code::UncoveredNetwork,
            Self::PolicyCountryNotInDataset(_) => Code::PolicyCountryNotInDataset,
        }
    }
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCountryCode(text) => {
                write!(
                    f,
                    "invalid country code {text:?}: expected two ASCII letters"
                )
            }
            Self::ProtectedCountry(code) => write!(f, "{code} is always allowed"),
            Self::InvalidAction(text) => {
                write!(f, "invalid action {text:?}: expected allow or block")
            }
            Self::InvalidDuration(text) => write!(
                f,
                "invalid duration {text:?}: use Nm/Nh/Nd/Nw with N >= 1 (e.g. 30m, 24h, 7d, 1w)"
            ),
            Self::DurationOutOfRange(text) => {
                write!(
                    f,
                    "duration {text:?} places the expiry beyond the supported calendar"
                )
            }
            Self::InvalidTimestamp(text) => write!(
                f,
                "invalid timestamp {text:?}: expected an ISO-8601 instant in years 1..9999"
            ),
            Self::InvalidCidr(text) => write!(f, "invalid network {text:?}"),
            Self::InvalidAddress(text) => write!(f, "invalid IP address {text:?}"),
            Self::InvalidSha256(text) => {
                write!(
                    f,
                    "invalid sha256 {text:?}: expected 64 lowercase hex digits"
                )
            }
            Self::InvalidRate(text) => {
                write!(
                    f,
                    "invalid rate {text:?}: expected <count>/<sec|min|hour|day>"
                )
            }
            Self::ForeignTableInScript(text) => {
                write!(f, "nft script command outside the owned table: {text:?}")
            }
            Self::OverlappingIntervals(text) => write!(f, "overlapping intervals: {text}"),
            Self::ProtectedCountryWithoutRanges(code) => write!(
                f,
                "always-allowed country {code} requires non-empty IPv4 and IPv6 ranges"
            ),
            Self::UncoveredNetwork { network, given } => {
                let (does, verdict) = match given {
                    Verdict::Accept => ("accept", "blocked"),
                    Verdict::Drop => ("drop", "accepted"),
                };
                write!(
                    f,
                    "the compiled table would {does} {verdict} addresses in {network}/16"
                )
            }
            Self::PolicyCountryNotInDataset(code) => write!(
                f,
                "policy references countries missing from the dataset: {code}"
            ),
        }
    }
}

impl std::error::Error for CoreError {}
