//! Contract: port of the oracle's `duration.py`.
//! Inputs: user text (`30m`, `24h`, `7d`, `1w`), a current instant. Outputs: `DurationSpec`
//! (whole seconds) and the expiry instant.
//! Invariants: `parse_duration` accepts exactly what Python
//! `re.fullmatch(r"(\d+)([mhdw])", value.strip().lower())` accepts (`\d` is any Unicode `Nd`
//! digit, as in Python), rejects zero, and rejects with `DurationOutOfRange` every amount above
//! 142 857 142 whatever the unit: the oracle builds `timedelta(minutes=n)`, `hours=n`, `days=n`
//! and `weeks=n` eagerly in one dict, so `weeks=n` overflowing Python's 999 999 999-day limit
//! rejects all units; `expiry_from` fails with
//! `DurationOutOfRange` past `9999-12-31T23:59:59Z`.
//! Must not: read the clock (the caller passes `now`), or wrap on overflow.

use core::fmt;

use crate::error::CoreError;
use crate::pytext::{py_decimal_value, py_strip};
use crate::time::UtcSecond;

/// Largest amount for which `timedelta(weeks=amount)` fits Python's 999 999 999-day limit.
const MAX_AMOUNT: u64 = 999_999_999 / 7;

/// A validated, positive duration.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct DurationSpec {
    pub seconds: u64,
}

impl fmt::Display for DurationSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}s", self.seconds)
    }
}

/// Parse `<N><m|h|d|w>` like `duration.parse_duration`.
pub fn parse_duration(text: &str) -> Result<DurationSpec, CoreError> {
    let invalid = || CoreError::InvalidDuration(text.to_owned());
    let lowered = py_strip(text).to_lowercase();
    let mut chars = lowered.chars();
    let unit_seconds: u64 = match chars.next_back() {
        Some('m') => 60,
        Some('h') => 3_600,
        Some('d') => 86_400,
        Some('w') => 604_800,
        _ => return Err(invalid()),
    };
    let number = chars.as_str();
    if number.is_empty() {
        return Err(invalid());
    }
    let mut amount: u64 = 0;
    let mut out_of_range = false;
    for c in number.chars() {
        let digit = py_decimal_value(c).ok_or_else(invalid)?;
        // Keep validating characters after the value is known to be too large.
        if !out_of_range {
            match amount
                .checked_mul(10)
                .and_then(|a| a.checked_add(u64::from(digit)))
            {
                Some(next) if next <= MAX_AMOUNT => amount = next,
                _ => out_of_range = true,
            }
        }
    }
    if out_of_range {
        return Err(CoreError::DurationOutOfRange(text.to_owned()));
    }
    if amount == 0 {
        return Err(invalid());
    }
    // `MAX_AMOUNT * 604_800` is far below `u64::MAX`.
    Ok(DurationSpec {
        seconds: amount.strict_mul(unit_seconds),
    })
}

/// `duration.expiry_from_now` with an explicit `now`.
pub fn expiry_from(now: UtcSecond, spec: DurationSpec) -> Result<UtcSecond, CoreError> {
    now.checked_add_secs(spec.seconds)
        .ok_or_else(|| CoreError::DurationOutOfRange(spec.to_string()))
}

#[cfg(test)]
mod tests {
    use super::{DurationSpec, expiry_from, parse_duration};
    use crate::error::CoreError;
    use crate::time::UtcSecond;

    fn secs(text: &str) -> Result<u64, CoreError> {
        parse_duration(text).map(|spec| spec.seconds)
    }

    // The duration cases of the Python implementation's own test suite.
    #[test]
    fn oracle_cases() {
        assert_eq!(secs("30m"), Ok(1_800));
        assert_eq!(secs("1m"), Ok(60));
        assert_eq!(secs("1h"), Ok(3_600));
        assert_eq!(secs("24h"), Ok(86_400));
        assert_eq!(secs("1d"), Ok(86_400));
        assert_eq!(secs("7d"), Ok(604_800));
        assert_eq!(secs("1w"), Ok(604_800));
        assert_eq!(secs("2w"), Ok(1_209_600));
        assert_eq!(secs("  30m  "), Ok(1_800));
        assert_eq!(secs("30M"), Ok(1_800));
        assert_eq!(secs("1H"), Ok(3_600));
        assert_eq!(secs("7D"), Ok(604_800));
        assert_eq!(secs("2W"), Ok(1_209_600));
        for bad in [
            "0h", "invalid", "30", "1y", "1s", "-1h", "", "   ", "+1h", "1 h", "h", "1hh",
        ] {
            assert_eq!(
                secs(bad),
                Err(CoreError::InvalidDuration(bad.into())),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn unicode_digits_are_read_like_python_int() {
        assert_eq!(secs("\u{663}m"), Ok(180));
        assert_eq!(secs("1\u{FF10}d"), Ok(864_000));
        assert!(secs("\u{B2}m").is_err());
    }

    #[test]
    fn timedelta_limits() {
        assert_eq!(secs("142857142w"), Ok(142_857_142 * 604_800));
        assert_eq!(secs("142857142m"), Ok(142_857_142 * 60));
        assert_eq!(secs("142857142d"), Ok(142_857_142 * 86_400));
        // The oracle evaluates timedelta(weeks=n) for every unit, so the weeks limit applies.
        for too_big in [
            "142857143m",
            "142857143h",
            "142857143d",
            "142857143w",
            "999999999d",
            "99999999999999999999999999999999999999999d",
        ] {
            assert_eq!(
                secs(too_big),
                Err(CoreError::DurationOutOfRange(too_big.into())),
                "{too_big}"
            );
        }
        assert_eq!(secs("0000000000000000000000000000000000000000001m"), Ok(60));
        // A non-digit after an overflowing prefix is a format error, as in Python.
        assert!(matches!(
            secs("99999999999999999999999999999999999999999xd"),
            Err(CoreError::InvalidDuration(_))
        ));
    }

    #[test]
    fn expiry_from_adds_and_stops_at_the_calendar_end() {
        let now = UtcSecond::parse_iso_z("2026-12-02T10:00:00Z");
        let later = now.and_then(|n| expiry_from(n, DurationSpec { seconds: 86_400 }));
        assert_eq!(
            later.map(UtcSecond::format_iso).as_deref(),
            Ok("2026-12-03T10:00:00Z")
        );
        let near_end = UtcSecond::parse_iso_z("9999-12-31T00:00:00Z");
        let past = near_end.and_then(|n| expiry_from(n, DurationSpec { seconds: 86_400 }));
        assert!(matches!(past, Err(CoreError::DurationOutOfRange(_))));
    }
}
