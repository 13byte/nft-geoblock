//! Contract: UTC instants with one-second resolution and their ISO-8601 text forms.
//! Inputs: Unix seconds, text. Outputs: `UtcSecond`, `%Y-%m-%dT%H:%M:%SZ` strings.
//! Invariants: a `UtcSecond` always lies in years 1..=9999 (Python `datetime` range), so
//! formatting is total; `parse_expiry` accepts exactly what `store.py::_canonical_expiry`
//! accepts and yields the same UTC instant (Python `fromisoformat`: hour 24 only as `24:00:00`
//! meaning the next day, offset minutes not range-checked but `|offset| < 24h`).
//! Civil-date arithmetic is hand written (proleptic Gregorian, days-from-civil).
//! Must not: read the clock, depend on a date crate, or wrap on overflow.

use core::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::CoreError;

const SECONDS_PER_DAY: i64 = 86_400;

/// Days since 1970-01-01 of a proleptic Gregorian date (`month` 1..=12, `day` 1..=31).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Inverse of `days_from_civil`.
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

fn is_leap(year: i64) -> bool {
    year.rem_euclid(4) == 0 && (year.rem_euclid(100) != 0 || year.rem_euclid(400) == 0)
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        2 if is_leap(year) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Seconds since the Unix epoch, within years 1..=9999.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct UtcSecond(i64);

impl UtcSecond {
    /// `0001-01-01T00:00:00Z`.
    pub const MIN: UtcSecond = UtcSecond(-62_135_596_800);
    /// `9999-12-31T23:59:59Z`.
    pub const MAX: UtcSecond = UtcSecond(253_402_300_799);

    /// Fails with `InvalidTimestamp` outside years 1..=9999.
    pub fn from_unix(seconds: i64) -> Result<Self, CoreError> {
        if (Self::MIN.0..=Self::MAX.0).contains(&seconds) {
            Ok(Self(seconds))
        } else {
            Err(CoreError::InvalidTimestamp(seconds.to_string()))
        }
    }

    /// Seconds since the Unix epoch.
    #[must_use]
    pub fn unix(self) -> i64 {
        self.0
    }

    /// Python `strftime("%Y-%m-%dT%H:%M:%SZ")` (year zero-padded to four digits).
    #[must_use]
    pub fn format_iso(self) -> String {
        let days = self.0.div_euclid(SECONDS_PER_DAY);
        let secs = self.0.rem_euclid(SECONDS_PER_DAY);
        let (year, month, day) = civil_from_days(days);
        format!(
            "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
            secs / 3600,
            secs % 3600 / 60,
            secs % 60
        )
    }

    /// Strict `YYYY-MM-DDTHH:MM:SSZ` with a valid calendar date and time of day.
    pub fn parse_iso_z(text: &str) -> Result<Self, CoreError> {
        let error = || CoreError::InvalidTimestamp(text.to_owned());
        let fields = parse_shape(text).ok_or_else(error)?;
        if fields.offset.is_some() || fields.hour > 23 {
            return Err(error());
        }
        fields
            .local_seconds()
            .and_then(|local| Self::from_unix(local).ok())
            .ok_or_else(error)
    }

    /// `store.py::_canonical_expiry`: `YYYY-MM-DDTHH:MM:SS` followed by `Z` or `±HH:MM`,
    /// interpreted like Python `datetime.fromisoformat` and converted to UTC.
    pub fn parse_expiry(text: &str) -> Result<Self, CoreError> {
        let error = || CoreError::InvalidTimestamp(text.to_owned());
        let fields = parse_shape(text).ok_or_else(error)?;
        let local = fields.local_seconds().ok_or_else(error)?;
        let offset = fields.offset.unwrap_or(0);
        if offset.abs() >= SECONDS_PER_DAY {
            return Err(error());
        }
        local
            .checked_sub(offset)
            .and_then(|utc| Self::from_unix(utc).ok())
            .ok_or_else(error)
    }

    /// `self + seconds`, `None` past `MAX`.
    #[must_use]
    pub fn checked_add_secs(self, seconds: u64) -> Option<Self> {
        let sum = self.0.checked_add(i64::try_from(seconds).ok()?)?;
        Self::from_unix(sum).ok()
    }
}

/// Fields of `YYYY-MM-DDTHH:MM:SS(Z|±HH:MM)`, before calendar validation.
struct Fields {
    year: i64,
    month: i64,
    day: i64,
    hour: i64,
    minute: i64,
    second: i64,
    /// `None` for `Z`, else signed seconds east of UTC.
    offset: Option<i64>,
}

impl Fields {
    /// Local seconds since the epoch, validated like Python's `datetime` constructor; hour 24
    /// is accepted only as `24:00:00` and means midnight of the next day.
    fn local_seconds(&self) -> Option<i64> {
        if !(1..=9999).contains(&self.year)
            || !(1..=12).contains(&self.month)
            || !(1..=days_in_month(self.year, self.month)).contains(&self.day)
            || self.minute > 59
            || self.second > 59
            || self.hour > 24
            || (self.hour == 24 && (self.minute != 0 || self.second != 0))
        {
            return None;
        }
        let days = days_from_civil(self.year, self.month, self.day);
        let local = days * SECONDS_PER_DAY + self.hour * 3600 + self.minute * 60 + self.second;
        // `9999-12-31T24:00:00` would be year 10000 before any offset applies.
        (local <= UtcSecond::MAX.0).then_some(local)
    }
}

fn digits(bytes: &[u8]) -> Option<i64> {
    bytes.iter().try_fold(0_i64, |acc, &b| {
        b.is_ascii_digit().then(|| acc * 10 + i64::from(b - b'0'))
    })
}

fn parse_shape(text: &str) -> Option<Fields> {
    let b = text.as_bytes();
    if b.len() < 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let offset = match &b[19..] {
        [b'Z'] => None,
        [sign @ (b'+' | b'-'), h1, h2, b':', m1, m2] => {
            let magnitude = digits(&[*h1, *h2])? * 3600 + digits(&[*m1, *m2])? * 60;
            Some(if *sign == b'-' { -magnitude } else { magnitude })
        }
        _ => return None,
    };
    Some(Fields {
        year: digits(&b[0..4])?,
        month: digits(&b[5..7])?,
        day: digits(&b[8..10])?,
        hour: digits(&b[11..13])?,
        minute: digits(&b[14..16])?,
        second: digits(&b[17..19])?,
        offset,
    })
}

impl fmt::Display for UtcSecond {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.format_iso())
    }
}

impl Serialize for UtcSecond {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.format_iso())
    }
}

impl<'de> Deserialize<'de> for UtcSecond {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse_iso_z(&text).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::UtcSecond;

    const KNOWN: [(i64, &str); 9] = [
        (0, "1970-01-01T00:00:00Z"),
        (-1, "1969-12-31T23:59:59Z"),
        (951_782_400, "2000-02-29T00:00:00Z"),
        (1_709_164_800, "2024-02-29T00:00:00Z"),
        (4_107_456_000, "2100-02-28T00:00:00Z"),
        (4_107_542_400, "2100-03-01T00:00:00Z"),
        (-62_135_596_800, "0001-01-01T00:00:00Z"),
        (253_402_300_799, "9999-12-31T23:59:59Z"),
        (-30_610_224_000, "1000-01-01T00:00:00Z"),
    ];

    #[test]
    fn known_dates() {
        for (unix, text) in KNOWN {
            let instant = UtcSecond::from_unix(unix);
            assert_eq!(instant.map(UtcSecond::format_iso).as_deref(), Ok(text));
            assert_eq!(UtcSecond::parse_iso_z(text).map(UtcSecond::unix), Ok(unix));
        }
        assert!(UtcSecond::from_unix(UtcSecond::MIN.unix() - 1).is_err());
        assert!(UtcSecond::from_unix(UtcSecond::MAX.unix() + 1).is_err());
        assert!(UtcSecond::from_unix(i64::MIN).is_err());
    }

    #[test]
    fn strict_iso_z() {
        for bad in [
            "2026-02-29T00:00:00Z",
            "2100-02-29T00:00:00Z",
            "2026-01-01T24:00:00Z",
            "2026-01-01T23:59:60Z",
            "2026-01-01T00:00:00+00:00",
            "2026-01-01 00:00:00Z",
            "2026-1-01T00:00:00Z",
            "0000-01-01T00:00:00Z",
            "2026-01-01T00:00:00z",
            "2026-01-01T00:00:00Z\n",
            "+026-01-01T00:00:00Z",
            "2026-13-01T00:00:00Z",
        ] {
            assert!(UtcSecond::parse_iso_z(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn expiry_normalisation_matches_python() {
        let cases = [
            ("2026-01-01T24:00:00+01:00", "2026-01-01T23:00:00Z"),
            ("2026-01-01T00:00:00+05:99", "2025-12-31T17:21:00Z"),
            ("2024-02-29T00:00:00+23:59", "2024-02-28T00:01:00Z"),
            ("2024-02-29T00:00:00-00:00", "2024-02-29T00:00:00Z"),
            ("0001-01-01T00:00:00-01:00", "0001-01-01T01:00:00Z"),
        ];
        for (input, expected) in cases {
            assert_eq!(
                UtcSecond::parse_expiry(input)
                    .map(UtcSecond::format_iso)
                    .as_deref(),
                Ok(expected)
            );
        }
        for bad in [
            "2026-01-01T24:00:01Z",
            "9999-12-31T24:00:00Z",
            "9999-12-31T24:00:00+01:00",
            "2026-01-01T00:00:00+24:00",
            "2026-01-01T00:00:00+23:60",
            "0001-01-01T00:00:00+00:01",
            "9999-12-31T23:59:59-00:01",
            "2026-01-01T00:00:00+0100",
            "2026-01-01T00:00:00",
        ] {
            assert!(UtcSecond::parse_expiry(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn checked_add_stops_at_year_9999() {
        assert_eq!(UtcSecond::MAX.checked_add_secs(0), Some(UtcSecond::MAX));
        assert_eq!(UtcSecond::MAX.checked_add_secs(1), None);
        assert_eq!(UtcSecond::MIN.checked_add_secs(u64::MAX), None);
    }

    #[test]
    fn serde_is_the_iso_text() {
        let json = UtcSecond::from_unix(0)
            .ok()
            .and_then(|t| serde_json::to_string(&t).ok());
        assert_eq!(json.as_deref(), Some("\"1970-01-01T00:00:00Z\""));
        assert!(serde_json::from_str::<UtcSecond>("\"1970-01-01T00:00:00+00:00\"").is_err());
    }

    proptest! {
        #[test]
        fn format_parse_round_trip(seconds in UtcSecond::MIN.unix()..=UtcSecond::MAX.unix()) {
            let instant = UtcSecond::from_unix(seconds);
            prop_assert!(instant.is_ok());
            let text = instant.map(UtcSecond::format_iso).unwrap_or_default();
            prop_assert_eq!(text.len(), 20);
            prop_assert_eq!(UtcSecond::parse_iso_z(&text).map(UtcSecond::unix), Ok(seconds));
            prop_assert_eq!(UtcSecond::parse_expiry(&text).map(UtcSecond::unix), Ok(seconds));
        }

        #[test]
        fn offsets_shift_by_their_value(
            seconds in (UtcSecond::MIN.unix() + 86_400)..=(UtcSecond::MAX.unix() - 86_400),
            hours in 0_i64..24,
            minutes in 0_i64..60,
            negative in any::<bool>(),
        ) {
            let base = UtcSecond::from_unix(seconds).map(UtcSecond::format_iso).unwrap_or_default();
            let sign = if negative { '-' } else { '+' };
            let text = format!("{}{sign}{hours:02}:{minutes:02}", &base[..19]);
            let offset = (hours * 3600 + minutes * 60) * if negative { -1 } else { 1 };
            prop_assert_eq!(UtcSecond::parse_expiry(&text).map(UtcSecond::unix), Ok(seconds - offset));
        }
    }
}
