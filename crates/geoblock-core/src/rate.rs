//! Contract: the accept-log rate (`settings.ACCEPT_LOG_RATE`, env `GEOBLOCK_ACCEPT_LOG_RATE`).
//! Inputs: the optional configured text. Outputs: `AcceptLogRate` and its nft / iptables
//! spellings.
//! Invariants: `count >= 1`; `parse` accepts exactly what `settings._accept_log_rate` accepts
//! (Python `strip()`, `partition("/")`, unit alias table on `unit.strip().lower()`, then
//! `^[1-9][0-9]*/(sec|min|hour|day)$`), except counts above `u32::MAX`, which are rejected;
//! `parse_or_default` falls back to `1/min` for anything `parse` rejects, as the oracle does.
//! Must not: read the environment (the caller passes the value).

use crate::error::CoreError;
use crate::pytext::py_strip;

/// Time unit of a rate.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum RateUnit {
    Second,
    Minute,
    Hour,
    Day,
}

impl RateUnit {
    /// `settings._ACCEPT_LOG_UNIT_ALIASES` (after `strip().lower()`).
    fn from_alias(text: &str) -> Option<Self> {
        match text {
            "second" | "seconds" | "sec" | "s" => Some(Self::Second),
            "minute" | "minutes" | "min" => Some(Self::Minute),
            "hour" | "hours" | "h" => Some(Self::Hour),
            "day" | "days" | "d" => Some(Self::Day),
            _ => None,
        }
    }

    /// nft spelling.
    #[must_use]
    pub fn as_nft(self) -> &'static str {
        match self {
            Self::Second => "second",
            Self::Minute => "minute",
            Self::Hour => "hour",
            Self::Day => "day",
        }
    }

    /// Kernel hashlimit spelling used by the oracle.
    #[must_use]
    pub fn as_python(self) -> &'static str {
        match self {
            Self::Second => "sec",
            Self::Minute => "min",
            Self::Hour => "hour",
            Self::Day => "day",
        }
    }
}

/// At most `count` accept logs per `unit` for one source address and port.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct AcceptLogRate {
    count: u32,
    unit: RateUnit,
}

impl AcceptLogRate {
    /// `1/min` (`settings.DEFAULT_ACCEPT_LOG_RATE`).
    pub const DEFAULT: AcceptLogRate = AcceptLogRate {
        count: 1,
        unit: RateUnit::Minute,
    };

    /// Strict parse with the oracle's normalisation.
    pub fn parse(text: &str) -> Result<Self, CoreError> {
        let invalid = || CoreError::InvalidRate(text.to_owned());
        let (count, unit) = py_strip(text).split_once('/').ok_or_else(invalid)?;
        let unit = RateUnit::from_alias(&py_strip(unit).to_lowercase()).ok_or_else(invalid)?;
        let well_formed = count
            .as_bytes()
            .first()
            .is_some_and(|b| (b'1'..=b'9').contains(b))
            && count.bytes().all(|b| b.is_ascii_digit());
        if !well_formed {
            return Err(invalid());
        }
        let count = count.parse::<u32>().map_err(|_| invalid())?;
        Ok(Self { count, unit })
    }

    /// `settings._accept_log_rate`: unset or malformed values give `DEFAULT`.
    #[must_use]
    pub fn parse_or_default(text: Option<&str>) -> AcceptLogRate {
        text.and_then(|t| Self::parse(t).ok())
            .unwrap_or(Self::DEFAULT)
    }

    #[must_use]
    pub fn unit(&self) -> RateUnit {
        self.unit
    }

    /// nft `limit rate` operand, e.g. `1/minute`.
    #[must_use]
    pub fn as_nft(&self) -> String {
        format!("{}/{}", self.count, self.unit.as_nft())
    }

    /// The oracle's normalised spelling, e.g. `1/min`.
    #[must_use]
    pub fn as_python(&self) -> String {
        format!("{}/{}", self.count, self.unit.as_python())
    }
}

#[cfg(test)]
mod tests {
    use super::AcceptLogRate;

    fn norm(text: Option<&str>) -> String {
        AcceptLogRate::parse_or_default(text).as_python()
    }

    #[test]
    fn normalisation_matches_the_oracle() {
        assert_eq!(norm(None), "1/min");
        assert_eq!(norm(Some("1/min")), "1/min");
        assert_eq!(norm(Some(" 5/Seconds ")), "5/sec");
        assert_eq!(norm(Some("2/ HOUR")), "2/hour");
        assert_eq!(norm(Some("3/d")), "3/day");
        assert_eq!(norm(Some("10/s")), "10/sec");
        assert_eq!(norm(Some("4294967295/min")), "4294967295/min");
        for bad in [
            "",
            "1",
            "0/min",
            "01/min",
            "1 /min",
            "-1/min",
            "1/minute/x",
            "1/week",
            "/min",
            "1/",
            "x/min",
            "１/min",
            "4294967296/min",
            "+1/min",
        ] {
            assert_eq!(norm(Some(bad)), "1/min", "{bad:?}");
            assert!(AcceptLogRate::parse(bad).is_err(), "{bad:?}");
        }
    }
}
