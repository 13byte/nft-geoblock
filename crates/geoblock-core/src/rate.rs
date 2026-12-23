//! Contract: the log settings a table is rendered with: the nflog group and the two optional
//! rate limits of the log rules (`logging.accept_log_rate`, `logging.drop_log_rate`).
//! Inputs: the configured rate text. Outputs: `LogRate` with its nft spelling and the spelling
//! the configuration uses; `LogSettings`, with `identity()` for comparing the settings a table
//! was rendered with.
//! Invariants: `count >= 1`; `parse` accepts what the 3.0 accept-log rate accepted (the
//! oracle's `settings._accept_log_rate`: Python `strip()`, `partition("/")`, unit alias table
//! on `unit.strip().lower()`, then `^[1-9][0-9]*/(sec|min|hour|day)$`), except counts above
//! `u32::MAX`, which are rejected; `parse_optional` also reads `unlimited` (no limit) and
//! rejects everything else `parse` rejects: a rate nobody can read never silently becomes
//! "no limit". By default accept records are not limited and drop records are
//! (`LogSettings::DEFAULT_DROP_RATE`). `identity()` holds the burst of a limited drop log too:
//! a table rendered with another burst is replaced like one with another rate.
//! Must not: read the environment (the caller passes the value).

use crate::compile::render::DROP_LOG_BURST;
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

    /// Its length in seconds.
    #[must_use]
    pub fn seconds(self) -> u64 {
        match self {
            Self::Second => 1,
            Self::Minute => 60,
            Self::Hour => 3_600,
            Self::Day => 86_400,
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

/// The text that sets a rate to "no limit".
pub const UNLIMITED: &str = "unlimited";

/// At most `count` log records per `unit`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct LogRate {
    count: u32,
    unit: RateUnit,
}

impl LogRate {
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

    /// A configured rate: `unlimited` (any case, surrounding blanks ignored) is no limit,
    /// anything else must be a rate.
    pub fn parse_optional(text: &str) -> Result<Option<Self>, CoreError> {
        if py_strip(text).eq_ignore_ascii_case(UNLIMITED) {
            return Ok(None);
        }
        Self::parse(text).map(Some)
    }

    /// The configuration spelling of an optional rate: `5/sec`, or `unlimited`.
    #[must_use]
    pub fn text_of(rate: Option<Self>) -> String {
        rate.map_or_else(|| UNLIMITED.to_owned(), |rate| rate.as_python())
    }

    #[must_use]
    pub fn count(&self) -> u32 {
        self.count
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

/// What the log rules of a table are rendered with.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct LogSettings {
    /// The nflog group the log rules send to and the log daemon binds.
    pub group: u16,
    /// Accept records per source address and source port; `None` = every new connection.
    pub accept_rate: Option<LogRate>,
    /// Drop records per address family; `None` = every dropped packet.
    pub drop_rate: Option<LogRate>,
}

impl LogSettings {
    /// Default of `logging.nflog_group`.
    pub const DEFAULT_GROUP: u16 = 4237;
    /// Default of `logging.drop_log_rate`: `50/sec`.
    pub const DEFAULT_DROP_RATE: LogRate = LogRate {
        count: 50,
        unit: RateUnit::Second,
    };

    /// One line naming every setting, and the burst of a limited drop log; two tables log
    /// alike exactly when it is equal.
    #[must_use]
    pub fn identity(&self) -> String {
        let burst = self
            .drop_rate
            .map_or_else(String::new, |_| format!(" burst={DROP_LOG_BURST}"));
        format!(
            "group={} accept={} drop={}{burst}",
            self.group,
            LogRate::text_of(self.accept_rate),
            LogRate::text_of(self.drop_rate)
        )
    }
}

impl Default for LogSettings {
    /// The default group, every accepted connection, a limited drop log.
    fn default() -> Self {
        Self {
            group: Self::DEFAULT_GROUP,
            accept_rate: None,
            drop_rate: Some(Self::DEFAULT_DROP_RATE),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{LogRate, LogSettings};

    fn norm(text: &str) -> Option<String> {
        LogRate::parse(text).ok().map(|rate| rate.as_python())
    }

    #[test]
    fn normalisation_matches_the_oracle() {
        assert_eq!(norm("1/min").as_deref(), Some("1/min"));
        assert_eq!(norm(" 5/Seconds ").as_deref(), Some("5/sec"));
        assert_eq!(norm("2/ HOUR").as_deref(), Some("2/hour"));
        assert_eq!(norm("3/d").as_deref(), Some("3/day"));
        assert_eq!(norm("10/s").as_deref(), Some("10/sec"));
        assert_eq!(norm("4294967295/min").as_deref(), Some("4294967295/min"));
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
            assert_eq!(norm(bad), None, "{bad:?}");
            assert!(LogRate::parse_optional(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn unlimited_is_no_limit_and_nothing_else_is() {
        assert_eq!(LogRate::parse_optional("unlimited"), Ok(None));
        assert_eq!(LogRate::parse_optional(" Unlimited\t"), Ok(None));
        let rate = LogRate::parse_optional("30/minute").unwrap();
        assert_eq!(rate.map(|r| r.as_nft()).as_deref(), Some("30/minute"));
        assert_eq!(LogRate::text_of(rate), "30/min");
        assert_eq!(LogRate::text_of(None), "unlimited");
        for bad in ["none", "off", "0", "unlimited/min", ""] {
            assert!(LogRate::parse_optional(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_identity_names_every_setting() {
        assert_eq!(
            LogSettings::default().identity(),
            "group=4237 accept=unlimited drop=50/sec burst=100"
        );
        let unlimited = LogSettings {
            drop_rate: None,
            ..LogSettings::default()
        };
        assert_eq!(
            unlimited.identity(),
            "group=4237 accept=unlimited drop=unlimited"
        );
        let settings = LogSettings {
            group: 7,
            accept_rate: LogRate::parse("1/min").ok(),
            drop_rate: LogRate::parse("30/min").ok(),
        };
        assert_eq!(
            settings.identity(),
            "group=7 accept=1/min drop=30/min burst=100"
        );
        assert_ne!(
            settings.identity(),
            LogSettings {
                group: 8,
                ..settings
            }
            .identity()
        );
    }
}
