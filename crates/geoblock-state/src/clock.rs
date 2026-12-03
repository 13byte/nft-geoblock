//! Contract: the only clock access of `geoblock-state` (and the clock other crates should use).
//! Inputs: the system real-time and monotonic clocks.
//! Outputs: `now()` as a whole UTC second (Python `datetime.now(UTC)` truncated, which is what
//! every oracle timestamp uses), `now_unix_f64()` (Python `time.time()`), `monotonic_ns()`
//! (Python `time.monotonic_ns()`, `CLOCK_MONOTONIC`); `local_rfc3339` writes an instant as local
//! wall-clock time with its numeric UTC offset (`2026-12-03T00:42:04+09:00`).
//! Invariants: a real-time clock before 1970 reads as the epoch (never panics); the local offset
//! of an instant comes from the system time zone through `jiff` (`TZ`, else `/etc/localtime`)
//! and is `+00:00` when the zone cannot be determined.
//! Must not: be called from `geoblock-core`; cache readings.

use std::time::{SystemTime, UNIX_EPOCH};

use geoblock_core::time::UtcSecond;
use jiff::Timestamp;
use jiff::tz::TimeZone;

fn since_epoch() -> std::time::Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
}

/// The current UTC second.
#[must_use]
pub fn now() -> UtcSecond {
    let seconds = i64::try_from(since_epoch().as_secs()).unwrap_or(i64::MAX);
    UtcSecond::from_unix(seconds).unwrap_or(UtcSecond::MAX)
}

/// Python `time.time()`.
#[must_use]
pub fn now_unix_f64() -> f64 {
    since_epoch().as_secs_f64()
}

/// Python `time.monotonic_ns()`.
#[must_use]
pub fn monotonic_ns() -> u64 {
    let spec = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
    let seconds = u64::try_from(spec.tv_sec).unwrap_or(0);
    let nanos = u64::try_from(spec.tv_nsec).unwrap_or(0);
    seconds.saturating_mul(1_000_000_000).saturating_add(nanos)
}

/// `at` as RFC 3339 local time with a numeric offset, e.g. `2026-12-03T00:42:04+09:00`, in the
/// system time zone (`TZ`, else `/etc/localtime`); UTC when it cannot be determined.
#[must_use]
pub fn local_rfc3339(at: UtcSecond) -> String {
    rfc3339_in(at, TimeZone::try_system().unwrap_or(TimeZone::UTC))
}

fn rfc3339_in(at: UtcSecond, zone: TimeZone) -> String {
    match Timestamp::from_second(at.unix()) {
        Ok(timestamp) => timestamp
            .to_zoned_datetime(zone)
            .strftime("%Y-%m-%dT%H:%M:%S%:z")
            .to_string(),
        // Outside the range of the zone database: the UTC text.
        Err(_) => format!("{}+00:00", at.format_iso().trim_end_matches('Z')),
    }
}

#[cfg(test)]
mod tests {
    use geoblock_core::time::UtcSecond;
    use jiff::tz::{Offset, TimeZone};

    use super::rfc3339_in;

    #[test]
    fn local_time_carries_the_zone_offset() {
        // 2026-12-02T15:42:04Z.
        let at = UtcSecond::from_unix(1_796_226_124).unwrap();
        let zone = |seconds| TimeZone::fixed(Offset::from_seconds(seconds).unwrap());
        assert_eq!(rfc3339_in(at, zone(9 * 3600)), "2026-12-03T00:42:04+09:00");
        assert_eq!(
            rfc3339_in(at, zone(-(3 * 3600 + 1800))),
            "2026-12-02T12:12:04-03:30"
        );
        assert_eq!(rfc3339_in(at, TimeZone::UTC), "2026-12-02T15:42:04+00:00");
    }
}
