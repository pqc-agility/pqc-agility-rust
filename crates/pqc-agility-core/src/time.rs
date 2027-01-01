//! One clock reading in UTC, in microseconds since 1970-01-01T00:00Z.
//!
//! Every stored time is UTC (specification, conventions Section 4): a `*_datetime` column holds
//! the date and time to the microsecond, and its `*_datetime_epoch` column the same instant as
//! microseconds since the epoch. Both come from one [`UtcMicros`] reading, so they always agree.
//! The one exception is a UUIDv7 identifier, which holds milliseconds as RFC 9562 defines
//! ([`UtcMicros::uuid_ms`]).

use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// A UTC instant in microseconds since 1970-01-01T00:00Z.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UtcMicros(u64);

impl UtcMicros {
    /// The system clock now (0 for a clock set before 1970).
    pub fn now() -> Self {
        Self::from_system_time(SystemTime::now())
    }

    /// A system time, truncated to the microsecond as PostgreSQL and MySQL store it.
    pub fn from_system_time(t: SystemTime) -> Self {
        Self(
            t.duration_since(UNIX_EPOCH)
                .map_or(0, |d| u64::try_from(d.as_micros()).unwrap_or(u64::MAX)),
        )
    }

    /// Microseconds since the epoch.
    pub const fn from_epoch_us(us: u64) -> Self {
        Self(us)
    }

    /// Microseconds since the epoch.
    pub const fn epoch_us(self) -> u64 {
        self.0
    }

    /// Microseconds since the epoch, for a signed `bigint` column.
    pub fn epoch_us_i64(self) -> i64 {
        i64::try_from(self.0).unwrap_or(i64::MAX)
    }

    /// Milliseconds since the epoch, for a UUIDv7 identifier only (RFC 9562 defines its time
    /// field in milliseconds).
    pub const fn uuid_ms(self) -> u64 {
        self.0 / 1000
    }

    /// The same instant as a system time, for a driver that binds one. A time the platform cannot
    /// hold becomes 9999-12-31T23:59:59Z (the latest database datetime), never 1970: an expiry
    /// that overflows stays in the future.
    pub fn system_time(self) -> SystemTime {
        UNIX_EPOCH
            .checked_add(Duration::from_micros(self.0))
            .or_else(|| UNIX_EPOCH.checked_add(Duration::from_secs(253_402_300_799)))
            .unwrap_or(UNIX_EPOCH) // unreachable: every supported platform holds the year 9999
    }

    /// `YYYY-MM-DD HH:MM:SS.ffffff` (UTC), as a `DATETIME(6)` or `timestamp(6)` value.
    pub fn datetime(self) -> String {
        let secs = self.0 / 1_000_000;
        let micros = self.0 % 1_000_000;
        let days = i64::try_from(secs / 86_400).unwrap_or(i64::MAX);
        let rem = secs % 86_400;
        let (y, m, d) = civil_from_days(days);
        format!(
            "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}.{micros:06}",
            rem / 3600,
            (rem % 3600) / 60,
            rem % 60
        )
    }

    /// `YYYY-MM-DD` (UTC).
    pub fn date(self) -> String {
        self.datetime().chars().take(10).collect()
    }
}

/// Days since 1970-01-01 to a proleptic Gregorian date (H. Hinnant's algorithm).
#[allow(clippy::arithmetic_side_effects)] // bounded: days come from a u64 of seconds / 86400
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z.min(i64::MAX / 2) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = u32::try_from(doy - (153 * mp + 2) / 5 + 1).unwrap_or(1);
    let m = u32::try_from(if mp < 10 { mp + 3 } else { mp - 9 }).unwrap_or(1);
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// The smallest epoch read as microseconds: 10^14 µs is 1973-03-03T09:46:40Z. A stored epoch
/// below it is a millisecond value, written before 0.2.0.
pub const MIN_EPOCH_US: u64 = 100_000_000_000_000;

/// The message for a chain event that fails verification: altered, or written before 0.2.0 (an
/// epoch in milliseconds), which 0.2.0 does not read. The labels did not change in 0.2.0, so such
/// an event can still hash correctly: verifiers also refuse an epoch below [`MIN_EPOCH_US`].
#[must_use]
pub fn chain_event_mismatch(kind: &str, id: &str, epoch: u64) -> String {
    if epoch < MIN_EPOCH_US {
        format!(
            "{kind} event {id} has a time in milliseconds: it was written before 0.2.0, or \
altered; 0.2.0 starts afresh and needs a new database (see the fresh-start notes in the 0.2.0 \
changelog)"
        )
    } else {
        format!("{kind} event {id} was altered")
    }
}

#[cfg(test)]
mod tests {
    use super::{UtcMicros, chain_event_mismatch};
    use std::time::{Duration, UNIX_EPOCH};

    #[test]
    fn events_from_before_0_2_0_are_named() {
        let ms = chain_event_mismatch("audit", "e1", 1_766_016_000_000);
        assert!(
            ms.contains("before 0.2.0") && ms.contains("new database"),
            "{ms}"
        );
        assert_eq!(
            chain_event_mismatch("audit", "e1", 1_766_016_000_000_000),
            "audit event e1 was altered"
        );
    }

    #[test]
    fn datetimes_to_the_microsecond() {
        let t = |us| UtcMicros::from_epoch_us(us).datetime();
        assert_eq!(t(0), "1970-01-01 00:00:00.000000");
        assert_eq!(t(1_766_016_000_000_000), "2025-12-18 00:00:00.000000");
        assert_eq!(t(951_782_400_123_456), "2000-02-29 00:00:00.123456");
        assert_eq!(t(4_102_444_799_999_999), "2099-12-31 23:59:59.999999");
        assert_eq!(t(1_798_741_800_000_001), "2026-12-31 18:30:00.000001");
        assert_eq!(
            UtcMicros::from_epoch_us(951_782_400_123_456).date(),
            "2000-02-29"
        );
    }

    #[test]
    fn one_reading_gives_matching_values() {
        let st = UNIX_EPOCH + Duration::from_nanos(1_798_741_800_123_456_789);
        let t = UtcMicros::from_system_time(st);
        assert_eq!(
            t.epoch_us(),
            1_798_741_800_123_456,
            "truncated, not rounded"
        );
        assert_eq!(t.datetime(), "2026-12-31 18:30:00.123456");
        assert_eq!(t.uuid_ms(), 1_798_741_800_123);
        assert_eq!(UtcMicros::from_system_time(t.system_time()), t);
        assert_eq!(
            UtcMicros::from_system_time(UNIX_EPOCH - Duration::from_secs(1)).epoch_us(),
            0
        );
    }
}
