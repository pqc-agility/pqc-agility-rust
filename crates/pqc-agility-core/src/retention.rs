//! Retention-aware erasure decisions (Blueprint Section 9.8). Sans-I/O.
//!
//! The application supplies retention constraints (the library interprets no regulation): per
//! data subject and optionally per key label, either a fixed end date or a number of days after an
//! application-reported trigger, each with a basis reference. A label is erasable on day `D` when
//! no legal hold applies and every active constraint covering it has ended (`retain_until < D`, or
//! `trigger_occurred_on + days < D`). A constraint whose trigger has not occurred blocks
//! indefinitely.

/// How long a constraint retains data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RetentionRule {
    /// Retain until this date (inclusive), `YYYY-MM-DD`.
    Until(String),
    /// Retain for `days` after the application reports `trigger` (e.g., `loan_settled`).
    AfterTrigger {
        /// Trigger name (`[a-z][a-z0-9_]*`).
        trigger: String,
        /// Days after the trigger date.
        days: u32,
    },
}

/// One constraint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetentionConstraint {
    /// `None`: every label of the data subject.
    pub key_label: Option<String>,
    /// Legal basis or rule reference supplied by the application.
    pub basis_ref: String,
    /// The rule.
    pub rule: RetentionRule,
    /// When the trigger occurred (trigger rules), `YYYY-MM-DD`.
    pub trigger_occurred_on: Option<String>,
}

impl RetentionConstraint {
    /// Last retained day, or `None` while the trigger is outstanding.
    pub fn retained_until(&self) -> Option<String> {
        match &self.rule {
            RetentionRule::Until(d) => Some(d.clone()),
            RetentionRule::AfterTrigger { days, .. } => {
                add_days(self.trigger_occurred_on.as_deref()?, i64::from(*days))
            }
        }
    }

    fn covers(&self, key_label: &str) -> bool {
        self.key_label.as_deref().is_none_or(|l| l == key_label)
    }
}

/// The decision for one key label.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LabelDecision {
    /// Erase now.
    Erasable,
    /// Keep for now.
    Deferred {
        /// Last retained day across the constraints; `None` while a trigger or a legal hold is
        /// outstanding.
        until: Option<String>,
        /// Basis references of the constraints still in force.
        bases: Vec<String>,
        /// A legal hold applies.
        legal_hold: bool,
    },
}

impl LabelDecision {
    /// The first day processing can erase the label, if known.
    pub fn next_due(&self) -> Option<String> {
        match self {
            Self::Erasable => None,
            Self::Deferred {
                until: Some(u),
                legal_hold: false,
                ..
            } => add_days(u, 1),
            Self::Deferred { .. } => None,
        }
    }
}

/// Decides whether `key_label` may be erased on `today` (`YYYY-MM-DD`).
pub fn decide(
    constraints: &[RetentionConstraint],
    key_label: &str,
    legal_hold: bool,
    today: &str,
) -> LabelDecision {
    let mut bases = Vec::new();
    let mut until: Option<String> = None;
    let mut open = false;
    for c in constraints.iter().filter(|c| c.covers(key_label)) {
        match c.retained_until() {
            Some(end) if end.as_str() < today => {}
            Some(end) => {
                bases.push(c.basis_ref.clone());
                if until.as_ref().is_none_or(|u| end > *u) {
                    until = Some(end);
                }
            }
            None => {
                bases.push(c.basis_ref.clone());
                open = true;
            }
        }
    }
    if bases.is_empty() && !legal_hold {
        return LabelDecision::Erasable;
    }
    LabelDecision::Deferred {
        until: if open || legal_hold { None } else { until },
        bases,
        legal_hold,
    }
}

/// Whether `s` is a valid `YYYY-MM-DD` date.
pub fn is_date(s: &str) -> bool {
    days_from_civil(s).is_some()
}

/// Refuses a `today` more than one day after the UTC date of `now_epoch_secs`: erasure decides
/// on the day it is given, so a later day would erase data before its retention ends, and erasure
/// cannot be undone. One day of tolerance covers time zones ahead of UTC. A `today` that is not a
/// date passes here; the erasure operation refuses it with its own message.
pub fn check_not_after_today(today: &str, now_epoch_secs: u64) -> Result<(), &'static str> {
    let Some(day) = days_from_civil(today) else {
        return Ok(());
    };
    let clock_day = i64::try_from(now_epoch_secs / 86_400).unwrap_or(i64::MAX);
    if day > clock_day.saturating_add(1) {
        return Err(
            "today is after the clock's date (UTC, with one day of tolerance): a later day \
would erase data before its retention ends; pass today's date from the clock (a test that \
moves time forward passes a later date with simulate_future_date)",
        );
    }
    Ok(())
}

/// [`check_not_after_today`] against the system clock.
pub fn check_not_after_clock_today(today: &str) -> Result<(), &'static str> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    check_not_after_today(today, now)
}

/// The time zone in which erasure dates (retention ends, `today`) are reckoned: an IANA name such as
/// `Asia/Kolkata` or `America/New_York`, whose rules include daylight saving. Times are still
/// stored in UTC; only the calendar date of "today" depends on the zone.
#[derive(Clone, Debug)]
pub struct TimeZone {
    tz: jiff::tz::TimeZone,
    name: String,
}

impl TimeZone {
    /// UTC, the default.
    pub fn utc() -> Self {
        Self {
            tz: jiff::tz::TimeZone::UTC,
            name: "UTC".to_owned(),
        }
    }

    /// Parses an IANA time zone name. Refused: an unknown name; a bare abbreviation or rule name
    /// (`IST` is India, Israel or Ireland; `EST` never observes daylight saving); a fixed offset
    /// (`+05:30`, `Etc/GMT-5`); a name in other letter case than the database's (`asia/kolkata`),
    /// so the same name works in every language.
    pub fn parse(name: &str) -> Result<Self, String> {
        if name == "UTC" || name == "Etc/UTC" {
            return Ok(Self::utc());
        }
        let hint = "use an IANA name such as Asia/Kolkata, America/New_York or UTC";
        if !name.contains('/') {
            return Err(format!(
                "time zone {name:?}: a bare abbreviation, rule name or offset is ambiguous or \
ignores daylight saving; {hint}"
            ));
        }
        if name.starts_with("Etc/") {
            return Err(format!(
                "time zone {name:?}: a fixed offset ignores daylight saving; {hint}"
            ));
        }
        let tz = jiff::tz::db()
            .get(name)
            .map_err(|_| format!("time zone {name:?} is not in the time zone database; {hint}"))?;
        match tz.iana_name() {
            Some(found) if found == name => Ok(Self {
                tz,
                name: name.to_owned(),
            }),
            Some(found) => Err(format!("time zone {name:?}: write it as {found:?}")),
            None => Err(format!("time zone {name:?}: {hint}")),
        }
    }

    /// The IANA name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Today's date (`YYYY-MM-DD`) in this zone, from the system clock.
    pub fn today(&self) -> String {
        self.date_at(jiff::Timestamp::now())
    }

    /// The date (`YYYY-MM-DD`) in this zone at `epoch_secs` seconds after 1970-01-01T00:00Z.
    pub fn today_at(&self, epoch_secs: i64) -> Option<String> {
        jiff::Timestamp::from_second(epoch_secs)
            .ok()
            .map(|t| self.date_at(t))
    }

    fn date_at(&self, t: jiff::Timestamp) -> String {
        self.tz.to_datetime(t).date().to_string()
    }

    /// Refuses a `today` after today's date in this zone (no tolerance: the zone is known). A
    /// `today` that is not a date passes here; the erasure operation refuses it with its own
    /// message.
    pub fn check_not_after_today(&self, today: &str) -> Result<(), &'static str> {
        self.check_at(today, &self.today())
    }

    fn check_at(&self, today: &str, zone_today: &str) -> Result<(), &'static str> {
        match (days_from_civil(today), days_from_civil(zone_today)) {
            (Some(day), Some(now)) if day > now => Err(
                "today is after today's date in the configured time zone (`time_zone`): a later day \
would erase data before its retention ends; pass today's date (or use process_due_today; a test \
that moves time forward passes a later date with simulate_future_date)",
            ),
            _ => Ok(()),
        }
    }
}

/// `date` plus `days` (negative to subtract).
pub fn add_days(date: &str, days: i64) -> Option<String> {
    let (y, m, d) = civil_from_days(days_from_civil(date)?.checked_add(days)?);
    Some(format!("{y:04}-{m:02}-{d:02}"))
}

fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        2 if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days since 1970-01-01 (H. Hinnant's algorithm).
#[allow(clippy::arithmetic_side_effects)] // bounded: four-digit years
fn days_from_civil(date: &str) -> Option<i64> {
    let mut it = date.split('-');
    let (ys, ms, ds) = (it.next()?, it.next()?, it.next()?);
    if it.next().is_some() || ys.len() != 4 || ms.len() != 2 || ds.len() != 2 {
        return None;
    }
    let (y, m, d): (i64, u32, u32) = (ys.parse().ok()?, ms.parse().ok()?, ds.parse().ok()?);
    if !(1..=12).contains(&m) || d == 0 || d > days_in_month(y, m) {
        return None;
    }
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = i64::from(if m > 2 { m - 3 } else { m + 9 });
    let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

#[allow(clippy::arithmetic_side_effects)] // bounded: derived from four-digit years
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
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

#[cfg(test)]
mod tests {

    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn today_is_not_after_the_clock() {
        let now = 1_798_675_200; // 2026-12-31T00:00:00Z
        assert!(super::check_not_after_today("2026-12-31", now).is_ok());
        assert!(super::check_not_after_today("2027-01-01", now).is_ok()); // one day of tolerance
        assert!(super::check_not_after_today("2020-01-01", now).is_ok());
        assert!(super::check_not_after_today("2027-01-02", now).is_err());
        assert!(super::check_not_after_today("2032-01-01", now).is_err());
        assert!(super::check_not_after_today("not-a-date", now).is_ok()); // refused later, by its own check
    }

    fn until(label: Option<&str>, basis: &str, d: &str) -> RetentionConstraint {
        RetentionConstraint {
            key_label: label.map(Into::into),
            basis_ref: basis.into(),
            rule: RetentionRule::Until(d.into()),
            trigger_occurred_on: None,
        }
    }

    #[test]
    fn erasure_time_zone_names() {
        for good in [
            "UTC",
            "Etc/UTC",
            "Asia/Kolkata",
            "America/New_York",
            "Europe/London",
        ] {
            assert!(super::TimeZone::parse(good).is_ok(), "{good}");
        }
        assert_eq!(super::TimeZone::parse("Etc/UTC").unwrap().name(), "UTC");
        // A link (an older name) is accepted as written where the time zone database has it. On
        // Linux the system database is used, and some distributions ship links separately
        // (Ubuntu's tzdata-legacy); the bundled database elsewhere has them.
        match super::TimeZone::parse("Asia/Calcutta") {
            Ok(z) => assert_eq!(z.name(), "Asia/Calcutta"),
            Err(e) => assert!(e.contains("not in the time zone database"), "{e}"),
        }
        for (bad, says) in [
            ("Zulu", "ambiguous"),
            ("EST5EDT", "ambiguous"),
            ("Etc/GMT", "fixed offset"),
            ("IST", "ambiguous"),
            ("EST", "ambiguous"),
            ("+05:30", "ambiguous"),
            ("UTC+5:30", "ambiguous"),
            ("", "ambiguous"),
            ("Etc/GMT-5", "fixed offset"),
            ("Asia/Bangalore", "not in the time zone database"),
            ("asia/kolkata", "write it as \"Asia/Kolkata\""),
            ("../../etc/passwd", "not in the time zone database"),
        ] {
            let e = super::TimeZone::parse(bad).unwrap_err();
            assert!(e.contains(says), "{bad}: {e}");
        }
    }

    #[test]
    fn erasure_time_zone_dates() {
        let z = |n| super::TimeZone::parse(n).unwrap();
        let (utc, ist, ny) = (z("UTC"), z("Asia/Kolkata"), z("America/New_York"));
        // 2026-12-31T18:29:59Z and 18:30:00Z: the day turns in India (UTC+05:30) at 18:30 UTC.
        assert_eq!(ist.today_at(1_798_741_799).unwrap(), "2026-12-31");
        assert_eq!(ist.today_at(1_798_741_800).unwrap(), "2027-01-01");
        assert_eq!(utc.today_at(1_798_741_800).unwrap(), "2026-12-31");
        // New York: midnight is 05:00Z in winter (EST) and 04:00Z in summer (EDT); clocks move on
        // 2027-03-14 and 2027-11-07.
        assert_eq!(ny.today_at(1_805_000_399).unwrap(), "2027-03-13"); // 2027-03-14T04:59:59Z
        assert_eq!(ny.today_at(1_805_000_400).unwrap(), "2027-03-14"); // 05:00Z (EST midnight)
        assert_eq!(ny.today_at(1_805_083_199).unwrap(), "2027-03-14"); // 2027-03-15T03:59:59Z
        assert_eq!(ny.today_at(1_805_083_200).unwrap(), "2027-03-15"); // 04:00Z (EDT midnight)
        assert_eq!(ny.today_at(1_825_559_999).unwrap(), "2027-11-06"); // 2027-11-07T03:59:59Z
        assert_eq!(ny.today_at(1_825_560_000).unwrap(), "2027-11-07"); // 04:00Z (EDT midnight)
        assert_eq!(ny.today_at(1_825_649_999).unwrap(), "2027-11-07"); // 2027-11-08T04:59:59Z
        assert_eq!(ny.today_at(1_825_650_000).unwrap(), "2027-11-08"); // 05:00Z (EST midnight)
        // The guard is exact in a zone: today passes, tomorrow is refused.
        assert!(ist.check_at("2027-01-01", "2027-01-01").is_ok());
        assert!(ist.check_at("2026-01-01", "2027-01-01").is_ok());
        assert!(ist.check_at("2027-01-02", "2027-01-01").is_err());
        assert!(ist.check_at("not-a-date", "2027-01-01").is_ok());
        assert!(utc.check_not_after_today(&utc.today()).is_ok());
        assert!(utc.check_not_after_today("2999-01-01").is_err());
    }

    fn after(
        label: Option<&str>,
        basis: &str,
        trigger: &str,
        days: u32,
        on: Option<&str>,
    ) -> RetentionConstraint {
        RetentionConstraint {
            key_label: label.map(Into::into),
            basis_ref: basis.into(),
            rule: RetentionRule::AfterTrigger {
                trigger: trigger.into(),
                days,
            },
            trigger_occurred_on: on.map(Into::into),
        }
    }

    #[test]
    fn dates() {
        assert_eq!(add_days("2026-12-31", 1).unwrap(), "2027-01-01");
        assert_eq!(add_days("2028-02-28", 1).unwrap(), "2028-02-29");
        assert_eq!(add_days("2026-03-01", -1).unwrap(), "2026-02-28");
        assert_eq!(add_days("1970-01-01", 0).unwrap(), "1970-01-01");
        assert!(!is_date("2026-02-29") && is_date("2028-02-29") && !is_date("2026-1-01"));
    }

    #[test]
    fn decisions() {
        let today = "2026-12-20";
        // No constraint: erasable.
        assert_eq!(
            decide(&[], "marketing", false, today),
            LabelDecision::Erasable
        );
        // Constraints cover their label (or every label).
        let c = vec![
            until(Some("kyc"), "AML 5y", "2031-12-31"),
            after(None, "loan records", "loan_settled", 2557, None),
        ];
        assert_eq!(
            decide(&c, "kyc", false, today),
            LabelDecision::Deferred {
                until: None,
                bases: vec!["AML 5y".into(), "loan records".into()],
                legal_hold: false
            }
        );
        // The trigger is reported: the period runs from it; the latest end wins.
        let c = vec![
            until(Some("kyc"), "AML 5y", "2031-12-31"),
            after(None, "loan records", "loan_settled", 30, Some("2026-12-01")),
        ];
        let d = decide(&c, "kyc", false, today);
        assert_eq!(
            d,
            LabelDecision::Deferred {
                until: Some("2031-12-31".into()),
                bases: vec!["AML 5y".into(), "loan records".into()],
                legal_hold: false
            }
        );
        assert_eq!(d.next_due().unwrap(), "2032-01-01");
        assert_eq!(
            decide(&c, "marketing", false, today),
            LabelDecision::Deferred {
                until: Some("2026-12-31".into()),
                bases: vec!["loan records".into()],
                legal_hold: false
            }
        );
        assert_eq!(
            decide(&c, "marketing", false, "2027-01-01"),
            LabelDecision::Erasable
        );
        assert_eq!(
            decide(&c, "marketing", false, "2026-12-31"),
            LabelDecision::Deferred {
                until: Some("2026-12-31".into()),
                bases: vec!["loan records".into()],
                legal_hold: false
            },
            "the end date is retained"
        );
        // A legal hold defers with no known end.
        let held = decide(&[], "marketing", true, today);
        assert_eq!(
            held,
            LabelDecision::Deferred {
                until: None,
                bases: vec![],
                legal_hold: true
            }
        );
        assert!(held.next_due().is_none());
    }
}
