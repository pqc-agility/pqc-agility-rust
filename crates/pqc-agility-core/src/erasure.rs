//! Types and request checks shared by the erasure services of every store adapter
//! (`IErasureService`, Blueprint Section 9.8). The retention decision itself is
//! [`crate::retention::decide`].

use crate::ids::{is_canonical_uuid, validate_key_label};
use crate::provisioning::{ProvisioningError, ProvisioningResult};
use crate::retention::{RetentionRule, is_date};

/// Why a label is still kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deferral {
    /// Key label.
    pub key_label: String,
    /// Last retained day; `None` while a trigger or a legal hold is outstanding.
    pub until: Option<String>,
    /// Basis references of the constraints still in force.
    pub bases: Vec<String>,
    /// A legal hold applies.
    pub legal_hold: bool,
}

/// A label erased by the scheduled job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErasedLabel {
    /// The request.
    pub request_id: String,
    /// Organization.
    pub org_id: Option<String>,
    /// Data subject.
    pub data_subject_id: String,
    /// Key label.
    pub key_label: String,
}

/// Outcome of a request (or of processing it again).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErasureDecision {
    /// The request.
    pub request_id: String,
    /// Labels erased by this call.
    pub erased: Vec<String>,
    /// Labels still kept.
    pub deferred: Vec<Deferral>,
    /// Every label in scope has been erased.
    pub completed: bool,
}

/// Result of verifying the erasure event chain (`ERASURE_EVENT:v1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventChainReport {
    /// Events in the chain, all checked.
    pub events: u64,
    /// Events written before the upgrade that added the chain: counted, not checked. The
    /// chain head records this number when it is created, and verification requires it to stay.
    pub unchained_before_upgrade: u64,
    /// The chain's last hash (64 lowercase hex digits; 64 zeros while the chain is empty). Keep
    /// it, with `events`, outside the database: at a later verification the saved hash must
    /// still be in the chain, as the hash of event number `events`. If it is not there, or
    /// `events` fell, events were removed and the head was set back.
    pub last_row_hash: String,
    /// The last event in the chain, if any.
    pub last_erasure_event_id: Option<String>,
    /// What the signed checkpoints covered (all zero when checked without checkpoints).
    pub checkpoints: crate::checkpoint::CheckpointCoverage,
}

/// A legal hold placed through the erasure service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegalHold {
    /// The hold's identifier (UUIDv7); give it to `release_legal_hold` to release this hold only.
    pub legal_hold_id: String,
    /// The subject's keys now flagged as held.
    pub keys: u64,
}

/// Result of releasing legal holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HoldRelease {
    /// Hold records closed.
    pub holds_released: u64,
    /// Keys no longer held: 0 while another hold on the subject stays open.
    pub keys_released: u64,
}

/// Result of replaying erasure events after a restore of the subject keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplayReport {
    /// Subject keys deleted again.
    pub keys_deleted: u64,
    /// Subject keys whose legal hold flag or reason was set again from the hold records.
    pub hold_changes: u64,
}

/// Name of the erasure event chain in `data_subject_erasure_chain_head`.
pub const ERASURE_CHAIN: &str = "data_subject_erasure_events";

/// The reference of the `cancelled` event that closes a request for every label of a data
/// subject the library knows nothing about (no subject keys, no tombstones).
pub const UNKNOWN_SUBJECT: &str = "no subject keys and no tombstones for this data subject";

/// The subject (and tenant, if any) must be canonical UUIDs.
pub fn check_subject(org_id: Option<&str>, data_subject_id: &str) -> ProvisioningResult<()> {
    if !is_canonical_uuid(data_subject_id) || org_id.is_some_and(|o| !is_canonical_uuid(o)) {
        return Err(ProvisioningError::Invalid("org_id or data_subject_id"));
    }
    Ok(())
}

/// Checks the `since_datetime_epoch` of a replay: Unix microseconds (10^14 or more, which a time in
/// milliseconds or seconds is not), and not later than `now_us`. Refusing both keeps a unit
/// mistake from replaying nothing or everything.
pub fn check_replay_since(since_datetime_epoch: u64, now_us: u64) -> ProvisioningResult<()> {
    if since_datetime_epoch < crate::time::MIN_EPOCH_US || since_datetime_epoch > now_us {
        return Err(ProvisioningError::Invalid("since_datetime_epoch"));
    }
    Ok(())
}

/// The reference of the `replayed` event: the replay and the backup time it started from.
#[must_use]
pub fn replay_reference(since_datetime_epoch: u64) -> String {
    format!("replay after restore, since_datetime_epoch {since_datetime_epoch}")
}

/// A reference (basis, request, reason) is 1 to 200 characters.
pub fn check_ref(r: &str, field: &'static str) -> ProvisioningResult<()> {
    if r.trim().is_empty() || r.chars().count() > 200 {
        return Err(ProvisioningError::Invalid(field));
    }
    Ok(())
}

/// The stored columns of a retention rule: (`retain_until`, `trigger_name`,
/// `retain_days_after_trigger`). A trigger name is lowercase letters, digits, and underscores,
/// starting with a letter.
pub fn retention_rule_columns(
    rule: &RetentionRule,
) -> ProvisioningResult<(Option<&str>, Option<&str>, Option<u32>)> {
    match rule {
        RetentionRule::Until(d) if is_date(d) => Ok((Some(d.as_str()), None, None)),
        RetentionRule::AfterTrigger { trigger, days }
            if trigger.starts_with(|c: char| c.is_ascii_lowercase())
                && trigger
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_') =>
        {
            Ok((None, Some(trigger.as_str()), Some(*days)))
        }
        _ => Err(ProvisioningError::Invalid("retention rule")),
    }
}

/// An optional key label must be valid.
pub fn check_optional_label(key_label: Option<&str>) -> ProvisioningResult<()> {
    if let Some(l) = key_label {
        validate_key_label(l).map_err(|_| ProvisioningError::Invalid("key_label"))?;
    }
    Ok(())
}

/// The event outcome recorded when a label is deferred.
pub fn deferral_outcome(legal_hold: bool) -> &'static str {
    if legal_hold {
        "deferred_legal_hold"
    } else {
        "deferred_retention"
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn checks() {
        assert!(check_subject(None, "not-a-uuid").is_err());
        check_subject(None, "0190f1a2-0000-7000-8000-000000000001").unwrap();
        assert!(check_ref("", "x").is_err());
        assert!(check_ref(&"a".repeat(201), "x").is_err());
        assert_eq!(
            retention_rule_columns(&RetentionRule::Until("2030-12-31".into())).unwrap(),
            (Some("2030-12-31"), None, None)
        );
        let rule = RetentionRule::AfterTrigger {
            trigger: "loan_settled".into(),
            days: 30,
        };
        assert_eq!(
            retention_rule_columns(&rule).unwrap(),
            (None, Some("loan_settled"), Some(30))
        );
        for bad in ["", "Loan", "9x", "loan-settled"] {
            let rule = RetentionRule::AfterTrigger {
                trigger: bad.into(),
                days: 1,
            };
            assert!(retention_rule_columns(&rule).is_err(), "{bad}");
        }
    }
}
