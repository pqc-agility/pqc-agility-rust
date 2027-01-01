//! The erasure handle: retention-aware erasure (Blueprint Section 9.8) under the erasure
//! operator's own database user (`pqca_erasure_operator`).

use pqca::erasure::{Deferral, ErasedLabel, Erasure, EventChainReport, RetentionRule};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::{
    FfiError, FfiResult, actor, bool_field, checkpoint_list, opt_str, opt_u32, parse, str_field,
    u32_field,
};

/// The erasure handle (erasure operator credential).
pub struct ErasureHandle {
    inner: Erasure,
    /// The `audit_checkpoints` section: its signer and trusted keys serve both chains.
    checkpoints: pqca::AuditCheckpoints,
}

impl std::fmt::Debug for ErasureHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ErasureHandle")
    }
}

/// `{"until": "YYYY-MM-DD"}` or `{"trigger": "loan_settled", "days": 30}`.
fn rule(req: &Value) -> FfiResult<RetentionRule> {
    let r = req
        .get("rule")
        .filter(|v| v.is_object())
        .ok_or_else(|| FfiError::request("rule is required"))?;
    match (opt_str(r, "until")?, opt_str(r, "trigger")?) {
        (Some(until), None) if r.get("days").is_none() => Ok(RetentionRule::Until(until.into())),
        (None, Some(trigger)) => Ok(RetentionRule::AfterTrigger {
            trigger: trigger.into(),
            days: u32_field(r, "days")?,
        }),
        _ => Err(FfiError::request(
            "rule is {\"until\": date} or {\"trigger\": name, \"days\": n}",
        )),
    }
}

fn deferral_json(d: &Deferral) -> Value {
    json!({
        "key_label": d.key_label,
        "until": d.until,
        "bases": d.bases,
        "legal_hold": d.legal_hold,
    })
}

fn erased_json(e: &ErasedLabel) -> Value {
    json!({
        "request_id": e.request_id,
        "org_id": e.org_id,
        "data_subject_id": e.data_subject_id,
        "key_label": e.key_label,
    })
}

impl ErasureHandle {
    /// Opens the erasure service from a deployment configuration; `database.env_prefix` names
    /// the erasure operator's database settings.
    pub fn open(config_json: &str) -> FfiResult<Self> {
        Ok(Self {
            checkpoints: pqca::AuditCheckpoints::for_erasure(config_json)?,
            inner: Erasure::from_config(config_json)?,
        })
    }

    /// Runs an operation: `set_retention`, `record_trigger`, `release_retention`,
    /// `set_legal_hold`, `release_legal_hold`, `request_erasure`, `process_due`,
    /// `cancel_request`, `reinstate`, `verify_event_chain`, `replay_erasure_events`,
    /// `write_erasure_checkpoint`, `erasure_checkpoints`. Returns the response JSON.
    pub fn call(&self, operation: &str, request_json: &str) -> FfiResult<Zeroizing<String>> {
        if let Some(out) = crate::operations::gate(crate::operations::ERASURE, operation)? {
            return Ok(out);
        }
        let req = parse(request_json)?;
        crate::operations::check_fields(crate::operations::ERASURE_FIELDS, operation, &req)?;
        let org = opt_str(&req, "org_id")?;
        let subject = || str_field(&req, "data_subject_id");
        let e = &self.inner;
        let out = match operation {
            "set_retention" => {
                let id = e.set_retention(
                    org,
                    subject()?,
                    opt_str(&req, "key_label")?,
                    str_field(&req, "basis_ref")?,
                    &rule(&req)?,
                    &actor(&req)?,
                )?;
                json!({ "constraint_id": id }).to_string()
            }
            "record_trigger" => {
                let n = e.record_trigger(
                    org,
                    subject()?,
                    str_field(&req, "trigger_name")?,
                    str_field(&req, "occurred_on")?,
                    &actor(&req)?,
                )?;
                json!({ "constraints": n }).to_string()
            }
            "release_retention" => {
                let n = e.release_retention(
                    org,
                    subject()?,
                    opt_str(&req, "key_label")?,
                    str_field(&req, "basis_ref")?,
                    &actor(&req)?,
                )?;
                json!({ "released": n }).to_string()
            }
            "request_erasure" => {
                // A later date only with simulate_future_date (tests that move time forward).
                let request = if bool_field(&req, "simulate_future_date", false)? {
                    Erasure::request_erasure_simulate_future_date
                } else {
                    Erasure::request_erasure
                };
                let d = request(
                    e,
                    org,
                    subject()?,
                    opt_str(&req, "key_label")?,
                    str_field(&req, "request_ref")?,
                    str_field(&req, "today")?,
                    &actor(&req)?,
                )?;
                json!({
                    "request_id": d.request_id,
                    "erased": d.erased,
                    "deferred": d.deferred.iter().map(deferral_json).collect::<Vec<_>>(),
                    "completed": d.completed,
                })
                .to_string()
            }
            "process_due" => {
                let limit = opt_u32(&req, "limit")?.unwrap_or(100);
                let allow = bool_field(&req, "simulate_future_date", false)?;
                // Without `today`: today's date in the configured time zone (`time_zone`).
                let erased = match opt_str(&req, "today")? {
                    None if allow => {
                        return Err(FfiError::request(
                            "process_due: simulate_future_date needs today (the day to process)",
                        ));
                    }
                    None => e.process_due_today(limit, &actor(&req)?)?,
                    Some(today) if allow => {
                        e.process_due_simulate_future_date(today, limit, &actor(&req)?)?
                    }
                    Some(today) => e.process_due(today, limit, &actor(&req)?)?,
                };
                json!({ "erased": erased.iter().map(erased_json).collect::<Vec<_>>() }).to_string()
            }
            "set_legal_hold" => {
                let h =
                    e.set_legal_hold(org, subject()?, str_field(&req, "reason")?, &actor(&req)?)?;
                json!({ "legal_hold_id": h.legal_hold_id, "keys": h.keys }).to_string()
            }
            "release_legal_hold" => {
                let r = e.release_legal_hold(
                    org,
                    subject()?,
                    opt_str(&req, "legal_hold_id")?,
                    &actor(&req)?,
                )?;
                json!({ "holds_released": r.holds_released, "keys": r.keys_released }).to_string()
            }
            "cancel_request" => {
                e.cancel_request(
                    str_field(&req, "request_id")?,
                    str_field(&req, "reason")?,
                    &actor(&req)?,
                )?;
                "{}".to_owned()
            }
            "reinstate" => {
                let n = e.reinstate(
                    org,
                    subject()?,
                    str_field(&req, "key_label")?,
                    &actor(&req)?,
                )?;
                json!({ "reinstated": n }).to_string()
            }
            "verify_event_chain" => {
                // A report saved from an earlier verification: both fields or neither. A field
                // given as null is refused, never read as "no earlier report".
                let events = crate::core_form::opt_u64_any(&req, "previous_events")?;
                let hash = opt_str(&req, "previous_last_row_hash")?;
                let named = req.get("previous_events").is_some()
                    || req.get("previous_last_row_hash").is_some();
                let previous = match (events, hash) {
                    (None, None) if !named => None,
                    (Some(events), Some(hash)) => Some(EventChainReport {
                        events,
                        unchained_before_upgrade: 0,
                        last_row_hash: hash.to_owned(),
                        last_erasure_event_id: None,
                        checkpoints: pqca::checkpoint::CheckpointCoverage::default(),
                    }),
                    _ => {
                        return Err(FfiError::request(
                            "previous_events and previous_last_row_hash are given together, neither null",
                        ));
                    }
                };
                // Signed checkpoints: the copies the caller kept outside the database, and
                // optionally the stored rows; signatures under the configured trusted keys. A
                // request that names checkpoints and ends with none is refused; one that names
                // none checks the chain alone.
                let rule = crate::coverage_rule(&req)?;
                let include_stored = bool_field(&req, "include_stored", false)?;
                let with_checkpoints = req.get("checkpoints").is_some() || include_stored;
                let given = checkpoint_list(&req)?;
                let stored = e.checkpoints()?;
                let missing = (!include_stored && !given.is_empty())
                    .then(|| pqca::checkpoint::stored_not_in_copies(&stored, &given));
                let mut list = given;
                if include_stored {
                    list.extend(stored);
                }
                let r = if with_checkpoints {
                    e.verify_event_chain_with_checkpoints(
                        previous.as_ref(),
                        &list,
                        self.checkpoints.trusted_keys(),
                    )?
                } else if let Some(previous) = previous.as_ref() {
                    e.verify_event_chain_with(previous)?
                } else {
                    e.verify_event_chain()?
                };
                crate::require_coverage(&r.checkpoints, rule)?;
                let mut out = serde_json::Map::new();
                out.insert("events".into(), json!(r.events));
                out.insert(
                    "unchained_before_upgrade".into(),
                    json!(r.unchained_before_upgrade),
                );
                out.insert("last_row_hash".into(), json!(r.last_row_hash));
                out.insert(
                    "last_erasure_event_id".into(),
                    json!(r.last_erasure_event_id),
                );
                crate::coverage_fields(&mut out, &r.checkpoints, missing);
                Value::Object(out).to_string()
            }
            "write_erasure_checkpoint" => {
                let signer = self.checkpoints.signer()?;
                e.write_checkpoint(signer.as_ref())?.to_json().to_string()
            }
            "today" => json!({ "today": e.today(), "time_zone": e.time_zone() }).to_string(),
            "erasure_checkpoints" => {
                let list = e.checkpoints()?;
                json!({ "checkpoints": list.iter().map(pqca::checkpoint::AuditCheckpoint::to_json).collect::<Vec<_>>() })
                    .to_string()
            }
            "replay_erasure_events" => {
                let since = crate::core_form::opt_u64_any(&req, "since_datetime_epoch")?
                    .ok_or_else(|| FfiError::request("since_datetime_epoch is required"))?;
                // With trusted keys configured, the stored checkpoints are checked by default, with
                // any copies given, before anything is replayed (and the coverage rule).
                let rule = crate::coverage_rule(&req)?;
                let trusted = self.checkpoints.trusted_keys();
                let include_stored = bool_field(&req, "include_stored", !trusted.is_empty())?;
                let mut list = checkpoint_list(&req)?;
                if include_stored {
                    list.extend(e.checkpoints()?);
                }
                // Checkpoints were asked for (named, or by the trusted keys' default) and none
                // are there: refused, so a replay never passes on checkpoints it did not check
                // (deleted rows, a copy store that returned nothing).
                if list.is_empty() && (include_stored || req.get("checkpoints").is_some()) {
                    return Err(FfiError::request(
                        "no checkpoints to check: with trusted keys, the replay checks the stored \
checkpoints and the copies given, and there are none; pass the copies kept outside the database, \
or include_stored false to replay on the hash chain alone",
                    ));
                }
                let r = e.replay_erasure_events_with_checkpoints(
                    since,
                    &actor(&req)?,
                    &list,
                    trusted,
                    rule,
                )?;
                json!({ "keys_deleted": r.keys_deleted, "hold_changes": r.hold_changes })
                    .to_string()
            }
            other => return Err(crate::unknown_operation(other)),
        };
        Ok(Zeroizing::new(out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules() {
        assert_eq!(
            rule(&json!({"rule": {"until": "2031-12-31"}})).unwrap(),
            RetentionRule::Until("2031-12-31".into())
        );
        assert_eq!(
            rule(&json!({"rule": {"trigger": "loan_settled", "days": 30}})).unwrap(),
            RetentionRule::AfterTrigger {
                trigger: "loan_settled".into(),
                days: 30
            }
        );
        for bad in [
            json!({}),
            json!({"rule": {}}),
            json!({"rule": {"until": "2031-12-31", "trigger": "x", "days": 1}}),
            json!({"rule": {"until": "2031-12-31", "days": 1}}),
            json!({"rule": {"trigger": "x"}}),
        ] {
            assert_eq!(rule(&bad).unwrap_err().reason, "invalid_request", "{bad}");
        }
    }
}
