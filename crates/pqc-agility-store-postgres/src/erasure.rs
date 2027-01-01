//! Retention-aware erasure service (`IErasureService`, Blueprint Section 9.8) for PostgreSQL.
//!
//! The same behaviour as the MySQL service; result types and request checks are shared through
//! [`pqc_agility_core::erasure`], and the retention decision is
//! [`pqc_agility_core::retention::decide`]. Runs under a member of `pqca_erasure_operator`. Each
//! operation is one transaction across `security_subject_keys` and `security_keys` and appends to
//! `data_subject_erasure_events`:
//!
//! * a request is recorded at once; every key label in scope whose constraints have passed (and
//!   that has no legal hold) is erased: the wrapped subject key is deleted and a tombstone written;
//!   the remaining labels are deferred and the request records when to look again;
//! * [`PgErasureService::process_due`] (a scheduled job) completes deferred requests when due;
//! * a tombstone keeps the surrogate identifier and blocks new subject keys until reinstated;
//! * [`PgErasureService::replay_erasure_events`] re-applies executed erasures and legal holds
//!   after a restore.
//!
//! The application clears the subject's blind indexes in its own stores and erases its own
//! mapping data (e.g., email to identifier).

use pqc_agility_core::time::UtcMicros;
use std::sync::Arc;
use std::time::SystemTime;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

use postgres::{Row, Transaction};
use pqc_agility_core::audit::{ErasureEvent, GENESIS};
use pqc_agility_core::chain::ProviderChain;
use pqc_agility_core::checkpoint::{
    AuditCheckpoint, CheckpointHead, CheckpointSigner, CheckpointWalk, TrustedKeys,
    sign_checkpoint_for,
};
use pqc_agility_core::engine::StoreError;
pub use pqc_agility_core::erasure::{
    Deferral, ErasedLabel, ErasureDecision, EventChainReport, HoldRelease, LegalHold, ReplayReport,
};
use pqc_agility_core::erasure::{
    ERASURE_CHAIN, UNKNOWN_SUBJECT, check_optional_label, check_ref, check_replay_since,
    check_subject, deferral_outcome, replay_reference, retention_rule_columns,
};
use pqc_agility_core::ids::is_canonical_uuid;
use pqc_agility_core::provisioning::{
    ActorContext, ProvisioningError, ProvisioningResult, hex, unhex32,
};
use pqc_agility_core::retention::{
    LabelDecision, RetentionConstraint, RetentionRule, TimeZone, check_not_after_clock_today,
    decide, is_date,
};
use pqc_agility_core::time::chain_event_mismatch;

use crate::policy::dbe;
use crate::{PgPool, col, epoch_us, ident, uuid_ms};

/// Events read per query while verifying the erasure event chain.
const CHAIN_PAGE: u64 = 500;

fn text(row: &Row, i: usize) -> ProvisioningResult<String> {
    Ok(col::<String>(row, i)?)
}

fn opt_text(row: &Row, i: usize) -> ProvisioningResult<Option<String>> {
    Ok(col::<Option<String>>(row, i)?)
}

fn check_actor(actor: &ActorContext) -> ProvisioningResult<()> {
    actor
        .check()
        .map_err(|_| ProvisioningError::Invalid("actor_id or correlation_id"))
}

/// The erasure service.
pub struct PgErasureService {
    pool: PgPool,
    k: String,
    s: String,
    chain: Arc<ProviderChain>,
    time_zone: Option<TimeZone>,
    allow_simulated_dates: bool,
}

impl std::fmt::Debug for PgErasureService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PgErasureService")
    }
}

impl PgErasureService {
    /// Uses `pool` (erasure operator credential); schemas are normally `security_keys` and
    /// `security_subject_keys`.
    pub fn new(
        pool: PgPool,
        keys_schema: &str,
        subject_schema: &str,
        chain: Arc<ProviderChain>,
    ) -> ProvisioningResult<Self> {
        Ok(Self {
            pool,
            k: ident(keys_schema)?.to_owned(),
            s: ident(subject_schema)?.to_owned(),
            chain,
            time_zone: None,
            allow_simulated_dates: false,
        })
    }

    /// Allows the `*_simulate_future_date` methods (configuration `erasure.allow_simulated_dates`):
    /// only for tests and simulations that move time forward. Off by default.
    #[must_use]
    pub fn with_simulated_dates(mut self, allow: bool) -> Self {
        self.allow_simulated_dates = allow;
        self
    }

    /// Refuses a simulated date unless [`Self::with_simulated_dates`] allowed it (configuration
    /// `erasure.allow_simulated_dates`, off by default).
    fn check_simulation(&self) -> ProvisioningResult<()> {
        if self.allow_simulated_dates {
            Ok(())
        } else {
            Err(ProvisioningError::Invalid(
                "simulate_future_date is refused: erasure.allow_simulated_dates is not set (set it to \
true only for tests and simulations that move time forward, never for real data)",
            ))
        }
    }

    /// Reckons erasure dates in `time_zone` (an IANA name, see [`TimeZone::parse`]): [`Self::today`]
    /// and [`Self::process_due_today`] use it, and the future-day refusal becomes exact (no day of
    /// tolerance). Without it, today is the UTC date and the refusal allows one day.
    #[must_use]
    pub fn with_time_zone(mut self, time_zone: TimeZone) -> Self {
        self.time_zone = Some(time_zone);
        self
    }

    /// The configured time zone (`time_zone`), if any.
    pub fn time_zone(&self) -> Option<&TimeZone> {
        self.time_zone.as_ref()
    }

    /// Records this part's providers and the TLS each of its connections accepts in the provider
    /// inventory (`crypto_provider_inventory`), as the engine does; returns the rows written.
    pub fn record_inventory(
        &self,
        ctx: &pqc_agility_core::chain::InventoryContext<'_>,
    ) -> ProvisioningResult<u64> {
        let mut conn = self.pool.get()?;
        Ok(crate::write_inventory(
            conn.client()?,
            &crate::inventory_insert_sql(&self.k),
            ctx,
        )?)
    }

    /// Today's date (`YYYY-MM-DD`) in the configured time zone (`time_zone`) (UTC without one).
    pub fn today(&self) -> String {
        self.time_zone
            .as_ref()
            .map_or_else(|| TimeZone::utc().today(), TimeZone::today)
    }

    /// A trigger is recorded on or after the day it occurred: a date after today (in `time_zone`;
    /// without one, after tomorrow in UTC) is refused, unless simulated dates are allowed.
    fn check_occurred_on(&self, occurred_on: &str) -> ProvisioningResult<()> {
        if self.allow_simulated_dates || self.check_today(occurred_on).is_ok() {
            return Ok(());
        }
        Err(ProvisioningError::Invalid(
            "occurred_on is after today's date (in time_zone; without one, after tomorrow in UTC): \
record a trigger on or after the day it occurred",
        ))
    }

    fn check_today(&self, today: &str) -> ProvisioningResult<()> {
        match &self.time_zone {
            Some(z) => z.check_not_after_today(today),
            None => check_not_after_clock_today(today),
        }
        .map_err(ProvisioningError::Invalid)
    }

    fn now() -> (SystemTime, i64) {
        let now = UtcMicros::now().system_time();
        (now, epoch_us(now))
    }

    fn uuid(&self) -> ProvisioningResult<String> {
        self.chain
            .new_uuid_v7(uuid_ms(Self::now().0))
            .ok_or(ProvisioningError::Store(StoreError::unavailable("random")))
    }

    /// Locks the erasure event chain head and returns its last hash. A transaction that writes
    /// an event and also moves the erasure counter takes this lock first, so two such
    /// transactions always lock in the same order.
    /// The first event creates the head row, with an identifier the library generates.
    fn lock_chain(&self, tx: &mut Transaction<'_>) -> ProvisioningResult<[u8; 32]> {
        let lock = format!(
            "SELECT last_row_hash::text FROM {}.data_subject_erasure_chain_head WHERE chain_name = $1 FOR UPDATE",
            self.k
        );
        if let Some(head) = tx.query_opt(&lock, &[&ERASURE_CHAIN]).map_err(dbe)? {
            return unhex32(&text(&head, 0)?);
        }
        // A concurrent first writer may insert it too: the unique name keeps one row. The row
        // records where the chain begins: the events written before it (no hashes) are counted,
        // with the newest one's time, and verification requires both to stay as recorded.
        tx.execute(
            &format!(
                "INSERT INTO {k}.data_subject_erasure_chain_head (data_subject_erasure_chain_head_id, chain_name, \
                 last_erasure_event_id, last_row_hash, updated_datetime, unchained_event_count, unchained_until_datetime_epoch) \
                 SELECT $1::text::uuid, $2, NULL, $3, $4, COUNT(*), COALESCE(MAX(event_datetime_epoch), 0) \
                 FROM {k}.data_subject_erasure_events WHERE row_hash IS NULL \
                 ON CONFLICT (chain_name) DO NOTHING",
                k = self.k
            ),
            &[&self.uuid()?, &ERASURE_CHAIN, &hex(&GENESIS), &Self::now().0],
        )
        .map_err(dbe)?;
        let head = tx.query_opt(&lock, &[&ERASURE_CHAIN]).map_err(dbe)?.ok_or(
            ProvisioningError::NotFound("data_subject_erasure_chain_head"),
        )?;
        unhex32(&text(&head, 0)?)
    }

    /// Appends an event to `data_subject_erasure_events` and to its hash chain.
    #[allow(clippy::too_many_arguments)]
    fn event(
        &self,
        tx: &mut Transaction<'_>,
        org_id: Option<&str>,
        data_subject_id: &str,
        key_label: Option<&str>,
        outcome: &str,
        request_ref: &str,
        actor: &ActorContext,
    ) -> ProvisioningResult<()> {
        self.event_with_hold(
            tx,
            org_id,
            data_subject_id,
            key_label,
            None,
            outcome,
            request_ref,
            actor,
        )
    }

    /// [`Self::event`], naming a legal hold (`hold_placed`, `hold_released`).
    #[allow(clippy::too_many_arguments)]
    fn event_with_hold(
        &self,
        tx: &mut Transaction<'_>,
        org_id: Option<&str>,
        data_subject_id: &str,
        key_label: Option<&str>,
        legal_hold_id: Option<&str>,
        outcome: &str,
        request_ref: &str,
        actor: &ActorContext,
    ) -> ProvisioningResult<()> {
        let prev = self.lock_chain(tx)?;
        let (now, epoch) = Self::now();
        let reference: String = request_ref.chars().take(200).collect();
        let id = self.uuid()?;
        let row_hash = ErasureEvent {
            erasure_event_id: &id,
            org_id,
            data_subject_id,
            key_label,
            legal_hold_id,
            outcome,
            request_ref: &reference,
            actor: &actor.actor_id,
            event_datetime_epoch: u64::try_from(epoch).unwrap_or(0),
        }
        .row_hash(&prev)
        .map_err(|_| ProvisioningError::Invalid("erasure event field"))?;
        let (prev_hex, row_hex) = (hex(&prev), hex(&row_hash));
        tx.execute(
            &format!(
                "INSERT INTO {}.data_subject_erasure_events (erasure_event_id, org_id, data_subject_id, key_label, \
                 legal_hold_id, outcome, request_ref, actor_sm_memb_id, event_datetime, event_datetime_epoch, \
                 prev_row_hash, row_hash) VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, $4, \
                 $12::text::uuid, $5, $6, $7::text::uuid, $8, $9::bigint, $10, $11)",
                self.k
            ),
            &[
                &id,
                &org_id,
                &data_subject_id,
                &key_label,
                &outcome,
                &reference,
                &actor.actor_id,
                &now,
                &epoch,
                &prev_hex,
                &row_hex,
                &legal_hold_id,
            ],
        )
        .map_err(dbe)?;
        tx.execute(
            &format!(
                "UPDATE {}.data_subject_erasure_chain_head SET last_erasure_event_id = $1::text::uuid, last_row_hash = $2, \
                 updated_datetime = $3 WHERE chain_name = $4",
                self.k
            ),
            &[&id, &row_hex, &now, &ERASURE_CHAIN],
        )
        .map_err(dbe)?;
        Ok(())
    }

    fn reference<'a>(actor: &'a ActorContext, fallback: &'a str) -> &'a str {
        actor.request_ref.as_deref().unwrap_or(fallback)
    }

    // ------------------------------------------------------------------------- retention

    /// Records (or replaces) a retention constraint for a data subject, for one key label or for
    /// all (`key_label = None`); keyed by subject, label, and `basis_ref`.
    pub fn set_retention(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        key_label: Option<&str>,
        basis_ref: &str,
        rule: &RetentionRule,
        actor: &ActorContext,
    ) -> ProvisioningResult<String> {
        check_actor(actor)?;
        check_subject(org_id, data_subject_id)?;
        check_ref(basis_ref, "basis_ref")?;
        check_optional_label(key_label)?;
        let (until, trigger, days) = retention_rule_columns(rule)?;
        let days = days.map(i64::from);
        let k = &self.k;
        let mut conn = self.pool.get()?;
        let mut tx = conn.client()?.transaction().map_err(dbe)?;
        // The chain head first, as every transaction that writes an erasure event (lock_chain).
        self.lock_chain(&mut tx)?;
        let (now, epoch) = Self::now();
        let existing = tx
            .query_opt(
                &format!(
                    "SELECT retention_id::text FROM {k}.data_subject_retention WHERE org_id IS NOT DISTINCT FROM $1::text::uuid \
                     AND data_subject_id = $2::text::uuid AND key_label IS NOT DISTINCT FROM $3 AND basis_ref = $4 FOR UPDATE"
                ),
                &[&org_id, &data_subject_id, &key_label, &basis_ref],
            )
            .map_err(dbe)?
            .map(|r| text(&r, 0))
            .transpose()?;
        let id = match existing {
            Some(id) => {
                tx.execute(
                    &format!(
                        "UPDATE {k}.data_subject_retention SET retain_until = $1::text::date, trigger_name = $2, \
                         retain_days_after_trigger = $3::bigint, trigger_occurred_on = NULL, status = 'active', \
                         record_version = record_version + 1, last_updated_datetime = $4, last_updated_datetime_epoch = $5::bigint, \
                         last_updated_by_sm_memb_id = $6::text::uuid WHERE retention_id = $7::text::uuid"
                    ),
                    &[&until, &trigger, &days, &now, &epoch, &actor.actor_id, &id],
                )
                .map_err(dbe)?;
                id
            }
            None => {
                let id = self.uuid()?;
                tx.execute(
                    &format!(
                        "INSERT INTO {k}.data_subject_retention (retention_id, org_id, data_subject_id, key_label, basis_ref, \
                         retain_until, trigger_name, retain_days_after_trigger, created_datetime, created_datetime_epoch, \
                         created_by_sm_memb_id) VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, $4, $5, $6::text::date, \
                         $7, $8::bigint, $9, $10::bigint, $11::text::uuid)"
                    ),
                    &[
                        &id,
                        &org_id,
                        &data_subject_id,
                        &key_label,
                        &basis_ref,
                        &until,
                        &trigger,
                        &days,
                        &now,
                        &epoch,
                        &actor.actor_id,
                    ],
                )
                .map_err(dbe)?;
                id
            }
        };
        self.event(
            &mut tx,
            org_id,
            data_subject_id,
            key_label,
            "retention_set",
            Self::reference(actor, basis_ref),
            actor,
        )?;
        tx.commit().map_err(dbe)?;
        Ok(id)
    }

    /// Records that the application's trigger occurred (e.g., `loan_settled` on the settlement
    /// date); returns the number of constraints whose retention period now runs.
    pub fn record_trigger(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        trigger_name: &str,
        occurred_on: &str,
        actor: &ActorContext,
    ) -> ProvisioningResult<u64> {
        check_actor(actor)?;
        check_subject(org_id, data_subject_id)?;
        if !is_date(occurred_on) || trigger_name.is_empty() {
            return Err(ProvisioningError::Invalid("trigger_name or occurred_on"));
        }
        self.check_occurred_on(occurred_on)?;
        let mut conn = self.pool.get()?;
        let mut tx = conn.client()?.transaction().map_err(dbe)?;
        // The chain head first, as every transaction that writes an erasure event (lock_chain).
        self.lock_chain(&mut tx)?;
        let (now, epoch) = Self::now();
        let n = tx
            .execute(
                &format!(
                    "UPDATE {}.data_subject_retention SET trigger_occurred_on = $1::text::date, record_version = record_version + 1, \
                     last_updated_datetime = $2, last_updated_datetime_epoch = $3::bigint, last_updated_by_sm_memb_id = $4::text::uuid \
                     WHERE org_id IS NOT DISTINCT FROM $5::text::uuid AND data_subject_id = $6::text::uuid AND trigger_name = $7 \
                     AND status = 'active' AND trigger_occurred_on IS NULL",
                    self.k
                ),
                &[
                    &occurred_on,
                    &now,
                    &epoch,
                    &actor.actor_id,
                    &org_id,
                    &data_subject_id,
                    &trigger_name,
                ],
            )
            .map_err(dbe)?;
        let reference = format!("trigger:{trigger_name}:{occurred_on}");
        self.event(
            &mut tx,
            org_id,
            data_subject_id,
            None,
            "trigger_recorded",
            Self::reference(actor, &reference),
            actor,
        )?;
        tx.commit().map_err(dbe)?;
        Ok(n)
    }

    /// Releases a constraint (e.g., the obligation ended early); returns the number released.
    pub fn release_retention(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        key_label: Option<&str>,
        basis_ref: &str,
        actor: &ActorContext,
    ) -> ProvisioningResult<u64> {
        check_actor(actor)?;
        check_subject(org_id, data_subject_id)?;
        let mut conn = self.pool.get()?;
        let mut tx = conn.client()?.transaction().map_err(dbe)?;
        // The chain head first, as every transaction that writes an erasure event (lock_chain).
        self.lock_chain(&mut tx)?;
        let (now, epoch) = Self::now();
        let n = tx
            .execute(
                &format!(
                    "UPDATE {}.data_subject_retention SET status = 'released', record_version = record_version + 1, \
                     last_updated_datetime = $1, last_updated_datetime_epoch = $2::bigint, last_updated_by_sm_memb_id = $3::text::uuid \
                     WHERE org_id IS NOT DISTINCT FROM $4::text::uuid AND data_subject_id = $5::text::uuid \
                     AND key_label IS NOT DISTINCT FROM $6 AND basis_ref = $7 AND status = 'active'",
                    self.k
                ),
                &[
                    &now,
                    &epoch,
                    &actor.actor_id,
                    &org_id,
                    &data_subject_id,
                    &key_label,
                    &basis_ref,
                ],
            )
            .map_err(dbe)?;
        self.event(
            &mut tx,
            org_id,
            data_subject_id,
            key_label,
            "retention_released",
            Self::reference(actor, basis_ref),
            actor,
        )?;
        tx.commit().map_err(dbe)?;
        Ok(n)
    }

    // ------------------------------------------------------------------------- legal holds

    /// Places a legal hold on a data subject (e.g., litigation): records the hold, with a new
    /// identifier, flags every key of the subject as held, and records `hold_placed` with the
    /// reason as its reference. Erasure of those keys is deferred until every hold on the subject
    /// is released. The reason (1 to 200 characters) must not contain personal data.
    pub fn set_legal_hold(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        reason: &str,
        actor: &ActorContext,
    ) -> ProvisioningResult<LegalHold> {
        check_actor(actor)?;
        check_subject(org_id, data_subject_id)?;
        check_ref(reason, "reason")?;
        let id = self.uuid()?;
        let mut conn = self.pool.get()?;
        let mut tx = conn.client()?.transaction().map_err(dbe)?;
        // The chain head before the subject keys (see lock_chain).
        self.lock_chain(&mut tx)?;
        self.record_unrecorded_hold(&mut tx, org_id, data_subject_id, actor)?;
        let (now, epoch) = Self::now();
        tx.execute(
            &format!(
                "INSERT INTO {}.data_subject_legal_holds (legal_hold_id, org_id, data_subject_id, hold_reason, \
                 placed_datetime, placed_datetime_epoch, placed_by_sm_memb_id) VALUES ($1::text::uuid, \
                 $2::text::uuid, $3::text::uuid, $4, $5, $6::bigint, $7::text::uuid)",
                self.k
            ),
            &[
                &id,
                &org_id,
                &data_subject_id,
                &reason,
                &now,
                &epoch,
                &actor.actor_id,
            ],
        )
        .map_err(dbe)?;
        let keys = tx
            .execute(
                &format!(
                    "UPDATE {}.data_subject_keys SET legal_hold = TRUE, legal_hold_reason = $1, \
                     last_updated_datetime = $2, last_updated_datetime_epoch = $3::bigint, \
                     last_updated_by_sm_memb_id = $4::text::uuid \
                     WHERE org_id IS NOT DISTINCT FROM $5::text::uuid AND data_subject_id = $6::text::uuid",
                    self.s
                ),
                &[
                    &reason,
                    &now,
                    &epoch,
                    &actor.actor_id,
                    &org_id,
                    &data_subject_id,
                ],
            )
            .map_err(dbe)?;
        // The reason is the reference (no personal data), so that a replay after a restore of
        // the subject keys can place the hold again.
        self.event_with_hold(
            &mut tx,
            org_id,
            data_subject_id,
            None,
            Some(&id),
            "hold_placed",
            reason,
            actor,
        )?;
        tx.commit().map_err(dbe)?;
        Ok(LegalHold {
            legal_hold_id: id,
            keys,
        })
    }

    /// Keys held with no open hold record (held before 0.1.0-beta.14) get a record of their own
    /// before another hold is placed, with the reason, time and actor of their last update and a
    /// `hold_placed` event; from then on every held key is explained by a record, so releasing
    /// one hold by its identifier never releases a hold that has none. Called with the chain head locked.
    fn record_unrecorded_hold(
        &self,
        tx: &mut Transaction<'_>,
        org_id: Option<&str>,
        data_subject_id: &str,
        actor: &ActorContext,
    ) -> ProvisioningResult<()> {
        let id = self.uuid()?;
        let (k, s) = (&self.k, &self.s);
        let recorded = tx
            .query_opt(
                &format!(
                    "INSERT INTO {k}.data_subject_legal_holds (legal_hold_id, org_id, data_subject_id, hold_reason, \
                     placed_datetime, placed_datetime_epoch, placed_by_sm_memb_id) \
                     SELECT $1::text::uuid, dk.org_id, dk.data_subject_id, LEFT(dk.legal_hold_reason, 200), \
                     COALESCE(dk.last_updated_datetime, dk.created_datetime), \
                     COALESCE(dk.last_updated_datetime_epoch, dk.created_datetime_epoch), \
                     COALESCE(dk.last_updated_by_sm_memb_id, dk.created_by_sm_memb_id) \
                     FROM {s}.data_subject_keys dk WHERE dk.org_id IS NOT DISTINCT FROM $2::text::uuid \
                     AND dk.data_subject_id = $3::text::uuid AND dk.legal_hold \
                     AND NOT EXISTS (SELECT 1 FROM {k}.data_subject_legal_holds h \
                     WHERE h.org_id IS NOT DISTINCT FROM $2::text::uuid AND h.data_subject_id = $3::text::uuid \
                     AND h.released_datetime IS NULL) \
                     ORDER BY COALESCE(dk.last_updated_datetime_epoch, dk.created_datetime_epoch) DESC LIMIT 1 \
                     RETURNING hold_reason"
                ),
                &[&id, &org_id, &data_subject_id],
            )
            .map_err(dbe)?
            .map(|r| text(&r, 0))
            .transpose()?;
        if let Some(reason) = recorded {
            self.event_with_hold(
                tx,
                org_id,
                data_subject_id,
                None,
                Some(&id),
                "hold_placed",
                &reason,
                actor,
            )?;
        }
        Ok(())
    }

    /// Releases legal holds on a data subject: the hold `legal_hold_id`, or every open hold when
    /// `None`; records `hold_released` for each. While another hold stays open, the keys stay
    /// held, with that hold's reason. Otherwise they are released, and a deferred erasure runs at
    /// the next [`Self::process_due`]. Releasing every hold also releases keys held with no hold
    /// record (placed before 0.1.0-beta.14), with
    /// one `hold_released` event that names no hold. A `legal_hold_id` that is not an open hold
    /// of this subject is not found.
    pub fn release_legal_hold(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        legal_hold_id: Option<&str>,
        actor: &ActorContext,
    ) -> ProvisioningResult<HoldRelease> {
        check_actor(actor)?;
        check_subject(org_id, data_subject_id)?;
        if legal_hold_id.is_some_and(|id| !is_canonical_uuid(id)) {
            return Err(ProvisioningError::Invalid("legal_hold_id"));
        }
        let mut conn = self.pool.get()?;
        let mut tx = conn.client()?.transaction().map_err(dbe)?;
        // The chain head before the subject keys (see lock_chain).
        self.lock_chain(&mut tx)?;
        let (now, epoch) = Self::now();
        let release_ref = Self::reference(actor, "legal hold released");
        let closed = tx
            .query(
                &format!(
                    "UPDATE {}.data_subject_legal_holds SET released_datetime = $1, \
                     released_datetime_epoch = $2::bigint, released_by_sm_memb_id = $3::text::uuid, \
                     release_ref = $4 WHERE org_id IS NOT DISTINCT FROM $5::text::uuid \
                     AND data_subject_id = $6::text::uuid AND released_datetime IS NULL \
                     AND ($7::text IS NULL OR legal_hold_id = $7::text::uuid) \
                     RETURNING legal_hold_id::text",
                    self.k
                ),
                &[
                    &now,
                    &epoch,
                    &actor.actor_id,
                    &release_ref,
                    &org_id,
                    &data_subject_id,
                    &legal_hold_id,
                ],
            )
            .map_err(dbe)?
            .iter()
            .map(|r| text(r, 0))
            .collect::<ProvisioningResult<Vec<String>>>()?;
        if legal_hold_id.is_some() && closed.is_empty() {
            return Err(ProvisioningError::NotFound("open legal hold"));
        }
        // The latest hold still open, if any, keeps the keys held.
        let open = tx
            .query_opt(
                &format!(
                    "SELECT hold_reason FROM {}.data_subject_legal_holds \
                     WHERE org_id IS NOT DISTINCT FROM $1::text::uuid AND data_subject_id = $2::text::uuid \
                     AND released_datetime IS NULL ORDER BY placed_datetime_epoch DESC, legal_hold_id DESC LIMIT 1",
                    self.k
                ),
                &[&org_id, &data_subject_id],
            )
            .map_err(dbe)?
            .map(|r| text(&r, 0))
            .transpose()?;
        let set = format!(
            "UPDATE {}.data_subject_keys SET legal_hold = $1, legal_hold_reason = $2, \
             last_updated_datetime = $3, last_updated_datetime_epoch = $4::bigint, \
             last_updated_by_sm_memb_id = $5::text::uuid \
             WHERE org_id IS NOT DISTINCT FROM $6::text::uuid AND data_subject_id = $7::text::uuid \
             AND legal_hold",
            self.s
        );
        let changed = tx
            .execute(
                &set,
                &[
                    &open.is_some(),
                    &open,
                    &now,
                    &epoch,
                    &actor.actor_id,
                    &org_id,
                    &data_subject_id,
                ],
            )
            .map_err(dbe)?;
        let keys_released = if open.is_some() { 0 } else { changed };
        for id in &closed {
            self.event_with_hold(
                &mut tx,
                org_id,
                data_subject_id,
                None,
                Some(id),
                "hold_released",
                release_ref,
                actor,
            )?;
        }
        if closed.is_empty() && keys_released > 0 {
            // Keys held with no hold record.
            self.event(
                &mut tx,
                org_id,
                data_subject_id,
                None,
                "hold_released",
                release_ref,
                actor,
            )?;
        }
        tx.commit().map_err(dbe)?;
        Ok(HoldRelease {
            holds_released: u64::try_from(closed.len()).unwrap_or(u64::MAX),
            keys_released,
        })
    }

    // ------------------------------------------------------------------------- requests

    /// Records an erasure request (for one label, or all) and erases every label in scope whose
    /// constraints have passed on `today` (`YYYY-MM-DD`); the rest is deferred.
    ///
    /// `today` is today's date from the clock, in the configured time zone (`time_zone`) (UTC without one): a
    /// later day is refused (without a zone, a day more than one day after the clock's UTC date) (`invalid_request`), as it would erase data before its retention ends
    /// ([`Self::request_erasure_simulate_future_date`] for tests).
    pub fn request_erasure(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        key_label: Option<&str>,
        request_ref: &str,
        today: &str,
        actor: &ActorContext,
    ) -> ProvisioningResult<ErasureDecision> {
        self.check_today(today)?;
        self.request_erasure_on(
            org_id,
            data_subject_id,
            key_label,
            request_ref,
            today,
            actor,
        )
    }

    /// [`Self::request_erasure`] on any day, a future one included: only for tests and simulations that
    /// move time forward, never for real data. Refused unless [`Self::with_simulated_dates`]
    /// allowed it.
    pub fn request_erasure_simulate_future_date(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        key_label: Option<&str>,
        request_ref: &str,
        today: &str,
        actor: &ActorContext,
    ) -> ProvisioningResult<ErasureDecision> {
        self.check_simulation()?;
        self.request_erasure_on(
            org_id,
            data_subject_id,
            key_label,
            request_ref,
            today,
            actor,
        )
    }

    /// The erasure request on `today`, after the caller checked the day.
    fn request_erasure_on(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        key_label: Option<&str>,
        request_ref: &str,
        today: &str,
        actor: &ActorContext,
    ) -> ProvisioningResult<ErasureDecision> {
        check_actor(actor)?;
        check_subject(org_id, data_subject_id)?;
        check_ref(request_ref, "request_ref")?;
        if !is_date(today) {
            return Err(ProvisioningError::Invalid("today"));
        }
        let id = self.uuid()?;
        let mut conn = self.pool.get()?;
        let mut tx = conn.client()?.transaction().map_err(dbe)?;
        // The chain head before the request and the subject keys (see lock_chain).
        self.lock_chain(&mut tx)?;
        // The same request again (same subject, scope and reference): the existing request is
        // returned, and processed again while it is pending, instead of a second one. A completed
        // one counts only while the subject has no keys in scope: after a reinstatement and new
        // keys, the same reference is a new request.
        let existing = tx
            .query_opt(
                &format!(
                    "SELECT r.request_id::text, r.status FROM {k}.data_subject_erasure_requests r \
                     WHERE r.org_id IS NOT DISTINCT FROM $1::text::uuid AND r.data_subject_id = $2::text::uuid \
                     AND r.key_label IS NOT DISTINCT FROM $3::text AND r.request_ref = $4 \
                     AND (r.status = 'pending' OR (r.status = 'completed' AND NOT EXISTS (SELECT 1 FROM {s}.data_subject_keys dk \
                     WHERE dk.org_id IS NOT DISTINCT FROM $1::text::uuid AND dk.data_subject_id = $2::text::uuid \
                     AND ($3::text IS NULL OR dk.key_label = $3::text)))) \
                     ORDER BY r.created_datetime_epoch DESC LIMIT 1 FOR UPDATE OF r",
                    k = self.k,
                    s = self.s
                ),
                &[&org_id, &data_subject_id, &key_label, &request_ref],
            )
            .map_err(dbe)?;
        if let Some(row) = existing {
            let (request_id, status) = (text(&row, 0)?, text(&row, 1)?);
            let decision = if status == "pending" {
                self.process(
                    &mut tx,
                    &request_id,
                    org_id,
                    data_subject_id,
                    key_label,
                    request_ref,
                    today,
                    actor,
                    false,
                )?
            } else {
                ErasureDecision {
                    request_id,
                    erased: Vec::new(),
                    deferred: Vec::new(),
                    completed: true,
                }
            };
            tx.commit().map_err(dbe)?;
            return Ok(decision);
        }
        let (now, epoch) = Self::now();
        tx.execute(
            &format!(
                "INSERT INTO {}.data_subject_erasure_requests (request_id, org_id, data_subject_id, key_label, request_ref, \
                 created_datetime, created_datetime_epoch, created_by_sm_memb_id) VALUES ($1::text::uuid, $2::text::uuid, \
                 $3::text::uuid, $4, $5, $6, $7::bigint, $8::text::uuid)",
                self.k
            ),
            &[
                &id,
                &org_id,
                &data_subject_id,
                &key_label,
                &request_ref,
                &now,
                &epoch,
                &actor.actor_id,
            ],
        )
        .map_err(dbe)?;
        self.event(
            &mut tx,
            org_id,
            data_subject_id,
            key_label,
            "requested",
            request_ref,
            actor,
        )?;
        let decision = self.process(
            &mut tx,
            &id,
            org_id,
            data_subject_id,
            key_label,
            request_ref,
            today,
            actor,
            true,
        )?;
        tx.commit().map_err(dbe)?;
        Ok(decision)
    }

    /// Erases what has become erasable in up to `limit` pending requests (run daily). Requests
    /// waiting for a trigger or a legal hold are re-checked on every run. Returns what was
    /// erased, so the application can clear the subject's blind indexes for those labels
    /// (`StorageBinding::clear_blind_indexes_for_subject`) and erase its own mapping data.
    ///
    /// `today` is today's date from the clock, in the configured time zone (`time_zone`) (UTC without one): a
    /// later day is refused (without a zone, a day more than one day after the clock's UTC date) (`invalid_request`), as it would erase data before its retention ends
    /// ([`Self::process_due_simulate_future_date`] for tests).
    pub fn process_due(
        &self,
        today: &str,
        limit: u32,
        actor: &ActorContext,
    ) -> ProvisioningResult<Vec<ErasedLabel>> {
        self.check_today(today)?;
        self.process_due_on(today, limit, actor)
    }

    /// [`Self::process_due`] for today's date in the configured time zone (`time_zone`) (UTC without one):
    /// what a daily job calls, so it never passes a date.
    pub fn process_due_today(
        &self,
        limit: u32,
        actor: &ActorContext,
    ) -> ProvisioningResult<Vec<ErasedLabel>> {
        self.process_due_on(&self.today(), limit, actor)
    }

    /// [`Self::process_due`] on any day, a future one included: only for tests and simulations that
    /// move time forward, never for real data. Refused unless [`Self::with_simulated_dates`]
    /// allowed it.
    pub fn process_due_simulate_future_date(
        &self,
        today: &str,
        limit: u32,
        actor: &ActorContext,
    ) -> ProvisioningResult<Vec<ErasedLabel>> {
        self.check_simulation()?;
        self.process_due_on(today, limit, actor)
    }

    /// The due erasures on `today`, after the caller checked the day.
    fn process_due_on(
        &self,
        today: &str,
        limit: u32,
        actor: &ActorContext,
    ) -> ProvisioningResult<Vec<ErasedLabel>> {
        check_actor(actor)?;
        if !is_date(today) {
            return Err(ProvisioningError::Invalid("today"));
        }
        let mut conn = self.pool.get()?;
        let client = conn.client()?;
        let due = client
            .query(
                &format!(
                    "SELECT request_id::text FROM {}.data_subject_erasure_requests WHERE status = 'pending' \
                     AND (next_due_date IS NULL OR next_due_date <= $1::text::date) ORDER BY request_id LIMIT $2::bigint",
                    self.k
                ),
                &[&today, &i64::from(limit)],
            )
            .map_err(dbe)?
            .iter()
            .map(|r| text(r, 0))
            .collect::<ProvisioningResult<Vec<_>>>()?;
        let mut erased: Vec<ErasedLabel> = Vec::new();
        for request_id in due {
            let mut tx = client.transaction().map_err(dbe)?;
            // The chain head before the erasure counter (see lock_chain).
            self.lock_chain(&mut tx)?;
            // Lock the request; a concurrent run may have completed or cancelled it.
            let row = tx
                .query_opt(
                    &format!(
                        "SELECT org_id::text, data_subject_id::text, key_label, request_ref FROM {}.data_subject_erasure_requests \
                         WHERE request_id = $1::text::uuid AND status = 'pending' FOR UPDATE",
                        self.k
                    ),
                    &[&request_id],
                )
                .map_err(dbe)?;
            let Some(row) = row else {
                tx.rollback().map_err(dbe)?;
                continue;
            };
            let (org, subject, label, request_ref) = (
                opt_text(&row, 0)?,
                text(&row, 1)?,
                opt_text(&row, 2)?,
                text(&row, 3)?,
            );
            let d = self.process(
                &mut tx,
                &request_id,
                org.as_deref(),
                &subject,
                label.as_deref(),
                &request_ref,
                today,
                actor,
                false,
            )?;
            erased.extend(d.erased.into_iter().map(|key_label| ErasedLabel {
                request_id: request_id.clone(),
                org_id: org.clone(),
                data_subject_id: subject.clone(),
                key_label,
            }));
            tx.commit().map_err(dbe)?;
        }
        Ok(erased)
    }

    #[allow(clippy::too_many_arguments)]
    fn process(
        &self,
        tx: &mut Transaction<'_>,
        request_id: &str,
        org_id: Option<&str>,
        data_subject_id: &str,
        scope: Option<&str>,
        request_ref: &str,
        today: &str,
        actor: &ActorContext,
        initial: bool,
    ) -> ProvisioningResult<ErasureDecision> {
        let (k, s) = (&self.k, &self.s);
        let mut labels: Vec<(String, bool)> = tx
            .query(
                &format!(
                    "SELECT key_label, legal_hold FROM {s}.data_subject_keys WHERE org_id IS NOT DISTINCT FROM $1::text::uuid \
                     AND data_subject_id = $2::text::uuid AND ($3::text IS NULL OR key_label = $3::text) ORDER BY key_label FOR UPDATE"
                ),
                &[&org_id, &data_subject_id, &scope],
            )
            .map_err(dbe)?
            .iter()
            .map(|r| Ok((text(r, 0)?, col::<bool>(r, 1)?)))
            .collect::<ProvisioningResult<Vec<_>>>()?;
        // An open hold record holds every label of the subject, including keys created after
        // the hold and flags cleared by other means.
        let held_by_record = tx
            .query_opt(
                &format!(
                    "SELECT 1 FROM {k}.data_subject_legal_holds WHERE org_id IS NOT DISTINCT FROM $1::text::uuid \
                     AND data_subject_id = $2::text::uuid AND released_datetime IS NULL LIMIT 1"
                ),
                &[&org_id, &data_subject_id],
            )
            .map_err(dbe)?
            .is_some();
        // A label named in the request is erased (tombstoned) even if it holds no key yet.
        if let Some(l) = scope
            && labels.is_empty()
        {
            labels.push((l.to_owned(), false));
        }
        if held_by_record {
            for (_, held) in &mut labels {
                *held = true;
            }
        }
        // A request for every label of a subject the library knows nothing about (no keys, no
        // tombstones): nothing to erase, so the request is closed as cancelled and reported as
        // not completed, rather than as an erasure that happened.
        if scope.is_none() && labels.is_empty() {
            let known = tx
                .query_opt(
                    &format!(
                        "SELECT 1 FROM {k}.data_subject_tombstones WHERE org_id IS NOT DISTINCT FROM $1::text::uuid \
                         AND data_subject_id = $2::text::uuid LIMIT 1"
                    ),
                    &[&org_id, &data_subject_id],
                )
                .map_err(dbe)?
                .is_some();
            if !known {
                let (now, epoch) = Self::now();
                tx.execute(
                    &format!(
                        "UPDATE {k}.data_subject_erasure_requests SET status = 'cancelled', record_version = record_version + 1, \
                         last_updated_datetime = $1, last_updated_datetime_epoch = $2::bigint, last_updated_by_sm_memb_id = $3::text::uuid \
                         WHERE request_id = $4::text::uuid"
                    ),
                    &[&now, &epoch, &actor.actor_id, &request_id],
                )
                .map_err(dbe)?;
                self.event(
                    tx,
                    org_id,
                    data_subject_id,
                    None,
                    "cancelled",
                    UNKNOWN_SUBJECT,
                    actor,
                )?;
                return Ok(ErasureDecision {
                    request_id: request_id.to_owned(),
                    erased: Vec::new(),
                    deferred: Vec::new(),
                    completed: false,
                });
            }
        }
        let rows = tx
            .query(
                &format!(
                    "SELECT key_label, basis_ref, retain_until::text, trigger_name, retain_days_after_trigger,                      trigger_occurred_on::text FROM {k}.data_subject_retention                      WHERE org_id IS NOT DISTINCT FROM $1::text::uuid AND data_subject_id = $2::text::uuid AND status = 'active'"
                ),
                &[&org_id, &data_subject_id],
            )
            .map_err(dbe)?;
        let mut constraints: Vec<RetentionConstraint> = Vec::new();
        for r in &rows {
            let days = col::<Option<i64>>(r, 4)?
                .map(|d| {
                    u32::try_from(d).map_err(|_| {
                        ProvisioningError::Store(StoreError::data("retain_days_after_trigger"))
                    })
                })
                .transpose()?;
            let rule = match (opt_text(r, 2)?, opt_text(r, 3)?, days) {
                (Some(d), _, _) => RetentionRule::Until(d),
                (None, Some(trigger), Some(days)) => RetentionRule::AfterTrigger { trigger, days },
                _ => continue,
            };
            constraints.push(RetentionConstraint {
                key_label: opt_text(r, 0)?,
                basis_ref: text(r, 1)?,
                rule,
                trigger_occurred_on: opt_text(r, 5)?,
            });
        }

        let (now, epoch) = Self::now();
        let mut decision = ErasureDecision {
            request_id: request_id.to_owned(),
            erased: Vec::new(),
            deferred: Vec::new(),
            completed: false,
        };
        let mut next_due: Option<String> = None;
        for (label, legal_hold) in labels {
            match decide(&constraints, &label, legal_hold, today) {
                LabelDecision::Erasable => {
                    tx.execute(
                        &format!(
                            "DELETE FROM {s}.data_subject_keys WHERE org_id IS NOT DISTINCT FROM $1::text::uuid \
                             AND data_subject_id = $2::text::uuid AND key_label = $3"
                        ),
                        &[&org_id, &data_subject_id, &label],
                    )
                    .map_err(dbe)?;
                    // Engines drop their cached subject keys at their next operation.
                    tx.execute(&erasure_counter(k, "$1::text", ""), &[&self.uuid()?])
                        .map_err(dbe)?;
                    let tombstoned = tx
                        .query_opt(
                            &format!(
                                "SELECT 1 FROM {k}.data_subject_tombstones WHERE org_id IS NOT DISTINCT FROM $1::text::uuid \
                                 AND data_subject_id = $2::text::uuid AND key_label = $3 AND reinstated_datetime IS NULL LIMIT 1"
                            ),
                            &[&org_id, &data_subject_id, &label],
                        )
                        .map_err(dbe)?;
                    if tombstoned.is_none() {
                        tx.execute(
                            &format!(
                                "INSERT INTO {k}.data_subject_tombstones (tombstone_id, org_id, data_subject_id, key_label, request_id, \
                                 erased_datetime, created_by_sm_memb_id) VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, $4, \
                                 $5::text::uuid, $6, $7::text::uuid)"
                            ),
                            &[
                                &self.uuid()?,
                                &org_id,
                                &data_subject_id,
                                &label,
                                &request_id,
                                &now,
                                &actor.actor_id,
                            ],
                        )
                        .map_err(dbe)?;
                    }
                    self.event(
                        tx,
                        org_id,
                        data_subject_id,
                        Some(&label),
                        "executed",
                        request_ref,
                        actor,
                    )?;
                    decision.erased.push(label);
                }
                d @ LabelDecision::Deferred { .. } => {
                    if let Some(due) = d.next_due()
                        && next_due.as_ref().is_none_or(|n| due < *n)
                    {
                        next_due = Some(due);
                    }
                    let LabelDecision::Deferred {
                        until,
                        bases,
                        legal_hold,
                    } = d
                    else {
                        continue;
                    };
                    if legal_hold {
                        tx.execute(
                            &format!(
                                "UPDATE {s}.data_subject_keys SET status = 'erasure_deferred' WHERE org_id IS NOT DISTINCT FROM \
                                 $1::text::uuid AND data_subject_id = $2::text::uuid AND key_label = $3"
                            ),
                            &[&org_id, &data_subject_id, &label],
                        )
                        .map_err(dbe)?;
                    }
                    if initial {
                        self.event(
                            tx,
                            org_id,
                            data_subject_id,
                            Some(&label),
                            deferral_outcome(legal_hold),
                            request_ref,
                            actor,
                        )?;
                    }
                    decision.deferred.push(Deferral {
                        key_label: label,
                        until,
                        bases,
                        legal_hold,
                    });
                }
            }
        }
        decision.completed = decision.deferred.is_empty();
        let status = if decision.completed {
            "completed"
        } else {
            "pending"
        };
        let completed = decision.completed.then_some(now);
        tx.execute(
            &format!(
                "UPDATE {k}.data_subject_erasure_requests SET status = $1, next_due_date = $2::text::date, \
                 completed_datetime = $3::timestamp, record_version = record_version + 1, last_updated_datetime = $4, \
                 last_updated_datetime_epoch = $5::bigint, last_updated_by_sm_memb_id = $6::text::uuid \
                 WHERE request_id = $7::text::uuid"
            ),
            &[
                &status,
                &next_due,
                &completed,
                &now,
                &epoch,
                &actor.actor_id,
                &request_id,
            ],
        )
        .map_err(dbe)?;
        Ok(decision)
    }

    /// Cancels a pending request.
    pub fn cancel_request(
        &self,
        request_id: &str,
        reason: &str,
        actor: &ActorContext,
    ) -> ProvisioningResult<()> {
        check_actor(actor)?;
        check_ref(reason, "reason")?;
        // A malformed identifier cannot name a request (as on MySQL, where it is not found).
        if !pqc_agility_core::ids::is_canonical_uuid(request_id) {
            return Err(ProvisioningError::NotFound("erasure request"));
        }
        let k = &self.k;
        let mut conn = self.pool.get()?;
        let mut tx = conn.client()?.transaction().map_err(dbe)?;
        // The chain head before the request (see lock_chain), as process_due does.
        self.lock_chain(&mut tx)?;
        let row = tx
            .query_opt(
                &format!(
                    "SELECT org_id::text, data_subject_id::text, key_label, status FROM {k}.data_subject_erasure_requests \
                     WHERE request_id = $1::text::uuid FOR UPDATE"
                ),
                &[&request_id],
            )
            .map_err(dbe)?
            .ok_or(ProvisioningError::NotFound("erasure request"))?;
        let (org, subject, label, status) = (
            opt_text(&row, 0)?,
            text(&row, 1)?,
            opt_text(&row, 2)?,
            text(&row, 3)?,
        );
        if status != "pending" {
            return Err(ProvisioningError::Transition(
                "only a pending request can be cancelled",
            ));
        }
        let (now, epoch) = Self::now();
        tx.execute(
            &format!(
                "UPDATE {k}.data_subject_erasure_requests SET status = 'cancelled', record_version = record_version + 1, \
                 last_updated_datetime = $1, last_updated_datetime_epoch = $2::bigint, last_updated_by_sm_memb_id = $3::text::uuid \
                 WHERE request_id = $4::text::uuid"
            ),
            &[&now, &epoch, &actor.actor_id, &request_id],
        )
        .map_err(dbe)?;
        self.event(
            &mut tx,
            org.as_deref(),
            &subject,
            label.as_deref(),
            "cancelled",
            reason,
            actor,
        )?;
        tx.commit().map_err(dbe)
    }

    /// Lifts the tombstone of a label (the application decided the identifier may be used again);
    /// returns the number of tombstones lifted.
    pub fn reinstate(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        key_label: &str,
        actor: &ActorContext,
    ) -> ProvisioningResult<u64> {
        check_actor(actor)?;
        check_subject(org_id, data_subject_id)?;
        let mut conn = self.pool.get()?;
        let mut tx = conn.client()?.transaction().map_err(dbe)?;
        // The chain head before the tombstones (see lock_chain), as process() does.
        self.lock_chain(&mut tx)?;
        let (now, _) = Self::now();
        let n = tx
            .execute(
                &format!(
                    "UPDATE {}.data_subject_tombstones SET reinstated_datetime = $1, reinstated_by_sm_memb_id = $2::text::uuid \
                     WHERE org_id IS NOT DISTINCT FROM $3::text::uuid AND data_subject_id = $4::text::uuid AND key_label = $5 \
                     AND reinstated_datetime IS NULL",
                    self.k
                ),
                &[&now, &actor.actor_id, &org_id, &data_subject_id, &key_label],
            )
            .map_err(dbe)?;
        self.event(
            &mut tx,
            org_id,
            data_subject_id,
            Some(key_label),
            "reinstated",
            Self::reference(actor, "reinstated"),
            actor,
        )?;
        tx.commit().map_err(dbe)?;
        Ok(n)
    }

    /// After a restore of `security_subject_keys`, replays the erasure events at or after
    /// `since_datetime_epoch` (a backup's time), in the order they happened: every subject key erased
    /// is deleted again, and so is every key that still has a tombstone. Legal holds are then set
    /// again from the hold records: every key of a subject with an open hold is held, with the
    /// reason of its latest one, and a key held at the backup whose holds were all released
    /// since is released. The events and hold records live in `security_keys`, which is backed
    /// up separately. This method does not verify the chain: run [`Self::verify_event_chain`]
    /// first, as the `Erasure` facade does, and replay nothing if it fails.
    ///
    /// `since_datetime_epoch` is Unix microseconds, not later than now. A key created after the
    /// erasure event (a new key for the same label) is kept; its creation time comes from the
    /// application server's clock and the event's from the erasure service's, so keep the
    /// clocks synchronized. Every data subject whose keys changed gets a `replayed` event in the
    /// chain, recorded under `actor`. Everything runs in one transaction that locks the chain
    /// head first.
    pub fn replay_erasure_events(
        &self,
        since_datetime_epoch: u64,
        actor: &ActorContext,
    ) -> ProvisioningResult<ReplayReport> {
        check_actor(actor)?;
        check_replay_since(
            since_datetime_epoch,
            u64::try_from(Self::now().1).unwrap_or(0),
        )?;
        let since = i64::try_from(since_datetime_epoch)
            .map_err(|_| ProvisioningError::Invalid("since_datetime_epoch"))?;
        let (k, s) = (&self.k, &self.s);
        let mut conn = self.pool.get()?;
        // One transaction that locks the chain head first, as every erasure transaction does:
        // the deletions, the holds and the `replayed` events commit together, so a failure
        // leaves nothing half done and a repeat finds the same work.
        let mut tx = conn.client()?.transaction().map_err(dbe)?;
        self.lock_chain(&mut tx)?;
        let events = tx
            .query(
                &format!(
                    "SELECT org_id::text, data_subject_id::text, key_label, event_datetime_epoch \
                     FROM {}.data_subject_erasure_events \
                     WHERE outcome = 'executed' AND event_datetime_epoch >= $1::bigint \
                     ORDER BY event_datetime_epoch, erasure_event_id",
                    self.k
                ),
                &[&since],
            )
            .map_err(dbe)?;
        let mut deleted: u64 = 0;
        // The data subjects whose keys the replay changed, in the order first changed.
        let mut affected: Vec<(Option<String>, String)> = Vec::new();
        let mut note = |org: Option<String>, subject: String| {
            if !affected.iter().any(|(o, s)| *o == org && *s == subject) {
                affected.push((org, subject));
            }
        };
        for r in &events {
            let (org, subject, label) = (opt_text(r, 0)?, text(r, 1)?, opt_text(r, 2)?);
            let at = col::<i64>(r, 3)?;
            let n = tx
                .query_one(
                    &format!(
                        "WITH d AS (DELETE FROM {}.data_subject_keys WHERE org_id IS NOT DISTINCT FROM $1::text::uuid \
                         AND data_subject_id = $2::text::uuid AND ($3::text IS NULL OR key_label = $3::text) \
                         AND created_datetime_epoch <= $5::bigint RETURNING 1), \
                         u AS ({}) SELECT COUNT(*) FROM d",
                        self.s,
                        erasure_counter(&self.k, "$4::text", "WHERE EXISTS (SELECT 1 FROM d)")
                    ),
                    &[&org, &subject, &label, &self.uuid()?, &at],
                )
                .map_err(dbe)
                .and_then(|r| r.try_get::<_, i64>(0).map_err(dbe))
                .map(|n| u64::try_from(n).unwrap_or(0))?;
            if n > 0 {
                note(org, subject);
            }
            deleted = deleted.saturating_add(n);
        }
        // Keys erased without an event (Engine::erase_data_subject before 0.1.0-beta.14 wrote
        // only a tombstone): every key that still has a tombstone not reinstated is deleted again.
        let swept = tx
            .query(
                &format!(
                    "WITH d AS (DELETE FROM {s}.data_subject_keys dk USING {k}.data_subject_tombstones t \
                     WHERE t.reinstated_datetime IS NULL AND dk.org_id IS NOT DISTINCT FROM t.org_id \
                     AND dk.data_subject_id = t.data_subject_id AND dk.key_label = t.key_label \
                     RETURNING dk.org_id::text AS org_id, dk.data_subject_id::text AS data_subject_id), \
                     u AS ({head}) SELECT org_id, data_subject_id, COUNT(*) FROM d GROUP BY org_id, data_subject_id \
                     ORDER BY org_id, data_subject_id",
                    s = self.s,
                    k = self.k,
                    head = erasure_counter(&self.k, "$1::text", "WHERE EXISTS (SELECT 1 FROM d)")
                ),
                &[&self.uuid()?],
            )
            .map_err(dbe)?;
        for r in &swept {
            deleted = deleted.saturating_add(u64::try_from(col::<i64>(r, 2)?).unwrap_or(0));
            note(opt_text(r, 0)?, text(r, 1)?);
        }
        // The legal holds: a hold placed or released meanwhile waits for the chain lock, so the
        // flags match the records.
        let placed = tx
            .query(
                &format!(
                    "WITH h AS (SELECT DISTINCT ON (org_id, data_subject_id) org_id, data_subject_id, hold_reason, \
                     placed_datetime, placed_datetime_epoch, placed_by_sm_memb_id FROM {k}.data_subject_legal_holds \
                     WHERE released_datetime IS NULL ORDER BY org_id, data_subject_id, placed_datetime_epoch DESC, legal_hold_id DESC) \
                     UPDATE {s}.data_subject_keys dk SET legal_hold = TRUE, legal_hold_reason = h.hold_reason, \
                     last_updated_datetime = h.placed_datetime, last_updated_datetime_epoch = h.placed_datetime_epoch, \
                     last_updated_by_sm_memb_id = h.placed_by_sm_memb_id FROM h \
                     WHERE dk.org_id IS NOT DISTINCT FROM h.org_id AND dk.data_subject_id = h.data_subject_id \
                     AND (NOT dk.legal_hold OR dk.legal_hold_reason IS DISTINCT FROM h.hold_reason) \
                     RETURNING dk.org_id::text, dk.data_subject_id::text"
                ),
                &[],
            )
            .map_err(dbe)?;
        let released = tx
            .query(
                &format!(
                    "WITH r AS (SELECT DISTINCT ON (org_id, data_subject_id) org_id, data_subject_id, \
                     actor_sm_memb_id, event_datetime, event_datetime_epoch FROM {k}.data_subject_erasure_events \
                     WHERE outcome = 'hold_released' AND event_datetime_epoch >= $1::bigint \
                     ORDER BY org_id, data_subject_id, event_datetime_epoch DESC, erasure_event_id DESC) \
                     UPDATE {s}.data_subject_keys dk SET legal_hold = FALSE, legal_hold_reason = NULL, \
                     last_updated_datetime = r.event_datetime, last_updated_datetime_epoch = r.event_datetime_epoch, \
                     last_updated_by_sm_memb_id = r.actor_sm_memb_id FROM r \
                     WHERE dk.org_id IS NOT DISTINCT FROM r.org_id AND dk.data_subject_id = r.data_subject_id \
                     AND dk.legal_hold AND NOT EXISTS (SELECT 1 FROM {k}.data_subject_legal_holds h \
                     WHERE h.released_datetime IS NULL AND h.org_id IS NOT DISTINCT FROM dk.org_id \
                     AND h.data_subject_id = dk.data_subject_id) \
                     RETURNING dk.org_id::text, dk.data_subject_id::text"
                ),
                &[&since],
            )
            .map_err(dbe)?;
        let hold_changes =
            u64::try_from(placed.len().saturating_add(released.len())).unwrap_or(u64::MAX);
        for r in placed.iter().chain(released.iter()) {
            note(opt_text(r, 0)?, text(r, 1)?);
        }
        // One `replayed` event per data subject whose keys changed (the chain format names a
        // data subject on every event).
        let reference = replay_reference(since_datetime_epoch);
        for (org, subject) in &affected {
            self.event(
                &mut tx,
                org.as_deref(),
                subject,
                None,
                "replayed",
                &reference,
                actor,
            )?;
        }
        tx.commit().map_err(dbe)?;
        Ok(ReplayReport {
            keys_deleted: deleted,
            hold_changes,
        })
    }

    /// Verifies the erasure event chain (`ERASURE_EVENT:v1`, contracts Section 4.4): follows
    /// the links from the start, recomputes every `row_hash` from the stored fields, and requires
    /// the last event to match the chain head and every chained event to be reached. Events
    /// written before the upgrade that added the chain have no hashes: they are counted, and the
    /// chain head records their number and the newest one's time when it is created; a different
    /// number, or one dated later, fails (an older library writing after the chain began, or a
    /// hash removed). Hashed events with no chain head fail too. Removing the newest events and
    /// setting the head back to match is not visible here: compare the returned `last_row_hash`
    /// and `events` with a copy kept outside the database. The head's last event identifier
    /// must be the last event the walk reaches, and the whole check reads one snapshot.
    pub fn verify_event_chain(&self) -> ProvisioningResult<EventChainReport> {
        self.verify(None, &[], &TrustedKeys::new())
    }

    /// [`Self::verify_event_chain`], and also checks the chain against a report saved from an
    /// earlier verification and kept outside the database: its `last_row_hash` must still be the
    /// hash of event number `events`. Events removed and the head set back to match, which the
    /// database alone cannot show, fail here. Only `events` and `last_row_hash` of `previous`
    /// are used.
    pub fn verify_event_chain_with(
        &self,
        previous: &EventChainReport,
    ) -> ProvisioningResult<EventChainReport> {
        self.verify(Some(previous), &[], &TrustedKeys::new())
    }

    /// [`Self::verify_event_chain`] (or [`Self::verify_event_chain_with`] when `previous` is
    /// given), and checks the chain against signed checkpoints (`AUDIT_CHECKPOINT:v1` with
    /// chain name `data_subject_erasure_events`, contracts Section 4.5): each signature under the
    /// trusted public key of its signer (from configuration, never from the database), and that
    /// the chain after each checkpoint's event count ends at its hash and event. A rebuilt chain,
    /// removed events, a checkpoint of another chain, or one past the end of the chain fail.
    pub fn verify_event_chain_with_checkpoints(
        &self,
        previous: Option<&EventChainReport>,
        checkpoints: &[AuditCheckpoint],
        trusted_keys: &TrustedKeys,
    ) -> ProvisioningResult<EventChainReport> {
        // No checkpoints is refused, so a missing set of copies never passes as checked; to
        // check the chain alone, use verify_event_chain.
        if checkpoints.is_empty() {
            return Err(ProvisioningError::Invalid(
                "no checkpoints to check: pass the copies kept outside the database (or include \
the stored ones); to check the chain alone, use verify_event_chain",
            ));
        }
        self.verify(previous, checkpoints, trusted_keys)
    }

    /// Writes a signed checkpoint of the erasure event chain (erasure operator role; contracts
    /// Section 4.5). The head is read under the chain lock, so the count, hash, and last event
    /// belong together; no erasure event is appended. Copy the result (`to_json`) outside the
    /// database. On a chain with no event yet this creates the chain head, as the first event
    /// would.
    pub fn write_checkpoint(
        &self,
        signer: &dyn CheckpointSigner,
    ) -> ProvisioningResult<AuditCheckpoint> {
        let k = &self.k;
        let checkpoint_id = self.uuid()?;
        let mut conn = self.pool.get()?;
        let mut tx = conn.client()?.transaction().map_err(dbe)?;
        let last_row_hash = self.lock_chain(&mut tx)?;
        let head = tx
            .query_one(
                &format!(
                    "SELECT last_erasure_event_id::text FROM {k}.data_subject_erasure_chain_head WHERE chain_name = $1"
                ),
                &[&ERASURE_CHAIN],
            )
            .map_err(dbe)?;
        let count = tx
            .query_one(
                &format!("SELECT COUNT(row_hash) FROM {k}.data_subject_erasure_events"),
                &[],
            )
            .map_err(dbe)?;
        let event_count = u64::try_from(col::<i64>(&count, 0)?)
            .map_err(|_| ProvisioningError::Store(StoreError::data("event count")))?;
        let (now, now_us) = Self::now();
        let cp = sign_checkpoint_for(
            ERASURE_CHAIN,
            signer,
            CheckpointHead {
                checkpoint_id,
                event_count,
                last_row_hash,
                last_event_id: opt_text(&head, 0)?,
                created_datetime_epoch: u64::try_from(now_us).unwrap_or(0),
            },
        )?;
        tx.execute(
            &format!(
                "INSERT INTO {k}.data_subject_erasure_checkpoints (checkpoint_id, chain_name, event_count, \
                 last_row_hash, last_event_id, created_datetime_epoch, signature_algorithm, signer_key_id, \
                 signature, created_datetime) \
                 VALUES ($1::text::uuid, $2, $3, $4, $5::text::uuid, $6, $7, $8, $9, $10)"
            ),
            &[
                &cp.checkpoint_id,
                &cp.chain_name,
                &i64::try_from(cp.event_count)
                    .map_err(|_| ProvisioningError::Store(StoreError::data("event count")))?,
                &hex(&cp.last_row_hash),
                &cp.last_event_id,
                &now_us,
                &cp.signature_algorithm,
                &cp.signer_key_id,
                &STANDARD.encode(&cp.signature),
                &now,
            ],
        )
        .map_err(dbe)?;
        tx.commit().map_err(dbe)?;
        Ok(cp)
    }

    /// The checkpoints stored in `data_subject_erasure_checkpoints`, oldest first. Verify
    /// against the external copies too: a row can be deleted by someone with database write
    /// access.
    pub fn checkpoints(&self) -> ProvisioningResult<Vec<AuditCheckpoint>> {
        let k = &self.k;
        let mut conn = self.pool.get()?;
        let client = conn.client()?;
        client
            .query(
                &format!(
                    "SELECT checkpoint_id::text, chain_name, event_count, last_row_hash::text, \
                     last_event_id::text, created_datetime_epoch, signature_algorithm, signer_key_id, signature \
                     FROM {k}.data_subject_erasure_checkpoints WHERE chain_name = $1 \
                     ORDER BY event_count, created_datetime_epoch"
                ),
                &[&ERASURE_CHAIN],
            )
            .map_err(dbe)?
            .iter()
            .map(|r| {
                let bad = |what: &str| {
                    ProvisioningError::Store(StoreError::data(format!("checkpoint {what}")))
                };
                Ok(AuditCheckpoint {
                    checkpoint_id: text(r, 0)?,
                    chain_name: text(r, 1)?,
                    event_count: u64::try_from(col::<i64>(r, 2)?)
                        .map_err(|_| bad("event_count"))?,
                    last_row_hash: unhex32(&text(r, 3)?)?,
                    last_event_id: opt_text(r, 4)?,
                    created_datetime_epoch: u64::try_from(col::<i64>(r, 5)?)
                        .map_err(|_| bad("created_datetime_epoch"))?,
                    signature_algorithm: text(r, 6)?,
                    signer_key_id: text(r, 7)?,
                    signature: STANDARD.decode(text(r, 8)?).map_err(|_| bad("signature"))?,
                })
            })
            .collect()
    }

    fn verify(
        &self,
        previous: Option<&EventChainReport>,
        checkpoints: &[AuditCheckpoint],
        trusted_keys: &TrustedKeys,
    ) -> ProvisioningResult<EventChainReport> {
        let saved = saved_position(previous)?;
        let tampered = |m: String| ProvisioningError::Store(StoreError::data(m));
        // Every signature is checked before the walk; each checkpoint is then compared with the
        // chain at its event count.
        let mut walk =
            CheckpointWalk::new_for(ERASURE_CHAIN, &self.chain, checkpoints, trusted_keys)
                .map_err(tampered)?;
        let k = &self.k;
        let mut conn = self.pool.get()?;
        // One snapshot for the head, the counts and the walk: an event appended meanwhile is
        // either wholly in it or wholly outside, so it cannot make a sound chain look broken.
        let mut client = conn
            .client()?
            .build_transaction()
            .isolation_level(postgres::IsolationLevel::RepeatableRead)
            .read_only(true)
            .start()
            .map_err(dbe)?;
        // No head row: no event written by this library version yet, so the chain ends at its
        // start; the head also records how many events had no hash when it was created.
        let head_row = client
            .query_opt(
                &format!(
                    "SELECT last_row_hash::text, last_erasure_event_id::text, unchained_event_count, \
                     unchained_until_datetime_epoch FROM {k}.data_subject_erasure_chain_head WHERE chain_name = $1"
                ),
                &[&ERASURE_CHAIN],
            )
            .map_err(dbe)?;
        let (head, last_id, recorded) = match &head_row {
            Some(r) => (
                unhex32(&text(r, 0)?)?,
                opt_text(r, 1)?,
                Some((col::<i64>(r, 2)?, col::<i64>(r, 3)?)),
            ),
            None => (GENESIS, None, None),
        };
        let counts = client
            .query_one(
                &format!(
                    "SELECT COUNT(row_hash), COUNT(*) - COUNT(row_hash) FROM {k}.data_subject_erasure_events"
                ),
                &[],
            )
            .map_err(dbe)?;
        let count_of = |i: usize| -> ProvisioningResult<u64> {
            Ok(u64::try_from(col::<i64>(&counts, i)?).unwrap_or(0))
        };
        let (chained, unchained) = (count_of(0)?, count_of(1)?);
        // Each event has one successor: a repeated prev_row_hash (possible only if the UNIQUE
        // constraint was dropped) would multiply the walk's paths; refused before the walk.
        if client
            .query_opt(
                &format!(
                    "SELECT 1 FROM {k}.data_subject_erasure_events WHERE prev_row_hash IS NOT NULL \
                     GROUP BY prev_row_hash HAVING COUNT(*) > 1 LIMIT 1"
                ),
                &[],
            )
            .map_err(dbe)?
            .is_some()
        {
            return Err(tampered(
                "two events follow the same event: the chain was altered (a second branch)"
                    .to_owned(),
            ));
        }
        match recorded {
            None if chained > 0 => {
                return Err(tampered(
                    "erasure events with hashes but no chain head".to_owned(),
                ));
            }
            Some((count, until)) => {
                if i64::try_from(unchained).ok() != Some(count) {
                    return Err(tampered(format!(
                        "{unchained} erasure event(s) without a hash; the chain head recorded {count} when the chain began"
                    )));
                }
                let after = client
                    .query_one(
                        &format!(
                            "SELECT COUNT(*) FROM {k}.data_subject_erasure_events \
                             WHERE row_hash IS NULL AND event_datetime_epoch > $1::bigint"
                        ),
                        &[&until],
                    )
                    .map_err(dbe)?;
                let after = col::<i64>(&after, 0)?;
                if after > 0 {
                    return Err(tampered(format!(
                        "{after} erasure event(s) without a hash dated after the chain began"
                    )));
                }
            }
            None => {}
        }
        // A page of linked events per query, walked from the last hash checked: each event is
        // still checked on its own, in one round trip per page instead of one per event.
        let sql = format!(
            "WITH RECURSIVE walk AS ( \
             SELECT e.erasure_event_id, e.org_id, e.data_subject_id, e.key_label, e.outcome, e.request_ref, \
             e.actor_sm_memb_id, e.event_datetime_epoch, e.row_hash, e.legal_hold_id, 1::bigint AS n \
             FROM {k}.data_subject_erasure_events e WHERE e.prev_row_hash = $1 \
             UNION ALL \
             SELECT e.erasure_event_id, e.org_id, e.data_subject_id, e.key_label, e.outcome, e.request_ref, \
             e.actor_sm_memb_id, e.event_datetime_epoch, e.row_hash, e.legal_hold_id, w.n + 1 \
             FROM walk w JOIN {k}.data_subject_erasure_events e ON e.prev_row_hash = w.row_hash \
             WHERE w.n < $2::bigint) \
             SELECT erasure_event_id::text, org_id::text, data_subject_id::text, key_label, outcome, request_ref, \
             actor_sm_memb_id::text, event_datetime_epoch, row_hash::text, legal_hold_id::text FROM walk ORDER BY n"
        );
        let mut prev = GENESIS;
        let mut walked_id: Option<String> = None;
        let mut count: u64 = 0;
        // The unique key on prev_row_hash keeps the walk linear; a cycle needs a hash collision,
        // but the walk stops after the number of chained events anyway.
        while count <= chained {
            let page = chained
                .saturating_add(1)
                .saturating_sub(count)
                .min(CHAIN_PAGE);
            let rows = client
                .query(
                    &sql,
                    &[&hex(&prev), &i64::try_from(page).unwrap_or(i64::MAX)],
                )
                .map_err(dbe)?;
            let fetched = u64::try_from(rows.len()).unwrap_or(u64::MAX);
            for r in rows {
                let id = text(&r, 0)?;
                let (org_id, subject, key_label) =
                    (opt_text(&r, 1)?, text(&r, 2)?, opt_text(&r, 3)?);
                let (outcome, request_ref, actor) = (text(&r, 4)?, text(&r, 5)?, text(&r, 6)?);
                let legal_hold_id = opt_text(&r, 9)?;
                let epoch = u64::try_from(col::<i64>(&r, 7)?)
                    .map_err(|_| tampered(format!("erasure event {id} was altered")))?;
                let computed = ErasureEvent {
                    erasure_event_id: &id,
                    org_id: org_id.as_deref(),
                    data_subject_id: &subject,
                    key_label: key_label.as_deref(),
                    legal_hold_id: legal_hold_id.as_deref(),
                    outcome: &outcome,
                    request_ref: &request_ref,
                    actor: &actor,
                    event_datetime_epoch: epoch,
                }
                .row_hash(&prev)
                .map_err(|_| tampered(format!("erasure event {id} was altered")))?;
                // An epoch in milliseconds was written before 0.2.0: its hash may match, so the
                // range is checked too.
                if epoch < pqc_agility_core::time::MIN_EPOCH_US
                    || opt_text(&r, 8)?.as_deref() != Some(hex(&computed).as_str())
                {
                    return Err(tampered(chain_event_mismatch("erasure", &id, epoch)));
                }
                prev = computed;
                count = count.saturating_add(1);
                walk.at(count, &prev, Some(&id)).map_err(tampered)?;
                walked_id = Some(id);
                if let Some((n, hash)) = saved
                    && count == n
                    && prev != hash
                {
                    return Err(tampered(format!(
                        "the saved hash is not the hash of event {n} of the chain: events were removed or the chain was rebuilt"
                    )));
                }
            }
            if fetched < page {
                break;
            }
        }
        let coverage = walk.finish(count).map_err(tampered)?;
        if prev != head {
            return Err(tampered(
                "the erasure event chain does not end at the recorded head".to_owned(),
            ));
        }
        if count != chained {
            return Err(tampered("erasure events outside the chain".to_owned()));
        }
        if let Some((n, _)) = saved
            && count < n
        {
            return Err(tampered(format!(
                "the chain has {count} event(s), fewer than the {n} saved: events were removed"
            )));
        }
        // Every hold record was placed, and every closed one released, through the library: each
        // has its erasure event, for the same tenant and data subject, and a closed one the
        // releasing actor and reference of its event (a record inserted, closed or changed directly
        // has none); and no open record has a release event (a released hold re-opened). The
        // reference is compared byte for byte: the column's collation ignores case and accents.
        let holds = client
            .query_one(
                &format!(
                    "SELECT (SELECT COUNT(*) FROM {k}.data_subject_legal_holds h WHERE NOT EXISTS \
                     (SELECT 1 FROM {k}.data_subject_erasure_events e WHERE e.outcome = 'hold_placed' \
                     AND e.legal_hold_id = h.legal_hold_id AND e.data_subject_id = h.data_subject_id AND e.org_id IS NOT DISTINCT FROM h.org_id)), \
                     (SELECT COUNT(*) FROM {k}.data_subject_legal_holds h WHERE h.released_datetime IS NOT NULL \
                     AND NOT EXISTS (SELECT 1 FROM {k}.data_subject_erasure_events e \
                     WHERE e.outcome = 'hold_released' AND e.legal_hold_id = h.legal_hold_id AND e.data_subject_id = h.data_subject_id AND e.org_id IS NOT DISTINCT FROM h.org_id \
                     AND e.actor_sm_memb_id = h.released_by_sm_memb_id AND e.request_ref COLLATE \"C\" = h.release_ref COLLATE \"C\")), \
                     (SELECT COUNT(*) FROM {k}.data_subject_legal_holds h WHERE h.released_datetime IS NULL \
                     AND EXISTS (SELECT 1 FROM {k}.data_subject_erasure_events e \
                     WHERE e.outcome = 'hold_released' AND e.legal_hold_id = h.legal_hold_id))"
                ),
                &[],
            )
            .map_err(dbe)?;
        let (unplaced, unreleased, reopened) = (
            col::<i64>(&holds, 0)?,
            col::<i64>(&holds, 1)?,
            col::<i64>(&holds, 2)?,
        );
        if unplaced > 0 {
            return Err(tampered(format!(
                "{unplaced} legal hold record(s) without a hold_placed event"
            )));
        }
        if unreleased > 0 {
            return Err(tampered(format!(
                "{unreleased} closed legal hold record(s) without a matching hold_released event (same releasing actor and reference)"
            )));
        }
        if reopened > 0 {
            return Err(tampered(format!(
                "{reopened} open legal hold record(s) with a hold_released event: a released hold was re-opened"
            )));
        }
        // The head names the last event as well as its hash; both must be the walk's.
        if last_id != walked_id {
            return Err(tampered(
                "the erasure chain head names another last event than the chain".to_owned(),
            ));
        }
        client.commit().map_err(dbe)?;
        Ok(EventChainReport {
            events: count,
            unchained_before_upgrade: unchained,
            last_row_hash: hex(&head),
            last_erasure_event_id: walked_id,
            checkpoints: coverage,
        })
    }
}

/// The position a saved report names: its event count and last hash (32 zero bytes for none).
fn saved_position(
    previous: Option<&EventChainReport>,
) -> ProvisioningResult<Option<(u64, [u8; 32])>> {
    let Some(p) = previous else {
        return Ok(None);
    };
    let hash =
        unhex32(&p.last_row_hash).map_err(|_| ProvisioningError::Invalid("last_row_hash"))?;
    if (p.events == 0) != (hash == GENESIS) {
        return Err(ProvisioningError::Invalid("last_row_hash"));
    }
    Ok(Some((p.events, hash)))
}

/// Moves the erasure counter read by the engines' key change check (one statement of the
/// transaction that deletes subject keys), creating its row at the first deletion with the
/// identifier bound at `id_param`; `condition` is empty or a `WHERE` clause.
fn erasure_counter(k: &str, id_param: &str, condition: &str) -> String {
    format!(
        "{} {condition} {}",
        crate::erasure_counter_insert(k, id_param),
        crate::ERASURE_COUNTER_CONFLICT
    )
}
