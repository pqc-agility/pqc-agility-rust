//! Retention-aware erasure service (`IErasureService`, Blueprint Section 9.8) for MySQL.
//!
//! Runs under the erasure operator credential (`pqca_erasure_operator`). The application supplies
//! retention constraints with a basis reference; the library interprets no regulation. Each
//! operation is one transaction across `security_subject_keys` and `security_keys` and appends to
//! `data_subject_erasure_events`:
//!
//! * a request is recorded at once; every key label in scope whose constraints have passed (and
//!   that has no legal hold) is erased: the wrapped subject key is deleted and a tombstone written;
//!   the remaining labels are deferred and the request records when to look again;
//! * [`MySqlErasureService::process_due`] (a scheduled job) completes deferred requests when due;
//! * a tombstone keeps the surrogate identifier and blocks new subject keys until reinstated;
//! * [`MySqlErasureService::replay_erasure_events`] re-applies executed erasures and legal holds
//!   after a restore.
//!
//! The application clears the subject's blind indexes in its own stores and erases its own
//! mapping data (e.g., email to identifier).

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use mysql::prelude::Queryable;
use mysql::{Transaction, TxOpts};
use pqc_agility_core::audit::{ErasureEvent, GENESIS};
use pqc_agility_core::chain::ProviderChain;
use pqc_agility_core::checkpoint::{
    AuditCheckpoint, CheckpointHead, CheckpointSigner, CheckpointWalk, TrustedKeys,
    sign_checkpoint_for,
};
use pqc_agility_core::engine::StoreError;
use pqc_agility_core::erasure::{
    ERASURE_CHAIN, UNKNOWN_SUBJECT, check_optional_label, check_ref, check_replay_since,
    check_subject, deferral_outcome, replay_reference, retention_rule_columns,
};
use pqc_agility_core::ids::is_canonical_uuid;
use pqc_agility_core::provisioning::{hex, unhex32};
use pqc_agility_core::retention::{
    LabelDecision, RetentionConstraint, RetentionRule, TimeZone, check_not_after_clock_today,
    decide, is_date,
};
use pqc_agility_core::time::chain_event_mismatch;

use crate::provisioning::{ActorContext, ProvisioningError, ProvisioningResult};

// The result types are shared with the other store adapters.
use crate::{ident, time};

/// Events read per query while verifying the erasure event chain.
const CHAIN_PAGE: u64 = 500;
pub use pqc_agility_core::erasure::{
    Deferral, ErasedLabel, ErasureDecision, EventChainReport, HoldRelease, LegalHold, ReplayReport,
};

fn dbe(e: mysql::Error) -> ProvisioningError {
    ProvisioningError::Store(crate::db(e))
}

/// The erasure service.
pub struct MySqlErasureService {
    pool: crate::MySqlPool,
    k: String,
    s: String,
    chain: Arc<ProviderChain>,
    time_zone: Option<TimeZone>,
    allow_simulated_dates: bool,
}

impl std::fmt::Debug for MySqlErasureService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MySqlErasureService")
    }
}

type ConstraintRow = (
    Option<String>,
    String,
    Option<String>,
    Option<String>,
    Option<u32>,
    Option<String>,
);

fn check_actor(actor: &ActorContext) -> ProvisioningResult<()> {
    actor
        .check()
        .map_err(|_| ProvisioningError::Invalid("actor_id or correlation_id"))
}

impl MySqlErasureService {
    /// Uses `pool` (erasure operator credential); schemas are normally `security_keys` and
    /// `security_subject_keys`.
    pub fn new(
        pool: crate::MySqlPool,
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
        let mut conn = self.pool.get_conn().map_err(dbe)?;
        let (insert, refresh) = crate::inventory_sql(&self.k);
        Ok(crate::write_inventory(&mut conn, (&insert, &refresh), ctx)?)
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

    fn uuid(&self) -> ProvisioningResult<String> {
        self.chain
            .new_uuid_v7(time::now().uuid_ms())
            .ok_or(ProvisioningError::Store(StoreError::unavailable("random")))
    }

    /// Starts a transaction, after making sure the erasure event chain head exists. The first
    /// use creates the row, with an identifier the library generates, in a statement of its own:
    /// inside the transaction, the locking read of a missing row would take a gap lock, and two
    /// first writers would then deadlock on their inserts.
    fn begin<'c>(&self, conn: &'c mut crate::PooledConn) -> ProvisioningResult<Transaction<'c>> {
        let exists: Option<u8> = conn
            .exec_first(
                format!(
                    "SELECT 1 FROM {}.data_subject_erasure_chain_head WHERE chain_name = ?",
                    self.k
                ),
                (ERASURE_CHAIN,),
            )
            .map_err(dbe)?;
        if exists.is_none() {
            // A concurrent first writer may insert it too: the unique name keeps one row, and
            // the second insert fails as a duplicate, which means the row is there. (No
            // ON DUPLICATE KEY UPDATE: MariaDB would require UPDATE on every inserted column,
            // and the erasure operator may update only the columns the library changes.) The
            // row records where the chain begins: the events written before it (no hashes) are
            // counted, with the newest one's time, and verification requires both to stay.
            let created = conn.exec_drop(
                format!(
                    "INSERT INTO {k}.data_subject_erasure_chain_head (data_subject_erasure_chain_head_id, chain_name, \
                     last_erasure_event_id, last_row_hash, updated_datetime, unchained_event_count, unchained_until_datetime_epoch) \
                     SELECT ?, ?, NULL, ?, UTC_TIMESTAMP(6), COUNT(*), COALESCE(MAX(event_datetime_epoch), 0) \
                     FROM {k}.data_subject_erasure_events WHERE row_hash IS NULL",
                    k = self.k
                ),
                (self.uuid()?, ERASURE_CHAIN, hex(&GENESIS)),
            );
            match created {
                Ok(()) => {}
                Err(e) if crate::is_duplicate(&e) => {}
                Err(e) => return Err(dbe(e)),
            }
        }
        conn.start_transaction(TxOpts::default()).map_err(dbe)
    }

    /// Locks the erasure event chain head and returns its last hash. A transaction that writes
    /// an event and also moves the erasure counter takes this lock first, so two such
    /// transactions always lock in the same order. The transaction comes from [`Self::begin`],
    /// which creates the head at first use.
    fn lock_chain(&self, tx: &mut Transaction<'_>) -> ProvisioningResult<[u8; 32]> {
        let head: Option<String> = tx
            .exec_first(
                format!(
                    "SELECT last_row_hash FROM {}.data_subject_erasure_chain_head WHERE chain_name = ? FOR UPDATE",
                    self.k
                ),
                (ERASURE_CHAIN,),
            )
            .map_err(dbe)?;
        unhex32(&head.ok_or(ProvisioningError::NotFound(
            "data_subject_erasure_chain_head",
        ))?)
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
        let clock = time::now();
        let id = self.uuid()?;
        let reference: String = request_ref.chars().take(200).collect();
        let row_hash = hex(&ErasureEvent {
            erasure_event_id: &id,
            org_id,
            data_subject_id,
            key_label,
            legal_hold_id,
            outcome,
            request_ref: &reference,
            actor: &actor.actor_id,
            event_datetime_epoch: clock.epoch_us(),
        }
        .row_hash(&prev)
        .map_err(|_| ProvisioningError::Invalid("erasure event field"))?);
        let params: Vec<mysql::Value> = vec![
            id.as_str().into(),
            org_id.into(),
            data_subject_id.into(),
            key_label.into(),
            outcome.into(),
            reference.into(),
            actor.actor_id.as_str().into(),
            clock.datetime().into(),
            clock.epoch_us_i64().into(),
            hex(&prev).into(),
            row_hash.as_str().into(),
            legal_hold_id.into(),
        ];
        tx.exec_drop(
            format!(
                "INSERT INTO {}.data_subject_erasure_events (erasure_event_id, org_id, data_subject_id, key_label, outcome, \
                 request_ref, actor_sm_memb_id, event_datetime, event_datetime_epoch, prev_row_hash, row_hash, \
                 legal_hold_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                self.k
            ),
            params,
        )
        .map_err(dbe)?;
        tx.exec_drop(
            format!(
                "UPDATE {}.data_subject_erasure_chain_head SET last_erasure_event_id = ?, last_row_hash = ?, \
                 updated_datetime = ? WHERE chain_name = ?",
                self.k
            ),
            (&id, &row_hash, clock.datetime(), ERASURE_CHAIN),
        )
        .map_err(dbe)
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
        let k = &self.k;
        let mut conn = self.pool.get_conn().map_err(dbe)?;
        let mut tx = self.begin(&mut conn)?;
        // The chain head first, as every transaction that writes an erasure event (lock_chain).
        self.lock_chain(&mut tx)?;
        let clock = time::now();
        let (now, epoch) = (clock.datetime(), clock.epoch_us_i64());
        let existing: Option<String> = tx
            .exec_first(
                format!(
                    "SELECT retention_id FROM {k}.data_subject_retention WHERE org_id <=> ? AND data_subject_id = ? \
                     AND key_label <=> ? AND basis_ref = ? FOR UPDATE"
                ),
                (org_id, data_subject_id, key_label, basis_ref),
            )
            .map_err(dbe)?;
        let id = match existing {
            Some(id) => {
                let params: Vec<mysql::Value> = vec![
                    until.into(),
                    trigger.into(),
                    days.into(),
                    now.as_str().into(),
                    epoch.into(),
                    actor.actor_id.as_str().into(),
                    id.as_str().into(),
                ];
                tx.exec_drop(
                    format!(
                        "UPDATE {k}.data_subject_retention SET retain_until = ?, trigger_name = ?, retain_days_after_trigger = ?, \
                         trigger_occurred_on = NULL, status = 'active', record_version = record_version + 1, last_updated_datetime = ?, \
                         last_updated_datetime_epoch = ?, last_updated_by_sm_memb_id = ? WHERE retention_id = ?"
                    ),
                    params,
                )
                .map_err(dbe)?;
                id
            }
            None => {
                let id = self.uuid()?;
                let params: Vec<mysql::Value> = vec![
                    id.as_str().into(),
                    org_id.into(),
                    data_subject_id.into(),
                    key_label.into(),
                    basis_ref.into(),
                    until.into(),
                    trigger.into(),
                    days.into(),
                    now.as_str().into(),
                    epoch.into(),
                    actor.actor_id.as_str().into(),
                ];
                tx.exec_drop(
                    format!(
                        "INSERT INTO {k}.data_subject_retention (retention_id, org_id, data_subject_id, key_label, basis_ref, retain_until, \
                         trigger_name, retain_days_after_trigger, created_datetime, created_datetime_epoch, created_by_sm_memb_id) \
                         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
                    ),
                    params,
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
        let mut conn = self.pool.get_conn().map_err(dbe)?;
        let mut tx = self.begin(&mut conn)?;
        // The chain head first, as every transaction that writes an erasure event (lock_chain).
        self.lock_chain(&mut tx)?;
        let clock = time::now();
        tx.exec_drop(
            format!(
                "UPDATE {}.data_subject_retention SET trigger_occurred_on = ?, record_version = record_version + 1, \
                 last_updated_datetime = ?, last_updated_datetime_epoch = ?, last_updated_by_sm_memb_id = ? \
                 WHERE org_id <=> ? AND data_subject_id = ? AND trigger_name = ? AND status = 'active' AND trigger_occurred_on IS NULL",
                self.k
            ),
            (occurred_on, clock.datetime(), clock.epoch_us_i64(), &actor.actor_id, org_id, data_subject_id, trigger_name),
        )
        .map_err(dbe)?;
        let n = tx.affected_rows();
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
        let mut conn = self.pool.get_conn().map_err(dbe)?;
        let mut tx = self.begin(&mut conn)?;
        // The chain head first, as every transaction that writes an erasure event (lock_chain).
        self.lock_chain(&mut tx)?;
        let clock = time::now();
        tx.exec_drop(
            format!(
                "UPDATE {}.data_subject_retention SET status = 'released', record_version = record_version + 1, \
                 last_updated_datetime = ?, last_updated_datetime_epoch = ?, last_updated_by_sm_memb_id = ? \
                 WHERE org_id <=> ? AND data_subject_id = ? AND key_label <=> ? AND basis_ref = ? AND status = 'active'",
                self.k
            ),
            (clock.datetime(), clock.epoch_us_i64(), &actor.actor_id, org_id, data_subject_id, key_label, basis_ref),
        )
        .map_err(dbe)?;
        let n = tx.affected_rows();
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
        let mut conn = self.pool.get_conn().map_err(dbe)?;
        let mut tx = self.begin(&mut conn)?;
        // The chain head before the subject keys (see lock_chain).
        self.lock_chain(&mut tx)?;
        self.record_unrecorded_hold(&mut tx, org_id, data_subject_id, actor)?;
        let clock = time::now();
        let epoch = clock.epoch_us_i64();
        tx.exec_drop(
            format!(
                "INSERT INTO {}.data_subject_legal_holds (legal_hold_id, org_id, data_subject_id, hold_reason, \
                 placed_datetime, placed_datetime_epoch, placed_by_sm_memb_id) VALUES (?, ?, ?, ?, ?, ?, ?)",
                self.k
            ),
            (
                &id,
                org_id,
                data_subject_id,
                reason,
                clock.datetime(),
                epoch,
                &actor.actor_id,
            ),
        )
        .map_err(dbe)?;
        tx.exec_drop(
            format!(
                "UPDATE {}.data_subject_keys SET legal_hold = 1, legal_hold_reason = ?, \
                 last_updated_datetime = ?, last_updated_datetime_epoch = ?, last_updated_by_sm_memb_id = ? \
                 WHERE org_id <=> ? AND data_subject_id = ?",
                self.s
            ),
            (
                reason,
                clock.datetime(),
                epoch,
                &actor.actor_id,
                org_id,
                data_subject_id,
            ),
        )
        .map_err(dbe)?;
        // Every matched row changes (the update time), so this is the number of keys.
        let keys = tx.affected_rows();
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
        let (k, s) = (&self.k, &self.s);
        let open: Option<u8> = tx
            .exec_first(
                format!(
                    "SELECT 1 FROM {k}.data_subject_legal_holds WHERE org_id <=> ? AND data_subject_id = ? \
                     AND released_datetime IS NULL LIMIT 1"
                ),
                (org_id, data_subject_id),
            )
            .map_err(dbe)?;
        if open.is_some() {
            return Ok(());
        }
        // Reason, placed time (text), placed epoch, placed by.
        type Held = (String, Option<String>, Option<i64>, Option<String>);
        let held: Option<Held> = tx
            .exec_first(
                format!(
                    "SELECT LEFT(legal_hold_reason, 200), CAST(COALESCE(last_updated_datetime, created_datetime) AS CHAR(26)), \
                     COALESCE(last_updated_datetime_epoch, created_datetime_epoch), \
                     COALESCE(last_updated_by_sm_memb_id, created_by_sm_memb_id) FROM {s}.data_subject_keys \
                     WHERE org_id <=> ? AND data_subject_id = ? AND legal_hold \
                     ORDER BY COALESCE(last_updated_datetime_epoch, created_datetime_epoch) DESC LIMIT 1"
                ),
                (org_id, data_subject_id),
            )
            .map_err(dbe)?;
        let Some((reason, at, epoch, by)) = held else {
            return Ok(());
        };
        let id = self.uuid()?;
        tx.exec_drop(
            format!(
                "INSERT INTO {k}.data_subject_legal_holds (legal_hold_id, org_id, data_subject_id, hold_reason, \
                 placed_datetime, placed_datetime_epoch, placed_by_sm_memb_id) VALUES (?, ?, ?, ?, ?, ?, ?)"
            ),
            (&id, org_id, data_subject_id, &reason, at, epoch, by),
        )
        .map_err(dbe)?;
        self.event_with_hold(
            tx,
            org_id,
            data_subject_id,
            None,
            Some(&id),
            "hold_placed",
            &reason,
            actor,
        )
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
        let mut conn = self.pool.get_conn().map_err(dbe)?;
        let mut tx = self.begin(&mut conn)?;
        // The chain head before the subject keys (see lock_chain).
        self.lock_chain(&mut tx)?;
        let clock = time::now();
        let epoch = clock.epoch_us_i64();
        let release_ref = Self::reference(actor, "legal hold released");
        let closed: Vec<String> = tx
            .exec(
                format!(
                    "SELECT legal_hold_id FROM {}.data_subject_legal_holds WHERE org_id <=> ? \
                     AND data_subject_id = ? AND released_datetime IS NULL AND (? IS NULL OR legal_hold_id = ?) \
                     ORDER BY legal_hold_id FOR UPDATE",
                    self.k
                ),
                (org_id, data_subject_id, legal_hold_id, legal_hold_id),
            )
            .map_err(dbe)?;
        if legal_hold_id.is_some() && closed.is_empty() {
            return Err(ProvisioningError::NotFound("open legal hold"));
        }
        for id in &closed {
            tx.exec_drop(
                format!(
                    "UPDATE {}.data_subject_legal_holds SET released_datetime = ?, released_datetime_epoch = ?, \
                     released_by_sm_memb_id = ?, release_ref = ? WHERE legal_hold_id = ?",
                    self.k
                ),
                (clock.datetime(), epoch, &actor.actor_id, release_ref, id),
            )
            .map_err(dbe)?;
        }
        // The latest hold still open, if any, keeps the keys held.
        let open: Option<String> = tx
            .exec_first(
                format!(
                    "SELECT hold_reason FROM {}.data_subject_legal_holds WHERE org_id <=> ? \
                     AND data_subject_id = ? AND released_datetime IS NULL ORDER BY placed_datetime_epoch DESC, legal_hold_id DESC LIMIT 1",
                    self.k
                ),
                (org_id, data_subject_id),
            )
            .map_err(dbe)?;
        tx.exec_drop(
            format!(
                "UPDATE {}.data_subject_keys SET legal_hold = ?, legal_hold_reason = ?, \
                 last_updated_datetime = ?, last_updated_datetime_epoch = ?, last_updated_by_sm_memb_id = ? \
                 WHERE org_id <=> ? AND data_subject_id = ? AND legal_hold = 1",
                self.s
            ),
            (
                open.is_some(),
                &open,
                clock.datetime(),
                epoch,
                &actor.actor_id,
                org_id,
                data_subject_id,
            ),
        )
        .map_err(dbe)?;
        let keys_released = if open.is_some() {
            0
        } else {
            tx.affected_rows()
        };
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
        let mut conn = self.pool.get_conn().map_err(dbe)?;
        let mut tx = self.begin(&mut conn)?;
        // The chain head before the request and the subject keys (see lock_chain).
        self.lock_chain(&mut tx)?;
        // The same request again (same subject, scope and reference): the existing request is
        // returned, and processed again while it is pending, instead of a second one. A completed
        // one counts only while the subject has no keys in scope: after a reinstatement and new
        // keys, the same reference is a new request.
        let existing: Option<(String, String)> = tx
            .exec_first(
                format!(
                    "SELECT r.request_id, r.status FROM {k}.data_subject_erasure_requests r \
                     WHERE r.org_id <=> ? AND r.data_subject_id = ? AND r.key_label <=> ? AND r.request_ref = ? \
                     AND (r.status = 'pending' OR (r.status = 'completed' AND NOT EXISTS (SELECT 1 FROM {s}.data_subject_keys dk \
                     WHERE dk.org_id <=> ? AND dk.data_subject_id = ? AND (? IS NULL OR dk.key_label = ?)))) \
                     ORDER BY r.created_datetime_epoch DESC LIMIT 1 FOR UPDATE",
                    k = self.k,
                    s = self.s
                ),
                (org_id, data_subject_id, key_label, request_ref, org_id, data_subject_id, key_label, key_label),
            )
            .map_err(dbe)?;
        if let Some((request_id, status)) = existing {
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
        let clock = time::now();
        let params: Vec<mysql::Value> = vec![
            id.as_str().into(),
            org_id.into(),
            data_subject_id.into(),
            key_label.into(),
            request_ref.into(),
            clock.datetime().into(),
            clock.epoch_us_i64().into(),
            actor.actor_id.as_str().into(),
        ];
        tx.exec_drop(
            format!(
                "INSERT INTO {}.data_subject_erasure_requests (request_id, org_id, data_subject_id, key_label, request_ref, \
                 created_datetime, created_datetime_epoch, created_by_sm_memb_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                self.k
            ),
            params,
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
        let mut conn = self.pool.get_conn().map_err(dbe)?;
        let due: Vec<String> = conn
            .exec(
                format!(
                    "SELECT request_id FROM {}.data_subject_erasure_requests WHERE status = 'pending' \
                     AND (next_due_date IS NULL OR next_due_date <= ?) ORDER BY request_id LIMIT ?",
                    self.k
                ),
                (today, limit),
            )
            .map_err(dbe)?;
        let mut erased: Vec<ErasedLabel> = Vec::new();
        for request_id in due {
            let mut tx = self.begin(&mut conn)?;
            // The chain head before the erasure counter (see lock_chain).
            self.lock_chain(&mut tx)?;
            // Lock the request; a concurrent run may have completed or cancelled it.
            let row: Option<(Option<String>, String, Option<String>, String)> = tx
                .exec_first(
                    format!(
                        "SELECT org_id, data_subject_id, key_label, request_ref FROM {}.data_subject_erasure_requests \
                         WHERE request_id = ? AND status = 'pending' FOR UPDATE",
                        self.k
                    ),
                    (&request_id,),
                )
                .map_err(dbe)?;
            let Some((org, subject, label, request_ref)) = row else {
                tx.rollback().map_err(dbe)?;
                continue;
            };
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
            .exec(
                format!(
                    "SELECT key_label, legal_hold FROM {s}.data_subject_keys WHERE org_id <=> ? AND data_subject_id = ? \
                     AND (? IS NULL OR key_label = ?) ORDER BY key_label FOR UPDATE"
                ),
                (org_id, data_subject_id, scope, scope),
            )
            .map_err(dbe)?;
        // An open hold record holds every label of the subject, including keys created after
        // the hold and flags cleared by other means.
        let held_by_record: Option<u8> = tx
            .exec_first(
                format!(
                    "SELECT 1 FROM {k}.data_subject_legal_holds WHERE org_id <=> ? AND data_subject_id = ? \
                     AND released_datetime IS NULL LIMIT 1"
                ),
                (org_id, data_subject_id),
            )
            .map_err(dbe)?;
        // A label named in the request is erased (tombstoned) even if it holds no key yet.
        if let Some(l) = scope
            && labels.is_empty()
        {
            labels.push((l.to_owned(), false));
        }
        if held_by_record.is_some() {
            for (_, held) in &mut labels {
                *held = true;
            }
        }
        // A request for every label of a subject the library knows nothing about (no keys, no
        // tombstones): nothing to erase, so the request is closed as cancelled and reported as
        // not completed, rather than as an erasure that happened.
        if scope.is_none() && labels.is_empty() {
            let known: Option<u8> = tx
                .exec_first(
                    format!(
                        "SELECT 1 FROM {k}.data_subject_tombstones WHERE org_id <=> ? AND data_subject_id = ? LIMIT 1"
                    ),
                    (org_id, data_subject_id),
                )
                .map_err(dbe)?;
            if known.is_none() {
                let clock = time::now();
                tx.exec_drop(
                    format!(
                        "UPDATE {k}.data_subject_erasure_requests SET status = 'cancelled', record_version = record_version + 1, \
                         last_updated_datetime = ?, last_updated_datetime_epoch = ?, last_updated_by_sm_memb_id = ? \
                         WHERE request_id = ?"
                    ),
                    (clock.datetime(), clock.epoch_us_i64(), &actor.actor_id, request_id),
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
        let rows: Vec<ConstraintRow> = tx
            .exec(
                format!(
                    "SELECT key_label, basis_ref, CAST(retain_until AS CHAR), trigger_name, retain_days_after_trigger, \
                     CAST(trigger_occurred_on AS CHAR) FROM {k}.data_subject_retention \
                     WHERE org_id <=> ? AND data_subject_id = ? AND status = 'active'"
                ),
                (org_id, data_subject_id),
            )
            .map_err(dbe)?;
        let constraints: Vec<RetentionConstraint> = rows
            .into_iter()
            .filter_map(|(key_label, basis_ref, until, trigger, days, occurred)| {
                let rule = match (until, trigger, days) {
                    (Some(d), _, _) => RetentionRule::Until(d),
                    (None, Some(trigger), Some(days)) => {
                        RetentionRule::AfterTrigger { trigger, days }
                    }
                    _ => return None,
                };
                Some(RetentionConstraint {
                    key_label,
                    basis_ref,
                    rule,
                    trigger_occurred_on: occurred,
                })
            })
            .collect();

        let clock = time::now();
        let (now, epoch) = (clock.datetime(), clock.epoch_us_i64());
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
                    tx.exec_drop(
                        format!("DELETE FROM {s}.data_subject_keys WHERE org_id <=> ? AND data_subject_id = ? AND key_label = ?"),
                        (org_id, data_subject_id, &label),
                    )
                    .map_err(dbe)?;
                    // Engines drop their cached subject keys at their next operation.
                    tx.exec_drop(crate::erasure_counter_upsert(k), (self.uuid()?,))
                        .map_err(dbe)?;
                    let tombstoned: Option<u8> = tx
                        .exec_first(
                            format!(
                                "SELECT 1 FROM {k}.data_subject_tombstones WHERE org_id <=> ? AND data_subject_id = ? \
                                 AND key_label = ? AND reinstated_datetime IS NULL LIMIT 1"
                            ),
                            (org_id, data_subject_id, &label),
                        )
                        .map_err(dbe)?;
                    if tombstoned.is_none() {
                        let params: Vec<mysql::Value> = vec![
                            self.uuid()?.into(),
                            org_id.into(),
                            data_subject_id.into(),
                            label.as_str().into(),
                            request_id.into(),
                            now.as_str().into(),
                            actor.actor_id.as_str().into(),
                        ];
                        tx.exec_drop(
                            format!(
                                "INSERT INTO {k}.data_subject_tombstones (tombstone_id, org_id, data_subject_id, key_label, request_id, \
                                 erased_datetime, created_by_sm_memb_id) VALUES (?, ?, ?, ?, ?, ?, ?)"
                            ),
                            params,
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
                        tx.exec_drop(
                            format!(
                                "UPDATE {s}.data_subject_keys SET status = 'erasure_deferred' WHERE org_id <=> ? AND data_subject_id = ? AND key_label = ?"
                            ),
                            (org_id, data_subject_id, &label),
                        )
                        .map_err(dbe)?;
                    }
                    if initial {
                        let outcome = deferral_outcome(legal_hold);
                        self.event(
                            tx,
                            org_id,
                            data_subject_id,
                            Some(&label),
                            outcome,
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
        tx.exec_drop(
            format!(
                "UPDATE {k}.data_subject_erasure_requests SET status = ?, next_due_date = ?, completed_datetime = ?, \
                 record_version = record_version + 1, last_updated_datetime = ?, last_updated_datetime_epoch = ?, \
                 last_updated_by_sm_memb_id = ? WHERE request_id = ?"
            ),
            (status, next_due, decision.completed.then(|| now.clone()), &now, epoch, &actor.actor_id, request_id),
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
        let k = &self.k;
        let mut conn = self.pool.get_conn().map_err(dbe)?;
        let mut tx = self.begin(&mut conn)?;
        // The chain head before the request (see lock_chain), as process_due does.
        self.lock_chain(&mut tx)?;
        let row: Option<(Option<String>, String, Option<String>, String)> = tx
            .exec_first(
                format!(
                    "SELECT org_id, data_subject_id, key_label, status FROM {k}.data_subject_erasure_requests WHERE request_id = ? FOR UPDATE"
                ),
                (request_id,),
            )
            .map_err(dbe)?;
        let (org, subject, label, status) =
            row.ok_or(ProvisioningError::NotFound("erasure request"))?;
        if status != "pending" {
            return Err(ProvisioningError::Transition(
                "only a pending request can be cancelled",
            ));
        }
        let clock = time::now();
        tx.exec_drop(
            format!(
                "UPDATE {k}.data_subject_erasure_requests SET status = 'cancelled', record_version = record_version + 1, \
                 last_updated_datetime = ?, last_updated_datetime_epoch = ?, last_updated_by_sm_memb_id = ? WHERE request_id = ?"
            ),
            (clock.datetime(), clock.epoch_us_i64(), &actor.actor_id, request_id),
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
        let mut conn = self.pool.get_conn().map_err(dbe)?;
        let mut tx = self.begin(&mut conn)?;
        // The chain head before the tombstones (see lock_chain), as process() does.
        self.lock_chain(&mut tx)?;
        tx.exec_drop(
            format!(
                "UPDATE {}.data_subject_tombstones SET reinstated_datetime = ?, reinstated_by_sm_memb_id = ? \
                 WHERE org_id <=> ? AND data_subject_id = ? AND key_label = ? AND reinstated_datetime IS NULL",
                self.k
            ),
            (time::now().datetime(), &actor.actor_id, org_id, data_subject_id, key_label),
        )
        .map_err(dbe)?;
        let n = tx.affected_rows();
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
        check_replay_since(since_datetime_epoch, time::now().epoch_us())?;
        let since = i64::try_from(since_datetime_epoch)
            .map_err(|_| ProvisioningError::Invalid("since_datetime_epoch"))?;
        let (k, s) = (&self.k, &self.s);
        let mut conn = self.pool.get_conn().map_err(dbe)?;
        // One transaction that locks the chain head first, as every erasure transaction does:
        // the deletions, the holds and the `replayed` events commit together, so a failure
        // leaves nothing half done and a repeat finds the same work.
        let mut tx = self.begin(&mut conn)?;
        self.lock_chain(&mut tx)?;
        let events: Vec<(Option<String>, String, Option<String>, i64)> = tx
            .exec(
                format!(
                    "SELECT org_id, data_subject_id, key_label, event_datetime_epoch FROM {k}.data_subject_erasure_events \
                     WHERE outcome = 'executed' AND event_datetime_epoch >= ? \
                     ORDER BY event_datetime_epoch, erasure_event_id"
                ),
                (since,),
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
        for (org, subject, label, at) in events {
            tx.exec_drop(
                format!(
                    "DELETE FROM {s}.data_subject_keys WHERE org_id <=> ? AND data_subject_id = ? \
                     AND (? IS NULL OR key_label = ?) AND created_datetime_epoch <= ?"
                ),
                (
                    org.as_deref(),
                    &subject,
                    label.as_deref(),
                    label.as_deref(),
                    at,
                ),
            )
            .map_err(dbe)?;
            let n = tx.affected_rows();
            if n > 0 {
                tx.exec_drop(crate::erasure_counter_upsert(k), (self.uuid()?,))
                    .map_err(dbe)?;
                note(org, subject);
            }
            deleted = deleted.saturating_add(n);
        }
        // Keys erased without an event (Engine::erase_data_subject before 0.1.0-beta.14 wrote
        // only a tombstone): every key that still has a tombstone not reinstated is deleted again.
        let tombstoned = format!(
            "EXISTS (SELECT 1 FROM {k}.data_subject_tombstones t \
             WHERE t.reinstated_datetime IS NULL AND t.org_id <=> {s}.data_subject_keys.org_id \
             AND t.data_subject_id = {s}.data_subject_keys.data_subject_id \
             AND t.key_label = {s}.data_subject_keys.key_label)"
        );
        let swept: Vec<(Option<String>, String)> = tx
            .exec(
                format!(
                    "SELECT org_id, data_subject_id FROM {s}.data_subject_keys WHERE {tombstoned} \
                     ORDER BY org_id, data_subject_id FOR UPDATE"
                ),
                (),
            )
            .map_err(dbe)?;
        tx.exec_drop(
            format!("DELETE FROM {s}.data_subject_keys WHERE {tombstoned}"),
            (),
        )
        .map_err(dbe)?;
        let n = tx.affected_rows();
        if n > 0 {
            tx.exec_drop(crate::erasure_counter_upsert(k), (self.uuid()?,))
                .map_err(dbe)?;
        }
        for (org, subject) in swept {
            note(org, subject);
        }
        let deleted = deleted.saturating_add(n);
        // The legal holds: a hold placed or released meanwhile waits for the chain lock, so the
        // flags match the records.
        let place_from = format!(
            "{s}.data_subject_keys dk JOIN (SELECT org_id, data_subject_id, hold_reason, placed_datetime, \
             placed_datetime_epoch, placed_by_sm_memb_id FROM (SELECT h.org_id, h.data_subject_id, h.hold_reason, \
             h.placed_datetime, h.placed_datetime_epoch, h.placed_by_sm_memb_id, ROW_NUMBER() OVER \
             (PARTITION BY h.org_id, h.data_subject_id ORDER BY h.placed_datetime_epoch DESC, h.legal_hold_id DESC) AS n \
             FROM {k}.data_subject_legal_holds h WHERE h.released_datetime IS NULL) x WHERE x.n = 1) o \
             ON dk.org_id <=> o.org_id AND dk.data_subject_id = o.data_subject_id"
        );
        let place_where = "NOT (dk.legal_hold = 1 AND dk.legal_hold_reason <=> o.hold_reason)";
        let release_from = format!(
            "{s}.data_subject_keys dk JOIN (SELECT org_id, data_subject_id, actor_sm_memb_id, event_datetime, \
             event_datetime_epoch FROM (SELECT e.org_id, e.data_subject_id, e.actor_sm_memb_id, e.event_datetime, \
             e.event_datetime_epoch, ROW_NUMBER() OVER (PARTITION BY e.org_id, e.data_subject_id \
             ORDER BY e.event_datetime_epoch DESC, e.erasure_event_id DESC) AS n FROM {k}.data_subject_erasure_events e \
             WHERE e.outcome = 'hold_released' AND e.event_datetime_epoch >= ?) x WHERE x.n = 1) r \
             ON dk.org_id <=> r.org_id AND dk.data_subject_id = r.data_subject_id"
        );
        let release_where = format!(
            "dk.legal_hold = 1 AND NOT EXISTS (SELECT 1 FROM {k}.data_subject_legal_holds h \
             WHERE h.released_datetime IS NULL AND h.org_id <=> dk.org_id AND h.data_subject_id = dk.data_subject_id)"
        );
        // The subjects first (an UPDATE returns no rows); the chain lock keeps them current.
        let to_place: Vec<(Option<String>, String)> = tx
            .exec(
                format!(
                    "SELECT dk.org_id, dk.data_subject_id FROM {place_from} WHERE {place_where}"
                ),
                (),
            )
            .map_err(dbe)?;
        tx.exec_drop(
            format!(
                "UPDATE {place_from} \
                 SET dk.legal_hold = 1, dk.legal_hold_reason = o.hold_reason, dk.last_updated_datetime = o.placed_datetime, \
                 dk.last_updated_datetime_epoch = o.placed_datetime_epoch, dk.last_updated_by_sm_memb_id = o.placed_by_sm_memb_id \
                 WHERE {place_where}"
            ),
            (),
        )
        .map_err(dbe)?;
        let placed = tx.affected_rows();
        let to_release: Vec<(Option<String>, String)> = tx
            .exec(
                format!(
                    "SELECT dk.org_id, dk.data_subject_id FROM {release_from} WHERE {release_where}"
                ),
                (since,),
            )
            .map_err(dbe)?;
        tx.exec_drop(
            format!(
                "UPDATE {release_from} \
                 SET dk.legal_hold = 0, dk.legal_hold_reason = NULL, dk.last_updated_datetime = r.event_datetime, \
                 dk.last_updated_datetime_epoch = r.event_datetime_epoch, dk.last_updated_by_sm_memb_id = r.actor_sm_memb_id \
                 WHERE {release_where}"
            ),
            (since,),
        )
        .map_err(dbe)?;
        let released = tx.affected_rows();
        for (org, subject) in to_place.into_iter().chain(to_release) {
            note(org, subject);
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
            hold_changes: placed.saturating_add(released),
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
        let mut conn = self.pool.get_conn().map_err(dbe)?;
        let mut tx = self.begin(&mut conn)?;
        let last_row_hash = self.lock_chain(&mut tx)?;
        let last: Option<Option<String>> = tx
            .exec_first(
                format!(
                    "SELECT last_erasure_event_id FROM {k}.data_subject_erasure_chain_head WHERE chain_name = ?"
                ),
                (ERASURE_CHAIN,),
            )
            .map_err(dbe)?;
        let count: Option<u64> = tx
            .exec_first(
                format!("SELECT COUNT(row_hash) FROM {k}.data_subject_erasure_events"),
                (),
            )
            .map_err(dbe)?;
        let clock = time::now();
        let cp = sign_checkpoint_for(
            ERASURE_CHAIN,
            signer,
            CheckpointHead {
                checkpoint_id,
                event_count: count
                    .ok_or(ProvisioningError::Store(StoreError::data("event count")))?,
                last_row_hash,
                last_event_id: last.flatten(),
                created_datetime_epoch: clock.epoch_us(),
            },
        )?;
        tx.exec_drop(
            format!(
                "INSERT INTO {k}.data_subject_erasure_checkpoints (checkpoint_id, chain_name, event_count, \
                 last_row_hash, last_event_id, created_datetime_epoch, signature_algorithm, signer_key_id, \
                 signature, created_datetime) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
            ),
            Vec::<mysql::Value>::from([
                cp.checkpoint_id.clone().into(),
                cp.chain_name.clone().into(),
                cp.event_count.into(),
                hex(&cp.last_row_hash).into(),
                cp.last_event_id.clone().into(),
                cp.created_datetime_epoch.into(),
                cp.signature_algorithm.clone().into(),
                cp.signer_key_id.clone().into(),
                STANDARD.encode(&cp.signature).into(),
                clock.datetime().into(),
            ]),
        )
        .map_err(dbe)?;
        tx.commit().map_err(dbe)?;
        Ok(cp)
    }

    /// The checkpoints stored in `data_subject_erasure_checkpoints`, oldest first. Verify
    /// against the external copies too: a row can be deleted by someone with database write
    /// access.
    pub fn checkpoints(&self) -> ProvisioningResult<Vec<AuditCheckpoint>> {
        type Row = (
            String,
            String,
            u64,
            String,
            Option<String>,
            u64,
            String,
            String,
            String,
        );
        let k = &self.k;
        let mut conn = self.pool.get_conn().map_err(dbe)?;
        let rows: Vec<Row> = conn
            .exec(
                format!(
                    "SELECT checkpoint_id, chain_name, event_count, last_row_hash, last_event_id, \
                     created_datetime_epoch, signature_algorithm, signer_key_id, signature \
                     FROM {k}.data_subject_erasure_checkpoints WHERE chain_name = ? \
                     ORDER BY event_count, created_datetime_epoch"
                ),
                (ERASURE_CHAIN,),
            )
            .map_err(dbe)?;
        rows.into_iter()
            .map(|r| {
                Ok(AuditCheckpoint {
                    checkpoint_id: r.0,
                    chain_name: r.1,
                    event_count: r.2,
                    last_row_hash: unhex32(&r.3)?,
                    last_event_id: r.4,
                    created_datetime_epoch: r.5,
                    signature_algorithm: r.6,
                    signer_key_id: r.7,
                    signature: STANDARD.decode(&r.8).map_err(|_| {
                        ProvisioningError::Store(StoreError::data("checkpoint signature"))
                    })?,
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
        type Row = (
            String,
            Option<String>,
            String,
            Option<String>,
            String,
            String,
            String,
            i64,
            Option<String>,
            Option<String>,
        );
        let k = &self.k;
        let mut pooled = self.pool.get_conn().map_err(dbe)?;
        // One snapshot for the head, the counts and the walk: an event appended meanwhile is
        // either wholly in it or wholly outside, so it cannot make a sound chain look broken.
        let mut conn = pooled
            .start_transaction(
                TxOpts::default()
                    .set_isolation_level(Some(mysql::IsolationLevel::RepeatableRead))
                    .set_with_consistent_snapshot(true)
                    .set_access_mode(Some(mysql::AccessMode::ReadOnly)),
            )
            .map_err(dbe)?;
        let head_row: Option<(String, Option<String>, i64, i64)> = conn
            .exec_first(
                format!(
                    "SELECT last_row_hash, last_erasure_event_id, unchained_event_count, unchained_until_datetime_epoch \
                     FROM {k}.data_subject_erasure_chain_head WHERE chain_name = ?"
                ),
                (ERASURE_CHAIN,),
            )
            .map_err(dbe)?;
        // No head row: no event written by this library version yet, so the chain ends at its
        // start; the head also records how many events had no hash when it was created.
        let (head, last_id, recorded) = match head_row {
            Some((hash, id, count, until)) => (unhex32(&hash)?, id, Some((count, until))),
            None => (GENESIS, None, None),
        };
        let counts: Option<(u64, u64)> = conn
            .exec_first(
                format!(
                    "SELECT COUNT(row_hash), COUNT(*) - COUNT(row_hash) FROM {k}.data_subject_erasure_events"
                ),
                (),
            )
            .map_err(dbe)?;
        let (chained, unchained) = counts.unwrap_or_default();
        // Each event has one successor: a repeated prev_row_hash (possible only if the UNIQUE
        // constraint was dropped) would multiply the walk's paths; refused before the walk.
        let branch: Option<u8> = conn
            .exec_first(
                format!(
                    "SELECT 1 FROM {k}.data_subject_erasure_events WHERE prev_row_hash IS NOT NULL \
                     GROUP BY prev_row_hash HAVING COUNT(*) > 1 LIMIT 1"
                ),
                (),
            )
            .map_err(dbe)?;
        if branch.is_some() {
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
                let after: Option<u64> = conn
                    .exec_first(
                        format!(
                            "SELECT COUNT(*) FROM {k}.data_subject_erasure_events \
                             WHERE row_hash IS NULL AND event_datetime_epoch > ?"
                        ),
                        (until,),
                    )
                    .map_err(dbe)?;
                let after = after.unwrap_or(0);
                if after > 0 {
                    return Err(tampered(format!(
                        "{after} erasure event(s) without a hash dated after the chain began"
                    )));
                }
            }
            None => {}
        }
        // A page of linked events per query, walked from the last hash checked: each event is
        // still checked on its own, in one round trip per page instead of one per event (a page
        // stays below MySQL's default recursion limit of 1000).
        let sql = format!(
            "WITH RECURSIVE walk AS ( \
             SELECT e.erasure_event_id, e.org_id, e.data_subject_id, e.key_label, e.outcome, e.request_ref, \
             e.actor_sm_memb_id, e.event_datetime_epoch, e.row_hash, e.legal_hold_id, CAST(1 AS UNSIGNED) AS n \
             FROM {k}.data_subject_erasure_events e WHERE e.prev_row_hash = ? \
             UNION ALL \
             SELECT e.erasure_event_id, e.org_id, e.data_subject_id, e.key_label, e.outcome, e.request_ref, \
             e.actor_sm_memb_id, e.event_datetime_epoch, e.row_hash, e.legal_hold_id, w.n + 1 \
             FROM walk w JOIN {k}.data_subject_erasure_events e ON e.prev_row_hash = w.row_hash \
             WHERE w.n < ?) \
             SELECT erasure_event_id, org_id, data_subject_id, key_label, outcome, request_ref, actor_sm_memb_id, \
             event_datetime_epoch, row_hash, legal_hold_id FROM walk ORDER BY n"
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
            let rows: Vec<Row> = conn.exec(&sql, (hex(&prev), page)).map_err(dbe)?;
            let fetched = u64::try_from(rows.len()).unwrap_or(u64::MAX);
            for r in rows {
                let (
                    id,
                    org_id,
                    subject,
                    key_label,
                    outcome,
                    request_ref,
                    actor,
                    epoch,
                    stored,
                    hold,
                ) = r;
                let epoch = u64::try_from(epoch)
                    .map_err(|_| tampered(format!("erasure event {id} was altered")))?;
                let computed = ErasureEvent {
                    erasure_event_id: &id,
                    org_id: org_id.as_deref(),
                    data_subject_id: &subject,
                    key_label: key_label.as_deref(),
                    legal_hold_id: hold.as_deref(),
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
                    || stored.as_deref() != Some(hex(&computed).as_str())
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
        let holds: Option<(i64, i64, i64)> = conn
            .exec_first(
                format!(
                    "SELECT (SELECT COUNT(*) FROM {k}.data_subject_legal_holds h WHERE NOT EXISTS \
                     (SELECT 1 FROM {k}.data_subject_erasure_events e WHERE e.outcome = 'hold_placed' \
                     AND e.legal_hold_id = h.legal_hold_id AND e.data_subject_id = h.data_subject_id AND e.org_id <=> h.org_id)), \
                     (SELECT COUNT(*) FROM {k}.data_subject_legal_holds h WHERE h.released_datetime IS NOT NULL \
                     AND NOT EXISTS (SELECT 1 FROM {k}.data_subject_erasure_events e \
                     WHERE e.outcome = 'hold_released' AND e.legal_hold_id = h.legal_hold_id AND e.data_subject_id = h.data_subject_id AND e.org_id <=> h.org_id \
                     AND e.actor_sm_memb_id = h.released_by_sm_memb_id AND CAST(e.request_ref AS BINARY) = CAST(h.release_ref AS BINARY))), \
                     (SELECT COUNT(*) FROM {k}.data_subject_legal_holds h WHERE h.released_datetime IS NULL \
                     AND EXISTS (SELECT 1 FROM {k}.data_subject_erasure_events e \
                     WHERE e.outcome = 'hold_released' AND e.legal_hold_id = h.legal_hold_id))"
                ),
                (),
            )
            .map_err(dbe)?;
        let (unplaced, unreleased, reopened) = holds.unwrap_or_default();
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
        conn.commit().map_err(dbe)?;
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
