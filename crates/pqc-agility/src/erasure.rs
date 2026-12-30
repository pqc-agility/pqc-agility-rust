//! Retention-aware erasure (Blueprint Section 9.8) from the deployment configuration.
//!
//! The erasure service runs under its own database user (the `pqca_erasure_operator` role): the
//! configuration's `database.env_prefix` names that user's settings. Retention comes first:
//! a label is erased only when no retention rule and no legal hold keeps it.

use pqc_agility_core::provisioning::{ActorContext, ProvisioningResult};

pub use pqc_agility_core::erasure::{
    Deferral, ErasedLabel, ErasureDecision, EventChainReport, HoldRelease, LegalHold, ReplayReport,
};
pub use pqc_agility_core::retention::RetentionRule;

use crate::{DatabaseKind, Deployment, Result};

/// The erasure service over the configured database (erasure operator credential).
pub enum Erasure {
    /// PostgreSQL.
    Postgres(pqc_agility_store_postgres::erasure::PgErasureService),
    /// MySQL or MariaDB.
    MySql(pqc_agility_store_mysql::erasure::MySqlErasureService),
}

impl std::fmt::Debug for Erasure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Postgres(_) => "Erasure(PostgreSQL)",
            Self::MySql(_) => "Erasure(MySQL)",
        })
    }
}

macro_rules! both {
    ($self:ident, $s:ident => $call:expr) => {
        match $self {
            Self::Postgres($s) => $call,
            Self::MySql($s) => $call,
        }
    };
}

impl Erasure {
    /// Opens the erasure service from a deployment configuration; the key and subject-key
    /// schemas come from `{env_prefix}_KEYS_SCHEMA` and `{env_prefix}_SUBJECT_SCHEMA`.
    pub fn from_config(config_json: &str) -> Result<Self> {
        let d = Deployment::parse(config_json)?;
        let chain = d.chain()?;
        let erasure = if d.database == DatabaseKind::Postgres {
            let cfg = d.pg_config()?;
            Self::Postgres(pqc_agility_store_postgres::erasure::PgErasureService::new(
                cfg.pool()?,
                &cfg.keys_schema,
                &cfg.subject_schema,
                chain,
            )?)
        } else {
            let cfg = d.mysql_config()?;
            Self::MySql(pqc_agility_store_mysql::erasure::MySqlErasureService::new(
                cfg.pool()?,
                &cfg.keys_schema,
                &cfg.subject_schema,
                chain,
            )?)
        };
        d.warn_tls12("erasure");
        Ok(erasure)
    }

    /// Records a retention rule for a data subject (`key_label` `None`: every label); returns
    /// the constraint identifier.
    ///
    /// # Example
    ///
    /// ```
    /// # use pqc_agility::ActorContext;
    /// # use pqc_agility::erasure::{Erasure, RetentionRule};
    /// # fn example(erasure: &Erasure, actor: &ActorContext, org_id: &str, customer_id: &str) -> Result<(), Box<dyn std::error::Error>> {
    /// // Anti-money-laundering records are kept until the end of 2031.
    /// erasure.set_retention(Some(org_id), customer_id, Some("kyc-pii"), "AML record keeping",
    ///     &RetentionRule::Until("2031-12-31".into()), actor)?;
    /// // The customer asks to be forgotten: what can go goes now, the rest is deferred.
    /// let decision = erasure.request_erasure(Some(org_id), customer_id, None, "DSR-2026-001",
    ///     "2026-12-22", actor)?;
    /// println!("erased {:?}, kept {}", decision.erased, decision.deferred.len());
    /// // A scheduled job completes deferred erasures once their retention ends.
    /// let erased = erasure.process_due("2032-01-01", 100, actor)?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// The complete program: [Erasure with retention](https://pqcagility.dev/docs/guides/erasure/).
    pub fn set_retention(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        key_label: Option<&str>,
        basis_ref: &str,
        rule: &RetentionRule,
        actor: &ActorContext,
    ) -> ProvisioningResult<String> {
        both!(self, s => s.set_retention(org_id, data_subject_id, key_label, basis_ref, rule, actor))
    }

    /// Records that the application's trigger occurred (e.g., `loan_settled` on the settlement
    /// date, for `RetentionRule::AfterTrigger`); returns the number of constraints whose
    /// retention period now runs.
    pub fn record_trigger(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        trigger_name: &str,
        occurred_on: &str,
        actor: &ActorContext,
    ) -> ProvisioningResult<u64> {
        both!(self, s => s.record_trigger(org_id, data_subject_id, trigger_name, occurred_on, actor))
    }

    /// Releases a retention rule (e.g., the obligation ended early); returns the number released.
    pub fn release_retention(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        key_label: Option<&str>,
        basis_ref: &str,
        actor: &ActorContext,
    ) -> ProvisioningResult<u64> {
        both!(self, s => s.release_retention(org_id, data_subject_id, key_label, basis_ref, actor))
    }

    /// Requests erasure (`key_label` `None`: every label): erases what no rule or legal hold
    /// keeps, and defers the rest.
    pub fn request_erasure(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        key_label: Option<&str>,
        request_ref: &str,
        today: &str,
        actor: &ActorContext,
    ) -> ProvisioningResult<ErasureDecision> {
        both!(self, s => s.request_erasure(org_id, data_subject_id, key_label, request_ref, today, actor))
    }

    /// The scheduled job: erases deferred labels whose retention has ended (at most `limit`
    /// requests); returns the labels erased, so the application can clear their blind indexes.
    pub fn process_due(
        &self,
        today: &str,
        limit: u32,
        actor: &ActorContext,
    ) -> ProvisioningResult<Vec<ErasedLabel>> {
        both!(self, s => s.process_due(today, limit, actor))
    }

    /// Cancels a pending request.
    pub fn cancel_request(
        &self,
        request_id: &str,
        reason: &str,
        actor: &ActorContext,
    ) -> ProvisioningResult<()> {
        both!(self, s => s.cancel_request(request_id, reason, actor))
    }

    /// Places a legal hold on a data subject: records the hold (one record per hold, with its
    /// own identifier) and flags every key of the subject as held; erasure of those keys is
    /// deferred until every hold on the subject is released. The reason (1 to 200 characters)
    /// must not contain personal data.
    pub fn set_legal_hold(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        reason: &str,
        actor: &ActorContext,
    ) -> ProvisioningResult<LegalHold> {
        both!(self, s => s.set_legal_hold(org_id, data_subject_id, reason, actor))
    }

    /// Releases the legal hold `legal_hold_id` of a data subject, or every open hold of the
    /// subject when `None`. The keys stay held while another hold is open; otherwise a deferred
    /// erasure runs at the next [`Self::process_due`]. Releasing every hold also releases keys
    /// held with no hold record (placed by the deprecated `Engine::set_legal_hold`, or before
    /// 0.1.0-beta.14).
    pub fn release_legal_hold(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        legal_hold_id: Option<&str>,
        actor: &ActorContext,
    ) -> ProvisioningResult<HoldRelease> {
        both!(self, s => s.release_legal_hold(org_id, data_subject_id, legal_hold_id, actor))
    }

    /// Lifts the tombstone of an erased label (the application decided the identifier may be
    /// used again); returns the number of tombstones lifted.
    pub fn reinstate(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        key_label: &str,
        actor: &ActorContext,
    ) -> ProvisioningResult<u64> {
        both!(self, s => s.reinstate(org_id, data_subject_id, key_label, actor))
    }

    /// Verifies the erasure event chain (`ERASURE_EVENT:v1`): fails if an event was changed
    /// outside the library or inserted between two others, if an event in the chain or the head
    /// is missing, if the head names another last event, or if the events written before the
    /// chain began (no hashes; counted, not checked) changed in number or gained a later one.
    /// The hash is not keyed: removing the newest events and setting the head back, or adding
    /// an event at the end, by someone who can write to the database is not visible from the
    /// database alone. Keep the returned report elsewhere and pass it to
    /// [`Self::verify_event_chain_with`] next time. Also fails if a legal hold record has no
    /// `hold_placed` event, or a closed one no `hold_released` event (written or closed directly).
    pub fn verify_event_chain(&self) -> ProvisioningResult<EventChainReport> {
        both!(self, s => s.verify_event_chain())
    }

    /// [`Self::verify_event_chain`], and also checks the chain against a report saved from an
    /// earlier verification and kept outside the database: its `last_row_hash` must still be the
    /// hash of event number `events` (only those two fields are used). Fails if events were
    /// removed and the head set back to match, which the database alone cannot show. An event
    /// added at the end with a valid hash by someone who can write to the database still passes:
    /// only signed checkpoints would show that.
    pub fn verify_event_chain_with(
        &self,
        previous: &EventChainReport,
    ) -> ProvisioningResult<EventChainReport> {
        both!(self, s => s.verify_event_chain_with(previous))
    }

    /// After a restore of the subject keys (`security_subject_keys`) from a backup taken at
    /// `since_epoch_ms`, applies again what happened since: every key erased since is deleted
    /// again, every key with a tombstone is deleted, and legal holds are set from the hold
    /// records. Verifies the erasure event chain first ([`Self::verify_event_chain`]) and
    /// replays nothing if it fails: the events must be the library's. The events and hold
    /// records live in `security_keys`, which is backed up separately; restore it first if it
    /// was lost too. Safe to repeat.
    ///
    /// `since_epoch_ms` is Unix milliseconds, not later than now (`invalid_request` otherwise).
    /// A key created after its erasure event is kept. Each data subject whose keys changed gets
    /// a `replayed` erasure event recorded under `actor`.
    pub fn replay_erasure_events(
        &self,
        since_epoch_ms: u64,
        actor: &ActorContext,
    ) -> ProvisioningResult<ReplayReport> {
        self.verify_event_chain()?;
        both!(self, s => s.replay_erasure_events(since_epoch_ms, actor))
    }
}
