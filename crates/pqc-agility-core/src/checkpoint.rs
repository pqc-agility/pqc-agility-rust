//! Signed audit checkpoints (`AUDIT_CHECKPOINT:v1`, interface contracts Section 4.5).
//!
//! The audit hash chain (Section 4.4) detects a changed event, but someone who can write to the
//! database can rebuild the whole chain after a change. A checkpoint records the chain at one
//! point (event count, last `row_hash`, last event) and is signed with an ML-DSA-65 key the
//! database cannot use (AWS KMS, OpenBao Transit, or a key file kept elsewhere). A rebuilt chain
//! then fails against any earlier checkpoint. The verifier takes the public keys, with their
//! statuses, from configuration ([`TrustedKeys`]), never from the database.

use std::collections::HashMap;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::audit::GENESIS;
use crate::chain::{ProviderChain, Resolution};
use crate::encoding::{Field, canonical};
use crate::engine::StoreError;
use crate::provider::KeyHandle;
use crate::provisioning::{AUDIT_CHAIN, hex};

/// The signature algorithm of checkpoints.
pub const CHECKPOINT_ALGORITHM: &str = "ML-DSA-65";

/// Longest `signer_key_id` (the `audit_checkpoints` column).
pub const MAX_SIGNER_KEY_ID: usize = 512;

/// Format tag of a checkpoint key file.
pub const KEY_FILE_FORMAT: &str = "pqca-checkpoint-key/v1";

/// The two chains a checkpoint can certify.
pub const CHAIN_NAMES: [&str; 2] = [AUDIT_CHAIN, crate::erasure::ERASURE_CHAIN];

/// The keys of a checkpoint's JSON form, in the order it is written.
const JSON_KEYS: [&str; 10] = [
    "format",
    "checkpoint_id",
    "chain_name",
    "event_count",
    "last_row_hash",
    "last_event_id",
    "created_datetime_epoch",
    "signature_algorithm",
    "signer_key_id",
    "signature_b64",
];

/// Longest `signature_b64` read from a copy (an ML-DSA-65 signature is 3,309 bytes).
const MAX_SIGNATURE_B64: usize = 8_192;

/// `true` for a signer key id the library accepts: 1 to 512 visible ASCII characters (no spaces
/// or control characters), so it is safe to repeat in messages and logs.
pub fn is_valid_signer_key_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_SIGNER_KEY_ID
        && id.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// One signed checkpoint, as stored in `audit_checkpoints` or `data_subject_erasure_checkpoints`
/// and in the copy kept outside the database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditCheckpoint {
    /// UUIDv7.
    pub checkpoint_id: String,
    /// [`AUDIT_CHAIN`] or [`crate::erasure::ERASURE_CHAIN`].
    pub chain_name: String,
    /// Events up to and including `last_event_id`.
    pub event_count: u64,
    /// `row_hash` of the last event (32 zero bytes for an empty chain).
    pub last_row_hash: [u8; 32],
    /// The chain's last event (an audit event or an erasure event); `None` for an empty chain.
    pub last_event_id: Option<String>,
    /// When the checkpoint was written (Unix microseconds).
    pub created_datetime_epoch: u64,
    /// `ML-DSA-65`.
    pub signature_algorithm: String,
    /// Which key signed it (KMS key ARN, Transit key and version, or key file fingerprint).
    pub signer_key_id: String,
    /// The signature over [`AuditCheckpoint::signed_input`].
    pub signature: Vec<u8>,
}

impl AuditCheckpoint {
    /// The canonical `AUDIT_CHECKPOINT:v1` input (vectors `audit-checkpoint-003` and
    /// `erasure-checkpoint-002`). Fields are positional: their names are not signed.
    pub fn signed_input(&self) -> Result<Vec<u8>, crate::error::Error> {
        canonical(&[
            Field::Utf8("AUDIT_CHECKPOINT:v1"),
            Field::Uuid(&self.checkpoint_id),
            Field::Utf8(&self.chain_name),
            Field::U64(self.event_count),
            Field::Bytes(&self.last_row_hash),
            Field::opt_uuid(self.last_event_id.as_deref()),
            Field::U64(self.created_datetime_epoch),
            Field::Utf8(&self.signature_algorithm),
            Field::Utf8(&self.signer_key_id),
        ])
    }

    /// Checks the fields that messages and logs may repeat, and the shape of the rest:
    /// `checkpoint_id` a lowercase UUID, `chain_name` one of [`CHAIN_NAMES`], the algorithm
    /// ML-DSA-65, `signer_key_id` per [`is_valid_signer_key_id`], `last_event_id` a lowercase UUID
    /// when present, and a creation time in microseconds. The message names the field only.
    pub fn check_fields(&self) -> Result<(), String> {
        let bad = |k: &str| Err(format!("checkpoint {k} is malformed"));
        if !crate::ids::is_canonical_uuid(&self.checkpoint_id) {
            return bad("checkpoint_id");
        }
        if !CHAIN_NAMES.contains(&self.chain_name.as_str()) {
            return bad("chain_name");
        }
        if self.signature_algorithm != CHECKPOINT_ALGORITHM {
            return bad("signature_algorithm");
        }
        if !is_valid_signer_key_id(&self.signer_key_id) {
            return bad("signer_key_id");
        }
        if let Some(id) = &self.last_event_id
            && !crate::ids::is_canonical_uuid(id)
        {
            return bad("last_event_id");
        }
        if self.created_datetime_epoch < crate::time::MIN_EPOCH_US {
            return bad("created_datetime_epoch");
        }
        Ok(())
    }

    /// The JSON form, for the copy kept outside the database (contracts Section 4.5). Counts and
    /// times are JSON integers; `last_event_id` is `null` for an empty chain.
    pub fn to_json(&self) -> Value {
        json!({
            "format": "AUDIT_CHECKPOINT:v1",
            "checkpoint_id": self.checkpoint_id,
            "chain_name": self.chain_name,
            "event_count": self.event_count,
            "last_row_hash": hex(&self.last_row_hash),
            "last_event_id": self.last_event_id,
            "created_datetime_epoch": self.created_datetime_epoch,
            "signature_algorithm": self.signature_algorithm,
            "signer_key_id": self.signer_key_id,
            "signature_b64": STANDARD.encode(&self.signature),
        })
    }

    /// Reads the JSON form written by [`AuditCheckpoint::to_json`]. Refuses unknown keys, counts
    /// or times that are not JSON integers, and fields that fail
    /// [`AuditCheckpoint::check_fields`]; messages name the field, never repeat its value.
    pub fn from_json(v: &Value) -> Result<Self, String> {
        let obj = v
            .as_object()
            .ok_or_else(|| "a checkpoint must be a JSON object".to_owned())?;
        if let Some(k) = obj.keys().find(|k| !JSON_KEYS.contains(&k.as_str())) {
            // The key is untrusted text: name it only when it is short and visible ASCII.
            return Err(
                if k.len() <= 64 && k.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
                    format!("checkpoint: unknown key {k}")
                } else {
                    "checkpoint: an unknown key".to_owned()
                },
            );
        }
        let bad = |k: &str| format!("checkpoint {k} is malformed");
        let s = |k: &str| v.get(k).and_then(Value::as_str).ok_or_else(|| bad(k));
        let n = |k: &str| v.get(k).and_then(Value::as_u64).ok_or_else(|| bad(k));
        if s("format")? != "AUDIT_CHECKPOINT:v1" {
            return Err(bad("format"));
        }
        // Every key is present; an empty chain has `null` here, never a missing key.
        let last_event_id = match v.get("last_event_id") {
            None => return Err(bad("last_event_id")),
            Some(Value::Null) => None,
            Some(Value::String(t)) => Some(t.clone()),
            Some(_) => return Err(bad("last_event_id")),
        };
        let signature_b64 = s("signature_b64")?;
        if signature_b64.len() > MAX_SIGNATURE_B64 {
            return Err(bad("signature_b64"));
        }
        let cp = Self {
            checkpoint_id: s("checkpoint_id")?.to_owned(),
            chain_name: s("chain_name")?.to_owned(),
            event_count: n("event_count")?,
            last_row_hash: crate::provisioning::unhex32(s("last_row_hash")?)
                .map_err(|_| bad("last_row_hash"))?,
            last_event_id,
            created_datetime_epoch: n("created_datetime_epoch")?,
            signature_algorithm: s("signature_algorithm")?.to_owned(),
            signer_key_id: s("signer_key_id")?.to_owned(),
            signature: STANDARD
                .decode(signature_b64)
                .map_err(|_| bad("signature_b64"))?,
        };
        cp.check_fields()?;
        Ok(cp)
    }
}

/// The status of a trusted checkpoint key: the library's five key statuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustedKeyStatus {
    /// Signs new checkpoints and verifies.
    Active,
    /// Verifies older checkpoints; writing with it is refused (a key rotated out).
    VerifyDecryptOnly,
    /// Neither: its checkpoints are skipped and reported as not checked. Can be re-enabled.
    Disabled,
    /// Its checkpoints fail verification, naming the key.
    CompromisedRevoked,
    /// No public key kept: its checkpoints fail as unverifiable.
    Destroyed,
}

impl TrustedKeyStatus {
    /// The configuration name (`active`, `verify_decrypt_only`, `disabled`,
    /// `compromised_revoked`, `destroyed`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::VerifyDecryptOnly => "verify_decrypt_only",
            Self::Disabled => "disabled",
            Self::CompromisedRevoked => "compromised_revoked",
            Self::Destroyed => "destroyed",
        }
    }

    /// Reads a configuration name.
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "active" => Self::Active,
            "verify_decrypt_only" => Self::VerifyDecryptOnly,
            "disabled" => Self::Disabled,
            "compromised_revoked" => Self::CompromisedRevoked,
            "destroyed" => Self::Destroyed,
            _ => return None,
        })
    }
}

/// One trusted checkpoint key, from configuration (never from the database).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedKey {
    /// The raw ML-DSA-65 public key; `None` only for [`TrustedKeyStatus::Destroyed`].
    pub public_key: Option<Vec<u8>>,
    /// What the key may still do.
    pub status: TrustedKeyStatus,
    /// The chains it may sign; `None`: both.
    pub chains: Option<Vec<String>>,
}

impl TrustedKey {
    /// An active key for both chains.
    pub fn active(public_key: Vec<u8>) -> Self {
        Self {
            public_key: Some(public_key),
            status: TrustedKeyStatus::Active,
            chains: None,
        }
    }

    /// `true` if the key may sign or verify checkpoints of `chain_name`.
    pub fn covers(&self, chain_name: &str) -> bool {
        self.chains
            .as_ref()
            .is_none_or(|c| c.iter().any(|n| n == chain_name))
    }
}

/// The trusted checkpoint keys by `signer_key_id`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustedKeys {
    keys: HashMap<String, TrustedKey>,
}

impl TrustedKeys {
    /// No trusted key.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds or replaces a key.
    pub fn insert(&mut self, signer_key_id: impl Into<String>, key: TrustedKey) {
        self.keys.insert(signer_key_id.into(), key);
    }

    /// The key with this id.
    pub fn get(&self, signer_key_id: &str) -> Option<&TrustedKey> {
        self.keys.get(signer_key_id)
    }

    /// `true` when no key is configured.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// The configured key ids.
    pub fn ids(&self) -> impl Iterator<Item = &str> {
        self.keys.keys().map(String::as_str)
    }

    /// Checks that `signer` may write checkpoints of `chain_name` under these keys: when any key
    /// is configured, the signer's key must be among them, active, trusted for the chain, and
    /// have the same public key. Catches at write time what verification would refuse later.
    pub fn check_signer(
        &self,
        chain_name: &str,
        signer: &dyn CheckpointSigner,
    ) -> Result<(), String> {
        if self.is_empty() {
            return Ok(());
        }
        let id = signer.key_id();
        let shown = if is_valid_signer_key_id(id) {
            id
        } else {
            "(malformed id)"
        };
        let key = self
            .get(id)
            .ok_or_else(|| format!("the checkpoint signer's key {shown} is not in trusted_keys"))?;
        if key.status != TrustedKeyStatus::Active {
            return Err(format!(
                "the checkpoint signer's key {shown} is {} in trusted_keys: only an active key writes checkpoints",
                key.status.as_str()
            ));
        }
        if !key.covers(chain_name) {
            return Err(format!(
                "the checkpoint signer's key {shown} is not trusted for the chain {chain_name}"
            ));
        }
        let public = signer
            .public_key()
            .map_err(|e| format!("checkpoint signer: {}", e.message()))?;
        if key.public_key.as_deref() != Some(public.as_slice()) {
            return Err(format!(
                "the checkpoint signer's key {shown} has another public key than trusted_keys names"
            ));
        }
        Ok(())
    }
}

impl From<HashMap<String, Vec<u8>>> for TrustedKeys {
    /// Active keys for both chains.
    fn from(keys: HashMap<String, Vec<u8>>) -> Self {
        Self {
            keys: keys
                .into_iter()
                .map(|(id, k)| (id, TrustedKey::active(k)))
                .collect(),
        }
    }
}

/// Signs checkpoints with a key the database cannot use. Adapters: [`KeyFileSigner`], AWS KMS
/// (`pqc-agility-keywrap-awskms`), OpenBao Transit (`pqc-agility-keywrap-transit`).
pub trait CheckpointSigner: Send + Sync {
    /// `ML-DSA-65`.
    fn algorithm(&self) -> &str;
    /// Recorded in each checkpoint; the verifier looks up the trusted public key by it.
    fn key_id(&self) -> &str;
    /// The raw FIPS 204 public key.
    fn public_key(&self) -> Result<Vec<u8>, StoreError>;
    /// Signs the canonical checkpoint input (pure ML-DSA, empty context).
    fn sign(&self, input: &[u8]) -> Result<Vec<u8>, StoreError>;
}

/// The checkpoint fields before signing; [`sign_checkpoint`] completes them.
#[derive(Debug, Clone)]
pub struct CheckpointHead {
    /// UUIDv7.
    pub checkpoint_id: String,
    /// Events in the chain.
    pub event_count: u64,
    /// Last `row_hash`.
    pub last_row_hash: [u8; 32],
    /// Last event, if any.
    pub last_event_id: Option<String>,
    /// Now (Unix microseconds).
    pub created_datetime_epoch: u64,
}

/// Signs a checkpoint of [`AUDIT_CHAIN`].
pub fn sign_checkpoint(
    signer: &dyn CheckpointSigner,
    head: CheckpointHead,
) -> Result<AuditCheckpoint, StoreError> {
    sign_checkpoint_for(AUDIT_CHAIN, signer, head)
}

/// Signs a checkpoint of the chain `chain_name` ([`AUDIT_CHAIN`] or
/// [`crate::erasure::ERASURE_CHAIN`]; the name is part of the signed input).
pub fn sign_checkpoint_for(
    chain_name: &str,
    signer: &dyn CheckpointSigner,
    head: CheckpointHead,
) -> Result<AuditCheckpoint, StoreError> {
    if signer.algorithm() != CHECKPOINT_ALGORITHM || !is_valid_signer_key_id(signer.key_id()) {
        return Err(StoreError::invalid_input(
            "checkpoint signer: ML-DSA-65 and a key id of 1 to 512 visible ASCII characters",
        ));
    }
    let mut cp = AuditCheckpoint {
        checkpoint_id: head.checkpoint_id,
        chain_name: chain_name.into(),
        event_count: head.event_count,
        last_row_hash: head.last_row_hash,
        last_event_id: head.last_event_id,
        created_datetime_epoch: head.created_datetime_epoch,
        signature_algorithm: CHECKPOINT_ALGORITHM.into(),
        signer_key_id: signer.key_id().to_owned(),
        signature: Vec::new(),
    };
    cp.check_fields().map_err(StoreError::invalid_input)?;
    let input = cp
        .signed_input()
        .map_err(|_| StoreError::data("checkpoint encoding"))?;
    cp.signature = signer.sign(&input)?;
    Ok(cp)
}

/// What one checkpoint's verification decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckpointVerdict {
    /// The signature is valid under a trusted active or verify-only key.
    Verified,
    /// Signed by a disabled key: not checked.
    Skipped,
}

/// Verifies one checkpoint of [`AUDIT_CHAIN`]: its signature under the trusted public key of its
/// signer.
pub fn verify_checkpoint(
    chain: &ProviderChain,
    cp: &AuditCheckpoint,
    trusted_keys: &TrustedKeys,
) -> Result<CheckpointVerdict, String> {
    verify_checkpoint_for(AUDIT_CHAIN, chain, cp, trusted_keys)
}

/// Verifies one checkpoint of the chain `chain_name`: a checkpoint of another chain is refused,
/// so one chain's checkpoint never stands for the other's. Messages repeat only checked values.
pub fn verify_checkpoint_for(
    chain_name: &str,
    chain: &ProviderChain,
    cp: &AuditCheckpoint,
    trusted_keys: &TrustedKeys,
) -> Result<CheckpointVerdict, String> {
    cp.check_fields()?;
    let id = &cp.checkpoint_id;
    let kid = &cp.signer_key_id;
    if cp.chain_name != chain_name {
        return Err(format!(
            "checkpoint {id} is a checkpoint of the chain {}, not of {chain_name}",
            cp.chain_name
        ));
    }
    let key = trusted_keys
        .get(kid)
        .ok_or_else(|| format!("checkpoint {id}: its signer key {kid} is not trusted"))?;
    if !key.covers(chain_name) {
        return Err(format!(
            "checkpoint {id}: its signer key {kid} is not trusted for the chain {chain_name}"
        ));
    }
    let public_key = match key.status {
        TrustedKeyStatus::Disabled => return Ok(CheckpointVerdict::Skipped),
        TrustedKeyStatus::CompromisedRevoked => {
            return Err(format!(
                "checkpoint {id}: its signer key {kid} is compromised_revoked"
            ));
        }
        TrustedKeyStatus::Destroyed => {
            return Err(format!(
                "checkpoint {id}: its signer key {kid} is destroyed, so it cannot be verified"
            ));
        }
        TrustedKeyStatus::Active | TrustedKeyStatus::VerifyDecryptOnly => {
            key.public_key
                .as_ref()
                .ok_or_else(|| format!("checkpoint {id}: no public key for {kid}"))?
        }
    };
    let input = cp
        .signed_input()
        .map_err(|_| format!("checkpoint {id}: malformed"))?;
    let provider = match chain.resolve(CHECKPOINT_ALGORITHM) {
        Ok(Resolution::Direct(i)) => chain.provider(i),
        _ => None,
    }
    .ok_or_else(|| "no provider for ML-DSA-65".to_owned())?;
    match provider.verify(CHECKPOINT_ALGORITHM, public_key, &input, &cp.signature, &[]) {
        Ok(true) => Ok(CheckpointVerdict::Verified),
        _ => Err(format!("checkpoint {id}: signature is not valid")),
    }
}

/// What a verification against checkpoints covered.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CheckpointCoverage {
    /// Distinct checkpoints checked (a copy and its stored row count once).
    pub checkpoints_checked: u64,
    /// The highest event count a checked checkpoint certifies (0: none).
    pub covered_events: u64,
    /// Checkpoints signed by a disabled key: not checked.
    pub checkpoints_skipped: Vec<String>,
}

impl CheckpointCoverage {
    /// Checks the coverage a caller requires ([`CoverageRule`]); the message names what was
    /// checked and what was required.
    pub fn require(&self, rule: CoverageRule) -> Result<(), String> {
        if self.checkpoints_checked < rule.min_checkpoints {
            return Err(format!(
                "checkpoint coverage not met: {} checkpoint(s) checked, {} required",
                self.checkpoints_checked, rule.min_checkpoints
            ));
        }
        if self.covered_events < rule.min_covered_events {
            return Err(format!(
                "checkpoint coverage not met: checkpoints cover {} event(s), {} required",
                self.covered_events, rule.min_covered_events
            ));
        }
        Ok(())
    }
}

/// The coverage a verification must reach, so that lost checkpoints (deleted rows, a copy store
/// that returns nothing) fail instead of passing unnoticed. The default requires nothing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CoverageRule {
    /// At least this many distinct checkpoints checked.
    pub min_checkpoints: u64,
    /// A checked checkpoint at or after this event count.
    pub min_covered_events: u64,
}

/// The stored checkpoint ids missing from the copies kept outside the database: a copy store
/// that lost some, or stored rows nobody copied.
pub fn stored_not_in_copies(stored: &[AuditCheckpoint], copies: &[AuditCheckpoint]) -> Vec<String> {
    stored
        .iter()
        .filter(|s| !copies.iter().any(|c| c.checkpoint_id == s.checkpoint_id))
        .map(|s| s.checkpoint_id.clone())
        .collect()
}

/// Checks a chain walk against checkpoints: create it before the walk (it verifies every
/// signature), call [`CheckpointWalk::at`] after each event, then [`CheckpointWalk::finish`].
#[derive(Debug)]
pub struct CheckpointWalk {
    /// Verified checkpoints, one per id, sorted by `event_count`.
    pending: Vec<AuditCheckpoint>,
    next: usize,
    skipped: Vec<String>,
}

impl CheckpointWalk {
    /// Verifies the signatures and prepares the walk of [`AUDIT_CHAIN`]; the empty-chain point is
    /// checked at once.
    pub fn new(
        chain: &ProviderChain,
        checkpoints: &[AuditCheckpoint],
        trusted_keys: &TrustedKeys,
    ) -> Result<Self, String> {
        Self::new_for(AUDIT_CHAIN, chain, checkpoints, trusted_keys)
    }

    /// [`CheckpointWalk::new`] for the chain `chain_name`. A checkpoint given twice (a copy and
    /// its stored row) is checked once; two different checkpoints under one id are refused.
    pub fn new_for(
        chain_name: &str,
        chain: &ProviderChain,
        checkpoints: &[AuditCheckpoint],
        trusted_keys: &TrustedKeys,
    ) -> Result<Self, String> {
        let mut pending: Vec<AuditCheckpoint> = Vec::new();
        let mut skipped: Vec<AuditCheckpoint> = Vec::new();
        for (i, cp) in checkpoints.iter().enumerate() {
            cp.check_fields().map_err(|e| {
                format!("checkpoint number {} in the list: {e}", i.saturating_add(1))
            })?;
            if let Some(seen) = pending
                .iter()
                .chain(skipped.iter())
                .find(|p| p.checkpoint_id == cp.checkpoint_id)
            {
                if seen != cp {
                    return Err(format!(
                        "two different checkpoints carry the id {}",
                        cp.checkpoint_id
                    ));
                }
                continue;
            }
            match verify_checkpoint_for(chain_name, chain, cp, trusted_keys)? {
                CheckpointVerdict::Verified => pending.push(cp.clone()),
                CheckpointVerdict::Skipped => skipped.push(cp.clone()),
            }
        }
        // Checkpoints were given, and every one was skipped: nothing was checked, which must not
        // pass as checked (a stored row can name a disabled key without a valid signature).
        if pending.is_empty() && !skipped.is_empty() {
            return Err(format!(
                "no checkpoint was checked: all {} given were signed by a disabled key",
                skipped.len()
            ));
        }
        pending.sort_by_key(|c| c.event_count);
        let mut walk = Self {
            pending,
            next: 0,
            skipped: skipped.into_iter().map(|c| c.checkpoint_id).collect(),
        };
        walk.at(0, &GENESIS, None)?;
        Ok(walk)
    }

    /// The chain after `count` events ends at `row_hash` and `event_id`.
    pub fn at(
        &mut self,
        count: u64,
        row_hash: &[u8; 32],
        event_id: Option<&str>,
    ) -> Result<(), String> {
        while let Some(cp) = self.pending.get(self.next) {
            if cp.event_count != count {
                break;
            }
            if cp.last_row_hash != *row_hash || cp.last_event_id.as_deref() != event_id {
                return Err(format!(
                    "the chain after {count} events differs from checkpoint {}: events were changed",
                    cp.checkpoint_id
                ));
            }
            self.next = self.next.saturating_add(1);
        }
        Ok(())
    }

    /// No checkpoint lies beyond the end of the chain; returns what the checkpoints covered.
    pub fn finish(self, count: u64) -> Result<CheckpointCoverage, String> {
        if let Some(cp) = self.pending.get(self.next) {
            return Err(format!(
                "checkpoint {} records {} events but the chain has {count}: events were removed",
                cp.checkpoint_id, cp.event_count
            ));
        }
        Ok(CheckpointCoverage {
            checkpoints_checked: u64::try_from(self.pending.len()).unwrap_or(u64::MAX),
            covered_events: self
                .pending
                .iter()
                .map(|c| c.event_count)
                .max()
                .unwrap_or(0),
            checkpoints_skipped: self.skipped,
        })
    }
}

/// A checkpoint signer over an ML-DSA-65 private key held in this process (from a key file or a
/// secrets store). Prefer a KMS signer in production: the key then never leaves the KMS.
pub struct KeyFileSigner {
    chain: Arc<ProviderChain>,
    key: KeyHandle,
    public_key: Vec<u8>,
    key_id: String,
}

impl std::fmt::Debug for KeyFileSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyFileSigner")
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

impl KeyFileSigner {
    /// Generates a new key; returns the signer and the key file (JSON with the private key: keep
    /// it in a secrets store, readable only by the process that writes checkpoints).
    pub fn generate(chain: Arc<ProviderChain>) -> Result<(Self, Zeroizing<String>), StoreError> {
        let provider = Self::provider(&chain)?;
        let g = provider
            .generate_key(CHECKPOINT_ALGORITHM)
            .map_err(|_| StoreError::unavailable("checkpoint key generation"))?;
        let private = provider
            .export_key(&g.handle)
            .map_err(|_| StoreError::unavailable("checkpoint key export"))?;
        let file = Zeroizing::new(
            json!({
                "format": KEY_FILE_FORMAT,
                "algorithm": CHECKPOINT_ALGORITHM,
                "private_key_b64": STANDARD.encode(&*private),
                "public_key_b64": STANDARD.encode(&g.public),
            })
            .to_string(),
        );
        let signer = Self::new(chain, g.handle, g.public);
        Ok((signer, file))
    }

    /// Opens a key file written by [`KeyFileSigner::generate`]; checks that its private and
    /// public keys belong together.
    pub fn from_key_file(chain: Arc<ProviderChain>, key_file: &str) -> Result<Self, StoreError> {
        let bad = || StoreError::invalid_input("checkpoint key file");
        let v: Value = crate::json::from_str_strict(key_file).map_err(|_| bad())?;
        let field = |k: &str| v.get(k).and_then(Value::as_str).ok_or_else(bad);
        if field("format")? != KEY_FILE_FORMAT || field("algorithm")? != CHECKPOINT_ALGORITHM {
            return Err(bad());
        }
        let private = Zeroizing::new(
            STANDARD
                .decode(field("private_key_b64")?)
                .map_err(|_| bad())?,
        );
        let public_key = STANDARD
            .decode(field("public_key_b64")?)
            .map_err(|_| bad())?;
        let provider = Self::provider(&chain)?;
        let key = provider
            .import_key(CHECKPOINT_ALGORITHM, &private)
            .map_err(|_| bad())?;
        let signer = Self::new(chain.clone(), key, public_key);
        // The two halves must match: sign and verify a probe.
        let probe = signer.sign(b"PQCA checkpoint key file check")?;
        if !matches!(
            provider.verify(
                CHECKPOINT_ALGORITHM,
                &signer.public_key,
                b"PQCA checkpoint key file check",
                &probe,
                &[]
            ),
            Ok(true)
        ) {
            return Err(bad());
        }
        Ok(signer)
    }

    fn new(chain: Arc<ProviderChain>, key: KeyHandle, public_key: Vec<u8>) -> Self {
        let key_id = key_file_id(&public_key);
        Self {
            chain,
            key,
            public_key,
            key_id,
        }
    }

    fn provider(chain: &ProviderChain) -> Result<&dyn crate::provider::CryptoProvider, StoreError> {
        match chain.resolve(CHECKPOINT_ALGORITHM) {
            Ok(Resolution::Direct(i)) => chain.provider(i),
            _ => None,
        }
        .ok_or_else(|| StoreError::invalid_input("no provider for ML-DSA-65"))
    }
}

impl CheckpointSigner for KeyFileSigner {
    fn algorithm(&self) -> &str {
        CHECKPOINT_ALGORITHM
    }

    fn key_id(&self) -> &str {
        &self.key_id
    }

    fn public_key(&self) -> Result<Vec<u8>, StoreError> {
        Ok(self.public_key.clone())
    }

    fn sign(&self, input: &[u8]) -> Result<Vec<u8>, StoreError> {
        self.chain
            .by_name(self.key.provider())
            .ok_or_else(|| StoreError::unavailable("checkpoint key provider"))?
            .sign(CHECKPOINT_ALGORITHM, &self.key, input, &[])
            .map_err(|_| StoreError::unavailable("checkpoint signing"))
    }
}

/// The key id a key-file signer records for a public key (`sha256:` and the hex digest).
pub fn key_file_id(public_key: &[u8]) -> String {
    format!("sha256:{}", hex(&Sha256::digest(public_key)))
}
