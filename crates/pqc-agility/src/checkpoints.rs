//! Signed checkpoints from the deployment configuration (`audit_checkpoints`, and optionally
//! `erasure_checkpoints`; interface contracts Section 4.5).
//!
//! ```json
//! "audit_checkpoints": {
//!   "signer": { "kind": "aws_kms", "env_prefix": "PQCA_AWS_KMS", "key": "alias/pqca-checkpoints" },
//!   "trusted_keys": {
//!     "arn:aws:kms:eu-west-2:111122223333:key/new": "<base64 ML-DSA-65 public key>",
//!     "arn:aws:kms:eu-west-2:111122223333:key/old": {
//!       "public_key_b64": "<base64 ML-DSA-65 public key>", "status": "verify_decrypt_only"
//!     }
//!   }
//! }
//! ```
//!
//! Signer kinds: `key_file` (`path` to a key file from [`generate_checkpoint_key`]), `aws_kms`
//! (`env_prefix`, `key`), and `vault_transit` (`env_prefix`, `key` as `{mount}/{key}`; OpenBao
//! 2.7.0 or later, since HashiCorp Vault offers ML-DSA only in Vault Enterprise). The signer is
//! connected only when a checkpoint is written. `trusted_keys` are the public keys the verifier
//! accepts, by `signer_key_id`; they come from configuration, never from the database. An entry
//! is a base64 public key (an active key for both chains) or an object with `public_key_b64`,
//! `status` (`active`, `verify_decrypt_only`, `disabled`, `compromised_revoked`, `destroyed`; a
//! destroyed key has no public key) and `chains` (the chains it may sign).
//!
//! `audit_checkpoints` serves both chains unless `erasure_checkpoints` (the same shape) is
//! present: then it alone signs and verifies the erasure chain, so the erasure operator's host
//! needs no permission on the audit chain's signing key.

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use pqc_agility_core::chain::ProviderChain;
use pqc_agility_core::checkpoint::{
    CHAIN_NAMES, CheckpointSigner, KeyFileSigner, TrustedKey, TrustedKeyStatus, TrustedKeys,
    is_valid_signer_key_id,
};
use pqc_agility_core::erasure::ERASURE_CHAIN;
use pqc_agility_core::provisioning::AUDIT_CHAIN;
use serde_json::{Value, json};

use crate::{Error, Result, cfg, env_prefix, only_keys, str_field};

/// Which signer writes checkpoints.
#[derive(Debug, Clone, PartialEq, Eq)]
enum SignerSpec {
    KeyFile(String),
    AwsKms { prefix: String, key: String },
    VaultTransit { prefix: String, key: String },
}

/// The checkpoint settings of one chain: the `audit_checkpoints` section, or for the erasure
/// chain `erasure_checkpoints` when present.
#[derive(Clone)]
pub struct AuditCheckpoints {
    signer: Option<SignerSpec>,
    trusted_keys: TrustedKeys,
    development: bool,
    chain: Arc<ProviderChain>,
    /// `audit_checkpoints` or `erasure_checkpoints`, for messages.
    section: &'static str,
    /// The chain whose checkpoints these settings write.
    chain_name: &'static str,
}

impl std::fmt::Debug for AuditCheckpoints {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditCheckpoints")
            .field("signer", &self.signer)
            .field("trusted_keys", &self.trusted_keys.ids().collect::<Vec<_>>())
            .field("section", &self.section)
            .finish_non_exhaustive()
    }
}

impl AuditCheckpoints {
    /// The audit chain's settings: the `audit_checkpoints` section of a deployment configuration.
    pub fn from_config(config_json: &str) -> Result<Self> {
        let d = crate::Deployment::parse(config_json)?;
        let chain = d.chain()?;
        Self::parse(
            &d.audit_checkpoints,
            "audit_checkpoints",
            AUDIT_CHAIN,
            d.development,
            chain,
        )
    }

    /// The erasure chain's settings: `erasure_checkpoints` when present, else
    /// `audit_checkpoints`.
    pub fn for_erasure(config_json: &str) -> Result<Self> {
        let d = crate::Deployment::parse(config_json)?;
        let chain = d.chain()?;
        Self::erasure_from(&d, chain)
    }

    pub(crate) fn erasure_from(d: &crate::Deployment, chain: Arc<ProviderChain>) -> Result<Self> {
        match &d.erasure_checkpoints {
            Some(section) => Self::parse(
                section,
                "erasure_checkpoints",
                ERASURE_CHAIN,
                d.development,
                chain,
            ),
            None => Self::parse(
                &d.audit_checkpoints,
                "audit_checkpoints",
                ERASURE_CHAIN,
                d.development,
                chain,
            ),
        }
    }

    /// Reads a section (absent: no signer, no trusted keys).
    pub(crate) fn parse(
        section: &Value,
        name: &'static str,
        chain_name: &'static str,
        development: bool,
        chain: Arc<ProviderChain>,
    ) -> Result<Self> {
        let (signer, trusted_keys) = Self::read_section(section, name)?;
        Ok(Self {
            signer,
            trusted_keys,
            development,
            chain,
            section: name,
            chain_name,
        })
    }

    /// Checks a section, so every handle refuses an invalid one at startup.
    pub(crate) fn check(section: &Value, name: &str) -> Result<()> {
        Self::read_section(section, name).map(|_| ())
    }

    /// With a separate `erasure_checkpoints` section, refuses a key it lists (by id or by public
    /// key) that `audit_checkpoints` trusts to verify the audit chain: the erasure operator's
    /// host, which holds that key, could otherwise sign audit checkpoints. Limit the key with
    /// `chains` in `audit_checkpoints`, or give each chain its own key.
    pub(crate) fn check_separate(audit: &Value, erasure: &Value) -> Result<()> {
        let (_, audit_keys) = Self::read_section(audit, "audit_checkpoints")?;
        let (_, erasure_keys) = Self::read_section(erasure, "erasure_checkpoints")?;
        for audit_id in audit_keys.ids() {
            let Some(a) = audit_keys.get(audit_id) else {
                continue;
            };
            let verifies = matches!(
                a.status,
                TrustedKeyStatus::Active | TrustedKeyStatus::VerifyDecryptOnly
            );
            if !verifies || !a.covers(AUDIT_CHAIN) {
                continue;
            }
            for erasure_id in erasure_keys.ids() {
                let same_key = erasure_keys
                    .get(erasure_id)
                    .is_some_and(|e| e.public_key.is_some() && e.public_key == a.public_key);
                if erasure_id == audit_id || same_key {
                    return Err(Error::config(format!(
                        "the key {erasure_id} of erasure_checkpoints.trusted_keys is also trusted for the audit chain in audit_checkpoints.trusted_keys (as {audit_id}): give each chain its own key, or limit it there with chains [\"{ERASURE_CHAIN}\"]"
                    )));
                }
            }
        }
        Ok(())
    }

    fn read_section(section: &Value, name: &str) -> Result<(Option<SignerSpec>, TrustedKeys)> {
        only_keys(section, name, &["signer", "trusted_keys"])?;
        let signer = match section.get("signer") {
            None | Some(Value::Null) => None,
            Some(s) => {
                let kind = cfg(str_field(s, "kind"))?;
                Some(match kind {
                    "key_file" => {
                        only_keys(s, &format!("{name}.signer"), &["kind", "path"])?;
                        SignerSpec::KeyFile(cfg(str_field(s, "path"))?.to_owned())
                    }
                    "aws_kms" | "vault_transit" => {
                        only_keys(s, &format!("{name}.signer"), &["kind", "env_prefix", "key"])?;
                        let prefix = env_prefix(s, &format!("{name}.signer"))?;
                        let key = cfg(str_field(s, "key"))?.to_owned();
                        if kind == "aws_kms" {
                            SignerSpec::AwsKms { prefix, key }
                        } else {
                            SignerSpec::VaultTransit { prefix, key }
                        }
                    }
                    other => {
                        return Err(Error::config(format!(
                            "{name}.signer.kind {other} (key_file, aws_kms, or vault_transit)"
                        )));
                    }
                })
            }
        };
        let mut trusted_keys = TrustedKeys::new();
        match section.get("trusted_keys") {
            None | Some(Value::Null) => {}
            Some(Value::Object(m)) => {
                for (id, v) in m {
                    trusted_keys.insert(id.clone(), trusted_key(name, id, v)?);
                }
            }
            Some(_) => {
                return Err(Error::config(format!(
                    "{name}.trusted_keys must be an object"
                )));
            }
        }
        Ok((signer, trusted_keys))
    }

    /// Generates a checkpoint key file; see [`generate_checkpoint_key`].
    pub fn generate_key(&self) -> Result<Value> {
        generate_checkpoint_key(self.chain.clone())
    }

    /// The public keys the verifier accepts, by `signer_key_id`, with their statuses.
    pub fn trusted_keys(&self) -> &TrustedKeys {
        &self.trusted_keys
    }

    /// The section these settings come from (`audit_checkpoints` or `erasure_checkpoints`).
    pub fn section(&self) -> &str {
        self.section
    }

    /// Connects the configured signer (reads the key file, or fetches the KMS or Transit public
    /// key and checks the key type). When `trusted_keys` is configured, the signer's key must be
    /// an active key there, trusted for this chain, with the same public key: otherwise
    /// `invalid_config` naming the key, before anything is signed.
    pub fn signer(&self) -> Result<Arc<dyn CheckpointSigner>> {
        let signer = self.connect_signer()?;
        self.trusted_keys
            .check_signer(self.chain_name, signer.as_ref())
            .map_err(|e| Error::config(format!("{}: {e}", self.section)))?;
        Ok(signer)
    }

    fn connect_signer(&self) -> Result<Arc<dyn CheckpointSigner>> {
        let section = self.section;
        let spec = self
            .signer
            .as_ref()
            .ok_or_else(|| Error::config(format!("{section}.signer is not configured")))?;
        let plain_http = |allowed: bool| {
            if allowed && !self.development {
                Err(Error::config(format!(
                    "{section}.signer: plain HTTP is refused in the production profile"
                )))
            } else {
                Ok(())
            }
        };
        Ok(match spec {
            SignerSpec::KeyFile(path) => {
                let text =
                    zeroize::Zeroizing::new(std::fs::read_to_string(path).map_err(|_| {
                        Error::config(format!("{section}.signer: cannot read {path}"))
                    })?);
                Arc::new(
                    KeyFileSigner::from_key_file(self.chain.clone(), &text)
                        .map_err(|e| Error::config(format!("{section}.signer: {}", e.message())))?,
                )
            }
            SignerSpec::AwsKms { prefix, key } => {
                let err = |e: String| Error::config(format!("{section}.signer ({prefix}): {e}"));
                let mut c = pqc_agility_keywrap_awskms::AwsKmsConfig::from_env(prefix)
                    .map_err(|e| err(e.to_string()))?;
                if !self.development && c.tls13_only.is_none() {
                    c.tls13_only = Some(true);
                }
                self.warn_tls12(prefix, c.tls13_only);
                plain_http(c.allow_plain_http)?;
                Arc::new(
                    pqc_agility_keywrap_awskms::AwsKmsCheckpointSigner::new(
                        &c,
                        Arc::new(pqc_agility_keywrap_awskms::EnvCredentials),
                        key,
                    )
                    .map_err(|e| err(e.to_string()))?,
                )
            }
            SignerSpec::VaultTransit { prefix, key } => {
                let err = |e: String| Error::config(format!("{section}.signer ({prefix}): {e}"));
                let mut server = pqc_agility_secrets_vault::VaultConfig::from_env(prefix)
                    .map_err(|e| err(e.to_string()))?;
                if !self.development && server.tls13_only.is_none() {
                    server.tls13_only = Some(true);
                }
                self.warn_tls12(prefix, server.tls13_only);
                plain_http(server.allow_plain_http)?;
                let token = pqc_agility_secrets_vault::token_from_env(prefix)
                    .map_err(|e| err(e.to_string()))?;
                Arc::new(
                    pqc_agility_keywrap_transit::TransitCheckpointSigner::new(&server, token, key)
                        .map_err(|e| err(e.to_string()))?,
                )
            }
        })
    }
}

impl AuditCheckpoints {
    /// The `tls12_allowed` line for a signer connection set to accept TLS 1.2 in the production
    /// profile, as for the other parts' connections.
    fn tls12_line(&self, prefix: &str, tls13_only: Option<bool>) -> Option<String> {
        (!self.development && tls13_only == Some(false))
            .then(|| crate::tls12_warning_line("checkpoints", "checkpoint_signer", prefix))
    }

    fn warn_tls12(&self, prefix: &str, tls13_only: Option<bool>) {
        if let Some(line) = self.tls12_line(prefix, tls13_only) {
            crate::warn_line(&line);
        }
    }
}

/// Notes the connection of a section's signer (`checkpoint_signer`) in `d`, with the TLS it will
/// accept, for the provider inventory. A key file has no connection; a signer whose settings are
/// not in this host's environment (a host that only verifies) is not noted.
pub(crate) fn note_signer(d: &crate::Deployment, section: &Value, name: &str) {
    let Ok((signer, _)) = AuditCheckpoints::read_section(section, name) else {
        return;
    };
    match signer {
        Some(SignerSpec::AwsKms { prefix, .. }) => {
            if let Ok(c) = pqc_agility_keywrap_awskms::AwsKmsConfig::from_env(&prefix) {
                let plain = c
                    .endpoint
                    .as_deref()
                    .is_some_and(|e| e.starts_with("http://"));
                note_signer_tls(d, &prefix, !plain, c.tls13_only);
            }
        }
        Some(SignerSpec::VaultTransit { prefix, .. }) => {
            if let Ok(c) = pqc_agility_secrets_vault::VaultConfig::from_env(&prefix) {
                note_signer_tls(d, &prefix, !c.address.starts_with("http://"), c.tls13_only);
            }
        }
        Some(SignerSpec::KeyFile(_)) | None => {}
    }
}

/// Notes the signer's connection with the TLS it will accept: TLS 1.3 only in the production
/// profile unless `TLS_MIN_VERSION=1.2` was set (as for every other connection).
fn note_signer_tls(d: &crate::Deployment, prefix: &str, uses_tls: bool, tls13_only: Option<bool>) {
    let tls13_only = match tls13_only {
        None if !d.development => Some(true),
        t => t,
    };
    d.note("checkpoint_signer", prefix, uses_tls, tls13_only);
}

/// One `trusted_keys` entry: a base64 public key (active, both chains) or an object with
/// `public_key_b64`, `status` and `chains`.
fn trusted_key(section: &str, id: &str, v: &Value) -> Result<TrustedKey> {
    if !is_valid_signer_key_id(id) {
        return Err(Error::config(format!(
            "{section}.trusted_keys: a key id is 1 to 512 visible ASCII characters (no spaces)"
        )));
    }
    let at = format!("{section}.trusted_keys.{id}");
    let public = |v: Option<&Value>| -> Result<Vec<u8>> {
        v.and_then(Value::as_str)
            .and_then(|s| STANDARD.decode(s).ok())
            .filter(|k| k.len() == 1952)
            .ok_or_else(|| Error::config(format!("{at}: a base64 ML-DSA-65 public key")))
    };
    let Some(obj) = v.as_object() else {
        return Ok(TrustedKey::active(public(Some(v))?));
    };
    only_keys(v, &at, &["public_key_b64", "status", "chains"])?;
    let status = match obj.get("status") {
        None => TrustedKeyStatus::Active,
        Some(s) => s
            .as_str()
            .and_then(TrustedKeyStatus::parse)
            .ok_or_else(|| {
                Error::config(format!(
                    "{at}.status: active, verify_decrypt_only, disabled, compromised_revoked, or destroyed"
                ))
            })?,
    };
    let public_key = if status == TrustedKeyStatus::Destroyed {
        if obj.contains_key("public_key_b64") {
            return Err(Error::config(format!(
                "{at}: a destroyed key keeps no public key (remove public_key_b64)"
            )));
        }
        None
    } else {
        Some(public(obj.get("public_key_b64"))?)
    };
    let chains = match obj.get("chains") {
        None => None,
        Some(Value::Array(list)) if !list.is_empty() => {
            let mut names: Vec<String> = Vec::new();
            for n in list {
                let n = n
                    .as_str()
                    .filter(|n| CHAIN_NAMES.contains(n))
                    .ok_or_else(|| {
                        Error::config(format!(
                            "{at}.chains: a list of {} and {}",
                            CHAIN_NAMES[0], CHAIN_NAMES[1]
                        ))
                    })?;
                if !names.iter().any(|m| m == n) {
                    names.push(n.to_owned());
                }
            }
            Some(names)
        }
        Some(_) => {
            return Err(Error::config(format!(
                "{at}.chains: a non-empty list of {} and {}",
                CHAIN_NAMES[0], CHAIN_NAMES[1]
            )));
        }
    };
    Ok(TrustedKey {
        public_key,
        status,
        chains,
    })
}

/// Generates an ML-DSA-65 checkpoint key file. Returns the key file (JSON with the private key:
/// keep it in a secrets store, readable only by the process that writes checkpoints), its
/// `signer_key_id`, and the base64 public key for `audit_checkpoints.trusted_keys`. Prefer a KMS
/// key (`aws_kms`, `vault_transit`) in production.
pub fn generate_checkpoint_key(chain: Arc<ProviderChain>) -> Result<Value> {
    let (signer, file) = KeyFileSigner::generate(chain)
        .map_err(|e| Error::new(e.kind().reason().as_str(), e.message()))?;
    let public_key = signer
        .public_key()
        .map_err(|e| Error::new(e.kind().reason().as_str(), e.message()))?;
    Ok(json!({
        "key_file": file.as_str(),
        "signer_key_id": signer.key_id(),
        "public_key_b64": STANDARD.encode(public_key),
    }))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn checkpoints(development: bool) -> AuditCheckpoints {
        AuditCheckpoints::parse(
            &Value::Null,
            "audit_checkpoints",
            AUDIT_CHAIN,
            development,
            Arc::new(ProviderChain::new(Vec::new(), false)),
        )
        .unwrap()
    }

    fn section(v: Value) -> Result<AuditCheckpoints> {
        AuditCheckpoints::parse(
            &v,
            "audit_checkpoints",
            AUDIT_CHAIN,
            false,
            Arc::new(ProviderChain::new(Vec::new(), false)),
        )
    }

    #[test]
    fn trusted_keys_carry_statuses_and_chains() {
        let pk = STANDARD.encode([7u8; 1952]);
        let c = section(json!({ "trusted_keys": {
            "k1": pk,
            "k2": { "public_key_b64": pk, "status": "verify_decrypt_only", "chains": [ERASURE_CHAIN] },
            "k3": { "status": "destroyed" },
        }}))
        .unwrap();
        let t = c.trusted_keys();
        assert_eq!(t.get("k1").unwrap().status, TrustedKeyStatus::Active);
        assert!(t.get("k1").unwrap().covers(AUDIT_CHAIN));
        assert_eq!(
            t.get("k2").unwrap().status,
            TrustedKeyStatus::VerifyDecryptOnly
        );
        assert!(!t.get("k2").unwrap().covers(AUDIT_CHAIN));
        assert!(t.get("k3").unwrap().public_key.is_none());
        // Refused: an unknown status, a destroyed key with a public key, an unknown chain, a key
        // id with a space, an unknown field.
        for bad in [
            json!({ "k": { "public_key_b64": pk, "status": "retired" } }),
            json!({ "k": { "public_key_b64": pk, "status": "destroyed" } }),
            json!({ "k": { "public_key_b64": pk, "chains": ["other"] } }),
            json!({ "k": { "public_key_b64": pk, "chains": [] } }),
            json!({ "a key": pk }),
            json!({ "k": { "public_key_b64": pk, "note": "x" } }),
            json!({ "k": { "status": "active" } }),
        ] {
            let e = section(json!({ "trusted_keys": bad })).unwrap_err();
            assert_eq!(e.reason, "invalid_config", "{e}");
        }
    }

    #[test]
    fn an_erasure_key_is_not_trusted_for_the_audit_chain() {
        let (pk, other) = (STANDARD.encode([7u8; 1952]), STANDARD.encode([8u8; 1952]));
        let audit = |keys: Value| json!({ "trusted_keys": keys });
        let erasure = json!({ "trusted_keys": { "e1": pk } });
        // Refused: the same id, or the same public key under another id, trusted for the audit
        // chain (active or verify_decrypt_only).
        for bad in [
            json!({ "e1": other }),
            json!({ "a1": pk }),
            json!({ "a1": { "public_key_b64": pk, "status": "verify_decrypt_only" } }),
            json!({ "a1": { "public_key_b64": pk, "chains": [AUDIT_CHAIN] } }),
        ] {
            let e = AuditCheckpoints::check_separate(&audit(bad.clone()), &erasure).unwrap_err();
            assert_eq!(e.reason, "invalid_config", "{bad}");
            assert!(e.message.contains("e1"), "{e}");
        }
        // Accepted: limited to the erasure chain there, no longer verifying, or another key.
        for ok in [
            json!({ "a1": { "public_key_b64": pk, "chains": [ERASURE_CHAIN] } }),
            json!({ "a1": { "public_key_b64": pk, "status": "disabled" } }),
            json!({ "e1": { "public_key_b64": pk, "status": "compromised_revoked" } }),
            json!({ "a1": other }),
        ] {
            AuditCheckpoints::check_separate(&audit(ok.clone()), &erasure)
                .unwrap_or_else(|e| panic!("{ok}: {e}"));
        }
        // Through the configuration: refused when the deployment is read.
        let e = crate::Deployment::parse(
            &json!({"config_version": 1, "profile": "production", "service_name": "t",
                "database": {"kind": "postgresql", "env_prefix": "PQCA_T"},
                "audit_checkpoints": audit(json!({ "a1": pk })),
                "erasure_checkpoints": erasure})
            .to_string(),
        )
        .err()
        .unwrap();
        assert_eq!(e.reason, "invalid_config", "{e}");
    }

    fn aws_lc() -> Arc<ProviderChain> {
        Arc::new(ProviderChain::new(
            vec![Arc::new(
                pqc_agility_provider_aws_lc::AwsLcProvider::new().unwrap(),
            )],
            false,
        ))
    }

    const EVENT: &str = "0190f1a2-9000-7a02-8b03-0123456789ab";

    fn head(id: &str, count: u64) -> pqc_agility_core::checkpoint::CheckpointHead {
        pqc_agility_core::checkpoint::CheckpointHead {
            checkpoint_id: id.into(),
            event_count: count,
            last_row_hash: [7u8; 32],
            last_event_id: Some(EVENT.into()),
            created_datetime_epoch: 1_766_016_060_000_000,
        }
    }

    fn keys(id: &str, key: TrustedKey) -> TrustedKeys {
        let mut t = TrustedKeys::new();
        t.insert(id, key);
        t
    }

    fn with_status(public: &[u8], status: TrustedKeyStatus) -> TrustedKey {
        TrustedKey {
            public_key: (status != TrustedKeyStatus::Destroyed).then(|| public.to_vec()),
            status,
            chains: None,
        }
    }

    #[test]
    fn each_key_status_decides_what_its_checkpoints_do() {
        use pqc_agility_core::checkpoint::{
            CheckpointSigner, CheckpointVerdict, CheckpointWalk, KeyFileSigner, sign_checkpoint,
            verify_checkpoint,
        };
        let chain = aws_lc();
        let (signer, _file) = KeyFileSigner::generate(chain.clone()).unwrap();
        let (id, public) = (signer.key_id().to_owned(), signer.public_key().unwrap());
        let cp = sign_checkpoint(&signer, head("0190f1a2-9100-7c01-8d02-000000000001", 1)).unwrap();
        for (status, verified) in [
            (TrustedKeyStatus::Active, true),
            (TrustedKeyStatus::VerifyDecryptOnly, true),
        ] {
            let t = keys(&id, with_status(&public, status));
            assert_eq!(
                verify_checkpoint(&chain, &cp, &t).unwrap() == CheckpointVerdict::Verified,
                verified
            );
        }
        // Disabled: skipped, listed, and the walk does not check it.
        let disabled = keys(&id, with_status(&public, TrustedKeyStatus::Disabled));
        assert_eq!(
            verify_checkpoint(&chain, &cp, &disabled).unwrap(),
            CheckpointVerdict::Skipped
        );
        // Only skipped checkpoints: nothing was checked, which is refused, never passed.
        let e = CheckpointWalk::new(&chain, std::slice::from_ref(&cp), &disabled)
            .err()
            .unwrap();
        assert!(e.contains("no checkpoint was checked"), "{e}");
        // Beside a checked one, it is listed and the walk does not check it.
        let (other, _other_file) = KeyFileSigner::generate(chain.clone()).unwrap();
        let checked =
            sign_checkpoint(&other, head("0190f1a2-9100-7c01-8d02-000000000002", 1)).unwrap();
        let mut both = keys(&id, with_status(&public, TrustedKeyStatus::Disabled));
        both.insert(
            other.key_id(),
            with_status(&other.public_key().unwrap(), TrustedKeyStatus::Active),
        );
        let list = [cp.clone(), checked.clone()];
        let mut walk = CheckpointWalk::new(&chain, &list, &both).unwrap();
        walk.at(1, &checked.last_row_hash, checked.last_event_id.as_deref())
            .unwrap();
        let coverage = walk.finish(1).unwrap();
        assert_eq!(coverage.checkpoints_checked, 1);
        assert_eq!(coverage.checkpoints_skipped, vec![cp.checkpoint_id.clone()]);
        // A different checkpoint under a skipped checkpoint's id is refused, as for checked ones.
        let mut changed = cp.clone();
        changed.event_count = 2;
        let e = CheckpointWalk::new(&chain, &[cp.clone(), changed, checked], &both)
            .err()
            .unwrap();
        assert!(e.contains("two different checkpoints"), "{e}");
        // Compromised and destroyed keys fail, naming the key.
        for status in [
            TrustedKeyStatus::CompromisedRevoked,
            TrustedKeyStatus::Destroyed,
        ] {
            let e = verify_checkpoint(&chain, &cp, &keys(&id, with_status(&public, status)))
                .unwrap_err();
            assert!(e.contains(&id) && e.contains(status.as_str()), "{e}");
        }
        // A key trusted for the erasure chain only does not verify an audit checkpoint.
        let mut erasure_only = with_status(&public, TrustedKeyStatus::Active);
        erasure_only.chains = Some(vec![ERASURE_CHAIN.into()]);
        let e = verify_checkpoint(&chain, &cp, &keys(&id, erasure_only)).unwrap_err();
        assert!(e.contains("not trusted for the chain"), "{e}");
        // An unknown key fails.
        assert!(verify_checkpoint(&chain, &cp, &TrustedKeys::new()).is_err());
    }

    #[test]
    fn only_an_active_trusted_key_writes() {
        use pqc_agility_core::checkpoint::{CheckpointSigner, KeyFileSigner};
        let chain = aws_lc();
        let (signer, _file) = KeyFileSigner::generate(chain.clone()).unwrap();
        let (id, public) = (signer.key_id().to_owned(), signer.public_key().unwrap());
        // No trusted keys configured: writing is not checked (a host that only writes).
        TrustedKeys::new()
            .check_signer(AUDIT_CHAIN, &signer)
            .unwrap();
        let active = keys(&id, with_status(&public, TrustedKeyStatus::Active));
        active.check_signer(AUDIT_CHAIN, &signer).unwrap();
        active.check_signer(ERASURE_CHAIN, &signer).unwrap();
        let mut audit_only = with_status(&public, TrustedKeyStatus::Active);
        audit_only.chains = Some(vec![AUDIT_CHAIN.into()]);
        let refused = [
            (
                keys(
                    "sha256:other",
                    with_status(&public, TrustedKeyStatus::Active),
                ),
                AUDIT_CHAIN,
                "is not in trusted_keys",
            ),
            (
                keys(
                    &id,
                    with_status(&public, TrustedKeyStatus::VerifyDecryptOnly),
                ),
                AUDIT_CHAIN,
                "only an active key",
            ),
            (
                keys(&id, with_status(&public, TrustedKeyStatus::Disabled)),
                AUDIT_CHAIN,
                "only an active key",
            ),
            (
                keys(&id, audit_only),
                ERASURE_CHAIN,
                "not trusted for the chain",
            ),
            (
                keys(&id, with_status(&[1u8; 1952], TrustedKeyStatus::Active)),
                AUDIT_CHAIN,
                "another public key",
            ),
        ];
        for (t, chain_name, says) in refused {
            let e = t.check_signer(chain_name, &signer).unwrap_err();
            assert!(e.contains(says), "{e}");
        }
    }

    #[test]
    fn coverage_rules_and_copies() {
        use pqc_agility_core::checkpoint::{
            CheckpointCoverage, CheckpointSigner, CheckpointWalk, CoverageRule, KeyFileSigner,
            sign_checkpoint, stored_not_in_copies,
        };
        let chain = aws_lc();
        let (signer, _file) = KeyFileSigner::generate(chain.clone()).unwrap();
        let t = keys(
            signer.key_id(),
            TrustedKey::active(signer.public_key().unwrap()),
        );
        let a = sign_checkpoint(&signer, head("0190f1a2-9100-7c01-8d02-00000000000a", 2)).unwrap();
        let b = sign_checkpoint(&signer, head("0190f1a2-9100-7c01-8d02-00000000000b", 2)).unwrap();
        // A copy and its stored row count once; two checkpoints at one point count twice.
        let mut walk = CheckpointWalk::new(&chain, &[a.clone(), b.clone(), a.clone()], &t).unwrap();
        walk.at(1, &[1u8; 32], None).unwrap();
        walk.at(2, &[7u8; 32], Some(EVENT)).unwrap();
        let c = walk.finish(2).unwrap();
        assert_eq!((c.checkpoints_checked, c.covered_events), (2, 2));
        // Two different checkpoints under one id are refused.
        let mut forged = b.clone();
        forged.checkpoint_id = a.checkpoint_id.clone();
        assert!(CheckpointWalk::new(&chain, &[a.clone(), forged], &t).is_err());
        // The rule: too few checkpoints, or none far enough along, fails; the message says both.
        let rule = |min_checkpoints, min_covered_events| CoverageRule {
            min_checkpoints,
            min_covered_events,
        };
        c.require(rule(2, 2)).unwrap();
        let e = c.require(rule(3, 0)).unwrap_err();
        assert!(e.contains("2 checkpoint(s) checked, 3 required"), "{e}");
        let e = c.require(rule(0, 5)).unwrap_err();
        assert!(e.contains("cover 2 event(s), 5 required"), "{e}");
        let e = CheckpointCoverage::default()
            .require(rule(1, 0))
            .unwrap_err();
        assert!(e.contains("0 checkpoint(s)"), "{e}");
        // Stored checkpoints missing from the copies.
        assert_eq!(
            stored_not_in_copies(&[a.clone(), b.clone()], std::slice::from_ref(&a)),
            vec![b.checkpoint_id.clone()]
        );
    }

    #[test]
    fn the_json_form_is_read_strictly() {
        use pqc_agility_core::checkpoint::{AuditCheckpoint, KeyFileSigner, sign_checkpoint};
        let (signer, _file) = KeyFileSigner::generate(aws_lc()).unwrap();
        let cp = sign_checkpoint(&signer, head("0190f1a2-9100-7c01-8d02-000000000001", 3)).unwrap();
        let v = cp.to_json();
        assert_eq!(v["event_count"], json!(3), "a JSON integer");
        assert_eq!(v["last_event_id"], json!(EVENT));
        assert_eq!(AuditCheckpoint::from_json(&v).unwrap(), cp);
        let changed = |k: &str, value: Value| {
            let mut w = v.clone();
            w[k] = value;
            AuditCheckpoint::from_json(&w)
        };
        let removed = |k: &str| {
            let mut w = v.clone();
            w.as_object_mut().unwrap().remove(k);
            AuditCheckpoint::from_json(&w)
        };
        for (k, value, says) in [
            ("event_count", json!("3"), "event_count"),
            (
                "created_datetime_epoch",
                json!("1766016060000000"),
                "created_datetime_epoch",
            ),
            (
                "created_datetime_epoch",
                json!(1_766_016_060_000u64),
                "created_datetime_epoch",
            ),
            (
                "last_audit_event_id",
                json!(EVENT),
                "unknown key last_audit_event_id",
            ),
            ("checkpoint_id", json!("not-a-uuid"), "checkpoint_id"),
            ("chain_name", json!("other_chain"), "chain_name"),
            ("signer_key_id", json!("a key"), "signer_key_id"),
            ("signer_key_id", json!("k".repeat(513)), "signer_key_id"),
            (
                "signature_algorithm",
                json!("ML-DSA-44"),
                "signature_algorithm",
            ),
            ("last_event_id", json!(7), "last_event_id"),
            ("signature_b64", json!("A".repeat(8196)), "signature_b64"),
        ] {
            let e = changed(k, value).unwrap_err();
            assert!(e.contains(says), "{k}: {e}");
            assert!(
                !e.contains("not-a-uuid") && !e.contains("a key"),
                "no value repeated: {e}"
            );
        }
        assert!(removed("event_count").is_err());
        // An empty chain: last_event_id null; the key itself must be there.
        let mut empty = v.clone();
        empty["last_event_id"] = Value::Null;
        assert_eq!(
            AuditCheckpoint::from_json(&empty).unwrap().last_event_id,
            None
        );
        assert!(removed("last_event_id").is_err());
    }

    #[test]
    fn a_checkpoint_signer_with_tls12_is_in_the_inventory_and_the_warning_lines() {
        let deployment = |prefix: &str| {
            crate::Deployment::parse(&format!(
                r#"{{"config_version": 1, "profile": "production", "service_name": "t",
                    "database": {{"kind": "postgresql", "env_prefix": "{prefix}"}}}}"#
            ))
            .unwrap()
        };
        // TLS_MIN_VERSION=1.2 on the signer: recorded as accepting TLS 1.2, with a warning line.
        let d = deployment("PQCA_S12");
        note_signer_tls(&d, "PQCA_S12_SIGNER", true, Some(false));
        let noted = d.connections();
        assert_eq!(noted[0].connection, "checkpoint_signer");
        assert!(noted[0].allows_tls12(), "{noted:?}");
        let lines = d.tls12_warnings("erasure");
        assert!(
            lines.len() == 1
                && lines[0].contains("checkpoint_signer")
                && lines[0].contains("PQCA_S12_SIGNER"),
            "{lines:?}"
        );
        // Without the opt-out, production accepts TLS 1.3 only: recorded, no line.
        let d = deployment("PQCA_S13");
        note_signer_tls(&d, "PQCA_S13_SIGNER", true, None);
        assert!(!d.connections()[0].allows_tls12());
        assert!(d.tls12_warnings("erasure").is_empty());
        // A key file has no connection, and a signer whose settings are not in this host's
        // environment (a host that only verifies) is not noted.
        let d = deployment("PQCA_S14");
        let section = |signer: Value| json!({ "signer": signer });
        note_signer(
            &d,
            &section(
                json!({"kind": "vault_transit", "env_prefix": "PQCA_S14_ABSENT", "key": "transit/audit"}),
            ),
            "audit_checkpoints",
        );
        note_signer(
            &d,
            &section(json!({"kind": "key_file", "path": "/nonexistent/key.json"})),
            "audit_checkpoints",
        );
        assert!(d.connections().is_empty());
    }

    #[test]
    fn a_signer_that_accepts_tls12_is_named_in_a_warning_line() {
        let line = checkpoints(false)
            .tls12_line("PQCA_CKPT_KMS", Some(false))
            .unwrap();
        let v: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["pqca_warning"], "tls12_allowed");
        assert_eq!(v["part"], "checkpoints");
        assert_eq!(v["connection"], "checkpoint_signer");
        assert_eq!(v["env_prefix"], "PQCA_CKPT_KMS");
        // TLS 1.3 only, or the development profile: no line.
        assert!(checkpoints(false).tls12_line("P", Some(true)).is_none());
        assert!(checkpoints(true).tls12_line("P", Some(false)).is_none());
    }
}
