//! PQC Agility for Rust: the engine and the provisioning service built from a deployment
//! configuration file, the same file the Python and PHP packages read
//! (`spec/interfaces/schemas/deployment-config-v1.schema.json`).
//!
//! ```no_run
//! use pqc_agility::{Engine, FromConfig, Provisioning};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let config = std::fs::read_to_string("pqc-agility.json")?;
//! let engine = Engine::from_config(&config)?;
//! let provisioning = Provisioning::from_config(&config)?;
//! # let _ = (engine, provisioning);
//! # Ok(())
//! # }
//! ```
//!
//! The configuration is checked strictly: unknown keys are refused, and options this build does
//! not provide are refused by name rather than ignored. The production profile refuses a
//! database without TLS, plain HTTP to a key service, and the development secrets store.
//! Database credentials are read from the environment (`{prefix}_PASSWORD_FILE` or
//! `{prefix}_PASSWORD`), never from the configuration.
//!
//! The types of the core library are re-exported: [`Engine`], [`FieldContext`], [`Binding`],
//! and the provisioning requests.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use pqc_agility_core::chain::{ConnectionTls, ProviderChain, TlsOffer};
use pqc_agility_core::checkpoint::{AuditCheckpoint, CheckpointSigner};
use pqc_agility_core::engine::{
    FieldPolicyRepository, KeyMetadataRepository, SecretKeyStore, SecretKeyWriter, StoreError,
    SubjectPorts, SystemClock, WirePorts,
};
use pqc_agility_core::provider::CryptoProvider;
use pqc_agility_core::provisioning::{ProvisioningConfig, ProvisioningError, ProvisioningResult};
use serde_json::Value;

pub mod backends;
pub mod erasure;
pub mod rotation;

pub use pqc_agility_core;
pub use pqc_agility_core::cbom::CbomOptions;
pub use pqc_agility_core::checkpoint;

mod checkpoints;
pub use backends::{Backend, BackendMap};
pub use checkpoints::{AuditCheckpoints, generate_checkpoint_key};
pub use pqc_agility_core::crypto_core::{Binding, CryptoError, FieldContext, KeyStatus};
pub use pqc_agility_core::engine::{
    EncryptionPublicKey, Engine, PublicKeys, RotationBatch, RotationProgress, SignaturePublicKey,
    SubjectValueCount, ValidationCheck, ValidationReport,
};
pub use pqc_agility_core::provisioning::{
    ActionFilter, ActorContext, AssignmentSubject, CounterpartyKeyImport, EvaluationReport,
    FieldPolicySpec, KeyVersionRequest, TransitionAction, WirePolicySpec,
};
pub use pqc_agility_core::storage::StoredValue;

/// A configuration or setup error: a stable reason code (`invalid_config`, a store error kind's
/// reason such as `store_unavailable` or `store_refused`, or a provisioning reason) and a message
/// without secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    /// Reason code.
    pub reason: String,
    /// Description for logs.
    pub message: String,
}

impl Error {
    fn new(reason: &str, message: impl Into<String>) -> Self {
        Self {
            reason: reason.to_owned(),
            message: message.into(),
        }
    }

    fn config(message: impl Into<String>) -> Self {
        Self::new("invalid_config", message)
    }

    fn request(message: impl Into<String>) -> Self {
        Self::new("invalid_request", message)
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.reason, self.message)
    }
}

impl std::error::Error for Error {}

/// When this process last recorded each provider inventory (its database and what was observed).
/// The same inventory is written again only after an hour, as the database refreshes an unchanged
/// row at most hourly too; an engine opened for every request then costs no extra write.
static INVENTORY_RECORDED: Mutex<BTreeMap<String, Instant>> = Mutex::new(BTreeMap::new());
const INVENTORY_REFRESH: Duration = Duration::from_secs(3600);

/// Records the provider inventory unless this process recorded the same one within the hour. A
/// failure does not stop the engine, as the inventory is evidence and not a protection: it writes
/// one JSON line to standard error instead (`inventory_not_recorded`).
fn record_inventory_once(
    key: String,
    part: &str,
    write: impl FnOnce() -> std::result::Result<u64, StoreError>,
) {
    let now = Instant::now();
    let recent = INVENTORY_RECORDED.lock().is_ok_and(|m| {
        m.get(&key)
            .is_some_and(|t| now.saturating_duration_since(*t) < INVENTORY_REFRESH)
    });
    if recent {
        return;
    }
    match write() {
        Ok(_) => {
            if let Ok(mut m) = INVENTORY_RECORDED.lock() {
                if m.len() >= 1024 {
                    m.clear();
                }
                m.insert(key, now);
            }
        }
        Err(e) => {
            // A provisioning or erasure part warns once per process (it may be opened often);
            // the engine, opened once, warns on each failure.
            if part == "engine" || first_warning(part) {
                warn_line(&inventory_warning(part, &Error::from(e)));
            }
        }
    }
}

/// True the first time `part` asks in this process.
fn first_warning(part: &str) -> bool {
    static WARNED: Mutex<Vec<String>> = Mutex::new(Vec::new());
    WARNED.lock().is_ok_and(|mut w| {
        let new = !w.iter().any(|p| p == part);
        if new {
            w.push(part.to_owned());
        }
        new
    })
}

/// Records the provider inventory of a part that is not the engine (provisioning, erasure):
/// its providers and its connections, once an hour at most. Without a node name or service name
/// nothing is recorded, and one `inventory_not_recorded` line says why; the part still opens.
fn record_part_inventory(
    d: &Deployment,
    part: &str,
    database_key: &str,
    write: impl FnOnce(&pqc_agility_core::chain::InventoryContext<'_>) -> ProvisioningResult<u64>,
) {
    let context = (|| -> Result<(String, String, Arc<ProviderChain>)> {
        let service = d.service_name.clone().ok_or_else(|| {
            Error::config("service_name is required to record the provider inventory")
        })?;
        Ok((service, d.node_id()?, d.chain()?))
    })();
    let (service, node_id, chain) = match context {
        Ok(c) => c,
        Err(e) => {
            // Once per part and process: a service that opens parts often is not flooded.
            if first_warning(part) {
                warn_line(&inventory_warning(part, &e));
            }
            return;
        }
    };
    let registry: Vec<&str> = pqc_agility_core::policy::registry_algorithms().collect();
    let report = chain.check(&registry);
    let connections = d.connections();
    let key = format!(
        "{part}|{database_key}|{service}|{node_id}|{}|{}|{report:?}",
        d.language_runtime,
        ConnectionTls::list_json(&connections),
    );
    let ctx = pqc_agility_core::chain::InventoryContext {
        chain: &chain,
        report: &report,
        service_name: &service,
        node_id: &node_id,
        language_runtime: &d.language_runtime,
        connections: &connections,
    };
    record_inventory_once(key, part, || {
        write(&ctx).map_err(|e| match e {
            ProvisioningError::Store(s) => s,
            other => StoreError::invalid_input(other.to_string()),
        })
    });
}

/// How often a long-running engine records its inventory again (well within the evaluator's
/// default window of 7 days).
const INVENTORY_DAILY: Duration = Duration::from_secs(86_400);

/// A store that records the provider inventory (PostgreSQL or MySQL).
trait InventoryStore: Send + Sync {
    fn record(
        &self,
        chain: &ProviderChain,
        report: &pqc_agility_core::chain::CapabilityReport,
        service: &str,
        node_id: &str,
        runtime: &str,
        connections: &[ConnectionTls],
    ) -> std::result::Result<u64, StoreError>;
}

impl InventoryStore for pqc_agility_store_postgres::PgStore {
    fn record(
        &self,
        chain: &ProviderChain,
        report: &pqc_agility_core::chain::CapabilityReport,
        service: &str,
        node_id: &str,
        runtime: &str,
        connections: &[ConnectionTls],
    ) -> std::result::Result<u64, StoreError> {
        self.record_inventory(chain, report, service, node_id, runtime, connections)
    }
}

impl InventoryStore for pqc_agility_store_mysql::MySqlStore {
    fn record(
        &self,
        chain: &ProviderChain,
        report: &pqc_agility_core::chain::CapabilityReport,
        service: &str,
        node_id: &str,
        runtime: &str,
        connections: &[ConnectionTls],
    ) -> std::result::Result<u64, StoreError> {
        self.record_inventory(chain, report, service, node_id, runtime, connections)
    }
}

/// The engine's daily inventory refresh: the same write as at startup; a failure only warns.
fn inventory_refresh(
    store: Arc<dyn InventoryStore>,
    chain: &Arc<ProviderChain>,
    report: &pqc_agility_core::chain::CapabilityReport,
    service: &str,
    node_id: &str,
    d: &Deployment,
) -> Arc<dyn Fn() + Send + Sync> {
    let (chain, report, service, node_id) = (
        chain.clone(),
        report.clone(),
        service.to_owned(),
        node_id.to_owned(),
    );
    let (runtime, connections) = (d.language_runtime.clone(), d.connections());
    Arc::new(move || {
        if let Err(e) = store.record(&chain, &report, &service, &node_id, &runtime, &connections) {
            warn_line(&inventory_warning("engine", &Error::from(e)));
        }
    })
}

/// The `inventory_not_recorded` line: the reason code and the store's message (no secrets).
fn inventory_warning(part: &str, e: &Error) -> String {
    serde_json::json!({
        "pqca_warning": "inventory_not_recorded",
        "part": part,
        "reason": e.reason,
        "message": format!("the provider inventory was not recorded: {}", e.message),
    })
    .to_string()
}

/// The `tls12_allowed` warning line of one connection.
pub(crate) fn tls12_warning_line(part: &str, connection: &str, env_prefix: &str) -> String {
    serde_json::json!({
        "pqca_warning": "tls12_allowed",
        "part": part,
        "connection": connection,
        "env_prefix": env_prefix,
        "message": format!(
            "{env_prefix}_TLS_MIN_VERSION=1.2: this connection accepts TLS 1.2, which has no post-quantum key exchange"
        ),
    })
    .to_string()
}

/// Writes one line to standard error (the application's logs, Twelve-Factor). A closed or broken
/// standard error is ignored: a warning must never stop a part from opening.
fn warn_line(line: &str) {
    use std::io::Write as _;
    if writeln!(std::io::stderr().lock(), "{line}").is_err() {
        // Nothing else can be done with a warning that cannot be written.
    }
}

/// Unicode format characters (category Cf), such as bidirectional overrides and zero-width
/// characters: refused, like control characters, in names that reach logs and the CBOM.
fn is_format_char(c: char) -> bool {
    matches!(
        u32::from(c),
        0xAD | 0x600..=0x605
            | 0x61C
            | 0x6DD
            | 0x70F
            | 0x890..=0x891
            | 0x8E2
            | 0x180E
            | 0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x2064
            | 0x2066..=0x206F
            | 0xFEFF
            | 0xFFF9..=0xFFFB
            | 0x110BD
            | 0x110CD
            | 0x13430..=0x1343F
            | 0x1BCA0..=0x1BCA3
            | 0x1D173..=0x1D17A
            | 0xE0001
            | 0xE0020..=0xE007F
    )
}

/// A name for logs and the CBOM: trimmed, 1 to `max` characters, no control or format characters.
fn clean_name(v: &str, max: usize) -> Option<String> {
    let v = v.trim();
    (!v.is_empty()
        && v.chars().count() <= max
        && !v.chars().any(|c| c.is_control() || is_format_char(c)))
    .then(|| v.to_owned())
}

/// A PostgreSQL pool for a database created from this library's schema series.
fn pg_pool(
    cfg: &pqc_agility_store_postgres::PgConfig,
) -> Result<pqc_agility_store_postgres::PgPool> {
    let pool = cfg.pool()?;
    let found = pqc_agility_store_postgres::schema_series(&pool, &cfg.keys_schema)?;
    pqc_agility_core::check_schema_series(&found).map_err(Error::config)?;
    Ok(pool)
}

/// A MySQL or MariaDB pool for a database created from this library's schema series.
fn mysql_pool(
    cfg: &pqc_agility_store_mysql::MySqlConfig,
) -> Result<pqc_agility_store_mysql::MySqlPool> {
    let pool = cfg.pool()?;
    let found = pqc_agility_store_mysql::schema_series(&pool, &cfg.keys_schema)?;
    pqc_agility_core::check_schema_series(&found).map_err(Error::config)?;
    Ok(pool)
}

/// Why an engine cannot read the key change marks at open. Only a missing table or column
/// points to the schema upgrade; a connection, login or TLS failure keeps its own reason, so a
/// wrong password is not reported as a missing upgrade.
fn change_marks_error(e: &StoreError) -> Error {
    use pqc_agility_core::crypto_core::StoreDetail;
    use pqc_agility_core::engine::StoreErrorKind;
    let code = match e.detail() {
        Some(StoreDetail::Database { code: Some(c), .. }) => Some(c),
        _ => None,
    };
    if code.is_some_and(|c| matches!(c.as_str(), "42P01" | "42S02" | "42703" | "42S22")) {
        return Error::config(format!(
            "the key change check cannot read its marks ({}): the database was not created \
             from the 0.2.0 schema (0.2.0 needs a new database), or set \
             cache.key_change_check to \"off\"",
            e.message()
        ));
    }
    if e.kind() == StoreErrorKind::InvalidInput && code.is_none() {
        // A store that does not report key changes says what to set.
        return Error::config(e.message());
    }
    Error::new(
        e.kind().reason().as_str(),
        format!(
            "the engine cannot read the database at open ({}): check the connection settings \
             (host, port, user, password, TLS)",
            e.message()
        ),
    )
}

impl From<StoreError> for Error {
    fn from(e: StoreError) -> Self {
        Self::new(e.kind().reason().as_str(), e.message())
    }
}

impl From<ProvisioningError> for Error {
    fn from(e: ProvisioningError) -> Self {
        let reason = match &e {
            ProvisioningError::Invalid(_) => "invalid_request",
            ProvisioningError::NotFound(_) => "not_found",
            ProvisioningError::Transition(_) => "transition_not_allowed",
            ProvisioningError::SameActor => "same_actor",
            ProvisioningError::Algorithm(_) => "algorithm_not_allowed",
            ProvisioningError::Policy(_) => "policy_refused",
            ProvisioningError::Store(s) => s.kind().reason().as_str(),
            ProvisioningError::NotConfigured(_) => "invalid_config",
        };
        Self::new(reason, e.to_string())
    }
}

/// Result type of this crate.
pub type Result<T> = std::result::Result<T, Error>;

// ----------------------------------------------------------------------------- JSON helpers

fn parse(json: &str) -> Result<Value> {
    if json.len() > pqc_agility_core::limits::MAX_WIRE_ENVELOPE {
        return Err(Error::request("request too large"));
    }
    pqc_agility_core::json::from_str_strict(json).map_err(|e| match e {
        pqc_agility_core::json::StrictJsonError::DuplicateKey => {
            Error::request("a name appears twice in one object of the request")
        }
        pqc_agility_core::json::StrictJsonError::Syntax => Error::request("request is not JSON"),
    })
}

fn str_field<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
    v.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| Error::request(format!("{key} is required")))
}

fn opt_str<'a>(v: &'a Value, key: &str) -> Result<Option<&'a str>> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(Error::request(format!("{key} must be a string"))),
    }
}

fn opt_u32(v: &Value, key: &str) -> Result<Option<u32>> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(n) => n
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .map(Some)
            .ok_or_else(|| Error::request(format!("{key} must be an unsigned integer"))),
    }
}

fn bool_field(v: &Value, key: &str, default: bool) -> Result<bool> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(Error::request(format!("{key} must be a boolean"))),
    }
}

fn strings(v: &Value, key: &str) -> Result<Vec<String>> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(a)) => a
            .iter()
            .map(|x| {
                x.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| Error::request(format!("{key} must hold strings")))
            })
            .collect(),
        Some(_) => Err(Error::request(format!("{key} must be an array"))),
    }
}

// ----------------------------------------------------------------------------- configuration

fn only_keys(v: &Value, section: &str, allowed: &[&str]) -> Result<()> {
    match v {
        Value::Object(m) => {
            if let Some(k) = m.keys().find(|k| !allowed.contains(&k.as_str())) {
                return Err(Error::config(format!("{section}: unknown key {k}")));
            }
            Ok(())
        }
        Value::Null => Ok(()),
        _ => Err(Error::config(format!("{section} must be an object"))),
    }
}

fn cfg<T>(r: Result<T>) -> Result<T> {
    r.map_err(|e| Error::config(e.message))
}

/// `[A-Z][A-Z0-9_]{0,47}`: environment variable prefixes.
fn env_prefix(v: &Value, section: &str) -> Result<String> {
    let p = cfg(str_field(v, "env_prefix"))?;
    let ok = p.len() <= 48
        && p.bytes().next().is_some_and(|b| b.is_ascii_uppercase())
        && p.bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
    if !ok {
        return Err(Error::config(format!("{section}.env_prefix is invalid")));
    }
    Ok(p.to_owned())
}

/// A database adapter the C ABI provides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DatabaseKind {
    Postgres,
    /// MySQL 8.4 and MariaDB 12.3 LTS share one adapter.
    MySql,
}

/// Where key material is stored.
#[derive(Debug, Clone)]
enum Secrets {
    /// The development table (schema name); development profile only.
    DevDatabase(String),
    /// HashiCorp Vault / OpenBao KV version 2.
    VaultKv {
        env_prefix: String,
        mount: Option<String>,
        path_prefix: Option<String>,
    },
    /// AWS Secrets Manager.
    AwsSecretsManager {
        env_prefix: String,
        name_prefix: String,
    },
    /// No `secrets` section: allowed for the provisioning part (policy administration; it then
    /// refuses to write or destroy key material) and the erasure part; the engine refuses it.
    NotConfigured,
}

/// Both secrets-store ports of an external store (reading for the engine, writing for
/// provisioning).
type ExternalStore = (Arc<dyn SecretKeyStore>, Arc<dyn SecretKeyWriter>);

fn kv_path(v: &Value, key: &str) -> Result<Option<String>> {
    match cfg(opt_str(v, key))? {
        None => Ok(None),
        Some(p)
            if !p.is_empty()
                && p.len() <= 128
                && p.split('/').all(|s| {
                    !s.is_empty()
                        && s != "."
                        && s != ".."
                        && s.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                }) =>
        {
            Ok(Some(p.to_owned()))
        }
        Some(_) => Err(Error::config(format!("secrets.{key} is invalid"))),
    }
}

/// The `crypto` section. In Rust the core is the native backend; through the C ABI the language
/// package serves `native` ([`backends`]).
#[derive(Debug, Clone)]
pub struct CryptoSettings {
    backends: backends::BackendSettings,
    core_providers: Vec<String>,
    required_algorithms: Vec<String>,
    require_validated_module: bool,
}

impl CryptoSettings {
    /// Reads the `crypto` section of a configuration document (parsed JSON).
    pub fn parse(c: &Value) -> Result<Self> {
        let crypto = c.get("crypto").cloned().unwrap_or(Value::Null);
        only_keys(
            &crypto,
            "crypto",
            &[
                "backend",
                "provider_order",
                "algorithm_backends",
                "core_providers",
                "required_algorithms",
                "require_validated_module",
            ],
        )?;
        let backends =
            backends::BackendSettings::parse(&crypto, backends::env_backend().as_deref())?;
        let mut core_providers = cfg(strings(&crypto, "core_providers"))?;
        if crypto.get("core_providers").is_none() {
            core_providers = vec!["aws-lc".to_owned(), "rustcrypto".to_owned()];
        }
        if core_providers.is_empty() {
            return Err(Error::config("crypto.core_providers must not be empty"));
        }

        Ok(Self {
            backends,
            core_providers,
            required_algorithms: cfg(strings(&crypto, "required_algorithms"))?,
            require_validated_module: cfg(bool_field(&crypto, "require_validated_module", false))?,
        })
    }

    /// Which backend and provider run each algorithm, over `chain` (this configuration's
    /// [`Self::chain`]).
    pub fn backend_map(&self, chain: &ProviderChain) -> Result<backends::BackendMap> {
        backends::BackendMap::build(&self.backends, chain, self.require_validated_module)
    }

    /// The provider chain, with the startup capability check (Section 6.1).
    pub fn chain(&self) -> Result<Arc<ProviderChain>> {
        let mut providers: Vec<Arc<dyn CryptoProvider>> = Vec::new();
        for n in &self.core_providers {
            providers.push(match n.as_str() {
                "aws-lc" => Arc::new(
                    pqc_agility_provider_aws_lc::AwsLcProvider::new()
                        .map_err(|_| Error::config("aws-lc provider unavailable"))?,
                ),
                "rustcrypto" => {
                    Arc::new(pqc_agility_provider_rustcrypto::RustCryptoProvider::new())
                }
                "openssl" => {
                    return Err(Error::config(
                        "crypto.core_providers openssl is not available in this build",
                    ));
                }
                other => {
                    return Err(Error::config(format!(
                        "crypto.core_providers: unknown provider {other}"
                    )));
                }
            });
        }
        let chain = ProviderChain::new(providers, self.require_validated_module);
        // Fail closed on backend settings that cannot be served (Section 6.4).
        self.backend_map(&chain)?;
        if !self.required_algorithms.is_empty() {
            let refs: Vec<&str> = self
                .required_algorithms
                .iter()
                .map(String::as_str)
                .collect();
            let report = chain.check(&refs);
            if !report.is_complete() {
                let missing: Vec<&str> =
                    report.unresolved.iter().map(|(a, _)| a.as_str()).collect();
                return Err(Error::config(format!(
                    "no installed provider serves {}",
                    missing.join(", ")
                )));
            }
        }
        Ok(Arc::new(chain))
    }
}

/// Which backend and provider run each algorithm for a deployment configuration (the same for
/// the engine, provisioning, erasure and a core built from it): reads only its `crypto` section.
pub fn backend_map(config_json: &str) -> Result<BackendMap> {
    let c: Value = serde_json::from_str(config_json)
        .map_err(|_| Error::config("the configuration is not valid JSON"))?;
    let settings = CryptoSettings::parse(&c)?;
    let chain = settings.chain()?;
    settings.backend_map(&chain)
}

/// A store adapter that implements the Mode C and wire ports (PostgreSQL and MySQL stores).
trait StorePorts: Send + Sync {
    fn subject_keys(
        self: Arc<Self>,
    ) -> Arc<dyn pqc_agility_core::subject::DataSubjectKeyRepository>;
    fn counterparties(self: Arc<Self>)
    -> Arc<dyn pqc_agility_core::engine::CounterpartyRepository>;
    fn wire_policies(
        self: Arc<Self>,
    ) -> Arc<dyn pqc_agility_core::engine::WireChannelPolicyRepository>;
    fn replay(self: Arc<Self>) -> Arc<dyn pqc_agility_core::engine::ReplayGuardStore>;
}

macro_rules! store_ports {
    ($t:ty) => {
        impl StorePorts for $t {
            fn subject_keys(
                self: Arc<Self>,
            ) -> Arc<dyn pqc_agility_core::subject::DataSubjectKeyRepository> {
                self
            }
            fn counterparties(
                self: Arc<Self>,
            ) -> Arc<dyn pqc_agility_core::engine::CounterpartyRepository> {
                self
            }
            fn wire_policies(
                self: Arc<Self>,
            ) -> Arc<dyn pqc_agility_core::engine::WireChannelPolicyRepository> {
                self
            }
            fn replay(self: Arc<Self>) -> Arc<dyn pqc_agility_core::engine::ReplayGuardStore> {
                self
            }
        }
    };
}
store_ports!(pqc_agility_store_postgres::PgStore);
store_ports!(pqc_agility_store_mysql::MySqlStore);

/// Key-encryption keys for Mode C subject keys.
#[derive(Debug, Clone)]
enum KeyWrapping {
    /// KEK from the secrets store, used in process.
    Local,
    /// Vault / OpenBao Transit (`env_prefix`).
    VaultTransit(String),
    /// AWS KMS (`env_prefix`).
    AwsKms(String),
}

/// The deployment configuration (`spec/interfaces/schemas/deployment-config-v1.schema.json`),
/// checked strictly: unknown keys are refused, and options this build does not provide are
/// refused by name rather than ignored.
#[derive(Debug, Clone)]
struct Deployment {
    development: bool,
    service_name: Option<String>,
    crypto: CryptoSettings,
    database: DatabaseKind,
    database_prefix: String,
    /// `vault_dynamic`: (env_prefix, mount, role) of the database secrets engine.
    database_credentials: Option<(String, String, String)>,
    secrets: Secrets,
    key_wrapping: KeyWrapping,
    key_ttl_seconds: u64,
    /// `cache.key_change_check`: `true` (the default, `"every_operation"`) checks for key changes
    /// before every operation; `false` (`"off"`) leaves the check off.
    key_change_check: bool,
    /// `cache.key_ttl_seconds_by_label`: key time limits per label, overriding `key_ttl_seconds`.
    key_ttl_by_label: Vec<(String, u64)>,
    accept_v1_subject_values: bool,
    audit_checkpoints: Value,
    /// `erasure_checkpoints`: the erasure chain's own signer and trusted keys, if present.
    erasure_checkpoints: Option<Value>,
    /// `time_zone`: the IANA zone in which calendar dates are reckoned, for erasure and for the
    /// policy checks on new key versions (none: UTC, with one day of tolerance in the erasure
    /// future-day refusal). Stored times stay UTC.
    time_zone: Option<pqc_agility_core::retention::TimeZone>,
    /// `erasure.allow_simulated_dates`: allows erasure as of a later date (tests only; off by
    /// default).
    erasure_allow_simulated_dates: bool,
    provisioning: Value,
    /// The language and runtime of the part, for the provider inventory (set by each language
    /// package; `Rust` otherwise).
    language_runtime: String,
    /// The outbound connections built so far and the TLS each accepts.
    connections: std::cell::RefCell<Vec<ConnectionTls>>,
}

/// What rustls with the aws-lc-rs provider (the TLS of every connection the library opens)
/// offers: TLS 1.3 only, or TLS 1.3 and 1.2.
fn tls_offers(tls13_only: bool) -> Vec<TlsOffer> {
    use rustls::crypto::SupportedKxGroup;
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let mut versions = vec![("1.3", rustls::ProtocolVersion::TLSv1_3)];
    if !tls13_only {
        versions.push(("1.2", rustls::ProtocolVersion::TLSv1_2));
    }
    versions
        .into_iter()
        .map(|(name, version)| {
            let cipher_suites = provider
                .cipher_suites
                .iter()
                .filter(|cs| {
                    use rustls::{ProtocolVersion as V, SupportedCipherSuite as S};
                    matches!(
                        (cs, version),
                        (S::Tls13(_), V::TLSv1_3) | (S::Tls12(_), V::TLSv1_2)
                    )
                })
                .filter_map(|cs| cs.suite().as_str())
                .map(|n| n.replacen("TLS13_", "TLS_", 1))
                .collect();
            let key_exchange_groups = provider
                .kx_groups
                .iter()
                .filter(|g| SupportedKxGroup::usable_for_version(**g, version))
                .filter_map(|g| g.name().as_str())
                .map(str::to_owned)
                .collect();
            TlsOffer {
                version: name.to_owned(),
                cipher_suites,
                key_exchange_groups,
            }
        })
        .collect()
}

impl Deployment {
    /// Notes a connection as it is built: TLS 1.3 only when `tls13_only` is `Some(true)`, TLS 1.3
    /// and 1.2 otherwise, none without TLS.
    fn note(&self, connection: &str, env_prefix: &str, uses_tls: bool, tls13_only: Option<bool>) {
        self.connections.borrow_mut().push(ConnectionTls {
            connection: connection.to_owned(),
            env_prefix: env_prefix.to_owned(),
            tls: if uses_tls {
                tls_offers(tls13_only == Some(true))
            } else {
                Vec::new()
            },
        });
    }

    /// The connections noted so far.
    fn connections(&self) -> Vec<ConnectionTls> {
        self.connections.borrow().clone()
    }

    /// In the production profile, one JSON line for each connection that accepts TLS 1.2
    /// (`<prefix>_TLS_MIN_VERSION=1.2`); none in the development profile.
    fn tls12_warnings(&self, part: &str) -> Vec<String> {
        if self.development {
            return Vec::new();
        }
        self.connections
            .borrow()
            .iter()
            .filter(|c| c.allows_tls12())
            .map(|c| tls12_warning_line(part, &c.connection, &c.env_prefix))
            .collect()
    }

    /// Writes [`Self::tls12_warnings`] to standard error, so the opt-out stays visible in the logs.
    fn warn_tls12(&self, part: &str) {
        for line in self.tls12_warnings(part) {
            warn_line(&line);
        }
    }

    /// The `time_zone_not_set` line: without `time_zone`, calendar dates (erasure days, policy
    /// dates) are UTC dates, and the future-day refusal allows one day.
    fn time_zone_warning(&self, part: &str) -> Option<String> {
        self.time_zone.is_none().then(|| {
            serde_json::json!({
                "pqca_warning": "time_zone_not_set",
                "part": part,
                "message": "time_zone is not set: calendar dates are UTC dates, and a date one day \
            ahead of UTC is still accepted; set time_zone to the IANA zone the dates are meant in",
            })
            .to_string()
        })
    }

    fn warn_time_zone(&self, part: &str) {
        if let Some(line) = self.time_zone_warning(part) {
            warn_line(&line);
        }
    }

    /// The name of this node in the provider inventory: `<database prefix>_NODE_ID`, else
    /// `HOSTNAME`, else `COMPUTERNAME`, else the Linux host name. Refused in the production
    /// profile when none is set; `development` in the development profile.
    fn node_id(&self) -> Result<String> {
        let valid = |v: String| clean_name(&v, 200);
        let named = format!("{}_NODE_ID", self.database_prefix);
        if let Ok(v) = std::env::var(&named) {
            return valid(v)
                .ok_or_else(|| Error::new("invalid_input", format!("{named} is invalid")));
        }
        let found = ["HOSTNAME", "COMPUTERNAME"]
            .iter()
            .find_map(|n| std::env::var(n).ok().and_then(valid))
            .or_else(|| {
                std::fs::read_to_string("/proc/sys/kernel/hostname")
                    .ok()
                    .and_then(valid)
            });
        match found {
            Some(v) => Ok(v),
            None if self.development => Ok("development".to_owned()),
            None => Err(Error::new(
                "invalid_input",
                format!("set {named}: the node name for the provider inventory"),
            )),
        }
    }

    fn parse(config_json: &str) -> Result<Self> {
        let c = parse(config_json).map_err(|_| Error::config("config is not JSON"))?;
        only_keys(
            &c,
            "config",
            &[
                "config_version",
                "profile",
                "service_name",
                "crypto",
                "io",
                "database",
                "secrets",
                "key_wrapping",
                "cache",
                "subject_values",
                "audit_checkpoints",
                "erasure_checkpoints",
                "erasure",
                "provisioning",
                "language_runtime",
                "time_zone",
            ],
        )?;
        if c.get("config_version").and_then(Value::as_u64) != Some(1) {
            return Err(Error::config("config_version must be 1"));
        }
        let development = match cfg(str_field(&c, "profile"))? {
            "development" => true,
            "production" => false,
            _ => {
                return Err(Error::config("profile must be development or production"));
            }
        };

        let crypto = CryptoSettings::parse(&c)?;

        // io: the engine form performs I/O with the Rust adapters.
        match cfg(opt_str(&c, "io"))? {
            None | Some("rust") => {}
            Some("native") => {
                return Err(Error::config(
                    "io native performs I/O in the host: use the sans-I/O core handle (pqca_core_open)",
                ));
            }
            Some(other) => return Err(Error::config(format!("io {other}"))),
        }

        let db = c
            .get("database")
            .ok_or_else(|| Error::config("database is required"))?;
        only_keys(
            db,
            "database",
            &["kind", "env_prefix", "authentication", "credentials"],
        )?;
        let database = match cfg(str_field(db, "kind"))? {
            "postgresql" => DatabaseKind::Postgres,
            "mysql" | "mariadb" => DatabaseKind::MySql,
            other => return Err(Error::config(format!("database.kind {other}"))),
        };
        let database_credentials = match cfg(opt_str(db, "authentication"))? {
            None | Some("password") => {
                if db.get("credentials").is_some() {
                    return Err(Error::config(
                        "database.credentials is only used with vault_dynamic",
                    ));
                }
                None
            }
            Some("vault_dynamic") => {
                let cr = db
                    .get("credentials")
                    .ok_or_else(|| Error::config("database.credentials is required"))?;
                only_keys(cr, "database.credentials", &["env_prefix", "mount", "role"])?;
                let role = cfg(str_field(cr, "role"))?;
                if role.is_empty()
                    || role.len() > 128
                    || !role
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
                {
                    return Err(Error::config("database.credentials.role is invalid"));
                }
                Some((
                    env_prefix(cr, "database.credentials")?,
                    kv_path(cr, "mount")?.unwrap_or_else(|| "database".into()),
                    role.to_owned(),
                ))
            }
            Some(other) => {
                return Err(Error::config(format!(
                    "database.authentication {other} is not available in this build"
                )));
            }
        };
        let database_prefix = env_prefix(db, "database")?;

        let secrets = match c.get("secrets") {
            // Only the provisioning and erasure parts may run without one; the engine refuses.
            None => Secrets::NotConfigured,
            Some(secrets) => match cfg(str_field(secrets, "kind"))? {
                "dev_database" => {
                    only_keys(secrets, "secrets", &["kind", "schema"])?;
                    if !development {
                        return Err(Error::config(
                            "the development secret store requires \"profile\": \"development\"",
                        ));
                    }
                    let schema = cfg(opt_str(secrets, "schema"))?.unwrap_or("security_keys_dev");
                    ident_check(schema)?;
                    Secrets::DevDatabase(schema.to_owned())
                }
                "vault_kv" => {
                    only_keys(
                        secrets,
                        "secrets",
                        &["kind", "env_prefix", "mount", "path_prefix"],
                    )?;
                    Secrets::VaultKv {
                        env_prefix: env_prefix(secrets, "secrets")?,
                        mount: kv_path(secrets, "mount")?,
                        path_prefix: kv_path(secrets, "path_prefix")?,
                    }
                }
                "aws_secrets_manager" => {
                    only_keys(secrets, "secrets", &["kind", "env_prefix", "name_prefix"])?;
                    let name_prefix =
                        cfg(opt_str(secrets, "name_prefix"))?.unwrap_or("pqc-agility/");
                    let ok = !name_prefix.is_empty()
                        && name_prefix.len() <= 128
                        && name_prefix.bytes().all(|b| {
                            b.is_ascii_alphanumeric()
                                || matches!(b, b'/' | b'_' | b'+' | b'=' | b'.' | b'@' | b'-')
                        });
                    if !ok {
                        return Err(Error::config("secrets.name_prefix is invalid"));
                    }
                    Secrets::AwsSecretsManager {
                        env_prefix: env_prefix(secrets, "secrets")?,
                        name_prefix: name_prefix.to_owned(),
                    }
                }
                other => return Err(Error::config(format!("secrets.kind {other}"))),
            },
        };

        let kw = c.get("key_wrapping").cloned().unwrap_or(Value::Null);
        let key_wrapping = if kw.is_null() {
            KeyWrapping::Local
        } else {
            match cfg(str_field(&kw, "kind"))? {
                "local" => {
                    only_keys(&kw, "key_wrapping", &["kind"])?;
                    KeyWrapping::Local
                }
                "vault_transit" => {
                    only_keys(&kw, "key_wrapping", &["kind", "env_prefix"])?;
                    KeyWrapping::VaultTransit(env_prefix(&kw, "key_wrapping")?)
                }
                "aws_kms" => {
                    only_keys(&kw, "key_wrapping", &["kind", "env_prefix"])?;
                    KeyWrapping::AwsKms(env_prefix(&kw, "key_wrapping")?)
                }
                other => return Err(Error::config(format!("key_wrapping.kind {other}"))),
            }
        };

        let cache = c.get("cache").cloned().unwrap_or(Value::Null);
        only_keys(
            &cache,
            "cache",
            &[
                "key_ttl_seconds",
                "key_ttl_seconds_by_label",
                "key_change_check",
            ],
        )?;
        let key_ttl_seconds = match cache.get("key_ttl_seconds") {
            None | Some(Value::Null) => 300,
            Some(n) => n
                .as_u64()
                .filter(|n| *n <= 86_400)
                .ok_or_else(|| Error::config("cache.key_ttl_seconds must be 0 to 86400"))?,
        };
        let key_change_check = match cache.get("key_change_check") {
            None | Some(Value::Null) => true,
            Some(v) => match v.as_str() {
                Some("every_operation") => true,
                Some("off") => false,
                _ => {
                    return Err(Error::config(
                        "cache.key_change_check must be \"every_operation\" or \"off\"",
                    ));
                }
            },
        };
        let key_ttl_by_label = match cache.get("key_ttl_seconds_by_label") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Object(m)) => m
                .iter()
                .map(|(label, n)| {
                    n.as_u64()
                        .filter(|n| *n <= 86_400 && !label.is_empty())
                        .map(|n| (label.clone(), n))
                        .ok_or_else(|| {
                            Error::config(
                                "cache.key_ttl_seconds_by_label maps key labels to 0 to 86400 seconds",
                            )
                        })
                })
                .collect::<Result<_>>()?,
            Some(_) => {
                return Err(Error::config(
                    "cache.key_ttl_seconds_by_label maps key labels to 0 to 86400 seconds",
                ));
            }
        };

        let subject_values = c.get("subject_values").cloned().unwrap_or(Value::Null);
        only_keys(&subject_values, "subject_values", &["accept_v1"])?;
        let accept_v1_subject_values = cfg(bool_field(&subject_values, "accept_v1", true))?;
        let audit_checkpoints = c.get("audit_checkpoints").cloned().unwrap_or(Value::Null);
        AuditCheckpoints::check(&audit_checkpoints, "audit_checkpoints")?;
        let erasure_checkpoints = c
            .get("erasure_checkpoints")
            .filter(|v| !v.is_null())
            .cloned();
        if let Some(section) = &erasure_checkpoints {
            AuditCheckpoints::check(section, "erasure_checkpoints")?;
            AuditCheckpoints::check_separate(&audit_checkpoints, section)?;
        }
        let erasure = c.get("erasure").cloned().unwrap_or(Value::Null);
        only_keys(&erasure, "erasure", &["allow_simulated_dates"])?;
        let erasure_allow_simulated_dates = bool_field(&erasure, "allow_simulated_dates", false)
            .map_err(|_| Error::config("erasure.allow_simulated_dates must be true or false"))?;
        if erasure_allow_simulated_dates && !development {
            return Err(Error::config(
                "erasure.allow_simulated_dates is refused in the production profile: it is for tests that move time forward",
            ));
        }
        let time_zone = cfg(opt_str(&c, "time_zone"))?
            .map(|name| {
                pqc_agility_core::retention::TimeZone::parse(name)
                    .map_err(|e| Error::config(format!("time_zone: {e}")))
            })
            .transpose()?;

        let language_runtime = match cfg(opt_str(&c, "language_runtime"))? {
            None => "Rust".to_owned(),
            Some(v) => {
                clean_name(v, 100).ok_or_else(|| Error::config("language_runtime is invalid"))?
            }
        };

        let provisioning = c.get("provisioning").cloned().unwrap_or(Value::Null);
        only_keys(
            &provisioning,
            "provisioning",
            &[
                "enforce_policy",
                "allow_key_destruction",
                "inventory_window_days",
            ],
        )?;

        Ok(Self {
            development,
            service_name: cfg(opt_str(&c, "service_name"))?.map(str::to_owned),
            crypto,
            database,
            database_prefix,
            database_credentials,
            secrets,
            key_wrapping,
            key_ttl_seconds,
            key_change_check,
            key_ttl_by_label,
            accept_v1_subject_values,
            audit_checkpoints,
            erasure_checkpoints,
            time_zone,
            erasure_allow_simulated_dates,
            provisioning,
            language_runtime,
            connections: std::cell::RefCell::new(Vec::new()),
        })
    }

    /// The key-encryption-key adapter for Mode C subject keys when it is a key service (Transit
    /// or KMS); `None` for local wrapping, which needs the secrets store. Built before any
    /// database connection, so its configuration errors are reported first.
    fn remote_key_wrapper(
        &self,
        chain: &Arc<ProviderChain>,
    ) -> Result<Option<Arc<dyn pqc_agility_core::subject::KeyWrapper>>> {
        Ok(Some(match &self.key_wrapping {
            KeyWrapping::Local => return Ok(None),
            KeyWrapping::VaultTransit(prefix) => {
                let vault = |e: pqc_agility_secrets_vault::VaultError| {
                    Error::config(format!("key_wrapping ({prefix}): {e}"))
                };
                let mut server =
                    pqc_agility_secrets_vault::VaultConfig::from_env(prefix).map_err(vault)?;
                self.production_tls13(&mut server.tls13_only);
                if !self.development && server.allow_plain_http {
                    return Err(Error::config(
                        "key_wrapping: plain HTTP is refused in the production profile",
                    ));
                }
                self.note(
                    "key_wrapping",
                    prefix,
                    !server.address.starts_with("http://"),
                    server.tls13_only,
                );
                let token = pqc_agility_secrets_vault::token_from_env(prefix).map_err(vault)?;
                Arc::new(
                    pqc_agility_keywrap_transit::TransitKeyWrapper::new(
                        &server,
                        token,
                        chain.clone(),
                    )
                    .map_err(|e| Error::config(format!("key_wrapping ({prefix}): {e}")))?,
                )
            }
            KeyWrapping::AwsKms(prefix) => {
                let kms = |e: pqc_agility_keywrap_awskms::AwsKmsError| {
                    Error::config(format!("key_wrapping ({prefix}): {e}"))
                };
                let mut c = pqc_agility_keywrap_awskms::AwsKmsConfig::from_env(prefix)
                    .map_err(|e| Error::config(format!("key_wrapping ({prefix}): {e}")))?;
                self.production_tls13(&mut c.tls13_only);
                if !self.development && c.allow_plain_http {
                    return Err(Error::config(
                        "key_wrapping: plain HTTP is refused in the production profile",
                    ));
                }
                let plain = c
                    .endpoint
                    .as_deref()
                    .is_some_and(|e| e.starts_with("http://"));
                self.note("key_wrapping", prefix, !plain, c.tls13_only);
                Arc::new(
                    pqc_agility_keywrap_awskms::AwsKmsKeyWrapper::new(
                        &c,
                        Arc::new(pqc_agility_keywrap_awskms::EnvCredentials),
                        chain.clone(),
                    )
                    .map_err(kms)?,
                )
            }
        }))
    }

    /// Dynamic database credentials (`vault_dynamic`), when configured.
    fn dynamic_credentials(
        &self,
    ) -> Result<Option<Arc<dyn pqc_agility_core::credentials::DatabaseCredentials>>> {
        Ok(match &self.database_credentials {
            Some((prefix, mount, role)) => {
                let vault = |e: pqc_agility_secrets_vault::VaultError| {
                    Error::config(format!("database.credentials ({prefix}): {e}"))
                };
                let mut server =
                    pqc_agility_secrets_vault::VaultConfig::from_env(prefix).map_err(vault)?;
                self.production_tls13(&mut server.tls13_only);
                if !self.development && server.allow_plain_http {
                    return Err(Error::config(
                        "database.credentials: plain HTTP is refused in the production profile",
                    ));
                }
                self.note(
                    "database_credentials",
                    prefix,
                    !server.address.starts_with("http://"),
                    server.tls13_only,
                );
                let token = pqc_agility_secrets_vault::token_from_env(prefix).map_err(vault)?;
                Some(Arc::new(
                    pqc_agility_secrets_vault::VaultDatabaseCredentials::new(
                        &server, token, mount, role,
                    )
                    .map_err(vault)?,
                ))
            }
            None => None,
        })
    }

    /// PostgreSQL settings, with dynamic credentials and the production TLS rule.
    fn pg_config(&self) -> Result<pqc_agility_store_postgres::PgConfig> {
        // The credentials source first, so configuration errors surface before environment ones.
        let credentials = self.dynamic_credentials()?;
        let mut cfg = pqc_agility_store_postgres::PgConfig::from_env(&self.database_prefix)?;
        self.check_database_tls(cfg.require_tls)?;
        self.production_tls13(&mut cfg.tls13_only);
        self.note(
            "database",
            &self.database_prefix,
            cfg.require_tls,
            cfg.tls13_only,
        );
        cfg.credentials = credentials;
        Ok(cfg)
    }

    /// In the production profile, a database, Vault, or AWS connection without `TLS_MIN_VERSION` uses
    /// TLS 1.3 only: TLS 1.2 has no post-quantum key exchange, so traffic recorded today could be
    /// decrypted later. `TLS_MIN_VERSION=1.2` is the explicit opt-out for a server without TLS 1.3.
    fn production_tls13(&self, tls13_only: &mut Option<bool>) {
        if !self.development && tls13_only.is_none() {
            *tls13_only = Some(true);
        }
    }

    /// The production profile always connects to the database over verified TLS.
    fn check_database_tls(&self, require_tls: bool) -> Result<()> {
        if !self.development && !require_tls {
            return Err(Error::config(format!(
                "database ({}): REQUIRE_TLS=false is refused in the production profile",
                self.database_prefix
            )));
        }
        Ok(())
    }

    /// MySQL / MariaDB settings, with dynamic credentials and the production TLS rule.
    fn mysql_config(&self) -> Result<pqc_agility_store_mysql::MySqlConfig> {
        let credentials = self.dynamic_credentials()?;
        let mut cfg = pqc_agility_store_mysql::MySqlConfig::from_env(&self.database_prefix)?;
        self.check_database_tls(cfg.require_tls)?;
        self.production_tls13(&mut cfg.tls13_only);
        self.note(
            "database",
            &self.database_prefix,
            cfg.require_tls,
            cfg.tls13_only,
        );
        cfg.credentials = credentials;
        Ok(cfg)
    }

    /// The external secrets store (Vault / OpenBao KV or AWS Secrets Manager), when configured.
    fn external_store(&self, chain: &Arc<ProviderChain>) -> Result<Option<ExternalStore>> {
        match &self.secrets {
            Secrets::DevDatabase(_) | Secrets::NotConfigured => Ok(None),
            Secrets::VaultKv {
                env_prefix,
                mount,
                path_prefix,
            } => {
                let vault = |e: pqc_agility_secrets_vault::VaultError| {
                    Error::config(format!("secrets ({env_prefix}): {e}"))
                };
                let mut c = pqc_agility_secrets_vault::VaultKvConfig::from_env(env_prefix)
                    .map_err(vault)?;
                if let Some(m) = mount {
                    c.mount.clone_from(m);
                }
                if let Some(p) = path_prefix {
                    c.path_prefix.clone_from(p);
                }
                self.production_tls13(&mut c.server.tls13_only);
                if !self.development && c.server.allow_plain_http {
                    return Err(Error::config(
                        "secrets: plain HTTP is refused in the production profile",
                    ));
                }
                self.note(
                    "secrets",
                    env_prefix,
                    !c.server.address.starts_with("http://"),
                    c.server.tls13_only,
                );
                let token = pqc_agility_secrets_vault::token_from_env(env_prefix).map_err(vault)?;
                let store = Arc::new(
                    pqc_agility_secrets_vault::VaultKvStore::new(&c, token, chain.clone())
                        .map_err(vault)?,
                );
                Ok(Some((store.clone(), store)))
            }
            Secrets::AwsSecretsManager {
                env_prefix,
                name_prefix,
            } => {
                let aws = |e: pqc_agility_secrets_aws::AwsError| {
                    Error::config(format!("secrets ({env_prefix}): {e}"))
                };
                let mut c =
                    pqc_agility_secrets_aws::AwsConfig::from_env(env_prefix).map_err(aws)?;
                self.production_tls13(&mut c.tls13_only);
                if !self.development && c.allow_plain_http {
                    return Err(Error::config(
                        "secrets: plain HTTP is refused in the production profile",
                    ));
                }
                let plain = c
                    .endpoint
                    .as_deref()
                    .is_some_and(|e| e.starts_with("http://"));
                self.note("secrets", env_prefix, !plain, c.tls13_only);
                let store = Arc::new(
                    pqc_agility_secrets_aws::AwsSecretsStore::new(
                        &c,
                        Arc::new(pqc_agility_secrets_aws::EnvCredentials),
                        name_prefix,
                        chain.clone(),
                    )
                    .map_err(aws)?,
                );
                Ok(Some((store.clone(), store)))
            }
        }
    }

    /// The provider chain, with the startup capability check (Section 6.1).
    fn chain(&self) -> Result<Arc<ProviderChain>> {
        self.crypto.chain()
    }
}

/// Schema names: `[a-z0-9_]{1,63}`.
fn ident_check(s: &str) -> Result<()> {
    if s.is_empty()
        || s.len() > 63
        || !s
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err(Error::config("secrets.schema is invalid"));
    }
    Ok(())
}

// ----------------------------------------------------------------------------- engine

/// Builds a value from a deployment configuration document (JSON text).
pub trait FromConfig: Sized {
    /// Builds from the configuration; `service_name` is required for the engine.
    fn from_config(config_json: &str) -> Result<Self>;
}

impl FromConfig for Engine {
    /// Opens the engine from a deployment configuration
    /// (`spec/interfaces/schemas/deployment-config-v1.schema.json`; `service_name` required).
    fn from_config(config_json: &str) -> Result<Self> {
        let d = Deployment::parse(config_json)?;
        let service = d
            .service_name
            .clone()
            .ok_or_else(|| Error::config("service_name is required to open an engine"))?;
        if matches!(d.secrets, Secrets::NotConfigured) {
            return Err(Error::config("secrets is required to open an engine"));
        }
        let ttl = d.key_ttl_seconds;
        let node_id = d.node_id()?;
        let chain = d.chain()?;
        // What each provider serves of the registry, for the provider inventory (Section 6.2).
        let registry: Vec<&str> = pqc_agility_core::policy::registry_algorithms().collect();
        let inventory = chain.check(&registry);
        let external = d.external_store(&chain)?;
        let kind = d.database;
        // A long-running engine records its inventory again each day, on its next call, so it stays
        // within the policy evaluator's window; a failure only writes inventory_not_recorded.
        let refresh: Arc<dyn Fn() + Send + Sync>;
        type Ports = (
            Arc<dyn KeyMetadataRepository>,
            Arc<dyn SecretKeyStore>,
            Arc<dyn FieldPolicyRepository>,
            SubjectPorts,
            WirePorts,
        );
        let remote_wrapper = d.remote_key_wrapper(&chain)?;
        let ports = |store: Arc<dyn StorePorts>, secrets: &Arc<dyn SecretKeyStore>| -> Result<_> {
            let wrapper: Arc<dyn pqc_agility_core::subject::KeyWrapper> = match &remote_wrapper {
                Some(w) => w.clone(),
                None => Arc::new(pqc_agility_core::subject::LocalKeyWrapper::new(
                    chain.clone(),
                    secrets.clone(),
                )),
            };
            let subject = SubjectPorts {
                keys: store.clone().subject_keys(),
                wrapper,
            };
            let wire = WirePorts {
                counterparties: store.clone().counterparties(),
                policies: store.clone().wire_policies(),
                replay: store.replay(),
            };
            Ok((subject, wire))
        };
        let (metadata, secrets, policies, subject, wire): Ports = if kind == DatabaseKind::Postgres
        {
            let cfg = d.pg_config()?;
            let pool = pg_pool(&cfg)?;
            let secrets: Arc<dyn SecretKeyStore> = match (&external, &d.secrets) {
                (Some((reader, _)), _) => reader.clone(),
                (None, Secrets::DevDatabase(schema)) => Arc::new(
                    pqc_agility_store_postgres::dev::DevSecretStore::new(pool.clone(), schema)?,
                ),
                (None, _) => return Err(Error::config("secrets")),
            };
            let store = Arc::new(pqc_agility_store_postgres::PgStore::with_pool(
                pool,
                &cfg,
                secrets.clone(),
            )?);
            let key = format!(
                "postgres|{}|{}|{}|{}|{service}|{node_id}|{}|{}|{inventory:?}",
                cfg.host,
                cfg.port,
                cfg.database,
                cfg.keys_schema,
                d.language_runtime,
                ConnectionTls::list_json(&d.connections()),
            );
            record_inventory_once(key, "engine", || {
                store.record_inventory(
                    &chain,
                    &inventory,
                    &service,
                    &node_id,
                    &d.language_runtime,
                    &d.connections(),
                )
            });
            refresh = inventory_refresh(store.clone(), &chain, &inventory, &service, &node_id, &d);
            let (subject, wire) = ports(store.clone(), &secrets)?;
            (store.clone(), secrets, store, subject, wire)
        } else {
            let cfg = d.mysql_config()?;
            let pool = mysql_pool(&cfg)?;
            let secrets: Arc<dyn SecretKeyStore> = match (&external, &d.secrets) {
                (Some((reader, _)), _) => reader.clone(),
                (None, Secrets::DevDatabase(schema)) => Arc::new(
                    pqc_agility_store_mysql::dev::DevSecretStore::new(pool.clone(), schema)?,
                ),
                (None, _) => return Err(Error::config("secrets")),
            };
            let store = Arc::new(pqc_agility_store_mysql::MySqlStore::with_pool(
                pool,
                &cfg,
                secrets.clone(),
            ));
            let key = format!(
                "mysql|{}|{}|{}|{service}|{node_id}|{}|{}|{inventory:?}",
                cfg.host,
                cfg.port,
                cfg.keys_schema,
                d.language_runtime,
                ConnectionTls::list_json(&d.connections()),
            );
            record_inventory_once(key, "engine", || {
                store.record_inventory(
                    &chain,
                    &inventory,
                    &service,
                    &node_id,
                    &d.language_runtime,
                    &d.connections(),
                )
            });
            refresh = inventory_refresh(store.clone(), &chain, &inventory, &service, &node_id, &d);
            let (subject, wire) = ports(store.clone(), &secrets)?;
            (store.clone(), secrets, store, subject, wire)
        };
        d.warn_tls12("engine");
        if d.key_change_check {
            // Refuse to open rather than count a failure on every operation.
            if let Err(e) = metadata.change_marks() {
                return Err(change_marks_error(&e));
            }
        }
        let chain_for_engine = chain.clone();
        let engine = Engine::new(
            &service,
            chain_for_engine,
            metadata,
            secrets,
            policies,
            Arc::new(SystemClock),
            ttl,
        )
        .with_data_subjects(subject)
        .with_uncommitted_subject_values(d.accept_v1_subject_values)
        .with_wire(wire);
        let engine = d
            .key_ttl_by_label
            .iter()
            .fold(engine, |e, (label, seconds)| {
                e.with_key_ttl_for_label(label, *seconds)
            });
        let engine = if d.key_change_check {
            engine.with_key_change_check()
        } else {
            engine
        };
        Ok(engine.with_periodic(INVENTORY_DAILY.as_secs(), refresh))
    }
}

// ----------------------------------------------------------------------------- provisioning

/// The provisioning service over the configured database (provisioning or policy
/// administration credential).
pub enum Provisioning {
    /// PostgreSQL.
    Postgres(pqc_agility_store_postgres::provisioning::PgProvisioning),
    /// MySQL or MariaDB.
    MySql(pqc_agility_store_mysql::provisioning::MySqlProvisioning),
}

impl std::fmt::Debug for Provisioning {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Postgres(_) => "Provisioning(PostgreSQL)",
            Self::MySql(_) => "Provisioning(MySQL)",
        })
    }
}

impl Provisioning {
    /// Opens the provisioning service from a deployment configuration. The production setting
    /// follows `profile`; `provisioning` sets policy enforcement, key destruction, and the
    /// inventory window.
    pub fn from_config(config_json: &str) -> Result<Self> {
        let d = Deployment::parse(config_json)?;
        let chain = d.chain()?;
        let p = d.provisioning.clone();
        let settings = ProvisioningConfig {
            allow_key_destruction: cfg(bool_field(&p, "allow_key_destruction", false))?,
            production: !d.development,
            enforce_policy: cfg(bool_field(&p, "enforce_policy", true))?,
            inventory_window_days: cfg(opt_u32(&p, "inventory_window_days"))?.unwrap_or(7),
        };
        let external = d.external_store(&chain)?;
        let kind = d.database;
        let inner = if kind == DatabaseKind::Postgres {
            use pqc_agility_store_postgres as pg;
            let cfg = d.pg_config()?;
            let pool = pg_pool(&cfg)?;
            let writer: Arc<dyn SecretKeyWriter> = match (&external, &d.secrets) {
                (Some((_, writer)), _) => writer.clone(),
                (None, Secrets::DevDatabase(schema)) => {
                    let store = Arc::new(pg::dev::DevSecretStore::new(pool.clone(), schema)?);
                    Arc::new(pg::dev::DevSecretWriter::new(store, chain.clone(), schema)?)
                }
                (None, Secrets::NotConfigured) => {
                    Arc::new(pqc_agility_core::engine::NoSecretWriter)
                }
                (None, _) => return Err(Error::config("secrets")),
            };
            let p = pg::provisioning::PgProvisioning::new(
                pool,
                &cfg.keys_schema,
                chain,
                writer,
                settings,
            )?;
            Self::Postgres(match d.time_zone.clone() {
                Some(zone) => p.with_time_zone(zone),
                None => p,
            })
        } else {
            use pqc_agility_store_mysql as my;
            let cfg = d.mysql_config()?;
            let pool = mysql_pool(&cfg)?;
            let writer: Arc<dyn SecretKeyWriter> = match (&external, &d.secrets) {
                (Some((_, writer)), _) => writer.clone(),
                (None, Secrets::DevDatabase(schema)) => {
                    let store = Arc::new(my::dev::DevSecretStore::new(pool.clone(), schema)?);
                    Arc::new(my::dev::DevSecretWriter::new(store, chain.clone(), schema)?)
                }
                (None, Secrets::NotConfigured) => {
                    Arc::new(pqc_agility_core::engine::NoSecretWriter)
                }
                (None, _) => return Err(Error::config("secrets")),
            };
            let p = my::provisioning::MySqlProvisioning::new(
                pool,
                &cfg.keys_schema,
                chain,
                writer,
                settings,
            )?;
            Self::MySql(match d.time_zone.clone() {
                Some(zone) => p.with_time_zone(zone),
                None => p,
            })
        };
        checkpoints::note_signer(&d, &d.audit_checkpoints, "audit_checkpoints");
        d.warn_tls12("provisioning");
        d.warn_time_zone("provisioning");
        record_part_inventory(&d, "provisioning", &d.database_prefix, |ctx| match &inner {
            Self::Postgres(p) => p.record_inventory(ctx),
            Self::MySql(p) => p.record_inventory(ctx),
        });
        Ok(inner)
    }

    /// Adds a key version in lock-step for a label; see the store adapters.
    ///
    /// # Example
    ///
    /// ```
    /// # use pqc_agility::{ActorContext, AssignmentSubject, CbomOptions, FieldPolicySpec, KeyVersionRequest, Provisioning, ValidationReport};
    /// # fn example(provisioning: &Provisioning, actor: &ActorContext, org_id: &str) -> Result<(), Box<dyn std::error::Error>> {
    /// // Version 1, or the next version (the previous one moves to verify-and-decrypt only).
    /// let binding = provisioning.add_key_version(
    ///     &KeyVersionRequest {
    ///         org_id: Some(org_id.into()),
    ///         key_label: "customer-pii".into(),
    ///         encryption_algorithm: "AES-256-CTR".into(),
    ///         kem_algorithm: None, // Some("X25519MLKEM768") for the public-key envelope
    ///         ds_algorithm: "HMAC-SHA512".into(),
    ///         blind_index_algorithm: Some("HMAC-SHA512".into()),
    ///         subject_kek: false, // true for per-data-subject keys
    ///     },
    ///     actor,
    /// )?;
    /// println!("{} version {}", binding.key_label, binding.key_version);
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// The complete program: [Fields and search](https://pqcagility.dev/docs/guides/fields/).
    pub fn add_key_version(
        &self,
        req: &KeyVersionRequest,
        actor: &ActorContext,
    ) -> ProvisioningResult<Binding> {
        match self {
            Self::Postgres(p) => p.add_key_version(req, actor),
            Self::MySql(p) => p.add_key_version(req, actor),
        }
    }

    /// Moves a key version to another status.
    pub fn change_key_status(
        &self,
        binding: &Binding,
        new_status: KeyStatus,
        reason: &str,
        actor: &ActorContext,
    ) -> ProvisioningResult<()> {
        match self {
            Self::Postgres(p) => p.change_key_status(binding, new_status, reason, actor),
            Self::MySql(p) => p.change_key_status(binding, new_status, reason, actor),
        }
    }

    /// Registers a partner organization; returns its identifier.
    pub fn register_counterparty(
        &self,
        org_id: Option<&str>,
        partner_org_id: &str,
        display_name: &str,
        actor: &ActorContext,
    ) -> ProvisioningResult<String> {
        match self {
            Self::Postgres(p) => {
                p.register_counterparty(org_id, partner_org_id, display_name, actor)
            }
            Self::MySql(p) => p.register_counterparty(org_id, partner_org_id, display_name, actor),
        }
    }

    /// Changes a counterparty's status.
    pub fn set_counterparty_status(
        &self,
        counterparty_id: &str,
        status: &str,
        reason: &str,
        actor: &ActorContext,
    ) -> ProvisioningResult<()> {
        match self {
            Self::Postgres(p) => p.set_counterparty_status(counterparty_id, status, reason, actor),
            Self::MySql(p) => p.set_counterparty_status(counterparty_id, status, reason, actor),
        }
    }

    /// Imports a counterparty's public keys.
    pub fn import_counterparty_keys(
        &self,
        req: &CounterpartyKeyImport,
        actor: &ActorContext,
    ) -> ProvisioningResult<()> {
        match self {
            Self::Postgres(p) => p.import_counterparty_keys(req, actor),
            Self::MySql(p) => p.import_counterparty_keys(req, actor),
        }
    }

    /// Inserts or updates a message channel policy.
    pub fn upsert_wire_channel_policy(
        &self,
        policy: &WirePolicySpec,
        actor: &ActorContext,
    ) -> ProvisioningResult<()> {
        match self {
            Self::Postgres(p) => p.upsert_wire_channel_policy(policy, actor),
            Self::MySql(p) => p.upsert_wire_channel_policy(policy, actor),
        }
    }

    /// Inserts or updates how a column is protected.
    ///
    /// # Example
    ///
    /// ```
    /// # use pqc_agility::{ActorContext, AssignmentSubject, CbomOptions, FieldPolicySpec, KeyVersionRequest, Provisioning, ValidationReport};
    /// # fn example(provisioning: &Provisioning, actor: &ActorContext, org_id: &str) -> Result<(), Box<dyn std::error::Error>> {
    /// provisioning.upsert_field_policy(
    ///     &FieldPolicySpec {
    ///         service_name: "customer-service".into(),
    ///         table_name: "customers".into(),
    ///         column_name: "email".into(),
    ///         classification: "sensitive_searchable".into(),
    ///         key_label: "customer-pii".into(),
    ///         data_subject_scope: false,
    ///         blind_index_mode: "standalone".into(),
    ///         normalization_rule: Some("nfc_trim_lower".into()),
    ///         compound_columns: vec![],
    ///         active: true,
    ///     },
    ///     actor,
    /// )?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// The complete program: [Fields and search](https://pqcagility.dev/docs/guides/fields/).
    pub fn upsert_field_policy(
        &self,
        policy: &FieldPolicySpec,
        actor: &ActorContext,
    ) -> ProvisioningResult<()> {
        match self {
            Self::Postgres(p) => p.upsert_field_policy(policy, actor),
            Self::MySql(p) => p.upsert_field_policy(policy, actor),
        }
    }

    /// Assigns a policy profile; returns the assignment identifier.
    ///
    /// # Example
    ///
    /// ```
    /// # use pqc_agility::{ActorContext, AssignmentSubject, CbomOptions, FieldPolicySpec, KeyVersionRequest, Provisioning, ValidationReport};
    /// # fn example(provisioning: &Provisioning, actor: &ActorContext, org_id: &str) -> Result<(), Box<dyn std::error::Error>> {
    /// // Policy administration: which algorithms the tenant may use, from a date.
    /// provisioning.assign_profile(&AssignmentSubject::Tenant(org_id.into()), "NIST_FIPS", "2026-01-01", actor)?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// The complete program: [Fields and search](https://pqcagility.dev/docs/guides/fields/).
    pub fn assign_profile(
        &self,
        subject: &AssignmentSubject,
        profile_name: &str,
        effective_from: &str,
        actor: &ActorContext,
    ) -> ProvisioningResult<String> {
        match self {
            Self::Postgres(p) => p.assign_profile(subject, profile_name, effective_from, actor),
            Self::MySql(p) => p.assign_profile(subject, profile_name, effective_from, actor),
        }
    }

    /// Evaluates the assigned policies and records findings and transition actions.
    pub fn evaluate_policy(
        &self,
        as_of: &str,
        actor: &ActorContext,
    ) -> ProvisioningResult<EvaluationReport> {
        match self {
            Self::Postgres(p) => p.evaluate_policy(as_of, actor),
            Self::MySql(p) => p.evaluate_policy(as_of, actor),
        }
    }

    /// The live CBOM (CycloneDX 1.6 JSON).
    ///
    /// # Example
    ///
    /// ```
    /// # use pqc_agility::{ActorContext, AssignmentSubject, CbomOptions, FieldPolicySpec, KeyVersionRequest, Provisioning, ValidationReport};
    /// # fn example(provisioning: &Provisioning, actor: &ActorContext, org_id: &str) -> Result<(), Box<dyn std::error::Error>> {
    /// // CycloneDX 1.6 JSON from the key metadata; tenant identifiers left out by default.
    /// let cbom = provisioning.export_cbom(CbomOptions::default())?;
    /// std::fs::write("live-cbom.json", cbom)?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// The complete program: [Live CBOM](https://pqcagility.dev/docs/guides/cbom/).
    pub fn export_cbom(&self, options: CbomOptions) -> ProvisioningResult<String> {
        match self {
            Self::Postgres(p) => p.export_cbom(options),
            Self::MySql(p) => p.export_cbom(options),
        }
    }

    /// Plans a rotation job from one key version to the next; returns the job identifier. A second person approves it.
    ///
    /// # Example
    ///
    /// ```
    /// # use pqc_agility::{ActorContext, AssignmentSubject, CbomOptions, FieldPolicySpec, KeyVersionRequest, Provisioning, ValidationReport};
    /// # fn example(provisioning: &Provisioning, actor: &ActorContext, approver: &ActorContext, org_id: &str, report: ValidationReport, count: u64) -> Result<(), Box<dyn std::error::Error>> {
    /// // Version 2 exists (`add_key_version`). The planner and the approver are different people.
    /// let job = provisioning.plan_rotation(
    ///     Some(org_id), "customer-pii", 1, 2,
    ///     "postgresql://replica", "postgresql://target", actor,
    /// )?;
    /// provisioning.approve_rotation(&job, approver)?;
    /// provisioning.start_rotation(&job, actor)?;
    /// // ... Engine::rotate_batch, then Engine::validate_batch into `report` ...
    /// provisioning.record_checks(&job, "customers", &report.checks(count, count), actor)?;
    /// if provisioning.complete_validation(&job, actor)? {
    ///     provisioning.cut_over(&job, "validated rotation", actor)?; // version 1 is disabled
    /// }
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// The complete program: [Key rotation](https://pqcagility.dev/docs/guides/rotation/).
    #[allow(clippy::too_many_arguments)] // the same signature as the store crates
    pub fn plan_rotation(
        &self,
        org_id: Option<&str>,
        key_label: &str,
        from_version: u32,
        to_version: u32,
        source_replica_ref: &str,
        target_database_ref: &str,
        actor: &ActorContext,
    ) -> ProvisioningResult<String> {
        match self {
            Self::Postgres(p) => p.plan_rotation(
                org_id,
                key_label,
                from_version,
                to_version,
                source_replica_ref,
                target_database_ref,
                actor,
            ),
            Self::MySql(p) => p.plan_rotation(
                org_id,
                key_label,
                from_version,
                to_version,
                source_replica_ref,
                target_database_ref,
                actor,
            ),
        }
    }

    /// Approves a rotation job; the approver must not be the person who planned it.
    pub fn approve_rotation(&self, job_id: &str, actor: &ActorContext) -> ProvisioningResult<()> {
        match self {
            Self::Postgres(p) => p.approve_rotation(job_id, actor),
            Self::MySql(p) => p.approve_rotation(job_id, actor),
        }
    }

    /// Starts an approved rotation job.
    pub fn start_rotation(&self, job_id: &str, actor: &ActorContext) -> ProvisioningResult<()> {
        match self {
            Self::Postgres(p) => p.start_rotation(job_id, actor),
            Self::MySql(p) => p.start_rotation(job_id, actor),
        }
    }

    /// Cancels a rotation job before cutover.
    pub fn cancel_rotation(&self, job_id: &str, actor: &ActorContext) -> ProvisioningResult<()> {
        match self {
            Self::Postgres(p) => p.cancel_rotation(job_id, actor),
            Self::MySql(p) => p.cancel_rotation(job_id, actor),
        }
    }

    /// Records the validation checks of one table (see [`ValidationReport::checks`]).
    pub fn record_checks(
        &self,
        job_id: &str,
        table_name: &str,
        checks: &[ValidationCheck],
        actor: &ActorContext,
    ) -> ProvisioningResult<()> {
        match self {
            Self::Postgres(p) => p.record_checks(job_id, table_name, checks, actor),
            Self::MySql(p) => p.record_checks(job_id, table_name, checks, actor),
        }
    }

    /// Completes validation; `true` when every recorded check passed.
    pub fn complete_validation(
        &self,
        job_id: &str,
        actor: &ActorContext,
    ) -> ProvisioningResult<bool> {
        match self {
            Self::Postgres(p) => p.complete_validation(job_id, actor),
            Self::MySql(p) => p.complete_validation(job_id, actor),
        }
    }

    /// Cuts over to the new key version; the old version is disabled.
    pub fn cut_over(
        &self,
        job_id: &str,
        reason: &str,
        actor: &ActorContext,
    ) -> ProvisioningResult<()> {
        match self {
            Self::Postgres(p) => p.cut_over(job_id, reason, actor),
            Self::MySql(p) => p.cut_over(job_id, reason, actor),
        }
    }

    /// Verifies the hash chain of the key lifecycle audit log; returns the number of events.
    ///
    /// # Example
    ///
    /// ```
    /// # use pqc_agility::{ActorContext, AssignmentSubject, CbomOptions, FieldPolicySpec, KeyVersionRequest, Provisioning, ValidationReport};
    /// # fn example(provisioning: &Provisioning, actor: &ActorContext, org_id: &str) -> Result<(), Box<dyn std::error::Error>> {
    /// // Recomputes the hash chain of the key lifecycle audit log; fails if an event was altered or removed.
    /// let events = provisioning.verify_audit_chain()?;
    /// println!("{events} audit events, chain intact");
    /// # Ok(())
    /// # }
    /// ```
    pub fn verify_audit_chain(&self) -> ProvisioningResult<u64> {
        match self {
            Self::Postgres(p) => p.verify_audit_chain(),
            Self::MySql(p) => p.verify_audit_chain(),
        }
    }

    /// Writes a signed checkpoint of the audit chain (policy administration credential;
    /// contracts Section 4.5). Copy the result ([`AuditCheckpoint::to_json`]) outside the
    /// database: a write-once bucket, a ticket, or a log service.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # use pqc_agility::{AuditCheckpoints, Provisioning};
    /// # fn example(provisioning: &Provisioning, config_json: &str) -> Result<(), Box<dyn std::error::Error>> {
    /// let settings = AuditCheckpoints::from_config(config_json)?;
    /// let checkpoint = provisioning.write_checkpoint(settings.signer()?.as_ref())?;
    /// println!("{}", checkpoint.to_json()); // keep this copy outside the database
    /// // Later: the chain must match every checkpoint, external copies included.
    /// let events = provisioning.verify_audit_chain_with(&[checkpoint], settings.trusted_keys())?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn write_checkpoint(
        &self,
        signer: &dyn CheckpointSigner,
    ) -> ProvisioningResult<AuditCheckpoint> {
        match self {
            Self::Postgres(p) => p.write_checkpoint(signer),
            Self::MySql(p) => p.write_checkpoint(signer),
        }
    }

    /// The checkpoints stored in `audit_checkpoints`, oldest first.
    pub fn checkpoints(&self) -> ProvisioningResult<Vec<AuditCheckpoint>> {
        match self {
            Self::Postgres(p) => p.checkpoints(),
            Self::MySql(p) => p.checkpoints(),
        }
    }

    /// [`Provisioning::verify_audit_chain`], and checks the chain against signed checkpoints
    /// under `trusted_keys` (from configuration, never from the database): a rebuilt chain, or
    /// removed events, fail. The report says what the checkpoints covered; to require coverage,
    /// check `report.checkpoints` with
    /// [`CheckpointCoverage::require`](checkpoint::CheckpointCoverage::require).
    pub fn verify_audit_chain_with(
        &self,
        checkpoints: &[AuditCheckpoint],
        trusted_keys: &checkpoint::TrustedKeys,
    ) -> ProvisioningResult<pqc_agility_core::provisioning::AuditChainReport> {
        match self {
            Self::Postgres(p) => p.verify_audit_chain_with(checkpoints, trusted_keys),
            Self::MySql(p) => p.verify_audit_chain_with(checkpoints, trusted_keys),
        }
    }
}

impl FromConfig for Provisioning {
    fn from_config(config_json: &str) -> Result<Self> {
        Provisioning::from_config(config_json)
    }
}

#[cfg(test)]
mod tls_tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn deployment(profile: &str, prefix: &str) -> Deployment {
        Deployment::parse(&format!(
            r#"{{"config_version": 1, "profile": "{profile}", "service_name": "t",
                "database": {{"kind": "postgresql", "env_prefix": "{prefix}"}},
                "secrets": {{"kind": "vault_kv", "env_prefix": "{prefix}_V"}}}}"#
        ))
        .unwrap()
    }

    #[test]
    fn production_uses_tls13_unless_tls12_is_named() {
        for (profile, setting, expected) in [
            ("production", None, Some(true)),
            ("production", Some(false), Some(false)),
            ("production", Some(true), Some(true)),
            ("development", None, None),
            ("development", Some(false), Some(false)),
        ] {
            let mut tls13_only = setting;
            deployment(profile, "PQCA_T3").production_tls13(&mut tls13_only);
            assert_eq!(tls13_only, expected, "{profile} {setting:?}");
        }
    }

    #[test]
    fn a_missing_time_zone_is_named_in_a_warning_line() {
        let line = deployment("production", "PQCA_TZ1")
            .time_zone_warning("erasure")
            .unwrap();
        let v: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["pqca_warning"], "time_zone_not_set");
        assert_eq!(v["part"], "erasure");
        let zoned = Deployment::parse(
            r#"{"config_version": 1, "profile": "production", "service_name": "t", "time_zone": "Asia/Kolkata",
                "database": {"kind": "postgresql", "env_prefix": "PQCA_TZ2"}}"#,
        )
        .unwrap();
        assert!(zoned.time_zone_warning("erasure").is_none());
    }
}

#[cfg(test)]
mod secrets_tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    const WITHOUT_SECRETS: &str = r#"{"config_version": 1, "profile": "production", "service_name": "t",
        "database": {"kind": "postgresql", "env_prefix": "PQCA_NS"}}"#;

    #[test]
    fn the_secrets_section_is_optional_except_for_the_engine() {
        let d = Deployment::parse(WITHOUT_SECRETS).unwrap();
        assert!(matches!(d.secrets, Secrets::NotConfigured));
        assert!(d.external_store(&d.chain().unwrap()).unwrap().is_none());
        let Err(e) = <Engine as FromConfig>::from_config(WITHOUT_SECRETS) else {
            panic!("the engine opened without secrets");
        };
        assert_eq!(
            (e.reason.as_str(), e.message.as_str()),
            ("invalid_config", "secrets is required to open an engine")
        );
    }

    #[test]
    fn simulated_dates_are_refused_in_production() {
        let with = |profile: &str| {
            WITHOUT_SECRETS
                .replace(r#""production""#, &format!("{profile:?}"))
                .replace(
                    r#""service_name": "t","#,
                    r#""service_name": "t", "erasure": {"allow_simulated_dates": true},"#,
                )
        };
        let Err(e) = Deployment::parse(&with("production")) else {
            panic!("production accepted simulated dates");
        };
        assert_eq!(e.reason, "invalid_config");
        assert!(e.message.contains("production profile"), "{}", e.message);
        assert!(
            Deployment::parse(&with("development"))
                .unwrap()
                .erasure_allow_simulated_dates
        );
    }

    #[test]
    fn the_key_change_check_is_on_unless_off_and_label_time_limits_are_checked() {
        let with = |cache: &str| {
            WITHOUT_SECRETS.replace(
                r#""service_name": "t","#,
                &format!(r#""service_name": "t", "cache": {cache},"#),
            )
        };
        let d = Deployment::parse(WITHOUT_SECRETS).unwrap();
        assert!(d.key_change_check);
        assert!(d.key_ttl_by_label.is_empty());
        assert!(
            !Deployment::parse(&with(r#"{"key_change_check": "off"}"#))
                .unwrap()
                .key_change_check
        );
        let d = Deployment::parse(&with(
            r#"{"key_change_check": "every_operation", "key_ttl_seconds_by_label": {"card-data": 30, "audit": 0}}"#,
        ))
        .unwrap();
        assert!(d.key_change_check);
        assert_eq!(
            d.key_ttl_by_label,
            vec![("audit".to_owned(), 0), ("card-data".to_owned(), 30)]
        );
        for (bad, message) in [
            (
                r#"{"key_change_check": "30"}"#,
                r#"cache.key_change_check must be "every_operation" or "off""#,
            ),
            (
                r#"{"key_change_check": true}"#,
                r#"cache.key_change_check must be "every_operation" or "off""#,
            ),
            (
                r#"{"key_ttl_seconds_by_label": {"x": 86401}}"#,
                "cache.key_ttl_seconds_by_label maps key labels to 0 to 86400 seconds",
            ),
            (
                r#"{"key_ttl_seconds_by_label": [30]}"#,
                "cache.key_ttl_seconds_by_label maps key labels to 0 to 86400 seconds",
            ),
        ] {
            let Err(e) = Deployment::parse(&with(bad)) else {
                panic!("{bad} accepted");
            };
            assert_eq!(e.message, message);
        }
    }

    #[test]
    fn not_configured_maps_to_invalid_config() {
        let e = Error::from(ProvisioningError::NotConfigured(
            pqc_agility_core::engine::NO_SECRETS_STORE,
        ));
        assert_eq!(e.reason, "invalid_config");
        assert_eq!(e.message, pqc_agility_core::engine::NO_SECRETS_STORE);
    }
}

#[cfg(test)]
mod inventory_tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    /// The MySQL driver builds its TLS configuration from rustls's process-wide default provider;
    /// with every dependency of the library linked, that must be the provider the inventory
    /// records (same key exchange groups in the same order, same cipher suites). A second
    /// provider enabled by another dependency would also make the driver fail to connect.
    #[test]
    // The driver calls this (deprecated) constructor, so the test checks the same call.
    #[allow(deprecated)]
    fn the_recorded_offer_is_what_the_mysql_driver_offers() {
        let driver = rustls::ClientConfig::builder();
        let provider = driver.crypto_provider();
        let groups: Vec<String> = provider
            .kx_groups
            .iter()
            .filter_map(|g| g.name().as_str().map(str::to_owned))
            .collect();
        let suites: Vec<String> = provider
            .cipher_suites
            .iter()
            .filter_map(|cs| cs.suite().as_str())
            .map(|n| n.replacen("TLS13_", "TLS_", 1))
            .collect();
        let recorded = tls_offers(false);
        let mut recorded_suites: Vec<String> = Vec::new();
        for offer in &recorded {
            assert!(
                offer.key_exchange_groups.iter().all(|g| groups.contains(g)),
                "{} offers {:?}; the driver {groups:?}",
                offer.version,
                offer.key_exchange_groups
            );
            recorded_suites.extend(offer.cipher_suites.iter().cloned());
        }
        assert_eq!(recorded[0].key_exchange_groups, groups, "TLS 1.3 groups");
        recorded_suites.sort();
        let mut driver_suites = suites;
        driver_suites.sort();
        assert_eq!(recorded_suites, driver_suites);
    }

    #[test]
    fn tls13_only_offers_the_post_quantum_group_first() {
        let only = tls_offers(true);
        assert_eq!(only.len(), 1);
        assert_eq!(only[0].version, "1.3");
        assert_eq!(only[0].key_exchange_groups[0], "X25519MLKEM768");
        assert!(
            only[0]
                .cipher_suites
                .iter()
                .all(|s| s.starts_with("TLS_AES_") || s.starts_with("TLS_CHACHA20"))
        );
        let both = tls_offers(false);
        assert_eq!(
            both.iter().map(|t| t.version.as_str()).collect::<Vec<_>>(),
            ["1.3", "1.2"]
        );
        // TLS 1.2 has no post-quantum key exchange.
        assert!(!both[1].post_quantum_key_exchange());
        assert!(both[1].cipher_suites.iter().all(|s| s.contains("_WITH_")));
    }

    #[test]
    fn connections_are_noted_and_tls12_is_named() {
        let d = Deployment::parse(
            r#"{"config_version": 1, "profile": "production", "service_name": "t",
                "database": {"kind": "postgresql", "env_prefix": "PQCA_INV"}}"#,
        )
        .unwrap();
        assert_eq!(d.language_runtime, "Rust");
        d.note("database", "PQCA_INV", true, Some(true));
        d.note("secrets", "PQCA_INV_VAULT", true, Some(false));
        let c = d.connections();
        assert!(!c[0].allows_tls12() && c[1].allows_tls12());
        let round = ConnectionTls::parse_list_json(&ConnectionTls::list_json(&c)).unwrap();
        assert_eq!(round, c);
    }

    #[test]
    fn tls12_is_named_in_production_only() {
        let config = |profile: &str| {
            format!(
                r#"{{"config_version": 1, "profile": "{profile}", "service_name": "t",
                    "database": {{"kind": "postgresql", "env_prefix": "PQCA_INV"}}}}"#
            )
        };
        let d = Deployment::parse(&config("production")).unwrap();
        d.note("database", "PQCA_INV", true, Some(true));
        d.note("secrets", "PQCA_INV_VAULT", true, Some(false));
        let lines = d.tls12_warnings("engine");
        assert_eq!(lines.len(), 1);
        let w: Value = serde_json::from_str(&lines[0]).unwrap();
        assert_eq!(w["pqca_warning"], "tls12_allowed");
        assert_eq!(
            (&w["part"], &w["connection"], &w["env_prefix"]),
            (
                &"engine".into(),
                &"secrets".into(),
                &"PQCA_INV_VAULT".into()
            )
        );
        let dev = Deployment::parse(&config("development")).unwrap();
        dev.note("secrets", "PQCA_INV_VAULT", true, None);
        assert!(dev.tls12_warnings("engine").is_empty());
    }

    #[test]
    fn language_runtime_is_checked() {
        let with = |v: &str| {
            Deployment::parse(&format!(
                r#"{{"config_version": 1, "profile": "development", "language_runtime": {v},
                    "database": {{"kind": "postgresql", "env_prefix": "PQCA_INV"}}}}"#
            ))
        };
        assert_eq!(
            with(r#""Python 3.14.2""#).unwrap().language_runtime,
            "Python 3.14.2"
        );
        // Control and format characters (a bidirectional override, a zero-width space) are refused.
        for bad in [
            r#""""#,
            r#""a\nb""#,
            "3",
            r#""Rust\u202e""#,
            r#""Ru\u200bst""#,
        ] {
            assert_eq!(with(bad).unwrap_err().reason, "invalid_config", "{bad}");
        }
    }

    #[test]
    fn names_refuse_format_characters() {
        assert_eq!(clean_name("  node-1 ", 200).as_deref(), Some("node-1"));
        assert_eq!(clean_name("nœud-1", 200).as_deref(), Some("nœud-1"));
        for bad in [
            "",
            " ",
            "a\u{202e}b",
            "a\u{2066}b",
            "\u{feff}a",
            "a\u{e0041}",
            "a\tb",
        ] {
            assert_eq!(clean_name(bad, 200), None, "{bad:?}");
        }
        assert_eq!(clean_name(&"a".repeat(201), 200), None);
    }

    /// Counts writes; fails when `fail` is set.
    struct CountingStore {
        writes: std::sync::atomic::AtomicU64,
        fail: bool,
    }

    #[allow(clippy::panic_in_result_fn)]
    impl InventoryStore for CountingStore {
        fn record(
            &self,
            _: &ProviderChain,
            _: &pqc_agility_core::chain::CapabilityReport,
            service: &str,
            node_id: &str,
            runtime: &str,
            _: &[ConnectionTls],
        ) -> std::result::Result<u64, StoreError> {
            assert_eq!((service, node_id, runtime), ("svc", "node-1", "Rust"));
            self.writes
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if self.fail {
                Err(StoreError::unavailable("postgres unavailable"))
            } else {
                Ok(1)
            }
        }
    }

    #[test]
    fn the_daily_refresh_writes_the_same_inventory_and_a_failure_only_warns() {
        let d = Deployment::parse(
            r#"{"config_version": 1, "profile": "development", "service_name": "svc",
                "database": {"kind": "postgresql", "env_prefix": "PQCA_T"}}"#,
        )
        .unwrap();
        let chain = Arc::new(ProviderChain::new(Vec::new(), false));
        let report = chain.check(&[]);
        for fail in [false, true] {
            let store = Arc::new(CountingStore {
                writes: std::sync::atomic::AtomicU64::new(0),
                fail,
            });
            let task = inventory_refresh(store.clone(), &chain, &report, "svc", "node-1", &d);
            task();
            task();
            assert_eq!(store.writes.load(std::sync::atomic::Ordering::SeqCst), 2);
        }
    }

    #[test]
    fn an_inventory_is_written_once_per_hour_and_a_failure_only_warns() {
        let key = |n: &str| format!("test|{n}|{:?}", std::thread::current().id());
        let calls = std::cell::Cell::new(0);
        let write = || {
            calls.set(calls.get() + 1);
            Ok(1)
        };
        record_inventory_once(key("same"), "engine", write);
        record_inventory_once(key("same"), "engine", write);
        assert_eq!(calls.get(), 1, "the same inventory is written once");
        record_inventory_once(key("other"), "engine", write);
        assert_eq!(calls.get(), 2, "another inventory is written");

        // A failed write returns normally (the engine opens) and is not remembered.
        let failing = || {
            calls.set(calls.get() + 1);
            Err(StoreError::unavailable("postgres unavailable"))
        };
        record_inventory_once(key("failing"), "engine", failing);
        record_inventory_once(key("failing"), "engine", failing);
        assert_eq!(calls.get(), 4, "a failure is tried again at the next open");

        let line: Value = serde_json::from_str(&inventory_warning(
            "engine",
            &Error::from(StoreError::unavailable("postgres unavailable")),
        ))
        .unwrap();
        assert_eq!(line["pqca_warning"], "inventory_not_recorded");
        assert_eq!(line["part"], "engine");
        assert_eq!(line["reason"], "store_unavailable");
        assert!(
            line["message"]
                .as_str()
                .unwrap()
                .contains("postgres unavailable")
        );
    }
}
