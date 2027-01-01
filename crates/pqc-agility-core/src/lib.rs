//! Shared Rust core of the PQC Agility library.
//!
//! This crate implements the normative specification
//! ([Blueprint v8.2](https://github.com/pqc-agility/spec), Part II) and is validated against the
//! specification's conformance vectors:
//!
//! * [`encoding`]: the canonical, length-prefixed byte encoding of signed and derived inputs (Section 9.1).
//! * [`ids`]: UUID normalization, `key_label` rules, and canonical `record_pk` forms (Sections 8.1, 9.1).
//! * [`signed_inputs`]: typed builders for `DB_FIELD:v1`, `BLIND_INDEX:v1`, `WIRE:v1`, and `LOG_FIELD:v1` (Sections 9.3–9.7).
//! * [`kem_dek`]: `KEM_DEK:v1` data-key derivation with HKDF-SHA-256 (Section 9.2).
//! * [`file_format`]: the `FILE:v1` object layout (Section 9.4).
//! * [`audit`]: the `AUDIT_EVENT:v1` hash chain of the key lifecycle audit log.
//! * [`provider`]: the backend-neutral cryptographic provider port.
//! * [`chain`]: the provider chain and the startup capability check (Sections 6.1, 6.2, 6.4).
//! * [`hybrid`]: the `X25519MLKEM768` post-quantum hybrid KEM composed from provider components.
//! * [`composite`]: RFC 10073 composite signatures (all three registry combinations).
//! * [`crypto_core`]: the sans-I/O cryptographic core—database fields, blind indexes, and log fields
//!   with encrypt-then-sign/MAC and verify-before-decrypt, and `WIRE:v1` envelopes (interface
//!   contracts, Execution Model).
//! * [`engine`]: the runtime engine and key resolver over the core: field policies, current and
//!   stored key versions, normalization for blind indexes, and a key cache.
//! * [`memory`]: in-memory reference adapter for the engine's ports (development and tests).
//! * [`files`]: `FILE:v1` objects in the core—constant-memory sealing, progressive and ranged
//!   opening with verification before release, and whole-file stream verification.
//! * [`wire`]: the `WIRE:v1` JSON envelope: strict parsing, serialization, and stream framing.
//!
//! Backends live in separate crates (first: `pqc-agility-provider-aws-lc`). Runtime operations,
//! the policy evaluator, and language bindings are added in later releases. Nothing in this crate
//! is ready for production use yet.

pub mod async_ports;
pub mod audit;
mod cache;
pub mod cbom;
pub mod chain;
pub mod checkpoint;
pub mod composite;
pub mod credentials;
pub mod crypto_core;
pub mod encoding;
pub mod engine;
pub mod erasure;
pub mod error;
pub mod file_format;
pub mod files;
pub mod hybrid;
pub mod ids;
pub mod json;
pub mod kem_dek;
pub mod key_import;
pub mod limits;
pub mod logging;
pub mod memory;
pub mod policy;
pub mod provider;
pub mod provisioning;
pub mod retention;
pub mod signed_inputs;
pub mod storage;
pub mod subject;
pub mod time;
pub mod wire;

pub use error::Error;

/// The schema series this library opens. Its schema records the series in
/// `security_keys.schema_versions`; a database created from another series' schema (or from
/// one before the table existed) is refused at startup.
pub const SCHEMA_SERIES: &str = "0.2";

/// Checks the series read from `schema_versions` (empty: the table is missing or has no row).
///
/// # Errors
///
/// A message naming what was found and what this library needs.
pub fn check_schema_series(found: &[String]) -> Result<(), String> {
    match found {
        [s] if s == SCHEMA_SERIES => Ok(()),
        [] => Err(format!(
            "the database was not created from the {SCHEMA_SERIES} schema (table schema_versions \
is missing or empty in the keys schema): check that the configuration names the right database \
and keys schema; 0.2.0 started afresh and needs a new database (see the fresh-start notes in the \
0.2.0 changelog)"
        )),
        other => Err(format!(
            "the database was created from the {} schema; this library needs a database created \
from the {SCHEMA_SERIES} schema (see the fresh-start notes in the 0.2.0 changelog)",
            other.join(", ")
        )),
    }
}

#[cfg(test)]
mod schema_series_tests {
    use super::{SCHEMA_SERIES, check_schema_series};

    #[test]
    fn only_this_series_opens() {
        assert!(check_schema_series(&[SCHEMA_SERIES.to_owned()]).is_ok());
        let none = check_schema_series(&[]).unwrap_err();
        assert!(none.contains("not created from the 0.2 schema") && none.contains("new database"));
        let old = check_schema_series(&["0.1".to_owned()]).unwrap_err();
        assert!(old.contains("created from the 0.1 schema"), "{old}");
        assert!(check_schema_series(&["0.2".to_owned(), "0.3".to_owned()]).is_err());
    }
}
