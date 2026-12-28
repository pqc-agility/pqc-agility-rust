# Changelog

Changes that matter to applications using the crates or the C library. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/). Before 1.0, a beta may change behaviour: each entry
says what to check when you update.

## [Unreleased]

### Changed
- **The provisioning and erasure parts may run without a `secrets` section.** A part used only for
  policy administration (assigning profiles, importing a policy pack, evaluating policy, exporting
  the CBOM) no longer needs a working Vault, OpenBao or AWS configuration. Without one it refuses,
  before anything changes, every operation that writes or destroys key material
  (`add_key_version`, `import_counterparty_keys`, and moving a key version to `destroyed`) with
  `invalid_config`: "this part has no secrets store configured (secrets)". The erasure part never
  used the section. The engine still requires it: `invalid_config`, "secrets is required to open
  an engine". Configurations with a `secrets` section behave as before.
  In Rust, `ProvisioningError` has a new variant `NotConfigured` (an exhaustive `match` needs an
  arm for it), `SecretKeyWriter` has a new method `configured` with a default, and
  `engine::NoSecretWriter` is the writer of such a part.

## [0.1.0-beta.9] - 2026-12-28

### Changed
- **A database failure inside a cryptographic operation now says where it came from.** A missing
  or unreadable application table used to give only `invalid_input: operation failed:
  invalid_input`. The message now names the table and the database's error code, for example
  `table wire_replay_guard in the application schema: undefined table (SQLSTATE 42P01)`, or says
  that `<prefix>_APP_SCHEMA` is not set. The detail is built only from fixed table names and the
  SQLSTATE, so it cannot carry a value, and it is given only for store reasons (`invalid_input`,
  `store_*`): a cryptographic failure still gives only its reason. Reasons are unchanged.

### Added
- **Public key fingerprints.** `public_keys` gives each key's `fingerprint`: the SHA-256 of the
  key in lowercase hex, the value stored in `public_key_fingerprint`
  (`EncryptionPublicKey::fingerprint`, `SignaturePublicKey::fingerprint`,
  `engine::public_key_fingerprint` in Rust). `import_counterparty_keys` accepts an optional
  `fingerprint` beside each key and refuses a key that does not match it with
  `fingerprint_mismatch`, so a partner's key can be checked against the fingerprint confirmed over
  a second channel. Requests without it behave as before.
- `key_version` and `row_version` in requests and stored forms are also accepted as a string of
  ASCII digits (`"7"`), because database drivers such as Node.js `pg` return `bigint` columns as
  strings; until now the value had to be converted by hand. Anything else in a string (a sign,
  spaces, a decimal point, an exponent, an empty string, a value above 4294967295) is refused with
  `invalid_request`, as before. Answers still give both as numbers.

## [0.1.0-beta.8] - 2026-12-27

### Changed
- The specification pin includes the C ABI contract for language packages (interface contracts,
  Section 4.6) and its shared tests (`binding-requests-v1`, `json-text-v1`). The library itself is
  unchanged since 0.1.0-beta.7.

## [0.1.0-beta.7] - 2026-12-26

### Changed
- **Requests refuse fields their operation does not read** (`invalid_request`), so a misspelt
  option fails instead of being ignored. **Check:** requests that carried extra fields.
- Opening a Mode B value or a message envelope with keys that hold only the public key fails with
  `decryption_key_missing` instead of `algorithm_mismatch`. **Check:** code that matched on
  `algorithm_mismatch` for this case.

### Added
- Reference vectors for every Core operation, with recorded randomness, for native backends.

## [0.1.0-beta.6] - 2026-12-25

### Added
- Transition actions without SQL: `list_actions` and `set_action_state`, also in the C ABI.
- `count_subject_values`: counts Mode C values by format, before turning old formats off.

### Fixed
- PostgreSQL pool: an unanswered connection attempt gives up its place; one database break costs
  one error, not one per pooled connection.
- With the key cache off, each key is read once per call.

## [0.1.0-beta.5] - 2026-12-24

### Changed
- **TLS 1.3 only in production** for database, Vault, AWS and S3 connections.
- **C ABI 2.0:** handles are checked numbers, not pointers; each handle lists its operations and
  refuses any other name. **Check:** language packages must be from 0.1.0-beta.5 or later.
- JSON with a name twice in one object is refused. Stored values with keys the library does not
  write are refused. Caller input a store would reject fails early as `invalid_input`.

### Added
- Signed audit checkpoints (`AUDIT_CHECKPOINT:v1`).
- Mode C subject key commitment (`DB_FIELD_SUBJECT:v2`); older values open while
  `subject_values.accept_v1` is true.
- Typed store errors with a reason code per kind.
- Rotation and retention-aware erasure, also in the C ABI; the `pqc-agility` crate (engine and
  provisioning from the configuration file).

## [0.1.0-beta.4] - 2026-12-21

### Changed
- PostgreSQL, MySQL and MariaDB: connection pools with bounded waits, a time limit for every
  statement, and faster detection of a lost server.

## [0.1.0-beta.3] - 2026-12-21

### Added
- C libraries for Alpine Linux (musl), x86-64 and ARM64.

### Fixed
- PostgreSQL pool: idle connections are checked before reuse.

## [0.1.0-beta.2] - 2026-12-21

### Added
- Live CBOM: key metadata and the provider inventory as CycloneDX 1.6.

### Changed
- Classical-only algorithms are refused when protecting new values.

## [0.1.0-beta.1] - 2026-12-21

First public beta.

[Unreleased]: https://github.com/pqc-agility/pqc-agility-rust/compare/v0.1.0-beta.9...HEAD
[0.1.0-beta.9]: https://github.com/pqc-agility/pqc-agility-rust/compare/v0.1.0-beta.8...v0.1.0-beta.9
[0.1.0-beta.8]: https://github.com/pqc-agility/pqc-agility-rust/compare/v0.1.0-beta.7...v0.1.0-beta.8
[0.1.0-beta.7]: https://github.com/pqc-agility/pqc-agility-rust/compare/v0.1.0-beta.6...v0.1.0-beta.7
[0.1.0-beta.6]: https://github.com/pqc-agility/pqc-agility-rust/compare/v0.1.0-beta.5...v0.1.0-beta.6
[0.1.0-beta.5]: https://github.com/pqc-agility/pqc-agility-rust/compare/v0.1.0-beta.4...v0.1.0-beta.5
[0.1.0-beta.4]: https://github.com/pqc-agility/pqc-agility-rust/compare/v0.1.0-beta.3...v0.1.0-beta.4
[0.1.0-beta.3]: https://github.com/pqc-agility/pqc-agility-rust/compare/v0.1.0-beta.2...v0.1.0-beta.3
[0.1.0-beta.2]: https://github.com/pqc-agility/pqc-agility-rust/compare/v0.1.0-beta.1...v0.1.0-beta.2
[0.1.0-beta.1]: https://github.com/pqc-agility/pqc-agility-rust/releases/tag/v0.1.0-beta.1
