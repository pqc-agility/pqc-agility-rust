# Changelog

Changes that matter to applications using the crates or the C library. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/). Before 1.0, a beta may change behaviour: each entry
says what to check when you update.

## [Unreleased]

### Changed

- **The backend settings are the same in every language** (Blueprint Section 6.4, vectors
  `backend-map-v1`). `crypto.backend`, `crypto.provider_order` and `crypto.algorithm_backends`,
  with `PQCA_CRYPTO_BACKEND` overriding the backend, are checked with the same rules and messages
  as the language packages. In a Rust application the core is the native backend: `native` is
  accepted and served by the core's providers (`crypto.core_providers`), with one line on
  standard error saying so. Before, `native` was refused with a message about the C ABI.
  What to check: a configuration with `provider_order` containing a name twice, a pin of an
  algorithm outside the registry, or a pin to a backend that cannot serve it now refuses to
  start, naming the algorithm.
- **Through the C ABI** the language package serves `native` and reads `PQCA_CRYPTO_BACKEND`;
  the core no longer reads that variable there. `crypto.backend native`, a pin to `native`, and
  `auto` without `core` are refused with "the language package runs every algorithm in the
  core".

### Added

- `pqc_agility::backend_map(config_json)` and `CryptoSettings::backend_map(&chain)`: the backend
  (`core` or `none`) and the provider (for example `aws-lc-rs`) of every registry algorithm.
- The read-only operation `providers` on the core and engine handles: the provider serving each
  algorithm the core serves, for the packages' `providers()`.
- Example `backends` (framework-free): the settings and the map at startup.

### Fixed

- The aws-lc-rs provider reported `provider_failure` for input the caller got wrong: an ML-KEM
  ciphertext of the wrong size, an ML-KEM public key failing the FIPS 203 encapsulation key
  check (a coefficient above q), an X25519 low-order public key, and an ML-DSA context over
  255 bytes. These are now `invalid_input`, as the RustCrypto and OpenSSL providers and the
  Node.js native backend report them. Found by the new negative cross-checks between the Node.js
  native backend and the core; the core operation vectors now include these edges.

## [0.2.0-beta.1] - 2027-01-01

0.2.0 starts afresh: every stored time is in microseconds, and a 0.2.0 library needs a new
database. Data written by 0.1.0 is not read (there is no upgrade script; we are in beta).

Words used below: an *epoch* is a point in time as a number of microseconds since
1970-01-01T00:00Z (UTC), not a key epoch or rotation round. A *handle* is an open engine,
provisioning or erasure service. The *chains* are the hash-linked audit event log and erasure
event log. Names here are the Rust and C library names; each package's changelog gives its own
(for example `nowDatetimeEpoch` in Node.js, Java and PHP, `now_datetime_epoch` in Python).

### Fresh-start notes

A 0.2.0 library opens only a database created from the 0.2.0 schema. Moving from 0.1.0:

1. Reach 0.1.0-beta.15 first. From beta.13 or beta.14, run that release's upgrade scripts (they
   are in the 0.1.0-beta.15 release, not in the 0.2.0 schema).
2. Finish pending erasures in the old database, or note them to request again after the move:
   an erasure requested in 0.2.0 does not reach the old database or its backups.
3. Create a new database from the 0.2.0 schema: the files of your database's folder in
   `spec/schema/` (`mysql`, `mariadb` or `postgresql`), in number order, `09_roles_and_grants.sql`
   included. It holds the library's tables only; your application tables follow your own schema.
4. Provision again with 0.2.0: key versions, field policies, counterparties and checkpoint signers.
   New keys are created; keep the old keys and their secret store while you still hold data or
   backups protected with them.
5. Move the data: a process on 0.1.0-beta.15 opens each value from the old database, and a
   process on 0.2.0 protects it into the new one. A package loads one library version per process,
   so these are two processes; pass the plaintext only in memory or over a local channel you
   trust, never through files or logs.
6. Stop 0.1.0 senders and let queues drain: a 0.2.0 receiver refuses a 0.1.0 message as stale.
   Then switch every service to 0.2.0 together.
7. Check the move: open a few moved values, and verify the audit and erasure chains of the new
   database.

The old database keeps its audit and erasure chains as a record; 0.2.0 does not read it, and
its backups follow your retention rules.

What the library says when something is left over:

- At startup, a database from before 0.2.0 is refused (`invalid_config`): "the database was not
  created from the 0.2 schema (table schema_versions is missing or empty in the keys schema) ...".
  Point the configuration at the new database, and check the keys schema it names.
- Chain verification names an event written before 0.2.0 (an epoch in milliseconds, below
  10^14), even when its hash matches: "... has a time in milliseconds: it was written before
  0.2.0, or altered". It appears when old rows were copied into a 0.2.0 database (use a
  database created from the 0.2.0 schema instead), or when an event was changed.
- `erasure.time_zone` is refused as an unknown key: move it to the top-level `time_zone`.

### Changed

- Times in microseconds, UTC: every `*_datetime` (`timestamp(6)`, `DATETIME(6)`) and its
  `*_datetime_epoch` (microseconds since 1970-01-01T00:00Z) come from one clock reading, so they
  agree to the microsecond. MySQL no longer pads milliseconds. UUIDv7 identifiers keep
  milliseconds, as RFC 9562 defines them.
- The labels stay as they are (`AUDIT_EVENT:v1`, `ERASURE_EVENT:v1`, `AUDIT_CHECKPOINT:v1`,
  `WIRE:v1`); only the epochs in them are now in microseconds, and the checkpoint field is
  `created_datetime_epoch`. An older library does not refuse 0.2.0 data by its label: it fails
  where a column was renamed, and elsewhere it would read the times as milliseconds. Run one version against one database, and update every
  service together.
- Messages: the envelope field `sent_datetime_epoch` (was `timestamp_epoch_ms`) is in
  microseconds. Opening takes `now_datetime_epoch` (microseconds) and `window_seconds` (was
  `now_epoch_ms` and `window_ms`; divide a window in milliseconds by 1000). A message from a
  0.1.0 sender is refused as stale.
- The `Clock` port (`now_datetime_epoch`), security log events (`event_datetime_epoch`, counts
  `since_datetime_epoch`) and the replay guard's expiry (`expires_datetime`) are in
  microseconds. The `Clock` returns, and the replay guard's `record` and
  `purge_expired_replay` take, a `time::UtcMicros`, so a value in milliseconds cannot be passed
  by mistake.
- Message sealing refuses a `sent_datetime_epoch` below 10^14 (a time in milliseconds), and
  opening refuses such a `now_datetime_epoch` and a `window_seconds` outside 1 to 86400
  (`invalid_request`).
- Erasure replay after a restore takes `since_datetime_epoch` (microseconds; a value in milliseconds or
  later than now is refused).
- Policy-pack imports write their epochs in microseconds.
- One time zone for the library: top-level `time_zone` (was `erasure.time_zone`, now refused by
  name) names the IANA zone for every calendar date the library reckons: erasure dates, and the
  policy dates (profile assignments, algorithm dates) that a new key version is checked against.
  Without it, both use the UTC date; stored times stay UTC. The CBOM export's inventory window
  stays on its UTC timestamp. The core type is `retention::TimeZone` (was
  `retention::ErasureTimeZone`); the provisioning services take it with `with_time_zone`, as the
  erasure services do.
- Signed checkpoints (`AUDIT_CHECKPOINT:v1`, contracts Section 4.5): the field
  `last_audit_event_id` is now `last_event_id` for both chains, and the JSON form carries
  `event_count` and `created_datetime_epoch` as integers. The signed bytes are unchanged (the
  signature covers the values in order, not the names). A checkpoint in the old form, with
  another key, or with a number in a string is refused (`invalid_request`); read them strictly
  before keeping copies. The schema names the column `last_event_id` in `audit_checkpoints` and
  `data_subject_erasure_checkpoints`, and checks the chain name and the signer key id (visible
  ASCII, at most 512 bytes).
- `audit_checkpoints.trusted_keys` takes, per key id, either the public key (as before) or
  `{ "public_key_b64", "status", "chains" }`. The status decides what its checkpoints do:
  `active` (signs and verifies), `verify_decrypt_only` (verifies only), `disabled` (its
  checkpoints are skipped and listed), `compromised_revoked` (its checkpoints fail, naming the
  key), `destroyed` (no public key kept; its checkpoints fail). `chains` limits a key to
  `key_lifecycle_audit_log` or `data_subject_erasure_events`. Before each checkpoint is signed,
  the signer is checked against the trusted keys (when any are configured): only an `active` key
  trusted for the chain, with the same public key, may sign; otherwise `invalid_config`. Retire a
  key with `verify_decrypt_only` rather than removing it (contracts Section 4.5).
- A check that asks for checkpoints and ends with none checked is refused: an empty list, nothing
  stored, or every checkpoint signed by a `disabled` key (`store_data_invalid` for the last).
  The C `replay_erasure_events` with trusted keys checks the stored checkpoints by default and
  is refused (`invalid_request`) when there are none; `include_stored` false replays on the hash
  chain alone. A checkpoint copy must carry every key (`last_event_id` is `null` on an empty
  chain, never left out).
- Two events that follow the same event (possible only where the unique key on
  `prev_row_hash` was dropped) fail verification with "a second branch", before the walk.
- `record_trigger` refuses an `occurred_on` after today (in `time_zone`; without one, after
  tomorrow in UTC), unless simulated dates are allowed.

### Added

- The schema records its series: table `security_keys.schema_versions` holds one row, `0.2`.
  Opening an engine, provisioning or erasure handle reads it and refuses a database created
  from another series, or one without the table (created before 0.2.0), with one message that
  names what was found. The erasure operator role reads the table (new grant).
- Configuration `erasure.allow_simulated_dates` (default false). A simulated future date
  (`simulate_future_date`, the `*_simulate_future_date` methods) is refused unless it is true:
  set it only for tests that move time forward, never where erasure runs on real data. Tests
  that simulated dates in 0.1.0-beta.15 need this setting.
  The production profile refuses it (`invalid_config`).
- The schema checks every `*_datetime_epoch` column: the database refuses a value below 10^14
  (1973-03-03 in microseconds), so a time in milliseconds or seconds cannot be stored.
- Fuzz target `core_requests`: core operations as JSON requests through the C library.
- Coverage rule for checkpoint verification: `min_checkpoints` (distinct checkpoints checked)
  and `min_covered_events` (events covered by the newest one); a check that covers less fails
  with `store_data_invalid` ("checkpoint coverage not met"). Rust: `CoverageRule`; C library:
  the two fields on `verify_audit_chain`, `verify_event_chain` and `replay_erasure_events`.
- Verification reports say what was covered: `checkpoints_checked` (distinct checkpoints),
  `checkpoint_covered_events`, `checkpoints_skipped` (ids signed by a disabled key) and, when
  copies were given without `include_stored`, `stored_not_in_copies` (stored checkpoint ids
  missing from the copies). The C `verify_audit_chain` answers with them too.
- Erasure replay checks the chain against checkpoints first: with trusted keys, the stored ones
  by default; `checkpoints` adds copies kept elsewhere, `include_stored` says whether the stored
  ones count, and the coverage rule applies (Rust
  `Erasure::replay_erasure_events_with_checkpoints`).
- Optional `erasure_checkpoints` section: its own signer and trusted keys for the erasure chain;
  without it, `audit_checkpoints` serves both chains as before. A key it trusts (by id or public
  key) that `audit_checkpoints` also trusts for the audit chain is refused (`invalid_config`).
- The provisioning and erasure handles record their provider inventory at startup, as the
  engine does (at most once an hour per process), with their database connection; a checkpoint
  signer reached over the network is recorded as connection `checkpoint_signer`, so a TLS 1.2
  opt-out there shows in the CBOM. The node name is `<database env_prefix>_NODE_ID`, else
  `HOSTNAME` or `COMPUTERNAME`, as for the engine. Without `service_name` or a node name, one
  `inventory_not_recorded` warning line says why, and the handle still opens. The erasure
  operator role may write and refresh its inventory rows (new grant: `SELECT` on three columns,
  `INSERT`, and `UPDATE` of the observation time).
- A warning line `time_zone_not_set` when a provisioning or erasure handle opens without
  `time_zone`.
- Release: both macOS libraries are checked with `codesign --verify`; an Intel library whose
  linker signature does not verify is signed ad hoc, and an Apple silicon one fails the job.

## [0.1.0-beta.15] - 2027-01-01

The last 0.1.0 release. Users of 0.1.0-beta.14 and earlier should upgrade: erasure no longer
runs on a future day by mistake, the erasure event chain can be certified by signed checkpoints,
and its verification reads the chain in pages. 0.2.0 starts afresh, with times in microseconds
and a fresh database (see the specification's
[project status](https://github.com/pqc-agility/spec/blob/main/docs/project-status.md)).

### Added

- Erasure dates in a named time zone: configuration `erasure.time_zone`, an IANA name such as
  `Asia/Kolkata` or `America/New_York`; none by default (the UTC date). `Erasure::today` gives today's date there,
  `Erasure::process_due_today` runs the daily job for it (the job no longer passes a date), and
  the future-day refusal becomes exact (without a zone, one day of tolerance stays). An unknown
  name, a bare abbreviation or rule name (`IST`, `EST`), a fixed offset (`+05:30`, `Etc/GMT-5`), or
  other letter case than the time zone database's is refused at startup (`invalid_config`).
  Stores: `with_time_zone`, `today`, `process_due_today`; core: `retention::ErasureTimeZone`. C
  library: a `today` operation (`{today, time_zone}`), and `process_due` without `today`. Times
  stay in UTC in the database. Design note: the zone is only for calendar dates (when a retention
  period ends in a place); an application converts its users' times itself. IANA names carry the
  daylight saving rules, which abbreviations and offsets do not; a zone per tenant may follow.
  New dependency: `jiff` 1.1.1 (MIT OR Unlicense), reading the operating system's time zone
  database and falling back to a bundled copy (`jiff-tzdb`) where there is none (Windows, slim
  containers).
- Signed checkpoints of the erasure event chain (`AUDIT_CHECKPOINT:v1` with chain name
  `data_subject_erasure_events`, contracts Section 4.5; vector `erasure-checkpoint-001`).
  `Erasure::write_checkpoint` signs the chain head with the `audit_checkpoints` signer, which
  serves both chains, and stores it in `data_subject_erasure_checkpoints`; `Erasure::checkpoints`
  lists them; `Erasure::verify_event_chain_with_checkpoints` checks every signature under the
  configured trusted keys, then the chain at each checkpoint's event count. A chain rebuilt with
  valid hashes, removed events, an unknown key, a checkpoint of the audit chain, or one past the
  end of the chain fail. C library: `write_erasure_checkpoint`, `erasure_checkpoints`, and
  `verify_event_chain` with `checkpoints` and `include_stored` (its response adds
  `checkpoints_checked`). Needs the schema upgrade `2027-01-erasure-checkpoints.sql`; the erasure
  operator's credentials need permission to sign with the checkpoint key.

- C library: on Linux and macOS the library records its versioned name, `libpqc_agility.so.2`
  (SONAME) and `@rpath/libpqc_agility.2.dylib` (install name), from the C ABI major version. A C
  program linked with `-lpqc_agility` records that name, so it never loads a library of another
  major version. The release archives carry the versioned name as a link to the library, whose
  own file name is unchanged; the language packages load the library by its path, as before.

### Changed

- A checkpoint of another chain is refused with a message that names both chains (it was
  "unsupported algorithm or chain").
- Erasure event chain: `verify_event_chain` and `verify_event_chain_with` (PostgreSQL, MySQL and
  MariaDB) read the chain 500 linked events per query instead of one, in the same read-only
  snapshot. Each event is still checked on its own and the result is the same; a long chain
  needs far fewer round trips to the database.
- An erasure on a future day is refused: `request_erasure` and `process_due` (the stores' and
  `Erasure`'s) refuse a `today` more than one day after the clock's UTC date with
  `invalid_request`, as it would erase data before its retention ends. Tests and simulations that
  move time forward call `request_erasure_simulate_future_date` and `process_due_simulate_future_date`;
  C library: `simulate_future_date: true` on `request_erasure` and `process_due`.
- Checking the erasure chain against checkpoints with none to check is refused:
  `verify_event_chain_with_checkpoints` with an empty list, and C `verify_event_chain` whose
  `checkpoints`/`include_stored` end with none, answer `invalid_request`, so a missing set of
  copies never passes as checked (the chain alone is `verify_event_chain`). `checkpoints_checked`
  counts each checkpoint once (a kept copy and its stored row are one).

## [0.1.0-beta.14] - 2026-12-31

Users of 0.1.0-beta.13 and earlier should upgrade. This release fixes legal hold weaknesses: with
two holds on one data subject, releasing one lifted both, so a scheduled erasure could run under
the other; and a hold placed after a backup was lost when that backup was restored. Fixes go
into new releases only (see the specification's
[stability and versioning](https://github.com/pqc-agility/spec/blob/main/docs/stability-and-versioning.md)).

What to check when updating:

- Run the schema upgrade `upgrades/2026-12-hold-placed.sql` (MySQL, MariaDB or PostgreSQL) before
  updating the services that place legal holds: they now record the outcome `hold_placed`, which
  older databases refuse.
- Run the schema upgrades `upgrades/2026-12-erasure-chain.sql` and then
  `upgrades/2026-12-head-ids.sql` before updating the services that run erasures or write audit
  events. The first adds the erasure event hash chain; events written before it stay outside the
  chain, and `verify_event_chain` counts them. The second gives the head tables
  (`audit_chain_head`, `data_subject_erasure_head`, `data_subject_erasure_chain_head`) a UUID
  primary key: the library now creates each head row itself, with a UUIDv7 it generates, at first
  use, so a new database has no seeded rows. A role of your own that writes audit events needs
  `INSERT` and `UPDATE` on `audit_chain_head`; one that runs erasures needs `SELECT`, `INSERT` and
  `UPDATE` on `data_subject_erasure_head` and `data_subject_erasure_chain_head`.
- Rust, own store adapters: `DataSubjectKeyRepository::delete` (and its async form) takes a
  fourth argument, `counter_id`, a new UUIDv7 for the erasure counter's row, used only when the
  store creates that row at the first deletion.
- Run `upgrades/2026-12-legal-holds.sql` before updating the services that place or release
  legal holds: each hold now has a record of its own (`data_subject_legal_holds`), and erasure
  events name the hold. A role of your own that runs erasures needs `SELECT`, `INSERT` and
  `UPDATE` on `data_subject_legal_holds`.
- Legal hold history starts with this version: holds placed before it have no record and no
  `hold_placed` event, so a replay after a restore does not place them again, and releasing one
  hold by its identifier cannot name them. Releasing every hold of the subject (no identifier)
  releases them. Check the holds that matter after the upgrade, and place them again through the
  erasure service if needed, so that each gets a record.
- Rust, Python, PHP, Node.js, Java: `set_legal_hold` returns the hold (its identifier and the
  keys held) instead of a number, and `release_legal_hold` returns the holds and keys released
  instead of a number. The C library's responses only gain fields (`legal_hold_id`,
  `holds_released`).
- Rust: `Engine::set_legal_hold`, `Engine::release_legal_hold`, `Engine::erase_data_subject` and
  `Engine::reinstate_data_subject`, and their `AsyncEngine` forms, are removed (see Removed). Use
  the erasure service: `pqc_agility::Erasure::set_legal_hold`, `release_legal_hold`,
  `request_erasure` and `reinstate`. The enum `ErasureOutcome`, which only the engine's erasure
  returned, is removed too.
- **Breaking (Rust):** `Erasure::release_legal_hold` takes a fourth argument, `legal_hold_id:
  Option<&str>`: `None` releases every open hold of the subject, as before; a hold identifier
  releases that hold only.
- Update every service that writes erasure data (the erasure service, and engines that erase)
  together, before the first erasure event of this version is written. An older library writing
  afterwards adds an event without a hash, and `verify_event_chain` (and so the replay) then fails
  until the schema owner, having checked the event, records it in the chain head:
  `UPDATE data_subject_erasure_chain_head SET unchained_event_count = <events without a hash>,
  unchained_until_datetime_epoch = <newest one's event_datetime_epoch> WHERE chain_name =
  'data_subject_erasure_events'`. An older library also does not move the erasure counter, whose
  row the schema no longer seeds, so engines of this version notice its erasures only when their
  key cache expires.
- Rust, Python, PHP, Node.js, Java, C library: `replay_erasure_events` takes an actor (C library:
  the `actor` field) and records a `replayed` erasure event for each data subject whose keys it
  changed. `since_epoch_ms` must be Unix milliseconds (10^11 or more) and not later than now;
  anything else is refused with `invalid_request`.
- Rust: `EventChainReport` gains `last_row_hash` and `last_erasure_event_id` and is no longer
  `Copy`.
- The schema upgrades `2026-12-erasure-chain.sql` and `2026-12-legal-holds.sql` give
  `pqca_erasure_operator` UPDATE only on the columns the library changes: on
  `data_subject_erasure_chain_head` the last event, last hash and update time, and on
  `data_subject_legal_holds` the release columns. A role of your own that runs erasures needs the
  same column grants, and no table-wide UPDATE on these two tables.
- Schema: the index `idx_dsee_legal_hold` (`legal_hold_id`, `outcome`) on
  `data_subject_erasure_events`, for the hold-record check of `verify_event_chain`; added by the
  upgrade `2026-12-legal-holds.sql`.
- Node.js: methods that take an options object refuse a plain value in its place, an unknown
  option name, and an identifier option that is not a string (`invalid_request`).

### Added

- C library, engine form: the file operations of the core form (`seal_file_start`,
  `seal_file_chunk`, `seal_file_finish`, `open_file_start`, `open_file_chunk`,
  `file_chunk_location`, `file_chunks_for_range`, `verify_file_start`, `verify_file_chunk`,
  `verify_file_finish`, `file_close`, `file_prefix_length`, `file_footer_length`). The start
  steps take `key_label` in place of `keys_id`: the engine resolves the keys, with the key change
  check, and `seal_file_start` takes `org_id` and returns the new `file_id`. The application still
  moves the bytes; chunks stay at most 8 MiB. No new C function: the C ABI stays 2.0.
- Rust: the blocking `Engine` gains `file_keys_for_write`, `file_keys_for_read`, `core` and
  `new_id`, as `AsyncEngine` has.
- PostgreSQL: `<prefix>_CRL_FILE`, a PEM file of certificate revocation lists checked on every
  new connection. A revoked server certificate, a list past its next update time, or no list
  from an authority in the server's chain refuses the connection, with the reason in the error.
  The file is read again when it changes; while a changed file cannot be read, new connections
  are refused. MySQL and MariaDB have no such setting: their client offers no revocation list.
- Placing a legal hold through the erasure service records an erasure event, `hold_placed`, with
  the hold reason as its reference (no personal data, as before). Releasing one already recorded
  `hold_released`.
- Erasure events form a hash chain, `ERASURE_EVENT:v1` (contracts Section 4.4, vector
  `erasure-chain-001`), as the key lifecycle audit log does: each event's `row_hash` covers the
  previous one, and `data_subject_erasure_chain_head` records the last. `verify_event_chain`
  (Rust `Erasure`, C library erasure handle) recomputes the chain and fails if an event was
  changed outside the library or inserted between two others, if a chained event or the head is missing, or if the
  events written before the chain began changed: the head records their number
  (`unchained_event_count`) and the newest one's time (`unchained_until_datetime_epoch`) when the library
  creates it. The result includes `last_row_hash` and `last_erasure_event_id`: keep them, with the
  event count, outside the database, and compare them at the next verification to detect events
  removed with the head set back, or a chain rebuilt by someone who can write to the database.

- Legal holds are recorded one per hold, with an identifier (`data_subject_legal_holds`): a data
  subject can have several, and the keys stay held until every one is released, with the reason
  of the latest open hold. `release_legal_hold` takes an optional `legal_hold_id` to release one
  hold; without it, every open hold of the subject. `ERASURE_EVENT:v1` includes the hold
  identifier, so the chain covers which hold each event placed or released.
- `verify_event_chain_with(previous)` (Rust `Erasure`; C library: `verify_event_chain` with
  `previous_events` and `previous_last_row_hash`, both or neither, neither null): checks the chain against a report kept from an
  earlier verification. Its last hash must still be the hash of event number `events`, so events
  removed and the head set back to match fail. Verification also fails when a legal hold record
  has no `hold_placed` event for its tenant and data subject, a closed one no `hold_released`
  event with its releasing actor and reference (compared exactly), or an open one a `hold_released` event (a record
  inserted, closed, re-opened or changed outside the library). Events after the saved position
  can still be removed without trace, and a matching well-formed event appended by someone with
  write access passes until signed checkpoints cover the erasure chain.
- `replay_erasure_events` on the `Erasure` facade (Rust) and the C library's erasure handle:
  verifies the erasure event chain first and replays nothing if it fails; then deletes again
  every key erased since the backup, and every key with a tombstone, and sets legal holds again
  from the hold records. Returns the keys deleted and the hold changes.

### Removed

- Rust: `Engine::set_legal_hold`, `Engine::release_legal_hold`, `Engine::erase_data_subject`,
  `Engine::reinstate_data_subject` and their `AsyncEngine` forms, with `subject::ErasureOutcome`.
  They recorded no erasure event, so their holds and erasures had no history, were not replayed
  after a restore, and applied no retention constraint. The erasure service (`pqc_agility::Erasure`,
  and the C library's erasure handle used by every package) does all four with events. The engine
  no longer records audit events named after them.

### Changed

- An erasure request (and the scheduled job) defers every label of a data subject while any of
  its legal hold records is open, even where a key's flag was cleared. A subject key created
  while a hold is open starts out held, with the reason of the latest open hold.
- Placing a legal hold on a subject whose keys are held without a record (held before this
  version) first records that hold, with its own `hold_placed` event, so releasing the new hold
  by its identifier no longer releases the old one as well.
- `request_erasure` with the same tenant, subject, label scope and `request_ref` as an earlier
  pending or completed request returns that request (processed again while pending) instead of
  creating a second one; a completed one counts only while the subject has no keys in that
  scope, so after a reinstatement and new keys the same reference starts a new request. A
  request for every label of a subject with no subject keys and no
  tombstones erases nothing, is closed as cancelled with a `cancelled` event, and reports
  `completed: false`.
- `replay_erasure_events` keeps a key created after its erasure event (a new key after
  reinstatement; keep the clocks of the application servers and the erasure service
  synchronized), and runs in one transaction that locks the erasure chain head first: its
  deletions, hold changes and `replayed` events commit together.
- `verify_event_chain` reads one snapshot (an event appended meanwhile no longer makes a sound
  chain fail), and requires the head's last event identifier to be the last event of the chain;
  `last_erasure_event_id` in the result is that event's.
- `set_retention`, `record_trigger` and `release_retention` lock the erasure chain head first,
  like the other erasure operations.
- MySQL and MariaDB: deleting a data subject's keys (`DataSubjectKeyRepository::delete`) reads
  the open hold records with a shared lock before it locks the key rows, so it cannot deadlock
  with placing a hold.
- `cancel_request` and `reinstate` lock the erasure chain head first, as the other erasure
  transactions do.
- Error messages: an engine that cannot read the database at open reports the database's own
  reason (`store_unavailable`, `store_refused`, ...) with a hint to check the connection settings;
  only a missing table or column points to the schema upgrade. Missing or invalid settings name
  the variable with its prefix (`PQCA_DB_ACTOR_ID is required`), unreadable files give their
  path, and a cryptographic failure says what its reason means (`key_not_found: no key for this
  label, version, counterparty or data subject ...`) instead of repeating the reason.
  The conformance vectors `core-operations-v1` carry the new messages (81 error entries; only
  the message text changed, not the reasons, responses or randomness). Match errors on their
  reason; the message text may still change before 1.0.

### Fixed

- `replay_erasure_events` (PostgreSQL, MySQL, MariaDB) now sets legal holds again from the hold
  records, as well as deleting erased keys again. Before, a hold placed after a backup was lost
  when that backup was restored, and a later erasure request could then run despite it.
- The legal hold transactions lock the erasure event chain head before the subject keys, as
  every other erasure transaction does, so two of them can no longer deadlock.
- `replay_erasure_events` also deletes every subject key that still has a tombstone (one not
  reinstated). Before, a key erased through the former `Engine::erase_data_subject`, which wrote a tombstone
  but no erasure event, came back with a restore and stayed.

## [0.1.0-beta.13] - 2026-12-30

What to check when updating:

- Run the schema upgrade `upgrades/2026-12-erasure-head.sql` (MySQL, MariaDB or PostgreSQL)
  before updating, whatever the settings: subject-key deletions now move its erasure counter in
  the same transaction, and the key change check, now on by default, reads it (an engine refuses
  to open without it and names the script). Update the services that run erasures before the
  others, so every erasure moves the counter. A role of your own that deletes subject keys needs
  `UPDATE` on `data_subject_erasure_head`.
- A `<prefix>_APP_SCHEMA` that is set but empty is now refused (see Changed); unset it if the part
  needs no application schema.
- Rust: `PgConfig` and `MySqlConfig` have a new public field, `client_cert`; code that builds them
  with a struct literal adds `client_cert: None`. Code that uses `new` or `from_env` is unaffected.
- Rust: `KeyMetadataRepository` (and its asynchronous form) has two new methods, `change_marks`
  and `changes_after`, with defaults; a custom metadata store implements them to use the key
  change check.

### Added

- The policy evaluation report has `inventory_rows_skipped`, and a CBOM export that left inventory
  rows out has the metadata property `pqc-agility:inventory_rows_skipped`, so the count reaches
  whoever reads the report, not only standard error. Rust: a new public field on
  `EvaluationReport` and on `CbomInput`.
- Failure counts for monitoring: `security_counts` (Rust `Engine::security_counts`, C library
  operation `security_counts`) returns the failures since the engine opened, by reason code and by
  operation, for example `signature_invalid` and `open_field`. Every failure the caller receives
  is counted. Read the counts on your own schedule and export them to your monitoring; a rise in
  `signature_invalid`, `mac_invalid` or `replay_detected` can mean tampering or a replay.
- Drop cached keys at once: `invalidate_keys` (Rust `Engine::invalidate_keys`) drops every cached
  key, or every version of one key label (of one organization, optionally). Call it when your own
  queue or notification says a key was revoked, disabled or destroyed; the next use reloads the
  key and checks its status.
- Key change check before every operation (`cache.key_change_check`, `"every_operation"` by
  default, or `"off"`): before each operation the engine reads the audit chain's head and a new
  erasure counter (one small query) and, when they moved, drops the cached keys changed since: a
  key revoked or a new version, a partner suspended or its new key, a wire policy, a person's
  erased key. A change committed through the library before an operation starts is therefore
  seen by that operation, on every service, with no interval, background thread or clock
  involved. If the database cannot be reached, cached keys keep serving and the failure is
  counted (operation `key_change_check`). A key loaded while keys are being dropped is used for
  that call but not cached. Rows changed by hand in SQL bypass the audit chain and are not seen:
  make every change, emergency revocations included, through the provisioning service. Measured
  locally: about 1 to 1.5 ms per operation over container networking. Rotation and validation
  batches count each row as one operation: one check per row, not one per step of the row
  (measured locally on PostgreSQL, 10,000 rows: rotation 10% and validation 8% faster).
- Key time limits per label: `cache.key_ttl_seconds_by_label` (key label to 0–86400 seconds)
  overrides `cache.key_ttl_seconds` for that label, so the most sensitive keys stay in memory for
  seconds and others for minutes. With the check on, the time limit only bounds how long unwrapped
  keys stay in memory; it is no longer how changes spread. Rust:
  `Engine::with_key_ttl_for_label`.
- TLS client certificates for the databases: `<prefix>_CLIENT_CERT_FILE` and
  `<prefix>_CLIENT_KEY_FILE` (PEM, both or neither) for PostgreSQL and MySQL. With PostgreSQL's
  `cert` authentication, the password may then be left empty.

### Fixed

- Messages within one organization: the sending part no longer loads the receiving part's
  decapsulation key, and the receiving part no longer loads the sending part's signing key, so
  each part's secrets-store policy can refuse it the other's private key (as for stored values in
  0.1.0-beta.12). A MAC or symmetric key is still loaded by both sides, since both need it.

### Changed

- `<prefix>_APP_SCHEMA` set to an empty value fails with `invalid_input` when the part opens, as
  the keys and subject schema settings already do, instead of being treated as unset.

## [0.1.0-beta.12] - 2026-12-29

What to check when updating:

- A `<prefix>_KEYS_SCHEMA` or `<prefix>_SUBJECT_SCHEMA` that is set but empty is now refused
  (see Changed); unset it to use the default schema.
- A reader whose secrets-store policy allowed the signing key only so that reads worked can now
  be refused it (see Fixed).

### Added

- Open a file only if it is the one you expect: `Engine::open_file_expecting` and
  `open_file_range_expecting` take the `file_id` you stored with the object's reference, and the C
  library's `open_file_start` takes an optional `file_id`. Another file, even a valid one under the
  same key, fails with `context_mismatch` before any plaintext is written. The existing functions
  are unchanged. `verify_file_start` takes the same optional `file_id`.

### Fixed

- Messages: a receiver keeps each message ID until the message is no longer fresh, counted from
  the later of its arrival and its own timestamp, plus 60 seconds for the clock of the host that
  purges expired IDs. Before, a message whose sender's clock ran ahead could be accepted a second
  time after the purge.
- Reading a protected value no longer loads the writer's signing key: a signature is checked with
  the public key, so the secrets store can refuse readers the signing key. A MAC still needs its
  secret to be checked. Protecting never loads the decapsulation key.
- Data subjects' keys (Mode C): at most 10,000 are kept per engine, and expired keys are removed
  rather than kept until the process ends. An erasure run by another process reaches a running
  engine when its cached key expires (`cache.key_ttl_seconds`).

### Changed

- Clearer messages, with the same reason codes:
  - PostgreSQL: a server that does not accept TLS, or a TLS handshake that fails, is named in the
    `store_unavailable` message (it said only "postgres unavailable").
  - A stored value with a property the library does not write (such as a whole database row)
    names the property, when it is a plain name, and lists the accepted ones (`value_malformed`).
  - A schema, table or column name the library refuses says "invalid identifier" and which
    characters are accepted (it said "invalid schema name" for all three).
- `<prefix>_KEYS_SCHEMA` or `<prefix>_SUBJECT_SCHEMA` set but empty fails with `invalid_input`
  (it used the default schema without a word). Unset, they keep their defaults.
- The checkpoint signer's connection (AWS KMS or Vault Transit) set to accept TLS 1.2 writes the
  `tls12_allowed` line in the production profile, like the other parts' connections.
- An engine that runs for days records its provider inventory again once a day, on its next call,
  so the policy evaluator's 7-day window keeps seeing it. A failed write only writes
  `inventory_not_recorded`.
- An inventory row whose algorithms or connections do not parse (one the library did not write) is
  left out of the CBOM export and the policy evaluation, which go on with the newest row that
  parses for that node, service and provider; one JSON line on standard error counts them: `{"pqca_warning": "inventory_row_skipped", "part", "count", "message"}`.

## [0.1.0-beta.11] - 2026-12-28

Before updating, run the schema upgrades `2026-12-inventory-connections.sql`, then
`2026-12-inventory-content-hash.sql` (see Changed).

`0.1.0-beta.10` was tagged but never published: a review before its release found that engines
wrote provider-inventory rows on every open, and stopped if that write failed. Its changes are
listed here, with that fixed.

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
- **Engines record their provider inventory when they start** (Blueprint Section 6.2), so the CBOM
  lists every node's cryptographic modules without code in the application. Each row now also
  holds the node's outbound connections and the TLS they accept (`connections_json`). What to
  check when updating:
  * Run the schema upgrades `2026-12-inventory-connections.sql` and then
    `2026-12-inventory-content-hash.sql` (MySQL, MariaDB or PostgreSQL, from
    `spec/schema/<dialect>/upgrades/`) as the schema owner before updating.
  * One row is kept per distinct observation (`content_sha256`, unique): an unchanged observation
    only has its time refreshed, at most hourly, and a process skips the write for an hour after
    recording the same one. An engine opened for every request (PHP-FPM, serverless) therefore
    adds no rows.
  * The inventory is evidence, not a protection: if it cannot be written, the engine still opens
    and writes one JSON line to standard error,
    `{"pqca_warning": "inventory_not_recorded", "part": ..., "reason": ..., "message": ...}`.
  * The node name is `<database prefix>_NODE_ID`, else `HOSTNAME`, else `COMPUTERNAME`, else the
    Linux host name. In the production profile, set `<database prefix>_NODE_ID` where none of
    these is set (for example on macOS): otherwise `invalid_input`, naming the variable.
  * The runtime role inserts into `crypto_provider_inventory` and may update its two time columns
    (`observed_datetime`, `observed_datetime_epoch`); the second upgrade grants that.
  * `node_id` and `language_runtime` refuse control and Unicode format characters (such as
    bidirectional overrides).
  * `record_inventory` (PostgreSQL and MySQL stores) takes the connections as a new last argument.
- **TLS 1.2 stays allowed in production only by `<prefix>_TLS_MIN_VERSION=1.2`, and is now
  visible:** at startup each such connection writes one JSON line to standard error,
  `{"pqca_warning": "tls12_allowed", "part": ..., "connection": ..., "env_prefix": ..., "message": ...}`,
  and the CBOM lists it as a TLS 1.2 protocol entry marked quantum-vulnerable. Nothing is refused:
  when a regime ends TLS 1.2 is recorded in its policy pack, not in the library. A standard error
  that cannot be written is ignored.

### Added
- **CBOM protocol entries:** one per TLS version a node's connections accept, with its cipher
  suites and key exchange groups (the post-quantum group X25519MLKEM768 is offered first for TLS
  1.3); each service depends on them.
- **CBOM fields from CERT-In's minimum elements** (Technical Guidelines on SBOM, QBOM, CBOM,
  AIBOM and HBOM, version 2.0, Table 9): algorithms have `oid` (from their standards; none where
  no identifier is assigned, such as AES-CTR) and `classicalSecurityLevel`; keys have `id`,
  `size` (symmetric keys only) and `activationDate`.
- **`language_runtime`** in the configuration: the language package that opens the engine names
  itself and its runtime for the inventory; Rust programs get `Rust`.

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

[Unreleased]: https://github.com/pqc-agility/pqc-agility-rust/compare/v0.2.0-beta.1...HEAD
[0.2.0-beta.1]: https://github.com/pqc-agility/pqc-agility-rust/compare/v0.1.0-beta.15...v0.2.0-beta.1
[0.1.0-beta.15]: https://github.com/pqc-agility/pqc-agility-rust/compare/v0.1.0-beta.14...v0.1.0-beta.15
[0.1.0-beta.14]: https://github.com/pqc-agility/pqc-agility-rust/compare/v0.1.0-beta.13...v0.1.0-beta.14
[0.1.0-beta.13]: https://github.com/pqc-agility/pqc-agility-rust/compare/v0.1.0-beta.12...v0.1.0-beta.13
[0.1.0-beta.12]: https://github.com/pqc-agility/pqc-agility-rust/compare/v0.1.0-beta.11...v0.1.0-beta.12
[0.1.0-beta.11]: https://github.com/pqc-agility/pqc-agility-rust/compare/v0.1.0-beta.9...v0.1.0-beta.11
[0.1.0-beta.9]: https://github.com/pqc-agility/pqc-agility-rust/compare/v0.1.0-beta.8...v0.1.0-beta.9
[0.1.0-beta.8]: https://github.com/pqc-agility/pqc-agility-rust/compare/v0.1.0-beta.7...v0.1.0-beta.8
[0.1.0-beta.7]: https://github.com/pqc-agility/pqc-agility-rust/compare/v0.1.0-beta.6...v0.1.0-beta.7
[0.1.0-beta.6]: https://github.com/pqc-agility/pqc-agility-rust/compare/v0.1.0-beta.5...v0.1.0-beta.6
[0.1.0-beta.5]: https://github.com/pqc-agility/pqc-agility-rust/compare/v0.1.0-beta.4...v0.1.0-beta.5
[0.1.0-beta.4]: https://github.com/pqc-agility/pqc-agility-rust/compare/v0.1.0-beta.3...v0.1.0-beta.4
[0.1.0-beta.3]: https://github.com/pqc-agility/pqc-agility-rust/compare/v0.1.0-beta.2...v0.1.0-beta.3
[0.1.0-beta.2]: https://github.com/pqc-agility/pqc-agility-rust/compare/v0.1.0-beta.1...v0.1.0-beta.2
[0.1.0-beta.1]: https://github.com/pqc-agility/pqc-agility-rust/releases/tag/v0.1.0-beta.1
