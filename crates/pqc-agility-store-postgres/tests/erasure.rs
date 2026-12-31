//! Retention-aware erasure against PostgreSQL 19, ported from the MySQL test (environment as in
//! `tests/conformance.rs`).

// Tests may panic: a failed assertion or unwrap is a test failure. Library code may not
// (workspace lints in Cargo.toml).
// The engine's own hold calls are deprecated (they record no erasure event); still covered here.
#![allow(
    deprecated,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::print_stderr,
    clippy::cast_possible_truncation,
    clippy::string_slice
)]

use std::sync::Arc;

use pqc_agility_core::chain::ProviderChain;
use pqc_agility_core::crypto_core::{Binding, FieldContext, Reason};
use pqc_agility_core::engine::{Engine, SubjectPorts, SystemClock};
use pqc_agility_core::memory::KeySetSpec;
use pqc_agility_core::provider::CryptoProvider;
use pqc_agility_core::retention::{RetentionRule, add_days};
use pqc_agility_core::subject::LocalKeyWrapper;
use pqc_agility_provider_aws_lc::AwsLcProvider;
use pqc_agility_store_postgres::dev::{DevProvisioner, DevSecretStore};
use pqc_agility_store_postgres::erasure::{HoldRelease, PgErasureService};
use pqc_agility_store_postgres::provisioning::{ActorContext, ProvisioningError};
use pqc_agility_store_postgres::{PgConfig, PgPool, PgStore};

const ACTOR: &str = "0190f1a2-0000-7000-8000-000000000001";

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn uuid() -> String {
    let r: [u8; 10] = AwsLcProvider::new()
        .unwrap()
        .random_bytes(10)
        .unwrap()
        .try_into()
        .unwrap();
    pqc_agility_core::ids::uuid_v7(now_ms(), &r)
}

fn config(host: &str, port: u16, user: &str, password: &str) -> PgConfig {
    let mut c = PgConfig::new(host, user, password, ACTOR);
    c.port = port;
    c.app_schema = Some("app_service_example".into());
    c.require_tls = false; // disposable test server
    c
}

fn actor(request_ref: &str) -> ActorContext {
    ActorContext {
        actor_id: uuid(),
        request_ref: Some(request_ref.into()),
        correlation_id: uuid(),
    }
}

fn query_text(pool: &PgPool, sql: &str, param: &str) -> Vec<Option<String>> {
    let mut c = pool.get().unwrap();
    c.client()
        .unwrap()
        .query(sql, &[&param])
        .unwrap()
        .iter()
        .map(|r| r.get::<_, Option<String>>(0))
        .collect()
}

#[test]
fn retention_aware_erasure() {
    let (Ok(host), Ok(port)) = (
        std::env::var("PQCA_TEST_PG_HOST"),
        std::env::var("PQCA_TEST_PG_PORT"),
    ) else {
        eprintln!("skipped: PQCA_TEST_PG_HOST / PQCA_TEST_PG_PORT not set");
        return;
    };
    let port: u16 = port.parse().unwrap();
    let chain = Arc::new(ProviderChain::new(
        vec![Arc::new(AwsLcProvider::new().unwrap())],
        false,
    ));
    let open = |user: &str, pw: &str| {
        let c = config(&host, port, user, pw);
        let pool = c.pool().unwrap();
        let secrets = Arc::new(DevSecretStore::new(pool.clone(), "security_keys_dev").unwrap());
        let store = Arc::new(PgStore::with_pool(pool.clone(), &c, secrets.clone()).unwrap());
        (pool, secrets, store)
    };
    let (rt_pool, rt_secrets, rt) = open("pqca_rt", "rt-test-only");
    let (prov_pool, prov_secrets, _) = open("pqca_prov", "prov-test-only");
    let (erase_pool, _, _) = open("pqca_erase", "erase-test-only");

    // Two personal-data categories of one customer, each under its own label with a Mode C KEK.
    let (org, service) = (uuid(), format!("bank-{}", &uuid()[24..]));
    let dev = DevProvisioner::new(
        prov_pool,
        "security_keys",
        ACTOR,
        prov_secrets,
        chain.clone(),
    )
    .unwrap();
    let spec = KeySetSpec {
        cipher: "AES-256-CTR".into(),
        kem: None,
        ds_algorithm: "HMAC-SHA512".into(),
        blind_index: None,
        subject_kek: true,
    };
    for (label, column) in [
        ("marketing-pii", "newsletter_email"),
        ("kyc-pii", "pan_number"),
    ] {
        dev.provision(
            &Binding {
                org_id: Some(org.clone()),
                key_label: label.into(),
                key_version: 1,
            },
            &spec,
        )
        .unwrap();
        dev.put_field_policy(
            &service,
            "customers",
            column,
            "sensitive",
            label,
            true,
            "none",
            None,
            &[],
        )
        .unwrap();
    }
    // Key cache disabled so every read sees the current state.
    let engine = || {
        Engine::new(
            &service,
            chain.clone(),
            rt.clone(),
            rt_secrets.clone(),
            rt.clone(),
            Arc::new(SystemClock),
            0,
        )
        .with_data_subjects(SubjectPorts {
            keys: rt.clone(),
            wrapper: Arc::new(LocalKeyWrapper::new(chain.clone(), rt_secrets.clone())),
        })
    };
    let ctx = |column: &str, subject: &str| FieldContext {
        table: "customers".into(),
        column: column.into(),
        record_pk: vec![subject.to_owned()],
        row_version: None,
    };
    let reason = |r: Result<
        zeroize::Zeroizing<Vec<u8>>,
        pqc_agility_core::crypto_core::CryptoError,
    >| r.unwrap_err().reason();
    let svc = PgErasureService::new(
        erase_pool.clone(),
        "security_keys",
        "security_subject_keys",
        chain.clone(),
    )
    .unwrap();
    let today = "2026-12-20";

    // ---- Alice: marketing erasable now; KYC kept for AML and until the loan is settled + 7 years.
    let alice = uuid();
    let vm = engine()
        .protect_subject_field(
            &ctx("newsletter_email", &alice),
            b"alice@example.com",
            &alice,
            Some(&org),
        )
        .unwrap();
    let vk = engine()
        .protect_subject_field(
            &ctx("pan_number", &alice),
            b"ABCDE1234F",
            &alice,
            Some(&org),
        )
        .unwrap();
    svc.set_retention(
        Some(&org),
        &alice,
        Some("kyc-pii"),
        "AML record keeping (5 years)",
        &RetentionRule::Until("2031-12-31".into()),
        &actor("RET-1"),
    )
    .unwrap();
    let loan = RetentionRule::AfterTrigger {
        trigger: "loan_settled".into(),
        days: 2557,
    };
    svc.set_retention(
        Some(&org),
        &alice,
        Some("kyc-pii"),
        "Loan records (7 years after settlement)",
        &loan,
        &actor("RET-2"),
    )
    .unwrap();

    use pqc_agility_core::engine::KeyMetadataRepository;
    let erasures_before = rt.change_marks().unwrap().erasures;
    let d = svc
        .request_erasure(
            Some(&org),
            &alice,
            None,
            "DSR-2026-001",
            today,
            &actor("DSR-2026-001"),
        )
        .unwrap();
    assert_eq!(d.erased, vec!["marketing-pii".to_owned()]);
    assert!(
        rt.change_marks().unwrap().erasures > erasures_before,
        "the erasure moved the counter the engines read before each operation"
    );
    assert_eq!(d.deferred.len(), 1);
    assert_eq!(
        (
            d.deferred[0].key_label.as_str(),
            d.deferred[0].until.as_deref(),
            d.deferred[0].legal_hold
        ),
        ("kyc-pii", None, false),
        "the loan is not settled yet"
    );
    assert_eq!(d.deferred[0].bases.len(), 2);
    assert!(!d.completed);
    assert_eq!(
        reason(engine().open_subject_field(&ctx("newsletter_email", &alice), &vm, &alice)),
        Reason::KeyNotFound
    );
    assert_eq!(
        *engine()
            .open_subject_field(&ctx("pan_number", &alice), &vk, &alice)
            .unwrap(),
        b"ABCDE1234F"
    );
    // The erased label is tombstoned for this identifier.
    assert_eq!(
        engine()
            .protect_subject_field(&ctx("newsletter_email", &alice), b"x", &alice, Some(&org))
            .unwrap_err()
            .reason(),
        Reason::SubjectErased
    );

    // The loan is settled; the later of the two retention ends applies.
    assert_eq!(
        svc.process_due("2026-12-21", 100, &actor("JOB"))
            .unwrap()
            .iter()
            .filter(|e| e.data_subject_id == alice)
            .count(),
        0
    );
    assert_eq!(
        svc.record_trigger(
            Some(&org),
            &alice,
            "loan_settled",
            "2027-03-31",
            &actor("LOAN-77")
        )
        .unwrap(),
        1
    );
    let retained_until = add_days("2027-03-31", 2557).unwrap();
    assert!(retained_until.as_str() > "2031-12-31");
    let due = add_days(&retained_until, 1).unwrap();
    assert_eq!(
        svc.process_due(&retained_until, 100, &actor("JOB"))
            .unwrap()
            .iter()
            .filter(|e| e.data_subject_id == alice)
            .count(),
        0,
        "the last retained day is kept"
    );
    let next_due = query_text(
        &erase_pool,
        "SELECT next_due_date::text FROM security_keys.data_subject_erasure_requests WHERE request_id = $1::text::uuid",
        &d.request_id,
    );
    assert_eq!(next_due, vec![Some(due.clone())]);
    // The job reports what it erased, so the application clears those blind indexes.
    let erased = svc.process_due(&due, 100, &actor("JOB")).unwrap();
    let mine: Vec<&str> = erased
        .iter()
        .filter(|e| e.data_subject_id == alice)
        .map(|e| e.key_label.as_str())
        .collect();
    assert_eq!(mine, ["kyc-pii"]);
    assert_eq!(
        reason(engine().open_subject_field(&ctx("pan_number", &alice), &vk, &alice)),
        Reason::KeyNotFound
    );
    let status = query_text(
        &erase_pool,
        "SELECT status FROM security_keys.data_subject_erasure_requests WHERE request_id = $1::text::uuid",
        &d.request_id,
    );
    assert_eq!(status, vec![Some("completed".to_owned())]);

    // The application reinstates the identifier for marketing (e.g., the customer subscribes again).
    assert_eq!(
        svc.reinstate(Some(&org), &alice, "marketing-pii", &actor("CONSENT-9"))
            .unwrap(),
        1
    );
    assert!(
        engine()
            .protect_subject_field(
                &ctx("newsletter_email", &alice),
                b"alice@new.example",
                &alice,
                Some(&org)
            )
            .is_ok()
    );

    // The trail for Alice: identifiers, outcomes, and references only.
    let outcomes: Vec<String> = query_text(
        &erase_pool,
        "SELECT outcome FROM security_keys.data_subject_erasure_events WHERE data_subject_id = $1::text::uuid ORDER BY erasure_event_id",
        &alice,
    )
    .into_iter()
    .flatten()
    .collect();
    assert_eq!(
        outcomes,
        [
            "retention_set",
            "retention_set",
            "requested",
            "deferred_retention",
            "executed",
            "trigger_recorded",
            "executed",
            "reinstated"
        ]
    );

    // ---- Bob: a legal hold defers erasure until released.
    let bob = uuid();
    let vb = engine()
        .protect_subject_field(&ctx("pan_number", &bob), b"BOB", &bob, Some(&org))
        .unwrap();
    assert!(matches!(
        svc.set_legal_hold(Some(&org), &bob, " ", &actor("LH-12")),
        Err(ProvisioningError::Invalid(_))
    ));
    let hold = svc
        .set_legal_hold(Some(&org), &bob, "Litigation hold LH-12", &actor("LH-12"))
        .unwrap();
    assert_eq!(hold.keys, 1);
    // A second hold on the same subject: both must be released before the erasure can run.
    let hold2 = svc
        .set_legal_hold(Some(&org), &bob, "Regulator hold RH-3", &actor("RH-3"))
        .unwrap();
    assert_ne!(hold.legal_hold_id, hold2.legal_hold_id);
    let d = svc
        .request_erasure(
            Some(&org),
            &bob,
            None,
            "DSR-2026-002",
            today,
            &actor("DSR-2026-002"),
        )
        .unwrap();
    assert!(d.erased.is_empty() && d.deferred[0].legal_hold);
    assert!(
        !svc.process_due(today, 100, &actor("JOB"))
            .unwrap()
            .iter()
            .any(|e| e.data_subject_id == bob)
    );
    // Releasing the first hold keeps the keys held (by the second); releasing it again finds no
    // open hold.
    assert_eq!(
        svc.release_legal_hold(Some(&org), &bob, Some(&hold.legal_hold_id), &actor("LH-12"))
            .unwrap(),
        HoldRelease {
            holds_released: 1,
            keys_released: 0
        }
    );
    assert!(matches!(
        svc.release_legal_hold(Some(&org), &bob, Some(&hold.legal_hold_id), &actor("LH-12")),
        Err(ProvisioningError::NotFound(_))
    ));
    assert!(matches!(
        svc.release_legal_hold(Some(&org), &bob, Some("not-a-uuid"), &actor("LH-12")),
        Err(ProvisioningError::Invalid(_))
    ));
    assert!(
        !svc.process_due(today, 100, &actor("JOB"))
            .unwrap()
            .iter()
            .any(|e| e.data_subject_id == bob)
    );
    // Releasing every hold releases the second one and the keys.
    assert_eq!(
        svc.release_legal_hold(Some(&org), &bob, None, &actor("RH-3"))
            .unwrap(),
        HoldRelease {
            holds_released: 1,
            keys_released: 1
        }
    );
    assert!(
        svc.process_due(today, 100, &actor("JOB"))
            .unwrap()
            .iter()
            .any(|e| e.data_subject_id == bob)
    );
    assert_eq!(
        reason(engine().open_subject_field(&ctx("pan_number", &bob), &vb, &bob)),
        Reason::KeyNotFound
    );
    // Placing a hold is recorded with its reason, releasing it with the request reference; each
    // event names its hold.
    let trail: Vec<String> = query_text(
        &erase_pool,
        "SELECT outcome || ':' || request_ref || ':' || legal_hold_id::text \
         FROM security_keys.data_subject_erasure_events WHERE data_subject_id = $1::text::uuid \
         AND outcome LIKE 'hold%' ORDER BY event_datetime_epoch, erasure_event_id",
        &bob,
    )
    .into_iter()
    .flatten()
    .collect();
    let (h1, h2) = (&hold.legal_hold_id, &hold2.legal_hold_id);
    assert_eq!(
        trail,
        [
            format!("hold_placed:Litigation hold LH-12:{h1}"),
            format!("hold_placed:Regulator hold RH-3:{h2}"),
            format!("hold_released:LH-12:{h1}"),
            format!("hold_released:RH-3:{h2}"),
        ]
    );
    assert_eq!(
        query_text(
            &erase_pool,
            "SELECT COUNT(*)::text FROM security_keys.data_subject_legal_holds \
             WHERE data_subject_id = $1::text::uuid AND released_datetime IS NULL",
            &bob,
        ),
        [Some("0".to_owned())]
    );

    // ---- Hank: a hold with no record (placed before 0.1.0-beta.14, or by the deprecated engine
    // method) is released by releasing every hold, with one event that names no hold.
    let hank = uuid();
    engine()
        .protect_subject_field(&ctx("pan_number", &hank), b"HANK", &hank, Some(&org))
        .unwrap();
    erase_pool
        .get()
        .unwrap()
        .client()
        .unwrap()
        .execute(
            "UPDATE security_subject_keys.data_subject_keys SET legal_hold = TRUE, \
             legal_hold_reason = 'Old hold' WHERE data_subject_id = $1::text::uuid",
            &[&hank],
        )
        .unwrap();
    assert_eq!(
        svc.release_legal_hold(Some(&org), &hank, None, &actor("OLD-1"))
            .unwrap(),
        HoldRelease {
            holds_released: 0,
            keys_released: 1
        }
    );
    assert_eq!(
        query_text(
            &erase_pool,
            "SELECT outcome || ':' || COALESCE(legal_hold_id::text, 'none') \
             FROM security_keys.data_subject_erasure_events WHERE data_subject_id = $1::text::uuid",
            &hank,
        ),
        [Some("hold_released:none".to_owned())]
    );

    // ---- Carol: a cancelled request is never executed.
    let carol = uuid();
    let vc = engine()
        .protect_subject_field(&ctx("pan_number", &carol), b"CAROL", &carol, Some(&org))
        .unwrap();
    svc.set_retention(
        Some(&org),
        &carol,
        None,
        "Contract records",
        &RetentionRule::Until("2027-06-30".into()),
        &actor("RET-3"),
    )
    .unwrap();
    let d = svc
        .request_erasure(
            Some(&org),
            &carol,
            None,
            "DSR-2026-003",
            today,
            &actor("DSR-2026-003"),
        )
        .unwrap();
    assert_eq!(d.deferred[0].until.as_deref(), Some("2027-06-30"));
    svc.cancel_request(
        &d.request_id,
        "customer withdrew the request",
        &actor("DSR-2026-003"),
    )
    .unwrap();
    svc.process_due("2027-07-01", 1000, &actor("JOB")).unwrap();
    assert!(
        engine()
            .open_subject_field(&ctx("pan_number", &carol), &vc, &carol)
            .is_ok()
    );

    // ---- Dave: a restore brings an erased key back; replaying the erasure events removes it again.
    let dave = uuid();
    let vd = engine()
        .protect_subject_field(&ctx("pan_number", &dave), b"DAVE", &dave, Some(&org))
        .unwrap();
    let backup: Vec<Option<String>> = {
        let mut c = erase_pool.get().unwrap();
        let r = c
            .client()
            .unwrap()
            .query_one(
                "SELECT subject_key_id::text, org_id::text, data_subject_id::text, key_label, wrapping_key_version::text, \
                 wrap_algorithm_name, wrapped_key, created_datetime::text, created_datetime_epoch::text, created_by_sm_memb_id::text \
                 FROM security_subject_keys.data_subject_keys WHERE data_subject_id = $1::text::uuid",
                &[&dave],
            )
            .unwrap();
        (0..10).map(|i| r.get::<_, Option<String>>(i)).collect()
    };
    let since = now_ms();
    svc.request_erasure(
        Some(&org),
        &dave,
        None,
        "DSR-2026-004",
        today,
        &actor("DSR-2026-004"),
    )
    .unwrap();
    {
        let mut c = rt_pool.get().unwrap();
        let params: Vec<&(dyn postgres::types::ToSql + Sync)> = backup
            .iter()
            .map(|v| v as &(dyn postgres::types::ToSql + Sync))
            .collect();
        c.client()
            .unwrap()
            .execute(
                "INSERT INTO security_subject_keys.data_subject_keys (subject_key_id, org_id, data_subject_id, key_label, \
                 wrapping_key_version, wrap_algorithm_name, wrapped_key, created_datetime, created_datetime_epoch, created_by_sm_memb_id) \
                 VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, $4, $5::text::bigint, $6, $7, $8::text::timestamp, \
                 $9::text::bigint, $10::text::uuid)",
                &params,
            )
            .unwrap();
    }
    assert!(
        engine()
            .open_subject_field(&ctx("pan_number", &dave), &vd, &dave)
            .is_ok(),
        "restored from backup"
    );
    // ---- Erin: a legal hold placed after the backup; the restore brings her keys back unheld.
    let erin = uuid();
    engine()
        .protect_subject_field(&ctx("pan_number", &erin), b"ERIN", &erin, Some(&org))
        .unwrap();
    svc.set_legal_hold(Some(&org), &erin, "Regulator hold RH-7", &actor("RH-7"))
        .unwrap();
    let held = || {
        query_text(
            &erase_pool,
            "SELECT CASE WHEN legal_hold THEN legal_hold_reason ELSE 'not held' END \
             FROM security_subject_keys.data_subject_keys WHERE data_subject_id = $1::text::uuid",
            &erin,
        )
    };
    erase_pool
        .get()
        .unwrap()
        .client()
        .unwrap()
        .execute(
            "UPDATE security_subject_keys.data_subject_keys SET legal_hold = FALSE, legal_hold_reason = NULL \
             WHERE data_subject_id = $1::text::uuid",
            &[&erin],
        )
        .unwrap();
    assert_eq!(held(), [Some("not held".to_owned())]);

    let replayed = svc
        .replay_erasure_events(since, &actor("RESTORE-1"))
        .unwrap();
    assert!(
        replayed.keys_deleted >= 1 && replayed.hold_changes >= 1,
        "{replayed:?}"
    );
    // The replay placed Erin's hold again, from its record.
    assert_eq!(held(), [Some("Regulator hold RH-7".to_owned())]);
    // A hold released after the backup: the restore brings the key back held, and the replay
    // releases it.
    svc.release_legal_hold(Some(&org), &erin, None, &actor("RH-7"))
        .unwrap();
    erase_pool
        .get()
        .unwrap()
        .client()
        .unwrap()
        .execute(
            "UPDATE security_subject_keys.data_subject_keys SET legal_hold = TRUE, \
             legal_hold_reason = 'Regulator hold RH-7' WHERE data_subject_id = $1::text::uuid",
            &[&erin],
        )
        .unwrap();
    assert!(
        svc.replay_erasure_events(since, &actor("RESTORE-1"))
            .unwrap()
            .hold_changes
            >= 1
    );
    assert_eq!(held(), [Some("not held".to_owned())]);
    assert_eq!(
        reason(engine().open_subject_field(&ctx("pan_number", &dave), &vd, &dave)),
        Reason::KeyNotFound
    );

    // ---- Frank: erased by the engine (a tombstone, no event), then his key came back with a
    // restore. The replay deletes any key that still has a tombstone.
    let frank = uuid();
    let vf = engine()
        .protect_subject_field(&ctx("pan_number", &frank), b"FRANK", &frank, Some(&org))
        .unwrap();
    erase_pool
        .get()
        .unwrap()
        .client()
        .unwrap()
        .execute(
            "INSERT INTO security_keys.data_subject_tombstones (tombstone_id, org_id, data_subject_id, key_label, \
             erased_datetime, created_by_sm_memb_id) VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, 'kyc-pii', \
             CURRENT_TIMESTAMP AT TIME ZONE 'UTC', $4::text::uuid)",
            &[&uuid(), &org, &frank, &ACTOR],
        )
        .unwrap();
    assert!(
        svc.replay_erasure_events(now_ms(), &actor("RESTORE-2"))
            .unwrap()
            .keys_deleted
            >= 1
    );
    assert_eq!(
        reason(engine().open_subject_field(&ctx("pan_number", &frank), &vf, &frank)),
        Reason::KeyNotFound
    );

    // ---- The erasure event chain: every event this test wrote is chained and checks out.
    let report = svc.verify_event_chain().unwrap();
    assert!(report.events >= 10, "{report:?}");
    assert_eq!(report.unchained_before_upgrade, 0);
    // A head that does not match the last event fails verification.
    let head = |sql: &str| {
        erase_pool
            .get()
            .unwrap()
            .client()
            .unwrap()
            .query_one(sql, &[])
            .unwrap()
            .get::<_, String>(0)
    };
    let saved = head(
        "SELECT last_row_hash::text FROM security_keys.data_subject_erasure_chain_head \
         WHERE chain_name = 'data_subject_erasure_events'",
    );
    let set_head = |h: &str| {
        erase_pool
            .get()
            .unwrap()
            .client()
            .unwrap()
            .execute(
                "UPDATE security_keys.data_subject_erasure_chain_head SET last_row_hash = $1 \
                 WHERE chain_name = 'data_subject_erasure_events'",
                &[&h],
            )
            .unwrap();
    };
    set_head(&"0".repeat(64));
    let err = svc.verify_event_chain().unwrap_err().to_string();
    set_head(&saved);
    assert!(err.contains("does not end at the recorded head"), "{err}");
    assert_eq!(svc.verify_event_chain().unwrap(), report);
    let tamper = config(&host, port, "pqca_tamper", "tamper-test-only")
        .pool()
        .unwrap();
    let new_key = |subject: &str, label: &str| {
        let column = if label == "kyc-pii" {
            "pan_number"
        } else {
            "newsletter_email"
        };
        engine()
            .protect_subject_field(&ctx(column, subject), b"value", subject, Some(&org))
            .map(|_| ())
            .unwrap();
    };
    fixes_after_review(&svc, &erase_pool, &tamper, &org, today, &new_key);
    let long = uuid();
    new_key(&long, "kyc-pii");
    long_chain(&svc, &tamper, &org, &long);
}

fn exec(pool: &PgPool, sql: &str, params: &[&(dyn postgres::types::ToSql + Sync)]) -> u64 {
    pool.get()
        .unwrap()
        .client()
        .unwrap()
        .execute(sql, params)
        .unwrap()
}

/// The fixes from the beta.14 review: the chain head's report and start record, holds without
/// a record, hold records in erasure, new keys under an open hold, the replay's `since` and
/// `replayed` events, an unknown subject, and a repeated request.
#[allow(clippy::too_many_lines)]
fn fixes_after_review(
    svc: &PgErasureService,
    pool: &PgPool,
    tamper: &PgPool,
    org: &str,
    today: &str,
    new_key: &dyn Fn(&str, &str),
) {
    let held = |subject: &str| {
        query_text(
            pool,
            "SELECT key_label || ':' || CASE WHEN legal_hold THEN legal_hold_reason ELSE 'not held' END \
             FROM security_subject_keys.data_subject_keys WHERE data_subject_id = $1::text::uuid ORDER BY key_label",
            subject,
        )
    };
    let open_holds = |subject: &str| {
        query_text(
            pool,
            "SELECT COUNT(*)::text FROM security_keys.data_subject_legal_holds \
             WHERE data_subject_id = $1::text::uuid AND released_datetime IS NULL",
            subject,
        )
    };
    let some = |v: &[&str]| v.iter().map(|s| Some((*s).to_owned())).collect::<Vec<_>>();

    // The erasure operator may not change where the chain began (column grants).
    assert!(
        pool.get()
            .unwrap()
            .client()
            .unwrap()
            .execute(
                "UPDATE security_keys.data_subject_erasure_chain_head SET unchained_event_count = 5",
                &[],
            )
            .is_err()
    );
    // M1: the report names the head; a missing head, or a changed start record, fails.
    let report = svc.verify_event_chain().unwrap();
    assert_eq!(report.last_row_hash.len(), 64);
    assert!(report.last_erasure_event_id.is_some(), "{report:?}");
    let rename = |from: &str, to: &str| {
        exec(
            tamper,
            "UPDATE security_keys.data_subject_erasure_chain_head SET chain_name = $2 WHERE chain_name = $1",
            &[&from, &to],
        )
    };
    rename("data_subject_erasure_events", "moved-away");
    let err = svc.verify_event_chain().unwrap_err().to_string();
    rename("moved-away", "data_subject_erasure_events");
    assert!(err.contains("no chain head"), "{err}");
    let set_start = |n: i64| {
        exec(
            tamper,
            "UPDATE security_keys.data_subject_erasure_chain_head SET unchained_event_count = unchained_event_count + $1 \
             WHERE chain_name = 'data_subject_erasure_events'",
            &[&n],
        )
    };
    set_start(1);
    let err = svc.verify_event_chain().unwrap_err().to_string();
    set_start(-1);
    assert!(err.contains("without a hash"), "{err}");
    // The head's last event identifier must be the chain's last event.
    let set_last = |id: &str| {
        exec(
            tamper,
            "UPDATE security_keys.data_subject_erasure_chain_head SET last_erasure_event_id = $1::text::uuid \
             WHERE chain_name = 'data_subject_erasure_events'",
            &[&id],
        )
    };
    set_last(&uuid());
    let err = svc.verify_event_chain().unwrap_err().to_string();
    set_last(report.last_erasure_event_id.as_deref().unwrap());
    assert!(err.contains("another last event"), "{err}");
    assert_eq!(svc.verify_event_chain().unwrap(), report);

    // M2: a key held with no hold record (held before beta.14) gets a record when another hold
    // is placed, so releasing the new hold by its id keeps the old one.
    let grace = uuid();
    new_key(&grace, "kyc-pii");
    exec(
        pool,
        "UPDATE security_subject_keys.data_subject_keys SET legal_hold = TRUE, legal_hold_reason = 'Old flag OF-1' \
         WHERE data_subject_id = $1::text::uuid",
        &[&grace],
    );
    let hold = svc
        .set_legal_hold(Some(org), &grace, "Court order CO-9", &actor("CO-9"))
        .unwrap();
    assert_eq!(open_holds(&grace), some(&["2"]));
    svc.release_legal_hold(Some(org), &grace, Some(&hold.legal_hold_id), &actor("CO-9"))
        .unwrap();
    assert_eq!(held(&grace), some(&["kyc-pii:Old flag OF-1"]));
    svc.release_legal_hold(Some(org), &grace, None, &actor("OF-1"))
        .unwrap();
    assert_eq!(held(&grace), some(&["kyc-pii:not held"]));

    // M3: a key created while a hold is open starts out held, and erasure defers on the open
    // record even when the flags were cleared.
    let henry = uuid();
    new_key(&henry, "kyc-pii");
    let hold = svc
        .set_legal_hold(Some(org), &henry, "Litigation LT-3", &actor("LT-3"))
        .unwrap();
    new_key(&henry, "marketing-pii");
    assert_eq!(
        held(&henry),
        some(&["kyc-pii:Litigation LT-3", "marketing-pii:Litigation LT-3"])
    );
    exec(
        pool,
        "UPDATE security_subject_keys.data_subject_keys SET legal_hold = FALSE, legal_hold_reason = NULL \
         WHERE data_subject_id = $1::text::uuid",
        &[&henry],
    );
    let d = svc
        .request_erasure(Some(org), &henry, None, "DSR-H1", today, &actor("DSR-H1"))
        .unwrap();
    assert!(!d.completed && d.erased.is_empty(), "{d:?}");
    assert!(d.deferred.iter().all(|x| x.legal_hold), "{d:?}");
    svc.release_legal_hold(Some(org), &henry, Some(&hold.legal_hold_id), &actor("LT-3"))
        .unwrap();
    // N7: the same request again returns the existing one, processed again (now erasable).
    let again = svc
        .request_erasure(Some(org), &henry, None, "DSR-H1", today, &actor("DSR-H1"))
        .unwrap();
    assert_eq!(again.request_id, d.request_id);
    assert!(again.completed, "{again:?}");
    let third = svc
        .request_erasure(Some(org), &henry, None, "DSR-H1", today, &actor("DSR-H1"))
        .unwrap();
    assert_eq!(third.request_id, d.request_id);
    assert!(third.completed && third.erased.is_empty(), "{third:?}");
    assert_eq!(
        query_text(
            pool,
            "SELECT COUNT(*)::text FROM security_keys.data_subject_erasure_requests WHERE data_subject_id = $1::text::uuid",
            &henry,
        ),
        some(&["1"])
    );
    // N7: a subject the library knows nothing about: nothing erased, not completed.
    let nobody = uuid();
    let d = svc
        .request_erasure(Some(org), &nobody, None, "DSR-N0", today, &actor("DSR-N0"))
        .unwrap();
    assert!(
        !d.completed && d.erased.is_empty() && d.deferred.is_empty(),
        "{d:?}"
    );
    assert_eq!(
        query_text(
            pool,
            "SELECT status::text FROM security_keys.data_subject_erasure_requests WHERE data_subject_id = $1::text::uuid",
            &nobody,
        ),
        some(&["cancelled"])
    );

    // L2: `since` must be milliseconds and not in the future.
    for bad in [1_700_000_000, now_ms().saturating_add(3_600_000)] {
        let err = svc
            .replay_erasure_events(bad, &actor("RESTORE-3"))
            .unwrap_err();
        assert!(
            matches!(err, ProvisioningError::Invalid("since_epoch_ms")),
            "{err:?}"
        );
    }
    // L2: a key created after its label was erased and reinstated is kept by the replay.
    let ivy = uuid();
    let since = now_ms();
    new_key(&ivy, "kyc-pii");
    let first = svc
        .request_erasure(
            Some(org),
            &ivy,
            Some("kyc-pii"),
            "DSR-I1",
            today,
            &actor("DSR-I1"),
        )
        .unwrap();
    svc.reinstate(Some(org), &ivy, "kyc-pii", &actor("RE-I1"))
        .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(5));
    new_key(&ivy, "kyc-pii");
    svc.replay_erasure_events(since, &actor("RESTORE-4"))
        .unwrap();
    assert_eq!(held(&ivy), some(&["kyc-pii:not held"]));
    // N7: with keys in scope again, the same reference is a new request, and erases them.
    let again = svc
        .request_erasure(
            Some(org),
            &ivy,
            Some("kyc-pii"),
            "DSR-I1",
            today,
            &actor("DSR-I1"),
        )
        .unwrap();
    assert_ne!(again.request_id, first.request_id);
    assert!(again.completed && again.erased.len() == 1, "{again:?}");
    assert_eq!(held(&ivy), Vec::<Option<String>>::new());
    // L6: a replay that changes a subject's keys records `replayed` for that subject.
    let jack = uuid();
    new_key(&jack, "kyc-pii");
    svc.set_legal_hold(Some(org), &jack, "Audit AU-5", &actor("AU-5"))
        .unwrap();
    exec(
        pool,
        "UPDATE security_subject_keys.data_subject_keys SET legal_hold = FALSE, legal_hold_reason = NULL \
         WHERE data_subject_id = $1::text::uuid",
        &[&jack],
    );
    let restore = actor("RESTORE-5");
    let r = svc.replay_erasure_events(since, &restore).unwrap();
    assert!(r.hold_changes >= 1, "{r:?}");
    assert_eq!(
        query_text(
            pool,
            "SELECT actor_sm_memb_id::text || ' ' || request_ref FROM security_keys.data_subject_erasure_events \
             WHERE data_subject_id = $1::text::uuid AND outcome = 'replayed'",
            &jack,
        ),
        some(&[&format!(
            "{} replay after restore, since_epoch_ms {since}",
            restore.actor_id
        )])
    );
    assert!(svc.verify_event_chain().unwrap().events > report.events);
    // R1: a report saved earlier still matches: its hash is the hash of its event number.
    let now = svc.verify_event_chain_with(&report).unwrap();
    assert!(now.events > report.events);
    let moved = |events: u64, last_row_hash: &str| pqc_agility_core::erasure::EventChainReport {
        events,
        unchained_before_upgrade: 0,
        last_row_hash: last_row_hash.to_owned(),
        last_erasure_event_id: None,
    };
    // A saved hash no longer at its position, or more events saved than the chain has: removed.
    let err = svc
        .verify_event_chain_with(&moved(report.events, &now.last_row_hash))
        .unwrap_err()
        .to_string();
    assert!(err.contains("saved hash"), "{err}");
    let err = svc
        .verify_event_chain_with(&moved(now.events.saturating_add(1), &now.last_row_hash))
        .unwrap_err()
        .to_string();
    assert!(err.contains("fewer than"), "{err}");
    let err = svc
        .verify_event_chain_with(&moved(1, "not hex"))
        .unwrap_err();
    assert!(
        matches!(err, ProvisioningError::Invalid("last_row_hash")),
        "{err:?}"
    );
    // R7: a hold record closed directly, with no hold_released event, fails verification.
    let jack_hold = query_text(
        pool,
        "SELECT legal_hold_id::text FROM security_keys.data_subject_legal_holds WHERE data_subject_id = $1::text::uuid",
        &jack,
    );
    let jack_hold = jack_hold[0].clone().unwrap();
    let close = |closed: bool| {
        exec(
            pool,
            "UPDATE security_keys.data_subject_legal_holds SET \
             released_datetime = CASE WHEN $2 THEN now() END, \
             released_datetime_epoch = CASE WHEN $2 THEN 1 END, \
             released_by_sm_memb_id = CASE WHEN $2 THEN placed_by_sm_memb_id END \
             WHERE legal_hold_id = $1::text::uuid",
            &[&jack_hold, &closed],
        )
    };
    close(true);
    let err = svc.verify_event_chain().unwrap_err().to_string();
    close(false);
    assert!(
        err.contains("without a matching hold_released event"),
        "{err}"
    );
    assert_eq!(svc.verify_event_chain().unwrap(), now);
    // S1: after a release through the library, changing who released the hold, or re-opening it
    // directly, fails verification.
    svc.release_legal_hold(Some(org), &jack, Some(&jack_hold), &actor("AU-5"))
        .unwrap();
    svc.verify_event_chain().unwrap();
    let released = query_text(
        pool,
        "SELECT released_by_sm_memb_id::text || '|' || release_ref \
         FROM security_keys.data_subject_legal_holds WHERE legal_hold_id = $1::text::uuid",
        &jack_hold,
    );
    let released = released[0].clone().unwrap();
    let (by, reference) = released.split_once('|').unwrap();
    let set = |by: Option<&str>, reference: Option<&str>| {
        exec(
            pool,
            "UPDATE security_keys.data_subject_legal_holds SET \
             released_datetime = CASE WHEN $2::text IS NULL THEN NULL ELSE now() END, \
             released_datetime_epoch = CASE WHEN $2::text IS NULL THEN NULL ELSE 1 END, \
             released_by_sm_memb_id = $2::text::uuid, release_ref = $3 \
             WHERE legal_hold_id = $1::text::uuid",
            &[&jack_hold, &by, &reference],
        )
    };
    // A changed reference, the same reference in another case, or another releasing actor.
    let flipped = if reference.to_uppercase() == reference {
        reference.to_lowercase()
    } else {
        reference.to_uppercase()
    };
    assert_ne!(flipped, reference);
    let other_actor = uuid();
    for (who, what) in [
        (by, "changed reference"),
        (by, flipped.as_str()),
        (other_actor.as_str(), reference),
    ] {
        set(Some(who), Some(what));
        let err = svc.verify_event_chain().unwrap_err().to_string();
        assert!(
            err.contains("matching hold_released event"),
            "{who} {what}: {err}"
        );
    }
    set(None, None);
    let err = svc.verify_event_chain().unwrap_err().to_string();
    assert!(err.contains("re-opened"), "{err}");
    set(Some(by), Some(reference));
    svc.verify_event_chain().unwrap();
    // A hold record moved to another data subject directly has no event for that subject.
    let move_to = |subject: &str| {
        exec(
            tamper,
            "UPDATE security_keys.data_subject_legal_holds SET data_subject_id = $2::text::uuid \
             WHERE legal_hold_id = $1::text::uuid",
            &[&jack_hold, &subject],
        )
    };
    move_to(&uuid());
    let err = svc.verify_event_chain().unwrap_err().to_string();
    assert!(err.contains("without a hold_placed event"), "{err}");
    move_to(&jack);
    svc.verify_event_chain().unwrap();
}

/// A chain longer than two pages of the verification walk (500 events a page): a report saved in
/// the middle of the chain still checks out, and an event altered in the last page is caught.
fn long_chain(svc: &PgErasureService, tamper: &PgPool, org: &str, subject: &str) {
    let hold_and_release = |n: usize| {
        for _ in 0..n {
            let hold = svc
                .set_legal_hold(Some(org), subject, "long chain", &actor("LC-1"))
                .unwrap();
            svc.release_legal_hold(
                Some(org),
                subject,
                Some(&hold.legal_hold_id),
                &actor("LC-1"),
            )
            .unwrap();
        }
    };
    hold_and_release(260);
    let middle = svc.verify_event_chain().unwrap();
    hold_and_release(400);
    let report = svc.verify_event_chain().unwrap();
    assert!(
        report.events > 1000 && report.events >= middle.events.saturating_add(800),
        "{middle:?} {report:?}"
    );
    assert_eq!(svc.verify_event_chain_with(&middle).unwrap(), report);
    // The last event, in the third page: altered, the chain fails; restored, it checks out.
    let last = report.last_erasure_event_id.clone().unwrap();
    let set_ref = |r: &str| {
        exec(
            tamper,
            "UPDATE security_keys.data_subject_erasure_events SET request_ref = $1 WHERE erasure_event_id = $2::text::uuid",
            &[&r, &last.as_str()],
        )
    };
    assert_eq!(set_ref("LC-2"), 1);
    let err = svc.verify_event_chain().unwrap_err().to_string();
    set_ref("LC-1");
    assert!(err.contains("was altered"), "{err}");
    assert_eq!(svc.verify_event_chain().unwrap(), report);
}
