//! Retention-aware erasure against MySQL 8.4 (environment as in `tests/mysql.rs`).

// Tests may panic: a failed assertion or unwrap is a test failure. Library code may not
// (workspace lints in Cargo.toml).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::print_stderr,
    clippy::cast_possible_truncation,
    clippy::string_slice
)]

use std::sync::Arc;

use mysql::prelude::Queryable;
use pqc_agility_core::chain::ProviderChain;
use pqc_agility_core::crypto_core::{Binding, FieldContext, Reason};
use pqc_agility_core::engine::{Engine, SubjectPorts, SystemClock};
use pqc_agility_core::memory::KeySetSpec;
use pqc_agility_core::provider::CryptoProvider;
use pqc_agility_core::retention::{RetentionRule, add_days};
use pqc_agility_core::subject::LocalKeyWrapper;
use pqc_agility_provider_aws_lc::AwsLcProvider;
use pqc_agility_store_mysql::dev::{DevProvisioner, DevSecretStore};
use pqc_agility_store_mysql::erasure::{HoldRelease, MySqlErasureService};
use pqc_agility_store_mysql::provisioning::{ActorContext, ProvisioningError};
use pqc_agility_store_mysql::{MySqlConfig, MySqlStore};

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

fn config(host: &str, port: u16, user: &str, password: &str) -> MySqlConfig {
    let mut c = MySqlConfig::new(host, user, password, ACTOR);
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

#[test]
fn retention_aware_erasure() {
    let (Ok(host), Ok(port)) = (
        std::env::var("PQCA_TEST_MYSQL_HOST"),
        std::env::var("PQCA_TEST_MYSQL_PORT"),
    ) else {
        eprintln!("skipped: PQCA_TEST_MYSQL_HOST / PQCA_TEST_MYSQL_PORT not set");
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
        let store = Arc::new(MySqlStore::with_pool(pool.clone(), &c, secrets.clone()));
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
    let svc = MySqlErasureService::new(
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
            .len(),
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
            .len(),
        0,
        "the last retained day is kept"
    );
    let next_due: Option<String> = erase_pool
        .get_conn()
        .unwrap()
        .exec_first("SELECT CAST(next_due_date AS CHAR) FROM security_keys.data_subject_erasure_requests WHERE request_id = ?", (&d.request_id,))
        .unwrap()
        .unwrap();
    assert_eq!(next_due.as_deref(), Some(due.as_str()));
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
    let status: Option<String> = erase_pool
        .get_conn()
        .unwrap()
        .exec_first(
            "SELECT status FROM security_keys.data_subject_erasure_requests WHERE request_id = ?",
            (&d.request_id,),
        )
        .unwrap();
    assert_eq!(status.as_deref(), Some("completed"));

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
    let outcomes: Vec<String> = erase_pool
        .get_conn()
        .unwrap()
        .exec("SELECT outcome FROM security_keys.data_subject_erasure_events WHERE data_subject_id = ? ORDER BY erasure_event_id", (&alice,))
        .unwrap();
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
    assert_eq!(svc.process_due(today, 100, &actor("JOB")).unwrap().len(), 0);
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
    let trail: Vec<String> = erase_pool
        .get_conn()
        .unwrap()
        .exec(
            "SELECT CONCAT(outcome, ':', request_ref, ':', legal_hold_id) \
             FROM security_keys.data_subject_erasure_events WHERE data_subject_id = ? \
             AND outcome LIKE 'hold%' ORDER BY event_datetime_epoch, erasure_event_id",
            (&bob,),
        )
        .unwrap();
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
    let open_holds: Option<u64> = erase_pool
        .get_conn()
        .unwrap()
        .exec_first(
            "SELECT COUNT(*) FROM security_keys.data_subject_legal_holds \
             WHERE data_subject_id = ? AND released_datetime IS NULL",
            (&bob,),
        )
        .unwrap();
    assert_eq!(open_holds, Some(0));

    // ---- Hank: a hold with no record (placed before 0.1.0-beta.14, or by the deprecated engine
    // method) is released by releasing every hold, with one event that names no hold.
    let hank = uuid();
    engine()
        .protect_subject_field(&ctx("pan_number", &hank), b"HANK", &hank, Some(&org))
        .unwrap();
    erase_pool
        .get_conn()
        .unwrap()
        .exec_drop(
            "UPDATE security_subject_keys.data_subject_keys SET legal_hold = 1, \
             legal_hold_reason = 'Old hold' WHERE data_subject_id = ?",
            (&hank,),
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
    let hank_events: Vec<String> = erase_pool
        .get_conn()
        .unwrap()
        .exec(
            "SELECT CONCAT(outcome, ':', COALESCE(legal_hold_id, 'none')) \
             FROM security_keys.data_subject_erasure_events WHERE data_subject_id = ?",
            (&hank,),
        )
        .unwrap();
    assert_eq!(hank_events, ["hold_released:none"]);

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
    type Row = (
        String,
        Option<String>,
        String,
        String,
        u32,
        String,
        String,
        String,
        i64,
        String,
    );
    let backup: Row = erase_pool
        .get_conn()
        .unwrap()
        .exec_first(
            "SELECT subject_key_id, org_id, data_subject_id, key_label, wrapping_key_version, wrap_algorithm_name, wrapped_key, \
             CAST(created_datetime AS CHAR), created_datetime_epoch, created_by_sm_memb_id \
             FROM security_subject_keys.data_subject_keys WHERE data_subject_id = ?",
            (&dave,),
        )
        .unwrap()
        .unwrap();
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
    rt_pool
        .get_conn()
        .unwrap()
        .exec_drop(
            "INSERT INTO security_subject_keys.data_subject_keys (subject_key_id, org_id, data_subject_id, key_label, wrapping_key_version, \
             wrap_algorithm_name, wrapped_key, created_datetime, created_datetime_epoch, created_by_sm_memb_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            backup,
        )
        .unwrap();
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
    let held = || -> Vec<String> {
        erase_pool
            .get_conn()
            .unwrap()
            .exec(
                "SELECT CASE WHEN legal_hold THEN legal_hold_reason ELSE 'not held' END \
                 FROM security_subject_keys.data_subject_keys WHERE data_subject_id = ?",
                (&erin,),
            )
            .unwrap()
    };
    erase_pool
        .get_conn()
        .unwrap()
        .exec_drop(
            "UPDATE security_subject_keys.data_subject_keys SET legal_hold = FALSE, legal_hold_reason = NULL \
             WHERE data_subject_id = ?",
            (&erin,),
        )
        .unwrap();
    assert_eq!(held(), ["not held"]);

    let replayed = svc.replay_erasure_events(since).unwrap();
    assert!(
        replayed.keys_deleted >= 1 && replayed.hold_changes >= 1,
        "{replayed:?}"
    );
    // The replay placed Erin's hold again, from its record.
    assert_eq!(held(), ["Regulator hold RH-7"]);
    // A hold released after the backup: the restore brings the key back held, and the replay
    // releases it.
    svc.release_legal_hold(Some(&org), &erin, None, &actor("RH-7"))
        .unwrap();
    erase_pool
        .get_conn()
        .unwrap()
        .exec_drop(
            "UPDATE security_subject_keys.data_subject_keys SET legal_hold = 1, \
             legal_hold_reason = 'Regulator hold RH-7' WHERE data_subject_id = ?",
            (&erin,),
        )
        .unwrap();
    assert!(svc.replay_erasure_events(since).unwrap().hold_changes >= 1);
    assert_eq!(held(), ["not held"]);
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
        .get_conn()
        .unwrap()
        .exec_drop(
            "INSERT INTO security_keys.data_subject_tombstones (tombstone_id, org_id, data_subject_id, key_label, \
             erased_datetime, created_by_sm_memb_id) VALUES (?, ?, ?, 'kyc-pii', UTC_TIMESTAMP(6), ?)",
            (uuid(), &org, &frank, ACTOR),
        )
        .unwrap();
    assert!(svc.replay_erasure_events(now_ms()).unwrap().keys_deleted >= 1);
    assert_eq!(
        reason(engine().open_subject_field(&ctx("pan_number", &frank), &vf, &frank)),
        Reason::KeyNotFound
    );

    // ---- The erasure event chain: every event this test wrote is chained and checks out.
    let report = svc.verify_event_chain().unwrap();
    assert!(report.events >= 10, "{report:?}");
    assert_eq!(report.unchained_before_upgrade, 0);
    // A head that does not match the last event fails verification.
    let saved: String = erase_pool
        .get_conn()
        .unwrap()
        .query_first(
            "SELECT last_row_hash FROM security_keys.data_subject_erasure_chain_head \
             WHERE chain_name = 'data_subject_erasure_events'",
        )
        .unwrap()
        .unwrap();
    let set_head = |h: &str| {
        erase_pool
            .get_conn()
            .unwrap()
            .exec_drop(
                "UPDATE security_keys.data_subject_erasure_chain_head SET last_row_hash = ? \
                 WHERE chain_name = 'data_subject_erasure_events'",
                (h,),
            )
            .unwrap();
    };
    set_head(&"0".repeat(64));
    let err = svc.verify_event_chain().unwrap_err().to_string();
    set_head(&saved);
    assert!(err.contains("does not end at the recorded head"), "{err}");
    assert_eq!(svc.verify_event_chain().unwrap(), report);
}
