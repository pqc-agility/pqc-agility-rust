//! Rotation jobs and retention-aware erasure through the C functions, each step as its own
//! database user: PostgreSQL 19 (`PQCA_TEST_PG_HOST`, `PQCA_TEST_PG_PORT`) and MySQL or MariaDB
//! (`PQCA_TEST_MYSQL_HOST`, `PQCA_TEST_MYSQL_PORT`); a database whose variables are not set is
//! skipped. CI runs the PostgreSQL test under Valgrind.

// Calling the C functions requires `unsafe`; tests may panic.
#![allow(
    unsafe_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::print_stderr,
    clippy::cast_possible_truncation,
    clippy::string_slice,
    clippy::panic_in_result_fn,
    clippy::arithmetic_side_effects
)]

use std::ffi::{CStr, CString, c_char, c_int};
use std::ptr;

use pqc_agility::abi::{
    PQCA_ERROR, PQCA_OK, PqcaEngine, PqcaErasure, PqcaProvisioning, pqca_engine_call,
    pqca_engine_close, pqca_engine_open, pqca_erasure_call, pqca_erasure_close, pqca_erasure_open,
    pqca_provisioning_call, pqca_provisioning_close, pqca_provisioning_open, pqca_string_free,
};
use serde_json::{Value, json};

const ACTOR: &str = "0190f1a2-0000-7000-8000-000000000001";
const APP: &str = "app_service_example";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Db {
    Postgres,
    MySql,
}

impl Db {
    fn kind(self) -> &'static str {
        match self {
            Self::Postgres => "postgresql",
            Self::MySql => "mysql",
        }
    }
}

fn take(p: *mut c_char) -> String {
    assert!(!p.is_null());
    // SAFETY: `p` came from this library and is freed once, right after copying it.
    let s = unsafe { CStr::from_ptr(p) }.to_str().unwrap().to_owned();
    // SAFETY: as above.
    unsafe { pqca_string_free(p) };
    s
}

fn c(s: &str) -> CString {
    CString::new(s).unwrap()
}

fn uuid(n: u64) -> String {
    let ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let r = n.to_be_bytes();
    let mut rand = [0u8; 10];
    rand[2..].copy_from_slice(&r);
    pqc_agility_core::ids::uuid_v7(ms, &rand)
}

/// Every handle is a number (`u64`).
type Open = unsafe extern "C" fn(*const c_char, *mut u64, *mut *mut c_char) -> c_int;
type Call = unsafe extern "C" fn(
    u64,
    *const c_char,
    *const c_char,
    *mut *mut c_char,
    *mut *mut c_char,
) -> c_int;

fn open(f: Open, config: &Value) -> u64 {
    let cfg = c(&config.to_string());
    let mut h: u64 = 0;
    let mut err: *mut c_char = ptr::null_mut();
    // SAFETY: NUL-terminated config; valid output pointers.
    let rc = unsafe { f(cfg.as_ptr(), &mut h, &mut err) };
    assert_eq!(
        rc,
        PQCA_OK,
        "{}",
        if err.is_null() {
            String::new()
        } else {
            take(err)
        }
    );
    h
}

/// Opening that must fail: the error message.
fn open_err(f: Open, config: &Value) -> String {
    let cfg = c(&config.to_string());
    let mut h: u64 = 0;
    let mut err: *mut c_char = ptr::null_mut();
    // SAFETY: NUL-terminated config; valid output pointers.
    let rc = unsafe { f(cfg.as_ptr(), &mut h, &mut err) };
    assert_ne!(rc, PQCA_OK);
    assert!(!err.is_null());
    take(err)
}

fn call(f: Call, h: u64, op: &str, req: &Value) -> Result<Value, Value> {
    let (op, req) = (c(op), c(&req.to_string()));
    let mut resp: *mut c_char = ptr::null_mut();
    let mut err: *mut c_char = ptr::null_mut();
    // SAFETY: `h` is an open handle; strings are NUL-terminated; outputs are valid pointers.
    let rc = unsafe { f(h, op.as_ptr(), req.as_ptr(), &mut resp, &mut err) };
    if rc == PQCA_OK {
        Ok(serde_json::from_str(&take(resp)).unwrap())
    } else {
        assert_eq!(rc, PQCA_ERROR);
        assert!(resp.is_null());
        Err(serde_json::from_str(&take(err)).unwrap())
    }
}

struct Handles {
    prov: PqcaProvisioning,
    engine: PqcaEngine,
    erasure: PqcaErasure,
}

impl Handles {
    fn prov(&self, op: &str, req: &Value) -> Result<Value, Value> {
        call(pqca_provisioning_call, self.prov, op, req)
    }
    fn engine(&self, op: &str, req: &Value) -> Result<Value, Value> {
        call(pqca_engine_call, self.engine, op, req)
    }
    fn erasure(&self, op: &str, req: &Value) -> Result<Value, Value> {
        call(pqca_erasure_call, self.erasure, op, req)
    }
}

impl Drop for Handles {
    fn drop(&mut self) {
        pqca_provisioning_close(self.prov);
        pqca_engine_close(self.engine);
        pqca_erasure_close(self.erasure);
    }
}

/// Sets `{prefix}_*` for one database user.
fn role(db: Db, prefix: &str, user: &str, password: &str, host: &str, port: &str) {
    let mut vars = vec![
        ("HOST", host),
        ("PORT", port),
        ("USER", user),
        ("PASSWORD", password),
        ("ACTOR_ID", ACTOR),
        ("APP_SCHEMA", APP),
        ("REQUIRE_TLS", "false"),
    ];
    if db == Db::Postgres {
        vars.push(("DATABASE", "pqca"));
    }
    for (k, v) in vars {
        // SAFETY: test-only; set before any thread of this test reads the environment.
        unsafe { std::env::set_var(format!("{prefix}_{k}"), v) };
    }
}

/// Writes a customer row as the runtime user (the application's own insert).
fn insert_customer(db: Db, prefix: &str, customer: &str, org: &str, stored: &Value) {
    let s = |k: &str| stored[k].as_str().unwrap().to_owned();
    let (label, version) = (
        stored["key_label"].as_str().unwrap().to_owned(),
        stored["key_version"].as_i64().unwrap(),
    );
    match db {
        Db::Postgres => {
            let pool = pqc_agility_store_postgres::PgConfig::from_env(prefix)
                .unwrap()
                .pool()
                .unwrap();
            let mut conn = pool.get().unwrap();
            conn.client()
                .unwrap()
                .execute(
                    "INSERT INTO app_service_example.customers_example (customer_id, org_id, \
                     display_name, email, email_ds, email_bi, key_label, key_version, \
                     created_datetime, created_datetime_epoch) VALUES ($1::text::uuid, \
                     $2::text::uuid, 'Customer', $3, $4, $5, $6, $7, now(), 100000000000000)",
                    &[
                        &customer,
                        &org,
                        &s("ciphertext"),
                        &s("signature"),
                        &s("blind_index"),
                        &label,
                        &version,
                    ],
                )
                .unwrap();
        }
        Db::MySql => {
            use mysql::prelude::Queryable as _;
            let var = |k: &str| std::env::var(format!("{prefix}_{k}")).unwrap();
            let opts = mysql::OptsBuilder::new()
                .ip_or_hostname(Some(var("HOST")))
                .tcp_port(var("PORT").parse().unwrap())
                .user(Some(var("USER")))
                .pass(Some(var("PASSWORD")));
            let mut conn = mysql::Conn::new(opts).unwrap();
            conn.exec_drop(
                "INSERT INTO app_service_example.customers_example (customer_id, org_id, \
                 display_name, email, email_ds, email_bi, key_label, key_version, \
                 created_datetime, created_datetime_epoch) VALUES (?, ?, 'Customer', ?, ?, ?, ?, \
                 ?, NOW(6), 100000000000000)",
                (
                    customer,
                    org,
                    s("ciphertext"),
                    s("signature"),
                    s("blind_index"),
                    label,
                    version,
                ),
            )
            .unwrap();
        }
    }
}

/// The connections recorded in the provider inventory for `service` (read as the runtime user).
fn inventory_connections(db: Db, prefix: &str, service: &str) -> Vec<Value> {
    let rows: Vec<String> = match db {
        Db::Postgres => {
            let pool = pqc_agility_store_postgres::PgConfig::from_env(prefix)
                .unwrap()
                .pool()
                .unwrap();
            let mut conn = pool.get().unwrap();
            conn.client()
                .unwrap()
                .query(
                    "SELECT connections_json::text FROM security_keys.crypto_provider_inventory \
                     WHERE service_name = $1",
                    &[&service],
                )
                .unwrap()
                .iter()
                .map(|r| r.get(0))
                .collect()
        }
        Db::MySql => {
            use mysql::prelude::Queryable as _;
            let var = |k: &str| std::env::var(format!("{prefix}_{k}")).unwrap();
            let opts = mysql::OptsBuilder::new()
                .ip_or_hostname(Some(var("HOST")))
                .tcp_port(var("PORT").parse().unwrap())
                .user(Some(var("USER")))
                .pass(Some(var("PASSWORD")));
            mysql::Conn::new(opts)
                .unwrap()
                .exec(
                    "SELECT CAST(connections_json AS CHAR) FROM security_keys.crypto_provider_inventory \
                     WHERE service_name = ?",
                    (service,),
                )
                .unwrap()
        }
    };
    rows.iter()
        .flat_map(|r| serde_json::from_str::<Vec<Value>>(r).unwrap_or_default())
        .collect()
}

fn jobs(db: Db, host: &str, port: &str) {
    let tag = if db == Db::Postgres { "PG" } else { "MY" };
    let (p_prov, p_rt, p_erase) = (
        format!("PQCA_JOBS_{tag}_PROV"),
        format!("PQCA_JOBS_{tag}_RT"),
        format!("PQCA_JOBS_{tag}_ERASE"),
    );
    role(db, &p_prov, "pqca_prov", "prov-test-only", host, port);
    role(db, &p_rt, "pqca_rt", "rt-test-only", host, port);
    role(db, &p_erase, "pqca_erase", "erase-test-only", host, port);
    let (org, service) = (uuid(1), format!("jobs-{}", &uuid(2)[24..]));
    let label = format!("jobs-contact-{}", &uuid(3)[24..]);
    let config = |prefix: &str| {
        json!({
            "config_version": 1,
            "profile": "development",
            "service_name": service,
            "crypto": {"core_providers": ["aws-lc"]},
            "io": "rust",
            "database": {"kind": db.kind(), "env_prefix": prefix},
            "secrets": {"kind": "dev_database"},
            "cache": {"key_ttl_seconds": 0},
            "provisioning": {"enforce_policy": false},
        })
    };
    let mut engine_config = config(&p_rt);
    engine_config
        .as_object_mut()
        .unwrap()
        .remove("provisioning");
    let mut erasure_config = config(&p_erase);
    erasure_config
        .as_object_mut()
        .unwrap()
        .remove("provisioning");
    // A checkpoint key for the erasure handle: one audit_checkpoints section serves both chains.
    let key = {
        let p = open(pqca_provisioning_open as Open, &config(&p_prov));
        let k = call(
            pqca_provisioning_call,
            p,
            "generate_checkpoint_key",
            &json!({}),
        )
        .unwrap();
        pqca_provisioning_close(p);
        k
    };
    let key_path =
        std::env::temp_dir().join(format!("pqca-erasure-ckpt-{}.json", std::process::id()));
    std::fs::write(&key_path, key["key_file"].as_str().unwrap()).unwrap();
    let mut trusted = serde_json::Map::new();
    trusted.insert(
        key["signer_key_id"].as_str().unwrap().to_owned(),
        key["public_key_b64"].clone(),
    );
    erasure_config["audit_checkpoints"] = json!({
        "signer": {"kind": "key_file", "path": key_path.to_str().unwrap()},
        "trusted_keys": trusted,
    });
    let h = Handles {
        prov: open(pqca_provisioning_open as Open, &config(&p_prov)),
        engine: open(pqca_engine_open as Open, &engine_config),
        erasure: open(pqca_erasure_open as Open, &erasure_config),
    };
    // ---- Every part records its connections (Plan 19): provisioning and erasure at startup, with
    // their database connection; a checkpoint signer reached over the network is recorded as
    // checkpoint_signer (here OpenBao Transit with the TLS 1.2 opt-out; it is connected only when
    // a checkpoint is written, so no server is needed), and the CBOM shows its TLS 1.2 offer.
    let p_ckpt = format!("PQCA_JOBS_{tag}_CKPT");
    for (k, v) in [
        ("ADDR", "https://127.0.0.1:8200"),
        ("TLS_MIN_VERSION", "1.2"),
    ] {
        // SAFETY: test-only; set before any thread of this test reads the environment.
        unsafe { std::env::set_var(format!("{p_ckpt}_{k}"), v) };
    }
    let mut signer_config = erasure_config.clone();
    signer_config["erasure_checkpoints"] = json!({
        "signer": {"kind": "vault_transit", "env_prefix": p_ckpt, "key": "transit/erasure"},
    });
    pqca_erasure_close(open(pqca_erasure_open as Open, &signer_config));
    let recorded = inventory_connections(db, &p_rt, &service);
    let has = |connection: &str, prefix: &str| {
        recorded
            .iter()
            .any(|c| c["connection"] == connection && c["env_prefix"] == prefix)
    };
    assert!(has("database", &p_prov), "provisioning: {recorded:?}");
    assert!(has("database", &p_erase), "erasure: {recorded:?}");
    assert!(has("database", &p_rt), "engine: {recorded:?}");
    let signer = recorded
        .iter()
        .find(|c| c["connection"] == "checkpoint_signer" && c["env_prefix"] == p_ckpt.as_str())
        .unwrap_or_else(|| panic!("checkpoint_signer: {recorded:?}"));
    let versions: Vec<&str> = signer["tls"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["version"].as_str().unwrap())
        .collect();
    assert!(
        versions.contains(&"1.2") && versions.contains(&"1.3"),
        "{versions:?}"
    );
    let cbom = h.prov("export_cbom", &json!({})).unwrap();
    let cbom: Value = match cbom {
        Value::String(s) => serde_json::from_str(&s).unwrap(),
        v => v,
    };
    // One protocol entry per distinct offer: the signer's TLS 1.2 offer may be its own entry,
    // beside the database's (a shared database may hold other services' offers too).
    let connections: Vec<&str> = cbom["components"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["name"] == "TLS 1.2")
        .filter_map(|c| {
            c["properties"]
                .as_array()?
                .iter()
                .find(|p| p["name"] == "pqc-agility:connections")
                .and_then(|p| p["value"].as_str())
        })
        .collect();
    assert!(!connections.is_empty(), "no TLS 1.2 entry");
    assert!(
        connections.iter().any(|c| c.contains("checkpoint_signer")),
        "{connections:?}"
    );

    let person = |n: u64, reference: &str| json!({"actor_id": uuid(n), "correlation_id": uuid(n + 100), "request_ref": reference});
    let (planner, approver) = (person(10, "CHG-1"), person(11, "CHG-1"));

    // ---- Rotation: three customers under version 1, rotated in place to version 2
    h.prov(
        "add_key_version",
        &json!({"org_id": org, "key_label": label, "encryption_algorithm": "AES-256-CTR",
                "ds_algorithm": "HMAC-SHA512", "blind_index_algorithm": "HMAC-SHA512",
                "actor": planner}),
    )
    .unwrap();
    h.prov(
        "upsert_field_policy",
        &json!({"service_name": service, "table_name": "customers_example", "column_name": "email",
                "classification": "sensitive_searchable", "key_label": label,
                "blind_index_mode": "standalone", "normalization_rule": "nfc_trim_lower",
                "actor": planner}),
    )
    .unwrap();
    let customers: Vec<String> = (0..3).map(|i| uuid(20 + i)).collect();
    for (i, customer) in customers.iter().enumerate() {
        let email = ["ana@example.com", "ben@example.com", "chen@example.com"][i];
        let stored = h
            .engine(
                "protect_field",
                &json!({"table": "customers_example", "column": "email", "record_pk": [customer],
                        "org_id": org, "plaintext_b64": b64(email)}),
            )
            .unwrap();
        insert_customer(db, &p_rt, customer, &org, &stored);
    }
    let v2 = h
        .prov(
            "add_key_version",
            &json!({"org_id": org, "key_label": label, "encryption_algorithm": "AES-256-CTR",
                    "ds_algorithm": "HMAC-SHA512", "blind_index_algorithm": "HMAC-SHA512",
                    "actor": planner}),
        )
        .unwrap();
    assert_eq!(v2["key_version"], 2);
    let job = h
        .prov(
            "plan_rotation",
            &json!({"org_id": org, "key_label": label, "from_version": 1, "to_version": 2,
                    "source_replica_ref": "in-place", "target_database_ref": "in-place",
                    "actor": planner}),
        )
        .unwrap()["job_id"]
        .as_str()
        .unwrap()
        .to_owned();
    // The planner cannot approve their own job.
    let e = h
        .prov(
            "approve_rotation",
            &json!({"job_id": job, "actor": planner}),
        )
        .unwrap_err();
    assert_eq!(e["reason"], "same_actor", "{e}");
    h.prov(
        "approve_rotation",
        &json!({"job_id": job, "actor": approver}),
    )
    .unwrap();
    h.prov("start_rotation", &json!({"job_id": job, "actor": planner}))
        .unwrap();

    let layout = json!({"kind": "inline", "table": "customers_example",
                        "pk_columns": ["customer_id"],
                        "fields": [{"column": "email", "searchable": true}]});
    let batch = |after: &Value| {
        json!({"layout": layout, "table": "customers_example", "column": "email", "org_id": org,
               "target_version": 2, "after": after, "limit": 2})
    };
    let (mut after, mut rotated, mut batches) = (Value::Null, 0, 0);
    loop {
        let p = h.engine("rotate_batch", &batch(&after)).unwrap();
        assert_eq!(p["failed"], json!([]), "{p}");
        rotated += p["rotated"].as_u64().unwrap();
        batches += 1;
        if p["done"] == true {
            break;
        }
        after = p["next_after"].clone();
    }
    assert_eq!((rotated, batches), (3, 2));

    // Validation: the report so far goes back in; the last batch returns the checks.
    let (mut after, mut report) = (Value::Null, Value::Null);
    let checks = loop {
        let mut req = batch(&after);
        req["report"] = report.clone();
        let r = h.engine("validate_batch", &req).unwrap();
        report = r["report"].clone();
        if report["done"] == true {
            break r["checks"].clone();
        }
        assert!(r["checks"].is_null());
        after = report["next_after"].clone();
    };
    assert_eq!(report["compared"], 3, "{report}");
    assert_eq!(report["verified"], 3, "{report}");
    assert!(
        checks
            .as_array()
            .unwrap()
            .iter()
            .all(|c| c["passed"] == true),
        "{checks}"
    );
    assert_eq!(checks.as_array().unwrap().len(), 4, "{checks}");
    h.prov(
        "record_checks",
        &json!({"job_id": job, "table_name": "customers_example", "checks": checks,
                "actor": planner}),
    )
    .unwrap();
    let v = h
        .prov(
            "complete_validation",
            &json!({"job_id": job, "actor": planner}),
        )
        .unwrap();
    assert_eq!(v["passed"], true);
    h.prov(
        "cut_over",
        &json!({"job_id": job, "reason": "validated", "actor": approver}),
    )
    .unwrap();
    // Transition actions without SQL (none for this tenant: no profile asks for changes).
    let listed = h
        .prov(
            "list_actions",
            &json!({"org_id": org, "states": ["proposed", "done"], "limit": 10}),
        )
        .unwrap();
    assert_eq!(listed["actions"], json!([]), "{listed}");
    for bad in [
        json!({"limit": 0}),
        json!({"states": ["closed"]}),
        json!({"states": "done"}),
        json!({"org_id": "x'"}),
    ] {
        assert_eq!(
            h.prov("list_actions", &bad).unwrap_err()["reason"],
            "invalid_request",
            "{bad}"
        );
    }
    // Changing an action needs the policy administration user; this handle is the
    // provisioning user's, which the database refuses. The action does not exist: PostgreSQL and
    // MySQL check the right to change it first (store_refused), MariaDB finds no row first
    // (not_found); an existing action is refused on all three when it is changed.
    let change = json!({"action_id": uuid(77), "state": "approved", "reason": "go",
                        "actor": approver});
    let refused = h.prov("set_action_state", &change).unwrap_err();
    assert!(
        ["store_refused", "not_found"].contains(&refused["reason"].as_str().unwrap_or("")),
        "{refused}"
    );
    // The format count (old and new Mode C values) is for Mode C columns only.
    let count = json!({"layout": layout, "table": "customers_example", "column": "email",
                       "org_id": org, "limit": 10});
    assert_eq!(
        h.engine("count_subject_values", &count).unwrap_err()["reason"],
        "policy_not_supported"
    );
    // A bad layout is a request error, not a database one.
    let mut bad = batch(&Value::Null);
    bad["layout"] = json!({"kind": "inline", "table": "customers_example"});
    assert_eq!(
        h.engine("rotate_batch", &bad).unwrap_err()["reason"],
        "invalid_request"
    );

    // ---- Erasure: a marketing label erased at once, a KYC label kept by its retention rule
    let customer = uuid(30);
    let (marketing, kyc) = (
        format!("jobs-marketing-{}", &uuid(31)[24..]),
        format!("jobs-kyc-{}", &uuid(32)[24..]),
    );
    for (l, column) in [(&marketing, "newsletter_email"), (&kyc, "tax_id")] {
        h.prov(
            "add_key_version",
            &json!({"org_id": org, "key_label": l, "encryption_algorithm": "AES-256-CTR",
                    "ds_algorithm": "HMAC-SHA512", "subject_kek": true, "actor": planner}),
        )
        .unwrap();
        h.prov(
            "upsert_field_policy",
            &json!({"service_name": service, "table_name": "customers", "column_name": column,
                    "classification": "sensitive", "key_label": l, "data_subject_scope": true,
                    "actor": planner}),
        )
        .unwrap();
    }
    let field = |column: &str| {
        json!({"table": "customers", "column": column, "record_pk": [customer], "org_id": org,
               "data_subject_id": customer})
    };
    let protect = |column: &str, text: &str| {
        let mut req = field(column);
        req["plaintext_b64"] = json!(b64(text));
        h.engine("protect_subject_field", &req).unwrap()
    };
    let email = protect("newsletter_email", "ana@example.com");
    let tax_id = protect("tax_id", "ABCDE1234F");
    let open_subject = |column: &str, value: &Value| {
        // Opening reads the org from the stored value's binding, so the request has no org_id.
        let mut req = json!({"table": "customers", "column": column, "record_pk": [customer],
                             "data_subject_id": customer});
        req["value"] = value.clone();
        h.engine("open_subject_field", &req)
    };

    // A legal hold defers every label; released, the request is processed again below.
    let operator = person(40, "DSR-1");
    let held = h
        .erasure(
            "set_legal_hold",
            &json!({"org_id": org, "data_subject_id": customer, "reason": "LIT-7",
                    "actor": operator}),
        )
        .unwrap();
    assert_eq!(held["keys"], 2, "{held}");
    let on_hold = h
        .erasure(
            "request_erasure",
            &json!({"org_id": org, "data_subject_id": customer, "request_ref": "DSR-0",
                    "today": "2026-12-22", "actor": operator}),
        )
        .unwrap();
    assert_eq!(on_hold["erased"], json!([]), "{on_hold}");
    assert_eq!(on_hold["deferred"][0]["legal_hold"], true, "{on_hold}");
    h.erasure(
        "cancel_request",
        &json!({"request_id": on_hold["request_id"], "reason": "superseded", "actor": operator}),
    )
    .unwrap();
    let released = h
        .erasure(
            "release_legal_hold",
            &json!({"org_id": org, "data_subject_id": customer, "actor": operator}),
        )
        .unwrap();
    assert_eq!(released["keys"], 2, "{released}");

    let rule = h
        .erasure(
            "set_retention",
            &json!({"org_id": org, "data_subject_id": customer, "key_label": kyc,
                    "basis_ref": "AML record keeping", "rule": {"until": "2031-12-31"},
                    "actor": operator}),
        )
        .unwrap();
    assert!(rule["constraint_id"].is_string(), "{rule}");
    let decision = h
        .erasure(
            "request_erasure",
            &json!({"org_id": org, "data_subject_id": customer, "request_ref": "DSR-1",
                    "today": "2026-12-22", "actor": operator}),
        )
        .unwrap();
    assert_eq!(decision["erased"], json!([marketing]), "{decision}");
    assert_eq!(
        decision["deferred"][0]["key_label"],
        json!(kyc),
        "{decision}"
    );
    assert_eq!(decision["deferred"][0]["until"], "2031-12-31", "{decision}");
    assert_eq!(decision["completed"], false);
    // The customer's key for the label is gone: the value no longer opens, and a new value
    // under the label is refused until the identifier is reinstated.
    let e = open_subject("newsletter_email", &email).unwrap_err();
    assert_eq!(e["reason"], "key_not_found", "{e}");
    let mut again = field("newsletter_email");
    again["plaintext_b64"] = json!(b64("ana@example.com"));
    let e = h.engine("protect_subject_field", &again).unwrap_err();
    assert_eq!(e["reason"], "subject_erased", "{e}");
    let kept = open_subject("tax_id", &tax_id).unwrap();
    assert_eq!(kept["plaintext_b64"], b64("ABCDE1234F"));

    // The scheduled job, the day after the retention ends. A day after the clock's date is
    // refused, so the test moves time forward explicitly.
    let early = h
        .erasure(
            "process_due",
            &json!({"today": "2032-01-01", "limit": 1000, "actor": operator}),
        )
        .unwrap_err();
    assert_eq!(early["reason"], "invalid_request", "{early}");
    assert_eq!(
        open_subject("tax_id", &tax_id).unwrap()["plaintext_b64"],
        b64("ABCDE1234F")
    );
    let early = h
        .erasure(
            "request_erasure",
            &json!({"data_subject_id": customer, "request_ref": "DSR-FUTURE",
                    "today": "2032-01-01", "actor": operator}),
        )
        .unwrap_err();
    assert_eq!(early["reason"], "invalid_request", "{early}");
    assert_eq!(
        h.erasure(
            "process_due",
            &json!({"today": "2032-01-01", "actor": operator, "simulate_future_date": "yes"}),
        )
        .unwrap_err()["reason"],
        "invalid_request"
    );
    // Today's date in the configured time zone (none configured: the UTC date), and the daily job
    // without a date; simulate_future_date without a day is refused.
    let today = h.erasure("today", &json!({})).unwrap();
    assert_eq!(
        today,
        json!({"today": pqc_agility_core::retention::TimeZone::utc().today(), "time_zone": null})
    );
    let none_due = h
        .erasure("process_due", &json!({"limit": 1000, "actor": operator}))
        .unwrap();
    assert_eq!(none_due["erased"], json!([]), "{none_due}");
    assert_eq!(
        h.erasure(
            "process_due",
            &json!({"actor": operator, "simulate_future_date": true})
        )
        .unwrap_err()["reason"],
        "invalid_request"
    );
    // A named zone: today in that zone, and the refusal is exact (tomorrow there is refused).
    let mut zoned = erasure_config.clone();
    zoned["time_zone"] = json!("Pacific/Kiritimati");
    let z = open(pqca_erasure_open as Open, &zoned);
    let kiritimati = pqc_agility_core::retention::TimeZone::parse("Pacific/Kiritimati")
        .unwrap()
        .today();
    assert_eq!(
        call(pqca_erasure_call, z, "today", &json!({})).unwrap(),
        json!({"today": kiritimati, "time_zone": "Pacific/Kiritimati"})
    );
    let tomorrow = pqc_agility_core::retention::add_days(&kiritimati, 1).unwrap();
    assert_eq!(
        call(
            pqca_erasure_call,
            z,
            "process_due",
            &json!({"today": tomorrow, "actor": operator})
        )
        .unwrap_err()["reason"],
        "invalid_request"
    );
    pqca_erasure_close(z);
    // One time zone for the library, at the top level: the old place is refused by name.
    let mut old = erasure_config.clone();
    old["erasure"] = json!({"time_zone": "Asia/Kolkata"});
    let e = open_err(pqca_erasure_open as Open, &old);
    assert!(e.contains("erasure") && e.contains("time_zone"), "{e}");
    for (zone, says) in [
        ("IST", "ambiguous"),
        ("+05:30", "ambiguous"),
        ("Etc/GMT-5", "fixed offset"),
        ("asia/kolkata", "Asia/Kolkata"),
        ("Mars/Olympus_Mons", "not in the time zone database"),
    ] {
        let mut bad = erasure_config.clone();
        bad["time_zone"] = json!(zone);
        let e = open_err(pqca_erasure_open as Open, &bad);
        assert!(e.contains("time_zone: ") && e.contains(says), "{zone}: {e}");
    }
    // A simulated date only where erasure.allow_simulated_dates is true (tests only).
    let simulated = json!({"today": "2032-01-01", "limit": 1000, "actor": operator,
                           "simulate_future_date": true});
    let e = h.erasure("process_due", &simulated).unwrap_err();
    assert!(
        e["reason"] == "invalid_request"
            && e["message"]
                .as_str()
                .unwrap()
                .contains("erasure.allow_simulated_dates"),
        "{e}"
    );
    let mut bad = erasure_config.clone();
    bad["erasure"] = json!({"allow_simulated_dates": "true"});
    assert!(
        open_err(pqca_erasure_open as Open, &bad).contains("erasure.allow_simulated_dates"),
        "a string is not a boolean"
    );
    let mut allowed = erasure_config.clone();
    allowed["erasure"] = json!({"allow_simulated_dates": true});
    let mut production = allowed.clone();
    production["profile"] = json!("production");
    // Without the development secret store, which the production profile refuses first.
    production.as_object_mut().unwrap().remove("secrets");
    let e = open_err(pqca_erasure_open as Open, &production);
    assert!(
        e.contains("allow_simulated_dates is refused in the production profile"),
        "{e}"
    );
    let sim = open(pqca_erasure_open as Open, &allowed);
    let due = call(pqca_erasure_call, sim, "process_due", &simulated).unwrap();
    pqca_erasure_close(sim);
    assert!(
        due["erased"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["data_subject_id"] == json!(customer) && e["key_label"] == json!(kyc)),
        "{due}"
    );
    let e = open_subject("tax_id", &tax_id).unwrap_err();
    assert_eq!(e["reason"], "key_not_found", "{e}");
    // Reinstated (the application decided the identifier may be used again).
    let r = h
        .erasure(
            "reinstate",
            &json!({"org_id": org, "data_subject_id": customer, "key_label": marketing,
                    "actor": operator}),
        )
        .unwrap();
    assert_eq!(r["reinstated"], 1, "{r}");
    h.engine("protect_subject_field", &again).unwrap();
    // Unknown operations and bad rules are request errors.
    assert_eq!(
        h.erasure("forget_everything", &json!({})).unwrap_err()["reason"],
        "invalid_request"
    );
    assert_eq!(
        h.erasure(
            "set_retention",
            &json!({"data_subject_id": customer, "basis_ref": "x", "rule": {}, "actor": operator}),
        )
        .unwrap_err()["reason"],
        "invalid_request"
    );
    // A saved report with a null or missing field is refused, never read as "no report".
    let chain = h.erasure("verify_event_chain", &json!({})).unwrap();
    for bad in [
        json!({"previous_events": null, "previous_last_row_hash": null}),
        json!({"previous_events": null, "previous_last_row_hash": chain["last_row_hash"]}),
        json!({"previous_events": chain["events"], "previous_last_row_hash": null}),
        json!({"previous_events": chain["events"]}),
    ] {
        assert_eq!(
            h.erasure("verify_event_chain", &bad).unwrap_err()["reason"],
            "invalid_request",
            "{bad}"
        );
    }
    let same = json!({"previous_events": chain["events"], "previous_last_row_hash": chain["last_row_hash"]});
    h.erasure("verify_event_chain", &same).unwrap();

    // Signed checkpoints of the erasure event chain: written, listed, and checked, from the
    // external copy and from the stored rows; a malformed list is refused.
    let cp = h.erasure("write_erasure_checkpoint", &json!({})).unwrap();
    // A second checkpoint nobody copied out: reported as stored but not among the copies.
    let uncopied = h.erasure("write_erasure_checkpoint", &json!({})).unwrap();
    std::fs::remove_file(&key_path).unwrap();
    assert_eq!(cp["chain_name"], "data_subject_erasure_events");
    assert_eq!(cp["event_count"], chain["events"], "a JSON integer");
    assert!(cp["created_datetime_epoch"].is_u64());
    assert_eq!(cp["last_event_id"], chain["last_erasure_event_id"]);
    let stored = h.erasure("erasure_checkpoints", &json!({})).unwrap();
    assert!(stored["checkpoints"].as_array().unwrap().contains(&cp));
    let checked = h
        .erasure(
            "verify_event_chain",
            &json!({"checkpoints": [cp], "include_stored": true}),
        )
        .unwrap();
    // The kept copy and its stored row are one checkpoint.
    assert_eq!(checked["checkpoints_checked"], 2);
    assert_eq!(checked["checkpoint_covered_events"], chain["events"]);
    assert_eq!(checked["checkpoints_skipped"], json!([]));
    assert_eq!(checked["events"], chain["events"]);
    assert!(
        checked.get("stored_not_in_copies").is_none(),
        "stored rows were included"
    );
    let copies_only = h
        .erasure("verify_event_chain", &json!({"checkpoints": [cp]}))
        .unwrap();
    assert_eq!(copies_only["checkpoints_checked"], 1);
    assert_eq!(
        copies_only["stored_not_in_copies"],
        json!([uncopied["checkpoint_id"]])
    );
    // Required coverage: met, or refused naming what was checked and what was required.
    let events = chain["events"].as_u64().unwrap();
    h.erasure(
        "verify_event_chain",
        &json!({"include_stored": true, "min_checkpoints": 2, "min_covered_events": events}),
    )
    .unwrap();
    for short in [
        json!({"include_stored": true, "min_checkpoints": 3}),
        json!({"include_stored": true, "min_covered_events": events + 1}),
    ] {
        let e = h.erasure("verify_event_chain", &short).unwrap_err();
        assert_eq!(e["reason"], "store_data_invalid", "{short}");
        assert!(
            e["message"].as_str().unwrap().contains("coverage not met"),
            "{e}"
        );
    }
    // The replay after a restore checks the stored checkpoints first (trusted keys are
    // configured), so a coverage shortfall stops it before anything is replayed.
    let restorer = person(12, "RESTORE-1");
    let now = pqc_agility_core::time::UtcMicros::now().epoch_us();
    let e = h
        .erasure(
            "replay_erasure_events",
            &json!({"actor": restorer, "since_datetime_epoch": now, "min_checkpoints": 3}),
        )
        .unwrap_err();
    assert_eq!(e["reason"], "store_data_invalid", "{e}");
    let replayed = h
        .erasure(
            "replay_erasure_events",
            &json!({"actor": restorer, "since_datetime_epoch": now, "min_checkpoints": 2,
                    "checkpoints": [cp]}),
        )
        .unwrap();
    assert_eq!(replayed["keys_deleted"], 0);
    // A replay that asks for checkpoints and ends with none is refused, never run unchecked;
    // include_stored false without copies replays on the hash chain alone, as asked.
    let e = h
        .erasure(
            "replay_erasure_events",
            &json!({"actor": restorer, "since_datetime_epoch": now, "checkpoints": [], "include_stored": false}),
        )
        .unwrap_err();
    assert_eq!(e["reason"], "invalid_request", "{e}");
    assert!(
        e["message"]
            .as_str()
            .unwrap()
            .contains("no checkpoints to check"),
        "{e}"
    );
    h.erasure(
        "replay_erasure_events",
        &json!({"actor": restorer, "since_datetime_epoch": now, "include_stored": false}),
    )
    .unwrap();
    // A count as a string (the form before 0.2.0-beta.1) and an unknown key are refused.
    let mut old_form = cp.clone();
    old_form["event_count"] = json!(chain["events"].to_string());
    let mut old_name = cp.clone();
    old_name["last_audit_event_id"] = old_name["last_event_id"].take();
    old_name.as_object_mut().unwrap().remove("last_event_id");
    for bad in [old_form, old_name] {
        assert_eq!(
            h.erasure("verify_event_chain", &json!({"checkpoints": [bad]}))
                .unwrap_err()["reason"],
            "invalid_request"
        );
    }
    // A request for checkpoints that ends with none is refused, never passed as checked.
    for nothing in [
        json!({"checkpoints": []}),
        json!({"checkpoints": null}),
        json!({"checkpoints": [], "include_stored": false}),
    ] {
        assert_eq!(
            h.erasure("verify_event_chain", &nothing).unwrap_err()["reason"],
            "invalid_request",
            "{nothing}"
        );
    }
    // Without checkpoints named, the chain alone is checked.
    let alone = h.erasure("verify_event_chain", &json!({})).unwrap();
    assert_eq!(alone["checkpoints_checked"], 0);
    assert_eq!(alone["events"], chain["events"]);
    let mut forged = cp.clone();
    forged["event_count"] = json!(chain["events"].as_u64().unwrap() + 1);
    assert_eq!(
        h.erasure("verify_event_chain", &json!({"checkpoints": [forged]}))
            .unwrap_err()["reason"],
        "store_data_invalid"
    );
    assert_eq!(
        h.erasure("verify_event_chain", &json!({"checkpoints": {}}))
            .unwrap_err()["reason"],
        "invalid_request"
    );

    // Each handle reports its operations, and handles every one it reports: an empty request
    // gets some answer other than "unknown operation" (usually a missing field).
    type Caller<'a> = &'a dyn Fn(&str, &Value) -> Result<Value, Value>;
    let kinds: [(&str, Caller<'_>); 3] = [
        ("engine", &|op, r| h.engine(op, r)),
        ("provisioning", &|op, r| h.prov(op, r)),
        ("erasure", &|op, r| h.erasure(op, r)),
    ];
    for (kind, call) in kinds {
        let listed = pqc_agility::operations_of(kind).unwrap();
        let r = call("operations", &json!({})).unwrap();
        let abi = format!(
            "{}.{}",
            pqc_agility::abi::PQCA_ABI_MAJOR,
            pqc_agility::abi::PQCA_ABI_MINOR
        );
        assert_eq!(r["abi"], abi.as_str(), "{r}");
        assert_eq!(r["operations"], json!(listed), "{kind}");
        for op in listed {
            if let Err(e) = call(op, &json!({})) {
                assert_ne!(
                    e["message"],
                    format!("unknown operation {op}"),
                    "{kind} lists {op} but does not handle it"
                );
            }
        }
    }
}

fn b64(s: &str) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(s)
}

#[test]
fn rotation_and_erasure_on_postgresql() {
    let (Ok(host), Ok(port)) = (
        std::env::var("PQCA_TEST_PG_HOST"),
        std::env::var("PQCA_TEST_PG_PORT"),
    ) else {
        eprintln!("skipped: PQCA_TEST_PG_HOST / PQCA_TEST_PG_PORT not set");
        return;
    };
    jobs(Db::Postgres, &host, &port);
}

#[test]
fn rotation_and_erasure_on_mysql() {
    let (Ok(host), Ok(port)) = (
        std::env::var("PQCA_TEST_MYSQL_HOST"),
        std::env::var("PQCA_TEST_MYSQL_PORT"),
    ) else {
        eprintln!("skipped: PQCA_TEST_MYSQL_HOST / PQCA_TEST_MYSQL_PORT not set");
        return;
    };
    jobs(Db::MySql, &host, &port);
}
