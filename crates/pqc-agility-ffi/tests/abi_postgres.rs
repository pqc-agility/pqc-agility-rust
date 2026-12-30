//! The C functions end to end against PostgreSQL 19 (environment as in the store-postgres tests:
//! `PQCA_TEST_PG_HOST`, `PQCA_TEST_PG_PORT`). CI also runs this test under Valgrind, so every
//! handle, returned string, and free in `src/abi.rs` is memory-checked on its successful paths.

// Calling the C functions requires `unsafe`; tests may panic.
#![allow(
    unsafe_code,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::print_stderr,
    clippy::panic_in_result_fn,
    clippy::cast_possible_truncation,
    clippy::string_slice,
    clippy::arithmetic_side_effects
)]

use std::ffi::{CStr, CString, c_char};
use std::ptr;

use pqc_agility::abi::{
    PQCA_ERROR, PQCA_OK, PqcaEngine, PqcaProvisioning, pqca_engine_call, pqca_engine_close,
    pqca_engine_open, pqca_provisioning_call, pqca_provisioning_close, pqca_provisioning_open,
    pqca_string_free,
};
use serde_json::{Value, json};

const ACTOR: &str = "0190f1a2-0000-7000-8000-000000000001";

fn take(p: *mut c_char) -> String {
    assert!(!p.is_null());
    // SAFETY: `p` was returned by the library; it is read once, then freed once.
    let s = unsafe { CStr::from_ptr(p) }.to_str().unwrap().to_owned();
    // SAFETY: `p` came from the library and has not been freed.
    unsafe { pqca_string_free(p) };
    s
}

fn c(s: &str) -> CString {
    CString::new(s).unwrap()
}

fn role(prefix: &str, user: &str, password: &str, host: &str, port: &str) {
    for (k, v) in [
        ("HOST", host),
        ("PORT", port),
        ("DATABASE", "pqca"),
        ("USER", user),
        ("PASSWORD", password),
        ("ACTOR_ID", ACTOR),
        ("APP_SCHEMA", "app_service_example"),
        ("REQUIRE_TLS", "false"),
    ] {
        // SAFETY: test-only; set before any thread of this test reads the environment.
        unsafe { std::env::set_var(format!("{prefix}_{k}"), v) };
    }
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

fn call_prov(h: PqcaProvisioning, op: &str, req: &Value) -> Result<Value, Value> {
    let (op, req) = (c(op), c(&req.to_string()));
    let mut resp: *mut c_char = ptr::null_mut();
    let mut err: *mut c_char = ptr::null_mut();
    // SAFETY: `h` is an open handle; strings are NUL-terminated; outputs are valid pointers.
    let rc = unsafe { pqca_provisioning_call(h, op.as_ptr(), req.as_ptr(), &mut resp, &mut err) };
    if rc == PQCA_OK {
        Ok(serde_json::from_str(&take(resp)).unwrap())
    } else {
        assert!(resp.is_null());
        Err(serde_json::from_str(&take(err)).unwrap())
    }
}

fn call_engine(h: PqcaEngine, op: &str, req: &Value) -> Result<Value, Value> {
    let (op, req) = (c(op), c(&req.to_string()));
    let mut resp: *mut c_char = ptr::null_mut();
    let mut err: *mut c_char = ptr::null_mut();
    // SAFETY: `h` is an open handle; strings are NUL-terminated; outputs are valid pointers.
    let rc = unsafe { pqca_engine_call(h, op.as_ptr(), req.as_ptr(), &mut resp, &mut err) };
    if rc == PQCA_OK {
        Ok(serde_json::from_str(&take(resp)).unwrap())
    } else {
        assert_eq!(rc, PQCA_ERROR);
        assert!(resp.is_null());
        Err(serde_json::from_str(&take(err)).unwrap())
    }
}

#[test]
fn engine_and_provisioning_through_the_c_functions() {
    let (Ok(host), Ok(port)) = (
        std::env::var("PQCA_TEST_PG_HOST"),
        std::env::var("PQCA_TEST_PG_PORT"),
    ) else {
        eprintln!("skipped: PQCA_TEST_PG_HOST / PQCA_TEST_PG_PORT not set");
        return;
    };
    role("PQCA_ABI_PROV", "pqca_prov", "prov-test-only", &host, &port);
    role("PQCA_ABI_RT", "pqca_rt", "rt-test-only", &host, &port);
    let base = |prefix: &str| {
        json!({
            "config_version": 1,
            "profile": "development",
            "crypto": {"core_providers": ["aws-lc"]},
            "io": "rust",
            "database": {"kind": "postgresql", "env_prefix": prefix},
            "secrets": {"kind": "dev_database"},
        })
    };
    let (org, service) = (uuid(1), format!("abi-{}", &uuid(2)[24..]));
    let actor = json!({"actor_id": uuid(3), "correlation_id": uuid(4), "request_ref": "ABI-1"});

    // Provisioning (policy enforcement off: this test is about the boundary, not the profiles).
    let mut cfg = base("PQCA_ABI_PROV");
    cfg["provisioning"] = json!({"enforce_policy": false});
    let cfg = c(&cfg.to_string());
    let mut prov: PqcaProvisioning = 0;
    let mut err: *mut c_char = ptr::null_mut();
    // SAFETY: NUL-terminated config; valid output pointers.
    let rc = unsafe { pqca_provisioning_open(cfg.as_ptr(), &mut prov, &mut err) };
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
    let b = call_prov(
        prov,
        "add_key_version",
        &json!({"org_id": org, "key_label": "abi-contact", "encryption_algorithm": "AES-256-CTR",
                "ds_algorithm": "HMAC-SHA512", "blind_index_algorithm": "HMAC-SHA512", "actor": actor}),
    )
    .unwrap();
    assert_eq!(b["key_version"], 1);
    call_prov(
        prov,
        "upsert_field_policy",
        &json!({"service_name": service, "table_name": "customers", "column_name": "email",
                "classification": "sensitive_searchable", "key_label": "abi-contact",
                "blind_index_mode": "standalone", "normalization_rule": "nfc_trim_lower", "actor": actor}),
    )
    .unwrap();
    let bom = call_prov(prov, "export_cbom", &json!({})).unwrap();
    assert_eq!(bom["bomFormat"], "CycloneDX");
    assert!(bom.to_string().contains("abi-contact v1 (encryption)"));
    let e = call_prov(prov, "add_key_version", &json!({"actor": actor})).unwrap_err();
    assert_eq!(e["reason"], "invalid_request");
    pqca_provisioning_close(prov);

    // Engine: protect, search, open; an error path returns JSON and no response.
    let mut cfg = base("PQCA_ABI_RT");
    cfg["service_name"] = json!(service);
    let cfg = c(&cfg.to_string());
    let mut engine: PqcaEngine = 0;
    let mut err: *mut c_char = ptr::null_mut();
    // SAFETY: NUL-terminated config; valid output pointers.
    let rc = unsafe { pqca_engine_open(cfg.as_ptr(), &mut engine, &mut err) };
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
    let row = uuid(5);
    let ctx = json!({"table": "customers", "column": "email", "record_pk": [row], "org_id": org});
    let mut req = ctx.clone();
    req["plaintext_b64"] = json!("YWxpY2VAZXhhbXBsZS5jb20="); // alice@example.com
    let stored = call_engine(engine, "protect_field", &req).unwrap();
    let q = call_engine(
        engine,
        "blind_index_query",
        &json!({"table": "customers", "column": "email", "value": "ALICE@example.com", "org_id": org}),
    )
    .unwrap();
    assert_eq!(q["blind_indexes"][0], stored["blind_index"]);
    // Opening reads the org from the stored value's binding, so the request has no org_id.
    let mut open = ctx;
    if let Some(m) = open.as_object_mut() {
        m.remove("org_id");
    }
    let mut req = open.clone();
    req["value"] = stored.clone();
    let opened = call_engine(engine, "open_field", &req).unwrap();
    assert_eq!(opened["plaintext_b64"], "YWxpY2VAZXhhbXBsZS5jb20=");
    let mut wrong = open.clone();
    wrong["record_pk"] = json!([uuid(6)]);
    wrong["value"] = stored.clone();
    let e = call_engine(engine, "open_field", &wrong).unwrap_err();
    assert!(e["reason"].as_str().unwrap() != "internal", "{e}");
    // The failure is counted; the counts only name reasons and operations.
    let counts = call_engine(engine, "security_counts", &json!({})).unwrap();
    assert_eq!(counts["failures"], 1, "{counts}");
    assert_eq!(counts["by_operation"]["open_field"], 1, "{counts}");
    assert_eq!(
        counts["by_reason"].as_object().unwrap().len(),
        1,
        "{counts}"
    );
    // Dropping cached keys: one label, every key, and org_id alone is refused.
    for req in [
        json!({"key_label": "abi-contact", "org_id": org}),
        json!({}),
    ] {
        assert_eq!(
            call_engine(engine, "invalidate_keys", &req).unwrap(),
            json!({})
        );
    }
    let e = call_engine(engine, "invalidate_keys", &json!({"org_id": org})).unwrap_err();
    assert_eq!(e["reason"], "invalid_request", "{e}");
    let mut req = open.clone();
    req["value"] = stored.clone();
    assert_eq!(
        call_engine(engine, "open_field", &req).unwrap()["plaintext_b64"],
        "YWxpY2VAZXhhbXBsZS5jb20=",
        "keys reload after being dropped"
    );
    engine_files(engine, &org);
    pqca_engine_close(engine);
}

/// Files through the engine form: keys by label, the caller moving the bytes.
fn engine_files(engine: PqcaEngine, org: &str) {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as B64;
    let b64 = |v: &Value| B64.decode(v.as_str().unwrap()).unwrap();
    let document: Vec<u8> = (0u8..40).collect();
    let start = call_engine(
        engine,
        "seal_file_start",
        &json!({"key_label": "abi-contact", "org_id": org, "chunk_size": 16}),
    )
    .unwrap();
    let (state, file_id) = (start["file_state_id"].clone(), start["file_id"].clone());
    let mut object = b64(&start["prefix_b64"]);
    let chunks: Vec<&[u8]> = document.chunks(16).collect();
    for (i, chunk) in chunks.iter().enumerate() {
        let r = call_engine(
            engine,
            "seal_file_chunk",
            &json!({"file_state_id": state, "plaintext_b64": B64.encode(chunk),
                    "is_final": i + 1 == chunks.len()}),
        )
        .unwrap();
        object.extend(b64(&r["ciphertext_b64"]));
    }
    let done = call_engine(engine, "seal_file_finish", &json!({"file_state_id": state})).unwrap();
    assert_eq!(done["file_id"], file_id);
    assert_eq!(done["binding"]["key_label"], "abi-contact");
    assert_eq!(done["chunk_count"], "3");
    object.extend(b64(&done["suffix_b64"]));

    // Prefix and footer from the object's own length fields.
    let plen = call_engine(
        engine,
        "file_prefix_length",
        &json!({"head_b64": B64.encode(&object[..8])}),
    )
    .unwrap()["length"]
        .as_u64()
        .unwrap() as usize;
    let flen: usize = call_engine(
        engine,
        "file_footer_length",
        &json!({"tail_b64": B64.encode(&object[object.len() - 8..])}),
    )
    .unwrap()["length"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let prefix = B64.encode(&object[..plen]);
    let footer = B64.encode(&object[object.len() - 8 - flen..object.len() - 8]);
    let open = |extra: Value| {
        let mut req =
            json!({"key_label": "abi-contact", "prefix_b64": prefix, "footer_b64": footer});
        for (k, v) in extra.as_object().unwrap() {
            req[k] = v.clone();
        }
        call_engine(engine, "open_file_start", &req)
    };
    let chunk = |state: &Value, index: u64| {
        let loc = call_engine(
            engine,
            "file_chunk_location",
            &json!({"file_state_id": state, "index": index}),
        )
        .unwrap();
        let off: usize = loc["offset"].as_str().unwrap().parse().unwrap();
        let len: usize = loc["length"].as_str().unwrap().parse().unwrap();
        object[off..off + len].to_vec()
    };

    // Whole file, with the expected file_id.
    let info = open(json!({"file_id": file_id})).unwrap();
    let state = info["file_state_id"].clone();
    assert_eq!(info["plaintext_length"], "40");
    let mut opened = Vec::new();
    for index in 0..3 {
        let r = call_engine(
            engine,
            "open_file_chunk",
            &json!({"file_state_id": state, "index": index,
                    "ciphertext_b64": B64.encode(chunk(&state, index))}),
        )
        .unwrap();
        opened.extend(b64(&r["plaintext_b64"]));
    }
    assert_eq!(opened, document);

    // A range: bytes 20..30 are in chunk 1 only.
    let range = call_engine(
        engine,
        "file_chunks_for_range",
        &json!({"file_state_id": state, "offset": 20, "length": 10}),
    )
    .unwrap();
    assert_eq!(
        (range["first"].as_str(), range["last"].as_str()),
        (Some("1"), Some("1"))
    );

    // A changed chunk is refused.
    let mut changed = chunk(&state, 1);
    changed[0] ^= 1;
    let e = call_engine(
        engine,
        "open_file_chunk",
        &json!({"file_state_id": state, "index": 1, "ciphertext_b64": B64.encode(&changed)}),
    )
    .unwrap_err();
    assert_ne!(e["reason"], "internal", "{e}");
    assert_eq!(
        call_engine(engine, "file_close", &json!({"file_state_id": state})).unwrap()["closed"],
        true
    );

    // Another label, or another file's id, is refused before any chunk.
    let mut req = json!({"key_label": "abi-other", "prefix_b64": prefix, "footer_b64": footer});
    let e = call_engine(engine, "open_file_start", &req).unwrap_err();
    assert_eq!(e["reason"], "binding_mismatch", "{e}");
    req["key_label"] = json!("abi-contact");
    req["file_id"] = json!(uuid(7));
    let e = call_engine(engine, "open_file_start", &req).unwrap_err();
    assert_eq!(e["reason"], "context_mismatch", "{e}");
    // The core form's field is not accepted here.
    let e = call_engine(
        engine,
        "seal_file_start",
        &json!({"keys_id": "x", "key_label": "abi-contact", "chunk_size": 16}),
    )
    .unwrap_err();
    assert_eq!(e["reason"], "invalid_request", "{e}");

    // Streaming verification without decrypting.
    let v = call_engine(
        engine,
        "verify_file_start",
        &json!({"key_label": "abi-contact", "prefix_b64": prefix, "file_id": file_id}),
    )
    .unwrap();
    let vs = v["file_state_id"].clone();
    // The chunk locations come from an opener of the same file.
    let info = open(json!({})).unwrap();
    let os = info["file_state_id"].clone();
    for index in 0..3u64 {
        call_engine(
            engine,
            "verify_file_chunk",
            &json!({"file_state_id": vs, "ciphertext_b64": B64.encode(chunk(&os, index)),
                    "is_final": index == 2}),
        )
        .unwrap();
    }
    call_engine(engine, "file_close", &json!({"file_state_id": os})).unwrap();
    let r = call_engine(
        engine,
        "verify_file_finish",
        &json!({"file_state_id": vs, "footer_b64": footer}),
    )
    .unwrap();
    assert_eq!(r["valid"], true);
}
