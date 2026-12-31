//! Core operations with JSON requests through the C ABI. Each input is an operation name, a newline,
//! and a request; `@K0@`, `@K1@`, ... stand for the key sets imported once at start
//! (`core_requests_setup.json`, test keys). Every call must return a status with exactly one of a
//! response or an error, both valid JSON; nothing may crash or leak (AddressSanitizer).
#![no_main]

use std::ffi::{CStr, CString, c_char};
use std::ptr;
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use pqc_agility::abi::{
    PQCA_ERROR, PQCA_INVALID_ARGUMENT, PQCA_OK, pqca_core_call, pqca_core_open, pqca_string_free,
};

const SETUP: &str = include_str!("core_requests_setup.json");
const CONFIG: &str = r#"{"config_version": 1, "profile": "development", "io": "native"}"#;

struct Core {
    handle: u64,
    keys: Vec<String>,
}

/// Calls an operation; returns (status, response or error text).
fn call(h: u64, op: &str, req: &str) -> (i32, String) {
    let (Ok(op), Ok(req)) = (CString::new(op), CString::new(req)) else {
        return (PQCA_INVALID_ARGUMENT, String::new());
    };
    let mut resp: *mut c_char = ptr::null_mut();
    let mut err: *mut c_char = ptr::null_mut();
    // SAFETY: NUL-terminated strings; valid output slots.
    let rc = unsafe { pqca_core_call(h, op.as_ptr(), req.as_ptr(), &mut resp, &mut err) };
    assert!([PQCA_OK, PQCA_ERROR, PQCA_INVALID_ARGUMENT].contains(&rc));
    assert!(resp.is_null() != (rc == PQCA_OK), "a response exactly when OK");
    let mut text = String::new();
    for s in [resp, err] {
        if !s.is_null() {
            // SAFETY: returned by the library, read and freed once.
            text = unsafe { CStr::from_ptr(s) }.to_str().expect("UTF-8").to_owned();
            unsafe { pqca_string_free(s) };
            serde_json::from_str::<serde_json::Value>(&text).expect("valid JSON");
        }
    }
    (rc, text)
}

fn core() -> &'static Core {
    static CORE: OnceLock<Core> = OnceLock::new();
    CORE.get_or_init(|| {
        let config = CString::new(CONFIG).unwrap();
        let mut handle = 0u64;
        let mut err: *mut c_char = ptr::null_mut();
        // SAFETY: NUL-terminated config; valid output slots.
        assert_eq!(unsafe { pqca_core_open(config.as_ptr(), &mut handle, &mut err) }, PQCA_OK);
        let setup: Vec<serde_json::Value> = serde_json::from_str(SETUP).unwrap();
        let keys = setup
            .iter()
            .map(|s| {
                let (rc, text) = call(handle, s["op"].as_str().unwrap(), &s["request"].to_string());
                assert_eq!(rc, PQCA_OK, "{text}");
                let v: serde_json::Value = serde_json::from_str(&text).unwrap();
                v["keys_id"].as_str().unwrap().to_owned()
            })
            .collect();
        Core { handle, keys }
    })
}

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else { return };
    let Some((op, req)) = text.split_once('\n') else { return };
    // release_keys would remove the shared key sets; stateful file operations have file_open.
    if op == "release_keys" || op.contains("file") {
        return;
    }
    let c = core();
    let mut req = req.to_owned();
    for (i, id) in c.keys.iter().enumerate() {
        req = req.replace(&format!("@K{i}@"), id);
    }
    call(c.handle, op, &req);
});
