//! A server that requires a TLS client certificate (local check; skipped unless
//! `PQCA_TEST_MTLS_DIR` names a folder with `ca.crt`, `client.crt`, `client.key`, and
//! `other.key`, and `PQCA_TEST_MTLS_PORT` the server's port on 127.0.0.1). The server maps the
//! certificate to the user `pqca_mtls`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic_in_result_fn
)]

use std::path::PathBuf;

use mysql::prelude::Queryable;
use pqc_agility_store_mysql::MySqlConfig;

fn setup() -> Option<(PathBuf, u16)> {
    let dir = std::env::var("PQCA_TEST_MTLS_DIR").ok()?;
    let port = std::env::var("PQCA_TEST_MTLS_PORT").ok()?.parse().ok()?;
    Some((PathBuf::from(dir), port))
}

fn config(dir: &std::path::Path, port: u16, cert: Option<(&str, &str)>) -> MySqlConfig {
    let mut c = MySqlConfig::new(
        "127.0.0.1",
        "pqca_mtls",
        "local-test-only",
        "0190f1a2-7b3c-7d4e-8f50-123456789abc",
    );
    c.port = port;
    c.ca_file = Some(dir.join("ca.crt"));
    c.client_cert = cert.map(|(crt, key)| (dir.join(crt), dir.join(key)));
    c
}

fn select_user(c: &MySqlConfig) -> Result<String, String> {
    let pool = c.pool().map_err(|e| e.message().to_owned())?;
    let mut conn = pool.get_conn().map_err(|e| e.to_string())?;
    let user: Option<String> = conn
        .query_first("SELECT CURRENT_USER()")
        .map_err(|e| e.to_string())?;
    Ok(user.unwrap_or_default())
}

#[test]
fn the_server_accepts_the_client_certificate_and_refuses_a_connection_without_it() {
    let Some((dir, port)) = setup() else {
        eprintln!("skipped: PQCA_TEST_MTLS_DIR / PQCA_TEST_MTLS_PORT not set");
        return;
    };
    assert_eq!(
        select_user(&config(&dir, port, Some(("client.crt", "client.key")))).unwrap(),
        "pqca_mtls@%"
    );
    assert!(select_user(&config(&dir, port, None)).is_err());
    let err = select_user(&config(&dir, port, Some(("client.crt", "missing.key"))))
        .err()
        .unwrap_or_default();
    assert!(
        err.starts_with("CLIENT_KEY_FILE cannot be read or is not a PEM private key: ")
            && err.ends_with("missing.key"),
        "{err}"
    );
}
