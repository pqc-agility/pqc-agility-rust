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

use pqc_agility_store_postgres::PgConfig;

fn setup() -> Option<(PathBuf, u16)> {
    let dir = std::env::var("PQCA_TEST_MTLS_DIR").ok()?;
    let port = std::env::var("PQCA_TEST_MTLS_PORT").ok()?.parse().ok()?;
    Some((PathBuf::from(dir), port))
}

fn config(dir: &std::path::Path, port: u16, key: Option<&str>) -> PgConfig {
    let mut c = PgConfig::new(
        "127.0.0.1",
        "pqca_mtls",
        "",
        "0190f1a2-7b3c-7d4e-8f50-123456789abc",
    );
    c.port = port;
    c.database = "postgres".into();
    c.ca_file = Some(dir.join("ca.crt"));
    c.client_cert = key.map(|k| (dir.join("client.crt"), dir.join(k)));
    c
}

fn select_one(c: &PgConfig) -> Result<String, String> {
    let pool = c.pool().map_err(|e| e.message().to_owned())?;
    let mut conn = pool.get().map_err(|e| e.message().to_owned())?;
    let client = conn.client().map_err(|e| e.message().to_owned())?;
    let row = client
        .query_one("SELECT current_user::text", &[])
        .map_err(|e| e.to_string())?;
    Ok(row.get(0))
}

#[test]
fn the_server_accepts_the_client_certificate_and_refuses_a_connection_without_it() {
    let Some((dir, port)) = setup() else {
        eprintln!("skipped: PQCA_TEST_MTLS_DIR / PQCA_TEST_MTLS_PORT not set");
        return;
    };
    assert_eq!(
        select_one(&config(&dir, port, Some("client.key"))).unwrap(),
        "pqca_mtls"
    );
    assert!(select_one(&config(&dir, port, None)).is_err());
    let e = config(&dir, port, Some("other.key"))
        .pool()
        .err()
        .map(|e| e.message().to_owned());
    let e = e.or_else(|| select_one(&config(&dir, port, Some("other.key"))).err());
    assert_eq!(
        e.as_deref(),
        Some("CLIENT_KEY_FILE does not match CLIENT_CERT_FILE")
    );
}
