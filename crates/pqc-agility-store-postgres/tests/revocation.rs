//! `{prefix}_CRL_FILE` against a real server: a list that does not name the server's
//! certificate lets connections through; one that names it refuses them, saying why. Needs
//! the lists from ci/test-crls.sh (`PQCA_TEST_PG_CRL_DIR`) and a TLS server.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr
)]

use std::path::PathBuf;
use std::time::Duration;

use pqc_agility_core::engine::StoreErrorKind;
use pqc_agility_store_postgres::PgConfig;

fn config(list: &str) -> Option<PgConfig> {
    let (Ok(host), Ok(port), Some(ca), Some(dir)) = (
        std::env::var("PQCA_TEST_PG_HOST"),
        std::env::var("PQCA_TEST_PG_PORT"),
        std::env::var_os("PQCA_TEST_PG_CA_FILE"),
        std::env::var_os("PQCA_TEST_PG_CRL_DIR"),
    ) else {
        eprintln!("skipped: PQCA_TEST_PG_HOST, _PORT, _CA_FILE or _CRL_DIR not set");
        return None;
    };
    let mut c = PgConfig::new(
        &host,
        "pqca_rt",
        "rt-test-only",
        "0190f1a2-0000-7000-8000-000000000001",
    );
    c.port = port.parse().unwrap();
    c.ca_file = Some(ca.into());
    c.crl_file = Some(PathBuf::from(dir).join(list));
    c.timeout = Duration::from_secs(5);
    Some(c)
}

#[test]
fn a_list_without_the_server_lets_connections_through() {
    let Some(c) = config("none-revoked.crl") else {
        return;
    };
    let pool = c.pool().unwrap();
    let mut conn = pool.get().unwrap();
    let one: i32 = conn
        .client()
        .unwrap()
        .query_one("SELECT 1", &[])
        .unwrap()
        .get(0);
    assert_eq!(one, 1);
}

#[test]
fn a_revoked_server_certificate_is_refused_with_the_reason() {
    let Some(c) = config("server-revoked.crl") else {
        return;
    };
    let e = match c.pool().unwrap().get() {
        Ok(_) => panic!("connected to a server whose certificate is revoked"),
        Err(e) => e,
    };
    assert_eq!(e.kind(), StoreErrorKind::Unavailable);
    assert!(
        e.to_string()
            .contains("the server's certificate is revoked"),
        "{e}"
    );
}
