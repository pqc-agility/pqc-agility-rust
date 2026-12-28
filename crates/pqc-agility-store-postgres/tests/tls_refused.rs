//! A server that does not accept TLS: the error says so, instead of only "unavailable".

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::time::Duration;

use pqc_agility_core::engine::StoreErrorKind;
use pqc_agility_store_postgres::PgConfig;

/// Answers PostgreSQL's TLS request with "N" (no TLS), as a server without TLS does.
fn server_without_tls() -> u16 {
    stand_in(b"N")
}

/// Answers the TLS request with `reply`, then closes.
fn stand_in(reply: &'static [u8]) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { return };
            let mut request = [0u8; 8];
            if s.read_exact(&mut request).is_ok() {
                let _ = s.write_all(reply);
            }
        }
    });
    port
}

#[test]
fn a_server_without_tls_is_named_in_the_error() {
    let mut c = PgConfig::new(
        "127.0.0.1",
        "app_runtime",
        "unused",
        "0190f1a2-0000-7000-8000-000000000001",
    );
    c.port = server_without_tls();
    c.timeout = Duration::from_secs(5);
    let e = match c.pool().and_then(|p| p.get()) {
        Ok(_) => panic!("connected to a server without TLS"),
        Err(e) => e,
    };
    assert_eq!(e.kind(), StoreErrorKind::Unavailable);
    assert!(e.to_string().contains("does not accept TLS"), "{e}");
}

#[test]
fn a_failed_tls_handshake_is_named_in_the_error() {
    let mut c = PgConfig::new(
        "127.0.0.1",
        "app_runtime",
        "unused",
        "0190f1a2-0000-7000-8000-000000000001",
    );
    // Agrees to TLS, then sends something that is not a TLS handshake.
    c.port = stand_in(b"Snot a TLS server hello");
    c.timeout = Duration::from_secs(5);
    let e = match c.pool().and_then(|p| p.get()) {
        Ok(_) => panic!("connected without a TLS handshake"),
        Err(e) => e,
    };
    assert_eq!(e.kind(), StoreErrorKind::Unavailable);
    assert!(e.to_string().contains("TLS handshake failed"), "{e}");
}
