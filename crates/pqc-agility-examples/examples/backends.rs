//! The backend settings in a Rust application (Blueprint Section 6.4): the same `crypto`
//! section as in every language package. In Rust the core is the native backend, so `native`
//! is served by the core's providers (`crypto.core_providers`), and the map reports `core`.
//!
//!   cargo run -p pqc-agility-examples --example backends

use std::error::Error;

fn main() -> Result<(), Box<dyn Error>> {
    // The application's own configuration file, as in Node.js, Java, PHP or Python.
    let config = r#"{
        "config_version": 1,
        "profile": "development",
        "crypto": {
            "backend": "auto",
            "provider_order": ["native", "core"],
            "algorithm_backends": { "SLH-DSA-SHA2-192s": "core" },
            "core_providers": ["aws-lc", "rustcrypto"]
        }
    }"#;

    // At startup: which backend and which provider run each algorithm.
    let map = pqc_agility::backend_map(config)?;
    let providers = map.providers();
    for (algorithm, backend) in map.backends() {
        let provider = providers
            .iter()
            .find(|(a, _)| a == algorithm)
            .map_or("-", |(_, p)| p.as_str());
        println!("{algorithm:<28} {:<5} {provider}", backend.as_str());
    }

    // Settings that cannot be served refuse to start, naming the algorithm.
    let refused = pqc_agility::backend_map(
        r#"{"config_version": 1, "profile": "development",
            "crypto": {"algorithm_backends": {"NOT-AN-ALGORITHM": "native"}}}"#,
    );
    if let Err(e) = refused {
        println!("\nrefused: {e}");
    }
    Ok(())
}
