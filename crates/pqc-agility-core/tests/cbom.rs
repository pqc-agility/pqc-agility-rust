//! The live CBOM (`pqc_agility_core::cbom`). With `PQCA_CBOM_OUT` set, the document is also
//! written there, for validation against the CycloneDX schema.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use pqc_agility_core::cbom::{CbomInput, CbomKey, CbomOptions, CbomPurpose, to_cyclonedx};
use pqc_agility_core::chain::{
    ConnectionTls, ProviderObservation, ServedAlgorithm, ServedRole, TlsOffer,
};
use pqc_agility_core::policy::ProviderUse;
use pqc_agility_core::provider::Backend;
use serde_json::Value;

const ORG_A: &str = "0190f1a2-7b3c-7d4e-8f50-123456789abc";
const ORG_B: &str = "0190f1a2-7b3c-7d4e-8f50-123456789abd";

fn key(
    org: &str,
    version: u32,
    purpose: CbomPurpose,
    algorithms: &[&str],
    status: &str,
) -> CbomKey {
    CbomKey {
        org_id: Some(org.into()),
        counterparty: false,
        key_label: "customer-pii".into(),
        key_version: version,
        purpose,
        algorithms: algorithms.iter().map(|a| (*a).to_owned()).collect(),
        status: status.into(),
        created: Some(format!(
            "2026-12-{:02}T10:00:00Z",
            version.saturating_add(9)
        )),
    }
}

fn tls13() -> TlsOffer {
    TlsOffer {
        version: "1.3".into(),
        cipher_suites: vec![
            "TLS_AES_256_GCM_SHA384".into(),
            "TLS_AES_128_GCM_SHA256".into(),
        ],
        key_exchange_groups: vec!["X25519MLKEM768".into(), "secp384r1".into(), "X25519".into()],
    }
}

fn tls12() -> TlsOffer {
    TlsOffer {
        version: "1.2".into(),
        cipher_suites: vec!["TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384".into()],
        key_exchange_groups: vec!["secp384r1".into(), "X25519".into()],
    }
}

fn input() -> CbomInput {
    let mut partner = key(
        ORG_A,
        1,
        CbomPurpose::Encryption,
        &["X25519MLKEM768", "AES-256-CTR"],
        "active",
    );
    partner.counterparty = true;
    partner.key_label = "partner-wire".into();
    CbomInput {
        serial_uuid: "0190f1a2-7c00-7a11-9b22-0123456789ab".into(),
        inventory_rows_skipped: 0,
        timestamp: "2026-12-21T12:00:00Z".into(),
        keys: vec![
            key(
                ORG_A,
                2,
                CbomPurpose::Encryption,
                &["AES-256-CTR"],
                "active",
            ),
            key(
                ORG_B,
                2,
                CbomPurpose::Encryption,
                &["AES-256-CTR"],
                "active",
            ),
            key(
                ORG_A,
                2,
                CbomPurpose::Authentication,
                &["MLDSA65-Ed25519-SHA512"],
                "active",
            ),
            key(
                ORG_A,
                1,
                CbomPurpose::Authentication,
                &["Ed25519"],
                "verify_decrypt_only",
            ),
            key(
                ORG_A,
                2,
                CbomPurpose::BlindIndex,
                &["HMAC-SHA512"],
                "active",
            ),
            key(
                ORG_A,
                2,
                CbomPurpose::SubjectKeyWrap,
                &["AES-256-KW"],
                "compromised_revoked",
            ),
            partner,
        ],
        providers: vec![ProviderUse {
            service_name: "crm".into(),
            node_id: "node-secret-name".into(),
            observation: ProviderObservation {
                provider_name: "aws-lc-rs".into(),
                provider_version: "1.15".into(),
                backend: Backend::Core,
                validated_module: false,
                cmvp_certificate: None,
                algorithms: ["AES-256-CTR", "ML-DSA-87"]
                    .map(|a| ServedAlgorithm {
                        algorithm: a.into(),
                        role: ServedRole::Direct,
                        validated: false,
                    })
                    .into(),
            },
            connections: vec![
                ConnectionTls {
                    connection: "database".into(),
                    env_prefix: "PQCA_DB".into(),
                    tls: vec![tls13()],
                },
                ConnectionTls {
                    connection: "secrets".into(),
                    env_prefix: "PQCA_VAULT".into(),
                    tls: vec![tls13(), tls12()],
                },
            ],
        }],
    }
}

fn prop<'a>(c: &'a Value, name: &str) -> Option<&'a str> {
    c["properties"]
        .as_array()?
        .iter()
        .find(|p| p["name"] == format!("pqc-agility:{name}"))?["value"]
        .as_str()
}

#[test]
fn renders_keys_algorithms_modules_and_services() {
    let json = to_cyclonedx(&input(), CbomOptions::default());
    if let Ok(path) = std::env::var("PQCA_CBOM_OUT") {
        std::fs::write(path, &json).unwrap();
    }
    let doc: Value = serde_json::from_str(&json).unwrap();
    let all = doc["components"].as_array().unwrap();
    let named = |n: &str| all.iter().find(|c| c["name"] == n).unwrap();

    // Two tenants with the same key set are one entry with a count.
    let enc = named("customer-pii v2 (encryption)");
    assert_eq!(prop(enc, "keys"), Some("2"));
    let material = &enc["cryptoProperties"]["relatedCryptoMaterialProperties"];
    assert_eq!(material["type"], "secret-key");
    assert_eq!(material["state"], "active");
    // An old classical signature key is visible, deactivated, and marked vulnerable.
    let old = &named("customer-pii v1 (authentication)")["cryptoProperties"]["relatedCryptoMaterialProperties"];
    assert_eq!(
        (&old["type"], &old["state"]),
        (&"private-key".into(), &"deactivated".into())
    );
    assert_eq!(prop(named("Ed25519"), "quantum-vulnerable"), Some("true"));
    assert_eq!(
        prop(named("MLDSA65-Ed25519-SHA512"), "quantum-vulnerable"),
        Some("false")
    );
    assert_eq!(
        named("ML-DSA-65")["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"],
        3
    );
    // A partner's key is public; an algorithm that is only available is not in use.
    let partner = &named("partner-wire v1 (encryption)")["cryptoProperties"]["relatedCryptoMaterialProperties"];
    assert_eq!(partner["type"], "public-key");
    assert_eq!(prop(named("ML-DSA-87"), "in-use"), Some("false"));
    assert_eq!(prop(named("crm"), "nodes"), Some("1"));

    // Every reference resolves, and no reference repeats.
    let mut refs: Vec<&str> = all.iter().map(|c| c["bom-ref"].as_str().unwrap()).collect();
    let count = refs.len();
    refs.sort_unstable();
    refs.dedup();
    assert_eq!(refs.len(), count);
    for d in doc["dependencies"].as_array().unwrap() {
        assert!(refs.contains(&d["ref"].as_str().unwrap()));
        for on in ["dependsOn", "provides"] {
            for r in d[on].as_array().into_iter().flatten() {
                assert!(refs.contains(&r.as_str().unwrap()), "{r}");
            }
        }
    }
}

#[test]
fn inventory_rows_left_out_are_counted_only_when_there_are_some() {
    let name = "\"pqc-agility:inventory_rows_skipped\"";
    assert!(!to_cyclonedx(&input(), CbomOptions::default()).contains(name));
    let mut skipped = input();
    skipped.inventory_rows_skipped = 3;
    let doc: Value = serde_json::from_str(&to_cyclonedx(&skipped, CbomOptions::default())).unwrap();
    let property = doc["metadata"]["properties"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "pqc-agility:inventory_rows_skipped")
        .unwrap();
    assert_eq!(property["value"], "3");
}

#[test]
fn tenants_and_nodes_only_on_request() {
    let quiet = to_cyclonedx(&input(), CbomOptions::default());
    for hidden in [ORG_A, ORG_B, "node-secret-name"] {
        assert!(!quiet.contains(hidden), "{hidden}");
    }
    let full = to_cyclonedx(
        &input(),
        CbomOptions {
            include_tenants: true,
            include_nodes: true,
        },
    );
    for shown in [ORG_A, ORG_B, "node-secret-name"] {
        assert!(full.contains(shown), "{shown}");
    }
}

#[test]
fn tls_of_the_nodes_connections_is_listed_as_protocols() {
    let doc: Value = serde_json::from_str(&to_cyclonedx(&input(), CbomOptions::default())).unwrap();
    let all = doc["components"].as_array().unwrap();
    let named = |n: &str| all.iter().find(|c| c["name"] == n).unwrap();
    let t13 = named("TLS 1.3");
    let p = &t13["cryptoProperties"];
    assert_eq!(p["assetType"], "protocol");
    assert_eq!(p["protocolProperties"]["type"], "tls");
    assert_eq!(p["protocolProperties"]["version"], "1.3");
    assert_eq!(
        p["protocolProperties"]["cipherSuites"][0]["name"],
        "TLS_AES_256_GCM_SHA384"
    );
    assert_eq!(prop(t13, "post-quantum-key-exchange"), Some("offered"));
    assert_eq!(prop(t13, "quantum-vulnerable"), Some("false"));
    assert_eq!(prop(t13, "connections"), Some("database, secrets"));
    // TLS 1.2 has no post-quantum key exchange: visible, marked, and not refused.
    let t12 = named("TLS 1.2");
    assert_eq!(prop(t12, "quantum-vulnerable"), Some("true"));
    assert_eq!(prop(t12, "connections"), Some("secrets"));
    // The service depends on both.
    let crm = doc["dependencies"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["ref"] == "service/crm")
        .unwrap();
    let on: Vec<&str> = crm["dependsOn"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(
        on.contains(&"crypto/protocol/tls@1.3") && on.contains(&"crypto/protocol/tls@1.2"),
        "{on:?}"
    );
    // Prefixes are configuration, not shown.
    assert!(!doc.to_string().contains("PQCA_VAULT"));
}

#[test]
fn cert_in_minimum_elements_for_algorithms_and_keys() {
    let doc: Value = serde_json::from_str(&to_cyclonedx(&input(), CbomOptions::default())).unwrap();
    let all = doc["components"].as_array().unwrap();
    let named = |n: &str| all.iter().find(|c| c["name"] == n).unwrap();
    // Algorithms: OID from the standard, classical security level in bits.
    let mldsa = &named("ML-DSA-65")["cryptoProperties"];
    assert_eq!(mldsa["oid"], "2.16.840.1.101.3.4.3.18");
    assert_eq!(mldsa["algorithmProperties"]["classicalSecurityLevel"], 192);
    let composite = &named("MLDSA65-Ed25519-SHA512")["cryptoProperties"];
    assert_eq!(composite["oid"], "1.3.6.1.5.5.7.6.48");
    assert!(
        composite["algorithmProperties"]
            .get("classicalSecurityLevel")
            .is_none()
    );
    let aes = &named("AES-256-CTR")["cryptoProperties"];
    assert!(aes.get("oid").is_none(), "no OID is assigned to AES-CTR");
    assert_eq!(aes["algorithmProperties"]["classicalSecurityLevel"], 256);
    let mldsa87 = &named("ML-DSA-87")["cryptoProperties"];
    assert_eq!(mldsa87["oid"], "2.16.840.1.101.3.4.3.19");
    assert_eq!(
        mldsa87["algorithmProperties"]["classicalSecurityLevel"],
        256
    );
    // Keys: id, size for symmetric keys only, activation date.
    let enc = &named("customer-pii v2 (encryption)")["cryptoProperties"]["relatedCryptoMaterialProperties"];
    assert_eq!(enc["id"], "customer-pii/v2/encryption");
    assert_eq!(enc["size"], 256);
    assert_eq!(enc["activationDate"], enc["creationDate"]);
    let mac = &named("customer-pii v2 (blind-index)")["cryptoProperties"]["relatedCryptoMaterialProperties"];
    assert_eq!(mac["size"], 512);
    let signing = &named("customer-pii v2 (authentication)")["cryptoProperties"]["relatedCryptoMaterialProperties"];
    assert!(
        signing.get("size").is_none(),
        "no size in bits for a post-quantum key"
    );
}
