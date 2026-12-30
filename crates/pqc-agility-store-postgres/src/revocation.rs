//! The server certificate checked against certificate revocation lists (`{prefix}_CRL_FILE`).
//!
//! The check is the standard one (chain to a trusted authority, host name, validity) plus the
//! lists: a certificate on a list is refused, a list past its next update time is refused, and a
//! certificate whose issuing authority has no list in the file is refused, so a missing list is
//! never read as "not revoked". The file is read again when its modification time or size
//! changes; until a changed file reads correctly, new connections are refused (existing ones are
//! kept). Replace the file in one step (write a new file, then rename it over the old one).

use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::SystemTime;

use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, RootCertStore, SignatureScheme};

/// Verifies server certificates against the trusted authorities and the lists in one file.
#[derive(Debug)]
pub(crate) struct RevocationChecked {
    roots: Arc<RootCertStore>,
    provider: Arc<CryptoProvider>,
    path: PathBuf,
    loaded: Mutex<Loaded>,
}

#[derive(Debug)]
struct Loaded {
    /// Modification time and size of the file when it was read.
    stamp: Option<(SystemTime, u64)>,
    /// The verifier with the lists, or why the file could not be used (fixed text).
    verifier: Result<Arc<WebPkiServerVerifier>, &'static str>,
}

impl RevocationChecked {
    /// Reads the file now, so that a missing or malformed file stops the service at start.
    pub(crate) fn open(
        roots: Arc<RootCertStore>,
        provider: Arc<CryptoProvider>,
        path: PathBuf,
    ) -> Result<Self, &'static str> {
        let stamp = stamp(&path);
        let verifier = Ok(build(&roots, &provider, &path)?);
        Ok(Self {
            roots,
            provider,
            path,
            loaded: Mutex::new(Loaded { stamp, verifier }),
        })
    }

    /// The verifier for the file as it is now, read again if the file changed.
    fn current(&self) -> Result<Arc<WebPkiServerVerifier>, rustls::Error> {
        let now = stamp(&self.path);
        let mut loaded = self.loaded.lock().unwrap_or_else(PoisonError::into_inner);
        if now.is_none() {
            // Gone or unreadable: no revocation information, so no connection.
            return Err(rustls::Error::General("CRL_FILE unreadable".into()));
        }
        if now != loaded.stamp {
            loaded.verifier = build(&self.roots, &self.provider, &self.path);
            loaded.stamp = now;
        }
        loaded
            .verifier
            .clone()
            .map_err(|reason| rustls::Error::General(reason.into()))
    }
}

fn stamp(path: &std::path::Path) -> Option<(SystemTime, u64)> {
    let m = std::fs::metadata(path).ok()?;
    Some((m.modified().ok()?, m.len()))
}

fn build(
    roots: &Arc<RootCertStore>,
    provider: &Arc<CryptoProvider>,
    path: &std::path::Path,
) -> Result<Arc<WebPkiServerVerifier>, &'static str> {
    let crls = CertificateRevocationListDer::pem_file_iter(path)
        .map_err(|_| "CRL_FILE unreadable")?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| "CRL_FILE is not PEM")?;
    if crls.is_empty() {
        return Err("CRL_FILE holds no revocation list (PEM \"X509 CRL\")");
    }
    WebPkiServerVerifier::builder_with_provider(roots.clone(), provider.clone())
        .with_crls(crls)
        .enforce_revocation_expiration()
        .build()
        .map_err(|_| "CRL_FILE holds a list that cannot be parsed")
}

impl ServerCertVerifier for RevocationChecked {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.current()?.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use rustls::CertificateError;

    const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/revocation/");

    fn checker(crl: &str) -> Result<RevocationChecked, &'static str> {
        checker_at(PathBuf::from(format!("{DIR}{crl}")))
    }

    fn checker_at(crl: PathBuf) -> Result<RevocationChecked, &'static str> {
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_file(format!("{DIR}ca.crt")).unwrap())
            .unwrap();
        RevocationChecked::open(
            Arc::new(roots),
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
            crl,
        )
    }

    /// 1 January 2030: the test certificates are valid; `expired.crl` is past its next update.
    fn at_2030() -> UnixTime {
        UnixTime::since_unix_epoch(std::time::Duration::from_secs(1_893_456_000))
    }

    fn verify(c: &RevocationChecked, cert: &str) -> Result<ServerCertVerified, rustls::Error> {
        let cert = CertificateDer::from_pem_file(format!("{DIR}{cert}")).unwrap();
        let name = ServerName::try_from("db.example.test").unwrap();
        c.verify_server_cert(&cert, &[], &name, &[], at_2030())
    }

    fn certificate_error(r: Result<ServerCertVerified, rustls::Error>) -> CertificateError {
        match r {
            Err(rustls::Error::InvalidCertificate(e)) => e,
            other => panic!("expected a certificate error, got {other:?}"),
        }
    }

    #[test]
    fn a_listed_certificate_is_refused_and_an_unlisted_one_accepted() {
        let c = checker("current.crl").unwrap();
        assert!(verify(&c, "good.crt").is_ok());
        assert_eq!(
            certificate_error(verify(&c, "revoked.crt")),
            CertificateError::Revoked
        );
    }

    #[test]
    fn a_list_past_its_next_update_is_refused() {
        let c = checker("expired.crl").unwrap();
        assert!(matches!(
            certificate_error(verify(&c, "good.crt")),
            CertificateError::ExpiredRevocationList
                | CertificateError::ExpiredRevocationListContext { .. }
        ));
    }

    #[test]
    fn no_list_from_the_issuing_authority_is_refused() {
        let c = checker("other-ca.crl").unwrap();
        assert_eq!(
            certificate_error(verify(&c, "good.crt")),
            CertificateError::UnknownRevocationStatus
        );
    }

    #[test]
    fn a_file_without_lists_stops_the_start() {
        assert_eq!(
            checker("good.crt").unwrap_err(),
            "CRL_FILE holds no revocation list (PEM \"X509 CRL\")"
        );
        assert_eq!(checker("missing.crl").unwrap_err(), "CRL_FILE unreadable");
    }

    #[test]
    fn a_changed_file_is_read_again() {
        let dir = std::env::temp_dir().join(format!("pqca-crl-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("list.crl");
        std::fs::copy(format!("{DIR}other-ca.crl"), &file).unwrap();
        let c = checker_at(file.clone()).unwrap();
        assert_eq!(
            certificate_error(verify(&c, "revoked.crt")),
            CertificateError::UnknownRevocationStatus
        );
        // The issuing authority's list arrives (a different size, so noticed at once).
        std::fs::copy(format!("{DIR}current.crl"), &file).unwrap();
        assert_eq!(
            certificate_error(verify(&c, "revoked.crt")),
            CertificateError::Revoked
        );
        // A broken file refuses new connections until it is fixed.
        let refused = |c: &RevocationChecked| match verify(c, "good.crt") {
            Err(rustls::Error::General(m)) => m,
            other => panic!("expected a refusal, got {other:?}"),
        };
        std::fs::write(&file, b"not a list").unwrap();
        assert_eq!(
            refused(&c),
            "CRL_FILE holds no revocation list (PEM \"X509 CRL\")"
        );
        std::fs::write(
            &file,
            b"-----BEGIN X509 CRL-----\nMAMCAQA=\n-----END X509 CRL-----\n",
        )
        .unwrap();
        assert_eq!(refused(&c), "CRL_FILE holds a list that cannot be parsed");
        // Fixed again: connections resume.
        std::fs::copy(format!("{DIR}current.crl"), &file).unwrap();
        assert!(verify(&c, "good.crt").is_ok());
        std::fs::remove_file(&file).unwrap();
        assert_eq!(refused(&c), "CRL_FILE unreadable");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
