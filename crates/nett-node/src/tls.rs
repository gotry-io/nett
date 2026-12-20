//! TLS for connecting to the Hub and the website (hard rule 11): a public certificate is verified
//! by the operating system, as for any website (design/hub.md section 4); a self-signed Hub is
//! verified against the certificate fingerprint in the Hub configuration (reusing the TLS
//! transport's implementation). The Hub is reached with X25519MLKEM768 alone (ADR 0039).

use std::sync::Arc;

use nett_core::transport::CertFingerprint;
/// What the Hub's own TLS accepts: the one key exchange [`hub_connector`] offers.
pub use nett_transport::hybrid::provider as hub_provider;
use rustls::crypto::CryptoProvider;
use rustls_platform_verifier::BuilderVerifierExt as _;
use tokio_rustls::TlsConnector;

#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    #[error("building the TLS client configuration: {0}")]
    Config(String),
}

/// To the Hub: the certificate with this fingerprint, or any the system trusts for its name.
pub fn hub_connector(fingerprint: Option<[u8; 32]>) -> Result<TlsConnector, TlsError> {
    match fingerprint {
        Some(f) => nett_transport::pin::connector(hub_provider(), CertFingerprint(f))
            .map_err(|e| TlsError::Config(e.to_string())),
        None => system_verified(hub_provider()),
    }
}

/// To a website, which serves public files: releases and the install script.
pub fn web_connector() -> Result<TlsConnector, TlsError> {
    system_verified(Arc::new(rustls::crypto::ring::default_provider()))
}

fn system_verified(provider: Arc<CryptoProvider>) -> Result<TlsConnector, TlsError> {
    // The system checks the chain the server presents; loading every root certificate into this
    // process instead leaves several megabytes behind on macOS at each connection
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| TlsError::Config(e.to_string()))?
        .with_platform_verifier()
        .map_err(|e| TlsError::Config(e.to_string()))?
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(config)))
}
