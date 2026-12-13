//! The relay's own TLS certificate (design/mesh.md section 5.3): an Ed25519 key and a self-signed
//! certificate, created by nett-node in this machine's identity directory before it first enables the
//! relay, and handed to the relay by systemd. Clients check the
//! certificate by its SHA-256 fingerprint, so its names and validity carry no meaning; the certificate
//! is still well-formed X.509 so that TLS libraries accept it. Everything in it follows from the key,
//! so a key that survives gives back the same certificate and fingerprint.

use std::path::Path;

use nett_core::file::{WriteMode, write_atomic};
use nett_core::transport::CertFingerprint;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair as _};

/// File names in the certificate's directory.
pub const CERT_FILE: &str = "tls-cert.der";
pub const KEY_FILE: &str = "tls-key.pk8";

/// The certificate (DER) and its private key (PKCS#8 DER). `Debug` does not print the key (hard rule
/// 10).
pub struct RelayCert {
    pub cert: Vec<u8>,
    key: zeroize::Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for RelayCert {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayCert")
            .field("fingerprint", &self.fingerprint())
            .finish_non_exhaustive()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum CertError {
    #[error("{what} {path}: {source}")]
    Io {
        what: &'static str,
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error(
        "the TLS key in {0} is not a valid Ed25519 key; delete it and the certificate to create new ones"
    )]
    BadKey(String),
    #[error(
        "{0} has no TLS certificate and key; the nett service creates them before it starts the relay"
    )]
    Missing(String),
    #[error("the system random number generator failed")]
    Random,
}

impl RelayCert {
    pub fn fingerprint(&self) -> CertFingerprint {
        let digest = ring::digest::digest(&ring::digest::SHA256, &self.cert);
        let mut out = [0u8; 32];
        out.copy_from_slice(digest.as_ref());
        CertFingerprint(out)
    }

    pub fn key_der(&self) -> &[u8] {
        &self.key
    }

    /// Loads the certificate from `dir`, where it must exist.
    pub fn load(dir: &Path) -> Result<Self, CertError> {
        let (cert_path, key_path) = (dir.join(CERT_FILE), dir.join(KEY_FILE));
        if !(key_path.exists() && cert_path.exists()) {
            return Err(CertError::Missing(dir.display().to_string()));
        }
        Self::read(&key_path, &cert_path)
    }

    fn read(key_path: &Path, cert_path: &Path) -> Result<Self, CertError> {
        let (key, _) = read_key(key_path)?;
        let cert = std::fs::read(cert_path).map_err(io("reading", cert_path))?;
        Ok(Self { cert, key })
    }

    /// Loads the key and certificate from `dir`, creating what is missing. With the key alone, the
    /// certificate it gives is written again, with the same fingerprint. Without the key, a new key
    /// and certificate replace a certificate left behind: its fingerprint changes, and the Hub learns
    /// the new one from status. A key that does not parse stops here.
    pub fn load_or_create(dir: &Path) -> Result<Self, CertError> {
        let (cert_path, key_path) = (dir.join(CERT_FILE), dir.join(KEY_FILE));
        std::fs::create_dir_all(dir).map_err(io("creating", dir))?;
        let had_key = present(&key_path)?;
        // A certificate link that leads nowhere is missing: the certificate written below replaces
        // the link itself
        if had_key && cert_path.try_exists().map_err(io("checking", &cert_path))? {
            return Self::read(&key_path, &cert_path);
        }
        if !had_key {
            let key = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
                .map_err(|_| CertError::Random)?;
            // A concurrent creator may publish its key first: then everyone uses that one
            match write_atomic(&key_path, key.as_ref(), WriteMode::CreatePrivate) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && key_path.is_file() => {}
                Err(e) => return Err(io("writing", &key_path)(e)),
            }
        }
        let (key, pair) = read_key(&key_path)?;
        // Every creator derives these same bytes from the key that won
        let cert = self_signed(&pair);
        write_atomic(&cert_path, &cert, WriteMode::Replace(0o600))
            .map_err(io("writing", &cert_path))?;
        Ok(Self { cert, key })
    }
}

/// Whether a directory entry has this name, including a link that leads nowhere: a key that cannot
/// be read is reported, never replaced.
fn present(path: &Path) -> Result<bool, CertError> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(io("checking", path)(e)),
    }
}

fn read_key(path: &Path) -> Result<(zeroize::Zeroizing<Vec<u8>>, Ed25519KeyPair), CertError> {
    let key = zeroize::Zeroizing::new(std::fs::read(path).map_err(io("reading", path))?);
    let pair = Ed25519KeyPair::from_pkcs8(&key)
        .map_err(|_| CertError::BadKey(path.display().to_string()))?;
    Ok((key, pair))
}

fn io(what: &'static str, path: &Path) -> impl FnOnce(std::io::Error) -> CertError {
    let path = path.display().to_string();
    move |source| CertError::Io { what, path, source }
}

/// DER: a tag, its length and the content.
fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes: Vec<u8> = len
            .to_be_bytes()
            .into_iter()
            .skip_while(|b| *b == 0)
            .collect();
        out.push(0x80 | bytes.len() as u8);
        out.extend(bytes);
    }
    out.extend_from_slice(content);
    out
}

fn sequence(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

/// A self-signed X.509 v3 certificate for the Ed25519 key, named `nett-relay`, valid from 2020 to the
/// end of 9999 (RFC 5280 section 4.1.2.5: no well-defined expiry). The serial number comes from the
/// public key and Ed25519 signatures are deterministic, so the same key always gives the same bytes;
/// distinct keys still get distinct serial numbers under the one issuer name.
fn self_signed(pair: &Ed25519KeyPair) -> Vec<u8> {
    let mut serial = [0u8; 16];
    serial.copy_from_slice(
        &ring::digest::digest(&ring::digest::SHA256, pair.public_key().as_ref()).as_ref()[..16],
    );
    // A positive serial number in its shortest form: the first byte is non-zero and below 0x80
    serial[0] = (serial[0] & 0x7f) | 0x01;
    let ed25519 = sequence(&[&tlv(0x06, &[0x2b, 0x65, 0x70])]);
    let name = sequence(&[&tlv(
        0x31,
        &sequence(&[&tlv(0x06, &[0x55, 0x04, 0x03]), &tlv(0x0c, b"nett-relay")]),
    )]);
    let validity = sequence(&[&tlv(0x17, b"200101000000Z"), &tlv(0x18, b"99991231235959Z")]);
    let mut key_bits = vec![0u8];
    key_bits.extend_from_slice(pair.public_key().as_ref());
    let spki = sequence(&[&ed25519, &tlv(0x03, &key_bits)]);
    let version = tlv(0xa0, &tlv(0x02, &[0x02]));
    let tbs = sequence(&[
        &version,
        &tlv(0x02, &serial),
        &ed25519,
        &name,
        &validity,
        &name,
        &spki,
    ]);
    let mut signature = vec![0u8];
    signature.extend_from_slice(pair.sign(&tbs).as_ref());
    sequence(&[&tbs, &ed25519, &tlv(0x03, &signature)])
}

#[cfg(test)]
mod tests {
    use super::*;
    use nett_core::transport::TlsCheck;
    use std::os::unix::fs::PermissionsExt as _;

    #[test]
    fn concurrent_creators_load_the_same_relay_identity() {
        let dir = tempfile::tempdir().expect("relay");
        let start = std::sync::Barrier::new(4);
        std::thread::scope(|scope| {
            let workers: Vec<_> = (0..4)
                .map(|_| {
                    scope.spawn(|| {
                        start.wait();
                        RelayCert::load_or_create(dir.path())
                    })
                })
                .collect();
            let pairs: Vec<_> = workers
                .into_iter()
                .map(|worker| worker.join().expect("creator").expect("pair"))
                .collect();
            let loaded = RelayCert::load(dir.path()).expect("identity");
            crate::entry::cert_acceptor(&loaded).expect("matching pair");
            for pair in pairs {
                assert!(pair.key_der() == loaded.key_der());
                assert_eq!(pair.fingerprint(), loaded.fingerprint());
            }
        });
    }

    #[test]
    fn a_surviving_key_gives_back_the_same_certificate() {
        let dir = tempfile::tempdir().expect("relay");
        let path = dir.path();
        let first = RelayCert::load_or_create(path).expect("pair");
        std::fs::remove_file(path.join(CERT_FILE)).expect("remove certificate");
        let restored = RelayCert::load_or_create(path).expect("reissue");
        assert!(restored.key_der() == first.key_der());
        assert_eq!(restored.cert, first.cert);
        assert_eq!(
            std::fs::read(path.join(CERT_FILE)).expect("written"),
            first.cert
        );
    }

    #[test]
    fn a_certificate_without_its_key_is_replaced_by_a_new_pair() {
        let dir = tempfile::tempdir().expect("relay");
        let path = dir.path();
        let first = RelayCert::load_or_create(path).expect("pair");
        std::fs::remove_file(path.join(KEY_FILE)).expect("remove key");
        let replaced = RelayCert::load_or_create(path).expect("new pair");
        assert!(replaced.key_der() != first.key_der());
        assert_ne!(replaced.fingerprint(), first.fingerprint());
        crate::entry::cert_acceptor(&replaced).expect("matching pair");
        let loaded = RelayCert::load(path).expect("persistent pair");
        assert_eq!(loaded.fingerprint(), replaced.fingerprint());
    }

    #[test]
    fn a_certificate_link_that_leads_nowhere_is_replaced_by_the_certificate() {
        let dir = tempfile::tempdir().expect("relay");
        let path = dir.path();
        let first = RelayCert::load_or_create(path).expect("pair");
        let cert = path.join(CERT_FILE);
        std::fs::remove_file(&cert).expect("remove certificate");
        std::os::unix::fs::symlink(path.join("elsewhere"), &cert).expect("link");
        let restored = RelayCert::load_or_create(path).expect("written again");
        assert_eq!(restored.fingerprint(), first.fingerprint());
        assert!(!cert.is_symlink() && !path.join("elsewhere").exists());
    }

    #[test]
    fn a_key_that_cannot_be_read_is_reported_and_kept() {
        let dir = tempfile::tempdir().expect("relay");
        let path = dir.path();
        let first = RelayCert::load_or_create(path).expect("pair");
        let key = path.join(KEY_FILE);
        std::fs::remove_file(&key).expect("remove key");
        std::os::unix::fs::symlink(path.join("elsewhere"), &key).expect("link");
        let err = RelayCert::load_or_create(path).expect_err("unreadable key");
        assert!(err.to_string().starts_with("reading "), "{err}");
        assert!(key.is_symlink());
        assert_eq!(
            std::fs::read(path.join(CERT_FILE)).expect("kept"),
            first.cert
        );
    }

    /// A relay keeps the certificate it has, also one that differs from what its key would give
    /// today, so an upgrade does not change its fingerprint.
    #[test]
    fn an_existing_certificate_is_kept_as_it_is() {
        let dir = tempfile::tempdir().expect("relay");
        let path = dir.path();
        RelayCert::load_or_create(path).expect("pair");
        std::fs::write(path.join(CERT_FILE), b"another certificate").expect("certificate");
        let kept = RelayCert::load_or_create(path).expect("loaded");
        assert_eq!(kept.cert, b"another certificate");
    }

    #[test]
    fn a_damaged_key_is_kept_when_the_certificate_is_missing() {
        let dir = tempfile::tempdir().expect("relay");
        let path = dir.path();
        std::fs::write(path.join(KEY_FILE), b"broken").expect("invalid key");
        assert!(matches!(
            RelayCert::load_or_create(path),
            Err(CertError::BadKey(_))
        ));
        assert!(!path.join(CERT_FILE).exists());
        assert!(std::fs::read(path.join(KEY_FILE)).expect("kept") == b"broken");
    }

    #[test]
    fn the_certificate_is_created_once_and_kept() {
        let dir_tmp = tempfile::Builder::new()
            .prefix("nett-relay-cert-")
            .tempdir()
            .expect("temp dir");
        let dir = dir_tmp.path().join("dir");
        let _ = std::fs::remove_dir_all(&dir);
        let first = RelayCert::load_or_create(&dir).expect("created");
        let mode = std::fs::metadata(dir.join(KEY_FILE))
            .expect("key")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        let again = RelayCert::load_or_create(&dir).expect("loaded");
        assert_eq!(first.fingerprint(), again.fingerprint());
        assert!(
            !format!("{first:?}").contains("key:"),
            "the key is not printed"
        );

        // rustls accepts the key and certificate for a TLS 1.3 server
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
        rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(again.cert.clone())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(again.key_der().to_vec())),
            )
            .expect("rustls accepts the certificate");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The TLS transport's client, which trusts only the fingerprint, completes a TLS handshake
    /// with the relay's own certificate.
    #[test]
    fn the_transport_adapter_accepts_the_certificate_by_fingerprint() {
        let dir_tmp = tempfile::Builder::new()
            .prefix("nett-relay-tls-")
            .tempdir()
            .expect("temp dir");
        let dir = dir_tmp.path().join("dir");
        let _ = std::fs::remove_dir_all(&dir);
        let cert = RelayCert::load_or_create(&dir).expect("created");
        let acceptor = crate::entry::cert_acceptor(&cert).expect("acceptor");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let addr = listener.local_addr().expect("addr");
            let server = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.expect("accept");
                acceptor.accept(stream).await.map(|_| ())
            });
            let connector =
                nett_transport::client::connector(&TlsCheck::Fingerprint(cert.fingerprint()))
                    .expect("connector");
            let stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
            let name = rustls::pki_types::ServerName::IpAddress(addr.ip().into());
            connector
                .connect(name, stream)
                .await
                .expect("handshake with the pinned certificate");
            server.await.expect("joined").expect("server side");

            let other = [9u8; 32];
            let wrong =
                nett_transport::client::connector(&TlsCheck::Fingerprint(CertFingerprint(other)))
                    .expect("connector");
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let addr = listener.local_addr().expect("addr");
            let acceptor = crate::entry::cert_acceptor(&cert).expect("acceptor");
            tokio::spawn(async move {
                if let Ok((stream, _)) = listener.accept().await {
                    let _ = acceptor.accept(stream).await;
                }
            });
            let stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
            let name = rustls::pki_types::ServerName::IpAddress(addr.ip().into());
            assert!(
                wrong.connect(name, stream).await.is_err(),
                "another fingerprint is refused"
            );
        });
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn der_lengths_use_the_long_form_from_128_bytes() {
        assert_eq!(tlv(0x04, &[0; 3])[..2], [0x04, 3]);
        assert_eq!(tlv(0x04, &[0; 200])[..3], [0x04, 0x81, 200]);
        assert_eq!(tlv(0x04, &[0; 300])[..4], [0x04, 0x82, 0x01, 0x2c]);
    }
}
