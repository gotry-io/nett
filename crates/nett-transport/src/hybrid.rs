//! The TLS 1.3 key exchange X25519MLKEM768 (ADR 0039): both ends of the signing tool's connection
//! to the Hub offer this group alone, so neither can be brought down to X25519 by itself.

use std::sync::Arc;

use nett_core::kem::{self, CIPHERTEXT_LEN, DecapsulationKey, ENCAPSULATION_KEY_LEN, KemError};
use ring::agreement::{EphemeralPrivateKey, UnparsedPublicKey, X25519, agree_ephemeral};
use ring::rand::SystemRandom;
use rustls::crypto::{
    ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, GetRandomFailed, SharedSecret,
    SupportedKxGroup,
};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};
use zeroize::Zeroizing;

const X25519_LEN: usize = 32;

/// What both ends use: ring's cipher suites and signatures, and X25519MLKEM768 as the only group.
pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        kx_groups: vec![&X25519MlKem768],
        ..rustls::crypto::ring::default_provider()
    })
}

#[derive(Debug)]
struct X25519MlKem768;

const INVALID: Error = Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);

fn kem_error(e: KemError) -> Error {
    match e {
        KemError::Random => GetRandomFailed.into(),
        KemError::Key => INVALID,
    }
}

fn x25519() -> Result<(EphemeralPrivateKey, [u8; X25519_LEN]), Error> {
    let private = EphemeralPrivateKey::generate(&X25519, &SystemRandom::new())
        .map_err(|_| GetRandomFailed)?;
    let public = private.compute_public_key().map_err(|_| GetRandomFailed)?;
    let public = public.as_ref().try_into().map_err(|_| GetRandomFailed)?;
    Ok((private, public))
}

/// Both secrets, ML-KEM's first (draft-ietf-tls-ecdhe-mlkem section 4.3). ring refuses a public key
/// that gives an all-zero X25519 secret.
fn combine(
    kem: &[u8],
    private: EphemeralPrivateKey,
    public: &[u8; X25519_LEN],
) -> Result<SharedSecret, Error> {
    agree_ephemeral(
        private,
        &UnparsedPublicKey::new(&X25519, public),
        |secret| {
            let both = Zeroizing::new([kem, secret].concat());
            SharedSecret::from(both.as_slice())
        },
    )
    .map_err(|_| INVALID)
}

impl SupportedKxGroup for X25519MlKem768 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let (kem, encapsulation) = kem::generate().map_err(kem_error)?;
        let (private, public) = x25519()?;
        Ok(Box::new(Started {
            kem,
            private,
            share: [encapsulation.as_slice(), &public].concat(),
        }))
    }

    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let (encapsulation, theirs) =
            split::<ENCAPSULATION_KEY_LEN>(client_share).ok_or(INVALID)?;
        let (ciphertext, secret) = kem::encapsulate(encapsulation).map_err(kem_error)?;
        let (private, public) = x25519()?;
        Ok(CompletedKeyExchange {
            group: self.name(),
            pub_key: [ciphertext.as_slice(), &public].concat(),
            secret: combine(secret.as_slice(), private, theirs)?,
        })
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

/// A share of `N` bytes of ML-KEM followed by an X25519 public key.
fn split<const N: usize>(share: &[u8]) -> Option<(&[u8; N], &[u8; X25519_LEN])> {
    let (kem, x25519) = share.split_first_chunk::<N>()?;
    Some((kem, x25519.try_into().ok()?))
}

struct Started {
    kem: DecapsulationKey,
    private: EphemeralPrivateKey,
    share: Vec<u8>,
}

impl ActiveKeyExchange for Started {
    fn complete(self: Box<Self>, server_share: &[u8]) -> Result<SharedSecret, Error> {
        let (ciphertext, theirs) = split::<CIPHERTEXT_LEN>(server_share).ok_or(INVALID)?;
        let secret = self.kem.decapsulate(ciphertext);
        combine(secret.as_slice(), self.private, theirs)
    }

    fn pub_key(&self) -> &[u8] {
        &self.share
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_and_server_agree_and_a_share_of_another_length_is_refused() {
        let client = X25519MlKem768.start().expect("client share");
        assert_eq!(client.pub_key().len(), 1216);
        let server = X25519MlKem768
            .start_and_complete(client.pub_key())
            .expect("server share");
        assert_eq!(server.pub_key.len(), 1120);
        let secret = client.complete(&server.pub_key).expect("client secret");
        assert_eq!(secret.secret_bytes().len(), 64);
        assert_eq!(secret.secret_bytes(), server.secret.secret_bytes());

        let client = X25519MlKem768.start().expect("client share");
        let short = &client.pub_key()[1..];
        assert!(X25519MlKem768.start_and_complete(short).is_err());
        assert!(client.complete(&server.pub_key[1..]).is_err());
    }

    #[test]
    fn an_all_zero_x25519_share_is_refused() {
        let client = X25519MlKem768.start().expect("client share");
        let mut share = client.pub_key().to_vec();
        share[ENCAPSULATION_KEY_LEN..].fill(0);
        assert!(X25519MlKem768.start_and_complete(&share).is_err());
    }
}
