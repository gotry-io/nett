//! Private keys for several algorithms from one secret (ADR 0040), so that a line or a token holds
//! 32 bytes whatever it stands for.

use ring::hkdf;

/// The length HKDF is to fill.
struct Length(usize);

impl hkdf::KeyType for Length {
    fn len(&self) -> usize {
        self.0
    }
}

/// Fills `out` with the private key for `algorithm` that `secret` stands for, with HKDF-SHA256;
/// `salt` names what the secret is.
pub(crate) fn derive(salt: &[u8], secret: &[u8], algorithm: &[u8], out: &mut [u8]) {
    hkdf::Salt::new(hkdf::HKDF_SHA256, salt)
        .extract(secret)
        .expand(&[algorithm], Length(out.len()))
        .and_then(|okm| okm.fill(out))
        .expect("HKDF output of at most 64 bytes");
}
