//! ML-KEM-768 (FIPS 203), the post-quantum half of every key nett agrees on (ADR 0039): whoever
//! uses it mixes its secret with an X25519 secret, so a recording stays closed unless both are
//! broken.

use ml_kem::{
    Ciphertext, Decapsulate as _, EncapsulationKey, FromSeed as _, Generate as _, KeyExport as _,
    MlKem768, Seed,
};
use zeroize::Zeroizing;

pub const ENCAPSULATION_KEY_LEN: usize = 1184;
pub const CIPHERTEXT_LEN: usize = 1088;
pub const SECRET_LEN: usize = 32;

/// The secret both ends hold after one encapsulated it and the other decapsulated it.
pub type Secret = Zeroizing<[u8; SECRET_LEN]>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum KemError {
    #[error("the system random number generator failed")]
    Random,
    #[error("the ML-KEM encapsulation key is not valid")]
    Key,
}

/// The private half of a key pair, kept as its 64-byte seed and wiped when dropped.
pub struct DecapsulationKey(Zeroizing<[u8; 64]>);

/// A fresh key pair: the private half, and the encapsulation key to send.
pub fn generate() -> Result<(DecapsulationKey, [u8; ENCAPSULATION_KEY_LEN]), KemError> {
    let seed = Zeroizing::new(Seed::try_generate().map_err(|_| KemError::Random)?);
    Ok(from_seed(Zeroizing::new((*seed).into())))
}

/// The key pair of a seed (FIPS 203 `d || z`), which has to be secret and random.
pub fn from_seed(seed: Zeroizing<[u8; 64]>) -> (DecapsulationKey, [u8; ENCAPSULATION_KEY_LEN]) {
    let (_, public) = MlKem768::from_seed(&Zeroizing::new(Seed::from(*seed)));
    (DecapsulationKey(seed), public.to_bytes().into())
}

/// Whether `key` is an encapsulation key (FIPS 203 section 7.2): one from outside is checked before
/// it is kept for later.
pub fn is_encapsulation_key(key: &[u8; ENCAPSULATION_KEY_LEN]) -> bool {
    EncapsulationKey::<MlKem768>::new(&(*key).into()).is_ok()
}

/// Draws a secret and encapsulates it for the holder of `key`'s private half.
pub fn encapsulate(
    key: &[u8; ENCAPSULATION_KEY_LEN],
) -> Result<([u8; CIPHERTEXT_LEN], Secret), KemError> {
    let key = EncapsulationKey::<MlKem768>::new(&(*key).into()).map_err(|_| KemError::Key)?;
    let drawn = Zeroizing::new(ml_kem::B32::try_generate().map_err(|_| KemError::Random)?);
    let (ciphertext, secret) = key.encapsulate_deterministic(&drawn);
    Ok((ciphertext.into(), Zeroizing::new(secret.into())))
}

impl DecapsulationKey {
    /// The secret in `ciphertext`. One made for another key, or changed on its way, gives a secret
    /// nobody else has instead of an error (FIPS 203 section 6.3), so what is encrypted with it does
    /// not open.
    pub fn decapsulate(&self, ciphertext: &[u8; CIPHERTEXT_LEN]) -> Secret {
        let seed = Zeroizing::new(Seed::from(*self.0));
        let (key, _) = MlKem768::from_seed(&seed);
        let ciphertext: Ciphertext<MlKem768> = (*ciphertext).into();
        Zeroizing::new(key.decapsulate(&ciphertext).into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_ends_hold_the_same_secret_and_each_exchange_another() {
        let (private, public) = generate().expect("key pair");
        let (first, secret) = encapsulate(&public).expect("encapsulated");
        assert_eq!(private.decapsulate(&first), secret);
        let (second, other) = encapsulate(&public).expect("encapsulated");
        assert_ne!(first, second);
        assert_ne!(secret, other);
    }

    #[test]
    fn a_changed_ciphertext_or_another_key_gives_another_secret() {
        let (private, public) = generate().expect("key pair");
        let (mut ciphertext, secret) = encapsulate(&public).expect("encapsulated");
        let (stranger, _) = generate().expect("key pair");
        assert_ne!(stranger.decapsulate(&ciphertext), secret);
        ciphertext[0] ^= 1;
        assert_ne!(private.decapsulate(&ciphertext), secret);
    }

    /// FIPS 203 section 7.2: a key whose coefficients are out of range is refused.
    #[test]
    fn an_encapsulation_key_out_of_range_is_refused() {
        assert_eq!(
            encapsulate(&[0xff; ENCAPSULATION_KEY_LEN]).err(),
            Some(KemError::Key)
        );
    }
}
