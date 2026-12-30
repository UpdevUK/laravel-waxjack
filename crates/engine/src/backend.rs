use std::any::Any;

use base64::Engine;
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_PAD_INDIFFERENT};
use zeroize::Zeroizing;

use crate::{FieldKey, IndexError, IndexKey, OpenError, SealError, SlowCost};

mod boring;
mod fips;
mod nacl;
mod sodium;

pub use boring::Boring;
pub use fips::FipsAlgorithms;
pub use nacl::Nacl;

/// An authenticated cipher, the way it writes its ciphertext as text, and the hashes of blind indexes.
///
/// [`check_backend`](crate::check_backend) tests what is required here.
pub trait Backend: Any + Send + Sync {
    /// What marks a stored value as made by this backend: 2 to 16 lower-case letters or digits and a colon, but not the
    /// prefix of a backend in this crate.
    fn prefix(&self) -> &'static str;

    /// Encrypts a value and returns the text after the prefix, at least 40 base64url characters.
    ///
    /// Each call must draw new randomness and write it first. The first 40 characters of a stored value have to
    /// identify it, because an index row remembers them to notice that it is out of date.
    ///
    /// A cipher with a 12-byte nonce and a 16-byte tag reaches 40 characters for an empty value only if it writes the
    /// padding.
    ///
    /// # Errors
    ///
    /// If there is no randomness or the cipher refuses the value.
    fn seal(&self, key: &FieldKey, aad: &[u8], plaintext: &[u8]) -> Result<String, SealError>;

    /// Decrypts the text after the prefix.
    ///
    /// # Errors
    ///
    /// [`OpenError::Damaged`] if the text can't be a ciphertext of this backend, and [`OpenError::NotAuthentic`] if
    /// the key and `aad` aren't those it was made with.
    fn open(&self, key: &FieldKey, aad: &[u8], body: &str) -> Result<Zeroizing<Vec<u8>>, OpenError>;

    /// Hashes a value for a fast blind index.
    ///
    /// The caller keeps the first `bits` bits, from 1 to 512. The hash needs at least `bits / 8` bytes, and at least one.
    ///
    /// # Errors
    ///
    /// If the hash can't be computed.
    fn index_fast(&self, key: &IndexKey, input: &[u8], bits: u16) -> Result<Zeroizing<Vec<u8>>, IndexError>;

    /// Hashes a value for a slow blind index, in the same way as [`Self::index_fast`] but with another result. `cost` is
    /// never under the default.
    ///
    /// # Errors
    ///
    /// If the hash can't be computed at this cost.
    fn index_slow(
        &self,
        key: &IndexKey,
        input: &[u8],
        bits: u16,
        cost: SlowCost,
    ) -> Result<Zeroizing<Vec<u8>>, IndexError>;

    /// Whether a ciphertext can open under one key only.
    ///
    /// With a cipher that doesn't have this property, someone who chooses keys can make a ciphertext that opens under
    /// two of them. Keys per tenant need a backend that has it.
    fn commits_to_key(&self) -> bool {
        false
    }
}

/// The prefixes of the backends in this crate.
pub(crate) const BUILT_IN: [&str; 3] = ["nacl:", "brng:", "fips:"];

/// Whether the backend is one of this crate's.
pub(crate) fn is_built_in(backend: &dyn Backend) -> bool {
    let backend: &dyn Any = backend;

    backend.is::<Nacl>() || backend.is::<Boring>() || backend.is::<FipsAlgorithms>()
}

fn random<const N: usize>() -> Result<[u8; N], SealError> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|_| SealError::Entropy)?;

    Ok(bytes)
}

pub(crate) fn encode(parts: &[&[u8]]) -> String {
    URL_SAFE.encode(parts.concat())
}

pub(crate) fn decode(body: &str) -> Result<Vec<u8>, OpenError> {
    URL_SAFE_PAD_INDIFFERENT.decode(body).map_err(|_| OpenError::Damaged)
}

/// Splits a fixed-size part off the front of a decoded ciphertext.
fn take<const N: usize>(bytes: &[u8]) -> Result<(&[u8; N], &[u8]), OpenError> {
    bytes.split_first_chunk().ok_or(OpenError::Damaged)
}

/// Encrypts with chosen randomness, to compare with PHP. It exists in this crate's own tests only.
#[cfg(test)]
pub(crate) mod with_fixed_randomness {
    use super::{boring, fips, nacl, take};
    use crate::FieldKey;

    pub(crate) fn nacl(key: &FieldKey, aad: &[u8], plaintext: &[u8], random: &[u8]) -> String {
        nacl::seal_with(key, aad, plaintext, take(random).unwrap().0).unwrap()
    }

    pub(crate) fn boring(key: &FieldKey, aad: &[u8], plaintext: &[u8], random: &[u8]) -> String {
        boring::seal_with(key, aad, plaintext, take(random).unwrap().0)
    }

    pub(crate) fn fips(key: &FieldKey, aad: &[u8], plaintext: &[u8], random: &[u8]) -> String {
        let (salt, nonce) = take(random).unwrap();
        fips::seal_with(key, aad, plaintext, salt, take(nonce).unwrap().0)
    }
}
