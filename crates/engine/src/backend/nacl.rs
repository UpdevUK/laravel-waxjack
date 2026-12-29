use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use zeroize::Zeroizing;

use super::{Backend, decode, encode, random, sodium, take};
use crate::{FieldKey, IndexError, IndexKey, OpenError, SealError, SlowCost};

const NONCE: usize = 24;
const TAG: usize = 16;

/// XChaCha20-Poly1305. CipherSweet's `ModernCrypto` and the default.
#[derive(Debug, Clone, Copy, Default)]
pub struct Nacl;

pub(super) fn seal_with(
    key: &FieldKey,
    aad: &[u8],
    plaintext: &[u8],
    nonce: &[u8; NONCE],
) -> Result<String, SealError> {
    let sealed = XChaCha20Poly1305::new(key.expose().into())
        .encrypt(
            nonce.into(),
            Payload {
                msg: plaintext,
                aad: &[nonce, aad].concat(),
            },
        )
        .map_err(|_| SealError::Failed)?;

    Ok(encode(&[nonce, &sealed]))
}

impl Backend for Nacl {
    fn prefix(&self) -> &'static str {
        "nacl:"
    }

    fn seal(&self, key: &FieldKey, aad: &[u8], plaintext: &[u8]) -> Result<String, SealError> {
        seal_with(key, aad, plaintext, &random()?)
    }

    fn open(&self, key: &FieldKey, aad: &[u8], body: &str) -> Result<Zeroizing<Vec<u8>>, OpenError> {
        let bytes = decode(body)?;
        let (nonce, sealed) = take::<NONCE>(&bytes)?;
        if sealed.len() < TAG {
            return Err(OpenError::Damaged);
        }

        XChaCha20Poly1305::new(key.expose().into())
            .decrypt(
                nonce.into(),
                Payload {
                    msg: sealed,
                    aad: &[nonce, aad].concat(),
                },
            )
            .map(Zeroizing::new)
            .map_err(|_| OpenError::NotAuthentic)
    }

    fn index_fast(&self, key: &IndexKey, input: &[u8], bits: u16) -> Result<Zeroizing<Vec<u8>>, IndexError> {
        Ok(sodium::fast_hash(key, input, bits))
    }

    fn index_slow(
        &self,
        key: &IndexKey,
        input: &[u8],
        bits: u16,
        cost: SlowCost,
    ) -> Result<Zeroizing<Vec<u8>>, IndexError> {
        sodium::slow_hash(key, input, bits, cost)
    }
}
