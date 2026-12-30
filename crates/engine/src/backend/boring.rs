use blake2::Blake2bMac;
use blake2::digest::consts::U32;
use blake2::digest::{KeyInit, Mac};
use chacha20::XChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use zeroize::Zeroizing;

use super::{Backend, decode, encode, random, sodium, take};
use crate::{FieldKey, IndexError, IndexKey, OpenError, SealError, SlowCost};

const PREFIX: &str = "brng:";
const NONCE: usize = 24;
const TAG: usize = 32;

/// XChaCha20 with a keyed BLAKE2b tag. CipherSweet's `BoringCrypto`.
#[derive(Debug, Clone, Copy, Default)]
pub struct Boring;

/// Keyed BLAKE2b with 32 bytes of output.
fn keyed_hash(key: &[u8; 32], parts: &[&[u8]]) -> Blake2bMac<U32> {
    let mut mac = <Blake2bMac<U32> as KeyInit>::new_from_slice(key).expect("BLAKE2b takes keys of up to 64 bytes");
    for part in parts {
        mac.update(part);
    }

    mac
}

fn subkey(key: &FieldKey, purpose: &[u8]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(keyed_hash(key.expose(), &[purpose]).finalize().into_bytes().into())
}

/// Encrypts or decrypts in place.
fn apply_stream(key: &FieldKey, nonce: &[u8; NONCE], bytes: &mut [u8]) {
    XChaCha20::new((&*subkey(key, b"message-encryption")).into(), nonce.into()).apply_keystream(bytes);
}

fn tag(key: &FieldKey, nonce: &[u8; NONCE], aad: &[u8], sealed: &[u8]) -> Blake2bMac<U32> {
    // CipherSweet authenticates both lengths as decimal text.
    let (aad_length, sealed_length) = (aad.len().to_string(), sealed.len().to_string());

    keyed_hash(
        &subkey(key, b"message-integrity"),
        &[
            PREFIX.as_bytes(),
            nonce,
            aad_length.as_bytes(),
            aad,
            sealed_length.as_bytes(),
            sealed,
        ],
    )
}

pub(super) fn seal_with(key: &FieldKey, aad: &[u8], plaintext: &[u8], nonce: &[u8; NONCE]) -> String {
    let mut sealed = plaintext.to_vec();
    apply_stream(key, nonce, &mut sealed);
    let tag = tag(key, nonce, aad, &sealed).finalize().into_bytes();

    encode(&[nonce, &tag, &sealed])
}

impl Backend for Boring {
    fn prefix(&self) -> &'static str {
        PREFIX
    }

    fn seal(&self, key: &FieldKey, aad: &[u8], plaintext: &[u8]) -> Result<String, SealError> {
        Ok(seal_with(key, aad, plaintext, &random()?))
    }

    fn open(&self, key: &FieldKey, aad: &[u8], body: &str) -> Result<Zeroizing<Vec<u8>>, OpenError> {
        let bytes = decode(body)?;
        let (nonce, rest) = take::<NONCE>(&bytes)?;
        let (stored_tag, sealed) = take::<TAG>(rest)?;
        tag(key, nonce, aad, sealed)
            .verify_slice(stored_tag)
            .map_err(|_| OpenError::NotAuthentic)?;

        let mut plaintext = Zeroizing::new(sealed.to_vec());
        apply_stream(key, nonce, &mut plaintext);

        Ok(plaintext)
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

    fn commits_to_key(&self) -> bool {
        true
    }
}
