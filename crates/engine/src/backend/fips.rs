use aes::Aes256;
use ctr::Ctr128BE;
use ctr::cipher::{KeyIvInit, StreamCipher};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha384;
use zeroize::Zeroizing;

use super::{Backend, decode, encode, random, take};
use crate::key::{derive, pack};
use crate::{FieldKey, OpenError, SealError};

const PREFIX: &str = "fips:";
const SALT: usize = 32;
const NONCE: usize = 16;
const TAG: usize = 48;

/// AES-256-CTR with an HMAC-SHA384 tag. CipherSweet's `FIPSCrypto`.
///
/// This reads and writes that format. It isn't a validated FIPS 140 module, and using it doesn't make an application
/// meet that standard.
#[derive(Debug, Clone, Copy, Default)]
pub struct FipsAlgorithms;

/// Encrypts or decrypts in place.
fn apply_stream(key: &FieldKey, salt: &[u8; SALT], nonce: &[u8; NONCE], bytes: &mut [u8]) {
    let key = derive(key.expose(), Some(salt), &[b"AES-256-CTR"]);
    Ctr128BE::<Aes256>::new((&*key).into(), nonce.into()).apply_keystream(bytes);
}

fn tag(key: &FieldKey, salt: &[u8; SALT], nonce: &[u8; NONCE], aad: &[u8], sealed: &[u8]) -> Hmac<Sha384> {
    let key = derive(key.expose(), Some(salt), &[b"HMAC-SHA-384"]);
    let mut mac = Hmac::new_from_slice(key.as_ref()).expect("HMAC takes a key of any length");
    mac.update(&pack(&[PREFIX.as_bytes(), salt, nonce, sealed]));
    mac.update(aad);

    mac
}

pub(super) fn seal_with(
    key: &FieldKey,
    aad: &[u8],
    plaintext: &[u8],
    salt: &[u8; SALT],
    nonce: &[u8; NONCE],
) -> String {
    let mut sealed = plaintext.to_vec();
    apply_stream(key, salt, nonce, &mut sealed);
    let tag = tag(key, salt, nonce, aad, &sealed).finalize().into_bytes();

    encode(&[salt, nonce, &tag, &sealed])
}

impl Backend for FipsAlgorithms {
    fn prefix(&self) -> &'static str {
        PREFIX
    }

    fn seal(&self, key: &FieldKey, aad: &[u8], plaintext: &[u8]) -> Result<String, SealError> {
        Ok(seal_with(key, aad, plaintext, &random()?, &random()?))
    }

    fn open(&self, key: &FieldKey, aad: &[u8], body: &str) -> Result<Zeroizing<Vec<u8>>, OpenError> {
        let bytes = decode(body)?;
        let (salt, rest) = take::<SALT>(&bytes)?;
        let (nonce, rest) = take::<NONCE>(rest)?;
        let (stored_tag, sealed) = take::<TAG>(rest)?;
        tag(key, salt, nonce, aad, sealed)
            .verify_slice(stored_tag)
            .map_err(|_| OpenError::NotAuthentic)?;

        let mut plaintext = Zeroizing::new(sealed.to_vec());
        apply_stream(key, salt, nonce, &mut plaintext);

        Ok(plaintext)
    }

    fn commits_to_key(&self) -> bool {
        true
    }
}
