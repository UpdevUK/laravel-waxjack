use std::collections::HashSet;

use crate::ring::{MINIMUM_BODY, is_base64url, is_prefix};
use crate::{Backend, BackendFault, IndexError, IndexKey, OpenError, Place, RootKey, SlowCost};

/// Tests whether a custom backend does what [`Backend`] requires. The backends of this crate pass.
///
/// This finds mistakes in how a backend is put together. It can't show that its cipher is secure.
///
/// # Errors
///
/// The first requirement that isn't met.
pub fn check_backend(backend: &dyn Backend) -> Result<(), BackendFault> {
    if !is_prefix(backend.prefix()) {
        return Err(BackendFault::Prefix);
    }

    let place = Place {
        table: "table",
        column: "column",
    };
    let key = RootKey::from_file(vec![1; 32])
        .expect("32 bytes are enough")
        .field(place);
    let other_key = RootKey::from_file(vec![2; 32])
        .expect("32 bytes are enough")
        .field(place);
    let seal = |plaintext: &[u8]| {
        let body = backend.seal(&key, b"row", plaintext).map_err(BackendFault::Seal)?;
        if body.len() < MINIMUM_BODY || !body.bytes().all(is_base64url) {
            return Err(BackendFault::Encoding);
        }

        Ok(body)
    };
    let opens_to = |body: &str, plaintext: &[u8]| {
        backend
            .open(&key, b"row", body)
            .is_ok_and(|opened| *opened == plaintext)
    };
    let is_refused = |body: &str| {
        matches!(
            backend.open(&key, b"row", body),
            Err(OpenError::Damaged | OpenError::NotAuthentic)
        )
    };

    // An empty value gives the shortest ciphertext.
    let mut starts = HashSet::new();
    for _ in 0..64 {
        let body = seal(b"")?;
        // The first 40 characters of the stored text, which includes the prefix.
        if !starts.insert(body[..MINIMUM_BODY - backend.prefix().len()].to_owned()) {
            return Err(BackendFault::RepeatedRandomness);
        }
    }

    let every_byte: Vec<u8> = (0..=u8::MAX).cycle().take(2000).collect();
    if !opens_to(&seal(&every_byte)?, &every_byte) {
        return Err(BackendFault::RoundTrip);
    }

    for plaintext in [&b""[..], b"a value"] {
        let body = seal(plaintext)?;
        if !opens_to(&body, plaintext) {
            return Err(BackendFault::RoundTrip);
        }
        if backend.open(&other_key, b"row", &body) != Err(OpenError::NotAuthentic) {
            return Err(BackendFault::OtherKey);
        }
        if backend.open(&key, b"other row", &body) != Err(OpenError::NotAuthentic) {
            return Err(BackendFault::OtherBinding);
        }

        // Padding carries no information, and neither do some bits of the last character.
        let content = body.trim_end_matches('=');
        if !(0..content.len()).all(|length| is_refused(&content[..length])) {
            return Err(BackendFault::CutShort);
        }
        for position in 0..content.len() - 1 {
            let mut altered = body.clone();
            let replacement = if altered[position..].starts_with('A') { "B" } else { "A" };
            altered.replace_range(position..=position, replacement);
            if !is_refused(&altered) {
                return Err(BackendFault::Altered);
            }
        }
    }

    check_blind_index(backend)
}

fn check_blind_index(backend: &dyn Backend) -> Result<(), BackendFault> {
    let place = Place {
        table: "table",
        column: "column",
    };
    let root = RootKey::from_file(vec![1; 32]).expect("32 bytes are enough");
    let (key, other_key) = (root.index(place, "index"), root.index(place, "other index"));

    let fast = |key: &IndexKey, input: &[u8]| backend.index_fast(key, input, 256);
    let slow = |key: &IndexKey, input: &[u8]| backend.index_slow(key, input, 256, SlowCost::default());
    for hash in [&fast as &dyn Fn(&IndexKey, &[u8]) -> Result<Vec<u8>, IndexError>, &slow] {
        let hash = |key, input| hash(key, input).map_err(|_| BackendFault::BlindIndex);
        let value = hash(&key, b"a value")?;
        if value.len() < 32
            || value != hash(&key, b"a value")?
            || value == hash(&key, b"another value")?
            || value == hash(&other_key, b"a value")?
        {
            return Err(BackendFault::BlindIndex);
        }
    }

    Ok(())
}
