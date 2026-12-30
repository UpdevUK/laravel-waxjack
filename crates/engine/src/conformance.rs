use std::collections::HashSet;

use zeroize::Zeroizing;

use crate::backend::{BUILT_IN, is_built_in};
use crate::index::first_bits;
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
    if BUILT_IN.contains(&backend.prefix()) && !is_built_in(backend) {
        return Err(BackendFault::TakenPrefix);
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

    // Only the first bits count, so those have to differ.
    let cut = |hash: Result<Zeroizing<Vec<u8>>, IndexError>, bits: u16| {
        let hash = hash.map_err(BackendFault::Index)?;
        if hash.len() < usize::from(bits / 8).max(1) {
            return Err(BackendFault::IndexTooShort { bits });
        }

        Ok(first_bits(hash, bits))
    };
    let fast = |key: &IndexKey, input: &[u8], bits| cut(backend.index_fast(key, input, bits), bits);
    let slow = |key: &IndexKey, input: &[u8], bits| cut(backend.index_slow(key, input, bits, SlowCost::DEFAULT), bits);

    // These differ at the very end only, after 2,000 bytes that include zeros and aren't text.
    let mut value: Vec<u8> = (0..=u8::MAX).cycle().take(2000).collect();
    value.push(0xfe);
    let mut other_value = value.clone();
    other_value[2000] = 0xff;
    for hash in [&fast as &dyn Fn(&IndexKey, &[u8], u16) -> _, &slow] {
        let index = hash(&key, &value, 256)?;
        if index != hash(&key, &value, 256)? {
            return Err(BackendFault::IndexChanges);
        }
        if index == hash(&key, &other_value, 256)? || index == hash(&other_key, &value, 256)? {
            return Err(BackendFault::IndexRepeats);
        }
        // An empty value has an index too.
        hash(&key, b"", 1)?;
    }
    if fast(&key, &value, 256)? == slow(&key, &value, 256)? {
        return Err(BackendFault::SameHashes);
    }

    // 64 hashes agree in one bit once in 2^63 runs.
    for bits in [1, 4, 8, 12, 512] {
        let mut indexes = (0..64_u8).map(|number| fast(&key, &[number], bits));
        let first = indexes.next().expect("there are 64")?;
        let mut is_always_first = true;
        for index in indexes {
            is_always_first &= index? == first;
        }
        if is_always_first {
            return Err(BackendFault::IndexRepeats);
        }
    }

    Ok(())
}
