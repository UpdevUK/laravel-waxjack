use std::collections::HashSet;

use crate::ring::{MINIMUM_BODY, is_base64url, is_prefix_name};
use crate::{Backend, BackendFault, OpenError, Place, RootKey};

/// Tests whether a custom backend does what [`Backend`] requires. The backends of this crate pass.
///
/// This finds mistakes in how a backend is put together. It can't show that its cipher is secure.
///
/// # Errors
///
/// The first requirement that isn't met.
pub fn check_backend(backend: &dyn Backend) -> Result<(), BackendFault> {
    if !backend.prefix().strip_suffix(':').is_some_and(is_prefix_name) {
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
        backend
            .seal(&key, b"row", plaintext)
            .map_err(|_| BackendFault::RoundTrip)
    };

    // An empty value gives the shortest ciphertext.
    let mut starts = HashSet::new();
    for _ in 0..64 {
        let body = seal(b"")?;
        if body.len() < MINIMUM_BODY || !body.bytes().all(is_base64url) {
            return Err(BackendFault::Encoding);
        }
        // The first 40 characters of the stored text, which includes the prefix.
        if !starts.insert(body[..MINIMUM_BODY - backend.prefix().len()].to_owned()) {
            return Err(BackendFault::RepeatedRandomness);
        }
    }

    for plaintext in [&b""[..], b"a value"] {
        let body = seal(plaintext)?;
        if !backend
            .open(&key, b"row", &body)
            .is_ok_and(|opened| *opened == plaintext)
        {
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
        if (0..content.len()).any(|length| backend.open(&key, b"row", &content[..length]).is_ok()) {
            return Err(BackendFault::CutShort);
        }
        for position in 0..content.len() - 1 {
            let mut altered = body.clone();
            let replacement = if altered[position..].starts_with('A') { "B" } else { "A" };
            altered.replace_range(position..=position, replacement);
            if backend.open(&key, b"row", &altered).is_ok() {
                return Err(BackendFault::Altered);
            }
        }
    }

    Ok(())
}
