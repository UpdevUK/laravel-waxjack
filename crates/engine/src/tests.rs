//! Unit tests and not integration tests, because the comparison with PHP needs `with_fixed_randomness`.

mod backends;
mod indexes;
mod keys;
mod php;
mod ring;
mod values;

use std::sync::Arc;

use crate::{Backend, Boring, FipsAlgorithms, KeyRing, Nacl, Place, RootKey, Suite};

const EMAIL: Place<'static> = Place {
    table: "users",
    column: "email",
};

fn backends() -> [Arc<dyn Backend>; 3] {
    [Arc::new(Nacl), Arc::new(Boring), Arc::new(FipsAlgorithms)]
}

fn from_hex(hex: &str) -> Vec<u8> {
    base16ct::mixed::decode_vec(hex).unwrap()
}

/// With 64 samples, a random byte is the same in all of them once in 2^504 runs.
fn assert_every_byte_varies(samples: &[Vec<u8>], length: usize) {
    assert_eq!(samples.len(), 64);
    for position in 0..length {
        assert!(
            samples.iter().any(|sample| sample[position] != samples[0][position]),
            "byte {position} is always the same"
        );
    }
}

/// A ring with a new random key.
fn ring(backend: Arc<dyn Backend>) -> KeyRing {
    KeyRing::new(Suite::new(backend, RootKey::generate().unwrap()), [])
}
