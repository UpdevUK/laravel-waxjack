//! Unit tests and not integration tests, because the comparison with PHP needs `with_fixed_randomness`.

mod backends;
mod keys;
mod php;
mod ring;

use std::sync::Arc;

use crate::{Backend, Boring, FipsAlgorithms, KeyRing, Nacl, Place, RootKey, Suite};

const EMAIL: Place<'static> = Place {
    table: "users",
    column: "email",
};

fn backends() -> [Arc<dyn Backend>; 3] {
    [Arc::new(Nacl), Arc::new(Boring), Arc::new(FipsAlgorithms)]
}

/// A ring with a new random key.
fn ring(backend: Arc<dyn Backend>) -> KeyRing {
    KeyRing::new(Suite::new(backend, RootKey::generate().unwrap()), [])
}
