//! The encryption and blind index formats of [CipherSweet](https://github.com/paragonie/ciphersweet), without a
//! framework.
//!
//! Applications use the `laravel-waxjack` crate, which builds on this one.
//!
//! Every construction here is CipherSweet's own, built from the RustCrypto crates. The unit tests compare the output
//! with what `paragonie/ciphersweet` 4.12.0 writes.

mod backend;
mod binding;
mod error;
mod json;
mod key;
mod place;

pub use backend::{Backend, Boring, FipsAlgorithms, Nacl};
pub use binding::Binding;
pub use error::{BackendFault, KeyError, OpenError, SealError};
pub use json::{JsonKey, JsonPath};
pub use key::{COMPOUND_INDEXES, FieldKey, IndexKey, RootKey};
pub use place::Place;
