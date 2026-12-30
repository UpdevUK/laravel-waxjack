//! The encryption and blind indexes of [Waxjack](https://github.com/UpdevUK/laravel-waxjack), without the framework, in
//! the formats of [CipherSweet](https://github.com/paragonie/ciphersweet).
//!
//! Applications use the `laravel-waxjack` crate, which builds on this one.
//!
//! Every construction here is CipherSweet's own, built from the RustCrypto crates. The unit tests compare the output
//! with what `paragonie/ciphersweet` 4.12.0 writes.
//!
//! ```
//! use std::sync::Arc;
//!
//! use laravel_waxjack_engine::{KeyRing, Nacl, Place, RootKey, Suite};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let ring = KeyRing::new(Suite::new(Arc::new(Nacl), RootKey::generate()?), []);
//! let email = Place { table: "users", column: "email" };
//!
//! let stored = ring.seal(email, b"", b"rob@example.com")?;
//! assert!(stored.starts_with("nacl:"));
//! assert_eq!(*ring.open(email, b"", &stored)?.bytes, b"rob@example.com");
//! # Ok(())
//! # }
//! ```

mod backend;
mod binding;
mod compound;
mod conformance;
mod error;
mod index;
mod json;
mod key;
mod place;
mod ring;
#[cfg(test)]
mod tests;
mod transform;
mod value;

pub use backend::{Backend, Boring, FipsAlgorithms, Nacl};
pub use binding::Binding;
pub use compound::{Pack, Piece, compound_input};
pub use conformance::check_backend;
pub use error::{BackendFault, IndexError, KeyError, OpenError, SealError};
pub use index::{IndexHash, IndexSpec, SlowCost};
pub use json::{JsonKey, JsonPath};
pub use key::{COMPOUND_INDEXES, FieldKey, IndexKey, RootKey};
pub use place::Place;
pub use ring::{KeyRing, Opened, Suite, is_prefix};
pub use transform::Transform;
pub use value::Plaintext;
