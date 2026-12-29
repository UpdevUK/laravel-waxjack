//! Searchable encrypted columns for Laravel for Rust models, a Rust alternative to CipherSweet.

#[cfg_attr(
    not(all(test, feature = "database-sqlite")),
    expect(dead_code, reason = "blind indexes will search with it")
)]
mod lookup;
mod schema;
mod source;

#[cfg(all(test, feature = "database-sqlite"))]
#[path = "../tests/support/mod.rs"]
mod support;

pub use schema::{KeyType, add_source, blind_indexes, only_ciphertext, only_ciphertext_with};
