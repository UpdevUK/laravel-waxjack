//! Searchable encrypted columns for Laravel for Rust models, a Rust alternative to CipherSweet.

mod config;
mod keys;
#[cfg_attr(
    not(all(test, feature = "database-sqlite")),
    expect(dead_code, reason = "blind indexes will search with it")
)]
mod lookup;
mod provider;
mod schema;
mod source;

#[cfg(all(test, feature = "database-sqlite"))]
#[path = "../tests/support/mod.rs"]
mod support;

/// Keys, ciphers and blind index hashes, for key providers and backends of the application's own.
pub use laravel_waxjack_engine as engine;

pub use config::{BackendName, KeyFileFormat, ProviderName, UnknownName, WaxjackConfig};
pub use keys::{KeyProvider, key_ring};
pub use provider::WaxjackServiceProvider;
pub use schema::{KeyType, add_source, blind_indexes, is_ciphertext, is_ciphertext_of};
