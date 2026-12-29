//! Searchable encrypted columns for Laravel for Rust models, a Rust alternative to CipherSweet.

mod column;
mod config;
mod fill;
mod keys;
#[cfg_attr(
    not(all(test, feature = "database-sqlite")),
    expect(dead_code, reason = "blind indexes will search with it")
)]
mod lookup;
mod model;
mod plaintext;
mod provider;
mod schema;
mod source;
mod value;

// The test helpers are shared with the integration tests, which know this crate by its name.
#[cfg(all(test, feature = "database-sqlite"))]
extern crate self as laravel_waxjack;

#[cfg(all(test, feature = "database-sqlite"))]
#[path = "../tests/support/mod.rs"]
mod support;

/// Keys, ciphers and blind index hashes, for key providers and backends of the application's own.
pub use laravel_waxjack_engine as engine;

/// Makes the encrypted columns of a model work. Put it under `#[model]`.
///
/// ```
/// use laravel::model::model;
/// use laravel_waxjack::{Ciphered, Waxjack};
///
/// #[model]
/// #[derive(Waxjack)]
/// pub struct User {
///     pub id: i64,
///     pub name: String,
///     #[serde(skip)]
///     pub email: Ciphered<String, UserEmail>,
///     #[serde(skip)]
///     pub phone: Option<Ciphered<String, UserPhone>>,
/// }
/// ```
///
/// It declares a type for each encrypted column, here `UserEmail` and `UserPhone`. You choose the names. Write
/// [`Ciphered`] or [`Sealed`] out in the model, not another name for them, so that the derive sees it.
///
/// Every encrypted column needs `#[serde(skip)]`, because its value must not get into a page by accident. In the
/// database it's a text column. A nullable one is set with [`secret`](secret()).
///
/// Whatever is written through the model is encrypted: `create!`, `update!`, `insert`, `upsert`, factories and fill
/// structs. The untyped query builder writes what it's given. [`is_ciphertext`] lets the database refuse plaintext.
///
/// # Options of the model
///
/// - `#[waxjack(table = "members")]`: the table's name when its values were encrypted. Keys depend on it, so set
///   this when you rename the table.
/// - `#[waxjack(blind_indexes = "patient_indexes")]`: the table with the blind indexes, if it isn't
///   `blind_indexes`. Models with another type of key need another table.
///
/// # Options of an encrypted column
///
/// - `#[encrypted(column = "mail")]`: the column's name when its values were encrypted. Set it when you rename the
///   column.
pub use laravel_waxjack_macros::Waxjack;

pub use column::ColumnSpec;
pub use config::{BackendName, KeyFileFormat, ProviderName, UnknownName, WaxjackConfig};
pub use fill::{IntoPlain, Secret, secret};
pub use keys::{KeyProvider, key_ring};
pub use model::Waxjack;
pub use plaintext::Plaintext;
pub use provider::WaxjackServiceProvider;
pub use schema::{KeyType, add_source, blind_indexes, is_ciphertext, is_ciphertext_of};
pub use value::{Ciphered, Sealed};

/// What the derive's code uses.
#[doc(hidden)]
pub mod __private {
    pub use inventory;

    pub use crate::column::Field;
    pub use crate::model::{NotEncrypted, Probe, Registration};
}
