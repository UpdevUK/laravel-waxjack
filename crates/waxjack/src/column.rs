use laravel::db::{Decode, Row};
use thiserror::Error;

use crate::engine::{OpenError, Place};
use crate::{Plaintext, key_ring, plaintext};

/// One encrypted column of a model. `#[derive(Waxjack)]` declares a type for each, such as `UserEmail`.
pub trait ColumnSpec: Send + Sync + 'static {
    /// The type of the column's values.
    type Value: Plaintext;

    #[doc(hidden)]
    const FIELD: Field;
}

/// What the derive knows about an encrypted column.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Field {
    /// The model's name, for messages.
    pub model: &'static str,
    /// The table's name in the database.
    pub table: &'static str,
    /// The column's name in the database.
    pub column: &'static str,
    /// The names that the keys depend on. They stay the same when the table or column gets another name.
    pub place: Place<'static>,
}

/// A read error with the column's name.
///
/// It's private, because the framework's own error around it hides its type when a model is read. The [`OpenError`] can
/// be found in the error's chain either way.
#[derive(Debug, Error)]
#[error("can't read `{model}.{column}`")]
struct Unreadable {
    model: &'static str,
    column: &'static str,
    source: OpenError,
}

/// A decrypted value.
pub(crate) struct Opened<T> {
    pub(crate) value: T,
    /// Whether the current key and backend made the ciphertext.
    pub(crate) is_current: bool,
}

impl Field {
    pub(crate) fn seal<T: Plaintext>(&self, value: &T) -> laravel::Result<String> {
        Ok(key_ring()?.seal(self.place, b"", &value.to_bytes()?)?)
    }

    /// Reads what a row holds for this column.
    pub(crate) fn text(&self, row: &Row, index: usize) -> laravel::Result<String> {
        String::decode(row, index).map_err(|error| {
            error.context(format!(
                "can't read `{}.{}`: an encrypted column must be a text column",
                self.model, self.column
            ))
        })
    }

    /// The value of a column that isn't encrypted yet, if `WAXJACK_PLAINTEXT_COLUMNS` lists it.
    pub(crate) fn plaintext<T: Plaintext>(&self, text: &str) -> laravel::Result<Option<T>> {
        let is_plaintext = !key_ring()?.is_ciphertext(text) && plaintext::is_allowed(self);

        Ok(is_plaintext.then(|| T::from_text(text)).flatten())
    }

    pub(crate) fn open<T: Plaintext>(&self, text: &str) -> laravel::Result<Opened<T>> {
        let opened = match key_ring()?.open(self.place, b"", text) {
            Ok(opened) => T::from_bytes(&opened.bytes).map(|value| Opened {
                value,
                is_current: opened.current,
            }),
            Err(OpenError::NotCiphertext) if plaintext::is_allowed(self) => {
                Err(OpenError::WrongType { expected: T::NAME })
            }
            Err(error) => Err(error),
        };

        opened.map_err(|source| {
            Unreadable {
                model: self.model,
                column: self.column,
                source,
            }
            .into()
        })
    }
}
