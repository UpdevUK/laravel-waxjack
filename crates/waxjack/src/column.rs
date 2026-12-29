use thiserror::Error;

use crate::engine::{OpenError, Place};
use crate::{Plaintext, key_ring, plaintext};

/// One encrypted column of a model. `#[derive(Waxjack)]` declares a type for each, such as `UserEmail`.
pub trait ColumnSpec: Send + Sync + 'static {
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

    pub(crate) fn open<T: Plaintext>(&self, text: &str) -> laravel::Result<Opened<T>> {
        let opened = match key_ring()?.open(self.place, b"", text) {
            Ok(opened) => T::from_bytes(&opened.bytes).map(|value| Opened {
                value,
                is_current: opened.current,
            }),
            Err(OpenError::NotCiphertext) if plaintext::is_allowed(self) => T::from_text(text)
                .map(|value| Opened {
                    value,
                    is_current: false,
                })
                .ok_or(OpenError::WrongType { expected: T::NAME }),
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
