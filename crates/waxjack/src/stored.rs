use laravel::db::IntoExpr;
use laravel::model::{Column, Draft, Model};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::engine;
use crate::{Ciphered, ColumnSpec, Plaintext, Sealed};

/// An encrypted column as a model holds it: [`Ciphered`], [`Sealed`], or an `Option` of one.
#[doc(hidden)]
pub trait Stored {
    /// What the database holds.
    fn ciphertext(&self) -> Option<&str>;

    /// The bytes that a blind index is made from.
    fn plaintext(&self) -> laravel::Result<Option<Zeroizing<Vec<u8>>>>;

    /// The same value in another ciphertext.
    fn seal_again(&self) -> laravel::Result<Self>
    where
        Self: Sized;
}

impl<T: Plaintext, S: ColumnSpec<Value = T>> Stored for Ciphered<T, S> {
    fn ciphertext(&self) -> Option<&str> {
        Some(self.as_ciphertext())
    }

    fn plaintext(&self) -> laravel::Result<Option<Zeroizing<Vec<u8>>>> {
        Ok(Some(engine::Plaintext::to_bytes(&**self)?))
    }

    fn seal_again(&self) -> laravel::Result<Self> {
        Self::new((**self).clone())
    }
}

impl<T: Plaintext, S: ColumnSpec<Value = T>> Stored for Sealed<T, S> {
    fn ciphertext(&self) -> Option<&str> {
        Some(self.as_ciphertext())
    }

    fn plaintext(&self) -> laravel::Result<Option<Zeroizing<Vec<u8>>>> {
        let mut value = self.open()?;
        let bytes = value.to_bytes();
        value.wipe();

        Ok(Some(bytes?))
    }

    fn seal_again(&self) -> laravel::Result<Self> {
        Self::new(self.open()?)
    }
}

impl<C: Stored> Stored for Option<C> {
    fn ciphertext(&self) -> Option<&str> {
        self.as_ref().and_then(C::ciphertext)
    }

    fn plaintext(&self) -> laravel::Result<Option<Zeroizing<Vec<u8>>>> {
        self.as_ref().map_or(Ok(None), C::plaintext)
    }

    fn seal_again(&self) -> laravel::Result<Self> {
        self.as_ref().map(C::seal_again).transpose()
    }
}

/// Gives the new row a ciphertext of its own, because the value can be a copy of another row's.
#[doc(hidden)]
pub fn seal_again<M: Model, C>(draft: &mut Draft<M>, column: Column<M, C>) -> laravel::Result<()>
where
    C: Stored + IntoExpr + Clone + Send + Sync + 'static,
{
    match draft.get(column) {
        Some(value) => {
            let value = value.seal_again()?;
            draft.set(column, value);
        }
        // `get` leaves out a value without a type, but the draft prints the names of all columns that it sets.
        None if format!("{draft:?}").contains(&format!("{:?}", column.name())) => {
            return Err(Untyped {
                model: M::META.name,
                column: column.name(),
            }
            .into());
        }
        None => {}
    }

    Ok(())
}

/// The framework puts what the condition of a `first_or_create` compares into the new row.
#[derive(Debug, Error)]
#[error(
    "`{model}.{column}` would be stored without encryption, because it comes from an untyped condition such as \
     `col(\"{column}\").eq(..)`. Nothing was saved. Search by a blind index of the column, and set its value in \
     `create!`"
)]
struct Untyped {
    model: &'static str,
    column: &'static str,
}
