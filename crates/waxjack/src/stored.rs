use laravel::db::IntoExpr;
use laravel::model::{Column, Draft, Model};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::engine;
use crate::{Ciphered, ColumnSpec, Plaintext, Sealed};

/// An encrypted column as a model holds it: [`Ciphered`], [`Sealed`], or an `Option` of one.
#[doc(hidden)]
pub trait Stored: Sized {
    /// What the database gets.
    fn ciphertext(&self) -> Option<&str>;

    /// The bytes that a blind index is made from.
    fn plaintext(&self) -> laravel::Result<Option<Zeroizing<Vec<u8>>>>;

    /// Whether the database still holds the plaintext.
    fn is_plaintext(&self) -> bool;

    /// The same value in another ciphertext.
    fn seal_again(&self) -> laravel::Result<Self>;

    /// See [`settle`].
    fn settle(&mut self, old: &Self) -> laravel::Result<()>;
}

impl<T: Plaintext, S: ColumnSpec<Value = T>> Stored for Ciphered<T, S> {
    fn ciphertext(&self) -> Option<&str> {
        Some(self.as_ciphertext())
    }

    fn plaintext(&self) -> laravel::Result<Option<Zeroizing<Vec<u8>>>> {
        Ok(Some(engine::Plaintext::to_bytes(&**self)?))
    }

    fn is_plaintext(&self) -> bool {
        self.is_plaintext()
    }

    fn seal_again(&self) -> laravel::Result<Self> {
        Self::new((**self).clone())
    }

    fn settle(&mut self, old: &Self) -> laravel::Result<()> {
        // As bytes, because a float that isn't a number doesn't equal itself.
        *self = if !old.uses_previous_key() && self.plaintext()? == old.plaintext()? {
            old.clone()
        } else {
            self.seal_again()?
        };

        Ok(())
    }
}

/// Goes through [`Ciphered`], which wipes the value.
impl<T: Plaintext, S: ColumnSpec<Value = T>> Stored for Sealed<T, S> {
    fn ciphertext(&self) -> Option<&str> {
        Some(self.as_ciphertext())
    }

    fn plaintext(&self) -> laravel::Result<Option<Zeroizing<Vec<u8>>>> {
        self.to_ciphered()?.plaintext()
    }

    fn is_plaintext(&self) -> bool {
        self.is_plaintext()
    }

    fn seal_again(&self) -> laravel::Result<Self> {
        Ok(self.to_ciphered()?.seal_again()?.into())
    }

    fn settle(&mut self, old: &Self) -> laravel::Result<()> {
        let mut new = self.to_ciphered()?;
        // Setting the column is the way out if its old value can't be opened.
        match old.to_ciphered() {
            Ok(old) => new.settle(&old)?,
            Err(_) => new = new.seal_again()?,
        }
        *self = new.into();

        Ok(())
    }
}

impl<C: Stored> Stored for Option<C> {
    fn ciphertext(&self) -> Option<&str> {
        self.as_ref().and_then(C::ciphertext)
    }

    fn plaintext(&self) -> laravel::Result<Option<Zeroizing<Vec<u8>>>> {
        self.as_ref().map_or(Ok(None), C::plaintext)
    }

    fn is_plaintext(&self) -> bool {
        self.as_ref().is_some_and(C::is_plaintext)
    }

    fn seal_again(&self) -> laravel::Result<Self> {
        self.as_ref().map(C::seal_again).transpose()
    }

    fn settle(&mut self, old: &Self) -> laravel::Result<()> {
        match (&mut *self, old) {
            (Some(new), Some(old)) => new.settle(old)?,
            (Some(_), None) => *self = self.seal_again()?,
            (None, _) => {}
        }

        Ok(())
    }
}

/// Decides what an update writes: nothing if the column has this value already, else a ciphertext of its own, because the
/// value can be a copy of another row's.
///
/// A value that the current key and backend didn't encrypt is written again, so that saving it moves it to them.
#[doc(hidden)]
pub fn settle<C: Stored>(new: &mut C, old: &C) -> laravel::Result<()> {
    if new.ciphertext() == old.ciphertext() {
        return Ok(());
    }

    new.settle(old)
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
