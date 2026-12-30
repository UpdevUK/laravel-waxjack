use laravel::db::IntoExpr;
use laravel::model::{Column, Draft, Model};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::bound::Tie;
use crate::column::{Field, NoSource, SourceValue};
use crate::{Ciphered, ColumnSpec, Plaintext, Sealed, bound};

/// An encrypted column as a model holds it: [`Ciphered`], [`Sealed`], or an `Option` of one.
#[doc(hidden)]
pub trait Stored: Sized {
    type Spec: ColumnSpec;

    const FIELD: Field = <Self::Spec as ColumnSpec>::FIELD;

    fn from_ciphered(value: Ciphered<<Self::Spec as ColumnSpec>::Value, Self::Spec>) -> Self;

    /// NULL, if the model allows it.
    fn null() -> Option<Self> {
        None
    }

    /// What the database gets.
    fn ciphertext(&self) -> Option<&str>;

    /// The bytes that a blind index is made from.
    fn plaintext(&self) -> laravel::Result<Option<Zeroizing<Vec<u8>>>>;

    /// Whether the database still holds the plaintext.
    fn is_plaintext(&self) -> bool;

    /// What ties the ciphertext to its row. NULL belongs to any row.
    fn tie(&self) -> Option<&Tie>;

    /// Fails if the value can't be decrypted. [`Ciphered`] was, or there would be no model.
    fn check(&self) -> laravel::Result<()>;

    /// The same value in another ciphertext.
    fn seal_again(&self, tie: Tie) -> laravel::Result<Self>;

    /// See [`settle`]. `aad` belongs to the row after the update.
    fn settle(&mut self, old: &Self, aad: Vec<u8>) -> laravel::Result<()>;
}

impl<T: Plaintext, S: ColumnSpec<Value = T>> Stored for Ciphered<T, S> {
    type Spec = S;

    fn from_ciphered(value: Self) -> Self {
        value
    }

    fn ciphertext(&self) -> Option<&str> {
        Some(self.as_ciphertext())
    }

    fn plaintext(&self) -> laravel::Result<Option<Zeroizing<Vec<u8>>>> {
        Ok(Some((**self).to_bytes()?))
    }

    fn is_plaintext(&self) -> bool {
        self.is_plaintext()
    }

    fn tie(&self) -> Option<&Tie> {
        Some(self.tie())
    }

    fn check(&self) -> laravel::Result<()> {
        Ok(())
    }

    fn seal_again(&self, tie: Tie) -> laravel::Result<Self> {
        self.seal_again(tie)
    }

    fn settle(&mut self, old: &Self, aad: Vec<u8>) -> laravel::Result<()> {
        let is_kept = !old.uses_previous_key() && old.tie().aad() == aad && (**self).is_same(old)?;
        *self = if is_kept {
            old.clone()
        } else {
            self.seal_again(Tie::in_model(&S::FIELD, aad))?
        };

        Ok(())
    }
}

/// Goes through [`Ciphered`], which wipes the value.
impl<T: Plaintext, S: ColumnSpec<Value = T>> Stored for Sealed<T, S> {
    type Spec = S;

    fn from_ciphered(value: Ciphered<T, S>) -> Self {
        value.into()
    }

    fn ciphertext(&self) -> Option<&str> {
        Some(self.as_ciphertext())
    }

    fn plaintext(&self) -> laravel::Result<Option<Zeroizing<Vec<u8>>>> {
        self.to_ciphered()?.plaintext()
    }

    fn is_plaintext(&self) -> bool {
        self.is_plaintext()
    }

    fn tie(&self) -> Option<&Tie> {
        Some(self.tie())
    }

    fn check(&self) -> laravel::Result<()> {
        self.to_ciphered().map(drop)
    }

    fn seal_again(&self, tie: Tie) -> laravel::Result<Self> {
        Ok(self.to_ciphered()?.seal_again(tie)?.into())
    }

    fn settle(&mut self, old: &Self, aad: Vec<u8>) -> laravel::Result<()> {
        let mut new = self.to_ciphered()?;
        // Setting the column is the way out if its old value can't be opened.
        match old.to_ciphered() {
            Ok(old) => new.settle(&old, aad)?,
            Err(_) => new = new.seal_again(Tie::in_model(&S::FIELD, aad))?,
        }
        *self = new.into();

        Ok(())
    }
}

impl<C: Stored> Stored for Option<C> {
    type Spec = C::Spec;

    fn from_ciphered(value: Ciphered<<Self::Spec as ColumnSpec>::Value, Self::Spec>) -> Self {
        Some(C::from_ciphered(value))
    }

    fn null() -> Option<Self> {
        Some(None)
    }

    fn ciphertext(&self) -> Option<&str> {
        self.as_ref().and_then(C::ciphertext)
    }

    fn plaintext(&self) -> laravel::Result<Option<Zeroizing<Vec<u8>>>> {
        self.as_ref().map_or(Ok(None), C::plaintext)
    }

    fn is_plaintext(&self) -> bool {
        self.as_ref().is_some_and(C::is_plaintext)
    }

    fn tie(&self) -> Option<&Tie> {
        self.as_ref().and_then(C::tie)
    }

    fn check(&self) -> laravel::Result<()> {
        self.as_ref().map_or(Ok(()), C::check)
    }

    fn seal_again(&self, tie: Tie) -> laravel::Result<Self> {
        self.as_ref().map(|value| value.seal_again(tie)).transpose()
    }

    fn settle(&mut self, old: &Self, aad: Vec<u8>) -> laravel::Result<()> {
        match (&mut *self, old) {
            (Some(new), Some(old)) => new.settle(old, aad)?,
            (Some(_), None) => *self = self.seal_again(Tie::in_model(&C::FIELD, aad))?,
            (None, _) => {}
        }

        Ok(())
    }
}

/// Decides what an update writes: nothing if the column has this value already, else a ciphertext of its own, because the
/// value can be a copy of another row's. `sources` reads the columns that it's bound to.
///
/// `is_touched` is whether the update sets the column or one of those. A field that was assigned before it isn't written,
/// so the model can hold a value here that doesn't fit the row, and that must stay in the model.
///
/// A value that the current key and backend didn't encrypt is written again, so that saving it moves it to them.
///
/// Returns whether the update writes the column.
#[doc(hidden)]
pub fn settle<C: Stored>(
    new: &mut C,
    old: &C,
    is_touched: bool,
    sources: impl FnOnce() -> laravel::Result<Vec<SourceValue>>,
) -> laravel::Result<bool> {
    if !is_touched {
        return Ok(false);
    }
    if let Some(tie) = new.tie() {
        let aad = C::FIELD.aad(&sources()?)?;
        tie.check(&C::FIELD, &aad)?;
        if new.ciphertext() != old.ciphertext() || tie.aad() != aad {
            new.settle(old, aad)?;
        }
    }

    Ok(new.ciphertext() != old.ciphertext())
}

/// Gives the new row a ciphertext of its own, because the value can be a copy of another row's. `sources` reads the
/// columns that it's bound to.
#[doc(hidden)]
pub fn seal_again<M: Model, C>(
    draft: &mut Draft<M>,
    column: Column<M, C>,
    sources: impl FnOnce(&Draft<M>) -> laravel::Result<Vec<SourceValue>>,
) -> laravel::Result<()>
where
    C: Stored + IntoExpr + Clone + Send + Sync + 'static,
{
    match draft.get(column) {
        Some(value) => {
            let Some(tie) = value.tie() else {
                return Ok(());
            };
            let sources = sources(draft).map_err(|error| match error.downcast_ref::<bound::Untyped>() {
                Some(bound::Untyped(other)) => UntypedSource {
                    model: M::META.name,
                    column: column.name(),
                    other,
                }
                .into(),
                None => error,
            })?;
            let aad = C::FIELD
                .aad(&sources)
                .map_err(|error| match error.downcast_ref::<NoSource>() {
                    Some(source) => source.in_new_row().into(),
                    None => error,
                })?;
            tie.check(&C::FIELD, &aad)?;
            let value = value.seal_again(Tie::Ready(aad))?;
            draft.set(column, value);
        }
        None if sets_untyped(draft, column.name()) => {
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

/// Whether a new row has a value for a column that `Draft::get` leaves out, because it has no type. The draft prints the
/// names of all columns that it sets. Only ask this about a column that `get` finds nothing for.
pub(crate) fn sets_untyped<M: Model>(draft: &Draft<M>, column: &str) -> bool {
    format!("{draft:?}").contains(&format!("{column:?}"))
}

/// A value is bound to a column that a new row gets from such a condition.
#[derive(Debug, Error)]
#[error(
    "`{model}.{column}` is bound to `{other}`, and the value for that comes from a condition without a type, such as \
     `is_null()` or `col(\"{other}\").eq(..)`, so it can't be read here. Nothing was saved. Write the condition as \
     `{model}::{other}.eq(..)`"
)]
struct UntypedSource {
    model: &'static str,
    column: &'static str,
    other: &'static str,
}

/// The framework puts what the condition of a `first_or_create` compares into the new row.
#[derive(Debug, Error)]
#[error(
    "`{model}.{column}` can't be encrypted, because its value comes from a condition without a type, such as \
     `is_null()` or `col(\"{column}\").eq(..)`. Nothing was saved. For NULL, write `{model}::{column}.eq(None)`. For \
     another value, search by a blind index of the column, and set the value in `create!`"
)]
struct Untyped {
    model: &'static str,
    column: &'static str,
}
