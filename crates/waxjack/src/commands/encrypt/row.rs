//! What a stored row needs so that all of it is encrypted with the current key.

use std::any::Any;
use std::borrow::Cow;
use std::fmt;

use laravel::db::{ColumnIndex, Expr, IntoExpr, Row, Value};
use laravel::model::ModelKey;
use thiserror::Error;
use zeroize::Zeroizing;

use super::repairs::Repairs;
use crate::bound::{self, Tie};
use crate::column::{ColumnName, Field, Recognized};
use crate::covered::Covered;
use crate::engine::OpenError;
use crate::index::{Index, IndexColumn, Input};
use crate::reader::{Context, Form, Reader};
use crate::stored::Stored;
use crate::value::Ciphered;
use crate::{ColumnSpec, Waxjack, key_ring, tenant};

/// An encrypted column of a model, for code that goes through all of them.
#[doc(hidden)]
#[derive(Debug)]
pub struct AnyColumn {
    /// A function, so that the compiler reports a mistake in the column only where it is.
    pub(super) field: fn() -> Field,
    find: fn(&Row, &Repairs) -> laravel::Result<Found>,
}

impl AnyColumn {
    /// The column of a model that has this type.
    pub const fn of<C: Stored + Send + Sync + 'static>() -> Self {
        Self {
            field: || C::FIELD,
            find: find::<C>,
        }
    }
}

/// What a row holds for an encrypted column, and what it should hold.
pub(super) struct Found {
    stored: Zeroizing<Option<String>>,
    /// The bytes that tie the value to its row.
    aad: Vec<u8>,
    /// `None` for NULL.
    pub(super) form: Option<Form>,
    /// The column as a model has it, encrypted with the current key. An index gets its value from this.
    value: Box<dyn Any + Send + Sync>,
    /// What to store. `None` if the stored value can stay.
    pub(super) new: Option<Value<'static>>,
}

impl Found {
    /// Whether PHP has encrypted a NULL.
    pub(super) const fn is_null_of_php(&self) -> bool {
        matches!(self.new, Some(Value::Text(None)))
    }
}

fn find<C: Stored + Send + Sync + 'static>(row: &Row, repairs: &Repairs) -> laravel::Result<Found> {
    let field = C::FIELD;
    let stored: Zeroizing<Option<String>> = Zeroizing::new(row.try_get(field.column)?);
    let null = || C::null().ok_or(NullInRequired(field.name()));
    let Some(text) = stored.as_deref() else {
        return Ok(Found {
            stored,
            aad: Vec::new(),
            form: None,
            value: Box::new(null()?),
            new: None,
        });
    };

    let contexts = contexts(&field, row, repairs)?;
    let Recognized { value, form, sealed } =
        field.recognize::<<C::Spec as ColumnSpec>::Value>(text, &contexts, &repairs.plaintext_prefixes)?;
    let aad = contexts[0].aad.to_vec();
    let Some(value) = value else {
        return Ok(Found {
            stored,
            aad,
            form: Some(form),
            value: Box::new(null()?),
            new: Some(Value::Text(None)),
        });
    };

    let tie = Tie::in_model(&field, aad.clone());
    let new = sealed
        .clone()
        .map(|ciphertext| Value::Text(Some(Cow::Owned(ciphertext))));
    let value = Ciphered::opened(value, sealed.unwrap_or_else(|| text.to_owned()), tie);

    Ok(Found {
        stored,
        aad,
        form: Some(form),
        value: Box::new(C::from_ciphered(value)),
        new,
    })
}

/// A row has no value, and the model needs one. PHP can have encrypted a NULL.
#[derive(Debug, Error)]
#[error("{0} is NULL, and the model has no `Option` for it")]
struct NullInRequired(ColumnName);

/// Whether the configured keys are those that a row was encrypted with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum KeyFits {
    Yes,
    No,
    /// Nothing in the row tells.
    Unknown,
}

/// Looks at all encrypted columns of a row. One ciphertext that can be opened is enough, whatever is in it.
pub(super) fn key_fits<M: Waxjack>(row: &Row, repairs: &Repairs) -> KeyFits {
    let mut fits = KeyFits::Unknown;
    for column in M::COLUMNS {
        for opened in try_to_open(&(column.field)(), row, repairs).unwrap_or_default() {
            match opened {
                Ok(()) => return KeyFits::Yes,
                Err(OpenError::NotAuthentic | OpenError::BackendNotConfigured { .. }) => fits = KeyFits::No,
                // The value says nothing about the key.
                Err(_) => {}
            }
        }
    }

    fits
}

/// What came of each ciphertext that a row has in a column.
fn try_to_open(field: &Field, row: &Row, repairs: &Repairs) -> laravel::Result<Vec<Result<(), OpenError>>> {
    let stored: Zeroizing<Option<String>> = Zeroizing::new(row.try_get(field.column)?);
    let Some(text) = stored.as_deref() else {
        return Ok(Vec::new());
    };
    let ring = key_ring()?;
    let reader = Reader {
        ring: &ring,
        contexts: &contexts(field, row, repairs)?,
        plaintext_prefixes: &repairs.plaintext_prefixes,
    };

    Ok(field.try_to_open(&reader, text))
}

/// What the value of a column should be encrypted with, and then what else it can have been encrypted with.
fn contexts<'a>(field: &Field, row: &Row, repairs: &'a Repairs) -> laravel::Result<Vec<Context<'a>>> {
    let index = row.column_names().iter().position(|name| *name == field.column);

    repairs.contexts(field, row, index.expect("the query selects the column"))
}

/// What a row needs.
pub(super) struct Plan<M: 'static> {
    /// In the order of the model's `COLUMNS`.
    pub(super) found: Vec<Found>,
    /// What each blind index is made from.
    pub(super) inputs: Vec<Input<M>>,
}

impl<M: Waxjack> Plan<M> {
    fn read(row: &Row, repairs: &Repairs) -> Result<Self, Vec<laravel::Error>> {
        // MySQL can take `North` for `north`, and then the query finds the rows of both.
        tenant::check_row::<M>(row).map_err(|error| vec![error])?;
        let (mut found, mut problems) = (Vec::new(), Vec::new());
        for column in M::COLUMNS {
            match (column.find)(row, repairs) {
                Ok(value) => found.push(value),
                Err(error) => problems.push(error),
            }
        }
        if !problems.is_empty() {
            return Err(problems);
        }

        let covered = |column: &IndexColumn<M>| -> laravel::Result<Covered> {
            let Some(of_value) = column.of_value else {
                return (column.read)(row);
            };
            let mut columns = M::COLUMNS.iter().zip(&found);
            let (_, found) = columns
                .find(|(encrypted, _)| (encrypted.field)().column == column.column)
                .expect("the derive lists every encrypted column");

            of_value(&*found.value)
        };
        let inputs: Result<_, _> = M::INDEXES.iter().map(|index| index.input(covered)).collect();
        let inputs = inputs.map_err(|error| vec![error])?;

        Ok(Self { found, inputs })
    }

    /// Whether the other plan was made for a row with the same values.
    pub(super) fn is_for_same_row(&self, other: &Self) -> bool {
        let mut found = self.found.iter().zip(&other.found);

        found.all(|(one, other)| one.stored == other.stored && one.aad == other.aad) && self.has_same_inputs(other)
    }

    /// Whether the index rows of the other plan would be the same.
    pub(super) fn has_same_inputs(&self, other: &Self) -> bool {
        let mut inputs = self.inputs.iter().zip(&other.inputs);

        inputs.all(|(one, other)| one.value == other.value)
    }

    /// Whether all values are as they should be.
    pub(super) fn is_current(&self) -> bool {
        self.found.iter().all(|found| found.new.is_none())
    }

    /// The columns to write, and their values.
    pub(super) fn changes(&self) -> impl Iterator<Item = (&'static str, Value<'static>)> {
        let columns = M::COLUMNS.iter().zip(&self.found);

        columns.filter_map(|(column, found)| Some(((column.field)().column, found.new.clone()?)))
    }
}

/// The key of a row as the database has it. A query for the key as its type writes it can miss the row: a `Ulid` is always
/// in lower case, and PHP can have stored it in upper case.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) enum RowKey<K> {
    Text(String),
    Typed(K),
}

impl<K: ModelKey> RowKey<K> {
    pub(super) fn read<'a>(row: &Row, column: impl Into<ColumnIndex<'a>> + Copy) -> laravel::Result<Self> {
        // A `uuid` of PostgreSQL is no text.
        match row.try_get(column) {
            Ok(text) => Ok(Self::Text(text)),
            Err(_) => row.try_get(column).map(Self::Typed),
        }
    }
}

impl<K: ModelKey> fmt::Display for RowKey<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text(text) => fmt::Display::fmt(text, f),
            Self::Typed(key) => fmt::Display::fmt(key, f),
        }
    }
}

impl<K: ModelKey> IntoExpr for RowKey<K> {
    fn into_expr(self) -> Expr {
        match self {
            Self::Text(text) => text.into_expr(),
            Self::Typed(key) => key.into_expr(),
        }
    }
}

/// A row of the model's table.
pub(super) struct Line<M: Waxjack> {
    pub(super) key: RowKey<M::Key>,
    /// If the row can't be read, this has an error for each column that is to blame.
    pub(super) plan: Result<Plan<M>, Vec<laravel::Error>>,
}

impl<M: Waxjack> Line<M> {
    /// The columns that a query for it has to select.
    pub(super) fn columns() -> Vec<&'static str> {
        let encrypted = M::COLUMNS.iter().map(|column| (column.field)().column);
        let covered = M::INDEXES.iter().flat_map(|index: &Index<M>| index.columns);

        bound::with_sources::<M>(
            encrypted
                .chain(covered.map(|column| column.column))
                .chain([M::META.key.name()])
                .chain(tenant::column::<M>()),
        )
    }

    /// A row that can't be read is no error, because the others can still be encrypted.
    pub(super) fn read(row: &Row, repairs: &Repairs) -> laravel::Result<Self> {
        Ok(Self {
            key: RowKey::read(row, M::META.key.name())?,
            plan: Plan::read(row, repairs),
        })
    }
}
