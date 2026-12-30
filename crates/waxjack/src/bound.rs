//! Values that are bound to other columns of their row, so that they don't open after they are copied to another one.

use std::fmt;

use laravel::ErrorContext;
use laravel::db::{Connection, Decode, FromRow, Row, Value, col};
use laravel::model::{Changes, Column, Draft, KeySource, Model, ModelKey};
use laravel::str::{Ulid, Uuid};
use laravel::time::civil::Date;
use thiserror::Error;

use crate::column::{ColumnName, Field, NoSource, SourceValue};
use crate::engine::Binding;
use crate::stored::{self, Stored};
use crate::transaction::{self, NoTransaction};
use crate::{ColumnSpec, IndexedEnum, IntoPlain, Waxjack, tenant};

/// What ties a ciphertext to its row.
#[doc(hidden)]
#[derive(Debug, Clone)]
pub enum Tie {
    /// The bytes that belong to the row that it goes to. Without a binding it can go to any row.
    Ready(Vec<u8>),
    /// The bytes that belong to the row that a model holds. The name is that of the column.
    Kept(Vec<u8>, ColumnName),
    /// Its row isn't known yet. The database never gets such a ciphertext.
    Waiting(ColumnName),
}

/// It seals the values that wait for their row, which are never stored.
const WAITING: &[u8] = b"laravel-waxjack: this value waits for its row";

impl Tie {
    /// For a value that isn't in a row yet.
    pub(crate) fn of_new(field: &Field) -> laravel::Result<Self> {
        if field.is_row_bound() {
            Ok(Self::Waiting(field.name()))
        } else {
            field.aad(&[]).map(Self::Ready)
        }
    }

    /// For a value that a query has read. `index` is its position in the row.
    pub(crate) fn of_row(field: &Field, row: &Row, index: usize) -> laravel::Result<Self> {
        Ok(Self::in_model(field, field.aad_of(row, index)?))
    }

    /// For a value that isn't encrypted yet. It can be in a row that it couldn't be bound to, because one of the other
    /// columns is empty. Then it belongs to no row until an update sets that one.
    pub(crate) fn of_plaintext(field: &Field, row: &Row, index: usize) -> laravel::Result<Self> {
        Self::of_row(field, row, index).or_else(|error| {
            if error.chain().any(|cause| cause.is::<NoSource>()) {
                Ok(Self::Kept(WAITING.to_vec(), field.name()))
            } else {
                Err(error)
            }
        })
    }

    /// For the value of a model.
    pub(crate) fn in_model(field: &Field, aad: Vec<u8>) -> Self {
        if field.is_row_bound() {
            Self::Kept(aad, field.name())
        } else {
            Self::Ready(aad)
        }
    }

    pub(crate) fn aad(&self) -> &[u8] {
        match self {
            Self::Ready(aad) | Self::Kept(aad, _) => aad,
            Self::Waiting(_) => WAITING,
        }
    }

    /// Fails if `for_row` named another row than the one that the value goes to.
    pub(crate) fn check(&self, field: &Field, aad: &[u8]) -> laravel::Result<()> {
        match self {
            Self::Ready(given) if given != aad => Err(OtherRow(field.name()).into()),
            _ => Ok(()),
        }
    }
}

/// A value was sealed for one row and is saved in another.
#[derive(Debug, Error)]
#[error(
    "the value for {0} was sealed for another row, so it couldn't be read here. Nothing was saved. Leave \
     out `for_row` in `create!` and `update!`, or give it the values of this row"
)]
struct OtherRow(ColumnName);

/// Why a value isn't written.
#[derive(Debug, Clone, Copy, Error)]
pub(crate) enum Unsealed {
    #[error(
        "{0} is bound to other columns of its row, and nothing has sealed the value for one. `insert`, `upsert` and \
         updates with a query need `secret(..).for_row(..)`. A model with hooks of its own has to call `before_create` \
         and `before_update` in them"
    )]
    Waiting(ColumnName),
    #[error(
        "{0} is bound to other columns of its row, so the value of one row can't be copied to another here. Give the \
         plain value, as in `secret(..).for_row(..)`"
    )]
    Kept(ColumnName),
}

impl Unsealed {
    /// A value that makes the query fail with this error.
    pub(crate) fn into_value(self) -> Value<'static> {
        struct Refused(Unsealed);

        impl serde::Serialize for Refused {
            fn serialize<S: serde::Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
                Err(serde::ser::Error::custom(self.0))
            }
        }

        Value::json(Refused(self))
    }
}

/// An encrypted column that is bound to other columns of its row. [`derive@crate::Waxjack`] implements it.
#[diagnostic::on_unimplemented(
    message = "`{Self}` isn't bound to other columns of its row",
    label = "leave out `for_row`, or add `#[encrypted(bind = \"..\")]` to the column"
)]
pub trait BoundSpec: ColumnSpec {
    /// The type of the other column, or a tuple of the types if there are several, in the order of `bind(..)`.
    type Row;
}

/// The values of the columns that another one is bound to, for [`Secret::for_row`](crate::Secret::for_row): one value,
/// or a tuple if there are two or more, up to sixteen, in the order of `bind(..)`.
///
/// Only this crate implements it.
#[diagnostic::on_unimplemented(
    message = "a `{Self}` doesn't name the row of this column",
    label = "expected a `{R}`, in the order of `bind(..)`"
)]
pub trait RowValue<R> {
    #[doc(hidden)]
    fn into_values(self) -> laravel::Result<Vec<SourceValue>>;
}

// Without the attribute, the error for the wrong number of values is about something else.
#[diagnostic::do_not_recommend]
impl<T: Binds, X: IntoPlain<T>> RowValue<T> for X {
    fn into_values(self) -> laravel::Result<Vec<SourceValue>> {
        Ok(vec![self.into_plain().source()?])
    }
}

macro_rules! tuples {
    ($first:ident $first_value:ident $first_type:ident, $($given:ident $value:ident $type:ident,)*) => {
        tuples!(@each [$first $first_value $first_type,] $($given $value $type,)*);
    };
    (@each [$($done:tt)*]) => {};
    (@each [$($done:tt)*] $given:ident $value:ident $type:ident, $($rest:tt)*) => {
        tuples!(@tuple $($done)* $given $value $type,);
        tuples!(@each [$($done)* $given $value $type,] $($rest)*);
    };
    (@tuple $($given:ident $value:ident $type:ident,)*) => {
        impl<$($type: Binds, $given: IntoPlain<$type>),*> RowValue<($($type,)*)> for ($($given,)*) {
            fn into_values(self) -> laravel::Result<Vec<SourceValue>> {
                let ($($value,)*) = self;

                Ok(vec![$($value.into_plain().source()?),*])
            }
        }
    };
}

tuples! {
    X1 x1 T1, X2 x2 T2, X3 x3 T3, X4 x4 T4, X5 x5 T5, X6 x6 T6, X7 x7 T7, X8 x8 T8,
    X9 x9 T9, X10 x10 T10, X11 x11 T11, X12 x12 T12, X13 x13 T13, X14 x14 T14, X15 x15 T15, X16 x16 T16,
}

/// A column that another one can be bound to.
#[doc(hidden)]
#[diagnostic::on_unimplemented(
    message = "a `{Self}` can't say which row or tenant an encrypted value belongs to",
    label = "expected a `String`, an integer, a `bool`, a `Date`, a `Uuid` or a `Ulid`",
    note = "for an enum, write `impl laravel_waxjack::IndexedEnum for ..`"
)]
pub trait Binds {
    /// The value as PHP writes it.
    fn source(&self) -> laravel::Result<SourceValue>;

    /// The same for a value that somebody has typed. It's `None` if it's no value of this type.
    fn source_of_text(text: &str) -> Option<String>;

    /// The ways in which a database can hold such a value, for a query that looks for it. There is none if it's no value of
    /// this type.
    fn values_of_text(text: &str) -> Vec<Value<'static>>;
}

macro_rules! binds {
    ($values:ident: $($type:ty)+) => {$(
        impl Binds for $type {
            fn source(&self) -> laravel::Result<SourceValue> {
                Ok(Some(self.to_string()))
            }

            fn source_of_text(text: &str) -> Option<String> {
                text.parse::<Self>().ok().map(|value| value.to_string())
            }

            fn values_of_text(text: &str) -> Vec<Value<'static>> {
                text.parse::<Self>().map_or_else(|_| Vec::new(), $values)
            }
        }
    )+};
}

binds!(as_it_is: String i8 i16 i32 i64 u8 u16 u32 u64 usize Date);
binds!(in_either_case: Uuid Ulid);

fn as_it_is(value: impl Into<Value<'static>>) -> Vec<Value<'static>> {
    vec![value.into()]
}

/// An id is the same one in capital letters, and the types read both, but a text column tells them apart. PostgreSQL's
/// `uuid` takes texts too.
fn in_either_case(id: impl fmt::Display) -> Vec<Value<'static>> {
    let id = id.to_string();

    vec![id.to_uppercase().into(), id.into()]
}

impl Binds for bool {
    /// As PHP gets it from MySQL and SQLite.
    fn source(&self) -> laravel::Result<SourceValue> {
        Ok(Some(u8::from(*self).to_string()))
    }

    /// Takes what the databases show, too.
    fn source_of_text(text: &str) -> Option<String> {
        let is_one_of = |words: [&str; 3]| words.iter().any(|word| word.eq_ignore_ascii_case(text));

        if is_one_of(["1", "t", "true"]) {
            Some("1".to_owned())
        } else if is_one_of(["0", "f", "false"]) {
            Some("0".to_owned())
        } else {
            None
        }
    }

    fn values_of_text(text: &str) -> Vec<Value<'static>> {
        let value = Self::source_of_text(text);

        value.map(|value| (value == "1").into()).into_iter().collect()
    }
}

impl<C: Binds> Binds for Option<C> {
    fn source(&self) -> laravel::Result<SourceValue> {
        self.as_ref().map_or(Ok(None), C::source)
    }

    fn source_of_text(text: &str) -> Option<String> {
        C::source_of_text(text)
    }

    fn values_of_text(text: &str) -> Vec<Value<'static>> {
        C::values_of_text(text)
    }
}

impl<E: IndexedEnum> Binds for E
where
    for<'a> &'a E: Into<Value<'a>>,
{
    fn source(&self) -> laravel::Result<SourceValue> {
        match self.into() {
            Value::Text(text) => Ok(text.map(Into::into)),
            _ => Err(laravel::Error::msg(
                "an enum that an encrypted column is bound to has to be stored as text",
            )),
        }
    }

    fn source_of_text(text: &str) -> Option<String> {
        Some(text.to_owned())
    }

    fn values_of_text(text: &str) -> Vec<Value<'static>> {
        vec![text.to_owned().into()]
    }
}

/// The value of a column that another one is bound to.
#[doc(hidden)]
pub fn source(column: &impl Binds) -> laravel::Result<SourceValue> {
    column.source()
}

/// The same for a new row, which needn't have a value for it.
#[doc(hidden)]
pub fn source_of<M: Model, C: Binds + 'static>(draft: &Draft<M>, column: Column<M, C>) -> laravel::Result<SourceValue> {
    match draft.get(column) {
        Some(value) => value.source(),
        None if stored::sets_untyped(draft, column.name()) => Err(Untyped(column.name()).into()),
        None => Ok(None),
    }
}

/// A new row has a value for the column with this name, but it can't be read.
#[derive(Debug, Error)]
#[error("the value for `{0}` has no type")]
pub(crate) struct Untyped(pub(crate) &'static str);

/// An encrypted column that is bound to others.
#[doc(hidden)]
#[derive(Debug)]
pub struct BoundColumn<M: 'static> {
    pub column: &'static str,
    /// Whether an update sets it.
    pub is_changed: fn(&M, &Changes<M>) -> bool,
    pub is_null: fn(&M) -> bool,
    /// Whether its ciphertext belongs to the row that the model holds.
    pub is_tied: fn(&M) -> laravel::Result<bool>,
    /// Fails if its ciphertext can't be opened.
    pub check: fn(&M) -> laravel::Result<()>,
    /// The other columns, and whether an update changes them.
    pub sources: &'static [(&'static str, IsChanged<M>)],
}

/// The binding to several columns or literals. This checks the final names, because `#[column("..")]` can change those of
/// the fields.
#[doc(hidden)]
#[track_caller]
pub const fn canonical(columns: &'static [&'static str], literals: &'static [&'static str], context: bool) -> Binding {
    let mut position = 0;
    while position < columns.len() {
        assert!(
            columns.len() == 1 || !is_like_a_number(columns[position].as_bytes()),
            "a name inside a binding of several columns can't be a number, because PHP sorts numbers in another way"
        );
        let mut other = 0;
        while other < position {
            assert!(
                !is_equal(columns[position].as_bytes(), columns[other].as_bytes()),
                "a binding has the same name twice"
            );
            other += 1;
        }
        position += 1;
    }

    Binding::Canonical {
        columns,
        literals,
        context,
    }
}

const fn is_equal(one: &[u8], other: &[u8]) -> bool {
    let mut position = 0;
    while position < one.len() && position < other.len() && one[position] == other[position] {
        position += 1;
    }

    position == one.len() && position == other.len()
}

/// Whether PHP could take a name for a number, as in `9`, ` 1.5` or `-2e3`.
const fn is_like_a_number(name: &[u8]) -> bool {
    let (mut position, mut has_digit) = (0, false);
    while position < name.len() {
        match name[position] {
            b'0'..=b'9' => has_digit = true,
            b'.' | b'+' | b'-' | b' ' | b'\t'..=b'\r' => {}
            b'e' | b'E' if has_digit => {}
            _ => return false,
        }
        position += 1;
    }

    has_digit
}

/// Whether an update changes a column.
#[doc(hidden)]
pub type IsChanged<M> = fn(&M, &Changes<M>) -> bool;

impl<M: 'static> BoundColumn<M> {
    /// Whether an update changes one of the other columns.
    fn is_moved(&self, model: &M, changes: &Changes<M>) -> bool {
        self.sources.iter().any(|(_, is_changed)| is_changed(model, changes))
    }

    /// Whether the model is enough to seal the value for its row.
    fn is_known(&self, model: &M, changes: &Changes<M>, key: &str) -> bool {
        if (self.is_changed)(model, changes) {
            (self.is_null)(model)
                || self
                    .sources
                    .iter()
                    .all(|(source, is_changed)| *source == key || is_changed(model, changes))
        } else {
            // The value that moves with the row is the one in the database.
            !self.is_moved(model, changes)
        }
    }
}

/// Whether a value was sealed for a row with these values. NULL belongs to any row.
#[doc(hidden)]
pub fn is_tied<C: Stored>(
    column: &C,
    sources: impl FnOnce() -> laravel::Result<Vec<SourceValue>>,
) -> laravel::Result<bool> {
    let Some(tie) = column.tie() else {
        return Ok(true);
    };

    Ok(tie.aad() == C::FIELD.aad(&sources()?)?)
}

/// Whether a value that was read from the database can be decrypted.
#[doc(hidden)]
pub fn check(column: &impl Stored) -> laravel::Result<()> {
    column.check()
}

/// Whether the column is NULL.
#[doc(hidden)]
pub fn is_null(column: &impl Stored) -> bool {
    column.ciphertext().is_none()
}

/// Replaces one column of a model with what its row has now.
#[doc(hidden)]
pub type Patch<M> = (&'static str, Box<dyn FnOnce(&mut M) + Send>);

/// Reads the column for [`Waxjack::__current`], if the query selects it.
#[doc(hidden)]
pub fn take<M: 'static, C: Decode + Send + 'static>(
    row: &Row,
    column: Column<M, C>,
    field: fn(&mut M) -> &mut C,
) -> laravel::Result<Option<Patch<M>>> {
    let name = column.name();
    if !row.column_names().contains(&name) {
        return Ok(None);
    }
    let value: C = row.try_get(name)?;

    Ok(Some((name, Box::new(move |model| *field(model) = value))))
}

/// The columns that a query selects, as the row has them now.
struct Current<M>(Vec<Patch<M>>);

impl<M: Waxjack> FromRow for Current<M> {
    fn from_row(row: &Row) -> laravel::Result<Self> {
        M::__current(row).map(Self)
    }
}

/// Adds the columns that are needed to read these.
pub(crate) fn with_sources<M: Waxjack>(columns: impl IntoIterator<Item = &'static str>) -> Vec<&'static str> {
    let mut columns: Vec<_> = columns.into_iter().collect();
    for bound in M::BOUND {
        if columns.contains(&bound.column) {
            columns.extend(bound.sources.iter().map(|(source, _)| *source));
        }
    }
    columns.sort_unstable();
    columns.dedup();

    columns
}

/// Gives a new row its key if the application makes it, because values can be bound to it. The framework does the same
/// after the hook. A key without a type stays, so that sealing the values can refuse it.
pub(crate) fn make_key<M: Waxjack>(draft: &mut Draft<M>) {
    let key = M::META.key;
    let is_needed = M::BOUND
        .iter()
        .flat_map(|bound| bound.sources)
        .any(|(source, _)| *source == key.name());

    if is_needed
        && draft.get(key).is_none()
        && !stored::sets_untyped(draft, key.name())
        && let KeySource::Generated(generated) = M::Key::source()
    {
        draft.set(key, generated);
    }
}

/// Reads what the model has to know before an update can seal its bound values, and locks the row.
///
/// The model can be out of date. If another update has moved the row to another clinic since, a value that is sealed for
/// the old clinic could never be read again. And if this update moves the row, the value that has to move with it is the
/// one in the database.
///
/// Returns whether it had to, and then the row belongs to the active tenant.
pub(crate) async fn catch_up<M: Waxjack>(
    model: &mut M,
    changes: &Changes<M>,
    connection: &Connection,
) -> laravel::Result<bool> {
    let key = M::META.key;
    let Some(unknown) = M::BOUND
        .iter()
        .find(|bound| !bound.is_known(model, changes, key.name()))
    else {
        return Ok(false);
    };
    // Whatever the setting says, because it's about indexes. Here, another update in between would cost the value.
    if transaction::is_checked() && !connection.in_transaction() {
        return Err(NoTransaction::on_bound_update::<M>(unknown.column, connection).into());
    }
    // Before a value that another tenant's keys can't open is read.
    tenant::check_stored(changes, connection).await?;

    // All of them, because two values can be bound to the same column. If only one of them were read with it, the update
    // would take the other one from the model and undo what somebody else has saved. The values that this update sets
    // aren't read, because they needn't be readable.
    let mut columns = with_sources::<M>(M::BOUND.iter().map(|bound| bound.column));
    columns.retain(|column| {
        let mut bound = M::BOUND.iter();
        !bound.any(|bound| bound.column == *column && (bound.is_changed)(model, changes))
    });
    let current: Option<Current<M>> = connection
        .table(M::META.table)
        .select(columns)
        .filter(col(key.name()).eq(changes.old(key).clone()))
        .lock_for_no_key_update()
        .first()
        .await?;
    // Without a row, the update won't find it either.
    let Some(Current(patches)) = current else {
        return Ok(true);
    };
    let changed = changed(model, changes);
    for (column, patch) in patches {
        if !changed.contains(&column) {
            patch(model);
        }
    }

    Ok(true)
}

/// The bound columns that an update changes, and those that they are bound to.
fn changed<M: Waxjack>(model: &M, changes: &Changes<M>) -> Vec<&'static str> {
    let mut changed = Vec::new();
    for bound in M::BOUND {
        for (column, is_changed) in [&(bound.column, bound.is_changed)].into_iter().chain(bound.sources) {
            if is_changed(model, changes) {
                changed.push(*column);
            }
        }
    }

    changed
}

/// Fails if a bound value of a new row can't be read, because it was sealed before the row was complete.
pub(crate) fn check_new<M: Waxjack>(model: &M) -> laravel::Result<()> {
    for bound in M::BOUND {
        (bound.check)(model).context(SealedTooEarly {
            model: M::META.name,
            column: bound.column,
        })?;
    }

    Ok(())
}

#[derive(Debug, Error)]
#[error(
    "`{model}.{column}` is bound to other columns of its row, and the new row has other values there than those that it \
     was sealed for. If `{model}` has a `creating` hook, `before_create(draft)` has to be its last step. The row can't be \
     read any more unless this create is rolled back"
)]
struct SealedTooEarly {
    model: &'static str,
    column: &'static str,
}

/// Fails if an update has left a bound value behind, because the model's own hook doesn't call `before_update`.
pub(crate) fn check_ties<M: Waxjack>(model: &M, changes: &Changes<M>) -> laravel::Result<()> {
    for bound in M::BOUND {
        let is_touched = (bound.is_changed)(model, changes) || bound.is_moved(model, changes);
        if is_touched && !(bound.is_tied)(model)? {
            return Err(Forgotten {
                model: M::META.name,
                column: bound.column,
            }
            .into());
        }
    }

    Ok(())
}

#[derive(Debug, Error)]
#[error(
    "`{model}.{column}` is bound to other columns of its row, and this update has left it sealed for another one. The \
     `updating` hook of `{model}` has to call `before_update(self, changes).await` as its last step. The row can't be \
     read any more unless this update is rolled back"
)]
struct Forgotten {
    model: &'static str,
    column: &'static str,
}
