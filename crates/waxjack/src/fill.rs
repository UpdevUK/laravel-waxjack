use std::borrow::Cow;
use std::fmt;

use laravel::db::Value;
use laravel::model::FillValue;
use laravel::str::{Ulid, Uuid};
use laravel::time::civil::Date;

use crate::bound::Tie;
use crate::plaintext::Closed;
use crate::{BoundSpec, Ciphered, ColumnSpec, IndexedEnum, Plaintext, RowValue, Sealed};

/// A plain value on its way into an encrypted column.
///
/// A nullable column needs it, because Rust doesn't let this crate teach `Option` to encrypt. Any other encrypted column
/// takes the plain value itself.
///
/// ```
/// # use laravel::model::{create, model};
/// # use laravel_waxjack::{Ciphered, Waxjack};
/// use laravel_waxjack::secret;
///
/// # #[model(hooks)]
/// # #[derive(Waxjack)]
/// # pub struct User {
/// #     pub id: i64,
/// #     #[serde(skip)] pub email: Ciphered<String, UserEmail>,
/// #     #[serde(skip)] pub phone: Option<Ciphered<String, UserPhone>>,
/// # }
/// # async fn register(phone: Option<String>) -> laravel::Result<()> {
/// create!(User { email: "rob@example.com", phone: secret("01632 960001") }).await?;
/// create!(User { email: "ann@example.com", phone: secret(&phone) }).await?;
/// create!(User { email: "zoe@example.com", phone: None }).await?;
/// # Ok(())
/// # }
/// ```
///
/// So a form or another struct that fills the model leaves a nullable encrypted column out, and the handler adds it:
///
/// ```
/// # use laravel::model::{Fill, create, model};
/// # use laravel_waxjack::{Ciphered, Waxjack, secret};
/// # #[model(hooks)]
/// # #[derive(Waxjack)]
/// # pub struct User {
/// #     pub id: i64,
/// #     #[serde(skip)] pub email: Ciphered<String, UserEmail>,
/// #     #[serde(skip)] pub phone: Option<Ciphered<String, UserPhone>>,
/// # }
/// #[derive(Fill)]
/// #[fills(User)]
/// struct Register {
///     email: String,
///     #[fill(skip)]
///     phone: Option<String>,
/// }
///
/// # async fn register(input: Register) -> laravel::Result<()> {
/// create!(User { phone: secret(&input.phone), ..&input }).await?;
/// # Ok(())
/// # }
/// ```
pub fn secret<V>(value: V) -> Secret<V> {
    Secret(value)
}

/// What [`secret`] returns.
#[derive(Clone, Copy)]
pub struct Secret<V>(V);

impl<V> Secret<V> {
    /// Seals the value for one row, if the column is bound to other columns with `#[encrypted(bind = "..")]`.
    ///
    /// `create!` and `update!` find the row by themselves. `insert`, `upsert` and updates with a query need the values of
    /// those columns, because nothing else tells them which row the value goes to:
    ///
    /// ```
    /// # use laravel::model::{model, row};
    /// # use laravel_waxjack::{Ciphered, Waxjack, secret};
    /// #[model(hooks)]
    /// #[derive(Waxjack)]
    /// pub struct Patient {
    ///     pub id: i64,
    ///     pub clinic: String,
    ///     #[serde(skip)]
    ///     #[encrypted(bind(clinic, id))]
    ///     pub note: Ciphered<String, PatientNote>,
    /// }
    ///
    /// # async fn import() -> laravel::Result<()> {
    /// Patient::insert([row!(Patient { id: 7, clinic: "north", note: secret("calm").for_row(("north", 7)) })]).await?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// Such a value can't be read in any other row. `create!` and `update!` refuse one that belongs to another. The other
    /// writes can't tell. They refuse a value from a model, but `values!` with a reference to one, as in
    /// `values! { note: &patient.note }`, copies its ciphertext as it is.
    pub fn for_row<R>(self, row: R) -> SecretForRow<V, R> {
        SecretForRow { value: self.0, row }
    }
}

/// What [`Secret::for_row`] returns.
#[derive(Clone, Copy)]
pub struct SecretForRow<V, R> {
    value: V,
    row: R,
}

impl<V, R> fmt::Debug for SecretForRow<V, R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretForRow(..)")
    }
}

impl<V> fmt::Debug for Secret<V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(..)")
    }
}

/// A value that [`secret`] and a search accept for a column that holds a `T`: a `T`, a reference to one unless it's an
/// enum, a `&str` or `Cow<str>` for a `String`, or a `&[u8]` for a `Vec<u8>`. For a nullable column, `T` is an `Option`
/// and the value can be one too.
///
/// Only this crate implements it.
#[diagnostic::on_unimplemented(
    message = "a `{Self}` can't be used as a `{T}`",
    label = "expected a value of the column's type, a reference to one, or an `Option` of these if it's nullable"
)]
pub trait IntoPlain<T>: Closed {
    #[doc(hidden)]
    fn into_plain(self) -> T;
}

impl<V: Closed> Closed for Option<V> {}

impl<'a, V> Closed for &'a Option<V> where &'a V: Closed {}

impl<T, V: IntoPlain<T>> IntoPlain<Option<T>> for Option<V> {
    fn into_plain(self) -> Option<T> {
        self.map(V::into_plain)
    }
}

impl<'a, T, V> IntoPlain<Option<T>> for &'a Option<V>
where
    &'a V: IntoPlain<T>,
{
    fn into_plain(self) -> Option<T> {
        self.as_ref().map(IntoPlain::into_plain)
    }
}

macro_rules! fill {
    ($($column:ident)+) => {$(
        impl<V: IntoPlain<T> + Send, T: Plaintext, S: ColumnSpec<Value = T>> FillValue<$column<T, S>> for Secret<V> {
            fn fill(self) -> impl Future<Output = laravel::Result<$column<T, S>>> + Send + 'static {
                let value = self.0.into_plain();

                async move { $column::new(value) }
            }
        }

        impl<V, T: Plaintext, S: ColumnSpec<Value = T>> FillValue<Option<$column<T, S>>> for Secret<V>
        where
            V: IntoPlain<Option<T>> + Send,
        {
            fn fill(self) -> impl Future<Output = laravel::Result<Option<$column<T, S>>>> + Send + 'static {
                let value: Option<T> = self.0.into_plain();

                async move { value.map($column::new).transpose() }
            }
        }

        impl<V, R, T: Plaintext, S: BoundSpec<Value = T>> FillValue<$column<T, S>> for SecretForRow<V, R>
        where
            V: IntoPlain<T> + Send,
            R: RowValue<S::Row> + Send,
        {
            fn fill(self) -> impl Future<Output = laravel::Result<$column<T, S>>> + Send + 'static {
                let (value, sources) = (self.value.into_plain(), self.row.into_values());

                async move { $column::seal_with(value, Tie::Ready(S::FIELD.aad(&sources?)?)) }
            }
        }

        impl<V, R, T: Plaintext, S: BoundSpec<Value = T>> FillValue<Option<$column<T, S>>> for SecretForRow<V, R>
        where
            V: IntoPlain<Option<T>> + Send,
            R: RowValue<S::Row> + Send,
        {
            fn fill(self) -> impl Future<Output = laravel::Result<Option<$column<T, S>>>> + Send + 'static {
                let value: Option<T> = self.value.into_plain();
                let sources = self.row.into_values();

                async move {
                    value
                        .map(|value| $column::seal_with(value, Tie::Ready(S::FIELD.aad(&sources?)?)))
                        .transpose()
                }
            }
        }
    )+};
}

fill!(Ciphered Sealed);

// One by one: an implementation for every `T` could overlap with those for references and for `Option`, and the
// framework already lets every type fill itself.
macro_rules! plain_values {
    ($($given:ty => $plain:ty, |$value:ident| $convert:expr;)+) => {$(
        impl Closed for $given {}

        impl IntoPlain<$plain> for $given {
            fn into_plain(self) -> $plain {
                let $value = self;
                $convert
            }
        }

        impl IntoPlain<Option<$plain>> for $given {
            fn into_plain(self) -> Option<$plain> {
                Some(self.into_plain())
            }
        }

        plain_values!(@fill Ciphered, $given => $plain);
        plain_values!(@fill Sealed, $given => $plain);
    )+};
    (@fill $column:ident, $given:ty => $plain:ty) => {
        impl<S: ColumnSpec<Value = $plain>> FillValue<$column<$plain, S>> for $given {
            fn fill(self) -> impl Future<Output = laravel::Result<$column<$plain, S>>> + Send + 'static {
                let value: $plain = self.into_plain();

                async move { $column::new(value) }
            }
        }
    };
    ($($type:ty)+) => {$(
        plain_values! {
            $type => $type, |value| value;
            &$type => $type, |value| value.clone();
        }
    )+};
}

plain_values!(String Vec<u8> f64 bool i8 i16 i32 i64 u8 u16 u32);
// Columns that aren't encrypted can have these. A compound index can cover some of them and a value can be bound to all of
// them, so a search and `for_row` take them.
macro_rules! plain_keys {
    ($($type:ty)+) => {$(
        impl Closed for $type {}

        impl Closed for &$type {}

        impl IntoPlain<$type> for $type {
            fn into_plain(self) -> $type {
                self
            }
        }

        impl IntoPlain<$type> for &$type {
            fn into_plain(self) -> $type {
                *self
            }
        }

        impl IntoPlain<Option<$type>> for $type {
            fn into_plain(self) -> Option<$type> {
                Some(self)
            }
        }

        impl IntoPlain<Option<$type>> for &$type {
            fn into_plain(self) -> Option<$type> {
                Some(*self)
            }
        }
    )+};
}

plain_keys!(Date Ulid Uuid u64 usize);

plain_values! {
    &str => String, |value| value.to_owned();
    Cow<'_, str> => String, |value| value.into_owned();
    &[u8] => Vec<u8>, |value| value.to_owned();
}

impl<E: IndexedEnum> Closed for E where for<'a> &'a E: Into<Value<'a>> {}

impl<E: IndexedEnum> IntoPlain<E> for E
where
    for<'a> &'a E: Into<Value<'a>>,
{
    fn into_plain(self) -> E {
        self
    }
}

impl<E: IndexedEnum> IntoPlain<Option<E>> for E
where
    for<'a> &'a E: Into<Value<'a>>,
{
    fn into_plain(self) -> Option<E> {
        Some(self)
    }
}
