use std::borrow::Cow;
use std::fmt;

use laravel::db::{Json, Value};
use laravel::model::FillValue;
use laravel::str::{Ulid, Uuid};
use laravel::time::civil::Date;

use crate::bound::Tie;
use crate::{BoundSpec, Ciphered, ColumnSpec, IndexedEnum, Plaintext, RowValue, Sealed};

/// A plain value on its way into an encrypted column.
///
/// A nullable column needs it, because Rust doesn't let this crate teach `Option` to encrypt. Any other encrypted column
/// takes the plain value itself, or for a JSON column the value in a [`Json`](struct@laravel::db::Json).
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
///
/// If a request sends only the fields that change, the field is a `Sometimes`, which tells a field that is missing from an
/// empty one:
///
/// ```
/// # use laravel::model::{Fill, model};
/// # use laravel_waxjack::{Ciphered, Waxjack, secret};
/// # #[model(hooks)]
/// # #[derive(Waxjack)]
/// # pub struct User {
/// #     pub id: i64,
/// #     #[serde(skip)] pub email: Ciphered<String, UserEmail>,
/// #     #[serde(skip)] pub phone: Option<Ciphered<String, UserPhone>>,
/// # }
/// use laravel::validation::Sometimes;
///
/// #[derive(Fill)]
/// #[fills(User)]
/// struct ChangeUser {
///     email: Sometimes<String>,
///     #[fill(skip)]
///     phone: Sometimes<Option<String>>,
/// }
///
/// # async fn change(mut user: User, input: ChangeUser) -> laravel::Result<()> {
/// let mut update = user.update().fill(&input);
/// if let Some(phone) = input.phone.present() {
///     update = update.phone(secret(phone));
/// }
/// update.await?;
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
/// enum, a `&str` or `Cow<str>` for a `String`, a `&[u8]` for a `Vec<u8>`, or the document itself for a `Json`. For a
/// nullable column, `T` is an `Option` and the value can be one too. So a function that takes a `phone` for a nullable
/// column has the parameter `phone: impl IntoPlain<Option<String>>`.
///
/// It isn't meant to be implemented by applications.
#[diagnostic::on_unimplemented(
    message = "a `{Self}` can't be used as a `{T}`",
    label = "expected a value of the column's type, a reference to one, or an `Option` of these if it's nullable"
)]
pub trait IntoPlain<T> {
    #[doc(hidden)]
    fn into_plain(self) -> T;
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

/// The ways to give a value for a column, and for a nullable one.
///
/// Each type has its own implementations. One for every `Option` could overlap with that for a JSON document, which can
/// be of any type.
macro_rules! into_plain {
    ($([$($generics:tt)*] $given:ty => $plain:ty, |$value:ident| $convert:expr;)+) => {$(
        impl<$($generics)*> IntoPlain<$plain> for $given {
            fn into_plain(self) -> $plain {
                let $value = self;

                $convert
            }
        }

        impl<$($generics)*> IntoPlain<Option<$plain>> for $given {
            fn into_plain(self) -> Option<$plain> {
                Some(self.into_plain())
            }
        }

        impl<$($generics)*> IntoPlain<Option<$plain>> for Option<$given> {
            fn into_plain(self) -> Option<$plain> {
                self.map(IntoPlain::into_plain)
            }
        }
    )+};
}

/// The same for a reference to an `Option`.
macro_rules! from_optional {
    ($([$($generics:tt)*] $given:ty => $plain:ty;)+) => {$(
        impl<$($generics)*> IntoPlain<Option<$plain>> for &Option<$given> {
            fn into_plain(self) -> Option<$plain> {
                self.as_ref().map(IntoPlain::into_plain)
            }
        }
    )+};
}

/// Lets the plain value itself fill a column that isn't nullable.
macro_rules! fill_itself {
    ($([$($generics:tt)*] $given:ty => $plain:ty;)+) => {$(
        fill_itself!(@column Ciphered [$($generics)*] $given => $plain);
        fill_itself!(@column Sealed [$($generics)*] $given => $plain);
    )+};
    (@column $column:ident [$($generics:tt)*] $given:ty => $plain:ty) => {
        impl<$($generics)* S: ColumnSpec<Value = $plain>> FillValue<$column<$plain, S>> for $given
        where
            $plain: Plaintext,
        {
            fn fill(self) -> impl Future<Output = laravel::Result<$column<$plain, S>>> + Send + 'static {
                let value: $plain = self.into_plain();

                async move { $column::new(value) }
            }
        }
    };
}

macro_rules! plain_values {
    ($($type:ty)+) => {$(
        into_plain! {
            [] $type => $type, |value| value;
            [] &$type => $type, |value| value.clone();
        }

        from_optional!([] $type => $type;);

        fill_itself! {
            [] $type => $type;
            [] &$type => $type;
        }
    )+};
}

plain_values!(String Vec<u8> f64 bool i8 i16 i32 i64 u8 u16 u32);

into_plain! {
    [] &str => String, |value| value.to_owned();
    [] Cow<'_, str> => String, |value| value.into_owned();
    [] &[u8] => Vec<u8>, |value| value.to_owned();
    [T: Clone] Json<T> => Json<T>, |value| value;
    [T: Clone] &Json<T> => Json<T>, |value| value.clone();
    [T: Clone] T => Json<T>, |value| Json(value);
    [T: Clone] &T => Json<T>, |value| Json(value.clone());
}

from_optional! {
    [T: Clone] Json<T> => Json<T>;
    [T: Clone] T => Json<T>;
}

// A document needs `Json` around it here, because the framework already lets every type fill itself.
fill_itself! {
    [] &str => String;
    [] Cow<'_, str> => String;
    [] &[u8] => Vec<u8>;
    [T: Clone,] Json<T> => Json<T>;
    [T: Clone,] &Json<T> => Json<T>;
}

// Columns that aren't encrypted can have these. A compound index can cover some of them and a value can be bound to all of
// them, so a search and `for_row` take them.
macro_rules! plain_keys {
    ($($type:ty)+) => {$(
        into_plain! {
            [] $type => $type, |value| value;
            [] &$type => $type, |value| *value;
        }

        from_optional!([] $type => $type;);
    )+};
}

plain_keys!(Date Ulid Uuid u64 usize);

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

impl<E: IndexedEnum> IntoPlain<Self> for Option<E>
where
    for<'a> &'a E: Into<Value<'a>>,
{
    fn into_plain(self) -> Self {
        self
    }
}
