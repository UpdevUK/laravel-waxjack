//! Validates the input of a request with blind indexes.

use std::fmt;

use laravel::db::{Builder, Condition, IntoCondition, Value};
use laravel::str::{Ulid, Uuid};
use laravel::time::civil::Date;
use laravel::validation::{Field, InputValue, Message, Rule, RuleError, ValidationRule};
use serde::de::DeserializeOwned;

use crate::search::Found;
use crate::{BlindIndex, IndexKind, IndexedEnum, Plaintext, SearchValue, Waxjack};

/// The validation rule that no row has the value yet, such as an email address that nobody else has registered.
///
/// It does for an encrypted column what the framework's `unique` does for any other column. In PHP, it's
/// `Rule::encryptedUnique(User::class, 'email_index')`.
///
/// ```
/// use laravel::prelude::*;
/// # use laravel::http::Request;
/// use laravel::validation::{Rule, Rules};
/// use laravel_waxjack::EncryptedUnique;
/// # use laravel::model::model;
/// # use laravel_waxjack::{Ciphered, Waxjack};
/// # #[model(hooks)]
/// # #[derive(Waxjack)]
/// # pub struct User {
/// #     pub id: i64,
/// #     pub team_id: i64,
/// #     #[serde(skip)] #[blind_index(email_index(lowercase))] pub email: Ciphered<String, UserEmail>,
/// # }
///
/// #[laravel::input]
/// #[validate(anyone)]
/// pub struct Register {
///     #[validate(bail, required, email, EncryptedUnique::new(User::email_index), label = "email address")]
///     email: String,
/// }
///
/// // An update leaves out the row that it changes. The rules for that need the request.
/// #[laravel::input]
/// #[validate(anyone, rules = Self::rules)]
/// pub struct UpdateUser {
///     #[validate(bail, required, email)]
///     email: String,
/// }
///
/// impl UpdateUser {
///     async fn rules(&self, request: &Request, rules: Rules) -> laravel::Result<Rules> {
///         let user: User = request.model("user").await?;
///         let is_free = EncryptedUnique::new(User::email_index)
///             .ignore_model(&user)
///             .filter(User::team_id.eq(user.team_id));
///
///         Ok(rules.field("email", [Rule::custom(is_free)]))
///     }
/// }
/// ```
///
/// The rule compares decrypted values, so it's right for a [`Checked`](crate::Checked) index too. It takes the same
/// values as a search with [`BlindIndex`] does, and says how to write them for an index over several columns
/// [below](#indexes-over-several-columns). A value of another type, such as a number for a text column, makes the input
/// invalid.
///
/// With a slow index, each check takes tens of milliseconds and 32 MiB of memory. Put cheap rules in front of it with `bail`,
/// and limit a list with `max_items` before `each(..)`.
///
/// # A check, not a guarantee
///
/// Two requests can both find a value free and then both save it. The framework's rule has the same gap, and there a
/// unique index of the table closes it. That doesn't work for the encrypted column, which has another ciphertext
/// every time, but it does for the index table:
///
/// ```sql
/// CREATE UNIQUE INDEX users_email_unique ON blind_indexes (value)
///     WHERE indexable_type = 'user' AND name = 'email_index'
/// ```
///
/// The type is the model's name in snake case, or the one from `#[model(morph = "..")]`. The second save then fails with a
/// database error. This has conditions:
///
/// - The database is PostgreSQL or SQLite. MySQL and MariaDB have no unique index over a part of a table. Don't imitate one
///   there: saving a row would then change the index row of the other one instead of failing.
/// - The index is [`Exact`](crate::Exact). With fewer bits, different values can have the same hash.
/// - All rows are indexed under the current key. While a key is being replaced, a value has two hashes.
/// - Index rows can be out of date after writes that the index doesn't follow, and then block a value that is free until
///   [`sync()`](crate::sync()) has run.
///
/// # Rows that can't be read
///
/// If no row has the value, but one with the same hash can't be decrypted, the rule fails with a server error. The row
/// might have the value, and "free" would be a guess.
///
/// # Indexes over several columns
///
/// The field holds a list with a value for each column, in the order of `columns(..)`, or an object with the names of the
/// columns. `null` stands for NULL.
///
/// ```
/// # use laravel::prelude::*;
/// # use laravel::model::model;
/// # use laravel_waxjack::{Ciphered, EncryptedUnique, Waxjack};
/// #[model(hooks)]
/// #[derive(Waxjack)]
/// #[blind_index(name_and_town(columns(last_name(lowercase), town)))]
/// pub struct Patient {
///     pub id: i64,
///     #[serde(skip)]
///     pub last_name: Ciphered<String, PatientLastName>,
///     pub town: Option<String>,
/// }
///
/// #[laravel::input]
/// pub struct Person {
///     last_name: String,
///     town: Option<String>,
/// }
///
/// #[laravel::input]
/// #[validate(anyone)]
/// pub struct Admit {
///     #[validate(required, EncryptedUnique::new(Patient::name_and_town))]
///     person: Person,
/// }
/// ```
pub struct EncryptedUnique<M: Waxjack, V, K> {
    rows: Rows<M, V, K>,
    ignored: Option<M::Key>,
}

/// The validation rule that a row has the value, such as the email address of an account that is to get an invitation.
///
/// It does for an encrypted column what the framework's `exists` does for any other column. In PHP, it's
/// `Rule::encryptedExists(User::class, 'email_index')`.
///
/// ```
/// use laravel::prelude::*;
/// use laravel_waxjack::EncryptedExists;
/// # use laravel::model::model;
/// # use laravel_waxjack::{Ciphered, Waxjack};
/// # #[model(hooks)]
/// # #[derive(Waxjack)]
/// # pub struct User {
/// #     pub id: i64,
/// #     pub active: bool,
/// #     #[serde(skip)] #[blind_index(email_index(lowercase))] pub email: Ciphered<String, UserEmail>,
/// # }
///
/// #[laravel::input]
/// #[validate(anyone)]
/// pub struct Invite {
///     #[validate(bail, required, max_items(20), each(email, EncryptedExists::new(User::email_index).filter(User::active.eq(true))))]
///     emails: Vec<String>,
/// }
/// ```
///
/// The values that it takes, and what it costs, are the same as for [`EncryptedUnique`]. A row with the same hash that
/// can't be decrypted is reported and doesn't count.
///
/// Like the framework's rule, it tells whoever sends the request whether a value is in the table. Keep it away from forms
/// where that is a secret, such as a login.
pub struct EncryptedExists<M: Waxjack, V, K> {
    rows: Rows<M, V, K>,
}

/// The rows that a rule looks at.
struct Rows<M: Waxjack, V, K> {
    index: BlindIndex<M, V, K>,
    filters: Vec<Condition>,
}

impl<M: Waxjack, V, K> EncryptedUnique<M, V, K> {
    /// The rule for the columns of an index.
    pub const fn new(index: BlindIndex<M, V, K>) -> Self {
        Self {
            rows: Rows::new(index),
            ignored: None,
        }
    }

    /// Leaves out the row with this key. `None` leaves out no row.
    ///
    /// To find the row by another column, use [`filter`](Self::filter), as in `filter(User::uuid.ne(uuid))`.
    #[must_use]
    pub fn ignore(mut self, key: impl Into<Option<M::Key>>) -> Self {
        self.ignored = key.into();
        self
    }

    /// Leaves out the row of a model, such as the one that the request updates.
    #[must_use]
    pub fn ignore_model(self, model: &M) -> Self {
        self.ignore(M::META.key.get(model).clone())
    }

    /// Looks only at the rows that meet a condition, such as those of one team. With several calls, a row has to meet all
    /// of the conditions. `None` adds nothing.
    #[must_use]
    pub fn filter(mut self, condition: impl IntoCondition) -> Self {
        self.rows.filters.extend(condition.into_condition());
        self
    }
}

impl<M: Waxjack, V, K> EncryptedExists<M, V, K> {
    /// The rule for the columns of an index.
    pub const fn new(index: BlindIndex<M, V, K>) -> Self {
        Self { rows: Rows::new(index) }
    }

    /// Looks only at the rows that meet a condition, such as those of active users. With several calls, a row has to meet
    /// all of the conditions. `None` adds nothing.
    #[must_use]
    pub fn filter(mut self, condition: impl IntoCondition) -> Self {
        self.rows.filters.extend(condition.into_condition());
        self
    }
}

impl<M: Waxjack, V: FromInput + SearchValue<V> + 'static, K: IndexKind> ValidationRule for EncryptedUnique<M, V, K> {
    async fn validate(&self, field: &Field<'_>) -> Result<(), RuleError> {
        let ignored = self.ignored.clone().map(|key| M::META.key.expr().ne(key));

        match self.rows.find(field, ignored).await? {
            // The framework's own words, so that they have its translation.
            Found::Match => Err(field.reject("The :attribute has already been taken.")),
            Found::Nothing { unreadable } => unreadable.into_iter().next().map_or(Ok(()), |(key, error)| {
                Err(RuleError::Failed(error.context(format!(
                    "`{}` {key} might have the value that `{:?}` was asked for, but can't be read",
                    M::META.name,
                    self.rows.index,
                ))))
            }),
        }
    }
}

impl<M: Waxjack, V: FromInput + SearchValue<V> + 'static, K: IndexKind> ValidationRule for EncryptedExists<M, V, K> {
    async fn validate(&self, field: &Field<'_>) -> Result<(), RuleError> {
        match self.rows.find(field, None).await? {
            Found::Match => Ok(()),
            Found::Nothing { unreadable } => {
                for (key, error) in unreadable {
                    crate::search::report::<M>(&key, error);
                }

                Err(field.reject("The selected :attribute is invalid."))
            }
        }
    }
}

impl<M: Waxjack, V, K> Rows<M, V, K> {
    const fn new(index: BlindIndex<M, V, K>) -> Self {
        Self {
            index,
            filters: Vec::new(),
        }
    }
}

impl<M: Waxjack, V: FromInput + SearchValue<V> + 'static, K: IndexKind> Rows<M, V, K> {
    /// Looks for the value of a field.
    fn find(
        &self,
        field: &Field<'_>,
        condition: Option<Condition>,
    ) -> impl Future<Output = Result<Found<M>, RuleError>> + Send + 'static {
        let query = self
            .filters
            .iter()
            .cloned()
            .chain(condition)
            .fold(M::__query(), Builder::filter);
        // The framework only calls a rule for a field that has a value.
        let value = field.value.map(|input| V::from_input(input, &self.index.columns()));
        let found = match value {
            Some(Ok(value)) => Ok(self.index.find(query, value)),
            Some(Err(message)) => Err(field.reject(message)),
            None => Err(field.reject(NOT_READ)),
        };

        async move { Ok(found?.await?) }
    }
}

macro_rules! rules {
    ($($rule:ident)+) => {$(
        impl<M: Waxjack, V: FromInput + SearchValue<V> + 'static, K: IndexKind> From<$rule<M, V, K>> for Rule {
            fn from(rule: $rule<M, V, K>) -> Self {
                Self::custom(rule)
            }
        }

        impl<M: Waxjack, V, K> fmt::Debug for $rule<M, V, K> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_tuple(stringify!($rule)).field(&self.rows.index).finish()
            }
        }
    )+};
}

rules!(EncryptedUnique EncryptedExists);

/// What the framework says about input that has the wrong shape.
const NOT_READ: &str = "The :attribute field is invalid.";

/// Reads the value of a column, or of several columns, from the input of a request.
#[doc(hidden)]
pub trait FromInput: Sized + Send {
    /// `columns` are the names of the columns, in the order of the index.
    fn from_input(input: &InputValue, columns: &[&str]) -> Result<Self, Message>;
}

/// Reads the value of one of the columns of an index.
#[doc(hidden)]
pub trait FromPart: Sized {
    fn from_part(input: Option<&InputValue>) -> Result<Self, Message>;
}

impl<T: Plaintext + FromPart> FromInput for T {
    fn from_input(input: &InputValue, _: &[&str]) -> Result<Self, Message> {
        T::from_part(Some(input))
    }
}

fn deserialize<T: DeserializeOwned>(input: Option<&InputValue>) -> Result<T, Message> {
    input.ok_or_else(|| Message::new(NOT_READ))?.deserialize()
}

macro_rules! from_part {
    ($($type:ty)+) => {$(
        impl FromPart for $type {
            fn from_part(input: Option<&InputValue>) -> Result<Self, Message> {
                deserialize(input)
            }
        }
    )+};
}

from_part!(String bool f64 i8 i16 i32 i64 u8 u16 u32 Date Uuid Ulid);

impl FromPart for Vec<u8> {
    fn from_part(input: Option<&InputValue>) -> Result<Self, Message> {
        deserialize(input).map(String::into_bytes)
    }
}

impl<E: IndexedEnum + DeserializeOwned> FromPart for E
where
    for<'a> &'a E: Into<Value<'a>>,
{
    fn from_part(input: Option<&InputValue>) -> Result<Self, Message> {
        deserialize(input)
    }
}

impl<T: FromPart> FromPart for Option<T> {
    fn from_part(input: Option<&InputValue>) -> Result<Self, Message> {
        input
            .filter(|input| !input.is_null())
            .map(|input| T::from_part(Some(input)))
            .transpose()
    }
}

macro_rules! tuples {
    ($($type:ident $position:tt,)*) => {
        tuples!(@each [] $($type $position,)*);
    };
    (@each [$($done:tt)*]) => {};
    (@each [$($done:tt)*] $type:ident $position:tt, $($rest:tt)*) => {
        tuples!(@tuple $($done)* $type $position,);
        tuples!(@each [$($done)* $type $position,] $($rest)*);
    };
    (@tuple $($type:ident $position:tt,)*) => {
        impl<$($type: FromPart + Send),*> FromInput for ($($type,)*) {
            fn from_input(input: &InputValue, columns: &[&str]) -> Result<Self, Message> {
                let part = |position: usize| match input.as_array() {
                    Some(list) => list.get(position),
                    None => input.get(columns[position]),
                };
                let is_complete = input
                    .as_array()
                    .map_or_else(|| input.as_object().is_some(), |list| list.len() == columns.len());
                if !is_complete {
                    return Err(Message::new(NOT_READ));
                }

                Ok(($($type::from_part(part($position))?,)*))
            }
        }
    };
}

tuples! {
    T1 0, T2 1, T3 2, T4 3, T5 4, T6 5, T7 6, T8 7, T9 8, T10 9, T11 10, T12 11, T13 12, T14 13, T15 14, T16 15,
}
