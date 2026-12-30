//! Validates the input of a request with blind indexes.

use std::fmt;

use laravel::db::{Builder, Condition, IntoCondition, Value};
use laravel::lang;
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
/// The rule finds rows through their index, so call [`sync()`](crate::sync()) after an import or a change with a query. A row
/// without an up-to-date index doesn't count.
///
/// The rule compares decrypted values, so it's right for a [`Checked`](crate::Checked) index too. It takes the same
/// values as a search with [`BlindIndex`] does, and says how to write them for an index over several columns
/// [below](#indexes-over-several-columns). A value of another type, such as a number for a text column, makes the input
/// invalid.
///
/// **Start with `bail`.** With a slow index, each check takes tens of milliseconds and 32 MiB of memory. The framework skips
/// its own `unique` once another rule has failed. It can't do that for a rule from a package, so without `bail` this one
/// also runs for input that is refused already, and for each item of a list that is too long. A list needs a `bail` of its
/// own, as in `bail, max_items(20), each(bail, email, ..)`.
///
/// `#[transform(..)]` works as usual on a field that holds a text. The default of a query parameter isn't checked.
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
/// database error. **Let that error leave the transaction of the save**, and look at it outside:
///
/// ```
/// # use laravel::db;
/// # use laravel::model::{create, model};
/// # use laravel_waxjack::{Ciphered, Waxjack};
/// # #[model(hooks)]
/// # #[derive(Waxjack)]
/// # pub struct User { pub id: i64, #[serde(skip)] #[blind_index(email_index)] pub email: Ciphered<String, UserEmail> }
/// # async fn register(email: &str) -> laravel::Result<Option<User>> {
/// match db::transaction(async |_| create!(User { email }).await).await {
///     Ok(user) => Ok(Some(user)),
///     Err(error) if db::is_unique_violation(&error) => Ok(None),
///     Err(error) => Err(error),
/// }
/// # }
/// ```
///
/// The row is written before its index row. If the transaction goes on after an `update!` with such an error, SQLite saves
/// the row all the same. Inside another transaction, give the one save a `db::transaction` of its own, as above.
///
/// The unique index has conditions:
///
/// - The database is PostgreSQL or SQLite. MySQL and MariaDB have no unique index over a part of a table. Don't imitate one
///   there: saving a row would then change the index row of the other one instead of failing.
/// - The index is [`Exact`](crate::Exact). With fewer bits, different values can have the same hash.
/// - All rows are indexed under the current key. While a key is being replaced, a value has two hashes.
/// - Index rows can be out of date after writes that the index doesn't follow, and then block a value that is free until
///   [`sync()`](crate::sync()) has run. After a delete with a query or through a foreign key, that takes the models, read
///   before the delete.
///
/// # Rows that can't be read
///
/// If no row has the value, but one with the same hash can't be decrypted, the rule fails with a server error. The row
/// might have the value, and "free" would be a guess.
///
/// If each [tenant](crate::for_tenant) has keys of its own, the rows of the others can't be decrypted. An index with less
/// than 64 bits finds them by chance, and one whose keys all tenants share finds each of them. So add a filter for the
/// tenant then.
///
/// # Indexes over several columns
///
/// The field holds a list with a value for each column, in the order of `columns(..)`, or an object with the names that the
/// columns have in the database. `null` stands for NULL.
///
/// An object needs all of these keys, or the rule refuses it and writes a warning to the log. Otherwise a value could go
/// unchecked because the request calls it something else. If it does, for example because of
/// `#[serde(rename_all = "camelCase")]`, or if the request may leave a value out, name the keys with [`keys`](Self::keys).
///
/// The rule sees the values inside a list or an object as they were sent, before any `#[transform(..)]`. Give the index a
/// step such as `lowercase` instead.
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
/// #[serde(rename_all = "camelCase")]
/// pub struct Person {
///     last_name: String,
///     town: Option<String>,
/// }
///
/// #[laravel::input]
/// #[validate(anyone)]
/// pub struct Admit {
///     #[validate(bail, required, EncryptedUnique::new(Patient::name_and_town).keys(["lastName", "town"]))]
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
///     #[validate(
///         bail,
///         required,
///         max_items(20),
///         each(bail, email, EncryptedExists::new(User::email_index).filter(User::active.eq(true))),
///     )]
///     emails: Vec<String>,
/// }
/// ```
///
/// The values that it takes, the rows that it finds and what it costs are the same as for [`EncryptedUnique`], so start with
/// `bail` here too. A row with the same hash that can't be decrypted is reported and doesn't count.
///
/// Like the framework's rule, it tells whoever sends the request whether a value is in the table. Keep it away from forms
/// where that is a secret, such as a login.
pub struct EncryptedExists<M: Waxjack, V, K> {
    rows: Rows<M, V, K>,
}

impl<M: Waxjack, V, K> Clone for EncryptedUnique<M, V, K> {
    fn clone(&self) -> Self {
        Self {
            rows: self.rows.clone(),
            ignored: self.ignored.clone(),
        }
    }
}

impl<M: Waxjack, V, K> Clone for EncryptedExists<M, V, K> {
    fn clone(&self) -> Self {
        Self {
            rows: self.rows.clone(),
        }
    }
}

/// The rows that a rule looks at.
struct Rows<M: Waxjack, V, K> {
    index: BlindIndex<M, V, K>,
    filters: Vec<Condition>,
    /// What an object calls the columns, if the rule says so.
    keys: Option<Vec<&'static str>>,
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
    /// To leave it out by another column, use [`filter`](Self::filter), as in `filter(User::uuid.is_distinct_from(uuid))`. A
    /// filter with `ne` would leave out the rows with NULL as well.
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
        // The framework only calls a rule without a value for a query parameter that has a default.
        let Some(input) = field.value else {
            return Ok(());
        };
        let ignored = self.ignored.clone().map(|key| M::META.key.expr().ne(key));

        match self.rows.find(field, input, ignored).await? {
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
        let Some(input) = field.value else {
            return Ok(());
        };

        match self.rows.find(field, input, None).await? {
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

impl<M: Waxjack, V, K> Clone for Rows<M, V, K> {
    fn clone(&self) -> Self {
        Self {
            index: self.index,
            filters: self.filters.clone(),
            keys: self.keys.clone(),
        }
    }
}

impl<M: Waxjack, V, K> Rows<M, V, K> {
    const fn new(index: BlindIndex<M, V, K>) -> Self {
        Self {
            index,
            filters: Vec::new(),
            keys: None,
        }
    }
}

impl<M: Waxjack, V: FromInput + SearchValue<V> + 'static, K: IndexKind> Rows<M, V, K> {
    /// Looks for the value of a field.
    fn find(
        &self,
        field: &Field<'_>,
        input: &InputValue,
        condition: Option<Condition>,
    ) -> impl Future<Output = Result<Found<M>, RuleError>> + Send + 'static {
        let query = self
            .filters
            .iter()
            .cloned()
            .chain(condition)
            .fold(M::__query(), Builder::filter);
        let found = self.value(field, input).map(|value| self.index.find(query, value));

        async move { Ok(found?.await?) }
    }

    fn value(&self, field: &Field<'_>, input: &InputValue) -> Result<V, RuleError> {
        let columns = self.index.columns();
        let keys = self.keys.as_deref().unwrap_or(&columns);
        if keys.len() != columns.len() {
            return Err(RuleError::Failed(laravel::Error::msg(format!(
                "`keys` of a rule for `{:?}` needs a name for each of the columns {columns:?}, and has {keys:?}",
                self.index,
            ))));
        }

        V::from_input(input, keys, self.keys.is_some()).map_err(|error| {
            if let Unread::Missing(key) = &error {
                tracing::warn!(
                    "`{}` has no `{key}`, so the rule for `{:?}` refuses it. If the request can leave it out, or has another \
                     name for it, add `keys([..])` to the rule",
                    field.name,
                    self.index,
                );
            }

            match error {
                Unread::Type(message) => field.reject(message),
                // The rule's own message says something else, such as that the value is taken.
                Unread::Shape | Unread::Missing(_) => {
                    RuleError::invalid(lang::get!("The :attribute field is invalid.", attribute = field.label()))
                }
            }
        })
    }
}

macro_rules! rules {
    ($($rule:ident)+) => {$(
        impl<M: Waxjack, V: FromInput + SearchValue<V> + 'static, K: IndexKind> From<$rule<M, V, K>> for Rule {
            fn from(rule: $rule<M, V, K>) -> Self {
                Self::custom(rule)
            }
        }

        impl<M: Waxjack, V, K> $rule<M, V, K> {
            /// What an object in the input calls the columns of the index, in the order of `columns(..)`. See
            /// [`EncryptedUnique`](EncryptedUnique#indexes-over-several-columns).
            ///
            /// With this, a key can be missing if its column is nullable, and then stands for NULL.
            #[must_use]
            pub fn keys(mut self, keys: impl IntoIterator<Item = &'static str>) -> Self {
                self.rows.keys = Some(keys.into_iter().collect());
                self
            }
        }

        impl<M: Waxjack, V: FromInput + SearchValue<V> + 'static, K: IndexKind> $rule<M, V, K> {
            /// Sets the message. Input of another type keeps the framework's message about that. It's the last call, because it
            /// makes a [`Rule`].
            pub fn message(self, message: impl Into<String>) -> Rule {
                Rule::from(self).message(message)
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

/// Why the input has no value for an index.
#[doc(hidden)]
#[derive(Debug)]
pub enum Unread {
    /// It has another type.
    Type(Message),
    /// It's no list or object with a value for each column.
    Shape,
    /// An object lacks this key, and nobody has said that it may.
    Missing(String),
}

/// Reads the value of a column, or of several columns, from the input of a request.
#[doc(hidden)]
#[diagnostic::on_unimplemented(
    message = "a validation rule can't read a `{Self}` from the input of a request",
    label = "this index can't be used in a rule",
    note = "in a generic function, add `where EncryptedUnique<M, V, K>: Into<Rule>`, or the same with `EncryptedExists`"
)]
pub trait FromInput: Sized + Send {
    /// `keys` are what an object calls the columns, in the order of the index.
    fn from_input(input: &InputValue, keys: &[&str], can_lack_keys: bool) -> Result<Self, Unread>;
}

/// Reads the value of one of the columns of an index.
#[doc(hidden)]
pub trait FromPart: Sized {
    fn from_part(input: Option<&InputValue>) -> Result<Self, Unread>;
}

#[diagnostic::do_not_recommend]
impl<T: Plaintext + FromPart> FromInput for T {
    fn from_input(input: &InputValue, _: &[&str], _: bool) -> Result<Self, Unread> {
        T::from_part(Some(input))
    }
}

fn deserialize<T: DeserializeOwned>(input: Option<&InputValue>) -> Result<T, Unread> {
    input.ok_or(Unread::Shape)?.deserialize().map_err(Unread::Type)
}

macro_rules! from_part {
    ($($type:ty)+) => {$(
        impl FromPart for $type {
            fn from_part(input: Option<&InputValue>) -> Result<Self, Unread> {
                deserialize(input)
            }
        }
    )+};
}

from_part!(String bool f64 i8 i16 i32 i64 u8 u16 u32 Date Uuid Ulid);

impl FromPart for Vec<u8> {
    fn from_part(input: Option<&InputValue>) -> Result<Self, Unread> {
        deserialize(input).map(String::into_bytes)
    }
}

impl<E: IndexedEnum + DeserializeOwned> FromPart for E
where
    for<'a> &'a E: Into<Value<'a>>,
{
    fn from_part(input: Option<&InputValue>) -> Result<Self, Unread> {
        deserialize(input)
    }
}

impl<T: FromPart> FromPart for Option<T> {
    fn from_part(input: Option<&InputValue>) -> Result<Self, Unread> {
        input
            .filter(|input| !input.is_null())
            .map(|input| T::from_part(Some(input)))
            .transpose()
    }
}

/// The values for the columns of an index, from a list or an object.
fn parts<'a>(input: &'a InputValue, keys: &[&str], can_lack_keys: bool) -> Result<Vec<Option<&'a InputValue>>, Unread> {
    if let Some(list) = items(input) {
        return if list.len() == keys.len() {
            Ok(list.into_iter().map(Some).collect())
        } else {
            Err(Unread::Shape)
        };
    }
    let object = input.as_object().ok_or(Unread::Shape)?;

    keys.iter()
        .map(|key| match object.get(*key) {
            None if !can_lack_keys => Err(Unread::Missing((*key).to_owned())),
            value => Ok(value),
        })
        .collect()
}

/// The items of a list. A form with fields such as `person[0]` sends an object, which the framework takes for a list too.
fn items(input: &InputValue) -> Option<Vec<&InputValue>> {
    if let Some(list) = input.as_array() {
        return Some(list.iter().collect());
    }
    let mut items: Vec<(usize, _)> = input
        .as_object()
        .filter(|object| !object.is_empty())?
        .iter()
        .map(|(key, value)| {
            let position: usize = key.parse().ok()?;

            (position.to_string() == *key).then_some((position, value))
        })
        .collect::<Option<_>>()?;
    items.sort_unstable_by_key(|(position, _)| *position);

    Some(items.into_iter().map(|(_, value)| value).collect())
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
            fn from_input(input: &InputValue, keys: &[&str], can_lack_keys: bool) -> Result<Self, Unread> {
                let parts = parts(input, keys, can_lack_keys)?;

                // The message of a part would be about the whole field, such as that an object must be a string.
                Ok(($($type::from_part(parts[$position]).map_err(|_| Unread::Shape)?,)*))
            }
        }
    };
}

tuples! {
    T1 0, T2 1, T3 2, T4 3, T5 4, T6 5, T7 6, T8 7, T9 8, T10 9, T11 10, T12 11, T13 12, T14 13, T15 14, T16 15,
}
