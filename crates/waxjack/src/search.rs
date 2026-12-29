//! Finds the rows of a model by the plain value of an encrypted column.

use std::fmt;
use std::marker::PhantomData;
use std::ops::{BitAnd, BitOr};

use laravel::db::{Builder, Condition, Expr, FromRow, IntoCondition, Row, col};

use crate::covered::Part;
use crate::engine::{IndexHash, OpenError, Piece};
use crate::index::{Bytes, Index};
use crate::lookup::{EncryptedColumn, Lookup};
use crate::plaintext::Closed;
use crate::{IntoPlain, Plaintext, Waxjack, key_ring, slow, upkeep};

/// A blind index of the model `M`, to search with. The derive declares one for each `#[blind_index(..)]`, such as
/// `User::email_index`.
///
/// ```
/// # use laravel::model::model;
/// # use laravel_waxjack::{Ciphered, Waxjack};
/// #[model(hooks)]
/// #[derive(Waxjack)]
/// #[blind_index(name_and_town(columns(last_name(lowercase), town), fast))]
/// pub struct User {
///     pub id: i64,
///     #[serde(skip)]
///     #[blind_index(email_index(lowercase))]
///     pub email: Ciphered<String, UserEmail>,
///     #[serde(skip)]
///     #[blind_index(age_index)]
///     pub age: Option<Ciphered<i64, UserAge>>,
///     #[serde(skip)]
///     pub last_name: Ciphered<String, UserLastName>,
///     pub town: Option<String>,
/// }
///
/// # async fn search() -> laravel::Result<()> {
/// // In PHP: `User::whereBlind('email', 'email_index', $email)->orWhereBlind('age', 'age_index', 42)->get()`
/// let email = User::email_index.matches("Rob@example.com").await?;
/// let age = User::age_index.matches(42).await?;
/// let users = User::query().filter(email | age).get().await?;
///
/// // It decrypts what it finds and compares it. An index over several columns takes a value for each of them.
/// let user = User::name_and_town.first(User::query(), ("Lane", "York")).await?;
/// # Ok(())
/// # }
/// ```
///
/// A value goes through the same steps as the column, so with `lowercase` the case of the searched text doesn't matter.
/// NULL can only be searched for in an index over several columns, and there it's written with a type, as in
/// `("Lane", None::<&str>)`. For a single column, use the condition `User::age.is_null()`.
///
/// Rows that were indexed under a previous key are found too. After a change that the index has missed, such as an
/// update with a query, a search finds the row neither by its old value nor by its new one until
/// [`sync()`](crate::sync()) has run.
///
/// # When `matches` doesn't compile
///
/// The database can only compare hashes. `matches` needs an index with 64 bits or more, over encrypted columns alone, in
/// a table that isn't shared with PHP. Any other index is [`Checked`]: some rows that it finds can have another value.
/// [`get`](Self::get) and [`first`](Self::first) compare the values themselves, so they are right for every index.
pub struct BlindIndex<M: 'static, V, K> {
    index: &'static Index<M>,
    types: PhantomData<fn() -> (V, K)>,
}

/// A blind index that only finds rows with the searched value.
#[derive(Debug)]
#[non_exhaustive]
pub struct Exact;

/// A blind index that can also find rows with other values, because it has less than 64 bits, covers a column that isn't
/// encrypted, or is in a table shared with PHP.
#[derive(Debug)]
#[non_exhaustive]
pub struct Checked;

/// Whether an index is [`Exact`] or [`Checked`].
#[doc(hidden)]
pub trait Kind: Closed + 'static {
    const IS_EXACT: bool;
}

impl Closed for Exact {}

impl Closed for Checked {}

impl Kind for Exact {
    const IS_EXACT: bool = true;
}

impl Kind for Checked {
    const IS_EXACT: bool = false;
}

/// An index with [`BlindIndex::matches`].
#[doc(hidden)]
#[diagnostic::on_unimplemented(
    message = "this blind index can find rows with other values, so it has no `matches`",
    label = "use `get(query, value)` or `first(query, value)`, which compare the decrypted values",
    note = "it has less than 64 bits, covers a column that isn't encrypted, or is in a table shared with PHP",
    note = "`might_match(value)` is the condition without the comparison"
)]
pub trait OnlyFindsMatches: Kind {}

impl OnlyFindsMatches for Exact {}

impl<M, V, K> Clone for BlindIndex<M, V, K> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<M, V, K> Copy for BlindIndex<M, V, K> {}

impl<M, V, K> fmt::Debug for BlindIndex<M, V, K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "BlindIndex({})", self.index.spec.name)
    }
}

impl<M: Waxjack, V: 'static, K: Kind> BlindIndex<M, V, K> {
    /// Only the derive calls it.
    #[doc(hidden)]
    pub const fn new(position: usize) -> Self {
        Self {
            index: &M::INDEXES[position],
            types: PhantomData,
        }
    }

    /// The condition for the rows with a value, for `filter`. It can be combined with `|` and `&`.
    ///
    /// It works wherever a query takes a condition: with `count`, with the query of a relation, and in an update or a
    /// delete. Use [`first`](Self::first) for a login or anything else that depends on the value being right, because
    /// the hashes aren't protected against someone who can write to the database.
    ///
    /// The model's own connection, or the default one, decides about the SQL dialect. If a query goes to a connection
    /// with another kind of database, call this inside `db::using_connection`.
    ///
    /// # Errors
    ///
    /// If there is no key or the hash can't be computed. Don't turn that into an `Option` with `ok()`: the framework
    /// takes `None` for a filter that isn't needed, and the query would find every row.
    pub fn matches(
        self,
        value: impl SearchValue<V>,
    ) -> impl Future<Output = laravel::Result<BlindCondition>> + Send + 'static
    where
        K: OnlyFindsMatches,
    {
        self.might_match(value)
    }

    /// The condition for the rows with the same hash. Some of them can have another value.
    ///
    /// [`get`](Self::get) and [`first`](Self::first) leave those out. This is for a query that they can't express, and
    /// then it's up to you to compare the values. For the rest it works like [`matches`](Self::matches).
    ///
    /// # Errors
    ///
    /// As [`matches`](Self::matches).
    pub fn might_match(
        self,
        value: impl SearchValue<V>,
    ) -> impl Future<Output = laravel::Result<BlindCondition>> + Send + 'static {
        let pieces = value.into_pieces();

        async move { self.condition(pieces?).await.map(BlindCondition) }
    }

    /// The rows of a query that have a value. They are decrypted and compared.
    ///
    /// The query can have filters, an order, a limit and relations to load. The limit counts the rows that match. A row
    /// that can't be decrypted is reported and left out, while it would make any other query fail.
    ///
    /// For a [`Checked`] index, this reads all the rows with the same hash first. If the index has few bits, that can be
    /// a large part of the table.
    ///
    /// # Errors
    ///
    /// If there is no key, the hash can't be computed or a query fails.
    pub fn get(
        self,
        query: Builder<M>,
        value: impl SearchValue<V>,
    ) -> impl Future<Output = laravel::Result<Vec<M>>> + Send + 'static {
        let pieces = value.into_pieces();

        async move { self.rows(query, pieces?).await }
    }

    /// The first row of a query that has a value, decrypted and compared. See [`get`](Self::get).
    ///
    /// # Errors
    ///
    /// As [`get`](Self::get).
    pub fn first(
        self,
        query: Builder<M>,
        value: impl SearchValue<V>,
    ) -> impl Future<Output = laravel::Result<Option<M>>> + Send + 'static {
        let rows = self.get(query.limit(1), value);

        async move { Ok(rows.await?.pop()) }
    }

    async fn rows(self, query: Builder<M>, pieces: Vec<Piece>) -> laravel::Result<Vec<M>> {
        let value = self.index.value(pieces.clone());
        let query = query.filter(self.condition(pieces).await?);

        if K::IS_EXACT {
            match query.get().await {
                Ok(models) if models.iter().all(|model| self.is_match(model, value.as_ref())) => return Ok(models),
                // Somebody has changed the index table, or a row can't be read.
                Ok(_) => {}
                Err(error) if is_unreadable(&error) => {}
                Err(error) => return Err(error),
            }
        }

        let Some(query) = self.without_others(query, value.as_ref()).await? else {
            return Ok(Vec::new());
        };
        let mut models = query.get().await?;
        // A row can have changed since.
        models.retain(|model| self.is_match(model, value.as_ref()));

        Ok(models)
    }

    /// Reads what a query finds without its limit, and leaves out the rows with other values and those that can't be
    /// read. `None` if no row is left.
    async fn without_others(self, query: Builder<M>, value: Option<&Bytes>) -> laravel::Result<Option<Builder<M>>> {
        let columns = M::META.columns.iter().map(|column| in_table::<M>(column.name));
        let candidates: Vec<Candidate<M>> = query
            .clone()
            .without_limit()
            .without_offset()
            .select_column(M::META.key)
            .select(columns.collect::<Vec<_>>())
            .get()
            .await?;

        let (mut matches, mut others) = (Vec::new(), Vec::new());
        for candidate in candidates {
            let (key, is_match) = match candidate {
                Candidate::Read(model) => (M::META.key.get(&model).clone(), self.is_match(&model, value)),
                Candidate::Unreadable { key, error, values } => {
                    let found = values.into_iter().find(|(name, _)| *name == self.index.spec.name);
                    // If another column is the unreadable one, the row can still turn out to have another value.
                    if !matches!(found, Some((_, Ok(found))) if found.as_ref() != value) {
                        report::<M>(&key, error);
                    }

                    (key, false)
                }
            };
            if is_match { &mut matches } else { &mut others }.push(key);
        }

        let key = M::META.key.expr();
        Ok(if matches.is_empty() {
            None
        } else if others.is_empty() {
            Some(query)
        } else if matches.len() <= others.len() {
            Some(query.filter(key.is_in(matches)))
        } else {
            Some(query.filter(key.is_not_in(others)))
        })
    }

    fn is_match(self, model: &M, value: Option<&Bytes>) -> bool {
        match self.index.value_of(|column| (column.of)(model)) {
            Ok(found) => found.as_ref() == value,
            Err(error) => {
                // A `Sealed` column is only read here.
                report::<M>(M::META.key.get(model), error);
                false
            }
        }
    }

    async fn condition(self, pieces: Vec<Piece>) -> laravel::Result<Condition> {
        let index = self.index;
        let columns = index
            .columns
            .iter()
            .zip(&pieces)
            .filter(|(column, _)| column.is_encrypted && !M::SHARED_WITH_PHP)
            .map(|(column, piece)| EncryptedColumn {
                column: in_table::<M>(column.column),
                is_null: matches!(piece, Piece::Null),
            })
            .collect();
        let values = match index.value(pieces) {
            Some(value) => hashes(index, value).await?,
            // Only an index over several columns can be searched for NULL, and it has a value then.
            None => Vec::new(),
        };
        let lookup = Lookup {
            key: M::META.key.expr(),
            morph: M::META.morph,
            index_table: M::INDEX_TABLE,
            index: index.spec.name,
            values,
            columns,
        };

        Ok(lookup.condition(upkeep::connection(M::META.connection)?.driver()))
    }
}

/// A row that a search finds, before its value is compared.
enum Candidate<M: Waxjack> {
    Read(M),
    Unreadable {
        key: M::Key,
        error: laravel::Error,
        /// The value of each index, by its name.
        values: Vec<(&'static str, laravel::Result<Option<Bytes>>)>,
    },
}

impl<M: Waxjack> FromRow for Candidate<M> {
    fn from_row(row: &Row) -> laravel::Result<Self> {
        match M::from_row(row) {
            Ok(model) => Ok(Self::Read(model)),
            Err(error) if is_unreadable(&error) => Ok(Self::Unreadable {
                key: row.try_get(M::META.key.name())?,
                error,
                values: M::INDEXES
                    .iter()
                    .map(|index| (index.spec.name, index.value_of(|column| (column.read)(row))))
                    .collect(),
            }),
            Err(error) => Err(error),
        }
    }
}

async fn hashes<M>(index: &Index<M>, value: Bytes) -> laravel::Result<Vec<String>> {
    let ring = key_ring()?;
    let Index { place, spec, .. } = *index;
    let hash = move || ring.index_candidates(place, spec, &value);

    Ok(match spec.hash {
        IndexHash::Fast => hash(),
        IndexHash::Slow(_) => slow::run(hash).await?,
    }?)
}

fn in_table<M: Waxjack>(column: &str) -> Expr {
    col(format!("{}.{column}", M::META.table))
}

fn is_unreadable(error: &laravel::Error) -> bool {
    error.chain().any(|cause| cause.is::<OpenError>())
}

fn report<M: Waxjack>(key: &M::Key, error: laravel::Error) {
    laravel::report(error.context(format!(
        "`{}` {key} can match a search, but can't be read, so the search left it out",
        M::META.name
    )));
}

/// A condition from [`BlindIndex::matches`], for `filter`.
///
/// It can be combined with `|` and `&`, also with other conditions. There is no `!`, because a row whose index is missing
/// or out of date would count as one with another value. The same would happen with `doesnt_have_where`, or with `!` in
/// front of a `db::any` or `db::all` around it.
///
/// A query with one such condition starts from the index table. With `|` between two of them, PostgreSQL and MySQL read
/// the whole table of the model.
#[derive(Clone)]
#[must_use = "a condition does nothing until a query filters by it"]
pub struct BlindCondition(Condition);

impl fmt::Debug for BlindCondition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BlindCondition(..)")
    }
}

impl IntoCondition for BlindCondition {
    fn into_condition(self) -> Option<Condition> {
        Some(self.0)
    }
}

macro_rules! operators {
    ($($operator:ident $method:ident)+) => {$(
        impl $operator for BlindCondition {
            type Output = Self;

            fn $method(self, other: Self) -> Self {
                Self(self.0.$method(other.0))
            }
        }

        impl<C: Into<Condition>> $operator<C> for BlindCondition {
            type Output = Self;

            fn $method(self, other: C) -> Self {
                Self(self.0.$method(other))
            }
        }

        impl $operator<BlindCondition> for Condition {
            type Output = BlindCondition;

            fn $method(self, other: BlindCondition) -> BlindCondition {
                BlindCondition(self.$method(other.0))
            }
        }
    )+};
}

operators!(BitOr bitor BitAnd bitand);

/// What a search for a `V` accepts: the plain value, a reference to it, or a `&str` for a `String`. An index over several
/// columns takes a tuple of these. For a nullable column there it can also be an `Option`.
///
/// Only this crate implements it.
#[diagnostic::on_unimplemented(
    message = "this blind index can't be searched for a `{Self}`",
    label = "expected a value for `{V}`",
    note = "a column on its own isn't indexed when it's NULL: find those rows with the column's `is_null()`"
)]
pub trait SearchValue<V>: Send {
    #[doc(hidden)]
    fn into_pieces(self) -> laravel::Result<Vec<Piece>>;
}

impl<T: Plaintext, X: IntoPlain<T> + Send> SearchValue<T> for X {
    fn into_pieces(self) -> laravel::Result<Vec<Piece>> {
        Ok(vec![Piece::Text(self.into_plain().to_bytes()?)])
    }
}

macro_rules! tuples {
    ($($given:ident $value:ident $type:ident,)*) => {
        tuples!(@each [] $($given $value $type,)*);
    };
    (@each [$($done:tt)*]) => {};
    (@each [$($done:tt)*] $given:ident $value:ident $type:ident, $($rest:tt)*) => {
        tuples!(@tuple $($done)* $given $value $type,);
        tuples!(@each [$($done)* $given $value $type,] $($rest)*);
    };
    (@tuple $($given:ident $value:ident $type:ident,)*) => {
        impl<$($type: Part, $given: IntoPlain<$type> + Send,)*> SearchValue<($($type,)*)> for ($($given,)*) {
            fn into_pieces(self) -> laravel::Result<Vec<Piece>> {
                let ($($value,)*) = self;

                Ok(vec![$($value.into_plain().covered()?.value),*])
            }
        }
    };
}

tuples! {
    X1 x1 T1, X2 x2 T2, X3 x3 T3, X4 x4 T4, X5 x5 T5, X6 x6 T6, X7 x7 T7, X8 x8 T8,
    X9 x9 T9, X10 x10 T10, X11 x11 T11, X12 x12 T12, X13 x13 T13, X14 x14 T14, X15 x15 T15, X16 x16 T16,
}
