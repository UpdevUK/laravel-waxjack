//! Finds the rows of a model by the plain value of an encrypted column.

use std::collections::HashSet;
use std::fmt;
use std::marker::PhantomData;
use std::ops::{BitAnd, BitOr};

use laravel::db::{Builder, Condition, Expr, FromRow, IntoCondition, Row, col};
use laravel::stream::TryStreamExt;

use crate::column::NoSource;
use crate::covered::Part;
use crate::engine::{IndexHash, OpenError, Piece};
use crate::index::{Bytes, Index};
use crate::lookup::{EncryptedColumn, Lookup};
use crate::plaintext::Closed;
use crate::{IntoPlain, Plaintext, Waxjack, bound, key_ring, slow, upkeep};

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
/// // In PHP: `User::whereBlind('email', 'email_index', $email)->first()`
/// let user = User::email_index.first(User::query(), "rob@example.com").await?;
///
/// // As a condition, it can be combined with others. `orWhereBlind` is `|`.
/// let email = User::email_index.matches("rob@example.com").await?;
/// let age = User::age_index.matches(42).await?;
/// let users = User::query().filter(email | age).get().await?;
///
/// // An index over several columns takes a value for each of them.
/// let user = User::name_and_town.first(User::query(), ("Lane", "York")).await?;
/// # Ok(())
/// # }
/// ```
///
/// A value goes through the same steps as the column, so with `lowercase` it doesn't matter whether the letters A
/// to Z of the searched text are capitals.
/// NULL can only be searched for in an index over several columns, and there it's written with a type, as in
/// `("Lane", None::<&str>)`. For a single column, use the condition `User::age.is_null()`.
///
/// Rows that were indexed under a previous key are found too.
///
/// # `first` and `get`, or `matches`
///
/// The database can only compare hashes. [`first`](Self::first) and [`get`](Self::get) decrypt the rows that it finds and
/// compare them, so they are right for every index. They compare the values after the steps of the index: with
/// `last_four_digits`, two numbers with the same end are equal. For a login or anything else that depends on the whole
/// value, use an index whose steps keep it, such as `lowercase`.
///
/// [`matches`](Self::matches) relies on the hashes. It needs an index with 64 bits or more, over encrypted columns
/// alone, in a table that isn't shared with PHP, and it doesn't compile for others. Those are [`Checked`]: some rows that
/// they find can have another value. For bytes under the `fips` backend, see [`Exact`].
///
/// # When the index has missed a change
///
/// After an update with a query, for example, a search finds the row neither by its old value nor by its new one until
/// [`sync()`](crate::sync()) has run. An index row says what it was made from, so that an outdated one doesn't count.
///
/// Two kinds of index rows can't say that: those that PHP has written, and those from a time when the column held
/// plaintext. By these, `matches` finds a row by its old value too. Run `sync()` for them before you use `matches` in an
/// update or a delete. `first` and `get` aren't affected.
pub struct BlindIndex<M: 'static, V, K> {
    index: &'static Index<M>,
    types: PhantomData<fn() -> (V, K)>,
}

/// A blind index that only finds rows with the searched value, if its [rows are up to
/// date](BlindIndex#when-the-index-has-missed-a-change).
///
/// With the `fips` backend, two values that differ only by zero bytes at the end have the same hash, as in PHP. If the
/// column holds bytes of different lengths, use [`first`](BlindIndex::first) or [`get`](BlindIndex::get).
#[derive(Debug)]
#[non_exhaustive]
pub struct Exact;

/// A blind index that can also find rows with other values, because it has less than 64 bits, covers a column that isn't
/// encrypted, or is in a table shared with PHP.
#[derive(Debug)]
#[non_exhaustive]
pub struct Checked;

/// Whether an index is [`Exact`] or [`Checked`]. A function for any index of a model has it as a bound:
///
/// ```
/// use laravel::db::Builder;
/// use laravel_waxjack::{BlindIndex, IndexKind, SearchValue, Waxjack};
///
/// async fn is_taken<M: Waxjack, V: 'static, K: IndexKind>(
///     query: Builder<M>,
///     index: BlindIndex<M, V, K>,
///     value: impl SearchValue<V>,
/// ) -> laravel::Result<bool> {
///     Ok(index.first(query, value).await?.is_some())
/// }
/// ```
///
/// Only this crate implements it.
pub trait IndexKind: Closed + 'static {
    #[doc(hidden)]
    const IS_EXACT: bool;
}

impl Closed for Exact {}

impl Closed for Checked {}

impl IndexKind for Exact {
    const IS_EXACT: bool = true;
}

impl IndexKind for Checked {
    const IS_EXACT: bool = false;
}

/// An index with [`BlindIndex::matches`].
#[doc(hidden)]
#[diagnostic::on_unimplemented(
    message = "this blind index can find rows with other values, so it has no `matches`",
    label = "use `get(query, value)` or `first(query, value)`, which decrypt what they find and compare it",
    note = "it has less than 64 bits, covers a column that isn't encrypted, or is in a table shared with PHP",
    note = "`might_match(value)` is the condition without the comparison"
)]
pub trait OnlyFindsMatches: IndexKind {}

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

impl<M: Waxjack, V: 'static, K: IndexKind> BlindIndex<M, V, K> {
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
    /// # Another connection
    ///
    /// The SQL is for the kind of database that the model's connection has, or the default connection if the model names
    /// none. A query that goes to another kind of database can fail, and this holds for [`get`](Self::get) and
    /// [`first`](Self::first) too. If the model names no connection, run them inside `db::using_connection`.
    ///
    /// # Errors
    ///
    /// If there is no key or the hash can't be computed. Don't lose that error on the way to `filter`, because the
    /// framework takes an empty condition for one that isn't needed, and the query would find every row. It gets lost
    /// with `ok()`, and also with `db::all(..)` or `db::any(..)` around the result if the `?` is missing.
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
    /// The query can have filters, an order, a limit, an offset and relations to load. The limit and the offset count
    /// the rows that match. A row with a value that can't be decrypted is reported and left out, while it would make any
    /// other query fail. In a relation that the query loads, such a value is still an error. So is a model that doesn't
    /// fit its table, such as one with a required column that has a NULL.
    ///
    /// For a [`Checked`] index, this reads the rows with the same hash first, until it has enough for the limit. If the
    /// index has few bits, that can be a large part of the table. If the query locks its rows, all the rows with the same
    /// hash get locked.
    ///
    /// The connection matters as for [`matches`](Self::matches).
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
        let page = Page::of(&query)?;

        // Nothing would compare the rows that an offset skips.
        if K::IS_EXACT && page.offset == 0 {
            match query.get().await {
                Ok(models) if self.are_matches(&models, value.as_ref()) => return Ok(models),
                // Somebody has changed the index table, or a row can't be read.
                Ok(_) => {}
                Err(error) if is_unreadable(&error) => {}
                Err(error) => return Err(error),
            }
        }

        let mut reported = HashSet::new();
        let mut found = Vec::new();
        for attempt in 1..=ATTEMPTS {
            let keys = self.matching_keys(&query, value.as_ref(), page, &mut reported).await?;
            let wanted = keys.len().saturating_sub(page.offset);
            found = match models(&query, &keys, page).await {
                Ok(models) if models.len() == wanted && self.are_matches(&models, value.as_ref()) => return Ok(models),
                // A row has changed since. Without another look, one that still matches could be missing for it.
                Ok(models) => models,
                // The keys are those of rows that can be read, so either one has changed or a relation can't be loaded.
                Err(error) if is_unreadable(&error) && attempt < ATTEMPTS => Vec::new(),
                Err(error) => return Err(error),
            };
        }
        found.retain(|model| matches!(self.is_match(model, value.as_ref()), Ok(true)));

        Ok(found)
    }

    /// The keys of the rows with a value, in the order of a query and up to the end of its page. The other rows are left
    /// out, and so are those that can't be read.
    async fn matching_keys(
        self,
        query: &Builder<M>,
        value: Option<&Bytes>,
        page: Page,
        reported: &mut HashSet<M::Key>,
    ) -> laravel::Result<Vec<M::Key>> {
        let columns = M::META.columns.iter().map(|column| in_table::<M>(column.name));
        let mut candidates = query
            .clone()
            .without_limit()
            .without_offset()
            .select_column(M::META.key)
            .select(columns.collect::<Vec<_>>())
            .cursor::<Candidate<M>>();
        let mut keys = Vec::new();

        while page.end().is_none_or(|end| keys.len() < end) {
            let Some(candidate) = candidates.try_next().await? else {
                break;
            };
            let (key, error) = match candidate {
                Candidate::Read(model) => {
                    let key = M::META.key.get(&model).clone();
                    match self.is_match(&model, value) {
                        Ok(true) => {
                            keys.push(key);
                            continue;
                        }
                        Ok(false) => continue,
                        // A `Sealed` column is only read here.
                        Err(error) => (key, error),
                    }
                }
                Candidate::Unreadable {
                    row: Indexed { key, values },
                    error,
                } => {
                    // If another column is the unreadable one, the row can still turn out to have another value.
                    if matches!(self.value_in(values), Some(Ok(found)) if found.as_ref() != value) {
                        continue;
                    }

                    (key, error)
                }
            };
            if !reported.contains(&key) {
                report::<M>(&key, error);
                reported.insert(key);
            }
        }

        Ok(keys)
    }

    /// Looks for a row of a query with a value. It reads the columns of the index only.
    pub(crate) fn find(
        self,
        query: Builder<M>,
        value: impl SearchValue<V>,
    ) -> impl Future<Output = laravel::Result<Found<M>>> + Send + 'static {
        let pieces = value.into_pieces();

        async move {
            let pieces = pieces?;
            let value = self.index.value(pieces.clone());
            let columns = self.columns().into_iter().chain([M::META.key.name()]);
            let columns = bound::with_sources::<M>(columns).into_iter().map(in_table::<M>);
            let mut candidates = query
                .filter(self.condition(pieces).await?)
                .select_column(M::META.key)
                .select(columns.collect::<Vec<_>>())
                .cursor::<Indexed<M>>();

            let mut unreadable = Vec::new();
            while let Some(Indexed { key, values }) = candidates.try_next().await? {
                match self.value_in(values) {
                    Some(Ok(found)) if found == value => return Ok(Found::Match),
                    Some(Err(error)) if is_unreadable(&error) => unreadable.push((key, error)),
                    Some(Err(error)) => return Err(error),
                    _ => {}
                }
            }

            Ok(Found::Nothing { unreadable })
        }
    }

    /// The names of the columns of the index.
    pub(crate) fn columns(self) -> Vec<&'static str> {
        self.index.columns.iter().map(|column| column.column).collect()
    }

    fn value_in(self, values: Values) -> Option<laravel::Result<Option<Bytes>>> {
        let mut values = values.into_iter();

        values.find_map(|(name, value)| (name == self.index.spec.name).then_some(value))
    }

    fn are_matches(self, models: &[M], value: Option<&Bytes>) -> bool {
        models
            .iter()
            .all(|model| matches!(self.is_match(model, value), Ok(true)))
    }

    fn is_match(self, model: &M, value: Option<&Bytes>) -> laravel::Result<bool> {
        let found = self.index.value_of(|column| (column.of)(model))?;

        Ok(found.as_ref() == value)
    }

    async fn condition(self, pieces: Vec<Piece>) -> laravel::Result<Condition> {
        let index = self.index;
        let columns = index
            .columns
            .iter()
            .zip(&pieces)
            .filter(|(column, _)| column.is_encrypted() && !M::SHARED_WITH_PHP)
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

/// How often a search looks again when rows change under it.
const ATTEMPTS: usize = 3;

/// How many keys one query names. Each needs a placeholder, and SQLite has 32,766 of them for a query.
const KEYS: usize = 10_000;

/// Loads the page of a query that has the rows with these keys.
async fn models<M: Waxjack>(query: &Builder<M>, keys: &[M::Key], page: Page) -> laravel::Result<Vec<M>> {
    let query = query.clone().without_limit().without_offset();
    let mut models = Vec::new();

    for start in (page.offset..keys.len()).step_by(KEYS) {
        let rows = &keys[start..keys.len().min(start + KEYS)];
        let wanted: HashSet<_> = rows.iter().cloned().collect();
        // With a join, a row can be there several times, and on the pages before this one too.
        let earlier = keys[..start].iter().filter(|key| wanted.contains(key)).count();
        let found = query.clone().filter(M::META.key.expr().is_in(wanted)).get().await?;
        models.extend(found.into_iter().skip(earlier).take(rows.len()));
    }

    Ok(models)
}

/// Which of its rows a query is for.
#[derive(Clone, Copy)]
struct Page {
    offset: usize,
    limit: Option<usize>,
}

impl Page {
    fn of<M>(query: &Builder<M>) -> laravel::Result<Self> {
        Ok(Self {
            offset: number_in(query, Builder::offset)?.unwrap_or(0),
            limit: number_in(query, Builder::limit)?,
        })
    }

    fn end(self) -> Option<usize> {
        self.limit.map(|limit| self.offset.saturating_add(limit))
    }
}

/// Reads the limit or the offset of a query from its SQL. The framework has methods to set them, but none to read them.
fn number_in<M>(query: &Builder<M>, set: fn(Builder<M>, u64) -> Builder<M>) -> laravel::Result<Option<usize>> {
    // The same query with a number that no other part of it has shows where the number is.
    const MARK: u64 = 7_318_349_394_477_056;
    let marked = set(query.clone(), MARK).to_sql()?;
    let (start, end) = marked
        .text()
        .split_once(&MARK.to_string())
        .ok_or_else(|| laravel::Error::msg("the framework doesn't write limits into the SQL any more"))?;
    let sql = query.to_sql()?;
    let number = sql.text().strip_prefix(start).and_then(|rest| rest.strip_suffix(end));

    Ok(number.and_then(|number| number.parse().ok()))
}

/// What [`BlindIndex::find`] says.
pub(crate) enum Found<M: Waxjack> {
    /// A row has the value.
    Match,
    /// No row that can be read has it. The others have the same hash.
    Nothing { unreadable: Vec<(M::Key, laravel::Error)> },
}

/// A row that a search finds, before its value is compared.
enum Candidate<M: Waxjack> {
    Read(M),
    Unreadable { row: Indexed<M>, error: laravel::Error },
}

/// The value of each index in a row, by the name of the index.
type Values = Vec<(&'static str, laravel::Result<Option<Bytes>>)>;

/// What a row has in the indexes whose columns a query selects.
struct Indexed<M: Waxjack> {
    key: M::Key,
    values: Values,
}

impl<M: Waxjack> FromRow for Candidate<M> {
    fn from_row(row: &Row) -> laravel::Result<Self> {
        match M::from_row(row) {
            Ok(model) => Ok(Self::Read(model)),
            Err(error) if is_unreadable(&error) => Ok(Self::Unreadable {
                row: Indexed::from_row(row)?,
                error,
            }),
            Err(error) => Err(error),
        }
    }
}

impl<M: Waxjack> FromRow for Indexed<M> {
    fn from_row(row: &Row) -> laravel::Result<Self> {
        let selected = row.column_names();
        let values = M::INDEXES
            .iter()
            .filter(|index| index.columns.iter().all(|column| selected.contains(&column.column)))
            .map(|index| (index.spec.name, index.value_of(|column| (column.read)(row))));

        Ok(Self {
            key: row.try_get(M::META.key.name())?,
            values: values.collect(),
        })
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
    error
        .chain()
        .any(|cause| cause.is::<OpenError>() || cause.is::<NoSource>())
}

pub(crate) fn report<M: Waxjack>(key: &M::Key, error: laravel::Error) {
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

/// What a search for a `V` accepts: the plain value, a reference to it, or a `&str` for a `String`. An enum is given by
/// value. An index over several columns takes a tuple of these. For a nullable column there it can also be an `Option`.
///
/// Only this crate implements it.
#[diagnostic::on_unimplemented(
    message = "this blind index can't be searched for a `{Self}`",
    label = "expected a value for `{V}`",
    note = "an index over several columns takes a tuple with a value for each of them",
    note = "a column on its own isn't indexed when it's NULL: find those rows with the column's `is_null()`"
)]
pub trait SearchValue<V>: Send {
    #[doc(hidden)]
    fn into_pieces(self) -> laravel::Result<Vec<Piece>>;
}

// Without the attribute, the error for a value that isn't a tuple is about the types that a column can have.
#[diagnostic::do_not_recommend]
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
