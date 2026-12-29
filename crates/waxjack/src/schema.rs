use laravel::db::schema::Blueprint;
use laravel::db::{self, col};

/// The type of a model's key, for the `indexable_id` column of its index table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyType {
    /// `table.id()` and the other integers.
    Integer,
    /// `table.uuid("id")`.
    Uuid,
    /// `table.ulid("id")`.
    Ulid,
    /// `table.string("id")`.
    String,
}

/// Defines a table for the blind indexes of models whose key has the given type.
///
/// Call it in a migration of your application. Models that have another type of key need a table of their own.
///
/// ```
/// use laravel::db::Transaction;
/// use laravel_waxjack::{KeyType, blind_indexes};
///
/// pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
///     tx.schema()
///         .create("blind_indexes", |table| blind_indexes(table, KeyType::Integer))
///         .await
/// }
/// ```
///
/// The table is the one that Spatie's PHP package creates, with one column more: see [`add_source`].
pub fn blind_indexes(table: &mut Blueprint, key: KeyType) {
    table.string("indexable_type");
    match key {
        KeyType::Integer => table.foreign_id("indexable_id"),
        KeyType::Uuid => table.uuid("indexable_id"),
        KeyType::Ulid => table.ulid("indexable_id"),
        KeyType::String => table.string("indexable_id"),
    };
    table.string("name");
    table.string("value");
    add_source(table);

    table.index(["name", "value"]);
    table.unique(["indexable_type", "indexable_id", "name"]);
}

/// Adds the `source` column to a `blind_indexes` table that Spatie's PHP package created.
///
/// The column says which ciphertext an index row belongs to, so that a search doesn't find a row by a value it no
/// longer has. It is NULL in the rows that PHP wrote, and a search accepts those.
///
/// ```
/// use laravel::db::Transaction;
/// use laravel_waxjack::add_source;
///
/// pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
///     tx.schema().alter("blind_indexes", add_source).await
/// }
/// ```
///
/// Leave the table alone while a PHP application still writes to it.
pub fn add_source(table: &mut Blueprint) {
    table.text("source").nullable();
}

/// Makes the database refuse a value in `column` that isn't a ciphertext of CipherSweet. NULL is still accepted.
///
/// This catches code that writes to the column without encrypting. Add it once every row is encrypted, because the
/// database checks the existing rows too.
///
/// ```
/// use laravel::db::Transaction;
/// use laravel_waxjack::only_ciphertext;
///
/// pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
///     tx.schema()
///         .alter("users", |table| only_ciphertext(table, "email"))
///         .await
/// }
/// ```
pub fn only_ciphertext(table: &mut Blueprint, column: &str) {
    only_ciphertext_with(table, column, ["nacl:", "brng:", "fips:"]);
}

/// [`only_ciphertext`] for an application with a backend of its own. `prefixes` lists all that the column may hold,
/// such as `["nacl:", "acme:"]`.
pub fn only_ciphertext_with<'a>(table: &mut Blueprint, column: &str, prefixes: impl IntoIterator<Item = &'a str>) {
    let is_ciphertext = prefixes
        .into_iter()
        .map(|prefix| col(column).like_case_sensitive(format!("{prefix}%")));

    table.check(format!("{column}_is_ciphertext"), db::any(is_ciphertext));
}
