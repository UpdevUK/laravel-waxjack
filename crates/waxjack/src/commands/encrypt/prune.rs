//! Deletes the rows of an index table that nothing uses any more.

use std::fmt;

use laravel::db::{self, Builder, Connection, FromRow, Row, col};
use laravel::model::ModelKey;

use super::row::RowKey;
use crate::{Waxjack, tenant};

/// How many rows of a model lose their index rows at once.
const PAGE: u64 = 500;

/// What can go, or what has gone.
#[derive(Debug, Default)]
pub(crate) struct Pruned {
    /// The indexes that no model has, and how many rows each of them has.
    pub(super) indexes: Vec<(String, u64)>,
    /// Index rows of rows that are gone.
    pub(super) orphans: u64,
}

impl Pruned {
    pub(super) fn is_empty(&self) -> bool {
        self.indexes.is_empty() && self.orphans == 0
    }
}

impl fmt::Display for Pruned {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut parts: Vec<_> = self
            .indexes
            .iter()
            .map(|(name, rows)| format!("{rows} of the index `{name}`"))
            .collect();
        if self.orphans > 0 {
            parts.push(format!("{} of deleted rows", self.orphans));
        }

        f.write_str(&parts.join(", "))
    }
}

/// Counts the index rows that can go. `used` has the names that the model's rows can have in the index table.
pub(super) async fn find<M: Waxjack>(connection: &Connection, used: &[&str]) -> laravel::Result<Pruned> {
    if !connection.schema().has_table(M::INDEX_TABLE).await? {
        return Ok(Pruned::default());
    }

    Ok(Pruned {
        indexes: unused::<M>(connection, used).await?,
        // If none is in use, those are all of its rows. PostgreSQL couldn't compare the keys if the table is there for models
        // with keys of another type.
        orphans: if used.is_empty() {
            0
        } else {
            orphans::<M>(connection).count().await?
        },
    })
}

/// Deletes what [`find`] has found, as long as `goes_on` says so.
pub(super) async fn delete<M: Waxjack>(
    connection: &Connection,
    found: &Pruned,
    goes_on: &(dyn Fn() -> bool + Sync),
) -> laravel::Result<Pruned> {
    let mut pruned = Pruned::default();
    for (name, _) in &found.indexes {
        let rows = || index_rows::<M>(connection).filter(column::<M>("name").eq(name.clone()));
        let deleted = delete_in_pages::<M>(rows, goes_on).await?;
        if deleted > 0 {
            pruned.indexes.push((name.clone(), deleted));
        }
    }
    if found.orphans > 0 {
        pruned.orphans = delete_in_pages::<M>(|| orphans::<M>(connection), goes_on).await?;
    }

    Ok(pruned)
}

/// Deletes the index rows that the model had under another morph name, as long as `goes_on` says so. `used` has the names
/// that are in use. It depends on the database whether `Member` is the same name as `member`, so it decides.
///
/// The rows of other tenants keep theirs, because only a run for that tenant makes the new ones.
pub(super) async fn delete_morph<M: Waxjack>(
    connection: &Connection,
    morph: &str,
    used: &[&str],
    goes_on: &(dyn Fn() -> bool + Sync),
) -> laravel::Result<u64> {
    if !connection.schema().has_table(M::INDEX_TABLE).await? {
        return Ok(0);
    }

    let is_unused = || column::<M>("indexable_type").is_not_in(used.iter().map(|&name| name.to_owned()));
    let own = tenant::own_values::<M>()?;
    let rows = || {
        let rows = rows_of::<M>(connection, morph).filter(is_unused());
        let Some((tenant, own)) = &own else {
            return rows;
        };
        let tenant = col(format!("{}.{tenant}", M::META.table));
        let is_foreign = db::any([tenant.clone().is_null(), tenant.is_not_in(own.clone())]);

        rows.filter(!db::exists(row_of_index_row::<M>(connection).filter(is_foreign)))
    };

    delete_in_pages::<M>(rows, goes_on).await
}

/// Deletes the rows of a query in small steps, so that others never wait for long.
async fn delete_in_pages<M: Waxjack>(
    rows: impl Fn() -> Builder,
    goes_on: &(dyn Fn() -> bool + Sync),
) -> laravel::Result<u64> {
    struct Key<K>(RowKey<K>);

    impl<K: ModelKey> FromRow for Key<K> {
        fn from_row(row: &Row) -> laravel::Result<Self> {
            RowKey::read(row, 0).map(Self)
        }
    }

    let id = || column::<M>("indexable_id");
    let mut deleted = 0;
    let mut last: Option<RowKey<M::Key>> = None;
    loop {
        super::notice_signals().await;
        if !goes_on() {
            return Ok(deleted);
        }
        let mut page = rows().select([id()]).distinct().order_by(id().asc()).limit(PAGE);
        if let Some(last) = last.take() {
            page = page.filter(id().gt(last));
        }
        let keys: Vec<Key<M::Key>> = page.get().await?;
        let Some(Key(end)) = keys.last() else {
            return Ok(deleted);
        };
        last = Some(end.clone());
        // The condition is checked again, because a row with this key can have been added.
        let page = rows().filter(id().is_in(keys.into_iter().map(|Key(key)| key).collect::<Vec<_>>()));
        deleted += page.delete().await?;
    }
}

/// The names in the index table that aren't in use, with the number of their rows.
async fn unused<M: Waxjack>(connection: &Connection, used: &[&str]) -> laravel::Result<Vec<(String, u64)>> {
    struct Name(String, u64);

    impl FromRow for Name {
        fn from_row(row: &Row) -> laravel::Result<Self> {
            Ok(Self(row.try_get(0)?, row.try_get::<i64>(1)?.unsigned_abs()))
        }
    }

    let name = || column::<M>("name");
    let names: Vec<Name> = index_rows::<M>(connection)
        .filter(name().is_not_in(used.to_vec()))
        .select([name(), col("*").count()])
        .group_by([name()])
        .order_by(name().asc())
        .get()
        .await?;

    Ok(names.into_iter().map(|Name(name, rows)| (name, rows)).collect())
}

/// The index rows whose row is gone from the model's table.
fn orphans<M: Waxjack>(connection: &Connection) -> Builder {
    index_rows::<M>(connection).filter(!db::exists(row_of_index_row::<M>(connection)))
}

/// The row of the model's table that an index row belongs to, for a query inside one for the index table.
fn row_of_index_row<M: Waxjack>(connection: &Connection) -> Builder {
    let key = col(format!("{}.{}", M::META.table, M::META.key.name()));

    connection
        .table(M::META.table)
        .filter(key.eq(column::<M>("indexable_id")))
}

/// All index rows of the model.
fn index_rows<M: Waxjack>(connection: &Connection) -> Builder {
    rows_of::<M>(connection, M::META.morph)
}

fn rows_of<M: Waxjack>(connection: &Connection, morph: &str) -> Builder {
    connection
        .table(M::INDEX_TABLE)
        .use_write_connection()
        .filter(column::<M>("indexable_type").eq(morph.to_owned()))
}

/// The full name of a column, for queries that name the model's table too.
fn column<M: Waxjack>(name: &str) -> db::Expr {
    col(format!("{}.{name}", M::INDEX_TABLE))
}
