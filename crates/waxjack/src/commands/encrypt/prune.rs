//! Deletes the rows of an index table that nothing uses any more.

use std::fmt;

use laravel::db::{self, Builder, Connection, FromRow, Row, col};

use crate::Waxjack;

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
        orphans: orphans::<M>(connection).count().await?,
    })
}

/// Deletes what [`find`] has found.
pub(super) async fn delete<M: Waxjack>(connection: &Connection, found: &Pruned) -> laravel::Result<Pruned> {
    let mut pruned = Pruned::default();
    for (name, _) in &found.indexes {
        let rows = || index_rows::<M>(connection).filter(column::<M>("name").eq(name.clone()));
        pruned.indexes.push((name.clone(), delete_in_pages::<M>(rows).await?));
    }
    if found.orphans > 0 {
        pruned.orphans = delete_in_pages::<M>(|| orphans::<M>(connection)).await?;
    }

    Ok(pruned)
}

/// Deletes the rows of a query in small steps, so that others never wait for long.
async fn delete_in_pages<M: Waxjack>(rows: impl Fn() -> Builder) -> laravel::Result<u64> {
    struct Key<K>(K);

    impl<K: laravel::db::Decode> FromRow for Key<K> {
        fn from_row(row: &Row) -> laravel::Result<Self> {
            row.try_get(0).map(Self)
        }
    }

    let id = || column::<M>("indexable_id");
    let mut deleted = 0;
    let mut last: Option<M::Key> = None;
    loop {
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
    let key = col(format!("{}.{}", M::META.table, M::META.key.name()));
    let row = connection
        .table(M::META.table)
        .filter(key.eq(column::<M>("indexable_id")));

    index_rows::<M>(connection).filter(!db::exists(row))
}

/// All index rows of the model.
fn index_rows<M: Waxjack>(connection: &Connection) -> Builder {
    connection
        .table(M::INDEX_TABLE)
        .use_write_connection()
        .filter(column::<M>("indexable_type").eq(M::META.morph))
}

/// The full name of a column, for queries that name the model's table too.
fn column<M: Waxjack>(name: &str) -> db::Expr {
    col(format!("{}.{name}", M::INDEX_TABLE))
}
