//! Keeps the index rows in step with the rows of the models.

use laravel::ErrorContext;
use laravel::db::{self, Builder, Connection, Values, col};
use laravel::event::{Dispatcher, Event};
use laravel::model::{Changes, Created, Deleted, Draft, Updated};

use crate::Waxjack;
use crate::index::{Entry, Index};
use crate::transaction::{self, NoTransaction};

/// What the `creating` hook of a model with encrypted columns does.
#[doc(hidden)]
pub fn before_create<M: Waxjack>(draft: &mut Draft<M>) -> laravel::Result<()> {
    if let Some(column) = first_column::<M>()
        && transaction::is_required()
    {
        let connection = connection(M::META.connection)?;
        // A create through a relation or a query can go to another connection, which the framework doesn't say here.
        // If that could be it, `created` finds out.
        if !connection.in_transaction() && !is_any_in_transaction() {
            return Err(NoTransaction::on_create::<M>(column, &connection).into());
        }
    }

    M::__seal_again(draft)
}

/// What the `updating` hook of a model with encrypted columns does.
#[doc(hidden)]
pub fn before_update<M: Waxjack>(model: &M, changes: &Changes<M>) -> laravel::Result<()> {
    let indexed = changes
        .columns()
        .find(|column| M::INDEXES.iter().any(|index| index.covers(column)));
    if let Some(column) = indexed
        && transaction::is_required()
    {
        let connection = connection_of(model)?;
        if !connection.in_transaction() {
            return Err(NoTransaction::on_update::<M>(column, &connection).into());
        }
    }

    Ok(())
}

/// Makes the application keep the index rows of a model. The listeners run inside the transaction of the write.
pub(crate) fn listen<M: Waxjack>(events: &mut Dispatcher) {
    if !M::INDEXES.is_empty() {
        events
            .listen_at_dispatch(created::<M>)
            .listen_at_dispatch(updated::<M>)
            .listen_at_dispatch(deleted::<M>);
    }
}

async fn created<M: Waxjack>(event: Event<Created<M>>) -> laravel::Result<()> {
    let connection = connection_of(&event.model)?;
    if let Some(column) = first_column::<M>()
        && transaction::is_required()
        && !connection.in_transaction()
    {
        // There is no rollback that could do this.
        connection
            .table(M::META.table)
            .filter(col(M::META.key.name()).eq(M::META.key.get(&event.model).clone()))
            .delete()
            .await
            .context(NoTransaction::after_create::<M>(column, &connection))?;

        return Err(NoTransaction::undone_create::<M>(column, &connection).into());
    }

    // Values that are NULL have no index rows, and a new row can't have old ones. To look for them would make creates
    // that run at the same time fail when the isolation level is `serializable`.
    let Entries { rows, .. } = entries(&event.model, M::INDEXES).await?;
    write::<M>(&connection, rows).await
}

async fn updated<M: Waxjack>(event: Event<Updated<M>>) -> laravel::Result<()> {
    let is_changed = |index: &&Index<M>| event.changes.columns().any(|column| index.covers(column));
    let indexes: Vec<_> = M::INDEXES.iter().filter(is_changed).collect();
    if indexes.is_empty() {
        return Ok(());
    }

    let connection = connection_of(&event.model)?;
    let Entries { rows, unused } = entries(&event.model, indexes).await?;
    write::<M>(&connection, rows).await?;
    if !unused.is_empty() {
        index_rows::<M>(&connection, M::META.key.get(&event.model))
            .filter(col("name").is_in(unused))
            .delete()
            .await?;
    }

    Ok(())
}

async fn deleted<M: Waxjack>(event: Event<Deleted<M>>) -> laravel::Result<()> {
    index_rows::<M>(&connection_of(&event.model)?, M::META.key.get(&event.model))
        .delete()
        .await?;

    Ok(())
}

/// What the index table holds for some indexes of a model.
struct Entries {
    rows: Vec<Values>,
    /// The names of the indexes that have no row, because the column is NULL.
    unused: Vec<&'static str>,
}

async fn entries<M: Waxjack>(
    model: &M,
    indexes: impl IntoIterator<Item = &'static Index<M>>,
) -> laravel::Result<Entries> {
    let key = M::META.key.get(model);
    let (mut rows, mut unused) = (Vec::new(), Vec::new());
    for index in indexes {
        let Entry { name, value, source } = index.entry(model).await?;
        match value {
            Some(value) => rows.push(
                Values::new()
                    .set("indexable_type", M::META.morph)
                    .set("indexable_id", key.clone())
                    .set("name", name)
                    .set("value", value)
                    .set("source", source),
            ),
            None => unused.push(name),
        }
    }

    Ok(Entries { rows, unused })
}

async fn write<M: Waxjack>(connection: &Connection, rows: Vec<Values>) -> laravel::Result<()> {
    if !rows.is_empty() {
        connection
            .table(M::INDEX_TABLE)
            .upsert(rows, ["indexable_type", "indexable_id", "name"], ["value", "source"])
            .await?;
    }

    Ok(())
}

fn index_rows<M: Waxjack>(connection: &Connection, key: &M::Key) -> Builder {
    connection
        .table(M::INDEX_TABLE)
        .filter(col("indexable_type").eq(M::META.morph))
        .filter(col("indexable_id").eq(key.clone()))
}

fn first_column<M: Waxjack>() -> Option<&'static str> {
    Some(M::INDEXES.first()?.columns[0].column)
}

/// The connection that a model was read from. Its writes go there too.
fn connection_of<M: Waxjack>(model: &M) -> laravel::Result<Connection> {
    connection(model.__connection().name().or(M::META.connection))
}

fn connection(name: Option<&str>) -> laravel::Result<Connection> {
    name.map_or_else(db::default_connection, db::connection)
}

fn is_any_in_transaction() -> bool {
    db::manager()
        .connection_names()
        .iter()
        .any(|name| db::connection(name).is_ok_and(|connection| connection.in_transaction()))
}
