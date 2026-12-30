//! Keeps the index rows in step with the rows of the models.

use laravel::ErrorContext;
use laravel::db::{self, Builder, Connection, FromRow, IntoExpr, Row, Values, col};
use laravel::event::{Dispatcher, Event};
use laravel::model::{Changes, Created, Deleted, Draft, Updated};

use crate::index::{Entry, Index, Input};
use crate::tenant::When;
use crate::transaction::{self, NoTransaction};
use crate::{Waxjack, bound, tenant};

/// What the `creating` hook of a model with encrypted columns has to do.
///
/// [`derive@crate::Waxjack`] calls it, unless the model has hooks of its own:
///
/// ```
/// use laravel::model::{Changes, Draft, Hooks, model};
/// use laravel_waxjack::{Ciphered, Waxjack, before_create, before_delete, before_update};
///
/// #[model(hooks)]
/// #[derive(Waxjack)]
/// #[waxjack(own_hooks)]
/// pub struct User {
///     pub id: i64,
///     pub name: String,
///     #[serde(skip)]
///     #[blind_index(email_index)]
///     pub email: Ciphered<String, UserEmail>,
/// }
///
/// impl Hooks for User {
///     async fn creating(draft: &mut Draft<Self>) -> laravel::Result<()> {
///         // Your own work comes first.
///         if let Some(email) = draft.get(Self::email) {
///             let email = Ciphered::new(email.trim().to_owned())?;
///             draft.set(Self::email, email);
///         }
///         before_create(draft)
///     }
///
///     async fn updating(&mut self, changes: &Changes<Self>) -> laravel::Result<()> {
///         self.email = Ciphered::new(self.email.trim().to_owned())?;
///         before_update(self, changes).await
///     }
///
///     async fn deleting(&self) -> laravel::Result<()> {
///         before_delete(self)
///     }
/// }
/// ```
///
/// It has to be the last step. A value that is bound to other columns is encrypted for the values that these have in the
/// draft now, so it couldn't be read any more if one of them changed afterwards. If the row that comes back shows that,
/// the create fails, and a transaction takes the row back.
///
/// # Errors
///
/// If the model has a blind index and there is no transaction, if an encrypted column would get plaintext, if a column
/// that an encrypted one is bound to isn't set, or if the row belongs to another tenant than the active one.
pub fn before_create<M: Waxjack>(draft: &mut Draft<M>) -> laravel::Result<()> {
    tenant::check_new(draft)?;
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

    bound::make_key(draft);
    M::__seal_again(draft)
}

/// What the `updating` hook of a model with encrypted columns has to do. See [`before_create`].
///
/// A column that was set to the value it has already keeps its ciphertext. So it isn't one of the changes that listeners
/// see, and an update without another change sends no query. If a previous key made the ciphertext, a new one is written.
///
/// If the update changes a column that an encrypted one is bound to, the encrypted value is sealed again in the same
/// update. That takes a query first, which reads the row and locks it, because the model can be out of date. The model
/// then gets the values that the row has now. The changes list them too if they are new.
///
/// If the model has a [tenant](crate::for_tenant) column, an update that writes an encrypted value reads that column first.
///
/// # Errors
///
/// If the update changes an indexed column, or has to read the row, and there is no transaction on the connection of the
/// row. Also if an encrypted column would get plaintext or a value for another row, or if the row belongs to another tenant
/// than the active one.
pub async fn before_update<M: Waxjack>(model: &mut M, changes: &Changes<M>) -> laravel::Result<()> {
    tenant::check_update(model, changes, When::Before)?;
    let mut has_checked_row = false;
    if !M::BOUND.is_empty() {
        let connection = connection_of(model)?;
        has_checked_row = bound::catch_up(model, changes, &connection).await?;
    }
    let is_written = M::__settle(model, changes)?;
    if is_written && !has_checked_row {
        tenant::check_stored(changes, &connection_of(model)?).await?;
    }

    // The model and not the changes, because a hook of the application can have set more columns.
    let mut columns = M::INDEXES.iter().flat_map(|index| index.columns);
    let indexed = columns
        .find(|column| (column.is_changed)(model, changes))
        .map(|column| column.column);
    if let Some(column) = indexed.or_else(|| changed_key(model, changes))
        && transaction::is_required()
    {
        let connection = connection_of(model)?;
        if !connection.in_transaction() {
            return Err(NoTransaction::on_update::<M>(column, &connection).into());
        }
    }

    Ok(())
}

/// What the `deleting` hook of a model with encrypted columns has to do. See [`before_create`].
///
/// # Errors
///
/// If the model has a blind index, and there is no transaction on the connection of the row.
pub fn before_delete<M: Waxjack>(model: &M) -> laravel::Result<()> {
    let connection = connection_of(model)?;
    if let Some(column) = column_without_transaction::<M>(&connection) {
        return Err(NoTransaction::on_delete::<M>(column, &connection).into());
    }

    Ok(())
}

/// Makes the application keep the index rows of a model. The listeners run inside the transaction of the write.
pub(crate) fn listen<M: Waxjack>(events: &mut Dispatcher) {
    if !M::INDEXES.is_empty() || !M::BOUND.is_empty() || M::TENANT.is_some() {
        events.listen_at_dispatch(created::<M>).listen_at_dispatch(updated::<M>);
    }
    if !M::INDEXES.is_empty() {
        events.listen_at_dispatch(deleted::<M>);
    }
}

async fn created<M: Waxjack>(event: Event<Created<M>>) -> laravel::Result<()> {
    let model = &event.model;
    let connection = connection_of(model)?;
    let row = connection
        .table(M::META.table)
        .filter(col(M::META.key.name()).eq(M::META.key.get(model).clone()));
    if let Some(column) = column_without_transaction::<M>(&connection) {
        // There is no rollback that could do this.
        row.delete()
            .await
            .context(NoTransaction::after_create::<M>(column, &connection))?;

        return Err(NoTransaction::undone_create::<M>(column, &connection).into());
    }

    let result = index_new(model, &connection).await;
    // If the application handles the error inside the transaction, no rollback deletes the row. PostgreSQL refuses to do it
    // after a failed query, but then it doesn't commit the transaction either.
    if result.is_err() && row.delete().await.is_err() && !connection.in_transaction() {
        return result.context("the new row was saved, and it couldn't be deleted again");
    }
    result
}

/// Checks a new row and writes its index rows.
async fn index_new<M: Waxjack>(model: &M, connection: &Connection) -> laravel::Result<()> {
    tenant::check_created(model)?;
    bound::check_new(model)?;

    // Values that are NULL have no index rows, and a new row can't have old ones. To look for them would make creates
    // that run at the same time fail when the isolation level is `serializable`.
    let inputs = M::INDEXES.iter().map(|index| index.input(|column| (column.of)(model)));
    let entries = hash(inputs.collect::<laravel::Result<_>>()?).await?;
    write::<M>(connection, Entries::of::<M>(M::META.key.get(model), entries).rows).await
}

async fn updated<M: Waxjack>(event: Event<Updated<M>>) -> laravel::Result<()> {
    let model = &event.model;
    let connection = connection_of(model)?;
    tenant::check_update(model, &event.changes, When::Updated)?;
    bound::check_ties(model, &event.changes)?;

    let is_changed = |index: &&Index<M>| event.changes.columns().any(|column| index.covers(column));
    let mut indexes: Vec<_> = M::INDEXES.iter().filter(is_changed).collect();
    let mut column = indexes.first().map(|index| index.columns[0].column);
    let mut leftovers = Leftovers::Certain;
    if let Some(changed) = changed_key(model, &event.changes) {
        let old = event.changes.old(M::META.key);
        index_rows::<M>(&connection, old).delete().await?;
        indexes = M::INDEXES.iter().collect();
        column = Some(changed);
        leftovers = Leftovers::Possible;
    }
    let Some(column) = column else {
        return Ok(());
    };

    // The model isn't enough. It can hold an old value of a column that this update didn't change, and its row can be
    // gone.
    refresh::<M>(&connection, M::META.key.get(model), indexes, leftovers).await?;

    if transaction::is_required() && !connection.in_transaction() {
        return Err(NoTransaction::after_update::<M>(column, &connection).into());
    }
    Ok(())
}

async fn deleted<M: Waxjack>(event: Event<Deleted<M>>) -> laravel::Result<()> {
    let model = &event.model;
    let connection = connection_of(model)?;
    index_rows::<M>(&connection, M::META.key.get(model)).delete().await?;

    if let Some(column) = column_without_transaction::<M>(&connection) {
        return Err(NoTransaction::after_delete::<M>(column, &connection).into());
    }
    Ok(())
}

/// Whether an index whose column is NULL now had a row before.
#[derive(Clone, Copy)]
pub(crate) enum Leftovers {
    /// The column was just set to NULL.
    Certain,
    /// The column may always have been NULL.
    Possible,
}

/// Reads a row again and writes its index rows. The row is locked until they are written, so that another update can't
/// come in between.
pub(crate) async fn refresh<M: Waxjack>(
    connection: &Connection,
    key: &M::Key,
    indexes: Vec<&'static Index<M>>,
    leftovers: Leftovers,
) -> laravel::Result<()> {
    if connection.in_transaction() {
        refresh_locked::<M>(connection, key, indexes, leftovers).await
    } else {
        connection
            .transaction(async |_| refresh_locked::<M>(connection, key, indexes, leftovers).await)
            .await
    }
}

async fn refresh_locked<M: Waxjack>(
    connection: &Connection,
    key: &M::Key,
    indexes: Vec<&'static Index<M>>,
    leftovers: Leftovers,
) -> laravel::Result<()> {
    let covered = indexes.iter().flat_map(|index| index.columns);
    let columns = covered.map(|column| column.column).chain(tenant::column::<M>());
    let columns = bound::with_sources::<M>(columns);
    let row: Option<Reread<M>> = connection
        .table(M::META.table)
        .select(columns)
        .filter(col(M::META.key.name()).eq(key.clone()))
        .lock_for_no_key_update()
        .first()
        .await?;

    let Some(Reread(mut inputs)) = row else {
        // It's gone, and so must be what it leaves behind.
        index_rows::<M>(connection, key).delete().await?;
        return Ok(());
    };
    inputs.retain(|input| indexes.iter().any(|index| index.spec.name == input.index.spec.name));

    store::<M>(connection, key, hash(inputs).await?, leftovers).await
}

/// Writes what the index table should hold for some indexes of a row.
pub(crate) async fn store<M: Waxjack>(
    connection: &Connection,
    key: &(impl IntoExpr + Clone),
    entries: Vec<Entry>,
    leftovers: Leftovers,
) -> laravel::Result<()> {
    let Entries { rows, unused } = Entries::of::<M>(key, entries);
    write::<M>(connection, rows).await?;
    if unused.is_empty() {
        return Ok(());
    }
    let unused = index_rows::<M>(connection, key).filter(col("name").is_in(unused));
    // On MySQL, a delete that finds nothing locks the place where the row would be. Two transactions that have both
    // locked it wait for each other as soon as they insert there. So a row that needn't exist is looked for first. In a
    // transaction that began before the row was written, MySQL can hide it. Then it stays until the next sync, but no
    // search returns it.
    if matches!(leftovers, Leftovers::Possible) && !unused.clone().exists().await? {
        return Ok(());
    }
    unused.delete().await?;

    Ok(())
}

/// What a row of the active tenant has for each index whose columns the query selects.
struct Reread<M: 'static>(Vec<Input<M>>);

impl<M: Waxjack> FromRow for Reread<M> {
    fn from_row(row: &Row) -> laravel::Result<Self> {
        // An index can cover nothing but NULLs, and then only this tells that the hash would be made with a wrong key.
        tenant::check_row::<M>(row)?;
        let selected = row.column_names();

        M::INDEXES
            .iter()
            .filter(|index| index.columns.iter().all(|column| selected.contains(&column.column)))
            .map(|index| index.input(|column| (column.read)(row)))
            .collect::<laravel::Result<_>>()
            .map(Self)
    }
}

/// What the index table holds for some indexes of a row.
struct Entries {
    rows: Vec<Values>,
    /// The names of the indexes that have no row, because the column is NULL.
    unused: Vec<&'static str>,
}

/// Makes the hashes for the index rows.
pub(crate) async fn hash<M: Waxjack>(inputs: Vec<Input<M>>) -> laravel::Result<Vec<Entry>> {
    let mut entries = Vec::with_capacity(inputs.len());
    for input in inputs {
        entries.push(input.hash().await?);
    }

    Ok(entries)
}

impl Entries {
    fn of<M: Waxjack>(key: &(impl IntoExpr + Clone), entries: Vec<Entry>) -> Self {
        let (mut rows, mut unused) = (Vec::new(), Vec::new());
        for Entry { name, value, source } in entries {
            let Some(value) = value else {
                unused.push(name);
                continue;
            };
            let row = Values::new()
                .set("indexable_type", M::META.morph)
                .set("indexable_id", key.clone())
                .set("name", name)
                .set("value", value);
            rows.push(if M::SHARED_WITH_PHP {
                row
            } else {
                row.set("source", source)
            });
        }

        Self { rows, unused }
    }
}

async fn write<M: Waxjack>(connection: &Connection, rows: Vec<Values>) -> laravel::Result<()> {
    // PHP's save changes `value` alone, so in a table that it writes to, `source` would soon be wrong.
    let updates = if M::SHARED_WITH_PHP {
        vec!["value"]
    } else {
        vec!["value", "source"]
    };
    if !rows.is_empty() {
        connection
            .table(M::INDEX_TABLE)
            .upsert(rows, ["indexable_type", "indexable_id", "name"], updates)
            .await?;
    }

    Ok(())
}

pub(crate) fn index_rows<M: Waxjack>(connection: &Connection, key: &(impl IntoExpr + Clone)) -> Builder {
    connection
        .table(M::INDEX_TABLE)
        .filter(col("indexable_type").eq(M::META.morph))
        .filter(col("indexable_id").eq(key.clone()))
}

fn first_column<M: Waxjack>() -> Option<&'static str> {
    Some(M::INDEXES.first()?.columns[0].column)
}

/// An indexed column, if a create or a delete on this connection needs a transaction and has none.
fn column_without_transaction<M: Waxjack>(connection: &Connection) -> Option<&'static str> {
    first_column::<M>().filter(|_| transaction::is_required() && !connection.in_transaction())
}

/// The name of the key column, if an update changes it. The index rows are stored under the key.
fn changed_key<M: Waxjack>(model: &M, changes: &Changes<M>) -> Option<&'static str> {
    let key = M::META.key;

    (!M::INDEXES.is_empty() && changes.old(key) != key.get(model)).then_some(key.name())
}

/// The connection that a model was read from. Its writes go there too.
///
/// The framework hides this method from its documentation, so a new version of it can break this.
pub(crate) fn connection_of<M: Waxjack>(model: &M) -> laravel::Result<Connection> {
    connection(model.__connection().name().or(M::META.connection))
}

pub(crate) fn connection(name: Option<&str>) -> laravel::Result<Connection> {
    name.map_or_else(db::default_connection, db::connection)
}

fn is_any_in_transaction() -> bool {
    db::manager()
        .connection_names()
        .iter()
        .any(|name| db::connection(name).is_ok_and(|connection| connection.in_transaction()))
}
