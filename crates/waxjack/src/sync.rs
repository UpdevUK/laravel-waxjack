use std::sync::Arc;

use laravel::db::{Builder, Connection, FromRow, Row};
use laravel::model::Model;

use crate::Waxjack;
use crate::upkeep::{self, Leftovers, connection, connection_of};

/// Makes the index rows of models match their rows in the database.
///
/// The index follows `create!`, `update!` and `delete`. Some writes don't tell the package about the rows that they
/// change: `insert`, `upsert`, `update_values`, an update or a delete with a query, a foreign key with `cascade_on_delete`,
/// and everything that is saved `quietly` or while events are faked. If two models have the same table, a save through one
/// of them [can leave out the index of the other](derive@Waxjack#blind-indexes). A search doesn't find these rows until
/// this function has run for them:
///
/// ```
/// # use laravel::model::{create, model, row, update};
/// # use laravel_waxjack::{Ciphered, Waxjack};
/// # #[model(hooks)]
/// # #[derive(Waxjack)]
/// # pub struct User {
/// #     pub id: i64,
/// #     pub town: String,
/// #     #[serde(skip)] #[blind_index(email_index)] pub email: Ciphered<String, UserEmail>,
/// # }
/// # async fn import(user: User, users: Vec<User>) -> laravel::Result<()> {
/// // A model, a list or a query.
/// laravel_waxjack::sync(&user).await?;
/// laravel_waxjack::sync(&users).await?;
/// laravel_waxjack::sync(User::query().filter(User::town.eq("York"))).await?;
/// # Ok(())
/// # }
/// ```
///
/// `laravel waxjack:encrypt` does it for whole tables.
///
/// It reads each row again, so the models can be out of date. Each row is locked while its index is written. Outside a
/// transaction that is one row at a time. In a transaction that has read a row before somebody else changed it, MariaDB
/// 11.6 and newer refuse the sync, as they refuse any other write to the row. `db::transaction_with_attempts` starts such a
/// transaction again.
///
/// If the row of a model doesn't exist any more, its index rows are deleted. A query can't find such a row. So before you
/// delete rows with a query or through another model of the table, delete the parent of a foreign key that cascades, or
/// change a key `quietly`, read the models, and sync that list afterwards:
///
/// ```
/// # use laravel::db;
/// # use laravel::model::model;
/// # use laravel_waxjack::{Ciphered, Waxjack, sync};
/// # #[model(hooks)]
/// # #[derive(Waxjack)]
/// # pub struct User {
/// #     pub id: i64,
/// #     pub town: String,
/// #     #[serde(skip)] #[blind_index(email_index)] pub email: Ciphered<String, UserEmail>,
/// # }
/// # async fn close() -> laravel::Result<()> {
/// let closed = User::query().filter(User::town.eq("York"));
/// db::transaction(async |_| {
///     let users = closed.clone().get().await?;
///     closed.delete().await?;
///     sync(&users).await
/// })
/// .await?;
/// # Ok(())
/// # }
/// ```
///
/// `laravel waxjack:encrypt --prune` deletes what other index rows without a row are left.
///
/// On PostgreSQL, index rows can also stay behind if another transaction with the isolation level `repeatable read`
/// deletes the row at the same time. No search returns a row that is gone, but its hashes are still in the table.
///
/// # Errors
///
/// If an indexed column can't be decrypted, or if a query fails. The rows before that one are done.
pub async fn sync<M: Waxjack>(rows: impl IntoSync<M>) -> laravel::Result<()> {
    if M::INDEXES.is_empty() {
        return Ok(());
    }
    for (connection, key) in rows.into_rows().await? {
        upkeep::refresh::<M>(&connection, &key, M::INDEXES.iter().collect(), Leftovers::Possible).await?;
    }

    Ok(())
}

/// What [`sync`] accepts: a model, a list of models or a query.
///
/// Only this crate implements it.
#[diagnostic::on_unimplemented(
    message = "`sync` can't tell which rows a `{Self}` stands for",
    label = "expected `&user`, `&users` or a query such as `User::query()`"
)]
pub trait IntoSync<M: Model>: Send {
    /// Where each row is.
    #[doc(hidden)]
    fn into_rows(self) -> impl Future<Output = laravel::Result<Vec<(Connection, M::Key)>>> + Send;
}

impl<M: Waxjack> IntoSync<M> for &M {
    async fn into_rows(self) -> laravel::Result<Vec<(Connection, M::Key)>> {
        Ok(vec![(connection_of(self)?, M::META.key.get(self).clone())])
    }
}

impl<M: Waxjack> IntoSync<M> for &[M] {
    async fn into_rows(self) -> laravel::Result<Vec<(Connection, M::Key)>> {
        self.iter()
            .map(|model| Ok((connection_of(model)?, M::META.key.get(model).clone())))
            .collect()
    }
}

impl<M: Waxjack> IntoSync<M> for &Vec<M> {
    async fn into_rows(self) -> laravel::Result<Vec<(Connection, M::Key)>> {
        self.as_slice().into_rows().await
    }
}

impl<M: Waxjack> IntoSync<M> for Builder<M> {
    async fn into_rows(self) -> laravel::Result<Vec<(Connection, M::Key)>> {
        // A read replica may not have the rows yet, and they would be skipped without an error.
        let keys = self.use_write_connection().select_column(M::META.key);
        let rows: Vec<Found<M::Key>> = keys.get().await?;

        rows.into_iter()
            .map(|Found { key, connection: name }| Ok((connection(name.as_deref())?, key)))
            .collect()
    }
}

/// The key of a row, and the connection that the query used.
struct Found<K> {
    key: K,
    connection: Option<Arc<str>>,
}

impl<K: laravel::db::Decode> FromRow for Found<K> {
    fn from_row(row: &Row) -> laravel::Result<Self> {
        Ok(Self {
            key: row.try_get(0)?,
            connection: None,
        })
    }

    fn __read_from(&mut self, connection: &Arc<str>) {
        self.connection = Some(Arc::clone(connection));
    }
}
