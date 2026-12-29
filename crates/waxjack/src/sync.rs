use std::sync::Arc;

use laravel::db::{Builder, Connection, FromRow, Row};
use laravel::model::Model;

use crate::Waxjack;
use crate::upkeep::{self, connection, connection_of};

/// Makes the index rows of models match their rows in the database.
///
/// The index follows `create!`, `update!` and `delete`. Some writes don't tell the package about the rows that they
/// change: `insert`, `upsert`, an update or a delete with a query, and everything `quietly`. The columns are encrypted
/// then too, but a search doesn't find the rows until this function has run for them:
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
/// It reads each row again, so the models can be out of date. If a row doesn't exist any more, its index rows are
/// deleted. Each row is locked while its index is written. Outside a transaction that is one row at a time.
///
/// # Errors
///
/// If an indexed column can't be decrypted, or if a query fails. The rows before that one are done.
pub async fn sync<M: Waxjack>(rows: impl IntoSync<M>) -> laravel::Result<()> {
    if M::INDEXES.is_empty() {
        return Ok(());
    }
    for (connection, key) in rows.into_rows().await? {
        upkeep::refresh::<M>(&connection, &key, M::INDEXES.iter().collect()).await?;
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
        let rows: Vec<Found<M::Key>> = self.select_column(M::META.key).get().await?;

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
