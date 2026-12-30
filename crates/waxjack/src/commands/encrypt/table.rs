//! What the commands do with a model whose type they don't know.

use std::any::type_name;
use std::fmt;
use std::marker::PhantomData;
use std::pin::Pin;

use laravel::db::col;

use super::pass::{self, Options, Report};
use super::preflight;
use super::prune::{self, Pruned};
use super::repairs::Repairs;
use crate::column::Field;
use crate::{Waxjack, tenant, upkeep};

type Work<'a, T> = Pin<Box<dyn Future<Output = laravel::Result<T>> + Send + 'a>>;

/// The table of a model.
pub(crate) trait Table: fmt::Debug + Sync {
    /// The model's name with its module.
    fn path(&self) -> &'static str;

    /// The model's encrypted columns.
    fn fields(&self) -> Vec<Field>;

    /// The names of the model's blind indexes.
    fn indexes(&self) -> Vec<&'static str>;

    /// The same with [`Index::definition`](crate::index::Index::definition).
    fn definitions(&self) -> Vec<(&'static str, String)>;

    /// See [`preflight::obstacles`].
    fn obstacles(&self) -> Work<'_, Vec<String>>;

    /// See [`preflight::has_wrong_key`].
    fn has_wrong_key<'a>(&'a self, repairs: &'a Repairs) -> Work<'a, bool>;

    /// How many rows a run goes through.
    fn count(&self) -> Work<'_, u64>;

    /// How many rows belong to no tenant, if a column should say to which.
    fn without_tenant(&self) -> Work<'_, u64>;

    /// See [`pass::run`].
    fn run<'a>(&'a self, options: Options<'a>, goes_on: &'a mut (dyn FnMut() -> bool + Send)) -> Work<'a, Report>;

    /// See [`prune::find`].
    fn unused<'a>(&'a self, used: &'a [&'a str]) -> Work<'a, Pruned>;

    /// See [`prune::delete`].
    fn prune<'a>(&'a self, found: &'a Pruned, goes_on: &'a (dyn Fn() -> bool + Sync)) -> Work<'a, Pruned>;

    /// See [`prune::delete_morph`].
    fn prune_morph<'a>(
        &'a self,
        morph: &'a str,
        used: &'a [&'a str],
        goes_on: &'a (dyn Fn() -> bool + Sync),
    ) -> Work<'a, u64>;
}

pub(crate) struct TableOf<M>(PhantomData<fn() -> M>);

impl<M> TableOf<M> {
    pub(crate) const fn new() -> Self {
        Self(PhantomData)
    }
}

impl<M: Waxjack> fmt::Debug for TableOf<M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("TableOf").field(&M::META.name).finish()
    }
}

impl<M: Waxjack> Table for TableOf<M> {
    fn path(&self) -> &'static str {
        type_name::<M>()
    }

    fn fields(&self) -> Vec<Field> {
        M::COLUMNS.iter().map(|column| (column.field)()).collect()
    }

    fn indexes(&self) -> Vec<&'static str> {
        M::INDEXES.iter().map(|index| index.spec.name).collect()
    }

    fn definitions(&self) -> Vec<(&'static str, String)> {
        let indexes = M::INDEXES.iter();

        indexes.map(|index| (index.spec.name, index.definition())).collect()
    }

    fn obstacles(&self) -> Work<'_, Vec<String>> {
        Box::pin(async { preflight::obstacles::<M>(&upkeep::connection(M::META.connection)?).await })
    }

    fn has_wrong_key<'a>(&'a self, repairs: &'a Repairs) -> Work<'a, bool> {
        Box::pin(async move { preflight::has_wrong_key::<M>(&upkeep::connection(M::META.connection)?, repairs).await })
    }

    fn count(&self) -> Work<'_, u64> {
        Box::pin(async {
            let connection = upkeep::connection(M::META.connection)?;
            let rows = connection.table(M::META.table).use_write_connection();
            tenant::own_rows::<M>(rows)?.count().await
        })
    }

    fn without_tenant(&self) -> Work<'_, u64> {
        Box::pin(async {
            let Some(column) = tenant::column::<M>() else {
                return Ok(0);
            };
            let connection = upkeep::connection(M::META.connection)?;
            let rows = connection.table(M::META.table).use_write_connection();
            rows.filter(col(column).is_null()).count().await
        })
    }

    fn run<'a>(&'a self, options: Options<'a>, goes_on: &'a mut (dyn FnMut() -> bool + Send)) -> Work<'a, Report> {
        Box::pin(async move { pass::run::<M>(&upkeep::connection(M::META.connection)?, options, goes_on).await })
    }

    fn unused<'a>(&'a self, used: &'a [&'a str]) -> Work<'a, Pruned> {
        Box::pin(async { prune::find::<M>(&upkeep::connection(M::META.connection)?, used).await })
    }

    fn prune<'a>(&'a self, found: &'a Pruned, goes_on: &'a (dyn Fn() -> bool + Sync)) -> Work<'a, Pruned> {
        Box::pin(async move { prune::delete::<M>(&upkeep::connection(M::META.connection)?, found, goes_on).await })
    }

    fn prune_morph<'a>(
        &'a self,
        morph: &'a str,
        used: &'a [&'a str],
        goes_on: &'a (dyn Fn() -> bool + Sync),
    ) -> Work<'a, u64> {
        Box::pin(async move {
            prune::delete_morph::<M>(&upkeep::connection(M::META.connection)?, morph, used, goes_on).await
        })
    }
}

/// Stands for the table of a model that is never looked at.
#[cfg(test)]
#[derive(Debug)]
pub(crate) struct Nothing;

#[cfg(test)]
impl Table for Nothing {
    fn path(&self) -> &'static str {
        unreachable!()
    }

    fn fields(&self) -> Vec<Field> {
        Vec::new()
    }

    fn indexes(&self) -> Vec<&'static str> {
        Vec::new()
    }

    fn definitions(&self) -> Vec<(&'static str, String)> {
        Vec::new()
    }

    fn obstacles(&self) -> Work<'_, Vec<String>> {
        unreachable!()
    }

    fn has_wrong_key<'a>(&'a self, _: &'a Repairs) -> Work<'a, bool> {
        unreachable!()
    }

    fn count(&self) -> Work<'_, u64> {
        unreachable!()
    }

    fn without_tenant(&self) -> Work<'_, u64> {
        unreachable!()
    }

    fn run<'a>(&'a self, _: Options<'a>, _: &'a mut (dyn FnMut() -> bool + Send)) -> Work<'a, Report> {
        unreachable!()
    }

    fn unused<'a>(&'a self, _: &'a [&'a str]) -> Work<'a, Pruned> {
        unreachable!()
    }

    fn prune<'a>(&'a self, _: &'a Pruned, _: &'a (dyn Fn() -> bool + Sync)) -> Work<'a, Pruned> {
        unreachable!()
    }

    fn prune_morph<'a>(&'a self, _: &'a str, _: &'a [&'a str], _: &'a (dyn Fn() -> bool + Sync)) -> Work<'a, u64> {
        unreachable!()
    }
}
