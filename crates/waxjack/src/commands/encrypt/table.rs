//! What the commands do with a model whose type they don't know.

use std::fmt;
use std::marker::PhantomData;
use std::pin::Pin;

use super::pass::{self, Options, Report};
use super::preflight;
use crate::{Waxjack, upkeep};

type Work<'a, T> = Pin<Box<dyn Future<Output = laravel::Result<T>> + Send + 'a>>;

/// The table of a model.
pub(crate) trait Table: fmt::Debug + Sync {
    /// See [`preflight::obstacles`].
    fn obstacles(&self) -> Work<'_, Vec<String>>;

    /// See [`preflight::has_wrong_key`].
    fn has_wrong_key(&self) -> Work<'_, bool>;

    fn count(&self) -> Work<'_, u64>;

    /// See [`pass::run`].
    fn run<'a>(&'a self, options: Options, goes_on: &'a mut (dyn FnMut() -> bool + Send)) -> Work<'a, Report>;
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
    fn obstacles(&self) -> Work<'_, Vec<String>> {
        Box::pin(async { preflight::obstacles::<M>(&upkeep::connection(M::META.connection)?).await })
    }

    fn has_wrong_key(&self) -> Work<'_, bool> {
        Box::pin(async { preflight::has_wrong_key::<M>(&upkeep::connection(M::META.connection)?).await })
    }

    fn count(&self) -> Work<'_, u64> {
        Box::pin(async {
            let connection = upkeep::connection(M::META.connection)?;
            connection.table(M::META.table).use_write_connection().count().await
        })
    }

    fn run<'a>(&'a self, options: Options, goes_on: &'a mut (dyn FnMut() -> bool + Send)) -> Work<'a, Report> {
        Box::pin(async move { pass::run::<M>(&upkeep::connection(M::META.connection)?, options, goes_on).await })
    }
}

/// Stands for the table of a model that is never looked at.
#[cfg(test)]
#[derive(Debug)]
pub(crate) struct Nothing;

#[cfg(test)]
impl Table for Nothing {
    fn obstacles(&self) -> Work<'_, Vec<String>> {
        unreachable!()
    }

    fn has_wrong_key(&self) -> Work<'_, bool> {
        unreachable!()
    }

    fn count(&self) -> Work<'_, u64> {
        unreachable!()
    }

    fn run<'a>(&'a self, _: Options, _: &'a mut (dyn FnMut() -> bool + Send)) -> Work<'a, Report> {
        unreachable!()
    }
}
