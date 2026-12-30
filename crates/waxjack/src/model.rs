use std::marker::PhantomData;

use laravel::db::{Builder, Row};
use laravel::event::Dispatcher;
use laravel::model::{Changes, Draft, Model};
use thiserror::Error;

use crate::bound::{BoundColumn, Patch};
use crate::column::Source;
use crate::commands::{AnyColumn, Table, TableOf};
use crate::index::Index;
use crate::tenant::TenantColumn;
use crate::upkeep;

/// A model with encrypted columns. [`derive@crate::Waxjack`] implements it.
pub trait Waxjack: Model {
    #[doc(hidden)]
    const INDEX_TABLE: &'static str;

    /// All encrypted columns.
    #[doc(hidden)]
    const COLUMNS: &'static [AnyColumn];

    #[doc(hidden)]
    const INDEXES: &'static [Index<Self>];

    /// The encrypted columns that are bound to others.
    #[doc(hidden)]
    const BOUND: &'static [BoundColumn<Self>];

    /// Whether PHP writes to the index table too, which has no `source` column then.
    #[doc(hidden)]
    const SHARED_WITH_PHP: bool;

    /// The column that says which tenant a row belongs to.
    #[doc(hidden)]
    const TENANT: Option<TenantColumn<Self>>;

    /// The model's own `query`, for code that doesn't know the model.
    #[doc(hidden)]
    fn __query() -> Builder<Self>;

    #[doc(hidden)]
    fn __seal_again(draft: &mut Draft<Self>) -> laravel::Result<()>;

    /// Decides what an update writes to the encrypted columns, and returns whether it writes any.
    #[doc(hidden)]
    fn __settle(&mut self, changes: &Changes<Self>) -> laravel::Result<bool>;

    /// Reads the bound columns that a query selects, and those that they are bound to.
    #[doc(hidden)]
    fn __current(row: &Row) -> laravel::Result<Vec<Patch<Self>>>;
}

/// A model that the derive has announced, so that the service provider knows it.
#[doc(hidden)]
#[derive(Debug)]
pub struct Registration {
    pub(crate) model: &'static str,
    pub(crate) table: &'static str,
    connection: Option<&'static str>,
    morph: &'static str,
    index_table: &'static str,
    is_indexed: bool,
    pub(crate) is_shared_with_php: bool,
    /// The column that says which tenant a row belongs to.
    pub(crate) tenant: Option<Source>,
    listen: fn(&mut Dispatcher),
    pub(crate) operations: &'static dyn Table,
}

impl Registration {
    /// Describes a model.
    pub const fn new<M: Waxjack>() -> Self {
        Self {
            model: M::META.name,
            table: M::META.table,
            connection: M::META.connection,
            morph: M::META.morph,
            index_table: M::INDEX_TABLE,
            is_indexed: !M::INDEXES.is_empty(),
            is_shared_with_php: M::SHARED_WITH_PHP,
            tenant: match &M::TENANT {
                Some(tenant) => Some(tenant.source),
                None => None,
            },
            listen: upkeep::listen::<M>,
            operations: const { &TableOf::<M>::new() },
        }
    }

    /// The model of the same table whose column says which tenant a row belongs to, if this one doesn't name it.
    pub(crate) fn knows_tenant_of_rows(&self, default_connection: &str) -> Option<(&'static str, Source)> {
        let connection = |model: &Self| model.connection.unwrap_or(default_connection);
        let is_other = |other: &&Self| self.table == other.table && connection(self) == connection(other);
        let mut others = inventory::iter::<Self>.into_iter().filter(is_other);

        others.find_map(|other| Some((other.model, other.tenant?)))
    }

    /// Whether the index rows of the two models can't be told apart if they are in the same database. MySQL doesn't tell
    /// `User` from `user`.
    fn names_index_rows_like(&self, other: &Self) -> bool {
        self.index_table == other.index_table && self.morph.eq_ignore_ascii_case(other.morph)
    }

    /// The same for two models on one connection. The index rows are on that of the model.
    fn shares_index_rows_with(&self, other: &Self, default_connection: &str) -> bool {
        let connection = |model: &Self| model.connection.unwrap_or(default_connection);

        connection(self) == connection(other) && self.names_index_rows_like(other)
    }

    /// Whether they share them although the rows belong to different tables.
    fn collides_with(&self, other: &Self, default_connection: &str) -> bool {
        self.is_indexed
            && other.is_indexed
            && self.shares_index_rows_with(other, default_connection)
            && self.table != other.table
    }

    /// The models of the same tables whose index rows stay as they are when a command goes through `models`.
    pub(crate) fn left_out_by(models: &[&'static Self], default_connection: &str) -> Vec<&'static Self> {
        let connection = |model: &Self| model.connection.unwrap_or(default_connection);
        let is_other = |other: &&Self| {
            let mut models = models.iter();
            models.any(|model| model.table == other.table && connection(model) == connection(other))
        };
        let is_covered = |other: &Self| {
            let of_same_rows = models
                .iter()
                .filter(|model| model.shares_index_rows_with(other, default_connection));
            let covered: Vec<_> = of_same_rows.flat_map(|model| model.operations.definitions()).collect();
            let mut definitions = other.operations.definitions().into_iter();
            definitions.all(|definition| covered.contains(&definition))
        };
        let others = inventory::iter::<Self>.into_iter().filter(is_other);

        others.filter(|other| !is_covered(other)).collect()
    }

    /// The name of an index that both models have, with rows that the other one would take for outdated.
    fn conflicts_with(&self, other: &Self, default_connection: &str) -> Option<&'static str> {
        if self.table != other.table || !self.shares_index_rows_with(other, default_connection) {
            return None;
        }
        let others = other.operations.definitions();
        let own = self.operations.definitions().into_iter();

        own.filter(|(name, definition)| {
            others
                .iter()
                .any(|(other, others)| other.eq_ignore_ascii_case(name) && others != definition)
        })
        .map(|(name, _)| name)
        .next()
    }

    /// The models that have index rows in the model's index table, whatever their connection is called, with the morph
    /// names of these rows.
    pub(crate) fn users_of_index_table(&self) -> impl Iterator<Item = (&'static str, &'static Self)> {
        let models = inventory::iter::<Self>.into_iter();

        models
            .filter(|other| other.is_indexed && self.index_table == other.index_table)
            .map(|other| (other.morph, other))
    }

    /// The names of the blind indexes that the model's index rows can belong to, also those of other models of its table.
    /// It's `None` if the rows belong to a model of another table, because this one has no blind index.
    ///
    /// Two connections can lead to the same database, so a model counts whatever its connection is called.
    pub(crate) fn index_names(&self) -> Option<Vec<&'static str>> {
        if !self.is_indexed && self.others().any(|other| other.table != self.table) {
            return None;
        }

        Some(self.others().flat_map(|other| other.operations.indexes()).collect())
    }

    /// Whether the index table can have rows of another table that look like those of this one.
    pub(crate) fn meets_another_table(&self) -> bool {
        self.others().any(|other| other.is_indexed && other.table != self.table)
    }

    /// The models whose index rows look like those of this one, which is among them.
    fn others(&self) -> impl Iterator<Item = &'static Self> {
        inventory::iter::<Self>
            .into_iter()
            .filter(|other| self.names_index_rows_like(other))
    }
}

inventory::collect!(Registration);

/// Makes the application keep the index rows of its models.
pub(crate) fn listen(events: &mut Dispatcher) {
    for model in inventory::iter::<Registration> {
        (model.listen)(events);
    }
}

/// Two models would find, replace and delete each other's index rows.
#[derive(Debug, Error)]
#[error(
    "`{}` (table `{}`) and `{}` (table `{}`) would share their rows in `{}`, because they are called `{}` and `{}` \
     there: give one of them another name with `#[model(morph = \"..\")]`",
    .0.model, .0.table, .1.model, .1.table, .0.index_table, .0.morph, .1.morph
)]
struct SharedIndexRows(&'static Registration, &'static Registration);

/// Two models of one table would replace each other's index rows for ever.
#[derive(Debug, Error)]
#[error(
    "`{}` and `{}` share the table `{}`, and both have a blind index `{index}`, but not the same one: define it in the same way \
     in both, also the path of a function, or give one of them another name",
    .0.model, .1.model, .0.table, index = .2
)]
struct DifferentIndexes(&'static Registration, &'static Registration, &'static str);

/// A model has rows of several tenants, and all of them would get the same key.
#[derive(Debug, Error)]
#[error(
    "`#[waxjack(tenant = ..)]` on `{0}` says that its rows have the keys of their tenant, but the keys don't depend on \
     the tenant: pass a provider for them to `WaxjackConfig::use_tenant_provider`"
)]
struct SameKeysForAll(&'static str);

/// Checks that no model expects keys that depend on the tenant, for an application without such keys.
pub(crate) fn check_without_tenants() -> laravel::Result<()> {
    let mut models = inventory::iter::<Registration>.into_iter();

    models
        .find(|model| model.tenant.is_some())
        .map_or(Ok(()), |model| Err(SameKeysForAll(model.model).into()))
}

/// Checks the models of the application against each other.
pub(crate) fn check_models(default_connection: &str) -> laravel::Result<()> {
    let models = || inventory::iter::<Registration>.into_iter();
    for (position, model) in models().enumerate() {
        if let Some(other) = models()
            .take(position)
            .find(|other| model.collides_with(other, default_connection))
        {
            return Err(SharedIndexRows(other, model).into());
        }
        for other in models().take(position) {
            if let Some(index) = model.conflicts_with(other, default_connection) {
                return Err(DifferentIndexes(other, model, index).into());
            }
        }
    }

    Ok(())
}

/// Finds encrypted columns whose type the derive doesn't recognize. An inherent constant hides that of a trait.
#[doc(hidden)]
#[derive(Debug)]
pub struct Probe<T>(PhantomData<T>);

#[doc(hidden)]
pub trait NotEncrypted {
    /// Whether the type is an encrypted column.
    const IS_ENCRYPTED: bool = false;
}

impl<T> NotEncrypted for Probe<T> {}

macro_rules! encrypted {
    ($([$($bound:tt)*] $type:ty;)*) => {$(
        impl<$($bound)*> Probe<$type> {
            /// Whether the type is an encrypted column.
            pub const IS_ENCRYPTED: bool = true;
        }
    )*};
}

encrypted! {
    [T: crate::Plaintext, S] crate::Ciphered<T, S>;
    [T: crate::Plaintext, S] Option<crate::Ciphered<T, S>>;
    [T, S] crate::Sealed<T, S>;
    [T, S] Option<crate::Sealed<T, S>>;
}

#[cfg(test)]
mod tests {
    use super::Registration;
    use crate::commands::Nothing;

    const USER: Registration = Registration {
        model: "User",
        table: "users",
        connection: None,
        morph: "user",
        index_table: "blind_indexes",
        is_indexed: true,
        is_shared_with_php: false,
        tenant: None,
        listen: |_| {},
        operations: &Nothing,
    };

    #[test]
    fn models_collide_only_if_nothing_tells_their_rows_apart() {
        let member = Registration {
            table: "members",
            ..USER
        };
        for (other, collides) in [
            (Registration { ..member }, true),
            (
                Registration {
                    morph: "User",
                    ..member
                },
                true,
            ),
            (
                Registration {
                    connection: Some("app"),
                    ..member
                },
                true,
            ),
            (Registration { ..USER }, false),
            (
                Registration {
                    connection: Some("app"),
                    ..USER
                },
                false,
            ),
            (
                Registration {
                    morph: "member",
                    ..member
                },
                false,
            ),
            (
                Registration {
                    connection: Some("landlord"),
                    ..member
                },
                false,
            ),
            (
                Registration {
                    index_table: "member_indexes",
                    ..member
                },
                false,
            ),
            (
                Registration {
                    is_indexed: false,
                    ..member
                },
                false,
            ),
        ] {
            assert_eq!(USER.collides_with(&other, "app"), collides, "{other:?}");
            assert_eq!(other.collides_with(&USER, "app"), collides, "{other:?}");
        }
    }
}
