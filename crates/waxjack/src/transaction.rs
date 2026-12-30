//! The rule that an indexed value is saved inside a transaction, and some bound values too.
//!
//! A row and its index rows are written one after the other. When a browser disconnects, the framework drops the
//! request where it is, and outside a transaction that can leave a row that no search finds.

use laravel::config::app::Environment;
use laravel::context::Context;
use laravel::db::{self, Connection};
use laravel::model::Model;
use laravel::str::Str;
use thiserror::Error;

use crate::WaxjackConfig;

/// A write to an indexed or a bound column outside a transaction.
#[derive(Debug, Error)]
#[error(
    "{}. {}. Wrap the write:\n\n    {transaction}(async |_| {write}.await).await?\n{}",
    if *.is_bound {
        format!("`{model}.{column}` is bound to other columns, so its row must stay as it is until the value is saved, \
                 which takes a transaction")
    } else {
        format!("a blind index depends on `{model}.{column}`, so both must be saved in one transaction")
    },
    if *.is_saved { "The row was saved without one" } else { "Nothing was saved" },
    if *.is_elsewhere { ELSEWHERE } else { "" }
)]
pub(crate) struct NoTransaction {
    model: &'static str,
    column: &'static str,
    transaction: String,
    write: String,
    is_saved: bool,
    /// Whether it's about the columns that the value is bound to, and not about an index.
    is_bound: bool,
    /// Whether the write could go to another connection than the one in `transaction`.
    is_elsewhere: bool,
}

const ELSEWHERE: &str = "\nA create through a relation or a query can go to another connection. Then the transaction must \
                         be on that one: `db::connection(\"..\")?.transaction(..)`.\n";

impl NoTransaction {
    pub(crate) fn on_create<M: Model>(column: &'static str, connection: &Connection) -> Self {
        let model = M::META.name;

        Self {
            model,
            column,
            transaction: transaction_on(connection),
            write: format!("create!({model} {{ .. }})"),
            is_saved: false,
            is_bound: false,
            is_elsewhere: db::manager().connection_names().len() > 1,
        }
    }

    /// For a create that went to `connection`, and that was taken back.
    pub(crate) fn undone_create<M: Model>(column: &'static str, connection: &Connection) -> Self {
        Self {
            is_elsewhere: false,
            ..Self::on_create::<M>(column, connection)
        }
    }

    /// For a create that went to `connection`, and that couldn't be taken back.
    pub(crate) fn after_create<M: Model>(column: &'static str, connection: &Connection) -> Self {
        Self {
            is_saved: true,
            ..Self::undone_create::<M>(column, connection)
        }
    }

    pub(crate) fn on_update<M: Model>(column: &'static str, connection: &Connection) -> Self {
        Self {
            write: format!("update!({} {{ .. }})", M::META.name.snake()),
            is_elsewhere: false,
            ..Self::on_create::<M>(column, connection)
        }
    }

    /// For an update that has to read the columns that the value is bound to.
    pub(crate) fn on_bound_update<M: Model>(column: &'static str, connection: &Connection) -> Self {
        Self {
            is_bound: true,
            ..Self::on_update::<M>(column, connection)
        }
    }

    /// For an update that has happened already, because the hooks of the model don't call `before_update`.
    pub(crate) fn after_update<M: Model>(column: &'static str, connection: &Connection) -> Self {
        Self {
            is_saved: true,
            ..Self::on_update::<M>(column, connection)
        }
    }
}

fn transaction_on(connection: &Connection) -> String {
    if db::default_connection().is_ok_and(|default| default.name() == connection.name()) {
        "db::transaction".to_owned()
    } else {
        format!("db::connection(\"{}\")?.transaction", connection.name())
    }
}

/// Whether the code that runs now needs a transaction to save an indexed value.
pub(crate) fn is_required() -> bool {
    laravel::config().section::<WaxjackConfig>().require_transaction && is_checked()
}

/// Whether the code that runs now is checked at all. What a test saves itself isn't.
pub(crate) fn is_checked() -> bool {
    laravel::config().app.env != Environment::Testing || Context::current().is_some_and(|context| context.is_request())
}
