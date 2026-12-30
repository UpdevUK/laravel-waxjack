use laravel::db::{self, AssertSqlSafe, Builder, Condition, Driver, Expr, IntoExpr, col};

use crate::source;

#[cfg(all(test, feature = "database-sqlite"))]
mod tests;

/// The condition for the rows of a model that one of its blind indexes finds.
pub(crate) struct Lookup<'a> {
    /// The model's key column.
    pub(crate) key: Expr,
    /// The type that index rows store for the model.
    pub(crate) morph: &'a str,
    pub(crate) index_table: &'a str,
    pub(crate) index: &'a str,
    /// The index values to look for, one per encryption key.
    pub(crate) values: Vec<String>,
    /// The encrypted columns that the index covers, in the order of the `source` column. It is empty if the table has
    /// no such column.
    pub(crate) columns: Vec<EncryptedColumn>,
}

/// An encrypted column under a blind index.
pub(crate) struct EncryptedColumn {
    pub(crate) column: Expr,
    /// Whether the search is for rows where the column is NULL.
    pub(crate) is_null: bool,
}

impl Lookup<'_> {
    pub(crate) fn condition(&self, driver: Driver) -> Condition {
        // As a list of keys, because then the database can start from the index on `name` and `value`.
        let is_listed = self
            .key
            .clone()
            .is_in(self.index_rows().select([self.index_column("indexable_id")]));
        if self.columns.is_empty() {
            return is_listed;
        }

        // An index row is out of date if a column has changed since. PHP doesn't say what it made a row from, so for
        // its rows only NULL shows that.
        let is_from_php = db::all(self.columns.iter().map(|covered| {
            if covered.is_null {
                covered.column.clone().is_null()
            } else {
                covered.column.clone().is_not_null()
            }
        }));
        let is_current = db::all(
            self.columns
                .iter()
                .enumerate()
                .map(|(position, covered)| self.is_made_from(position, covered, driver)),
        );
        let source = self.index_column("source");
        let row = self
            .index_rows()
            .filter(self.index_column("indexable_id").eq(self.key.clone()))
            .filter((source.is_null() & is_from_php) | is_current);

        is_listed & db::exists(row)
    }

    fn index_rows(&self) -> Builder {
        db::table(self.index_table.to_owned())
            .filter(self.index_column("indexable_type").eq(self.morph.to_owned()))
            .filter(self.index_column("name").eq(self.index.to_owned()))
            .filter(self.index_column("value").is_in(self.values.clone()))
    }

    fn index_column(&self, column: &str) -> Expr {
        col(format!("{}.{column}", self.index_table))
    }

    /// Whether the `source` of an index row names the ciphertext that the model's row holds now.
    fn is_made_from(&self, position: usize, covered: &EncryptedColumn, driver: Driver) -> Condition {
        // Not bound: the framework binds integers as `bigint`, which PostgreSQL's `substr` doesn't take.
        let from = number(source::LABEL + 1 + position * source::START);
        let length = number(source::START);
        let (source, column, null) = (self.index_column("source"), covered.column.clone(), source::NULL_START);
        let source = db::raw!("substr({source}, {from}, {length})");
        let stored = db::raw!("coalesce(substr({column}, 1, {length}), {null})");

        if matches!(driver, Driver::MySql | Driver::MariaDb) {
            // As bytes, because text would be compared without case, and two columns can have collations that MySQL
            // refuses to compare. `hex` means the same on SQLite and nothing on PostgreSQL, so if the query goes to
            // another kind of database after all, the result isn't wrong. A cast to `binary` makes numbers on SQLite.
            db::raw!("hex({source}) = hex({stored})").into()
        } else {
            db::raw!("{source} = {stored}").into()
        }
    }
}

fn number(number: usize) -> Expr {
    db::raw!(AssertSqlSafe(number.to_string())).into_expr()
}
