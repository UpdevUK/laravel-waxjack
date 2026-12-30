//! Finds what would make a run fail, before it changes anything.

use std::marker::PhantomData;

use laravel::db::{self, AssertSqlSafe, Condition, Connection, Driver, Expr, FromRow, Row, col};

use super::row::{self, KeyFits, Line};
use crate::column::Field;
use crate::{Waxjack, key_ring};

/// How many rows are looked at from each end of the table.
const SAMPLE: u64 = 25;

/// What stands in the way, if anything.
pub(super) async fn obstacles<M: Waxjack>(connection: &Connection) -> laravel::Result<Vec<String>> {
    let table = M::META.table;
    let columns = connection.schema().columns(table).await?;
    if columns.is_empty() {
        return Ok(vec![format!("there is no table `{table}`")]);
    }

    let mut obstacles = Vec::new();
    for column in M::COLUMNS {
        let Field { column, json, .. } = (column.field)();
        match columns.iter().find(|found| found.name.eq_ignore_ascii_case(column)) {
            None => obstacles.push(format!("`{table}` has no column `{column}`")),
            Some(found) if !holds_text(&found.type_name, json.is_some()) => obstacles.push(format!(
                "`{table}.{column}` can't hold encrypted values, because its type is `{}`. Change it in a migration \
                 first: `table.text(\"{column}\"){}.change()`",
                found.type_name,
                if found.nullable { ".nullable()" } else { "" }
            )),
            Some(_) => {}
        }
    }
    if !M::INDEXES.is_empty() {
        let index_table = M::INDEX_TABLE;
        let columns = connection.schema().columns(index_table).await?;
        if columns.is_empty() {
            obstacles.push(format!(
                "there is no table `{index_table}` for the blind indexes. Create it in a migration, with `blind_indexes`"
            ));
        } else if !M::SHARED_WITH_PHP && !columns.iter().any(|column| column.name == "source") {
            obstacles.push(format!(
                "`{index_table}` has no column `source`. Add it in a migration with `add_source`. If a PHP application \
                 still writes to the table, put `#[waxjack(shared_with_php)]` on the model instead"
            ));
        }
    }

    Ok(obstacles)
}

/// Whether a column of this type keeps a ciphertext as it is, or a document with some.
fn holds_text(type_name: &str, is_document: bool) -> bool {
    let type_name = type_name.to_lowercase();
    let (name, length) = type_name.split_once('(').unwrap_or((&type_name, ""));
    // PostgreSQL fills this one up with spaces.
    let is_padded = name == "bpchar" || (name == "character" && !length.is_empty());

    (!is_padded && ["char", "text", "clob"].iter().any(|text| name.contains(text)))
        || (is_document && name.starts_with("json"))
}

/// Whether there are encrypted values and no configured key opens any of the first and last ones. Then the run would
/// encrypt the rest with a wrong key.
pub(super) async fn has_wrong_key<M: Waxjack>(connection: &Connection) -> laravel::Result<bool> {
    let ring = key_ring()?;
    let prefixes = ring.prefixes();
    let is_encrypted = || {
        db::any(M::COLUMNS.iter().flat_map(|column| {
            prefixes
                .iter()
                .map(|prefix| starts_with(&(column.field)(), prefix, connection.driver()))
        }))
    };

    let mut is_any_closed = false;
    for is_from_end in [false, true] {
        let key = col(M::META.key.name());
        let rows: Vec<Sample<M>> = connection
            .table(M::META.table)
            .use_write_connection()
            .select(Line::<M>::columns())
            .filter(is_encrypted())
            .order_by(if is_from_end { key.desc() } else { key.asc() })
            .limit(SAMPLE)
            .get()
            .await?;
        let says = |fits| rows.iter().any(|Sample(found, _)| *found == fits);
        if says(KeyFits::Yes) {
            return Ok(false);
        }
        is_any_closed |= says(KeyFits::No);
        if (rows.len() as u64) < SAMPLE {
            // That was all of them.
            break;
        }
    }

    Ok(is_any_closed)
}

/// The condition that a value has a prefix, or a leaf of a document.
fn starts_with(field: &Field, prefix: &str, driver: Driver) -> Condition {
    let column = field.column;
    if field.json.is_none() {
        return col(column).like_case_sensitive(format!("{prefix}%"));
    }

    let text: Expr = if driver == Driver::Postgres {
        // Its `json` types have no `like`.
        let column = column.replace('"', "\"\"");
        db::raw!(AssertSqlSafe(format!("cast(\"{column}\" as text)"))).into()
    } else {
        col(column)
    };
    text.like_case_sensitive(format!("%\"{prefix}%"))
}

/// What the encrypted values of a row say about the configured keys.
struct Sample<M>(KeyFits, PhantomData<fn() -> M>);

impl<M: Waxjack> FromRow for Sample<M> {
    fn from_row(row: &Row) -> laravel::Result<Self> {
        Ok(Self(row::key_fits::<M>(row), PhantomData))
    }
}

#[cfg(test)]
mod tests {
    use super::holds_text;

    #[test]
    fn only_types_that_keep_a_ciphertext_are_accepted() {
        for type_name in [
            "text",
            "TEXT",
            "varchar",
            "varchar(255)",
            "character varying",
            "character varying(255)",
            "citext",
            "char(255)",
            "tinytext",
            "mediumtext",
            "longtext",
            "nvarchar(100)",
            "clob",
        ] {
            assert!(holds_text(type_name, false), "{type_name}");
            assert!(holds_text(type_name, true), "{type_name}");
        }
        for type_name in ["json", "jsonb", "JSON"] {
            assert!(!holds_text(type_name, false), "{type_name}");
            assert!(holds_text(type_name, true), "{type_name}");
        }
        for type_name in [
            "integer",
            "bigint",
            "double precision",
            "boolean",
            "bytea",
            "blob",
            "varbinary(255)",
            "date",
            "timestamp(0) without time zone",
            "enum('char','text')",
            "character(255)",
            "bpchar",
            "",
        ] {
            assert!(!holds_text(type_name, false), "{type_name}");
            assert!(!holds_text(type_name, true), "{type_name}");
        }
    }
}
