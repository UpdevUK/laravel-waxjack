//! Finds what would make a run fail, before it changes anything.

use laravel::db::{self, AssertSqlSafe, Condition, Connection, Driver, Expr, Row, col};

use super::repairs::Repairs;
use super::row::{self, KeyFits, Line, RowKey};
use crate::column::Field;
use crate::{Waxjack, key_ring, tenant};

/// How many rows are looked at from each end of the table.
const SAMPLE: u64 = 25;

/// How many rows are read at once if that wasn't enough.
const PAGE: u64 = 100;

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
    if let Some(column) = tenant::column::<M>()
        && !columns.iter().any(|found| found.name.eq_ignore_ascii_case(column))
    {
        obstacles.push(format!(
            "`{table}` has no column `{column}`, which would say whose rows these are"
        ));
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
///
/// A repair can be right for the rows in between alone. So with one, all rows are looked at before it's refused. The same
/// goes for rows of the active tenant, if the first and last ones aren't its own.
pub(super) async fn has_wrong_key<M: Waxjack>(connection: &Connection, repairs: &Repairs) -> laravel::Result<bool> {
    let ring = key_ring()?;
    let prefixes = ring.prefixes();
    let is_encrypted = || {
        db::any(M::COLUMNS.iter().flat_map(|column| {
            prefixes
                .iter()
                .map(|prefix| starts_with(&(column.field)(), prefix, connection.driver()))
        }))
    };

    let key = || col(M::META.key.name());
    let encrypted = || {
        let rows = connection
            .table(M::META.table)
            .use_write_connection()
            .select(Line::<M>::columns())
            .filter(is_encrypted());

        tenant::own_rows::<M>(rows)
    };

    let mut seen = Seen::default();
    for order in [key().asc(), key().desc()] {
        let rows = encrypted()?.order_by(order).limit(SAMPLE).into_query().select().await?;
        if seen.fits::<M>(&rows, repairs) {
            return Ok(false);
        }
        if (rows.len() as u64) < SAMPLE {
            // That was all of them.
            return Ok(seen.is_any_closed);
        }
    }

    let mut last: Option<RowKey<M::Key>> = None;
    while repairs.has_contexts() || !seen.is_any_own {
        let mut page = encrypted()?.order_by(key().asc()).limit(PAGE);
        if let Some(last) = last.take() {
            page = page.filter(key().gt(last));
        }
        let rows = page.into_query().select().await?;
        if seen.fits::<M>(&rows, repairs) {
            return Ok(false);
        }
        let Some(end) = rows.last() else {
            break;
        };
        last = Some(RowKey::read(end, M::META.key.name())?);
    }

    Ok(seen.is_any_closed)
}

/// What the rows have said about the key so far.
#[derive(Default)]
struct Seen {
    /// Whether one of them belongs to the active tenant.
    is_any_own: bool,
    /// Whether one of these has a value that no key opens.
    is_any_closed: bool,
}

impl Seen {
    /// Whether a key fits one of the rows.
    fn fits<M: Waxjack>(&mut self, rows: &[Row], repairs: &Repairs) -> bool {
        rows.iter().any(|row| {
            // The database can take the name of another tenant for this one's. Such a row says nothing about the key.
            if tenant::check_row::<M>(row).is_err() {
                return false;
            }
            self.is_any_own = true;
            let fits = row::key_fits::<M>(row, repairs);
            self.is_any_closed |= fits == KeyFits::No;

            fits == KeyFits::Yes
        })
    }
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
