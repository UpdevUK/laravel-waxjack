use laravel::db::{self, AssertSqlSafe, col, values};

use super::{EncryptedColumn, Lookup};
use crate::covered::Origin;
use crate::support::on_each_database;
use crate::{KeyType, blind_indexes, source};

on_each_database! {
    a_lookup_finds_the_rows_whose_index_is_current
    a_compound_lookup_compares_each_column
    without_a_source_column_only_the_value_counts
    the_stored_format_stays_the_same
    text_keys_need_the_collation_of_the_models_table
}

const MORPH: &str = "App\\Models\\User";
const LABEL: &str = "0011223344556677";

/// A ciphertext of which only the end depends on `end`. Text compares its letters without case on MySQL.
fn ciphertext(start: char, end: &str) -> String {
    format!("nacl:{}{end}", start.to_string().repeat(source::START - 5))
}

fn source(ciphertexts: &[Option<&str>]) -> String {
    let origins: Vec<_> = ciphertexts
        .iter()
        .map(|text| Origin::Ciphertext(text.map(str::to_owned)))
        .collect();

    source::describe(LABEL, &origins).expect("no column holds plaintext")
}

async fn create_tables() -> laravel::Result<()> {
    let connection = db::default_connection()?;
    connection
        .schema()
        .create("users", |table| {
            table.id();
            table.text("email").nullable();
            // PHP's tables can have another collation than ours.
            table.text("phone").nullable().collation(match connection.driver() {
                db::Driver::MySql | db::Driver::MariaDb => "utf8mb4_bin",
                db::Driver::Postgres => "C",
                _ => "nocase",
            });
        })
        .await?;
    connection
        .schema()
        .create("blind_indexes", |table| blind_indexes(table, KeyType::Integer))
        .await
}

async fn add_user(id: i64, email: Option<&str>, phone: Option<&str>) -> laravel::Result<()> {
    db::table("users")
        .insert(values! { id: id, email: email, phone: phone })
        .await?;
    Ok(())
}

async fn add_index(id: i64, name: &str, value: &str, source: Option<String>) -> laravel::Result<()> {
    db::table("blind_indexes")
        .insert(values! { indexable_type: MORPH, indexable_id: id, name: name, value: value, source: source })
        .await?;
    Ok(())
}

fn covered(column: &str, is_null: bool) -> EncryptedColumn {
    EncryptedColumn {
        column: col(format!("users.{column}")),
        is_null,
    }
}

fn lookup<'a>(index: &'a str, values: &[&str], columns: Vec<EncryptedColumn>) -> Lookup<'a> {
    Lookup {
        key: col("users.id"),
        morph: MORPH,
        index_table: "blind_indexes",
        index,
        values: values.iter().map(ToString::to_string).collect(),
        columns,
    }
}

async fn found(index: &str, values: &[&str], columns: Vec<EncryptedColumn>) -> laravel::Result<Vec<i64>> {
    let condition = lookup(index, values, columns).condition(db::default_connection()?.driver());

    db::table("users")
        .filter(condition)
        .order_by("id")
        .pluck::<i64>("id")
        .await
}

async fn a_lookup_finds_the_rows_whose_index_is_current() -> laravel::Result<()> {
    create_tables().await?;
    let (one, two) = (ciphertext('A', "1"), ciphertext('a', "1"));
    let index = |id, source| add_index(id, "email_index", "aa", source);

    add_user(1, Some(&one), None).await?;
    index(1, Some(source(&[Some(&one)]))).await?;
    // The same value under a previous key.
    add_user(2, Some(&one), None).await?;
    add_index(2, "email_index", "bb", Some(source(&[Some(&one)]))).await?;
    // From PHP.
    add_user(3, Some(&two), None).await?;
    index(3, None).await?;
    // Out of date: made from another ciphertext, which differs in case only.
    add_user(4, Some(&two), None).await?;
    index(4, Some(source(&[Some(&one)]))).await?;
    // Out of date: the column became NULL, once behind PHP's row and once behind ours.
    add_user(5, None, None).await?;
    index(5, None).await?;
    add_user(6, None, None).await?;
    index(6, Some(source(&[Some(&one)]))).await?;
    // Another value, another index, another model, and no index row at all.
    add_user(7, Some(&one), None).await?;
    add_index(7, "email_index", "cc", Some(source(&[Some(&one)]))).await?;
    add_user(8, Some(&one), None).await?;
    add_index(8, "phone_index", "aa", Some(source(&[Some(&one)]))).await?;
    add_user(9, Some(&one), None).await?;
    db::table("blind_indexes")
        .insert(values! { indexable_type: "admin", indexable_id: 9, name: "email_index", value: "aa", source: source(&[Some(&one)]) })
        .await?;
    add_user(10, Some(&one), None).await?;

    let email = || vec![covered("email", false)];
    assert_eq!(found("email_index", &["aa"], email()).await?, [1, 3]);
    assert_eq!(found("email_index", &["aa", "bb"], email()).await?, [1, 2, 3]);
    assert!(found("email_index", &["dd"], email()).await?.is_empty());
    Ok(())
}

async fn a_compound_lookup_compares_each_column() -> laravel::Result<()> {
    create_tables().await?;
    let (email, phone, new) = (ciphertext('A', "1"), ciphertext('B', "2"), ciphertext('C', "3"));
    let index = |id, source| add_index(id, "contact_index", "aa", source);
    let columns = |phone_is_null| vec![covered("email", false), covered("phone", phone_is_null)];

    add_user(1, Some(&email), Some(&phone)).await?;
    index(1, Some(source(&[Some(&email), Some(&phone)]))).await?;
    // The second column has changed since.
    add_user(2, Some(&email), Some(&new)).await?;
    index(2, Some(source(&[Some(&email), Some(&phone)]))).await?;
    // From PHP.
    add_user(3, Some(&email), Some(&phone)).await?;
    index(3, None).await?;
    add_user(4, Some(&email), None).await?;
    index(4, None).await?;
    assert_eq!(found("contact_index", &["aa"], columns(false)).await?, [1, 3]);

    // A search for an email without a phone number.
    add_user(5, Some(&email), None).await?;
    add_index(5, "contact_index", "aa", Some(source(&[Some(&email), None]))).await?;
    add_user(6, Some(&email), Some(&phone)).await?;
    add_index(6, "contact_index", "aa", Some(source(&[Some(&email), None]))).await?;
    let ids = found("contact_index", &["aa"], columns(true)).await?;
    assert!(
        ids.contains(&4) && ids.contains(&5) && !ids.contains(&6) && !ids.contains(&3),
        "{ids:?}"
    );
    Ok(())
}

async fn without_a_source_column_only_the_value_counts() -> laravel::Result<()> {
    create_tables().await?;
    let connection = db::default_connection()?;
    connection
        .schema()
        .alter("blind_indexes", |table| {
            table.drop_column("source");
        })
        .await?;
    add_user(1, Some(&ciphertext('A', "1")), None).await?;
    add_user(2, Some(&ciphertext('A', "1")), None).await?;
    db::table("blind_indexes")
        .insert(values! { indexable_type: MORPH, indexable_id: 1, name: "email_index", value: "aa" })
        .await?;

    assert_eq!(found("email_index", &["aa"], Vec::new()).await?, [1]);
    Ok(())
}

async fn the_stored_format_stays_the_same() -> laravel::Result<()> {
    create_tables().await?;
    // Written out in full. If this fails, searches no longer find the rows that applications have.
    let email = "nacl:0123456789abcdefghijklmnopqrstuvwxyzABCDEF";
    let source = "00112233\
                  44556677\
                  nacl:0123456789abcdefghijklmnopqrstuvwxy\
                  ----------------------------------------";
    add_user(1, Some(email), None).await?;
    add_index(1, "contact_index", "aa", Some(source.into())).await?;

    let columns = vec![covered("email", false), covered("phone", true)];
    assert_eq!(found("contact_index", &["aa"], columns).await?, [1]);
    Ok(())
}

async fn text_keys_need_the_collation_of_the_models_table() -> laravel::Result<()> {
    let connection = db::default_connection()?;
    let collation = match connection.driver() {
        db::Driver::MySql | db::Driver::MariaDb => "utf8mb4_unicode_ci",
        // The others compare columns whatever their collations are.
        _ => return Ok(()),
    };
    connection
        .schema()
        .create("users", |table| {
            table.collation(collation);
            table.ulid("id").primary();
            table.text("email").nullable();
        })
        .await?;
    connection
        .schema()
        .create("blind_indexes", |table| {
            table.collation(collation);
            blind_indexes(table, KeyType::Ulid);
        })
        .await?;
    let id = laravel::str::ulid();
    let email = ciphertext('A', "1");
    db::table("users").insert(values! { id: id, email: &*email }).await?;
    let row = values! {
        indexable_type: MORPH, indexable_id: id, name: "email_index", value: "aa", source: source(&[Some(&email)])
    };
    db::table("blind_indexes").insert(row).await?;

    let condition = lookup("email_index", &["aa"], vec![covered("email", false)]).condition(connection.driver());
    assert_eq!(db::table("users").filter(condition).count().await?, 1);
    Ok(())
}

#[tokio::test]
async fn a_search_starts_from_the_index_values() -> laravel::Result<()> {
    crate::support::app(crate::support::sqlite())
        .scope(async || {
            create_tables().await?;
            let lookup = lookup("email_index", &["aa"], vec![covered("email", false)]);
            let query = db::table("users").filter(lookup.condition(db::Driver::Sqlite));

            // The plan doesn't depend on the values.
            let sql = query.to_sql()?.text().replace('?', "'x'");
            let explain = AssertSqlSafe(format!("explain query plan {sql}"));
            let steps = db::default_connection()?
                .query(explain)
                .select_as::<(i64, i64, i64, String)>()
                .await?;
            let plan = steps.into_iter().map(|step| step.3).collect::<Vec<_>>().join("\n");
            assert!(plan.contains("blind_indexes_name_value_index"), "{plan}");
            assert!(!plan.contains("SCAN users"), "{plan}");
            Ok(())
        })
        .await
}
