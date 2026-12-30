//! The table for blind indexes and the constraint on encrypted columns, on each database.
#![allow(clippy::unwrap_used, reason = "a failed unwrap fails the test")]

mod support;

use laravel::db::{self, IntoExpr, col, values};
use laravel::str::{ulid, uuid7};
use laravel_waxjack::{KeyType, add_source, blind_indexes, is_ciphertext, is_ciphertext_of};

support::on_each_database! {
    the_index_table_takes_every_type_of_key
    an_index_table_can_have_a_name_of_24_characters
    add_source_keeps_the_rows_of_phps_table
    an_encrypted_column_refuses_plaintext
    two_tables_can_have_an_encrypted_column_of_the_same_name
    existing_plaintext_stops_the_constraint
    the_constraint_takes_the_prefixes_of_custom_backends
}

async fn the_index_table_takes_every_type_of_key() -> laravel::Result<()> {
    check_index_table("integer_indexes", KeyType::Integer, [i64::MAX, 1]).await?;
    check_index_table("uuid_indexes", KeyType::Uuid, [uuid7(), uuid7()]).await?;
    check_index_table("ulid_indexes", KeyType::Ulid, [ulid(), ulid()]).await?;
    check_index_table("string_indexes", KeyType::String, ["a".repeat(255), "b".to_owned()]).await
}

async fn check_index_table<K: IntoExpr + Clone>(name: &str, key: KeyType, ids: [K; 2]) -> laravel::Result<()> {
    let connection = db::default_connection()?;
    connection
        .schema()
        .create(name, |table| blind_indexes(table, key))
        .await?;
    assert!(connection.schema().has_index(name, ["name", "value"]).await?, "{name}");

    let row = |id: &K, morph: &str, index: &str| {
        values! {
            indexable_type: morph,
            indexable_id: id.clone(),
            name: index,
            // The longest value there is, of 512 bits.
            value: "ab".repeat(64),
            source: "x".repeat(1000),
        }
    };
    let [one, two] = &ids;
    let long = "i".repeat(255);
    db::table(name)
        .insert([
            row(one, "App\\Models\\User", "email_index"),
            row(one, "App\\Models\\User", &long),
            row(two, "App\\Models\\User", "email_index"),
            row(one, "App\\Models\\Customer", "email_index"),
        ])
        .await?;
    let repeated = row(one, "App\\Models\\User", "email_index");
    let repeated = db::table(name).insert(repeated).await.unwrap_err();
    assert!(db::is_unique_violation(&repeated), "{name}: {repeated:?}");

    let rows = db::table(name).filter(col("indexable_id").eq(one.clone()));
    assert_eq!(rows.count().await?, 3, "{name}");
    Ok(())
}

async fn an_index_table_can_have_a_name_of_24_characters() -> laravel::Result<()> {
    let name = "department_blind_indexes";
    assert_eq!(name.len(), 24);

    check_index_table(name, KeyType::Integer, [1, 2]).await
}

async fn add_source_keeps_the_rows_of_phps_table() -> laravel::Result<()> {
    let connection = db::default_connection()?;
    // The migration of spatie/laravel-ciphersweet.
    connection
        .schema()
        .create("blind_indexes", |table| {
            table.morphs("indexable");
            table.string("name");
            table.string("value");
            table.index(["name", "value"]);
            table.unique(["indexable_type", "indexable_id", "name"]);
        })
        .await?;
    let row = values! { indexable_type: "App\\Models\\User", indexable_id: 7, name: "email_index", value: "0a1b" };
    db::table("blind_indexes").insert(row).await?;

    connection.schema().alter("blind_indexes", add_source).await?;

    let rows = db::query!("select indexable_type, indexable_id, name, value, source from blind_indexes")
        .select_as::<(String, i64, String, String, Option<String>)>()
        .await?;
    assert_eq!(
        rows,
        [("App\\Models\\User".into(), 7, "email_index".into(), "0a1b".into(), None)]
    );
    assert!(
        connection
            .schema()
            .has_unique("blind_indexes", ["indexable_type", "indexable_id", "name"])
            .await?
    );

    // PHP names its four columns when it writes, so it can still do so.
    let row = values! { indexable_type: "App\\Models\\User", indexable_id: 8, name: "email_index", value: "0a1b" };
    db::table("blind_indexes").insert(row).await?;
    Ok(())
}

async fn users_with_emails(emails: &[Option<&str>]) -> laravel::Result<()> {
    db::default_connection()?
        .schema()
        .create("users", |table| {
            table.id();
            table.text("email").nullable();
        })
        .await?;
    for email in emails {
        db::table("users").insert(values! { email: *email }).await?;
    }

    Ok(())
}

/// Whether the database takes the value. An error other than the constraint's fails the test.
async fn is_accepted(email: Option<&str>) -> bool {
    match db::table("users").insert(values! { email: email }).await {
        Ok(_) => true,
        Err(error) if db::is_check_violation(&error) => false,
        Err(error) => panic!("{error:?}"),
    }
}

async fn an_encrypted_column_refuses_plaintext() -> laravel::Result<()> {
    users_with_emails(&[None, Some("nacl:abc")]).await?;

    db::default_connection()?
        .schema()
        .alter("users", |table| {
            table.check("users_email_check", is_ciphertext("email"))
        })
        .await?;

    assert_eq!(db::table("users").count().await?, 2);
    for email in [None, Some("nacl:abc"), Some("brng:abc"), Some("fips:abc")] {
        assert!(is_accepted(email).await, "{email:?}");
    }
    for email in ["", "rob@example.com", "NACL:abc", " nacl:abc", "nacl", "kms1:abc"] {
        assert!(!is_accepted(Some(email)).await, "{email:?}");
    }
    let update = db::table("users")
        .filter(col("id").eq(1))
        .update(values! { email: "rob@example.com" });
    assert!(db::is_check_violation(&update.await.unwrap_err()));
    Ok(())
}

async fn two_tables_can_have_an_encrypted_column_of_the_same_name() -> laravel::Result<()> {
    let connection = db::default_connection()?;
    for table in ["users", "customers"] {
        connection
            .schema()
            .create(table, |blueprint| {
                blueprint.id();
                for column in ["email", "phone"] {
                    blueprint.text(column).nullable();
                    blueprint.check(format!("{table}_{column}_check"), is_ciphertext(column));
                }
            })
            .await?;
        for values in [values! { email: "rob@example.com" }, values! { phone: "01632 960001" }] {
            let refused = db::table(table).insert(values).await.unwrap_err();
            assert!(db::is_check_violation(&refused), "{table}: {refused:?}");
        }
    }
    Ok(())
}

async fn existing_plaintext_stops_the_constraint() -> laravel::Result<()> {
    users_with_emails(&[Some("rob@example.com")]).await?;

    let connection = db::default_connection()?;
    assert!(
        connection
            .schema()
            .alter("users", |table| table
                .check("users_email_check", is_ciphertext("email")))
            .await
            .is_err()
    );

    assert_eq!(
        db::table("users").value::<String>("email").await?.as_deref(),
        Some("rob@example.com")
    );
    Ok(())
}

async fn the_constraint_takes_the_prefixes_of_custom_backends() -> laravel::Result<()> {
    users_with_emails(&[]).await?;

    db::default_connection()?
        .schema()
        .alter("users", |table| {
            table.check("users_email_check", is_ciphertext_of("email", ["nacl:", "acme:"]));
        })
        .await?;

    assert!(is_accepted(Some("acme:abc")).await);
    assert!(is_accepted(Some("nacl:abc")).await);
    assert!(!is_accepted(Some("fips:abc")).await);
    Ok(())
}
