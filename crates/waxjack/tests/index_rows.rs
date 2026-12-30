//! The index rows of a model, which follow every save. The tests read them from the database.
#![allow(clippy::unwrap_used, reason = "a failed unwrap fails the test")]
#![allow(missing_docs, reason = "the models are examples")]

mod support;

use std::future::poll_fn;
use std::pin::pin;
use std::sync::{Arc, Mutex};
use std::task::Poll;

use laravel::db::{self, Connection, FromRow, col};
use laravel::model::{HasMany, create, model, update};
use laravel::str::Ulid;
use laravel_waxjack::engine::{IndexHash, IndexSpec, Place, SlowCost, Transform};
use laravel_waxjack::{Ciphered, KeyType, Sealed, Waxjack, blind_indexes, key_ring, secret};

support::on_each_database! {
    a_create_writes_an_index_row_for_each_value
    an_update_changes_the_index_rows_of_its_columns
    a_null_has_no_index_row
    a_save_asks_the_index_no_more_than_it_has_to
    an_unreadable_value_is_not_copied
    a_delete_removes_only_the_rows_of_the_model
    a_rollback_takes_the_index_rows_back
    a_dropped_request_leaves_no_row_without_its_index
    a_copied_value_gets_a_ciphertext_of_its_own
    index_rows_are_on_the_connection_of_the_model
    other_types_of_keys_have_a_table_of_their_own
}

#[model(hooks)]
#[derive(Waxjack)]
pub struct User {
    pub id: i64,
    pub name: String,
    #[serde(skip)]
    #[blind_index(email_index, lowercase)]
    pub email: Ciphered<String, UserEmail>,
    #[serde(skip)]
    #[blind_index(ssn_index, digits_only, with = without_the_first, bits = 128, fast)]
    #[blind_index(
        ssn_end,
        last_four_digits,
        bits = 12,
        cost(opslimit = 5, iterations = 60_000),
        name = "ssn_last_four"
    )]
    pub ssn: Option<Sealed<String, UserSsn>>,
    #[serde(skip)]
    #[blind_index(age_index, fast)]
    pub age: Option<Ciphered<i64, UserAge>>,
    #[has_many]
    pub notes: HasMany<Note>,
}

fn without_the_first(value: &[u8]) -> Vec<u8> {
    value[1..].to_vec()
}

/// It has the same keys as the users.
#[model(hooks)]
#[derive(Waxjack)]
#[waxjack(table = "memos")]
pub struct Note {
    pub id: i64,
    pub user_id: i64,
    #[serde(skip)]
    #[encrypted(column = "body")]
    #[blind_index(text_index, fast)]
    #[column("message")]
    pub text: Ciphered<String, NoteText>,
}

#[model(hooks)]
#[derive(Waxjack)]
#[waxjack(blind_indexes = "patient_indexes")]
pub struct Patient {
    pub id: Ulid,
    #[serde(skip)]
    #[blind_index(email_index, fast)]
    pub email: Ciphered<String, PatientEmail>,
}

#[derive(Debug, Clone, PartialEq, FromRow)]
struct IndexRow {
    indexable_type: String,
    indexable_id: i64,
    name: String,
    value: String,
    source: String,
}

async fn create_tables(connection: &Connection) -> laravel::Result<()> {
    connection
        .schema()
        .create("users", |table| {
            table.id();
            table.string("name");
            for column in ["email", "ssn", "age"] {
                table.text(column).nullable();
            }
        })
        .await?;
    connection
        .schema()
        .create("notes", |table| {
            table.id();
            table.foreign_id("user_id");
            table.text("message");
        })
        .await?;
    connection
        .schema()
        .create("blind_indexes", |table| blind_indexes(table, KeyType::Integer))
        .await
}

async fn index_rows_on(connection: &Connection) -> laravel::Result<Vec<IndexRow>> {
    connection
        .table("blind_indexes")
        .order_by(col("indexable_type"))
        .order_by(col("indexable_id"))
        .order_by(col("name"))
        .get()
        .await
}

async fn index_rows() -> laravel::Result<Vec<IndexRow>> {
    index_rows_on(&db::default_connection()?).await
}

/// The rows of one model as `name` and `value`.
async fn values_of(morph: &str, id: i64) -> laravel::Result<Vec<(String, String)>> {
    Ok(index_rows()
        .await?
        .into_iter()
        .filter(|row| row.indexable_type == morph && row.indexable_id == id)
        .map(|row| (row.name, row.value))
        .collect())
}

fn hash(column: &str, name: &str, bits: u16, hash: IndexHash, input: &[u8]) -> laravel::Result<String> {
    let place = Place { table: "users", column };

    Ok(key_ring()?.index(place, IndexSpec { name, bits, hash }, input)?)
}

fn email_row(input: &str) -> laravel::Result<(String, String)> {
    let slow = IndexHash::Slow(SlowCost::DEFAULT);

    Ok((
        "email_index".into(),
        hash("email", "email_index", 256, slow, input.as_bytes())?,
    ))
}

fn age_row(age: i64) -> laravel::Result<(String, String)> {
    Ok((
        "age_index".into(),
        hash("age", "age_index", 256, IndexHash::Fast, &age.to_le_bytes())?,
    ))
}

fn ssn_rows(without_the_first: &str, last_four: &str) -> laravel::Result<[(String, String); 2]> {
    let slower = IndexHash::Slow(SlowCost {
        opslimit: 5,
        iterations: 60_000,
        ..SlowCost::DEFAULT
    });

    Ok([
        (
            "ssn_index".into(),
            hash("ssn", "ssn_index", 128, IndexHash::Fast, without_the_first.as_bytes())?,
        ),
        (
            "ssn_last_four".into(),
            hash("ssn", "ssn_last_four", 12, slower, last_four.as_bytes())?,
        ),
    ])
}

async fn stored(table: &str, id: i64, column: &str) -> laravel::Result<String> {
    Ok(db::table(table)
        .filter(col("id").eq(id))
        .value::<String>(column)
        .await?
        .unwrap())
}

async fn a_create_writes_an_index_row_for_each_value() -> laravel::Result<()> {
    create_tables(&db::default_connection()?).await?;
    let user = create!(User {
        name: "Rob",
        email: "Rob@Example.com",
        ssn: secret("SSN 123-45-6789"),
        age: secret(42),
    })
    .await?;

    let [ssn, last_four] = ssn_rows("23456789", "6789")?;
    assert_eq!(
        values_of("user", user.id).await?,
        [age_row(42)?, email_row("rob@example.com")?, ssn, last_four]
    );

    // Each row says what it was made from: the key, the definition of the index, and the ciphertext.
    let email = stored("users", user.id, "email").await?;
    let label = key_ring()?.index_label(
        Place {
            table: "users",
            column: "email",
        },
        IndexSpec {
            name: "email_index",
            bits: 256,
            hash: IndexHash::Slow(SlowCost::DEFAULT),
        },
        &[("email", &[Transform::Lowercase])],
        &[],
    );
    let row = index_rows().await?.into_iter().find(|row| row.name == "email_index");
    assert_eq!(row.unwrap().source, format!("{label}{}", &email[..40]));

    // The keys of this model's index depend on the names that it gives, not on those in the database.
    let mut note = create!(Note {
        user_id: user.id,
        text: "Hello"
    })
    .await?;
    let place = Place {
        table: "memos",
        column: "body",
    };
    let spec = IndexSpec {
        name: "text_index",
        bits: 256,
        hash: IndexHash::Fast,
    };
    let expected = key_ring()?.index(place, spec, b"Hello")?;
    assert_eq!(values_of("note", note.id).await?, [("text_index".into(), expected)]);
    let row = index_rows().await?.into_iter().find(|row| row.name == "text_index");
    assert!(
        row.unwrap()
            .source
            .starts_with(&key_ring()?.index_label(place, spec, &[("body", &[])], &[]))
    );
    update!(note { text: "Goodbye" }).await?;
    let expected = key_ring()?.index(place, spec, b"Goodbye")?;
    assert_eq!(values_of("note", note.id).await?, [("text_index".into(), expected)]);

    // The function in the steps of this index has its name in the label.
    let place = Place {
        table: "users",
        column: "ssn",
    };
    let spec = IndexSpec {
        name: "ssn_index",
        bits: 128,
        ..spec
    };
    let steps = [(
        "ssn",
        [Transform::DigitsOnly, Transform::Custom(without_the_first)].as_slice(),
    )];
    let label = key_ring()?.index_label(place, spec, &steps, &["without_the_first"]);
    let row = index_rows().await?.into_iter().find(|row| row.name == "ssn_index");
    assert!(row.unwrap().source.starts_with(&label));
    Ok(())
}

async fn an_update_changes_the_index_rows_of_its_columns() -> laravel::Result<()> {
    create_tables(&db::default_connection()?).await?;
    let mut user = create!(User {
        name: "Rob",
        email: "rob@example.com",
        age: secret(42)
    })
    .await?;
    let other = create!(User {
        name: "Ann",
        email: "ann@example.com",
        age: secret(42)
    })
    .await?;
    let before = index_rows().await?;

    update!(user { name: "Robert" }).await?;
    assert_eq!(index_rows().await?, before);

    update!(user {
        email: "robert@example.com"
    })
    .await?;
    let after = index_rows().await?;
    assert_eq!(
        values_of("user", user.id).await?,
        [age_row(42)?, email_row("robert@example.com")?]
    );
    let email = stored("users", user.id, "email").await?;
    let changed: Vec<_> = after.iter().filter(|row| !before.contains(row)).collect();
    assert_eq!(changed.len(), 1);
    assert!(changed[0].source.ends_with(&email[..40]));
    assert_eq!(after.len(), before.len());

    assert_eq!(
        values_of("user", other.id).await?,
        [age_row(42)?, email_row("ann@example.com")?]
    );
    Ok(())
}

async fn a_null_has_no_index_row() -> laravel::Result<()> {
    create_tables(&db::default_connection()?).await?;
    let mut user = create!(User {
        name: "Rob",
        email: "rob@example.com"
    })
    .await?;
    let email = email_row("rob@example.com")?;
    assert_eq!(values_of("user", user.id).await?, std::slice::from_ref(&email));

    update!(user {
        ssn: secret("SSN 123-45-6789"),
        age: secret(42)
    })
    .await?;
    let [ssn, last_four] = ssn_rows("23456789", "6789")?;
    assert_eq!(
        values_of("user", user.id).await?,
        [age_row(42)?, email.clone(), ssn, last_four]
    );

    update!(user { ssn: None }).await?;
    assert_eq!(values_of("user", user.id).await?, [age_row(42)?, email]);
    Ok(())
}

/// Slow hashes are computed for the columns that change, and creates never wait for each other.
async fn a_save_asks_the_index_no_more_than_it_has_to() -> laravel::Result<()> {
    create_tables(&db::default_connection()?).await?;
    let queries = Arc::new(Mutex::new(Vec::new()));
    let heard = Arc::clone(&queries);
    db::listen(move |query| {
        if query.sql.contains("blind_indexes") {
            let verb = query.sql.split(' ').next().map(str::to_lowercase);
            heard.lock().unwrap().push(verb.unwrap());
        }
    });
    let new_queries = || std::mem::take(&mut *queries.lock().unwrap());

    let mut user = create!(User {
        name: "Rob",
        email: "rob@example.com"
    })
    .await?;
    assert_eq!(new_queries(), ["insert"]);

    update!(user { name: "Robert" }).await?;
    assert!(new_queries().is_empty());

    update!(user { age: secret(42) }).await?;
    assert_eq!(new_queries(), ["insert"]);

    db::table("blind_indexes")
        .filter(col("name").eq("email_index"))
        .update(db::values! { value: "not computed again" })
        .await?;
    new_queries();
    update!(user { age: None }).await?;
    assert_eq!(new_queries(), ["delete"]);
    assert_eq!(
        values_of("user", user.id).await?,
        [("email_index".into(), "not computed again".into())]
    );
    Ok(())
}

async fn an_unreadable_value_is_not_copied() -> laravel::Result<()> {
    create_tables(&db::default_connection()?).await?;
    let mut user = create!(User {
        name: "Rob",
        email: "rob@example.com",
        ssn: secret("SSN 123-45-6789")
    })
    .await?;
    db::table("users")
        .insert(db::values! { name: "Ann", email: stored("users", user.id, "email").await?, ssn: "nacl:damaged" })
        .await?;
    let damaged = User::query().filter(User::name.eq("Ann")).first().await?.unwrap();
    let before = index_rows().await?;

    let result = create!(User {
        name: "Copy",
        email: "copy@example.com",
        ssn: damaged.ssn.clone()
    })
    .await;
    assert!(result.is_err());
    let result = db::transaction(async |_| {
        update!(user {
            ssn: damaged.ssn.clone()
        })
        .await
    })
    .await;
    assert!(result.is_err());

    assert_eq!(db::table("users").count().await?, 2);
    assert_eq!(index_rows().await?, before);
    Ok(())
}

async fn a_delete_removes_only_the_rows_of_the_model() -> laravel::Result<()> {
    create_tables(&db::default_connection()?).await?;
    let user = create!(User {
        name: "Rob",
        email: "rob@example.com"
    })
    .await?;
    let other = create!(User {
        name: "Ann",
        email: "ann@example.com"
    })
    .await?;
    let note = create!(Note {
        user_id: other.id,
        text: "Hello"
    })
    .await?;
    assert_eq!(user.id, note.id);

    user.delete().await?;

    let left: Vec<_> = index_rows()
        .await?
        .into_iter()
        .map(|row| (row.indexable_type, row.indexable_id))
        .collect();
    assert_eq!(left, [("note".into(), note.id), ("user".into(), other.id)]);
    Ok(())
}

async fn a_rollback_takes_the_index_rows_back() -> laravel::Result<()> {
    create_tables(&db::default_connection()?).await?;
    let user = create!(User {
        name: "Rob",
        email: "rob@example.com",
        age: secret(42)
    })
    .await?;
    let before = index_rows().await?;

    let mut changed = user.clone();
    let result: laravel::Result<()> = db::transaction(async |_| {
        create!(User {
            name: "Ann",
            email: "ann@example.com"
        })
        .await?;
        update!(changed {
            email: "robert@example.com",
            age: None
        })
        .await?;
        assert_eq!(index_rows().await?.len(), 2);
        changed.delete().await?;
        assert_eq!(index_rows().await?.len(), 1);

        Err(laravel::Error::msg("stop"))
    })
    .await;

    assert_eq!(result.unwrap_err().to_string(), "stop");
    assert_eq!(index_rows().await?, before);
    assert_eq!(db::table("users").count().await?, 1);
    Ok(())
}

/// Polls a future until it has waited `times` times, then drops it.
async fn drop_after<T>(mut times: usize, future: impl Future<Output = T>) -> Option<T> {
    let mut future = pin!(future);

    poll_fn(|context| match future.as_mut().poll(context) {
        Poll::Ready(output) => Poll::Ready(Some(output)),
        Poll::Pending if times == 0 => Poll::Ready(None),
        Poll::Pending => {
            times -= 1;
            Poll::Pending
        }
    })
    .await
}

/// The framework drops a request when its browser disconnects. Here that happens at each point where the code waits.
async fn a_dropped_request_leaves_no_row_without_its_index() -> laravel::Result<()> {
    create_tables(&db::default_connection()?).await?;

    let mut drops = 0;
    loop {
        let write = db::transaction(async |_| {
            create!(User {
                name: "Rob",
                email: "rob@example.com",
                age: secret(42)
            })
            .await
        });
        let written = drop_after(drops, write).await;

        for id in db::table("users").pluck::<i64>("id").await? {
            let expected = [age_row(42)?, email_row("rob@example.com")?];
            assert_eq!(values_of("user", id).await?, expected, "after {drops} times");
        }
        if let Some(written) = written {
            written?;
            break;
        }
        drops += 1;
    }

    assert!(drops > 0, "it never waited");
    Ok(())
}

async fn a_copied_value_gets_a_ciphertext_of_its_own() -> laravel::Result<()> {
    create_tables(&db::default_connection()?).await?;
    let user = create!(User {
        name: "Rob",
        email: "rob@example.com",
        ssn: secret("SSN 123-45-6789")
    })
    .await?;
    let copy = create!(User { ..user.replicate() }).await?;
    let third = create!(User {
        name: "Third",
        email: copy.email.clone()
    })
    .await?;

    let mut ciphertexts = Vec::new();
    for id in [user.id, copy.id, third.id] {
        ciphertexts.push(stored("users", id, "email").await?);
    }
    for id in [user.id, copy.id] {
        ciphertexts.push(stored("users", id, "ssn").await?);
    }
    ciphertexts.sort_unstable();
    ciphertexts.dedup();
    assert_eq!(ciphertexts.len(), 5);

    assert_eq!(*third.email, "rob@example.com");
    assert_eq!(copy.ssn.unwrap().open()?, "SSN 123-45-6789");
    assert_eq!(values_of("user", user.id).await?, values_of("user", copy.id).await?);
    Ok(())
}

async fn index_rows_are_on_the_connection_of_the_model() -> laravel::Result<()> {
    db::manager().add_connection("archive", support::sqlite());
    let (default, archive) = (db::default_connection()?, db::connection("archive")?);
    create_tables(&default).await?;
    create_tables(&archive).await?;

    db::using_connection("archive", async {
        create!(User {
            name: "Rob",
            email: "rob@example.com",
            age: secret(42)
        })
        .await
    })
    .await?;
    let rows = index_rows_on(&archive).await?;
    assert_eq!(rows.len(), 2);

    let mut user = User::query().connection("archive").first().await?.unwrap();
    update!(user {
        email: "robert@example.com"
    })
    .await?;
    assert_ne!(index_rows_on(&archive).await?, rows);
    update!(user { age: None }).await?;
    assert_eq!(index_rows_on(&archive).await?.len(), 1);

    // The relation leads to the connection of the user.
    let note = create!(user.notes() { text: "Hello" }).await?;
    assert_eq!(index_rows_on(&archive).await?.len(), 2);

    note.delete().await?;
    user.delete().await?;
    assert_eq!(index_rows_on(&archive).await?, []);
    assert_eq!(index_rows().await?, []);
    Ok(())
}

async fn other_types_of_keys_have_a_table_of_their_own() -> laravel::Result<()> {
    let connection = db::default_connection()?;
    connection
        .schema()
        .create("patients", |table| {
            table.ulid("id").primary();
            table.text("email");
        })
        .await?;
    connection
        .schema()
        .create("patient_indexes", |table| blind_indexes(table, KeyType::Ulid))
        .await?;
    let ids = || db::table("patient_indexes").pluck::<Ulid>("indexable_id");

    let patient = create!(Patient {
        email: "rob@example.com"
    })
    .await?;
    assert_eq!(ids().await?, [patient.id]);

    patient.delete().await?;
    assert_eq!(ids().await?, []);
    Ok(())
}
