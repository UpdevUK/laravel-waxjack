//! The commands that encrypt existing rows and that check them. The tests compare what the database holds.
#![allow(clippy::unwrap_used, reason = "a failed unwrap fails the test")]
#![allow(missing_docs, reason = "the models are examples")]

mod support;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use laravel::Application;
use laravel::config::database::{ConnectionConfig, Endpoint};
use laravel::console::Signal;
use laravel::db::{self, AssertSqlSafe, Connection, Driver, FromRow, Json, Values, col, values};
use laravel::model::{create, model, update};
use laravel::str::{Ulid, Uuid};
use laravel_waxjack::engine::{
    Backend, Binding, Boring, FipsAlgorithms, JsonKey, JsonPath, KeyRing, Nacl, Place, RootKey, Suite,
};
use laravel_waxjack::{
    Ciphered, KeyProvider, KeyType, Sealed, Waxjack, WaxjackConfig, blind_indexes, is_ciphertext, secret,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use support::commands::{run, run_until, set_app};
use support::{IndexRow, KEY, PREVIOUS_KEY, index_rows};
use tokio::sync::Notify;

support::on_each_database! {
    with crate::application;
    a_mixed_table_ends_under_the_current_key
    a_check_finds_the_same_and_changes_nothing
    a_new_column_and_a_new_index_are_filled
    a_wrong_key_changes_nothing
    damaged_values_say_nothing_about_the_key
    a_column_that_is_not_text_stops_the_run
    missing_tables_and_columns_stop_the_run
    a_bad_row_is_left_alone_and_the_others_are_done
    a_row_and_its_index_rows_are_written_together
    a_run_stops_when_the_database_refuses_everything
    a_run_goes_on_when_the_database_refuses_some_rows
    a_stopped_run_can_be_repeated
    a_run_can_start_with_the_highest_key
    edits_during_a_run_are_not_lost
    changes_that_are_not_committed_yet_are_waited_for
    a_plain_value_is_bound_to_what_its_row_has_in_the_end
    a_deadlock_is_no_problem
    index_rows_that_somebody_is_changing_are_waited_for
    edits_during_a_check_are_no_problem
    two_runs_do_not_disturb_each_other
    outdated_index_rows_are_found
    indexes_are_rebuilt_on_demand
    index_rows_of_other_models_are_not_looked_at
    unused_index_rows_are_pruned
    a_model_without_an_index_prunes_nothing_of_another
    a_model_without_an_index_can_have_other_keys_than_the_index_table
    a_run_can_be_stopped_while_it_prunes
    a_table_that_php_writes_to_is_pruned_by_name
    values_keep_their_binding
    documents_are_encrypted_leaf_by_leaf
    a_document_keeps_what_its_type_leaves_out
    a_document_says_something_about_the_key_only_if_it_opens
    a_null_that_php_encrypted_becomes_null
    a_null_that_php_encrypted_needs_a_nullable_column
    the_index_rows_that_php_has_for_null_are_kept
    keys_are_used_as_the_database_has_them
    an_index_covers_what_a_trigger_makes_of_a_row
}

#[model(hooks)]
#[derive(Waxjack)]
#[blind_index(town_and_email(columns(town, email), fast))]
pub struct User {
    pub id: i64,
    pub town: String,
    #[serde(skip)]
    #[blind_index(email_index(fast))]
    pub email: Ciphered<String, UserEmail>,
    #[serde(skip)]
    #[blind_index(age_index(fast))]
    pub age: Option<Ciphered<i64, UserAge>>,
    #[serde(skip)]
    pub note: Option<Sealed<String, UserNote>>,
}

/// Another model of the same table, whose index rows can't be told from those of the users.
#[model(table = "users", morph = "user", hooks)]
#[derive(Waxjack)]
pub struct Contact {
    pub id: i64,
    #[serde(skip)]
    #[blind_index(note_index(fast))]
    pub note: Option<Ciphered<String, ContactNote>>,
}

/// Its index rows would have the name of the users, but it has no index.
#[model(morph = "user", hooks)]
#[derive(Waxjack)]
pub struct Visitor {
    pub id: i64,
    #[serde(skip)]
    pub note: Option<Sealed<String, VisitorNote>>,
}

/// It has no index, and its keys don't fit into the index table.
#[model(hooks)]
#[derive(Waxjack)]
pub struct Parcel {
    pub id: Uuid,
    #[serde(skip)]
    pub note: Sealed<String, ParcelNote>,
}

/// Its values are bound to their rows.
#[model(hooks)]
#[derive(Waxjack)]
#[waxjack(blind_indexes = "patient_indexes")]
pub struct Patient {
    pub id: Ulid,
    pub clinic: Option<String>,
    #[serde(skip)]
    #[encrypted(bind(id, clinic))]
    #[blind_index(record_index(fast))]
    pub record: Ciphered<String, PatientRecord>,
}

#[model(hooks)]
#[derive(Waxjack)]
pub struct Profile {
    pub id: i64,
    #[serde(skip)]
    #[encrypted(leaves(ssn, age = int), clear(theme))]
    pub document: Option<Ciphered<Json<Value>, ProfileDocument>>,
}

/// Its documents can have more than the type says.
#[model(hooks)]
#[derive(Waxjack)]
pub struct Survey {
    pub id: i64,
    pub town: String,
    #[serde(skip)]
    #[encrypted(bind = "town")]
    pub whole: Option<Ciphered<Json<Answers>, SurveyWhole>>,
    #[serde(skip)]
    #[encrypted(bind = "town", leaves(ssn, age = int), clear(contact))]
    pub leaves: Option<Ciphered<Json<Answers>, SurveyLeaves>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Answers {
    pub ssn: String,
    pub contact: Phone,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Phone {
    pub phone: String,
}

/// Its key has a type of its own on PostgreSQL.
#[model(hooks)]
#[derive(Waxjack)]
#[waxjack(blind_indexes = "device_indexes")]
pub struct Device {
    pub id: Uuid,
    #[serde(skip)]
    #[blind_index(serial_index(fast))]
    pub serial: Ciphered<String, DeviceSerial>,
}

/// Its name has 32 characters, and so could be a key.
#[model(hooks)]
#[derive(Waxjack)]
pub struct OrganisationMembershipInvitation {
    pub id: i64,
    #[serde(skip)]
    pub email: Ciphered<String, InvitationEmail>,
}

#[model(hooks)]
#[derive(Waxjack)]
#[waxjack(shared_with_php, blind_indexes = "php_indexes")]
pub struct Customer {
    pub id: i64,
    #[serde(skip)]
    #[blind_index(email_index(fast))]
    pub email: Ciphered<String, CustomerEmail>,
    #[serde(skip)]
    #[blind_index(phone_index(last_four_digits, fast))]
    pub phone: Option<Ciphered<String, CustomerPhone>>,
    #[serde(skip)]
    #[blind_index(member_index(fast))]
    pub is_member: Option<Ciphered<bool, CustomerIsMember>>,
}

#[model(hooks)]
#[derive(Waxjack)]
pub struct Answer {
    pub id: i64,
    #[serde(skip)]
    pub is_smoker: Option<Ciphered<bool, AnswerIsSmoker>>,
    #[serde(skip)]
    pub is_member: Ciphered<bool, AnswerIsMember>,
    #[serde(skip)]
    pub token: Option<Sealed<Vec<u8>, AnswerToken>>,
}

fn application(connection: ConnectionConfig) -> Application {
    let app = support::configure(connection)
        .with_env(
            "WAXJACK_PLAINTEXT_COLUMNS",
            "users.email,users.age,users.note,surveys.whole,surveys.leaves",
        )
        .create();
    set_app(&app);

    app
}

async fn create_users(connection: &Connection) -> laravel::Result<()> {
    connection
        .schema()
        .create("users", |table| {
            table.id();
            table.string("town").default("York");
            table.text("email");
            table.text("age").nullable();
            table.text("note").nullable();
            table.string("updated_at").default("yesterday");
        })
        .await?;
    connection
        .schema()
        .create("blind_indexes", |table| blind_indexes(table, KeyType::Integer))
        .await
}

async fn create_patients(connection: &Connection) -> laravel::Result<()> {
    connection
        .schema()
        .create("patients", |table| {
            table.ulid("id").primary();
            table.string("clinic").nullable();
            table.text("record");
        })
        .await?;
    connection
        .schema()
        .create("patient_indexes", |table| blind_indexes(table, KeyType::Ulid))
        .await
}

fn ring(backend: Arc<dyn Backend>, key: &str) -> KeyRing {
    KeyRing::new(Suite::new(backend, RootKey::parse(key).unwrap()), [])
}

fn seal_with(ring: &KeyRing, table: &str, column: &str, value: &[u8]) -> String {
    ring.seal(Place { table, column }, b"", value).unwrap()
}

/// Encrypts a value as an instance with the current key would do.
fn current(column: &str, value: &str) -> String {
    seal_with(&ring(Arc::new(Nacl), KEY), "users", column, value.as_bytes())
}

fn previous(column: &str, value: &str) -> String {
    seal_with(&ring(Arc::new(Boring), PREVIOUS_KEY), "users", column, value.as_bytes())
}

/// The value that a ciphertext has under the current key alone.
fn opened(table: &str, column: &str, text: &str) -> Vec<u8> {
    let opened = ring(Arc::new(Nacl), KEY).open(Place { table, column }, b"", text);

    opened.unwrap().bytes.to_vec()
}

/// A row of the users as the database has it.
#[derive(Debug, Clone, PartialEq, FromRow)]
struct Raw {
    id: i64,
    town: String,
    email: String,
    age: Option<String>,
    note: Option<String>,
    updated_at: String,
}

async fn raw_users() -> laravel::Result<Vec<Raw>> {
    db::table("users").order_by(col("id")).get().await
}

/// What the tables hold.
async fn everything() -> laravel::Result<(Vec<Raw>, Vec<IndexRow>)> {
    Ok((raw_users().await?, index_rows().await?))
}

/// The names of the index rows of a user.
async fn index_names(id: i64) -> laravel::Result<Vec<String>> {
    let rows = index_rows().await?.into_iter();

    Ok(rows
        .filter(|row| row.indexable_type == "user" && row.indexable_id == id)
        .map(|row| row.name)
        .collect())
}

async fn insert_mixed_users() -> laravel::Result<()> {
    let age = |ring: KeyRing, age: i64| seal_with(&ring, "users", "age", &age.to_le_bytes());
    let rows = [
        values! { town: "Rye", email: "plain@example.com", age: "41", note: "a plain note" },
        values! {
            town: "Rye",
            email: previous("email", "old@example.com"),
            age: age(ring(Arc::new(Boring), PREVIOUS_KEY), 42),
            note: "another plain note"
        },
        values! {
            town: "Rye",
            email: current("email", "new@example.com"),
            age: age(ring(Arc::new(Nacl), KEY), 43),
            note: current("note", "a note")
        },
        values! { town: "Rye", email: "", age: None::<String>, note: None::<String> },
    ];
    for row in rows {
        db::table("users").insert(row).await?;
    }

    Ok(())
}

async fn a_mixed_table_ends_under_the_current_key() -> laravel::Result<()> {
    create_users(&db::default_connection()?).await?;
    insert_mixed_users().await?;
    let before = raw_users().await?;

    let text = run("encrypt User", 0).await;
    assert!(
        text.contains("`User`: 4 rows, 5 values encrypted, 2 values moved to the current key, 11 index rows written\n"),
        "{text}"
    );

    let after = everything().await?;
    let emails = ["plain@example.com", "old@example.com", "new@example.com", ""];
    let notes = [Some("a plain note"), Some("another plain note"), Some("a note"), None];
    for (index, row) in after.0.iter().enumerate() {
        assert_eq!(opened("users", "email", &row.email), emails[index].as_bytes());
        let age = row.age.as_deref().map(|age| opened("users", "age", age));
        assert_eq!(age, (index < 3).then(|| (41 + index as i64).to_le_bytes().to_vec()));
        let note = row.note.as_deref().map(|note| opened("users", "note", note));
        assert_eq!(note.as_deref(), notes[index].map(str::as_bytes));
        assert_eq!((&*row.town, &*row.updated_at), ("Rye", "yesterday"));
    }
    // What was right already isn't touched.
    assert_eq!(after.0[2], before[2]);

    for (index, email) in emails.iter().enumerate() {
        let found = User::query()
            .filter(User::email_index.matches(*email).await?)
            .get()
            .await?;
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].id, index as i64 + 1);
        let found = User::town_and_email.first(User::query(), ("Rye", *email)).await?;
        assert_eq!(found.unwrap().id, index as i64 + 1);
    }
    let found = User::query().filter(User::age_index.matches(42).await?).get().await?;
    assert_eq!(found.len(), 1);
    assert_eq!(index_names(4).await?, ["email_index", "town_and_email"]);

    let text = run("encrypt User", 0).await;
    assert!(text.contains("`User`: 4 rows, nothing to do\n"), "{text}");
    assert_eq!(everything().await?, after);
    run("check User", 0).await;
    Ok(())
}

async fn a_check_finds_the_same_and_changes_nothing() -> laravel::Result<()> {
    create_users(&db::default_connection()?).await?;
    insert_mixed_users().await?;
    let before = everything().await?;

    let text = run("check User", 1).await;
    assert!(
        text.contains(
            "`User`: 4 rows, 5 values not encrypted, 2 values not under the current key, 11 index rows missing or out of \
 date\n"
        ),
        "{text}"
    );
    assert_eq!(everything().await?, before);

    run("encrypt User", 0).await;
    let text = run("check User", 0).await;
    let key = RootKey::parse(KEY)?.id();
    assert!(text.contains(&key), "{text}");

    // Each of these is reason enough.
    let (users, indexes) = everything().await?;
    for (table, change) in [
        ("users", values! { email: previous("email", "new@example.com") }),
        ("users", values! { note: "plain" }),
        ("users", values! { town: "York" }),
        ("users", values! { note: "nacl:damaged" }),
        ("blind_indexes", values! { source: "another" }),
    ] {
        db::table(table).update(change).await?;
        run("check User", 1).await;
        for user in &users {
            let Raw { town, email, note, .. } = user.clone();
            let row = db::table("users").filter(col("id").eq(user.id));
            row.update(values! { town: town, email: email, note: note }).await?;
        }
        for row in &indexes {
            let rows = db::table("blind_indexes")
                .filter(col("indexable_id").eq(row.indexable_id))
                .filter(col("name").eq(&row.name));
            rows.update(values! { source: row.source.clone() }).await?;
        }
        run("check User", 0).await;
    }
    db::table("blind_indexes")
        .filter(col("name").eq("age_index"))
        .delete()
        .await?;
    run("check User", 1).await;
    Ok(())
}

async fn a_new_column_and_a_new_index_are_filled() -> laravel::Result<()> {
    create_users(&db::default_connection()?).await?;
    for (name, note) in [("rob", Some("one")), ("ann", None)] {
        db::transaction(async |_| {
            create!(User {
                town: "Rye",
                email: format!("{name}@example.com"),
                age: secret(42),
                note: secret(note),
            })
            .await
        })
        .await?;
    }
    // As if `note` had just become an encrypted column, and `age` had just got its index.
    db::table("users")
        .filter(col("id").eq(1))
        .update(values! { note: "one" })
        .await?;
    db::table("blind_indexes")
        .filter(col("name").eq("age_index"))
        .delete()
        .await?;
    let (users, indexes) = everything().await?;

    run("encrypt User", 0).await;
    let (now, indexes_now) = everything().await?;
    assert_eq!(opened("users", "note", now[0].note.as_deref().unwrap()), b"one");
    assert_eq!((&now[0].email, &now[0].age), (&users[0].email, &users[0].age));
    assert_eq!(now[1], users[1]);
    assert_eq!(indexes_now.len(), 6);
    assert!(indexes.iter().all(|row| indexes_now.contains(row)));

    // The other model has another index for the same column.
    run("encrypt Contact", 0).await;
    let found = Contact::query().filter(Contact::note_index.matches("one").await?);
    assert_eq!(found.get().await?.len(), 1);
    Ok(())
}

async fn a_wrong_key_changes_nothing() -> laravel::Result<()> {
    const ANOTHER_KEY: &str = "3333333333333333333333333333333333333333333333333333333333333333";
    create_users(&db::default_connection()?).await?;
    let foreign = ring(Arc::new(Nacl), ANOTHER_KEY);
    let email = seal_with(&foreign, "users", "email", b"rob@example.com");
    // Plain rows at both ends, and more of them than are looked at.
    for id in 1..=60 {
        let email = if id == 30 {
            email.clone()
        } else {
            format!("{id}@example.com")
        };
        db::table("users").insert(values! { id: id, email: email }).await?;
    }
    let before = everything().await?;
    for command in ["encrypt User", "encrypt Contact User", "check User"] {
        let text = run(command, 1).await;
        assert!(text.contains("the key is probably wrong"), "{text}");
        assert_eq!(everything().await?, before);
    }

    // One value that can be opened is enough. The other is reported.
    let row = db::table("users").filter(col("id").eq(31));
    row.update(values! { note: previous("note", "a note") }).await?;
    let text = run("encrypt User", 1).await;
    assert!(text.contains("59 values encrypted, 1 value moved"), "{text}");
    assert!(text.contains("`User` 30: can't read `User.email`"), "{text}");
    assert_eq!(raw_users().await?[29], before.0[29]);
    Ok(())
}

async fn damaged_values_say_nothing_about_the_key() -> laravel::Result<()> {
    create_users(&db::default_connection()?).await?;
    let foreign = ring(Arc::new(Nacl), &"3".repeat(64));
    let fips = ring(Arc::new(FipsAlgorithms), KEY);
    let age = |ring: &KeyRing, value: &[u8]| Some(seal_with(ring, "users", "age", value));
    for (ages, is_wrong) in [
        ([Some("nacl:AAAA".to_owned()), None], false),
        // The first one isn't an integer. That can be seen only with the right key.
        (
            [
                age(&ring(Arc::new(Nacl), KEY), b"old"),
                age(&foreign, &41_i64.to_le_bytes()),
            ],
            false,
        ),
        ([age(&fips, &41_i64.to_le_bytes()), None], true),
    ] {
        db::table("users").delete().await?;
        for age in ages {
            let row = values! { email: "rob@example.com", age: age };
            db::table("users").insert(row).await?;
        }
        let text = run("encrypt User", 1).await;
        assert_eq!(text.contains("the key is probably wrong"), is_wrong, "{text}");
        assert_eq!(text.contains("Nothing was changed"), is_wrong, "{text}");
    }
    Ok(())
}

async fn a_column_that_is_not_text_stops_the_run() -> laravel::Result<()> {
    let connection = db::default_connection()?;
    create_users(&connection).await?;
    let schema = || connection.schema();
    schema()
        .alter("users", |table| {
            table.drop_column("age");
        })
        .await?;
    schema()
        .alter("users", |table| {
            table.big_integer("age").nullable();
        })
        .await?;
    let row = values! { email: "rob@example.com", age: 42 };
    db::table("users").insert(row).await?;

    // The other model could be encrypted, but nothing is changed if one of them can't be.
    let text = run("encrypt Contact User", 1).await;
    assert!(text.contains("`users.age` can't hold encrypted values"), "{text}");
    assert!(text.contains("`table.text(\"age\").nullable().change()`"), "{text}");
    assert!(text.contains("Nothing was changed"), "{text}");
    let email: Option<String> = db::table("users").value("email").await?;
    assert_eq!(email.unwrap(), "rob@example.com");
    assert!(index_rows().await?.is_empty());

    if connection.driver() == Driver::Postgres {
        schema()
            .alter("users", |table| {
                table.char("age").length(200).change();
            })
            .await?;
        let text = run("encrypt User", 1).await;
        assert!(text.contains("its type is `character(200)`"), "{text}");
        assert!(text.contains("`table.text(\"age\").change()`"), "{text}");
    }
    schema()
        .alter("users", |table| {
            table.text("age").nullable().change();
        })
        .await?;
    run("encrypt User", 0).await;
    let age: Option<i64> = User::query().first().await?.unwrap().age.as_deref().copied();
    assert_eq!(age, Some(42));
    Ok(())
}

async fn missing_tables_and_columns_stop_the_run() -> laravel::Result<()> {
    let connection = db::default_connection()?;
    let text = run("encrypt User", 1).await;
    assert!(text.contains("there is no table `users`"), "{text}");

    create_users(&connection).await?;
    db::table("users").insert(values! { email: "rob@example.com" }).await?;
    let before = raw_users().await?;
    connection
        .schema()
        .alter("blind_indexes", |table| {
            table.drop_column("source");
        })
        .await?;
    let text = run("encrypt User", 1).await;
    assert!(text.contains("`blind_indexes` has no column `source`"), "{text}");
    connection.schema().drop("blind_indexes").await?;
    let text = run("encrypt User", 1).await;
    assert!(text.contains("there is no table `blind_indexes`"), "{text}");
    assert_eq!(raw_users().await?, before);

    connection
        .schema()
        .alter("users", |table| {
            table.drop_column("note");
        })
        .await?;
    let text = run("check User", 1).await;
    assert!(text.contains("`users` has no column `note`"), "{text}");
    Ok(())
}

async fn a_bad_row_is_left_alone_and_the_others_are_done() -> laravel::Result<()> {
    create_users(&db::default_connection()?).await?;
    let good = current("note", "a note");
    let cut = &good[..good.len() - 4];
    for row in [
        values! { email: "first@example.com" },
        // All of the row stays, also the column that could be encrypted.
        values! { email: "second@example.com", note: cut },
        values! { email: "third@example.com", age: "forty" },
        values! { email: "nacl:", age: "twelve" },
        values! { email: "last@example.com", note: good.clone() },
    ] {
        db::table("users").insert(row).await?;
    }
    let before = raw_users().await?;

    let text = run("encrypt User", 1).await;
    assert!(
        text.contains("`User`: 5 rows, 2 values encrypted, 4 index rows written, 3 rows left unchanged\n"),
        "{text}"
    );
    assert!(text.contains("`User` 2: can't read `User.note`"), "{text}");
    assert!(
        text.contains(
            "`User` 3: can't read `User.age`: it holds plaintext, and that isn't the text of a value of type"
        ),
        "{text}"
    );
    // Both columns are named.
    assert!(text.contains("`User` 4: can't read `User.email`"), "{text}");
    assert!(text.contains("; can't read `User.age`"), "{text}");
    // The values themselves aren't.
    assert!(!text.contains("forty") && !text.contains("example.com"), "{text}");

    let after = raw_users().await?;
    assert_eq!(after[1..4], before[1..4]);
    assert_eq!(opened("users", "email", &after[0].email), b"first@example.com");
    assert_eq!(opened("users", "email", &after[4].email), b"last@example.com");
    for id in 1..=5 {
        let expected: &[&str] = if (2..=4).contains(&id) {
            &[]
        } else {
            &["email_index", "town_and_email"]
        };
        assert_eq!(index_names(id).await?, expected);
    }

    // The rows are done in the other direction too.
    let text = run("encrypt User --desc", 1).await;
    let position = |id: u8| text.find(&format!("`User` {id}: ")).unwrap();
    assert!(position(4) < position(3) && position(3) < position(2), "{text}");
    Ok(())
}

async fn a_row_and_its_index_rows_are_written_together() -> laravel::Result<()> {
    let connection = db::default_connection()?;
    create_users(&connection).await?;
    connection.schema().drop("blind_indexes").await?;
    connection
        .schema()
        .create("blind_indexes", |table| {
            blind_indexes(table, KeyType::Integer);
            table.check("no_age_index", col("name").ne("age_index"));
        })
        .await?;
    for age in [None, Some("41"), None] {
        let row = values! { email: "rob@example.com", age: age };
        db::table("users").insert(row).await?;
    }
    let before = raw_users().await?;

    let text = run("encrypt User", 1).await;
    assert!(text.contains("3 rows, 2 values encrypted"), "{text}");
    assert!(text.contains("`User` 2: "), "{text}");
    let after = raw_users().await?;
    assert_eq!(after[1], before[1]);
    assert_ne!(after[0], before[0]);
    assert_ne!(after[2], before[2]);
    assert!(index_names(2).await?.is_empty());
    Ok(())
}

async fn a_run_stops_when_the_database_refuses_everything() -> laravel::Result<()> {
    let connection = db::default_connection()?;
    create_users(&connection).await?;
    connection
        .schema()
        .alter("users", |table| table.check("email_is_plain", !is_ciphertext("email")))
        .await?;
    for id in 1..=30 {
        let email = format!("{id}@example.com");
        db::table("users").insert(values! { email: email }).await?;
    }
    let before = everything().await?;

    let text = run("encrypt User", 1).await;
    assert!(text.contains("too many rows in a row"), "{text}");
    assert!(text.contains("`User`: 20 rows, 20 rows left unchanged\n"), "{text}");
    assert_eq!(everything().await?, before);
    Ok(())
}

async fn a_run_goes_on_when_the_database_refuses_some_rows() -> laravel::Result<()> {
    let connection = db::default_connection()?;
    create_users(&connection).await?;
    connection
        .schema()
        .alter("users", |table| {
            table.check("email_is_plain", !is_ciphertext("email") | col("town").eq("Rye"))
        })
        .await?;
    for id in 1..=50 {
        let town = if id % 2 == 0 { "Rye" } else { "York" };
        let row = values! { town: town, email: format!("{id}@example.com") };
        db::table("users").insert(row).await?;
    }

    let text = run("encrypt User", 1).await;
    let summary = "`User`: 50 rows, 25 values encrypted, 50 index rows written, 25 rows left unchanged\n";
    assert!(text.contains(summary), "{text}");

    // Now nothing is written between them, and yet they aren't in a row.
    let row = values! { town: "Rye", email: "rob@example.com" };
    db::table("users").insert(row).await?;
    let text = run("encrypt User", 1).await;
    let summary = "`User`: 51 rows, 1 value encrypted, 2 index rows written, 25 rows left unchanged\n";
    assert!(text.contains(summary), "{text}");
    Ok(())
}

async fn a_run_can_start_with_the_highest_key() -> laravel::Result<()> {
    create_users(&db::default_connection()?).await?;
    for id in 1..=230 {
        let email = format!("{id}@example.com");
        db::table("users").insert(values! { email: email }).await?;
    }

    run_until("encrypt User --desc", 130, Some(Signal::Interrupt)).await;
    let users = raw_users().await?;
    assert_eq!(opened("users", "email", &users[229].email), b"230@example.com");
    assert_eq!(users[228].email, "229@example.com");
    let text = run("encrypt User --desc", 0).await;
    assert!(text.contains("`User`: 230 rows, 229 values encrypted"), "{text}");
    run("check User", 0).await;
    Ok(())
}

async fn a_stopped_run_can_be_repeated() -> laravel::Result<()> {
    create_users(&db::default_connection()?).await?;
    for id in 1..=3 {
        let email = format!("{id}@example.com");
        db::table("users").insert(values! { email: email }).await?;
    }

    let text = run_until("encrypt Contact User", 130, Some(Signal::Interrupt)).await;
    assert!(text.contains("Stopped"), "{text}");
    let text = run_until("encrypt User", 130, Some(Signal::Interrupt)).await;
    assert!(
        text.contains("`User`: 1 row, 1 value encrypted, 2 index rows written\n"),
        "{text}"
    );
    assert_eq!(index_rows().await?.len(), 2);
    run_until("check User", 130, Some(Signal::Interrupt)).await;

    let text = run("encrypt User", 0).await;
    assert!(text.contains("3 rows, 2 values encrypted"), "{text}");
    assert_eq!(index_rows().await?.len(), 6);
    Ok(())
}

/// The application goes on while the command runs. It changes the last rows first, so that it comes across the command.
async fn edits_during_a_run_are_not_lost() -> laravel::Result<()> {
    create_users(&db::default_connection()?).await?;
    let count = 60;
    for id in 1..=count {
        let row = values! { email: format!("{id}@example.com"), age: id.to_string() };
        db::table("users").insert(row).await?;
    }

    let edits = async {
        for id in (1..=count).rev() {
            db::transaction_with_attempts(10, async |_| {
                let mut user = User::find(id).await?.unwrap();
                match id % 3 {
                    0 => user.delete().await?,
                    1 => {
                        let email = format!("new-{id}@example.com");
                        update!(user {
                            email: email,
                            town: "Rye"
                        })
                        .await?;
                    }
                    _ => {
                        update!(user {
                            age: secret(None::<i64>)
                        })
                        .await?
                    }
                }
                Ok(())
            })
            .await?;
        }
        Ok::<_, laravel::Error>(())
    };
    let (text, edited) = tokio::join!(run("encrypt User", 0), edits);
    edited?;

    let users = raw_users().await?;
    assert_eq!(users.len(), 40);
    for user in &users {
        let is_changed = user.id % 3 == 1;
        let email = format!("{}{}@example.com", if is_changed { "new-" } else { "" }, user.id);
        assert_eq!(opened("users", "email", &user.email), email.as_bytes());
        assert_eq!(user.town, if is_changed { "Rye" } else { "York" });
        let age = user.age.as_deref().map(|age| opened("users", "age", age));
        assert_eq!(age, is_changed.then(|| user.id.to_le_bytes().to_vec()));
        let names: &[&str] = if is_changed {
            &["age_index", "email_index", "town_and_email"]
        } else {
            &["email_index", "town_and_email"]
        };
        assert_eq!(index_names(user.id).await?, names);
    }
    assert_eq!(index_rows().await?.len(), 100, "{text}");
    run("check User", 0).await;
    let indexes = index_rows().await?;
    db::table("blind_indexes").delete().await?;
    run("encrypt User", 0).await;
    assert_eq!(index_rows().await?, indexes);
    Ok(())
}

/// Runs a command while a transaction holds its changes back. The command reads the old values, and has to notice the
/// new ones when it gets to the rows.
async fn run_during(
    changes: impl AsyncFn() -> laravel::Result<()> + Clone + Send,
    command: &str,
    exit_code: u8,
) -> laravel::Result<String> {
    let is_changed = Notify::new();
    let transaction = db::transaction(async |_| {
        changes().await?;
        is_changed.notify_one();
        // Time for the command to get to them.
        tokio::time::sleep(Duration::from_millis(500)).await;
        Ok(())
    });
    let command = async {
        is_changed.notified().await;
        run(command, exit_code).await
    };
    let (transaction, text) = tokio::join!(transaction, command);
    transaction?;

    Ok(text)
}

async fn changes_that_are_not_committed_yet_are_waited_for() -> laravel::Result<()> {
    create_users(&db::default_connection()?).await?;
    for id in 1..=4 {
        let row = values! { email: format!("{id}@example.com"), age: id.to_string() };
        db::table("users").insert(row).await?;
    }
    run("encrypt User", 0).await;
    assert_eq!(index_names(3).await?, ["age_index", "email_index", "town_and_email"]);
    db::table("users").update(values! { email: "old@example.com" }).await?;

    let user = |id: i64| db::table("users").filter(col("id").eq(id));
    let changes = async || {
        user(1).update(values! { email: "new@example.com" }).await?;
        user(2).update(values! { email: "nacl:AAAA" }).await?;
        user(3).update(values! { age: None::<String> }).await?;
        user(4).update(values! { town: "Rye" }).await?;
        Ok(())
    };
    let text = run_during(changes, "encrypt User", 1).await?;

    let users = raw_users().await?;
    assert_eq!(opened("users", "email", &users[0].email), b"new@example.com");
    assert_eq!(users[1].email, "nacl:AAAA", "{text}");
    assert_eq!(opened("users", "email", &users[2].email), b"old@example.com");
    assert_eq!(users[2].age, None);
    assert_eq!(index_names(3).await?, ["email_index", "town_and_email"]);
    // The index over the town is right too.
    user(2).delete().await?;
    run("check User", 0).await;
    Ok(())
}

async fn a_plain_value_is_bound_to_what_its_row_has_in_the_end() -> laravel::Result<()> {
    create_patients(&db::default_connection()?).await?;
    let id = laravel::str::ulid();
    let row = values! { id: id.to_string(), clinic: "north", record: "a record" };
    db::table("patients").insert(row).await?;

    let changes = async || {
        db::table("patients").update(values! { clinic: "south" }).await?;
        Ok(())
    };
    run_during(changes, "encrypt Patient", 0).await?;
    let patient = Patient::find(id).await?.unwrap();
    assert_eq!(patient.clinic.as_deref(), Some("south"));
    assert_eq!(*patient.record, "a record");
    Ok(())
}

/// The application locks the index rows first, and the command locks the row first.
async fn a_deadlock_is_no_problem() -> laravel::Result<()> {
    create_users(&db::default_connection()?).await?;
    db::table("users").insert(values! { email: "rob@example.com" }).await?;
    run("encrypt User", 0).await;
    db::table("users").update(values! { email: "new@example.com" }).await?;

    let is_locked = Notify::new();
    let application = db::transaction_with_attempts(5, async |_| {
        db::table("blind_indexes").update(values! { value: "wrong" }).await?;
        is_locked.notify_one();
        tokio::time::sleep(Duration::from_millis(300)).await;
        db::table("users").update(values! { town: "Rye" }).await?;
        Ok(())
    });
    let command = async {
        is_locked.notified().await;
        run("encrypt User", 0).await
    };
    let (application, _) = tokio::join!(application, command);
    application?;

    let user = &raw_users().await?[0];
    assert_eq!(user.town, "Rye");
    assert_eq!(opened("users", "email", &user.email), b"new@example.com");
    run("check User", 0).await;
    let rows = index_rows().await?;
    run("encrypt User --rebuild-indexes", 0).await;
    assert_eq!(index_rows().await?, rows);
    Ok(())
}

/// MariaDB doesn't wait by itself if the command has looked at the index row before.
async fn index_rows_that_somebody_is_changing_are_waited_for() -> laravel::Result<()> {
    create_users(&db::default_connection()?).await?;
    db::table("users").insert(values! { email: "rob@example.com" }).await?;
    run("encrypt User", 0).await;
    // It belongs to an age that is gone.
    let row = index_row("user", 1, "age_index").set("value", "0123");
    db::table("blind_indexes").insert(row).await?;

    let is_locked = Notify::new();
    let application = db::transaction(async |_| {
        db::table("blind_indexes")
            .filter(col("name").eq("age_index"))
            .update(values! { value: "4567" })
            .await?;
        is_locked.notify_one();
        tokio::time::sleep(Duration::from_millis(300)).await;
        Ok(())
    });
    let command = async {
        is_locked.notified().await;
        run("encrypt User", 0).await
    };
    let (application, text) = tokio::join!(application, command);
    application?;

    assert!(text.contains("`User`: 1 row, 1 index row deleted\n"), "{text}");
    run("check User", 0).await;
    Ok(())
}

/// A check reads a row and its index rows one after the other, and somebody can save the row in between.
async fn edits_during_a_check_are_no_problem() -> laravel::Result<()> {
    create_users(&db::default_connection()?).await?;
    let count = 60;
    for id in 1..=count {
        let email = format!("{id}@example.com");
        db::table("users").insert(values! { email: email }).await?;
    }
    run("encrypt User", 0).await;

    let edits = async {
        for id in 1..=count {
            db::transaction_with_attempts(10, async |_| {
                let mut user = User::find(id).await?.unwrap();
                let email = format!("new-{id}@example.com");
                update!(user { email: email }).await
            })
            .await?;
        }
        Ok::<_, laravel::Error>(())
    };
    let checks = async {
        for _ in 0..5 {
            run("check User", 0).await;
        }
    };
    let (edited, ()) = tokio::join!(edits, checks);
    edited
}

async fn two_runs_do_not_disturb_each_other() -> laravel::Result<()> {
    create_users(&db::default_connection()?).await?;
    for id in 1..=120 {
        let row = values! { email: format!("{id}@example.com"), age: id.to_string() };
        db::table("users").insert(row).await?;
    }

    tokio::join!(
        run("encrypt User", 0),
        run("encrypt User --desc", 0),
        run("encrypt User", 0)
    );
    for user in raw_users().await? {
        assert_eq!(
            opened("users", "email", &user.email),
            format!("{}@example.com", user.id).as_bytes()
        );
    }
    assert_eq!(index_rows().await?.len(), 360);
    run("check User", 0).await;
    Ok(())
}

/// Creates two users that need nothing, and returns their index rows.
async fn create_current_users() -> laravel::Result<Vec<IndexRow>> {
    create_users(&db::default_connection()?).await?;
    for id in 1..=2 {
        let row = values! { town: "Rye", email: format!("{id}@example.com"), age: id.to_string() };
        db::table("users").insert(row).await?;
    }
    run("encrypt User", 0).await;

    index_rows().await
}

async fn outdated_index_rows_are_found() -> laravel::Result<()> {
    let right = create_current_users().await?;
    let index_row = |name: &str| {
        db::table("blind_indexes")
            .filter(col("indexable_id").eq(1))
            .filter(col("name").eq(name.to_owned()))
    };
    let user = || db::table("users").filter(col("id").eq(1));

    // An instance that still had another key has written it.
    let source = right[1].source.as_deref().unwrap();
    assert_eq!((right[1].indexable_id, &*right[1].name), (1, "email_index"));
    let of_another_key = values! { value: "wrong", source: format!("{}{}", "0".repeat(16), &source[16..]) };
    index_row("email_index").update(of_another_key).await?;
    // PHP has written it, or the version before the `source` column.
    index_row("age_index")
        .update(values! { value: "wrong", source: None::<String> })
        .await?;
    // A quiet write has changed the plain column of a compound index.
    index_row("town_and_email").update(values! { value: "wrong" }).await?;
    let text = run("encrypt User", 0).await;
    assert!(text.contains("`User`: 2 rows, 3 index rows written\n"), "{text}");
    assert_eq!(index_rows().await?, right);

    // A query has changed a value, or removed it.
    let email = current("email", "new@example.com");
    user().update(values! { email: email, age: None::<String> }).await?;
    run("check User", 1).await;
    run("encrypt User", 0).await;
    assert_eq!(index_names(1).await?, ["email_index", "town_and_email"]);
    let found = User::query().filter(User::email_index.matches("new@example.com").await?);
    assert_eq!(found.get().await?.len(), 1);
    assert_eq!(index_rows().await?[2..], right[3..]);
    Ok(())
}

async fn indexes_are_rebuilt_on_demand() -> laravel::Result<()> {
    let right = create_current_users().await?;
    // As if the function that prepares the values had changed. Nothing in the database shows that.
    let rows = db::table("blind_indexes").filter(col("name").eq("email_index"));
    rows.update(values! { value: "from the old function" }).await?;
    let before = everything().await?;
    let text = run("encrypt User", 0).await;
    assert!(text.contains("`User`: 2 rows, nothing to do\n"), "{text}");
    assert_eq!(everything().await?, before);

    let text = run("encrypt User --rebuild-indexes", 0).await;
    assert!(text.contains("`User`: 2 rows, 6 index rows written\n"), "{text}");
    assert_eq!(everything().await?, (before.0, right));
    Ok(())
}

fn index_row(morph: &str, id: i64, name: &str) -> Values {
    values! { indexable_type: morph, indexable_id: id, name: name, value: "hash" }
}

async fn index_rows_of_other_models_are_not_looked_at() -> laravel::Result<()> {
    let right = create_current_users().await?;
    // The same rows, but they belong to another model.
    db::table("blind_indexes")
        .update(values! { indexable_type: "member" })
        .await?;

    let text = run("check User", 1).await;
    let missing = format!("{} index rows missing", right.len());
    assert!(text.contains(&missing), "{text}");
    run("encrypt User", 0).await;
    let rows = index_rows().await?.into_iter();
    let rows: Vec<_> = rows.filter(|row| row.indexable_type == "user").collect();
    assert_eq!(rows, right);
    Ok(())
}

async fn a_model_without_an_index_prunes_nothing_of_another() -> laravel::Result<()> {
    let right = create_current_users().await?;
    let connection = db::default_connection()?;
    connection
        .schema()
        .create("visitors", |table| {
            table.id();
            table.text("note").nullable();
        })
        .await?;

    run("encrypt Visitor --prune", 0).await;
    assert_eq!(index_rows().await?, right);
    Ok(())
}

async fn unused_index_rows_are_pruned() -> laravel::Result<()> {
    let right = create_current_users().await?;
    let kept = [
        // Another model of the table has this one.
        ("user", 1, "note_index"),
        // PHP's name for the model, and another model.
        ("App\\Models\\User", 1, "old_index"),
        ("App\\Models\\User", 999, "email_index"),
        ("member", 999, "old_index"),
    ];
    let mut rows: Vec<_> = kept
        .iter()
        .map(|(morph, id, name)| index_row(morph, *id, name))
        .collect();
    rows.extend([1, 2].map(|id| index_row("user", id, "old_index")));
    // More than are deleted at once.
    rows.extend((1001..=1700).map(|id| index_row("user", id, "email_index")));
    db::table("blind_indexes").insert(rows).await?;
    let before = everything().await?;

    let text = run("check User", 0).await;
    assert!(
        text.contains("uses: 2 of the index `old_index`, 700 of deleted rows. `waxjack:encrypt` deletes"),
        "{text}"
    );
    run("encrypt User", 0).await;
    assert_eq!(everything().await?, before);
    // MySQL doesn't tell the two names apart.
    for name in ["note_index", "NOTE_INDEX"] {
        let text = run(&format!("encrypt User --prune-index {name}"), 2).await;
        assert!(text.contains(&format!("has a blind index `{name}`")), "{text}");
        assert_eq!(everything().await?, before);
    }
    // Nothing would tell that the name is wrong.
    let text = run("encrypt User --prune-index oldindex", 0).await;
    assert!(
        text.contains("There are no index rows of `oldindex`. The indexes that no model has are `old_index`."),
        "{text}"
    );
    assert_eq!(everything().await?, before);

    let text = run("encrypt User --prune", 0).await;
    assert!(
        text.contains("`User`: deleted index rows: 2 of the index `old_index`, 700 of deleted rows."),
        "{text}"
    );
    let is_kept = |row: &IndexRow| {
        let row = (&*row.indexable_type, row.indexable_id, &*row.name);
        kept.contains(&row)
    };
    let (kept, others): (Vec<_>, Vec<_>) = index_rows().await?.into_iter().partition(is_kept);
    assert_eq!(kept.len(), 4);
    assert_eq!(others, right);
    let text = run("encrypt User --prune --prune-index=old_index", 0).await;
    assert!(!text.contains("deleted"), "{text}");
    assert!(
        text.contains("There are no index rows of `old_index`. Every index"),
        "{text}"
    );
    Ok(())
}

async fn a_model_without_an_index_can_have_other_keys_than_the_index_table() -> laravel::Result<()> {
    let connection = db::default_connection()?;
    create_users(&connection).await?;
    connection
        .schema()
        .create("parcels", |table| {
            table.uuid("id").primary();
            table.text("note");
        })
        .await?;
    let row = values! { id: laravel::str::uuid(), note: "a note" };
    db::table("parcels").insert(row).await?;

    run("encrypt Parcel User --prune", 0).await;
    run("check Parcel User", 0).await;
    Ok(())
}

async fn a_run_can_be_stopped_while_it_prunes() -> laravel::Result<()> {
    create_users(&db::default_connection()?).await?;
    db::table("blind_indexes")
        .insert(index_row("user", 1, "email_index"))
        .await?;

    // There is no row after which it could have stopped before.
    let text = run_until("encrypt User --prune", 130, Some(Signal::Interrupt)).await;
    assert!(text.contains("`User`: 0 rows, nothing to do\n"), "{text}");
    assert!(text.contains("Stopped."), "{text}");
    assert_eq!(index_rows().await?.len(), 1);
    let text = run_until("check User", 130, Some(Signal::Interrupt)).await;
    assert!(!text.contains("deleted rows"), "{text}");
    Ok(())
}

/// Creates the tables that PHP writes to as well.
async fn create_customers() -> laravel::Result<()> {
    let connection = db::default_connection()?;
    connection
        .schema()
        .create("customers", |table| {
            table.id();
            table.text("email");
            table.text("phone").nullable();
            table.text("is_member").nullable();
        })
        .await?;
    connection
        .schema()
        .create("php_indexes", |table| blind_indexes(table, KeyType::Integer))
        .await?;
    connection
        .schema()
        .alter("php_indexes", |table| {
            table.drop_column("source");
        })
        .await
}

async fn a_table_that_php_writes_to_is_pruned_by_name() -> laravel::Result<()> {
    create_customers().await?;
    db::table("customers")
        .insert(values! { email: "rob@example.com" })
        .await?;
    run("encrypt Customer", 0).await;
    let rows = async || {
        let rows: Vec<(String, i64, String)> = db::table("php_indexes")
            .select(["name", "indexable_id", "value"])
            .order_by(col("name"))
            .get()
            .await?;
        Ok::<_, laravel::Error>(rows)
    };
    let right = rows().await?;
    assert_eq!(right.len(), 1);

    // Only the hash can tell that it's wrong, and that it's right.
    db::table("php_indexes").update(values! { value: "wrong" }).await?;
    run("check Customer", 1).await;
    run("encrypt Customer", 0).await;
    assert_eq!(rows().await?, right);
    let text = run("encrypt Customer", 0).await;
    assert!(text.contains("`Customer`: 1 row, nothing to do\n"), "{text}");
    run("check Customer", 0).await;

    let others = [(1, "php_index"), (2, "php_index"), (77, "email_index")];
    let others = others.map(|(id, name)| index_row("customer", id, name));
    db::table("php_indexes").insert(others.to_vec()).await?;
    let text = run("encrypt Customer --prune-index=old_index", 0).await;
    assert!(!text.contains("deleted"), "{text}");
    assert!(text.contains("There are no index rows of `old_index`."), "{text}");
    assert_eq!(rows().await?.len(), 4);
    let text = run("encrypt Customer --prune", 0).await;
    // The second one belongs to a row that is gone.
    assert!(
        text.contains("`Customer`: deleted index rows: 2 of deleted rows."),
        "{text}"
    );
    assert!(text.contains("were kept: 1 of the index `php_index`"), "{text}");
    assert_eq!(rows().await?.len(), 2);
    let text = run("encrypt Customer --prune-index=php_index", 0).await;
    assert!(!text.contains("There are no index rows"), "{text}");
    assert!(
        text.contains("`Customer`: deleted index rows: 1 of the index `php_index`."),
        "{text}"
    );
    assert_eq!(rows().await?, right);
    Ok(())
}

async fn values_keep_their_binding() -> laravel::Result<()> {
    const PLACE: Place<'static> = Place {
        table: "patients",
        column: "record",
    };
    create_patients(&db::default_connection()?).await?;
    let binding = Binding::Canonical {
        columns: &["id", "clinic"],
        literals: &[],
        context: true,
    };
    let old = ring(Arc::new(Boring), PREVIOUS_KEY);
    let seal = |id: Ulid| {
        let aad = binding.encode(PLACE, &[&id.to_string(), "north"])?;
        Ok::<_, laravel::Error>(old.seal(PLACE, &aad, b"a record")?)
    };
    let mut ids: Vec<_> = (0..4).map(|_| laravel::str::ulid()).collect();
    ids.sort();
    for (id, clinic, record) in [
        (ids[0], Some("north"), "a record".to_owned()),
        (ids[1], Some("north"), seal(ids[1])?),
        // It's the value of another row, and this one has nothing to be bound to.
        (ids[2], Some("north"), seal(ids[1])?),
        (ids[3], None, "a record".to_owned()),
    ] {
        let id = id.to_string();
        db::table("patients")
            .insert(values! { id: id, clinic: clinic, record: record })
            .await?;
    }
    let stored = async || {
        db::table("patients")
            .order_by(col("id"))
            .pluck::<String>("record")
            .await
    };
    let before = stored().await?;

    let text = run("encrypt patients", 1).await;
    assert!(
        text.contains(
            "`Patient`: 4 rows, 1 value encrypted, 1 value moved to the current key, 2 index rows written, 2 rows"
        ),
        "{text}"
    );
    assert!(text.contains(&format!("`Patient` {}: ", ids[2])), "{text}");
    assert!(text.contains(&format!("`Patient` {}: ", ids[3])), "{text}");
    assert!(text.contains("bound to `clinic`"), "{text}");
    let after = stored().await?;
    assert_eq!(after[2..], before[2..]);
    for id in &ids[..2] {
        let patient = Patient::find(*id).await?.unwrap();
        assert_eq!(*patient.record, "a record");
        assert!(!patient.record.uses_previous_key());
    }
    let found = Patient::query().filter(Patient::record_index.matches("a record").await?);
    assert_eq!(found.count().await?, 2);

    // MySQL takes both for the same key.
    if db::default_connection()?.driver() == Driver::MySql {
        let id = ids[0].to_string();
        db::table("patient_indexes")
            .filter(col("indexable_id").eq(id.clone()))
            .update(values! { indexable_id: id.to_uppercase() })
            .await?;
        let text = run("encrypt Patient", 1).await;
        assert!(text.contains("`Patient`: 4 rows, 2 rows left unchanged\n"), "{text}");
    }

    db::table("patients")
        .filter(col("id").is_in([ids[2].to_string(), ids[3].to_string()]))
        .delete()
        .await?;
    run("check Patient", 0).await;
    Ok(())
}

async fn documents_are_encrypted_leaf_by_leaf() -> laravel::Result<()> {
    const PLACE: Place<'static> = Place {
        table: "profiles",
        column: "document",
    };
    let connection = db::default_connection()?;
    connection
        .schema()
        .create("profiles", |table| {
            table.id();
            table.json("document").nullable();
        })
        .await?;
    let ssn = |ring: KeyRing| {
        let path = [JsonKey::Name("ssn")];
        ring.seal_json_leaf(PLACE, JsonPath(&path), b"", b"AB 12").unwrap()
    };
    let plain = json!({"ssn": "AB 12", "age": 42, "theme": "dark"});
    let with_ssn = |ssn: String| json!({"ssn": ssn, "age": 42, "theme": "dark"});
    let insert = async |document: Option<&Value>| {
        let document = document.map(ToString::to_string);
        db::table("profiles").insert(values! { document: document }).await
    };

    // Values in a document say something about the key too.
    insert(Some(&plain)).await?;
    insert(Some(&with_ssn(ssn(ring(Arc::new(Nacl), &"3".repeat(64)))))).await?;
    let text = run("encrypt Profile", 1).await;
    assert!(text.contains("the key is probably wrong"), "{text}");
    db::table("profiles").filter(col("id").eq(2)).delete().await?;

    insert(Some(&with_ssn(ssn(ring(Arc::new(Boring), PREVIOUS_KEY))))).await?;
    insert(Some(&with_ssn(ssn(ring(Arc::new(Nacl), KEY))))).await?;
    insert(None).await?;
    insert(Some(&json!({"ssn": "AB 12", "phone": "1234"}))).await?;
    let text = run("encrypt Profile", 1).await;
    assert!(
        text.contains("`Profile`: 5 rows, 3 values encrypted, 1 row left unchanged\n"),
        "{text}"
    );
    assert!(text.contains("`Profile` 6: "), "{text}");

    db::table("profiles").filter(col("id").eq(6)).delete().await?;
    let text = run("encrypt Profile", 0).await;
    assert!(text.contains("`Profile`: 4 rows, nothing to do\n"), "{text}");
    run("check Profile", 0).await;
    let profiles = Profile::query().order_by(Profile::id.asc()).get().await?;
    for profile in &profiles[..3] {
        let document = profile.document.as_ref().unwrap();
        assert_eq!(document.0, plain);
        assert!(!document.uses_previous_key());
    }
    assert!(profiles[3].document.is_none());
    Ok(())
}

async fn create_surveys() -> laravel::Result<()> {
    db::default_connection()?
        .schema()
        .create("surveys", |table| {
            table.id();
            table.string("town").default("York");
            table.text("whole").nullable();
            table.text("leaves").nullable();
        })
        .await
}

/// The bytes that tie a value to a survey.
fn survey_aad(column: &str, town: &str) -> Vec<u8> {
    let binding = Binding::Canonical {
        columns: &["town"],
        literals: &[],
        context: true,
    };
    let place = Place {
        table: "surveys",
        column,
    };

    binding.encode(place, &[town]).unwrap()
}

/// Encrypts the keys of a document that the model of the surveys lists.
fn seal_survey(ring: &KeyRing, town: &str, mut document: Value) -> Value {
    let place = Place {
        table: "surveys",
        column: "leaves",
    };
    let ssn = document["ssn"].as_str().unwrap().to_owned();
    let path = [JsonKey::Name("ssn")];
    let aad = survey_aad("leaves", town);
    document["ssn"] = ring
        .seal_json_leaf(place, JsonPath(&path), &aad, ssn.as_bytes())
        .unwrap()
        .into();

    document
}

/// The type of a column can be behind its documents, or know only a part of them.
async fn a_document_keeps_what_its_type_leaves_out() -> laravel::Result<()> {
    const WHOLE: Place<'static> = Place {
        table: "surveys",
        column: "whole",
    };
    // The digits and the order stay as they are too.
    const TEXT: &str = r#"{"ssn": "AB 12", "n": 12345678901234567890123, "contact": {"phone": "1234", "fax": "5678"}}"#;
    create_surveys().await?;
    let document = json!({"ssn": "AB 12", "contact": {"phone": "1234", "fax": "5678"}});
    let old = ring(Arc::new(Boring), PREVIOUS_KEY);
    let old_whole = old.seal(WHOLE, &survey_aad("whole", "York"), TEXT.as_bytes())?;
    let old_leaves = seal_survey(&old, "York", document.clone()).to_string();
    let rows = [(TEXT.to_owned(), document.to_string()), (old_whole, old_leaves)];
    let is_complete = async |town: &str| {
        let rows: Vec<(String, String)> = db::table("surveys")
            .select(["whole", "leaves"])
            .order_by(col("id"))
            .get()
            .await?;
        assert_eq!(rows.len(), 2);
        let ring = ring(Arc::new(Nacl), KEY);
        for (whole, leaves) in rows {
            let opened = ring.open(WHOLE, &survey_aad("whole", town), &whole)?;
            assert_eq!(std::str::from_utf8(&opened.bytes)?, TEXT);

            let mut leaves: Value = serde_json::from_str(&leaves)?;
            let path = [JsonKey::Name("ssn")];
            let place = Place {
                column: "leaves",
                ..WHOLE
            };
            let ssn = ring.open_json_leaf(
                place,
                JsonPath(&path),
                &survey_aad("leaves", town),
                leaves["ssn"].as_str().unwrap(),
            )?;
            leaves["ssn"] = std::str::from_utf8(&ssn.bytes)?.into();
            assert_eq!(leaves, document);
        }
        Ok::<_, laravel::Error>(())
    };
    let insert = async || {
        for (whole, leaves) in rows.clone() {
            db::table("surveys")
                .insert(values! { whole: whole, leaves: leaves })
                .await?;
        }
        Ok::<_, laravel::Error>(())
    };
    // An update of the column that they are bound to encrypts them again.
    let move_all = async |town: &'static str| {
        for mut survey in Survey::all().await? {
            db::transaction(async |_| update!(survey { town: town }).await).await?;
        }
        Ok::<_, laravel::Error>(())
    };

    insert().await?;
    let text = run("encrypt Survey", 0).await;
    assert!(
        text.contains("`Survey`: 2 rows, 2 values encrypted, 2 values moved to the current key\n"),
        "{text}"
    );
    is_complete("York").await?;
    run("check Survey", 0).await;
    move_all("Rye").await?;
    is_complete("Rye").await?;

    // The same without the command.
    db::table("surveys").delete().await?;
    insert().await?;
    move_all("Leeds").await?;
    is_complete("Leeds").await
}

async fn a_document_says_something_about_the_key_only_if_it_opens() -> laravel::Result<()> {
    create_surveys().await?;
    let whole = |ring: &KeyRing| {
        let place = Place {
            table: "surveys",
            column: "whole",
        };
        let document = br#"{"ssn": "AB 12", "contact": {"phone": "1234"}}"#;
        ring.seal(place, &survey_aad("whole", "York"), document).unwrap()
    };
    let stored = async || {
        let rows: Vec<(Option<String>, Option<String>)> = db::table("surveys")
            .select(["whole", "leaves"])
            .order_by(col("id"))
            .get()
            .await?;
        Ok::<_, laravel::Error>(rows)
    };
    let document = json!({"ssn": "AB 12", "contact": {"phone": "1234"}});

    // Nothing in these documents was opened to find out what is wrong with them.
    let foreign = ring(Arc::new(Nacl), &"3".repeat(64));
    for leaves in ["", "{", "{}", r#"{"ssn": "AB 12"}"#] {
        db::table("surveys").delete().await?;
        let row = values! { whole: whole(&foreign), leaves: leaves };
        db::table("surveys").insert(row).await?;
        db::table("surveys")
            .insert(values! { leaves: document.to_string() })
            .await?;
        let before = stored().await?;
        let text = run("encrypt Survey", 1).await;
        assert!(text.contains("the key is probably wrong"), "{leaves}: {text}");
        assert_eq!(stored().await?, before);
    }

    // A key that is new in `leaves` isn't encrypted yet. The rest of the document can be opened, so the key is right.
    db::table("surveys").delete().await?;
    let mut sealed = seal_survey(&ring(Arc::new(Nacl), KEY), "York", document);
    sealed["age"] = 42.into();
    let mut damaged = sealed.clone();
    let ssn = sealed["ssn"].as_str().unwrap();
    damaged["ssn"] = ssn[..ssn.len() - 4].into();
    for leaves in [&damaged, &sealed] {
        db::table("surveys")
            .insert(values! { leaves: leaves.to_string() })
            .await?;
    }
    let text = run("encrypt Survey", 1).await;
    assert!(
        text.contains("`Survey`: 2 rows, 1 value encrypted, 1 row left unchanged\n"),
        "{text}"
    );
    Ok(())
}

async fn create_answers(is_smoker_nullable: bool) -> laravel::Result<()> {
    db::default_connection()?
        .schema()
        .create("answers", |table| {
            table.id();
            let is_smoker = table.text("is_smoker");
            if is_smoker_nullable {
                is_smoker.nullable();
            }
            table.text("is_member");
            table.text("token").nullable();
        })
        .await
}

/// PHP does that for a boolean column that isn't declared as optional.
async fn a_null_that_php_encrypted_becomes_null() -> laravel::Result<()> {
    create_answers(true).await?;
    let seal = |column, value: u8| seal_with(&ring(Arc::new(Nacl), KEY), "answers", column, &[value]);
    for (smoker, member, token) in [
        (seal("is_smoker", 0), seal("is_member", 2), None),
        ("1".to_owned(), "0".to_owned(), None),
        ("1".to_owned(), seal("is_member", 0), None),
        ("1".to_owned(), "1".to_owned(), Some("bytes")),
    ] {
        let row = values! { is_smoker: smoker, is_member: member, token: token };
        db::table("answers").insert(row).await?;
    }

    let text = run("check Answer", 1).await;
    assert!(
        text.contains("`Answer`: 4 rows, 2 values not encrypted, 1 encrypted NULL to replace, 2 rows unreadable\n"),
        "{text}"
    );
    let text = run("encrypt Answer", 1).await;
    assert!(
        text.contains("`Answer`: 4 rows, 2 values encrypted, 1 encrypted NULL replaced, 2 rows left unchanged\n"),
        "{text}"
    );
    assert!(!text.contains("addOptionalBooleanField"), "{text}");
    assert!(text.contains("`Answer` 3: `Answer.is_member` is NULL"), "{text}");
    assert!(
        text.contains("`Answer` 4: can't read `Answer.token`: it holds plaintext, and a text doesn't say"),
        "{text}"
    );
    let answers = Answer::query()
        .filter(Answer::id.le(2))
        .order_by(Answer::id.asc())
        .get()
        .await?;
    let values: Vec<_> = answers
        .iter()
        .map(|answer| (answer.is_smoker.as_deref().copied(), *answer.is_member))
        .collect();
    assert_eq!(values, [(None, true), (Some(true), false)]);
    Ok(())
}

async fn a_null_that_php_encrypted_needs_a_nullable_column() -> laravel::Result<()> {
    create_answers(false).await?;
    let seal = |column, value: u8| seal_with(&ring(Arc::new(Nacl), KEY), "answers", column, &[value]);
    for (smoker, member) in [(seal("is_smoker", 0), seal("is_member", 2)), ("1".into(), "1".into())] {
        let row = values! { is_smoker: smoker, is_member: member };
        db::table("answers").insert(row).await?;
    }

    let text = run("encrypt Answer", 1).await;
    assert!(
        text.contains("`Answer`: 2 rows, 2 values encrypted, 1 row left unchanged\n"),
        "{text}"
    );
    assert!(
        text.contains("`Answer` 1: PHP has encrypted a NULL in `Answer.is_smoker`"),
        "{text}"
    );
    assert!(text.contains("make it `nullable` in a migration first"), "{text}");
    Ok(())
}

/// PHP has an index row for a NULL, and writes it with every save.
async fn the_index_rows_that_php_has_for_null_are_kept() -> laravel::Result<()> {
    // `EncryptedRow::getBlindIndex` of `paragonie/ciphersweet` 4.12.
    const PHONE: &str = "127d490229457c76960fcf46d7e787328f7f75136dec2ec259480f803d10b429";
    const IS_MEMBER: &str = "f447303339c1389c8051e6c17d0101af50475db4b6585ac2408158fa23ccff14";
    create_customers().await?;
    let null = seal_with(&ring(Arc::new(Nacl), KEY), "customers", "is_member", &[0]);
    for (email, is_member) in [("rob@example.com", None), ("sam@example.com", Some(null))] {
        db::table("customers")
            .insert(values! { email: email, is_member: is_member })
            .await?;
    }
    let rows = async || {
        let rows: Vec<(i64, String, String)> = db::table("php_indexes")
            .select(["indexable_id", "name", "value"])
            .filter(col("name").ne("email_index"))
            .order_by(col("indexable_id"))
            .order_by(col("name"))
            .get()
            .await?;
        Ok::<_, laravel::Error>(rows)
    };
    let write = async |name: &str, value: &str| {
        let row = index_row("customer", 1, name).set("value", value.to_owned());
        db::table("php_indexes")
            .upsert([row], ["indexable_type", "indexable_id", "name"], ["value"])
            .await?;
        Ok::<_, laravel::Error>(())
    };

    let text = run("encrypt Customer", 0).await;
    assert!(
        text.contains("`Customer`: 2 rows, 2 values encrypted, 1 encrypted NULL replaced, 2 index rows written\n"),
        "{text}"
    );
    // PHP has to know that such a NULL isn't encrypted any more.
    assert!(text.contains("`addOptionalBooleanField`"), "{text}");
    assert_eq!(rows().await?, []);

    write("member_index", IS_MEMBER).await?;
    write("phone_index", PHONE).await?;
    let of_php = rows().await?;
    let text = run("check Customer", 0).await;
    assert!(text.contains("`Customer`: 2 rows, nothing wrong\n"), "{text}");
    for command in ["encrypt Customer", "encrypt Customer --rebuild-indexes"] {
        run(command, 0).await;
        assert_eq!(rows().await?, of_php, "{command}");
    }

    // This one belongs to a value that the column had before.
    write("phone_index", "something else").await?;
    let text = run("check Customer", 1).await;
    assert!(text.contains("`Customer`: 2 rows, 1 index row to delete\n"), "{text}");
    let text = run("encrypt Customer", 0).await;
    assert!(text.contains("`Customer`: 2 rows, 1 index row deleted\n"), "{text}");
    assert_eq!(rows().await?, of_php[..1]);
    Ok(())
}

/// PHP can have stored a ULID or a UUID in upper case, and the Rust types write them in lower case.
async fn keys_are_used_as_the_database_has_them() -> laravel::Result<()> {
    let connection = db::default_connection()?;
    create_patients(&connection).await?;
    let mut ids = Vec::new();
    // More than one page, in mixed order.
    for number in 0..250 {
        let id = laravel::str::ulid().to_string();
        ids.push(if number % 5 == 0 { id } else { id.to_uppercase() });
    }
    let rows = ids
        .iter()
        .map(|id| values! { id: id, clinic: "north", record: "a record" });
    db::table("patients").insert(rows.collect::<Vec<_>>()).await?;

    let text = run("check Patient", 1).await;
    assert!(
        text.contains("`Patient`: 250 rows, 250 values not encrypted, 250 index rows missing"),
        "{text}"
    );
    let text = run("encrypt Patient", 0).await;
    assert!(
        text.contains("`Patient`: 250 rows, 250 values encrypted, 250 index rows written\n"),
        "{text}"
    );
    run("check Patient", 0).await;
    let text = run("encrypt Patient --desc", 0).await;
    assert!(text.contains("`Patient`: 250 rows, nothing to do\n"), "{text}");
    let mut indexed: Vec<String> = db::table("patient_indexes").pluck("indexable_id").await?;
    indexed.sort();
    ids.sort();
    assert_eq!(indexed, ids);
    let found = Patient::query().filter(Patient::record_index.matches("a record").await?);
    assert_eq!(found.count().await?, 250);

    connection
        .schema()
        .create("devices", |table| {
            table.uuid("id").primary();
            table.text("serial");
        })
        .await?;
    connection
        .schema()
        .create("device_indexes", |table| blind_indexes(table, KeyType::Uuid))
        .await?;
    for number in 0..3 {
        let id = laravel::str::uuid();
        let row = if connection.driver() == Driver::Postgres {
            values! { id: id, serial: format!("{number}") }
        } else {
            values! { id: id.to_string().to_uppercase(), serial: format!("{number}") }
        };
        db::table("devices").insert(row).await?;
    }
    let text = run("encrypt Device", 0).await;
    assert!(
        text.contains("`Device`: 3 rows, 3 values encrypted, 3 index rows written\n"),
        "{text}"
    );
    run("check Device", 0).await;
    Ok(())
}

async fn an_index_covers_what_a_trigger_makes_of_a_row() -> laravel::Result<()> {
    let connection = db::default_connection()?;
    create_users(&connection).await?;
    let statements: &[&'static str] = match connection.driver() {
        Driver::Sqlite => &["create trigger shout after update of email on users begin \
             update users set town = upper(town) where id = new.id; end"],
        Driver::Postgres => &[
            "create function shout() returns trigger language plpgsql as \
             'begin new.town = upper(new.town); return new; end'",
            "create trigger shout before update on users for each row execute function shout()",
        ],
        _ => &["create trigger shout before update on users for each row set new.town = upper(new.town)"],
    };
    for statement in statements {
        // MySQL can't prepare it.
        connection.query(*statement).unprepared().await?;
    }
    db::table("users").insert(values! { email: "rob@example.com" }).await?;

    run("encrypt User", 0).await;
    run("check User", 0).await;
    let users = User::town_and_email.first(User::query(), ("YORK", "rob@example.com"));
    assert!(users.await?.is_some());
    Ok(())
}

/// Runs a test on SQLite, for what doesn't depend on the database.
async fn on_sqlite(test: impl AsyncFnOnce() -> laravel::Result<()>) -> laravel::Result<()> {
    application(support::sqlite()).scope(test).await
}

/// A second encryption would hide the damage, and what is left of the value.
#[tokio::test]
async fn a_cut_value_is_never_encrypted_again() -> laravel::Result<()> {
    on_sqlite(async || {
        create_users(&db::default_connection()?).await?;
        let backends: [Arc<dyn Backend>; 3] = [Arc::new(Nacl), Arc::new(Boring), Arc::new(FipsAlgorithms)];
        for (backend, key) in backends.into_iter().zip([KEY, PREVIOUS_KEY, KEY]) {
            db::table("users").delete().await?;
            let text = seal_with(&ring(backend, key), "users", "email", b"rob@example.com");
            // Without its padding it's still whole.
            let text = text.trim_end_matches('=');
            for length in 5..text.len() {
                db::table("users").insert(values! { email: &text[..length] }).await?;
            }
            // The key is right, so the run doesn't stop at once.
            db::table("users")
                .insert(values! { email: current("email", "rob@example.com") })
                .await?;
            let before = raw_users().await?;

            let output = run("encrypt User", 1).await;
            let rows = text.len() - 4;
            let bad = rows - 1;
            // The good row had no index rows yet.
            let summary = format!("`User`: {rows} rows, 2 index rows written, {bad} rows left unchanged\n");
            assert!(output.contains(&summary), "{output}");
            assert!(
                output.contains(&format!("`User`: {} more rows\n", bad - 20)),
                "{output}"
            );
            assert_eq!(raw_users().await?, before);
        }
        Ok(())
    })
    .await
}

/// MySQL does this to a value that doesn't fit, unless it's strict.
#[tokio::test]
async fn a_value_that_the_database_cuts_is_not_stored() -> laravel::Result<()> {
    on_sqlite(async || {
        let connection = db::default_connection()?;
        create_users(&connection).await?;
        connection
            .query(
                "create trigger cut after update of email on users begin \
                 update users set email = substr(new.email, 1, 40) where id = new.id; end",
            )
            .statement()
            .await?;
        db::table("users").insert(values! { email: "rob@example.com" }).await?;
        let before = everything().await?;

        let text = run("encrypt User", 1).await;
        assert!(text.contains("A column can be too short"), "{text}");
        assert_eq!(everything().await?, before);
        Ok(())
    })
    .await
}

#[tokio::test]
async fn models_are_found_by_name_and_by_table() -> laravel::Result<()> {
    on_sqlite(async || {
        create_users(&db::default_connection()?).await?;
        for name in ["User", "Contact", "User Contact User"] {
            for command in ["encrypt", "check"] {
                let text = run(&format!("{command} {name}"), 0).await;
                assert_eq!(
                    text.matches("`User`: 0 rows").count(),
                    name.matches("User").count().min(1)
                );
            }
        }

        for command in ["encrypt", "check"] {
            let text = run(&format!("{command} Member"), 2).await;
            assert!(text.contains("is called `Member`"), "{text}");
            for name in ["`Patient` (table `patients`)", "`User` (table `users`)"] {
                assert!(text.contains(name), "{text}");
            }
            // Two models have it.
            let text = run(&format!("{command} User users"), 2).await;
            assert!(text.contains("more than one model"), "{text}");
        }
        Ok(())
    })
    .await
}

/// A row that needs something is read again, in case somebody has just saved it. Once is enough if nobody has.
#[tokio::test]
async fn a_check_reads_a_page_once_more_if_it_needs_something() -> laravel::Result<()> {
    on_sqlite(async || {
        create_users(&db::default_connection()?).await?;
        let rows = (0..250).map(|number| values! { email: format!("{number}@example.com") });
        db::table("users").insert(rows.collect::<Vec<_>>()).await?;
        let reads = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&reads);
        db::listen(move |query| {
            if query.sql.contains("from `users` where `id` in (") {
                counter.fetch_add(1, Ordering::Relaxed);
            }
        });

        let text = run("check User", 1).await;
        assert!(text.contains("`User`: 250 rows, 250 values not encrypted"), "{text}");
        // Three pages have rows.
        assert_eq!(reads.load(Ordering::Relaxed), 3);
        run("encrypt User", 0).await;
        reads.store(0, Ordering::Relaxed);
        run("check User", 0).await;
        assert_eq!(reads.load(Ordering::Relaxed), 0);
        Ok(())
    })
    .await
}

/// A replica can miss what was written a moment ago.
#[tokio::test]
async fn a_read_replica_is_not_trusted() -> laravel::Result<()> {
    let directory = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("encrypt-replica");
    if directory.exists() {
        std::fs::remove_dir_all(&directory)?;
    }
    std::fs::create_dir_all(&directory)?;
    let [writer, replica] = ["writer", "replica"].map(|name| format!("sqlite://{}/{name}.db", directory.display()));
    std::fs::write(directory.join("writer.db"), "")?;
    let mut connection = ConnectionConfig::new(writer);
    connection.read = Some(Endpoint::new(replica));
    connection.sticky = false;

    application(connection)
        .scope(async || {
            let connection = db::default_connection()?;
            create_users(&connection).await?;
            let copy = format!("vacuum into '{}/replica.db'", directory.display());
            connection.query(AssertSqlSafe(copy)).statement().await?;
            db::table("users").insert(values! { email: "rob@example.com" }).await?;
            db::table("blind_indexes")
                .insert(index_row("user", 77, "email_index"))
                .await?;
            assert_eq!(raw_users().await?, []);

            run("check User", 1).await;
            let text = run("encrypt User --prune", 0).await;
            assert!(
                text.contains("`User`: 1 row, 1 value encrypted, 2 index rows written\n"),
                "{text}"
            );
            assert!(text.contains("deleted index rows: 1 of deleted rows"), "{text}");
            let text = run("encrypt User", 0).await;
            assert!(text.contains("`User`: 1 row, nothing to do\n"), "{text}");

            let foreign = ring(Arc::new(Nacl), &"3".repeat(64));
            let email = seal_with(&foreign, "users", "email", b"rob@example.com");
            db::table("users").update(values! { email: email }).await?;
            let text = run("encrypt User", 1).await;
            assert!(text.contains("the key is probably wrong"), "{text}");
            Ok(())
        })
        .await
}

#[tokio::test]
async fn a_key_is_no_argument() -> laravel::Result<()> {
    on_sqlite(async || {
        create_users(&db::default_connection()?).await?;
        for command in ["encrypt", "check"] {
            let text = run(&format!("{command} User {PREVIOUS_KEY}"), 2).await;
            assert!(text.contains("takes no key"), "{text}");
            assert!(!text.contains(PREVIOUS_KEY), "{text}");

            // It can have the name of its backend in front.
            let text = run(&format!("{command} boring:{PREVIOUS_KEY}"), 2).await;
            assert!(text.contains("takes no key"), "{text}");
            assert!(!text.contains(PREVIOUS_KEY), "{text}");

            // Every text of this length could be one.
            let text = run(&format!("{command} OrganisationMembershipInvitation"), 1).await;
            assert!(text.contains("there is no table"), "{text}");
        }
        Ok(())
    })
    .await
}

#[tokio::test]
async fn a_key_for_all_tenants_needs_no_tenant() -> laravel::Result<()> {
    on_sqlite(async || {
        create_users(&db::default_connection()?).await?;
        db::table("users").insert(values! { email: "rob@example.com" }).await?;
        for command in ["encrypt", "check"] {
            for option in ["", " --whole-table"] {
                let text = run(&format!("{command} User --tenant=north{option}"), 2).await;
                assert!(text.contains("the keys don't depend on the tenant"), "{text}");
            }
        }
        assert_eq!(raw_users().await?[0].email, "rob@example.com");
        Ok(())
    })
    .await
}

/// Without an argument it's all of them, and one that isn't ready keeps the others from being changed.
#[tokio::test]
async fn all_models_are_encrypted_by_default() -> laravel::Result<()> {
    on_sqlite(async || {
        let connection = db::default_connection()?;
        create_users(&connection).await?;
        db::table("users")
            .insert(values! { email: "rob@example.com", note: "a note" })
            .await?;
        let before = everything().await?;
        let text = run("encrypt", 1).await;
        assert!(text.contains("`Profile`: there is no table `profiles`"), "{text}");
        assert_eq!(everything().await?, before);

        for (name, columns) in [
            ("patients", &["clinic", "record"][..]),
            ("profiles", &["document"]),
            ("customers", &["email", "phone", "is_member"]),
            ("answers", &["is_smoker", "is_member", "token"]),
            ("visitors", &["note"]),
            ("surveys", &["town", "whole", "leaves"]),
            ("devices", &["serial"]),
            ("parcels", &["note"]),
            ("organisation_membership_invitations", &["email"]),
        ] {
            connection
                .schema()
                .create(name, |table| {
                    table.id();
                    for column in columns {
                        table.text(*column).nullable();
                    }
                })
                .await?;
        }
        for name in ["patient_indexes", "php_indexes", "device_indexes"] {
            connection
                .schema()
                .create(name, |table| blind_indexes(table, KeyType::Integer))
                .await?;
        }
        let text = run("encrypt", 0).await;
        assert!(text.contains("Everything is encrypted with the current key."), "{text}");
        // `note` has an index that belongs to the other model.
        assert_eq!(index_names(1).await?, ["email_index", "note_index", "town_and_email"]);
        let text = run("check", 0).await;
        assert!(
            text.contains("Everything is encrypted with the current key (`"),
            "{text}"
        );

        // The others can still need the old key.
        let text = run("encrypt User Contact", 0).await;
        assert!(
            text.contains("`User` and `Contact` are encrypted with the current key."),
            "{text}"
        );
        let text = run("check User", 0).await;
        assert!(text.contains("`User` is encrypted with the current key (`"), "{text}");
        assert!(!text.contains("Everything"), "{text}");
        Ok(())
    })
    .await
}

/// Nobody could read the values any more once the command has ended.
#[tokio::test]
async fn a_random_key_encrypts_no_table() -> laravel::Result<()> {
    for (environment, exit_code) in [("local", 1), ("testing", 0)] {
        let app = support::configure(support::sqlite())
            .with_env("WAXJACK_KEY", "")
            .with_env("WAXJACK_PREVIOUS_KEYS", "")
            .with_env("WAXJACK_PROVIDER", "random")
            .with_env("APP_ENV", environment)
            .create();
        set_app(&app);

        app.scope(async || {
            create_users(&db::default_connection()?).await?;
            db::table("users").insert(values! { email: "rob@example.com" }).await?;
            let text = run("encrypt User", exit_code).await;
            assert_eq!(text.contains("the key is lost when this command ends"), exit_code == 1);
            assert_eq!(raw_users().await?[0].email == "rob@example.com", exit_code == 1);
            Ok::<_, laravel::Error>(())
        })
        .await?;
    }
    Ok(())
}

/// The setting for previous keys has no effect on the application's own provider.
#[tokio::test]
async fn a_wrong_key_is_explained_for_each_provider() -> laravel::Result<()> {
    struct Vault;

    impl KeyProvider for Vault {
        async fn load(&self) -> laravel::Result<KeyRing> {
            Ok(ring(Arc::new(Boring), KEY))
        }
    }

    for (is_own, hint) in [
        (false, "add the old one to `WAXJACK_PREVIOUS_KEYS`"),
        (true, "let the `KeyProvider` return the old one as a previous key"),
    ] {
        let app = support::configure(support::sqlite())
            .with_env("WAXJACK_PREVIOUS_KEYS", "")
            .with_config(move |config, _| {
                if is_own {
                    config.section_mut::<WaxjackConfig>().use_provider(Vault);
                }
            })
            .create();
        set_app(&app);

        app.scope(async || {
            create_users(&db::default_connection()?).await?;
            let old = ring(Arc::new(Boring), PREVIOUS_KEY);
            let email = seal_with(&old, "users", "email", b"rob@example.com");
            db::table("users").insert(values! { email: email }).await?;

            let text = run("encrypt User", 1).await;
            assert!(
                text.contains("no configured key opens any of the encrypted values"),
                "{text}"
            );
            assert!(text.contains(hint), "{text}");
            Ok::<_, laravel::Error>(())
        })
        .await?;
    }
    Ok(())
}

/// PHP has written the table with the key of such a file.
#[tokio::test]
async fn a_key_file_can_be_the_previous_key() -> laravel::Result<()> {
    let path = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("encrypt-old.key");
    std::fs::write(&path, [0x22; 32])?;
    let app = support::configure(support::sqlite())
        .with_env("WAXJACK_PREVIOUS_KEYS", "")
        .with_env("WAXJACK_PREVIOUS_FILE_PATHS", path.display().to_string())
        .create();
    set_app(&app);

    app.scope(async || {
        create_users(&db::default_connection()?).await?;
        let old = ring(Arc::new(Nacl), PREVIOUS_KEY);
        let email = seal_with(&old, "users", "email", b"rob@example.com");
        db::table("users").insert(values! { email: email }).await?;

        let text = run("encrypt User", 0).await;
        assert!(
            text.contains("`User`: 1 row, 1 value moved to the current key, 2 index rows written\n"),
            "{text}"
        );
        let user = &raw_users().await?[0];
        assert_eq!(opened("users", "email", &user.email), b"rob@example.com");
        Ok(())
    })
    .await
}
