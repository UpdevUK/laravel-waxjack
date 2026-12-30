//! The options of `waxjack:encrypt` for values that were encrypted under other circumstances.
#![allow(clippy::unwrap_used, reason = "a failed unwrap fails the test")]
#![allow(missing_docs, reason = "the models are examples")]

mod support;

use std::sync::Arc;

use laravel::Application;
use laravel::config::database::ConnectionConfig;
use laravel::db::{self, Connection, Driver, Json, Values, col, values};
use laravel::model::{create, model};
use laravel::str::Uuid;
use laravel::time::civil::Date;
use laravel_waxjack::engine::{Backend, Binding, Boring, JsonKey, JsonPath, KeyRing, Nacl, Place, RootKey, Suite};
use laravel_waxjack::{Ciphered, KeyType, Waxjack, blind_indexes, secret};
use serde_json::{Value, json};
use support::commands::{run, set_app};
use support::{KEY, PREVIOUS_KEY, index_rows};

support::on_each_database! {
    with crate::application;
    values_move_to_the_new_name_of_the_table
    bound_values_move_to_the_new_name_of_the_table
    values_are_bound_to_the_rows_that_they_are_in
    values_are_bound_to_what_a_query_has_set
    every_value_that_a_column_had_can_be_named
    old_values_can_be_written_in_different_ways
    a_repair_can_be_for_the_rows_in_the_middle
    models_of_the_same_name_are_told_apart_by_their_module
    a_plaintext_prefix_is_no_mark_of_a_ciphertext
    index_rows_of_an_old_morph_name_are_pruned
    index_rows_of_an_old_morph_name_stay_if_a_row_does
    a_morph_name_can_differ_in_case_only
}

/// Its table was called `users`.
#[model(hooks)]
#[derive(Waxjack)]
#[blind_index(town_and_email(columns(town, email), fast))]
pub struct Member {
    pub id: i64,
    pub town: String,
    #[serde(skip)]
    #[blind_index(email_index(fast))]
    pub email: Ciphered<String, MemberEmail>,
    #[serde(skip)]
    #[encrypted(leaves(ssn, age = int), clear(theme))]
    pub profile: Option<Ciphered<Json<Value>, MemberProfile>>,
}

#[model(hooks)]
#[derive(Waxjack)]
pub struct Patient {
    pub id: i64,
    pub clinic: String,
    pub ward: i64,
    #[serde(skip)]
    #[encrypted(bind(id, clinic, ward))]
    #[blind_index(name_index(fast))]
    pub name: Ciphered<String, PatientName>,
    #[serde(skip)]
    #[encrypted(bind = "clinic", leaves(ssn))]
    pub file: Option<Ciphered<Json<Value>, PatientFile>>,
    #[serde(skip)]
    #[encrypted(aad = "context")]
    pub note: Option<Ciphered<String, PatientNote>>,
}

#[model(hooks)]
#[derive(Waxjack)]
pub struct Visit {
    pub id: i64,
    pub is_open: bool,
    pub day: Option<Date>,
    pub owner: Uuid,
    #[serde(skip)]
    #[encrypted(bind(is_open, day, owner))]
    pub note: Ciphered<String, VisitNote>,
}

pub mod billing {
    use super::*;

    #[model(hooks)]
    #[derive(Waxjack)]
    pub struct Account {
        pub id: i64,
        #[serde(skip)]
        pub iban: Ciphered<String, AccountIban>,
    }
}

pub mod login {
    use super::*;

    #[model(hooks)]
    #[derive(Waxjack)]
    pub struct Account {
        pub id: i64,
        #[serde(skip)]
        pub secret: Ciphered<String, AccountSecret>,
    }
}

fn application(connection: ConnectionConfig) -> Application {
    let app = support::app(connection);
    set_app(&app);

    app
}

async fn create_members(connection: &Connection) -> laravel::Result<()> {
    let schema = || connection.schema();
    schema()
        .create("members", |table| {
            table.id();
            table.string("town").default("York");
            table.text("email");
            table.text("profile").nullable();
        })
        .await?;
    schema()
        .create("blind_indexes", |table| blind_indexes(table, KeyType::Integer))
        .await
}

async fn create_patients(connection: &Connection) -> laravel::Result<()> {
    let schema = || connection.schema();
    schema()
        .create("patients", |table| {
            table.id();
            table.string("clinic");
            table.integer("ward");
            table.text("name");
            table.json("file").nullable();
            table.text("note").nullable();
        })
        .await?;
    schema()
        .create("blind_indexes", |table| blind_indexes(table, KeyType::Integer))
        .await
}

fn ring(backend: Arc<dyn Backend>, key: &str) -> KeyRing {
    KeyRing::new(Suite::new(backend, RootKey::parse(key).unwrap()), [])
}

fn current() -> KeyRing {
    ring(Arc::new(Nacl), KEY)
}

fn previous() -> KeyRing {
    ring(Arc::new(Boring), PREVIOUS_KEY)
}

/// Encrypts a value for a column of the table that is called `table`.
fn seal(ring: &KeyRing, table: &str, column: &str, aad: &[u8], value: &str) -> String {
    ring.seal(Place { table, column }, aad, value.as_bytes()).unwrap()
}

/// The same for a document with a `ssn`.
fn seal_document(ring: &KeyRing, table: &str, column: &str, aad: &[u8], ssn: &str) -> String {
    let path = [JsonKey::Name("ssn")];
    let place = Place { table, column };
    let ssn = ring.seal_json_leaf(place, JsonPath(&path), aad, ssn.as_bytes());

    json!({ "ssn": ssn.unwrap() }).to_string()
}

/// What ties the name of a patient to its row, if the table is called `table`.
fn aad_of_name(table: &str, id: i64, clinic: &str, ward: i64) -> Vec<u8> {
    let binding = Binding::Canonical {
        columns: &["id", "clinic", "ward"],
        literals: &[],
        context: true,
    };
    let values = [id.to_string(), clinic.to_owned(), ward.to_string()];

    binding.encode(Place { table, column: "name" }, &values).unwrap()
}

/// The same for the file or the note.
fn aad_of(table: &str, column: &str, clinic: Option<&str>) -> Vec<u8> {
    let binding = Binding::Canonical {
        columns: if clinic.is_some() { &["clinic"] } else { &[] },
        literals: &[],
        context: true,
    };

    binding.encode(Place { table, column }, clinic.as_slice()).unwrap()
}

async fn insert_patient(id: i64, name: String, file: Option<String>, note: Option<String>) -> laravel::Result<()> {
    let file = file.map(|file| Json(serde_json::from_str::<Value>(&file).unwrap()));
    let row = values! { id: id, clinic: "south", ward: 7, name: name, file: file, note: note };

    db::table("patients").insert(row).await.map(drop)
}

/// The rows of a table as the database has them.
async fn stored(table: &str, columns: [&str; 2]) -> laravel::Result<Vec<(String, Option<String>)>> {
    db::table(table).order_by(col("id")).select(columns).get().await
}

fn text_of(document: &Ciphered<Json<Value>, impl laravel_waxjack::ColumnSpec<Value = Json<Value>>>) -> &str {
    document.0["ssn"].as_str().unwrap()
}

async fn values_move_to_the_new_name_of_the_table() -> laravel::Result<()> {
    create_members(&db::default_connection()?).await?;
    let foreign = ring(Arc::new(Nacl), &"3".repeat(64));
    for (email, profile) in [
        (
            seal(&current(), "users", "email", b"", "1@example.com"),
            Some(seal_document(&current(), "users", "profile", b"", "one")),
        ),
        (
            seal(&previous(), "users", "email", b"", "2@example.com"),
            Some(seal_document(&previous(), "users", "profile", b"", "two")),
        ),
    ] {
        let row = values! { email: email, profile: profile };
        db::table("members").insert(row).await?;
    }
    let before = stored("members", ["email", "profile"]).await?;

    // Nothing opens, so the key could be the wrong one.
    for (command, message) in [
        ("check Member", "If the table had another name, if"),
        ("encrypt Member", "or if a query has changed a column"),
        (
            "encrypt Member --from-table=customers",
            "not in the way that the options say",
        ),
    ] {
        let text = run(command, 1).await;
        assert!(text.contains(message), "{text}");
        assert_eq!(stored("members", ["email", "profile"]).await?, before);
    }

    for (email, profile) in [
        (
            "3@example.com".to_owned(),
            Some(r#"{"ssn":"three","theme":"dark"}"#.to_owned()),
        ),
        (seal(&current(), "members", "email", b"", "4@example.com"), None),
        // Another table has had this one. The column of the last one is another one.
        (seal(&current(), "customers", "email", b"", "5@example.com"), None),
        (seal(&foreign, "users", "email", b"", "6@example.com"), None),
        (seal(&current(), "users", "name", b"", "7@example.com"), None),
    ] {
        let row = values! { email: email, profile: profile };
        db::table("members").insert(row).await?;
    }
    let before = stored("members", ["email", "profile"]).await?;

    let text = run("encrypt Member --from-table=users", 1).await;
    assert!(
        text.contains(
            "`Member`: 7 rows, 2 values encrypted, 4 values repaired, 8 index rows written, 3 rows left unchanged\n"
        ),
        "{text}"
    );
    let after = stored("members", ["email", "profile"]).await?;
    assert_eq!(after[3..], before[3..]);

    db::table("members").filter(col("id").gt(4)).delete().await?;
    run("check Member", 0).await;
    let members = Member::query().order_by(Member::id.asc()).get().await?;
    for (id, member) in (1..).zip(&members) {
        assert_eq!(*member.email, format!("{id}@example.com"));
        assert!(!member.email.uses_previous_key());
        let found = Member::query().filter(Member::email_index.matches(member.email.as_str()).await?);
        assert_eq!(found.first().await?.unwrap().id, id);
        let found = Member::town_and_email.first(Member::query(), ("York", member.email.as_str()));
        assert_eq!(found.await?.unwrap().id, id);
    }
    let documents = members.iter().filter_map(|member| member.profile.as_ref());
    assert_eq!(documents.map(text_of).collect::<Vec<_>>(), ["one", "two", "three"]);

    let after = stored("members", ["email", "profile"]).await?;
    let text = run("encrypt Member --from-table=users", 0).await;
    assert!(text.contains("`Member`: 4 rows, nothing to do\n"), "{text}");
    assert_eq!(stored("members", ["email", "profile"]).await?, after);
    Ok(())
}

/// The name of the table is a part of what they are bound to.
async fn bound_values_move_to_the_new_name_of_the_table() -> laravel::Result<()> {
    create_patients(&db::default_connection()?).await?;
    let old = "members";
    let name = |id: i64, clinic: &str| {
        let aad = aad_of_name(old, id, clinic, 7);
        seal(&current(), old, "name", &aad, "Rob")
    };
    let file = |clinic: &str| seal_document(&previous(), old, "file", &aad_of(old, "file", Some(clinic)), "123");
    let note = seal(&current(), old, "note", &aad_of(old, "note", None), "calm");
    insert_patient(1, name(1, "south"), Some(file("south")), Some(note)).await?;
    // Not bound to anything yet.
    insert_patient(
        2,
        seal(&current(), old, "name", b"", "Rob"),
        Some(seal_document(&current(), old, "file", b"", "123")),
        Some(seal(&current(), old, "note", b"", "calm")),
    )
    .await?;
    // A query has changed the clinic.
    insert_patient(3, name(3, "north"), Some(file("north")), None).await?;
    // It's the name of another row.
    insert_patient(4, name(1, "south"), None, None).await?;

    let text = run("encrypt Patient --from-table=members", 1).await;
    assert!(
        text.contains("3 values repaired, 1 index row written, 3 rows left"),
        "{text}"
    );
    let text = run("encrypt Patient --from-table=members --from-unbound", 1).await;
    assert!(
        text.contains("3 values repaired, 1 index row written, 2 rows left"),
        "{text}"
    );
    let text = run("encrypt Patient --from-table=members --from-binding=clinic=north", 1).await;
    assert!(
        text.contains("2 values repaired, 1 index row written, 1 row left"),
        "{text}"
    );

    db::table("patients").filter(col("id").eq(4)).delete().await?;
    run("check Patient", 0).await;
    let patients = Patient::query().order_by(Patient::id.asc()).get().await?;
    assert_eq!(patients.len(), 3);
    for patient in patients {
        assert_eq!(*patient.name, "Rob");
        assert_eq!(patient.file.as_ref().map(text_of), Some("123"));
        assert_eq!(
            patient.note.as_deref().map(String::as_str),
            (patient.id < 3).then_some("calm")
        );
    }
    Ok(())
}

async fn values_are_bound_to_the_rows_that_they_are_in() -> laravel::Result<()> {
    create_patients(&db::default_connection()?).await?;
    for (id, ring) in [(1, current()), (2, previous())] {
        insert_patient(
            id,
            seal(&ring, "patients", "name", b"", "Rob"),
            Some(seal_document(&ring, "patients", "file", b"", "123")),
            Some(seal(&ring, "patients", "note", b"", "calm")),
        )
        .await?;
    }
    let bound = create!(Patient {
        id: 3,
        clinic: "south",
        ward: 7,
        name: secret("Rob"),
        file: secret(Json(json!({ "ssn": "123" }))),
        note: secret("calm"),
    });
    db::transaction(async |_| bound.await.map(drop)).await?;
    // Bound to another row.
    let aad = aad_of_name("patients", 3, "south", 7);
    insert_patient(4, seal(&current(), "patients", "name", &aad, "Rob"), None, None).await?;
    let before = stored("patients", ["name", "note"]).await?;

    let text = run("encrypt Patient", 1).await;
    assert!(text.contains("`Patient`: 4 rows, 3 rows left unchanged\n"), "{text}");
    let text = run("encrypt Patient --from-unbound", 1).await;
    assert!(
        text.contains("`Patient`: 4 rows, 6 values repaired, 2 index rows written, 1 row left unchanged\n"),
        "{text}"
    );
    let after = stored("patients", ["name", "note"]).await?;
    assert_eq!(after[2..], before[2..]);

    db::table("patients").filter(col("id").eq(4)).delete().await?;
    run("check Patient", 0).await;
    let found = Patient::query().filter(Patient::name_index.matches("Rob").await?);
    let patients = found.order_by(Patient::id.asc()).get().await?;
    assert_eq!(patients.len(), 3);
    for patient in patients {
        assert_eq!(*patient.name, "Rob");
        assert_eq!(patient.file.as_ref().map(text_of), Some("123"));
        assert_eq!(patient.note.as_deref().map(String::as_str), Some("calm"));
    }
    // They are bound now, so they open nowhere else.
    db::table("patients").update(values! { clinic: "north" }).await?;
    let error = format!("{:#}", Patient::find(1).await.unwrap_err());
    assert!(
        error.contains("It opens only with the `id` and `clinic` and `ward` that it was saved with"),
        "{error}"
    );
    assert!(error.contains("`waxjack:encrypt --help`"), "{error}");
    Ok(())
}

async fn values_are_bound_to_what_a_query_has_set() -> laravel::Result<()> {
    create_patients(&db::default_connection()?).await?;
    for (id, clinic) in [(1, "north"), (2, "south"), (3, "west")] {
        db::transaction(async |_| {
            create!(Patient {
                id: id,
                clinic: clinic,
                ward: 7,
                name: secret("Rob"),
                file: secret(Json(json!({ "ssn": "123" }))),
                note: None::<Ciphered<String, PatientNote>>,
            })
            .await
            .map(drop)
        })
        .await?;
    }
    run("check Patient", 0).await;
    db::table("patients").update(values! { clinic: "south" }).await?;
    let before = stored("patients", ["name", "note"]).await?;

    let text = run("encrypt Patient", 1).await;
    assert!(text.contains("`Patient`: 3 rows, 2 rows left unchanged\n"), "{text}");
    let text = run("encrypt Patient --from-binding=clinic=north", 1).await;
    assert!(
        text.contains("`Patient`: 3 rows, 2 values repaired, 1 index row written, 1 row left unchanged\n"),
        "{text}"
    );
    let after = stored("patients", ["name", "note"]).await?;
    assert_ne!(after[0], before[0]);
    assert_eq!(after[1..], before[1..]);

    let text = run(
        "encrypt Patient --from-binding=clinic=north --from-binding=clinic=west",
        0,
    )
    .await;
    assert!(
        text.contains("`Patient`: 3 rows, 2 values repaired, 1 index row written\n"),
        "{text}"
    );
    run("check Patient", 0).await;
    for patient in Patient::query().get().await? {
        assert_eq!(patient.clinic, "south");
        assert_eq!(*patient.name, "Rob");
        assert_eq!(patient.file.as_ref().map(text_of), Some("123"));
    }
    Ok(())
}

/// A value can be bound to two columns, and a query can have changed one of them or both.
async fn every_value_that_a_column_had_can_be_named() -> laravel::Result<()> {
    create_patients(&db::default_connection()?).await?;
    for (id, clinic, ward) in [
        (1, "north", 7),
        (2, "south", 3),
        (3, "north", 3),
        (4, "north=1", 3),
        (5, "north", 9),
        // The clinic never had this value, only the ward.
        (6, "3", 7),
    ] {
        let aad = aad_of_name("patients", id, clinic, ward);
        insert_patient(id, seal(&current(), "patients", "name", &aad, "Rob"), None, None).await?;
    }

    let options = "--from-binding=clinic=north --from-binding=ward=3 --from-binding=clinic=north=1";
    let text = run(&format!("encrypt Patient {options}"), 1).await;
    assert!(
        text.contains("`Patient`: 6 rows, 4 values repaired, 4 index rows written, 2 rows left unchanged\n"),
        "{text}"
    );
    db::table("patients").filter(col("id").gt(4)).delete().await?;
    run("check Patient", 0).await;
    Ok(())
}

/// The values of a binding are those that PHP writes, and nobody types a boolean like that.
async fn old_values_can_be_written_in_different_ways() -> laravel::Result<()> {
    const OWNER: &str = "550e8400-e29b-41d4-a716-446655440000";

    db::default_connection()?
        .schema()
        .create("visits", |table| {
            table.id();
            table.boolean("is_open");
            table.date("day").nullable();
            table.uuid("owner");
            table.text("note");
        })
        .await?;
    let place = Place {
        table: "visits",
        column: "note",
    };
    let binding = Binding::Canonical {
        columns: &["is_open", "day", "owner"],
        literals: &[],
        context: true,
    };
    let upper_case = OWNER.to_uppercase();
    for (id, is_open, owner) in [
        (1, "1", OWNER),
        (2, "0", OWNER),
        // PHP has stored this one in upper case, and `is_open` was a text column.
        (3, "open", &upper_case),
    ] {
        let aad = binding.encode(place, &[is_open, "2026-01-05", owner]).unwrap();
        let note = current().seal(place, &aad, b"calm").unwrap();
        db::table("visits")
            .insert(values! {
                id: id,
                is_open: id == 2,
                day: "2026-02-01".parse::<Date>().unwrap(),
                owner: Uuid::nil(),
                note: note,
            })
            .await?;
    }

    let options = format!("--from-binding=day=2026-01-05 --from-binding=owner={OWNER}");
    let text = run(&format!("encrypt Visit {options}"), 1).await;
    assert!(text.contains("not in the way that the options say"), "{text}");
    for (id, day, is_open) in [
        (1, "2026-01-05", "true"),
        (2, "20260105", "F"),
        (3, "2026-01-05", "open"),
    ] {
        let day = format!("--from-binding=day={day}");
        let options = format!("{day} --from-binding=owner={upper_case} --from-binding=is_open={is_open}");
        let text = run(&format!("encrypt Visit {options}"), u8::from(id < 3)).await;
        assert!(text.contains("`Visit`: 3 rows, 1 value repaired"), "{text}");
        assert_eq!(*Visit::find(id).await?.unwrap().note, "calm");
    }
    run("check Visit", 0).await;
    Ok(())
}

/// A run looks at both ends of a table first, to find out whether the key is right.
async fn a_repair_can_be_for_the_rows_in_the_middle() -> laravel::Result<()> {
    create_members(&db::default_connection()?).await?;
    for id in 1..=190 {
        let table = if (150..=160).contains(&id) {
            "users"
        } else {
            "customers"
        };
        let email = seal(&current(), table, "email", b"", "rob@example.com");
        db::table("members").insert(values! { email: email }).await?;
    }

    let text = run("encrypt Member --from-table=guests", 1).await;
    assert!(text.contains("not in the way that the options say"), "{text}");
    let email = seal(&current(), "members", "email", b"", "rob@example.com");
    db::table("members")
        .filter(col("id").eq(155))
        .update(values! { email: email })
        .await?;
    // Without a repair, a wrong key is so likely that it's not worth the time to read a large table.
    let text = run("encrypt Member", 1).await;
    assert!(text.contains("the key is probably wrong"), "{text}");
    let text = run("encrypt Member --from-table=users", 1).await;
    assert!(
        text.contains("`Member`: 190 rows, 10 values repaired, 22 index rows written, 179 rows left unchanged\n"),
        "{text}"
    );
    run("encrypt Member --from-table=customers", 0).await;
    run("check Member", 0).await;
    Ok(())
}

async fn models_of_the_same_name_are_told_apart_by_their_module() -> laravel::Result<()> {
    db::default_connection()?
        .schema()
        .create("accounts", |table| {
            table.id();
            table.text("iban");
            table.text("secret");
        })
        .await?;
    let iban = seal(&current(), "users", "iban", b"", "GB33");
    let secret = seal(&current(), "users", "secret", b"", "1234");
    db::table("accounts")
        .insert(values! { iban: iban, secret: secret })
        .await?;

    for name in ["Account", "accounts", "ing::Account", "::Account"] {
        let text = run(&format!("encrypt {name} --from-table=users"), 2).await;
        for path in [
            "`repairs::billing::Account` (table `accounts`)",
            "`repairs::login::Account` (table",
        ] {
            assert!(text.contains(path), "{text}");
        }
        assert!(text.contains("`Member` (table `members`)"), "{text}");
    }
    run("encrypt billing::Account --from-table=users", 0).await;
    assert_eq!(*billing::Account::find(1).await?.unwrap().iban, "GB33");
    assert!(login::Account::find(1).await.is_err());
    run("encrypt repairs::login::Account --from-table=users", 0).await;
    assert_eq!(*login::Account::find(1).await?.unwrap().secret, "1234");
    Ok(())
}

async fn a_plaintext_prefix_is_no_mark_of_a_ciphertext() -> laravel::Result<()> {
    create_members(&db::default_connection()?).await?;
    let id = "a".repeat(44);
    let texts = [
        format!("user:{id}"),
        format!("group:{id}"),
        // These are damaged ciphertexts, whatever comes before.
        format!("user:nacl:{id}"),
        format!("nacl:{id}"),
        "user:rob".to_owned(),
    ];
    for text in &texts {
        let profile = json!({ "ssn": text }).to_string();
        db::table("members")
            .insert(values! { email: "rob@example.com", profile: profile })
            .await?;
        db::table("members").insert(values! { email: text.as_str() }).await?;
    }
    let before = stored("members", ["email", "profile"]).await?;

    let text = run("encrypt Member", 1).await;
    // Only the short one can't be a ciphertext.
    assert!(
        text.contains("`Member`: 10 rows, 3 values encrypted, 4 index rows written, 8 rows left"),
        "{text}"
    );
    let text = run("encrypt Member --plaintext-prefix=user:", 1).await;
    assert!(
        text.contains("`Member`: 10 rows, 3 values encrypted, 4 index rows written, 6 rows left"),
        "{text}"
    );
    assert_eq!(stored("members", ["email", "profile"]).await?[2..8], before[2..8]);
    let text = run("encrypt Member --plaintext-prefix=user: --plaintext-prefix=group:", 1).await;
    assert!(
        text.contains("`Member`: 10 rows, 3 values encrypted, 4 index rows written, 4 rows left"),
        "{text}"
    );
    assert_eq!(stored("members", ["email", "profile"]).await?[4..8], before[4..8]);

    db::table("members")
        .filter(col("id").is_in([5, 6, 7, 8]))
        .delete()
        .await?;
    run("check Member", 0).await;
    let members = Member::query().order_by(Member::id.asc()).get().await?;
    let documents = members.iter().filter_map(|member| member.profile.as_ref());
    assert_eq!(
        documents.map(text_of).collect::<Vec<_>>(),
        [&texts[0], &texts[1], &texts[4]]
    );
    let found = Member::query().filter(Member::email_index.matches(&texts[0]).await?);
    assert_eq!(*found.first().await?.unwrap().email, texts[0]);
    Ok(())
}

fn index_row(morph: &str, id: i64, name: &str) -> Values {
    values! { indexable_type: morph, indexable_id: id, name: name, value: "0123", source: None::<String> }
}

async fn index_rows_of_an_old_morph_name_are_pruned() -> laravel::Result<()> {
    create_members(&db::default_connection()?).await?;
    for id in 1..=2 {
        let email = format!("{id}@example.com");
        db::table("members").insert(values! { email: email }).await?;
    }
    let mut rows: Vec<_> = (1..=600).map(|id| index_row("user", id, "email_index")).collect();
    rows.push(index_row("user", 1, "old_index"));
    rows.push(index_row("patient", 1, "name_index"));
    rows.push(index_row("guest", 1, "email_index"));
    db::table("blind_indexes").insert(rows).await?;

    for name in ["patient", "member"] {
        let text = run(&format!("encrypt Member --prune-morph={name}"), 2).await;
        assert!(text.contains(&format!("`{name}` is the morph name of")), "{text}");
        assert_eq!(index_rows().await?.len(), 603);
    }
    let text = run("encrypt Member --prune-morph=user", 0).await;
    assert!(text.contains("`Member`: deleted 601 index rows of `user`."), "{text}");
    let left = index_rows().await?.into_iter();
    let left: Vec<_> = left.map(|row| (row.indexable_type, row.indexable_id)).collect();
    let expected = [
        ("guest", 1),
        ("member", 1),
        ("member", 1),
        ("member", 2),
        ("member", 2),
        ("patient", 1),
    ];
    assert_eq!(left, expected.map(|(morph, id)| (morph.to_owned(), id)));
    run("check Member", 0).await;
    Ok(())
}

/// The row has no other ones.
async fn index_rows_of_an_old_morph_name_stay_if_a_row_does() -> laravel::Result<()> {
    create_members(&db::default_connection()?).await?;
    for (id, table) in [(1, "users"), (2, "members")] {
        let email = seal(&current(), table, "email", b"", "rob@example.com");
        db::table("members").insert(values! { email: email }).await?;
        db::table("blind_indexes")
            .insert(index_row("user", id, "email_index"))
            .await?;
    }

    let text = run("encrypt Member --prune-morph=user", 1).await;
    assert!(text.contains("The index rows of `user` were kept"), "{text}");
    assert_eq!(index_rows().await?.len(), 4);
    let text = run("encrypt Member --prune-morph=user --from-table=users", 0).await;
    assert!(text.contains("`Member`: deleted 2 index rows of `user`."), "{text}");
    assert_eq!(index_rows().await?.len(), 4);
    Ok(())
}

/// To MySQL it's the same name, so these rows are in use there.
async fn a_morph_name_can_differ_in_case_only() -> laravel::Result<()> {
    let connection = db::default_connection()?;
    create_members(&connection).await?;
    db::table("members")
        .insert(values! { email: "rob@example.com" })
        .await?;
    run("encrypt Member", 0).await;
    let row = index_row("Member", 7, "email_index");
    db::table("blind_indexes").insert(row).await?;

    let is_same = matches!(connection.driver(), Driver::MySql | Driver::MariaDb);
    let text = run("encrypt Member --prune-morph=Member", 0).await;
    let deleted = if is_same { "0 index rows" } else { "1 index row" };
    assert!(
        text.contains(&format!("`Member`: deleted {deleted} of `Member`.")),
        "{text}"
    );
    assert_eq!(index_rows().await?.len(), if is_same { 3 } else { 2 });
    run("check Member", 0).await;
    Ok(())
}

/// A repair that can't have an effect is a mistake.
#[tokio::test]
async fn repairs_that_make_no_sense_are_refused() -> laravel::Result<()> {
    application(support::sqlite())
        .scope(async || {
            create_members(&db::default_connection()?).await?;
            db::table("members").insert(values! { email: "rob@example.com" }).await?;
            let before = stored("members", ["email", "profile"]).await?;

            for (command, message) in [
                ("Member --from-table=members", "belong to the table name `members` already"),
                ("--from-table=users", "are about one model"),
                ("Member Patient --from-binding=clinic=north", "are about one model"),
                ("--prune-morph=user", "are about one model"),
                ("Member --from-unbound", "no encrypted column is bound to anything"),
                ("Member --from-binding=clinic=north", "None is bound to anything"),
                (
                    "Patient --from-binding=name=Rob",
                    "`Patient` has no encrypted column that is bound to `name`. They are bound to `clinic` and `id` and \
                     `ward`",
                ),
                ("Patient --from-binding=clinic", "needs a column and the value that it had"),
                ("Patient --from-binding=clinic=", "needs a column and the value that it had"),
                ("Patient --from-binding==north", "needs a column and the value that it had"),
                ("Member --plaintext-prefix=user", "so write `--plaintext-prefix=user:`"),
                ("Member --plaintext-prefix=nacl", "never taken for plaintext"),
                ("Member --plaintext-prefix=User:", "can't be the prefix of a ciphertext"),
                ("Member --plaintext-prefix=nacl:", "never taken for plaintext"),
                ("Member --plaintext-prefix=fips:", "never taken for plaintext"),
            ] {
                let text = run(&format!("encrypt {command}"), 2).await;
                assert!(text.contains(message), "{text}");
                assert_eq!(stored("members", ["email", "profile"]).await?, before);
            }
            Ok(())
        })
        .await
}
