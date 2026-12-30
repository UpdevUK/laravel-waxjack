//! Encrypted values that are bound to other columns of their row.
#![allow(clippy::unwrap_used, reason = "a failed unwrap fails the test")]
#![allow(missing_docs, reason = "the models are examples")]

mod support;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use laravel::config::app::Environment;
use laravel::config::database::ConnectionConfig;
use laravel::db::{self, Driver, FromRow, col, values};
use laravel::model::{Changes, Draft, Hooks, Updated, create, model, row, update};
use laravel::str::{Ulid, Uuid};
use laravel::time::civil::Date;
use laravel::validation::{Rule, Rules, ValidationError};
use laravel::{Application, Enum, event};
use laravel_waxjack::engine::{Binding, Boring, KeyRing, OpenError, Place, RootKey, Suite};
use laravel_waxjack::{
    Ciphered, EncryptedExists, EncryptedUnique, IndexedEnum, KeyType, Sealed, Waxjack, before_create, before_update,
    blind_indexes, key_ring, secret, sync,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

support::on_each_database! {
    values_from_php_open_in_their_row_only
    a_binding_has_the_names_of_the_columns
    a_new_row_seals_its_values
    a_new_row_needs_the_columns_that_its_values_are_bound_to
    a_value_for_another_row_is_refused
    writes_without_a_hook_need_the_row
    a_moved_row_seals_its_values_again
    an_outdated_model_does_not_spoil_the_row
    a_field_that_was_assigned_does_not_spoil_the_row
    a_new_row_keeps_the_key_that_it_is_given
    an_update_waits_for_another_one_of_the_same_row
    a_replica_gets_values_of_its_own
    an_equal_value_moves_to_the_current_key
    values_are_read_together_with_their_columns
    searches_and_indexes_work_as_usual
    columns_of_each_type_are_written_as_in_php
    forgotten_helpers_are_reported
    a_column_that_changes_after_the_helper_is_reported
    the_error_for_another_row_says_where_to_look
}

mod outside_tests {
    use super::*;

    support::on_each_database! { with crate::local_app;
        an_update_that_reads_the_row_needs_a_transaction
    }
}

mod without_the_rule {
    use super::*;

    support::on_each_database! { with crate::app_without_the_rule;
        an_update_that_reads_the_row_needs_a_transaction
    }
}

mod plaintext {
    use super::*;

    support::on_each_database! { with crate::plaintext_app;
        plaintext_is_bound_when_it_is_encrypted
        plaintext_can_be_read_without_the_column_that_it_is_bound_to
    }
}

fn plaintext_app(connection: ConnectionConfig) -> Application {
    support::configure(connection)
        .with_env(
            "WAXJACK_PLAINTEXT_COLUMNS",
            "members.note,members.remark,patients.clinic_note,patients.raw_note",
        )
        .create()
}

fn local_app(connection: ConnectionConfig) -> Application {
    support::configure(connection)
        .with_config(|config, _| config.app.env = Environment::Local)
        .create()
}

fn app_without_the_rule(connection: ConnectionConfig) -> Application {
    support::configure(connection)
        .with_env("WAXJACK_REQUIRE_TRANSACTION", "false")
        .with_config(|config, _| config.app.env = Environment::Local)
        .create()
}

#[model(hooks)]
#[derive(Waxjack)]
pub struct Patient {
    pub id: i64,
    pub name: String,
    pub clinic: Option<String>,
    #[serde(skip)]
    #[encrypted(bind = "id")]
    #[blind_index(row_index(fast))]
    pub row_note: Option<Ciphered<String, PatientRowNote>>,
    #[serde(skip)]
    #[encrypted(aad = "context")]
    pub column_note: Option<Ciphered<String, PatientColumnNote>>,
    #[serde(skip)]
    #[encrypted(bind = "id", aad = "fields")]
    pub fields_note: Option<Ciphered<String, PatientFieldsNote>>,
    #[serde(skip)]
    #[encrypted(bind = "id", aad = "raw")]
    pub raw_note: Option<Sealed<String, PatientRawNote>>,
    #[serde(skip)]
    #[encrypted(aad = "raw", literal = "v2")]
    pub literal_note: Option<Ciphered<String, PatientLiteralNote>>,
    #[serde(skip)]
    #[encrypted(bind(clinic, id = "patient"), literal = "v2")]
    #[blind_index(clinic_index(fast))]
    pub clinic_note: Option<Sealed<String, PatientClinicNote>>,
}

/// What `EncryptedRow` of `paragonie/ciphersweet` 4.12 makes for patient 42 of the clinic `north`, whose notes are "a " and
/// the name of the column.
const FROM_PHP: [(&str, &str); 6] = [
    (
        "row_note",
        "nacl:Cy50jcNgXGWDX3qc_y6hu87o1dxUJbUx5NBRpaeir7fwJ0xnikCfYluqqy3rcFgaUVo=",
    ),
    (
        "column_note",
        "nacl:dY5NptpBjssHn5yulJp5-LtJmdHDmRiraTVqzhg9rav--zHlmigGdvq09XQ55EaJlwGHiUw=",
    ),
    (
        "fields_note",
        "nacl:5G-y48FVh1JVo3jm3v9tcUcVn9xjOw5AZywyxaqI1Vcu3HteFW7-907m8NaABbX5htGudjs=",
    ),
    (
        "raw_note",
        "nacl:FjN7wzaXiCzTLfwzcf5koMkjUkZVSmn5ST8hl0dQQps08Xu7wzh707jCqdaRsqkRwA8=",
    ),
    (
        "literal_note",
        "nacl:YsQHoHzX3swxoerSkf6Qcq2pWkSiuEndGlTfIdUtMAr50nW-mN_JCo5hRgGbVW5WC2GKaBoQ",
    ),
    (
        "clinic_note",
        "nacl:Lg3JBFYb8AtvN0hXOhsL-hT0xnjRQ_zrnjjWuJJq7cQBt3G8HkouGe5tR6LuCcwgDdocElM=",
    ),
];

/// The key belongs to the application, so a value can be bound to it before the row exists.
#[model(hooks)]
#[derive(Waxjack)]
pub struct Letter {
    pub id: Ulid,
    #[serde(skip)]
    #[encrypted(bind = "id")]
    pub text: Ciphered<String, LetterText>,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize, Enum)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    CheckUp,
}

impl IndexedEnum for Kind {}

#[model(hooks)]
#[derive(Waxjack)]
pub struct Visit {
    pub id: i64,
    pub day: Date,
    pub kind: Kind,
    pub is_first: bool,
    pub token: Uuid,
    #[serde(skip)]
    #[encrypted(bind(day, kind, is_first, token), aad = "fields")]
    pub note: Ciphered<String, VisitNote>,
}

/// Its columns have other names than the fields.
#[model(hooks)]
#[derive(Waxjack)]
pub struct Report {
    pub id: i64,
    #[column("site")]
    pub clinic: String,
    pub r#type: String,
    pub number: Option<u64>,
    #[serde(skip)]
    #[encrypted(bind(clinic, type))]
    pub renamed_note: Option<Ciphered<String, ReportRenamedNote>>,
    #[serde(skip)]
    #[encrypted(literal = "v2")]
    pub literal_note: Option<Ciphered<String, ReportLiteralNote>>,
    #[serde(skip)]
    #[encrypted(literal = "v2", aad = "fields")]
    pub literals_note: Option<Ciphered<String, ReportLiteralsNote>>,
    #[serde(skip)]
    #[encrypted(bind = "number")]
    pub number_note: Option<Sealed<String, ReportNumberNote>>,
}

/// What PHP makes with `new AAD(['site', 'type'], ['table=reports;field=renamed_note'])`,
/// `new AAD([], ['v2', 'table=reports;field=literal_note'])`, `new AAD([], ['v2'])` and
/// `new AAD(['number'], ['table=reports;field=number_note'])` for the site `north`, the type `visit` and the number 7.
const REPORT_FROM_PHP: [(&str, &str); 4] = [
    (
        "renamed_note",
        "nacl:2Qg4nDZgNA-Xi_mCo2tgchtXLLL4Jadfbw-J6_VKwI-Rd5678I-uAa1-GE2LqDYfja9zHOrQ",
    ),
    (
        "literal_note",
        "nacl:cExg6r_Jzc7RBk49S3heB1-M-pkyhrndISsav4OgnanNzXtDXcZKOXV2VUhXyf_gx8asyDJh",
    ),
    (
        "literals_note",
        "nacl:wpsnv-Q2vXdxTZTXYpuC_sxI947Qe0ORfzNxufnwtC5HIZ5UVqhOkYgC8MnF5y1A-NzGJAoIrg==",
    ),
    (
        "number_note",
        "nacl:RH3fUT3_ss9t6cDPwT3GXMyyNtSeVnM3n7sN8huPCJW_pE3Q9oPcosEwn6WZF-4iivEFHoc=",
    ),
];

/// Its hooks don't call the helpers when `name` is "careless", and change the clinic afterwards when it's "late".
#[model(hooks)]
#[derive(Waxjack)]
#[waxjack(own_hooks)]
pub struct Member {
    pub id: i64,
    pub name: String,
    pub clinic: String,
    #[serde(skip)]
    #[encrypted(bind = "clinic")]
    pub note: Ciphered<String, MemberNote>,
    #[serde(skip)]
    #[encrypted(bind = "clinic")]
    pub remark: Option<Sealed<String, MemberRemark>>,
}

impl Hooks for Member {
    async fn creating(draft: &mut Draft<Self>) -> laravel::Result<()> {
        if draft.get(Self::name).is_some_and(|name| name == "careless") {
            return Ok(());
        }

        before_create(draft)?;
        if draft.get(Self::name).is_some_and(|name| name == "late") {
            draft.set(Self::clinic, "south".to_owned());
        }
        Ok(())
    }

    async fn updating(&mut self, changes: &Changes<Self>) -> laravel::Result<()> {
        if self.name == "careless" {
            return Ok(());
        }

        before_update(self, changes).await
    }
}

async fn create_tables() -> laravel::Result<()> {
    let connection = db::default_connection()?;
    connection
        .schema()
        .create("patients", |table| {
            table.id();
            table.string("name").default("Rob");
            table.string("clinic").nullable();
            for (column, _) in FROM_PHP {
                table.text(column).nullable();
            }
        })
        .await?;
    connection
        .schema()
        .create("letters", |table| {
            table.ulid("id").primary();
            table.text("text");
        })
        .await?;
    connection
        .schema()
        .create("visits", |table| {
            table.id();
            table.date("day");
            table.string("kind");
            table.boolean("is_first");
            table.uuid("token");
            table.text("note");
        })
        .await?;
    connection
        .schema()
        .create("members", |table| {
            table.id();
            table.string("name");
            table.string("clinic");
            table.text("note").nullable();
            table.text("remark").nullable();
        })
        .await?;
    connection
        .schema()
        .create("reports", |table| {
            table.id();
            table.string("site");
            table.string("type");
            table.big_integer("number").nullable();
            for (column, _) in REPORT_FROM_PHP {
                table.text(column).nullable();
            }
        })
        .await?;
    connection
        .schema()
        .create("blind_indexes", |table| blind_indexes(table, KeyType::Integer))
        .await
}

async fn create_patient() -> laravel::Result<Patient> {
    create!(Patient {
        id: 42,
        name: "Rob",
        clinic: "north",
        row_note: secret("a row_note"),
        column_note: secret("a column_note"),
        fields_note: secret("a fields_note"),
        raw_note: secret("a raw_note"),
        literal_note: secret("a literal_note"),
        clinic_note: secret("a clinic_note"),
    })
    .await
}

fn notes(patient: &Patient) -> laravel::Result<[Option<String>; 6]> {
    Ok([
        patient.row_note.as_deref().cloned(),
        patient.column_note.as_deref().cloned(),
        patient.fields_note.as_deref().cloned(),
        patient.raw_note.as_ref().map(Sealed::open).transpose()?,
        patient.literal_note.as_deref().cloned(),
        patient.clinic_note.as_ref().map(Sealed::open).transpose()?,
    ])
}

/// The notes that every patient of these tests has.
fn usual_notes() -> [Option<String>; 6] {
    FROM_PHP.map(|(column, _)| Some(format!("a {column}")))
}

async fn stored(table: &'static str, id: i64, column: &'static str) -> laravel::Result<String> {
    let texts: Vec<Option<String>> = db::table(table).filter(col("id").eq(id)).pluck(column).await?;

    Ok(texts.into_iter().next().unwrap().unwrap())
}

/// The statements that run from now on.
fn statements() -> Arc<Mutex<Vec<String>>> {
    let statements = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&statements);
    db::listen(move |query| {
        let statement = query.sql.split(' ').next().unwrap().to_lowercase();
        seen.lock().unwrap().push(statement);
    });

    statements
}

fn is_unreadable(error: &laravel::Error) -> bool {
    error
        .chain()
        .any(|cause| cause.downcast_ref() == Some(&OpenError::NotAuthentic))
}

async fn values_from_php_open_in_their_row_only() -> laravel::Result<()> {
    create_tables().await?;
    let of = |id: i64, clinic: &str, columns: &[&'static str]| {
        FROM_PHP
            .into_iter()
            .filter(|(column, _)| columns.contains(column))
            .fold(values! { id: id, clinic: clinic.to_owned() }, |row, (column, text)| {
                row.set(column, text)
            })
    };
    let all = FROM_PHP.map(|(column, _)| column);
    db::table("patients").insert(of(42, "north", &all)).await?;
    let patient = Patient::find(42).await?.unwrap();
    assert_eq!(notes(&patient)?, usual_notes());

    // Two forms don't name the row.
    db::table("patients")
        .insert(of(43, "north", &["column_note", "literal_note"]))
        .await?;
    let patient = Patient::find(43).await?.unwrap();
    assert_eq!(patient.column_note.as_deref().unwrap(), "a column_note");
    assert_eq!(patient.literal_note.as_deref().unwrap(), "a literal_note");

    for (id, clinic, column) in [
        (50, "north", "row_note"),
        (51, "north", "fields_note"),
        (52, "north", "raw_note"),
        (53, "north", "clinic_note"),
        (54, "south", "clinic_note"),
    ] {
        db::table("patients").insert(of(id, clinic, &[column])).await?;
        let error = match Patient::find(id).await {
            Ok(patient) => notes(&patient.unwrap()).unwrap_err(),
            Err(error) => error,
        };
        assert!(is_unreadable(&error), "{column}: {error:?}");
    }
    Ok(())
}

async fn a_binding_has_the_names_of_the_columns() -> laravel::Result<()> {
    create_tables().await?;
    let row = values! { id: 1, site: "north", type: "visit", number: 7 };
    let row = REPORT_FROM_PHP
        .into_iter()
        .fold(row, |row, (column, text)| row.set(column, text));
    db::table("reports").insert(row).await?;
    let notes = |report: &Report| {
        Ok::<_, laravel::Error>([
            report.renamed_note.as_deref().unwrap().clone(),
            report.literal_note.as_deref().unwrap().clone(),
            report.literals_note.as_deref().unwrap().clone(),
            report.number_note.as_ref().unwrap().open()?,
        ])
    };
    let expected = REPORT_FROM_PHP.map(|(column, _)| format!("a {column}"));
    let report = Report::find(1).await?.unwrap();
    assert_eq!(notes(&report)?, expected);

    // An outdated model, so that the row is read again.
    let (mut report, mut outdated) = (report.clone(), report);
    update!(report {
        clinic: "south",
        r#type: "call"
    })
    .await?;
    update!(outdated { number: 8_u64 }).await?;
    update!(outdated {
        renamed_note: secret("another")
    })
    .await?;
    let report = Report::find(1).await?.unwrap();
    assert_eq!(notes(&report)?[0], "another");
    assert_eq!(notes(&report)?[1..], expected[1..]);
    assert_eq!((report.clinic.as_str(), report.r#type.as_str()), ("south", "call"));

    Report::insert([row!(Report {
        id: 2,
        clinic: "north",
        r#type: "visit",
        number: 9_u64,
        renamed_note: secret("one").for_row(("north", "visit")),
        number_note: secret("two").for_row(9_u64),
    })])
    .await?;
    let report = Report::find(2).await?.unwrap();
    assert_eq!(report.renamed_note.as_deref().unwrap(), "one");
    assert_eq!(report.number_note.unwrap().open()?, "two");
    Ok(())
}

async fn a_new_row_seals_its_values() -> laravel::Result<()> {
    create_tables().await?;
    let patient = create_patient().await?;
    assert_eq!(notes(&patient)?, usual_notes());
    assert_eq!(notes(&Patient::find(42).await?.unwrap())?, usual_notes());

    let letter = create!(Letter { text: "Dear Rob" }).await?;
    assert_eq!(*letter.text, "Dear Rob");
    let id = laravel::str::ulid();
    let letter = create!(Letter { id, text: "Dear Ann" }).await?;
    assert_eq!((letter.id, letter.text.as_str()), (id, "Dear Ann"));
    Ok(())
}

async fn a_new_row_needs_the_columns_that_its_values_are_bound_to() -> laravel::Result<()> {
    create_tables().await?;

    let error = create!(Patient {
        name: "Rob",
        row_note: secret("a note")
    })
    .await
    .unwrap_err()
    .to_string();
    assert!(error.contains("`Patient.row_note` is bound to `id`"), "{error}");
    assert!(error.contains("`Uuid` or `Ulid`"), "{error}");
    for clinic in [None, Some("")] {
        let error = create!(Patient {
            id: 1,
            name: "Rob",
            clinic,
            clinic_note: secret("a note")
        })
        .await
        .unwrap_err()
        .to_string();
        assert!(
            error.contains("`Patient.clinic_note` is bound to `clinic`, which is empty or isn't set"),
            "{error}"
        );
    }
    let of_no_clinic = Patient::first_or_create(
        Patient::clinic.is_null(),
        create!(Patient {
            id: 1,
            name: "Rob",
            clinic_note: secret("a note")
        }),
    );
    let error = of_no_clinic.await.unwrap_err().to_string();
    assert!(error.contains("comes from a condition without a type"), "{error}");
    assert_eq!(Patient::query().count().await?, 0);

    // NULL isn't sealed, so it isn't bound to anything.
    let mut patient = create!(Patient {
        name: "Rob",
        clinic_note: None
    })
    .await?;
    update!(patient { clinic: "north" }).await?;
    update!(patient { clinic: None }).await?;
    assert_eq!(patient.clinic, None);

    // A row that has a value can't lose the column that it's bound to.
    let mut patient = create_patient().await?;
    let error = update!(patient { clinic: None }).await.unwrap_err().to_string();
    assert!(error.contains("which is empty"), "{error}");
    assert_eq!(Patient::find(42).await?.unwrap().clinic.unwrap(), "north");
    Ok(())
}

async fn a_value_for_another_row_is_refused() -> laravel::Result<()> {
    create_tables().await?;
    let create = async |id: i64| {
        create!(Patient {
            id,
            name: "Rob",
            clinic: "north",
            clinic_note: secret("a note").for_row(("north", 42_i64)),
        })
        .await
    };
    let error = create(43).await.unwrap_err().to_string();
    assert!(error.contains("sealed for another row"), "{error}");
    assert_eq!(Patient::query().count().await?, 0);
    let mut patient = create(42).await?;

    let before = stored("patients", 42, "clinic_note").await?;
    let error = update!(patient {
        clinic_note: secret("another").for_row(("south", 42_i64))
    })
    .await
    .unwrap_err()
    .to_string();
    assert!(error.contains("sealed for another row"), "{error}");
    assert_eq!(stored("patients", 42, "clinic_note").await?, before);

    let mut patient_again = Patient::find(42).await?.unwrap();
    update!(patient_again {
        clinic: "south",
        clinic_note: secret("another").for_row(("south", 42_i64))
    })
    .await?;
    assert_eq!(
        notes(&Patient::find(42).await?.unwrap())?[5].as_deref(),
        Some("another")
    );
    Ok(())
}

async fn writes_without_a_hook_need_the_row() -> laravel::Result<()> {
    create_tables().await?;
    let patient = create_patient().await?;

    let insert = |note| {
        Patient::insert([row!(Patient {
            id: 1,
            name: "Ann",
            row_note: note
        })])
    };
    let error = insert(patient.row_note.clone()).await.unwrap_err();
    assert!(format!("{error:?}").contains("can't be copied to another"), "{error:?}");
    let error = Patient::insert([row!(Patient {
        id: 1,
        name: "Ann",
        row_note: secret("a note")
    })])
    .await
    .unwrap_err();
    assert!(
        format!("{error:?}").contains("need `secret(..).for_row(..)`"),
        "{error:?}"
    );
    let error = update!(Patient::query() { row_note: secret("a note") })
        .await
        .unwrap_err();
    assert!(
        format!("{error:?}").contains("need `secret(..).for_row(..)`"),
        "{error:?}"
    );
    assert_eq!(Patient::query().count().await?, 1);
    assert_eq!(notes(&Patient::find(42).await?.unwrap())?, usual_notes());

    Patient::insert([
        row!(Patient {
            id: 1,
            name: "Ann",
            row_note: secret("one").for_row(1_i64)
        }),
        row!(Patient {
            id: 2,
            name: "Zoe",
            row_note: secret(None::<String>).for_row(2_i64)
        }),
    ])
    .await?;
    update!(Patient::query().filter(Patient::id.eq(42)) { row_note: secret("new").for_row(42_i64) }).await?;
    for (id, note) in [(1, Some("one")), (2, None), (42, Some("new"))] {
        let patient = Patient::find(id).await?.unwrap();
        assert_eq!(patient.row_note.as_deref().map(String::as_str), note);
    }

    // A value that isn't bound to a row can be copied.
    Patient::insert([row!(Patient {
        id: 3,
        name: "Kim",
        column_note: patient.column_note.clone()
    })])
    .await?;
    let copy = Patient::find(3).await?.unwrap();
    assert_eq!(copy.column_note.as_deref().unwrap(), "a column_note");
    Ok(())
}

async fn a_moved_row_seals_its_values_again() -> laravel::Result<()> {
    create_tables().await?;
    let mut patient = create_patient().await?;
    let before = stored("patients", 42, "clinic_note").await?;

    let (statements, events) = (statements(), event::fake());
    update!(patient { clinic: "south" }).await?;
    assert_eq!(*statements.lock().unwrap(), ["select", "update"]);
    events.assert_dispatched_where::<Updated<Patient>>(|event| event.changes.columns().eq(["clinic", "clinic_note"]));
    drop(events);
    assert_ne!(stored("patients", 42, "clinic_note").await?, before);
    assert_eq!(notes(&patient)?, usual_notes());
    assert_eq!(notes(&Patient::find(42).await?.unwrap())?, usual_notes());

    // Without events, the hook still runs.
    update!(patient { clinic: "east" }).quietly().await?;
    assert_eq!(notes(&Patient::find(42).await?.unwrap())?, usual_notes());

    update!(patient { id: 44 }).await?;
    assert_eq!(notes(&patient)?, usual_notes());
    let mut patient = Patient::find(44).await?.unwrap();
    assert_eq!(notes(&patient)?, usual_notes());

    // An update of something else leaves all of them alone.
    let before = stored("patients", 44, "clinic_note").await?;
    statements.lock().unwrap().clear();
    update!(patient { name: "Robert" }).await?;
    assert_eq!(*statements.lock().unwrap(), ["update"]);
    // The key is known, so there is nothing to read.
    statements.lock().unwrap().clear();
    update!(patient {
        fields_note: secret("new")
    })
    .await?;
    assert_eq!(*statements.lock().unwrap(), ["update"]);
    assert_eq!(stored("patients", 44, "clinic_note").await?, before);
    Ok(())
}

async fn an_outdated_model_does_not_spoil_the_row() -> laravel::Result<()> {
    create_tables().await?;
    let mut patient = create_patient().await?;

    // The row has moved, and the other model doesn't know.
    let mut outdated = patient.clone();
    update!(patient { clinic: "south" }).await?;
    update!(outdated {
        clinic_note: secret("new")
    })
    .await?;
    let current = Patient::find(42).await?.unwrap();
    assert_eq!(notes(&current)?[5].as_deref(), Some("new"));
    assert_eq!(current.clinic.as_deref(), Some("south"));
    assert_eq!(outdated.clinic.as_deref(), Some("south"));

    // The value has changed, and the other model doesn't know. It moves the row with the new value.
    let mut outdated = current.clone();
    let mut patient = current;
    update!(patient {
        clinic_note: secret("newer")
    })
    .await?;
    update!(outdated { clinic: "west" }).await?;
    let current = Patient::find(42).await?.unwrap();
    assert_eq!(notes(&current)?[5].as_deref(), Some("newer"));
    assert_eq!(notes(&outdated)?[5].as_deref(), Some("newer"));
    assert_eq!(Patient::clinic_index.get(Patient::query(), "newer").await?.len(), 1);

    // Two values are bound to the same column, and the other model knows neither the new column nor the new remark.
    let mut member = create!(Member {
        name: "Ann",
        clinic: "north",
        note: "a note",
        remark: secret("a remark")
    })
    .await?;
    let mut outdated = member.clone();
    update!(member {
        clinic: "south",
        remark: secret("a new remark")
    })
    .await?;
    update!(outdated { note: "a new note" }).await?;
    let member = Member::find(member.id).await?.unwrap();
    assert_eq!((member.clinic.as_str(), member.note.as_str()), ("south", "a new note"));
    assert_eq!(member.remark.as_ref().unwrap().open()?, "a new remark");

    // The new value doesn't need the old one, which can't be read any more.
    let mut member = member;
    db::table("members").update(values! { note: "nacl:damaged" }).await?;
    update!(member { note: "repaired" }).await?;
    assert_eq!(*Member::find(member.id).await?.unwrap().note, "repaired");

    // The row has moved, and now it gets a new key too.
    let mut patient = Patient::find(42).await?.unwrap();
    let mut outdated = patient.clone();
    update!(patient { clinic: "north" }).await?;
    update!(outdated {
        id: 43,
        clinic_note: secret("with a new key")
    })
    .await?;
    let current = Patient::find(43).await?.unwrap();
    assert_eq!(notes(&current)?[5].as_deref(), Some("with a new key"));

    // The row is gone.
    db::table("patients").delete().await?;
    update!(outdated { clinic: "east" }).await?;
    assert_eq!(Patient::query().count().await?, 0);
    Ok(())
}

/// An update only writes what it changes itself. The framework ignores a field that was assigned before.
async fn a_field_that_was_assigned_does_not_spoil_the_row() -> laravel::Result<()> {
    create_tables().await?;
    let create = async |id: i64, clinic: &str| {
        create!(Patient {
            id,
            name: "Rob",
            clinic,
            row_note: secret(format!("note {id}")),
            clinic_note: secret(format!("clinic note {id}")),
        })
        .await
    };
    let (one, two) = (create(1, "north").await?, create(2, "south").await?);
    let both = async || {
        let patients = Patient::query().order_by(Patient::id).get().await?;
        patients
            .iter()
            .map(|patient| {
                let row_note = patient.row_note.as_deref().unwrap().clone();
                Ok((row_note, patient.clinic_note.as_ref().unwrap().open()?))
            })
            .collect::<laravel::Result<Vec<_>>>()
    };
    let expected = both().await?;
    let before = stored("patients", 1, "clinic_note").await?;

    let mut patient = one.clone();
    patient.clinic = Some("south".to_owned());
    update!(patient { name: "Robert" }).await?;
    let mut patient = one.clone();
    patient.row_note = two.row_note.clone();
    patient.clinic_note = two.clinic_note.clone();
    update!(patient { name: "Bob" }).await?;
    // This changes the other row, and only its name.
    let mut patient = one.clone();
    patient.id = 2;
    update!(patient { name: "Ann" }).await?;
    assert_eq!(both().await?, expected);
    assert_eq!(stored("patients", 1, "clinic_note").await?, before);
    let names = Patient::query().order_by(Patient::id).pluck(Patient::name).await?;
    assert_eq!(names, ["Bob", "Ann"]);

    // The value goes to the row as it is in the database.
    let mut patient = one.clone();
    patient.clinic = Some("south".to_owned());
    update!(patient {
        clinic_note: secret("new")
    })
    .await?;
    let patient = Patient::find(1).await?.unwrap();
    assert_eq!(patient.clinic.as_deref(), Some("north"));
    assert_eq!(patient.clinic_note.unwrap().open()?, "new");
    // A value that no row had yet is always a change.
    let mut patient = one;
    patient.row_note = Some(Ciphered::new("by hand".to_owned())?);
    update!(patient { name: "Rob" }).await?;
    assert_eq!(both().await?[0].0, "by hand");
    Ok(())
}

async fn a_new_row_keeps_the_key_that_it_is_given() -> laravel::Result<()> {
    create_tables().await?;
    let id = laravel::str::ulid();
    for _ in 0..2 {
        let letter = Letter::first_or_create(Letter::id.eq(id), create!(Letter { text: "Dear Rob" })).await?;
        assert_eq!((letter.id, letter.text.as_str()), (id, "Dear Rob"));
    }
    assert_eq!(Letter::query().count().await?, 1);

    // Without the type of the column, the value can't be read before the row exists.
    let other = laravel::str::ulid();
    let error = Letter::first_or_create(col("id").eq(other), create!(Letter { text: "Dear Ann" }))
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("`Letter.text` is bound to `id`"), "{error}");
    assert!(error.contains("`Letter::id.eq(..)`"), "{error}");
    let member = create!(Member {
        name: "Ann",
        note: "a note"
    });
    let error = Member::first_or_create(col("clinic").eq("north"), member)
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("`Member::clinic.eq(..)`"), "{error}");
    assert_eq!((Letter::query().count().await?, Member::query().count().await?), (1, 0));
    Ok(())
}

async fn an_update_waits_for_another_one_of_the_same_row() -> laravel::Result<()> {
    // It has one writer at a time anyway.
    if db::default_connection()?.driver() == Driver::Sqlite {
        return Ok(());
    }
    create_tables().await?;
    let mut patient = create_patient().await?;
    let mut outdated = patient.clone();

    let first = db::transaction(async |_| {
        update!(patient { clinic: "south" }).await?;
        tokio::time::sleep(Duration::from_millis(500)).await;
        Ok(())
    });
    let second = async {
        tokio::time::sleep(Duration::from_millis(200)).await;
        db::transaction(async |_| {
            update!(outdated {
                clinic_note: secret("new")
            })
            .await
        })
        .await
    };
    let (first, second) = tokio::join!(first, second);
    first?;
    second?;

    let current = Patient::find(42).await?.unwrap();
    assert_eq!(notes(&current)?[5].as_deref(), Some("new"));
    assert_eq!(current.clinic.as_deref(), Some("south"));
    Ok(())
}

async fn a_replica_gets_values_of_its_own() -> laravel::Result<()> {
    create_tables().await?;
    let mut patient = create_patient().await?;

    let copy = create!(Patient {
        id: 43,
        ..patient.replicate()
    })
    .await?;
    assert_eq!(notes(&copy)?, usual_notes());
    assert_eq!(notes(&Patient::find(43).await?.unwrap())?, usual_notes());

    // A value of another row is as good as its plain value.
    update!(patient {
        row_note: copy.row_note.clone(),
        clinic_note: copy.clinic_note.clone()
    })
    .await?;
    assert_eq!(notes(&Patient::find(42).await?.unwrap())?, usual_notes());
    Ok(())
}

async fn an_equal_value_moves_to_the_current_key() -> laravel::Result<()> {
    create_tables().await?;
    let previous = KeyRing::new(Suite::new(Arc::new(Boring), RootKey::parse(support::PREVIOUS_KEY)?), []);
    let place = Place {
        table: "patients",
        column: "row_note",
    };
    let binding = Binding::Canonical {
        columns: &["id"],
        literals: &[],
        context: true,
    };
    let text = previous.seal(place, &binding.encode(place, &["42"])?, b"a note")?;
    let patient = values! { id: 42, clinic: "north", row_note: text };
    db::table("patients").insert(patient).await?;

    let mut patient = Patient::find(42).await?.unwrap();
    assert!(patient.row_note.as_ref().unwrap().uses_previous_key());
    update!(patient {
        row_note: secret("a note")
    })
    .await?;
    assert!(stored("patients", 42, "row_note").await?.starts_with("nacl:"));
    let patient = Patient::find(42).await?.unwrap();
    assert_eq!(patient.row_note.as_deref().unwrap(), "a note");
    assert!(!patient.row_note.as_ref().unwrap().uses_previous_key());
    Ok(())
}

async fn values_are_read_together_with_their_columns() -> laravel::Result<()> {
    #[derive(FromRow)]
    struct Listed {
        clinic_note: Sealed<String, PatientClinicNote>,
    }

    #[derive(FromRow)]
    struct Joined {
        patient_clinic_note: Sealed<String, PatientClinicNote>,
    }

    create_tables().await?;
    create_patient().await?;

    let listed: Vec<Listed> = db::table("patients")
        .select(["clinic", "clinic_note", "id"])
        .get()
        .await?;
    assert_eq!(listed[0].clinic_note.open()?, "a clinic_note");
    let error = db::table("patients")
        .select(["id", "clinic_note"])
        .get::<Listed>()
        .await
        .map(|rows| rows.len())
        .unwrap_err();
    assert!(
        format!("{error:?}").contains("select `clinic` in the same query"),
        "{error:?}"
    );

    // The `id` of the other table comes first.
    create!(Member {
        id: 7,
        name: "Ann",
        clinic: "east",
        note: "a note"
    })
    .await?;
    let joined: Vec<Joined> = db::table("members")
        .cross_join("patients")
        .select([
            "members.id".into(),
            "members.clinic".into(),
            col("patients.id").alias("patient_id"),
            col("patients.clinic").alias("patient_clinic"),
            col("patients.clinic_note").alias("patient_clinic_note"),
        ])
        .get()
        .await?;
    assert_eq!(joined[0].patient_clinic_note.open()?, "a clinic_note");
    Ok(())
}

async fn searches_and_indexes_work_as_usual() -> laravel::Result<()> {
    create_tables().await?;
    let mut patient = create_patient().await?;
    let found = async |note: &str| -> laravel::Result<usize> {
        let patients = Patient::clinic_index.get(Patient::query(), note).await?;
        Ok(patients.len())
    };
    assert_eq!(found("a clinic_note").await?, 1);
    assert_eq!(Patient::row_index.get(Patient::query(), "a row_note").await?.len(), 1);

    update!(patient { clinic: "south" }).await?;
    assert_eq!(found("a clinic_note").await?, 1);

    update!(patient { clinic: "north" }).quietly().await?;
    assert_eq!(found("a clinic_note").await?, 0);
    sync(&patient).await?;
    assert_eq!(found("a clinic_note").await?, 1);

    // The validation rules read what the value is bound to as well.
    let input = json!({ "note": "a clinic_note" });
    let input = input.as_object().unwrap();
    let exists = Rules::new().field("note", [Rule::custom(EncryptedExists::new(Patient::clinic_index))]);
    let unique = Rules::new().field("note", [Rule::custom(EncryptedUnique::new(Patient::clinic_index))]);
    assert!(exists.validate(input).await.is_ok());
    assert!(matches!(unique.validate(input).await, Err(ValidationError::Invalid(_))));

    // Somebody has moved the row without this package, so the value can't be read. The other rows can.
    create!(Patient {
        id: 43,
        name: "Ann",
        clinic: "north",
        clinic_note: secret("a clinic_note")
    })
    .await?;
    for clinic in [Some("south"), None] {
        db::table("patients")
            .filter(col("id").eq(42))
            .update(values! { clinic: clinic })
            .await?;
        assert_eq!(found("a clinic_note").await?, 1, "{clinic:?}");
    }
    db::table("patients").filter(col("id").eq(43)).delete().await?;
    assert!(matches!(exists.validate(input).await, Err(ValidationError::Invalid(_))));
    assert!(matches!(unique.validate(input).await, Err(ValidationError::Failed(_))));
    Ok(())
}

async fn columns_of_each_type_are_written_as_in_php() -> laravel::Result<()> {
    create_tables().await?;
    let token: Uuid = "0191f0c5-0b0b-7000-8000-000000000001".parse()?;
    let day: Date = "1980-05-01".parse()?;
    let visit = create!(Visit {
        day,
        kind: Kind::CheckUp,
        is_first: true,
        token,
        note: "a note"
    })
    .await?;
    assert_eq!(*Visit::find(visit.id).await?.unwrap().note, "a note");

    let place = Place {
        table: "visits",
        column: "note",
    };
    let binding = Binding::Canonical {
        columns: &["day", "is_first", "kind", "token"],
        literals: &[],
        context: false,
    };
    let aad = binding.encode(
        place,
        &["1980-05-01", "1", "check_up", "0191f0c5-0b0b-7000-8000-000000000001"],
    )?;
    let text = stored("visits", visit.id, "note").await?;
    assert_eq!(key_ring()?.open(place, &aad, &text)?.bytes.as_slice(), b"a note");

    Visit::insert([row!(Visit {
        day,
        kind: Kind::CheckUp,
        is_first: false,
        token,
        note: secret("another").for_row((day, Kind::CheckUp, false, token)),
    })])
    .await?;
    let visit = Visit::query().filter(Visit::is_first.eq(false)).first().await?.unwrap();
    assert_eq!(*visit.note, "another");
    Ok(())
}

async fn forgotten_helpers_are_reported() -> laravel::Result<()> {
    create_tables().await?;
    let error = create!(Member {
        name: "careless",
        clinic: "north",
        note: "a note"
    })
    .await
    .unwrap_err();
    assert!(
        format!("{error:?}").contains("has to call `before_create`"),
        "{error:?}"
    );
    assert_eq!(Member::query().count().await?, 0);

    let mut member = create!(Member {
        name: "careful",
        clinic: "north",
        note: "a note"
    })
    .await?;
    update!(member {
        clinic: "south",
        note: "another"
    })
    .await?;
    update!(member { clinic: "west" }).await?;
    assert_eq!(*Member::find(member.id).await?.unwrap().note, "another");

    update!(member { name: "careless" }).await?;
    let error = update!(member { note: "a third" }).await.unwrap_err();
    assert!(
        format!("{error:?}").contains("has to call `before_create`"),
        "{error:?}"
    );
    let mut member = Member::find(member.id).await?.unwrap();
    let error = db::transaction(async |_| update!(member { clinic: "east" }).await)
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("`before_update(self, changes).await`"),
        "{error}"
    );
    assert_eq!(*Member::find(member.id).await?.unwrap().note, "another");
    Ok(())
}

/// The database can refuse to take a new row back.
#[tokio::test]
async fn a_new_row_that_stays_is_reported() -> laravel::Result<()> {
    let app = app_without_the_rule(support::sqlite());

    app.scope(async || {
        create_tables().await?;
        let create = async || {
            create!(Member {
                name: "careless",
                clinic: "south",
                note: secret("a note").for_row("south"),
                remark: secret("a remark").for_row("north")
            })
            .await
        };
        let message = format!("{:#}", create().await.unwrap_err());
        assert!(message.starts_with("`Member.remark` is bound"), "{message}");
        assert_eq!(Member::query().count().await?, 0);

        db::default_connection()?
            .query("CREATE TRIGGER keep BEFORE DELETE ON members BEGIN SELECT RAISE(ABORT, 'no deletes'); END")
            .statement()
            .await?;
        let message = format!("{:#}", create().await.unwrap_err());
        assert!(
            message.starts_with("the new row was saved, and it couldn't be deleted again: `Member.remark` is bound"),
            "{message}"
        );
        assert_eq!(Member::query().count().await?, 1);
        Ok(())
    })
    .await
}

/// The value of another row, too.
async fn a_column_that_changes_after_the_helper_is_reported() -> laravel::Result<()> {
    create_tables().await?;
    let create = async |name: &str, clinic: &str, remark: &'static str| {
        let remark = secret(remark).for_row("north");
        db::transaction(async |_| {
            create!(Member {
                name,
                clinic,
                note: secret("a note").for_row(clinic),
                remark
            })
            .await
        })
        .await
    };

    // It's sealed for the north, and the row is in the south.
    for (name, clinic) in [("late", "north"), ("careless", "south")] {
        let error = create(name, clinic, "a remark").await.unwrap_err();
        assert!(is_unreadable(&error), "{error:?}");
        assert_eq!(Member::query().count().await?, 0, "{name}");
    }
    // The note can be read in the row of the careless one, so the message is about the remark.
    let error = create("careless", "south", "a remark").await.unwrap_err();
    let message = format!("{error:#}");
    assert!(message.contains("`Member.remark` is bound"), "{message}");
    assert!(
        message.contains("`before_create(draft)` has to be its last step"),
        "{message}"
    );
    create("careful", "north", "a remark").await?;

    // The hook of an update that gets a copy.
    let mut careless = create("careless", "north", "a remark").await?;
    let other = create!(Member {
        name: "Ann",
        clinic: "south",
        note: "another",
        remark: secret("other")
    })
    .await?;
    let error = db::transaction(async |_| {
        update!(careless {
            note: other.note.clone()
        })
        .await
    })
    .await
    .unwrap_err()
    .to_string();
    assert!(error.contains("`before_update(self, changes).await`"), "{error}");
    let member = Member::find(careless.id).await?.unwrap();
    assert_eq!(*member.note, "a note");
    Ok(())
}

async fn the_error_for_another_row_says_where_to_look() -> laravel::Result<()> {
    #[derive(Debug, FromRow)]
    struct Noted {
        note: Ciphered<String, MemberNote>,
    }

    create_tables().await?;
    create!(Member {
        name: "Ann",
        clinic: "south",
        note: "a note"
    })
    .await?;
    create_patient().await?;
    // The clinic of the other table comes first.
    let error = db::table("patients")
        .cross_join("members")
        .select(["patients.clinic", "members.clinic", "members.note"])
        .get::<Noted>()
        .await
        .map(|rows| rows.len())
        .unwrap_err();
    let message = format!("{error:?}");
    assert!(
        message.contains("can't read `Member.note`. It opens only with the `clinic`"),
        "{message}"
    );
    assert!(message.contains("another column of the same name"), "{message}");
    let noted: Vec<Noted> = db::table("patients")
        .cross_join("members")
        .select(["members.clinic", "patients.clinic", "members.note"])
        .get()
        .await?;
    assert_eq!(*noted[0].note, "a note");

    update!(Patient::query() { clinic: "south" }).await?;
    let patient = Patient::find(42).await?.unwrap();
    let error = patient.clinic_note.unwrap().open().unwrap_err();
    assert!(
        error
            .to_string()
            .contains("the `clinic` and `id` that it was saved with"),
        "{error}"
    );
    Ok(())
}

async fn plaintext_can_be_read_without_the_column_that_it_is_bound_to() -> laravel::Result<()> {
    #[derive(FromRow)]
    #[expect(dead_code, reason = "the query fails")]
    struct Noted {
        clinic_note: Sealed<String, PatientClinicNote>,
    }

    create_tables().await?;
    for (id, clinic) in [(1, Some("north")), (2, None), (3, Some(""))] {
        let row = values! { id: id, clinic: clinic, clinic_note: "a note", raw_note: "raw" };
        db::table("patients").insert(row).await?;
    }

    for mut patient in Patient::query().order_by(Patient::id).get().await? {
        assert_eq!(patient.clinic_note.as_ref().unwrap().open()?, "a note");
        // An update of something else leaves it alone.
        update!(patient { name: "Ann" }).await?;
        assert_eq!(stored("patients", patient.id, "clinic_note").await?, "a note");
        // It can't be encrypted for no clinic, and it can't get into another row.
        if patient.id > 1 {
            let error = update!(patient {
                clinic_note: secret("new")
            })
            .await
            .unwrap_err()
            .to_string();
            assert!(error.contains("which is empty"), "{error}");
            let copy = patient.clinic_note.clone();
            let error = update!(Patient::query() { clinic_note: copy }).await.unwrap_err();
            assert!(format!("{error:?}").contains("can't be copied to another"), "{error:?}");
        }
        let mut patient = Patient::find(patient.id).await?.unwrap();
        update!(patient { clinic: "south" }).await?;
        assert!(
            stored("patients", patient.id, "clinic_note")
                .await?
                .starts_with("nacl:")
        );
        let patient = Patient::find(patient.id).await?.unwrap();
        assert_eq!(patient.clinic_note.unwrap().open()?, "a note");
    }

    // A query that leaves the column out would fail later on, when the value is encrypted.
    let row = values! { id: 4, clinic: "north", clinic_note: "a note" };
    db::table("patients").insert(row).await?;
    let error = db::table("patients")
        .filter(col("id").eq(4))
        .select(["id", "clinic_note"])
        .get::<Noted>()
        .await
        .map(|rows| rows.len())
        .unwrap_err();
    assert!(
        format!("{error:?}").contains("select `clinic` in the same query"),
        "{error:?}"
    );
    Ok(())
}

async fn plaintext_is_bound_when_it_is_encrypted() -> laravel::Result<()> {
    create_tables().await?;
    let member = |id: i64| values! { id: id, name: "Ann", clinic: "north", note: "a note", remark: "a remark" };
    db::table("members").insert([member(1), member(2), member(3)]).await?;

    let mut member = Member::find(1).await?.unwrap();
    assert_eq!(*member.note, "a note");
    update!(member { note: "a note" }).await?;
    assert!(stored("members", 1, "note").await?.starts_with("nacl:"));

    let mut member = Member::find(2).await?.unwrap();
    update!(member { clinic: "south" }).await?;
    for column in ["note", "remark"] {
        assert!(stored("members", 2, column).await?.starts_with("nacl:"), "{column}");
    }

    let copy = create!(Member {
        id: 4,
        ..Member::find(3).await?.unwrap().replicate()
    })
    .await?;
    for member in [member, copy] {
        let member = Member::find(member.id).await?.unwrap();
        assert_eq!(*member.note, "a note");
        assert_eq!(member.remark.unwrap().open()?, "a remark");
    }
    Ok(())
}

async fn an_update_that_reads_the_row_needs_a_transaction() -> laravel::Result<()> {
    create_tables().await?;
    let mut member = create!(Member {
        name: "careful",
        clinic: "north",
        note: "a note",
        remark: secret("a remark")
    })
    .await?;

    let error = update!(member { note: "another" }).await.unwrap_err().to_string();
    assert!(
        error.starts_with("`Member.note` is bound to other columns") && error.contains("update!(member { .. })"),
        "{error}"
    );
    assert_eq!(*Member::find(member.id).await?.unwrap().note, "a note");
    db::transaction(async |_| update!(member { note: "another" }).await).await?;
    update!(member { name: "Rob" }).await?;
    update!(member { remark: None }).await?;
    assert_eq!(*Member::find(member.id).await?.unwrap().note, "another");

    // Nobody else can change the key of a new value.
    let mut letter = create!(Letter { text: "Dear Rob" }).await?;
    update!(letter { text: "Dear Ann" }).await?;
    assert_eq!(*Letter::find(letter.id).await?.unwrap().text, "Dear Ann");
    Ok(())
}
