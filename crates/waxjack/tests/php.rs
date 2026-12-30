//! A PHP application with Spatie's package and a Rust application write to the same tables.
//!
//! PHP is `interop/php/laravel.php`, a Laravel application of its own. The tests need PHP 8.3 and `composer install` in
//! that directory:
//!
//! ```sh
//! cargo test --package laravel-waxjack --features database-sqlite --test php -- --ignored sqlite
//! ```
#![allow(clippy::unwrap_used, reason = "a failed unwrap fails the test")]
#![allow(missing_docs, reason = "the models are examples")]

mod support;

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::{env, fs, thread};

use laravel::Application;
use laravel::config::database::{ConnectionConfig, Source};
use laravel::db::{self, Json, col, values};
use laravel::model::{create, model, update};
use laravel::str::Ulid;
use laravel::validation::{Rule, Rules, ValidationError};
use laravel_waxjack::{Ciphered, EncryptedExists, EncryptedUnique, Waxjack, add_source, secret};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::support::KEY;
use crate::support::commands::{run, set_app};

support::on_each_database! {
    with crate::app;
    #[ignore = "requires PHP"]
    rust_reads_and_finds_what_php_has_written
    php_reads_and_finds_what_rust_has_written
    equal_rows_have_equal_blind_indexes
    each_finds_what_the_other_has_changed
    each_can_encrypt_a_table_for_the_other
    each_can_read_what_the_other_has_encrypted_with_a_new_key
    each_opens_what_the_other_has_bound_to_a_row
    each_validates_against_the_rows_of_the_other
    an_application_can_move_from_php
}

/// The key that takes the place of the first one.
const NEW_KEY: &str = "46414b452d4e45572d4b45592d4e4f542d464f522d50524f44554354494f4e21";

/// The models over `patients`. Only their options differ.
macro_rules! patient {
    ($module:ident $($option:ident)?) => {
        pub mod $module {
            use super::*;

            #[model(hooks, table = "patients", morph = "App\\Models\\Patient")]
            #[derive(Waxjack)]
            $(#[waxjack($option)])?
            #[blind_index(name_and_clinic(columns(name(lowercase), clinic), bits = 64, fast))]
            #[blind_index(nickname_and_ssn(columns(nickname, ssn)))]
            #[blind_index(name_smoker_and_age(columns(name, is_smoker, age), fast))]
            pub struct Patient {
                pub id: i64,
                pub clinic: Option<String>,
                #[serde(skip)]
                #[blind_index(name_index(lowercase))]
                #[blind_index(name_short(bits = 12, fast))]
                pub name: Ciphered<String, PatientName>,
                #[serde(skip)]
                #[blind_index(ssn_index(digits_only, bits = 128, fast))]
                #[blind_index(ssn_last_four(last_four_digits, bits = 32))]
                pub ssn: Ciphered<String, PatientSsn>,
                #[serde(skip)]
                #[blind_index(nickname_index(bits = 512, fast))]
                pub nickname: Option<Ciphered<String, PatientNickname>>,
                #[serde(skip)]
                #[blind_index(age_index(bits = 64, fast))]
                pub age: Ciphered<i64, PatientAge>,
                #[serde(skip)]
                pub visits: Option<Ciphered<i64, PatientVisits>>,
                #[serde(skip)]
                pub weight: Ciphered<f64, PatientWeight>,
                #[serde(skip)]
                pub height: Option<Ciphered<f64, PatientHeight>>,
                #[serde(skip)]
                #[blind_index(is_smoker_index(fast))]
                pub is_smoker: Ciphered<bool, PatientIsSmoker>,
                #[serde(skip)]
                pub is_insured: Option<Ciphered<bool, PatientIsInsured>>,
                #[serde(skip)]
                #[encrypted(
                    leaves(
                        ssn, contact.phone, ["home.phone"], age = int, weight = float, smoker = bool,
                        visits[0].note, visits[1].note,
                    ),
                    clear(contact.city, visits[0].day, visits[1].day, theme),
                )]
                pub profile: Ciphered<Json<Profile>, PatientProfile>,
                #[serde(skip)]
                #[encrypted(leaves(allergy), clear(since))]
                pub history: Option<Ciphered<Json<History>, PatientHistory>>,
            }

            pub async fn add(data: &Data) -> laravel::Result<i64> {
                let data = data.clone();
                let patient = db::transaction(async |_| {
                    create!(Patient {
                        clinic: data.clinic,
                        name: data.name,
                        ssn: data.ssn,
                        nickname: secret(data.nickname),
                        age: data.age,
                        visits: secret(data.visits),
                        weight: data.weight,
                        height: secret(data.height),
                        is_smoker: data.is_smoker,
                        is_insured: secret(data.is_insured),
                        profile: Json(data.profile),
                        history: secret(data.history.map(Json)),
                    })
                    .await
                })
                .await?;

                Ok(patient.id)
            }

            pub async fn all() -> laravel::Result<Vec<Data>> {
                let patients = Patient::query().order_by(Patient::id).get().await?;

                Ok(patients
                    .into_iter()
                    .map(|patient| Data {
                        clinic: patient.clinic,
                        name: (*patient.name).clone(),
                        ssn: (*patient.ssn).clone(),
                        nickname: patient.nickname.as_deref().cloned(),
                        age: *patient.age,
                        visits: patient.visits.as_deref().copied(),
                        weight: *patient.weight,
                        height: patient.height.as_deref().copied(),
                        is_smoker: *patient.is_smoker,
                        is_insured: patient.is_insured.as_deref().copied(),
                        profile: patient.profile.0.clone(),
                        history: patient.history.as_ref().map(|history| history.0.clone()),
                    })
                    .collect())
            }

            /// The keys of the rows that each index finds for the values of a row, in another spelling where its steps
            /// allow it.
            pub async fn find(data: &Data) -> laravel::Result<Vec<(&'static str, Vec<i64>)>> {
                let name = data.name.to_ascii_uppercase();
                let ssn = data.ssn.replace('-', " ");
                let last_four = &data.ssn[data.ssn.len() - 4..];
                let query = Patient::query;
                let nickname = data.nickname.as_deref();
                let mut found = vec![
                    ("name_index", Patient::name_index.get(query(), &*name).await?),
                    ("name_short", Patient::name_short.get(query(), &*data.name).await?),
                    ("ssn_index", Patient::ssn_index.get(query(), &*ssn).await?),
                    ("ssn_last_four", Patient::ssn_last_four.get(query(), last_four).await?),
                    ("age_index", Patient::age_index.get(query(), data.age).await?),
                    ("is_smoker_index", Patient::is_smoker_index.get(query(), data.is_smoker).await?),
                    (
                        "name_and_clinic",
                        Patient::name_and_clinic.get(query(), (&*name, data.clinic.as_deref())).await?,
                    ),
                    (
                        "nickname_and_ssn",
                        Patient::nickname_and_ssn.get(query(), (nickname, &*data.ssn)).await?,
                    ),
                    (
                        "name_smoker_and_age",
                        Patient::name_smoker_and_age
                            .get(query(), (&*data.name, data.is_smoker, data.age))
                            .await?,
                    ),
                ];
                if let Some(nickname) = nickname {
                    found.push(("nickname_index", Patient::nickname_index.get(query(), nickname).await?));
                }

                Ok(found
                    .into_iter()
                    .map(|(index, patients)| (index, patients.into_iter().map(|patient| patient.id).collect()))
                    .collect())
            }
        }
    };
}

patient!(shared shared_with_php);
patient!(moved);

/// A row of `patients` as both sides give it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Data {
    clinic: Option<String>,
    name: String,
    ssn: String,
    nickname: Option<String>,
    age: i64,
    visits: Option<i64>,
    weight: f64,
    height: Option<f64>,
    is_smoker: bool,
    is_insured: Option<bool>,
    profile: Profile,
    history: Option<History>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Profile {
    ssn: String,
    contact: Contact,
    #[serde(rename = "home.phone")]
    home_phone: String,
    age: i64,
    weight: f64,
    smoker: bool,
    visits: Vec<ProfileVisit>,
    theme: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Contact {
    phone: String,
    city: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProfileVisit {
    note: String,
    day: String,
}

/// PHP stores `[]` for a document that is NULL, which has none of the keys.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct History {
    allergy: Option<String>,
    since: Option<i64>,
}

/// Every way to bind one column to its row.
#[model(hooks, morph = "App\\Models\\Record")]
#[derive(Waxjack)]
pub struct Record {
    pub id: Ulid,
    pub clinic: String,
    pub ward: i64,
    #[serde(skip)]
    #[encrypted(bind = "ward")]
    pub beds: Option<Ciphered<i64, RecordBeds>>,
    #[serde(skip)]
    #[encrypted(bind = "ward", leaves(doctor), clear(day))]
    pub round: Ciphered<Json<Round>, RecordRound>,
    #[serde(skip)]
    pub free: Ciphered<String, RecordFree>,
    #[serde(skip)]
    #[encrypted(bind = "id")]
    pub by_key: Ciphered<String, RecordByKey>,
    #[serde(skip)]
    #[encrypted(bind(id, clinic))]
    pub by_two: Ciphered<String, RecordByTwo>,
    #[serde(skip)]
    #[encrypted(aad = "context")]
    pub by_place: Ciphered<String, RecordByPlace>,
    #[serde(skip)]
    #[encrypted(bind = "id", aad = "fields")]
    pub by_fields: Ciphered<String, RecordByFields>,
    #[serde(skip)]
    #[encrypted(bind = "id", aad = "raw")]
    pub by_raw_key: Ciphered<String, RecordByRawKey>,
    #[serde(skip)]
    #[encrypted(literal = "v2", aad = "raw")]
    pub by_literal: Ciphered<String, RecordByLiteral>,
    #[serde(skip)]
    #[encrypted(bind = "id", literal = "v2")]
    pub by_key_and_literal: Ciphered<String, RecordByKeyAndLiteral>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Round {
    doctor: String,
    day: String,
}

/// PHP binds this whole row with its key and the names of the columns.
#[model(hooks, morph = "App\\Models\\Visit")]
#[derive(Waxjack)]
#[waxjack(shared_with_php)]
pub struct Visit {
    pub id: Ulid,
    #[serde(skip)]
    #[encrypted(bind = "id")]
    #[blind_index(doctor_index(bits = 128, fast))]
    pub doctor: Ciphered<String, VisitDoctor>,
    #[serde(skip)]
    #[encrypted(bind = "id")]
    pub note: Option<Ciphered<String, VisitNote>>,
}

/// The PHP application, with the database and the key of the Rust one.
struct Php {
    url: String,
    backend: &'static str,
    key: &'static str,
    storage: PathBuf,
}

impl Php {
    fn run<T: DeserializeOwned>(&self, action: &str, model: &str, input: impl Serialize) -> T {
        let program = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../interop/php/laravel.php");
        assert!(
            program.with_file_name("vendor/autoload.php").exists(),
            "run `composer install` in interop/php first"
        );
        let mut process = Command::new("php")
            .arg(program)
            .args([action, model])
            .env("APP_STORAGE", &self.storage)
            .env("DB_URL", &self.url)
            .env("CIPHERSWEET_BACKEND", self.backend)
            .env("CIPHERSWEET_KEY", self.key)
            .env("CIPHERSWEET_PROVIDER", "string")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("PHP is installed");
        let input = serde_json::to_vec(&input).unwrap();
        process.stdin.take().unwrap().write_all(&input).unwrap();
        let output = process.wait_with_output().unwrap();
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success(),
            "`{action} {model}` failed: {text}{}",
            String::from_utf8_lossy(&output.stderr)
        );

        serde_json::from_str(&text).unwrap_or_else(|error| panic!("`{action} {model}` said {text}: {error}"))
    }

    /// The rows with their keys.
    fn patients(&self) -> Vec<(i64, Data)> {
        #[derive(Deserialize)]
        struct Row {
            id: i64,
            #[serde(flatten)]
            data: Data,
        }

        let rows: Vec<Row> = self.run("read", "Patient", ());
        rows.into_iter().map(|row| (row.id, row.data)).collect()
    }

    /// What `whereBlind` finds for the values of a row. It only takes text, and it doesn't look at the values of the rows
    /// that it finds, so `name_short` may find others too.
    fn find(&self, data: &Data) -> Vec<(&'static str, Vec<i64>)> {
        let last_four = &data.ssn[data.ssn.len() - 4..];
        let mut searches = vec![
            ("name", "name_index", data.name.to_ascii_uppercase()),
            ("name", "name_short", data.name.clone()),
            ("ssn", "ssn_index", data.ssn.replace('-', " ")),
            ("ssn", "ssn_last_four", last_four.to_owned()),
        ];
        if let Some(nickname) = &data.nickname {
            searches.push(("nickname", "nickname_index", nickname.clone()));
        }
        let input: Vec<_> = searches
            .iter()
            .map(|(column, index, value)| json!({ "column": column, "index": index, "value": value }))
            .collect();
        let found: Vec<Vec<i64>> = self.run("find", "Patient", input);

        searches.into_iter().map(|(_, index, _)| index).zip(found).collect()
    }
}

/// Makes an application whose database another process can open too.
fn app(mut connection: ConnectionConfig) -> Application {
    let storage = storage();
    if let Source::Url(url) = &connection.source
        && url.contains(":memory:")
    {
        let path = storage.join("database.sqlite");
        connection.source = Source::Url(format!("sqlite://{}?mode=rwc", path.display()));
    }

    support::app(connection)
}

/// An empty directory for the test that runs on this thread.
fn storage() -> PathBuf {
    let path = storage_path();
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).unwrap();

    path
}

fn storage_path() -> PathBuf {
    let name = thread::current().name().unwrap_or("main").replace("::", "-");

    Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("php-{name}"))
}

/// Runs a test with each backend, and with empty tables each time.
async fn with_each_backend(test: impl AsyncFn(Php) -> laravel::Result<()>) -> laravel::Result<()> {
    let connection = laravel::config().database.connections["app"].clone();
    let Source::Url(url) = &connection.source else {
        unreachable!("the tests use URLs");
    };
    // PHP takes the path of a SQLite database as it is.
    let php_url = url.replace("sqlite://", "sqlite:///").replace("?mode=rwc", "");
    for backend in ["nacl", "boring", "fips"] {
        println!("with {backend}");
        create_tables().await?;
        let php = Php {
            url: php_url.clone(),
            backend,
            key: KEY,
            storage: storage_path(),
        };
        let app = support::configure(connection.clone())
            .with_env("WAXJACK_BACKEND", backend)
            .create();
        set_app(&app);
        app.scope(async || test(php).await).await?;
    }
    Ok(())
}

async fn create_tables() -> laravel::Result<()> {
    let connection = db::default_connection()?;
    for table in ["patients", "records", "visits", "blind_indexes"] {
        connection.schema().drop_if_exists(table).await?;
    }
    connection
        .schema()
        .create("patients", |table| {
            table.id();
            table.string("clinic").nullable();
            for name in ["name", "ssn", "age", "weight", "is_smoker"] {
                table.text(name);
            }
            for name in ["nickname", "visits", "height", "is_insured", "history"] {
                table.text(name).nullable();
            }
            table.json("profile");
        })
        .await?;
    connection
        .schema()
        .create("records", |table| {
            table.ulid("id").primary();
            table.string("clinic");
            table.big_integer("ward");
            table.text("beds").nullable();
            table.json("round");
            for name in RECORD_COLUMNS {
                table.text(name);
            }
        })
        .await?;
    connection
        .schema()
        .create("visits", |table| {
            table.ulid("id").primary();
            table.text("doctor");
            table.text("note").nullable();
        })
        .await
}

const RECORD_COLUMNS: [&str; 8] = [
    "free",
    "by_key",
    "by_two",
    "by_place",
    "by_fields",
    "by_raw_key",
    "by_literal",
    "by_key_and_literal",
];

fn rows() -> Vec<Data> {
    let profile = Profile {
        ssn: "AB 12 34 56 C".into(),
        contact: Contact {
            phone: "01632 960001".into(),
            city: "York".into(),
        },
        home_phone: "Zo\u{eb} \u{1f600} \"/\\".into(),
        age: -42,
        weight: 71.3,
        smoker: false,
        visits: ["2026-01-02", "2026-01-03"]
            .map(|day| ProfileVisit {
                note: format!("seen on {day}"),
                day: day.into(),
            })
            .into(),
        theme: Some("dark".into()),
    };
    let ann = Data {
        clinic: Some("north".into()),
        name: "Ann Lee".into(),
        ssn: "123-45-6789".into(),
        nickname: Some("annie".into()),
        age: 42,
        visits: Some(-3),
        weight: 71.3,
        height: Some(1.0),
        is_smoker: false,
        is_insured: Some(true),
        profile: profile.clone(),
        history: Some(History {
            allergy: Some("nuts".into()),
            since: Some(1999),
        }),
    };

    vec![
        ann.clone(),
        // Another row with the same values in some of the indexes.
        Data {
            name: "ANN LEE".into(),
            clinic: None,
            nickname: None,
            visits: None,
            height: None,
            is_insured: None,
            history: Some(History::default()),
            ..ann.clone()
        },
        Data {
            clinic: Some(String::new()),
            name: String::new(),
            ssn: "00-6789".into(),
            nickname: Some("Zo\u{eb} \u{1f512}\n".into()),
            age: i64::MIN,
            visits: Some(i64::MAX),
            weight: -1.5e300,
            height: Some(0.1 + 0.2),
            is_smoker: true,
            is_insured: Some(false),
            profile: Profile {
                visits: vec![],
                theme: None,
                ..profile
            },
            history: Some(History {
                allergy: None,
                since: Some(0),
            }),
        },
        Data {
            name: "a".repeat(300),
            age: 0,
            weight: 0.0,
            ..ann
        },
    ]
}

/// Checks a search against the rows that are known to have the values.
fn assert_found(found: Vec<(&'static str, Vec<i64>)>, is_php: bool, rows: &[(i64, Data)], data: &Data) {
    let digits = |ssn: &str| ssn.replace('-', "");
    for (index, ids) in found {
        let expected: Vec<i64> = rows
            .iter()
            .filter(|(_, row)| match index {
                "name_index" => row.name.eq_ignore_ascii_case(&data.name),
                "name_short" => row.name == data.name,
                "ssn_index" => digits(&row.ssn) == digits(&data.ssn),
                "ssn_last_four" => row.ssn[row.ssn.len() - 4..] == data.ssn[data.ssn.len() - 4..],
                "nickname_index" => row.nickname == data.nickname,
                "age_index" => row.age == data.age,
                "is_smoker_index" => row.is_smoker == data.is_smoker,
                "name_and_clinic" => row.name.eq_ignore_ascii_case(&data.name) && row.clinic == data.clinic,
                "nickname_and_ssn" => row.nickname == data.nickname && row.ssn == data.ssn,
                "name_smoker_and_age" => (&row.name, row.is_smoker, row.age) == (&data.name, data.is_smoker, data.age),
                _ => unreachable!("{index}"),
            })
            .map(|(id, _)| *id)
            .collect();
        assert!(!expected.is_empty(), "{index}");
        let mut ids = ids;
        ids.sort_unstable();
        if index == "name_short" && is_php {
            ids.retain(|id| expected.contains(id));
        }
        assert_eq!(ids, expected, "{index} for {data:?}");
    }
}

async fn rust_reads_and_finds_what_php_has_written() -> laravel::Result<()> {
    with_each_backend(async |php| {
        php.run::<()>("migrate", "", "bigint");
        let rows = rows();
        let ids: Vec<i64> = php.run("create", "Patient", &rows);

        assert_eq!(shared::all().await?, rows);
        let rows: Vec<_> = ids.into_iter().zip(rows).collect();
        for (_, data) in &rows {
            assert_found(shared::find(data).await?, false, &rows, data);
        }
        run("check shared::Patient", 0).await;
        Ok(())
    })
    .await
}

async fn php_reads_and_finds_what_rust_has_written() -> laravel::Result<()> {
    with_each_backend(async |php| {
        php.run::<()>("migrate", "", "bigint");
        let mut rows = vec![];
        for data in rows_with_nothing() {
            rows.push((shared::add(&data).await?, data));
        }

        assert_eq!(php.patients(), rows);
        for (_, data) in &rows {
            assert_found(php.find(data), true, &rows, data);
        }
        Ok(())
    })
    .await
}

/// PHP makes this of a document that is NULL when it saves the row.
fn nothing() -> Option<History> {
    Some(History::default())
}

/// The same rows with a document that is NULL. PHP can read that, but it can't write it.
fn rows_with_nothing() -> Vec<Data> {
    let mut rows = rows();
    rows[1].history = None;

    rows
}

/// A search with an index that `whereBlind` doesn't take is right too, if the hashes are.
async fn equal_rows_have_equal_blind_indexes() -> laravel::Result<()> {
    with_each_backend(async |php| {
        php.run::<()>("migrate", "", "bigint");
        for data in rows() {
            let [of_php]: [i64; 1] = php.run("create", "Patient", [&data]);
            let of_rust = shared::add(&data).await?;
            let indexes = async |id: i64| {
                db::table("blind_indexes")
                    .filter(col("indexable_id").eq(id))
                    .filter(col("indexable_type").eq("App\\Models\\Patient"))
                    .order_by(col("name"))
                    .select(["name", "value"])
                    .get::<(String, String)>()
                    .await
            };

            let mut expected = indexes(of_php).await?;
            // PHP makes one for a NULL as well.
            expected.retain(|(name, _)| data.nickname.is_some() || name != "nickname_index");
            assert_eq!(indexes(of_rust).await?, expected);
            assert_eq!(expected.len(), if data.nickname.is_some() { 10 } else { 9 });
        }
        Ok(())
    })
    .await
}

/// Reads all rows with both applications, and searches for each of them.
async fn assert_both_find(php: &Php, rows: &[(i64, Data)]) -> laravel::Result<()> {
    let expected: Vec<_> = rows.iter().map(|(_, data)| data.clone()).collect();
    assert_eq!(shared::all().await?, expected);
    assert_eq!(php.patients(), rows);
    for (_, data) in rows {
        assert_found(shared::find(data).await?, false, rows, data);
        assert_found(php.find(data), true, rows, data);
    }
    Ok(())
}

async fn each_finds_what_the_other_has_changed() -> laravel::Result<()> {
    with_each_backend(async |php| {
        php.run::<()>("migrate", "", "bigint");
        let [data, other, ..] = &rows()[..] else { unreachable!() };
        let other = Data {
            history: None,
            ..other.clone()
        };
        let [of_php]: [i64; 1] = php.run("create", "Patient", [data]);
        let mut rows = vec![(of_php, data.clone()), (shared::add(&other).await?, other)];

        // Rust changes the row that PHP has written.
        let mut patient = shared::Patient::find_or_fail(rows[0].0).await?;
        let data = &mut rows[0].1;
        data.name = "Ben Lee".into();
        data.nickname = None;
        data.age = 43;
        data.is_smoker = true;
        data.profile.contact.phone = "01632 960002".into();
        db::transaction(async |_| {
            update!(patient {
                name: data.name.clone(),
                nickname: None,
                age: data.age,
                is_smoker: data.is_smoker,
                profile: Json(data.profile.clone()),
            })
            .await
        })
        .await?;
        assert_both_find(&php, &rows).await?;

        // PHP changes the row that Rust has written.
        let (id, data) = &mut rows[1];
        data.name = "Cat Lee".into();
        data.nickname = Some("cat".into());
        data.ssn = "987-65-4321".into();
        data.clinic = Some("south".into());
        data.profile.theme = None;
        data.history = data.history.take().or_else(nothing);
        let changes = json!({
            "name": data.name,
            "nickname": data.nickname,
            "ssn": data.ssn,
            "clinic": data.clinic,
            "profile": data.profile,
        });
        assert!(php.run::<bool>("update", "Patient", json!({ "id": id, "changes": changes })));
        assert_both_find(&php, &rows).await?;
        run("check shared::Patient", 0).await;

        // Each deletes the row of the other, and its blind indexes.
        assert!(php.run::<bool>("delete", "Patient", rows[0].0));
        assert_both_find(&php, &rows[1..]).await?;
        let patient = shared::Patient::find_or_fail(rows[1].0).await?;
        db::transaction(async |_| patient.delete().await).await?;
        assert_both_find(&php, &[]).await?;
        assert_eq!(db::table("blind_indexes").count().await?, 0);
        Ok(())
    })
    .await
}

async fn each_can_encrypt_a_table_for_the_other() -> laravel::Result<()> {
    with_each_backend(async |php| {
        php.run::<()>("migrate", "", "bigint");
        let mut rows = vec![];
        for (id, data) in (1..).zip(rows_with_nothing()) {
            db::table("patients")
                .insert(values! {
                    id: id,
                    clinic: &data.clinic,
                    name: &data.name,
                    ssn: &data.ssn,
                    nickname: &data.nickname,
                    age: data.age.to_string(),
                    visits: data.visits.map(|visits| visits.to_string()),
                    weight: data.weight.to_string(),
                    height: data.height.map(|height| height.to_string()),
                    is_smoker: if data.is_smoker { "1" } else { "0" },
                    is_insured: data.is_insured.map(|is_insured| if is_insured { "1" } else { "0" }),
                    profile: Json(data.profile.clone()),
                    history: data.history.as_ref().map(|history| serde_json::to_string(history).unwrap()),
                })
                .await?;
            rows.push((id, data));
        }
        run("encrypt shared::Patient", 0).await;
        assert_both_find(&php, &rows).await?;

        // PHP can't do that one, because its driver returns such numbers as text.
        db::default_connection()?
            .schema()
            .drop_if_exists("blind_indexes")
            .await?;
        php.run::<()>("migrate", "", "ulid");
        let id: Ulid = "01kdq0000000000000000000a1".parse()?;
        db::table("visits")
            .insert(values! { id: id, doctor: "Dr Lee", note: None::<String> })
            .await?;
        assert_eq!(php.run::<i64>("encrypt", "Visit", KEY), 0);
        let visits = Visit::query().get().await?;
        assert_eq!(*visits[0].doctor, "Dr Lee");
        assert!(visits[0].note.is_none());
        assert_eq!(Visit::doctor_index.get(Visit::query(), "Dr Lee").await?.len(), 1);
        run("check Visit", 0).await;
        Ok(())
    })
    .await
}

async fn each_can_read_what_the_other_has_encrypted_with_a_new_key() -> laravel::Result<()> {
    with_each_backend(async |mut php| {
        php.run::<()>("migrate", "", "bigint");
        let rows = rows_with_nothing();
        let ids: Vec<i64> = php.run("create", "Patient", &rows[2..]);
        let mut written: Vec<_> = ids.into_iter().zip(rows[2..].iter().cloned()).collect();
        for data in &rows[..2] {
            written.push((shared::add(data).await?, data.clone()));
        }

        // PHP's command says "You can now set your config key to the new key".
        assert_eq!(php.run::<i64>("encrypt", "Patient", NEW_KEY), 0);
        for (_, data) in &mut written {
            data.history = data.history.take().or_else(nothing);
        }
        php.key = NEW_KEY;
        let connection = laravel::config().database.connections["app"].clone();
        let app = support::configure(connection.clone())
            .with_env("WAXJACK_BACKEND", php.backend)
            .with_env("WAXJACK_KEY", NEW_KEY)
            .with_env("WAXJACK_PREVIOUS_KEYS", "")
            .create();
        set_app(&app);
        app.scope(async || {
            assert_both_find(&php, &written).await?;
            run("check shared::Patient", 0).await;
            Ok::<_, laravel::Error>(())
        })
        .await?;

        // And back to the first key, with the command of this package.
        php.key = KEY;
        let app = support::configure(connection)
            .with_env("WAXJACK_BACKEND", php.backend)
            .with_env("WAXJACK_PREVIOUS_KEYS", NEW_KEY)
            .create();
        set_app(&app);
        app.scope(async || {
            run("encrypt shared::Patient", 0).await;
            assert_both_find(&php, &written).await
        })
        .await
    })
    .await
}

/// A row of `records` as both sides give it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct RecordData {
    id: Ulid,
    clinic: String,
    ward: i64,
    beds: Option<i64>,
    round: Round,
    #[serde(flatten)]
    texts: BTreeMap<String, String>,
}

impl RecordData {
    fn new(id: Ulid, clinic: &str) -> Self {
        Self {
            id,
            clinic: clinic.into(),
            ward: 7,
            beds: Some(12),
            round: Round {
                doctor: "Dr Moss".into(),
                day: "2026-01-02".into(),
            },
            texts: RECORD_COLUMNS
                .map(|column| (column.to_owned(), format!("{column} of {clinic}")))
                .into(),
        }
    }
}

/// Reads all records with both applications.
async fn assert_both_open(php: &Php, rows: &[RecordData]) -> laravel::Result<()> {
    assert_eq!(php.run::<Vec<RecordData>>("read", "Record", ()), rows);
    let records = Record::query().order_by(Record::id).get().await?;
    let records: Vec<_> = records
        .into_iter()
        .map(|record| RecordData {
            id: record.id,
            clinic: record.clinic,
            ward: record.ward,
            beds: record.beds.as_deref().copied(),
            round: record.round.0.clone(),
            texts: [
                ("free", &*record.free),
                ("by_key", &*record.by_key),
                ("by_two", &*record.by_two),
                ("by_place", &*record.by_place),
                ("by_fields", &*record.by_fields),
                ("by_raw_key", &*record.by_raw_key),
                ("by_literal", &*record.by_literal),
                ("by_key_and_literal", &*record.by_key_and_literal),
            ]
            .map(|(column, text)| (column.to_owned(), text.clone()))
            .into(),
        })
        .collect();
    assert_eq!(records, rows);
    run("check Record", 0).await;
    Ok(())
}

async fn each_opens_what_the_other_has_bound_to_a_row() -> laravel::Result<()> {
    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Notes {
        id: Ulid,
        doctor: String,
        note: Option<String>,
    }

    with_each_backend(async |php| {
        php.run::<()>("migrate", "", "ulid");

        // Laravel makes such a key when Spatie's package has encrypted the row already, so it has to be there before.
        let of_php: Ulid = "01kdq0000000000000000000a1".parse()?;
        let north = RecordData::new(of_php, "north");
        assert_eq!(php.run::<[Ulid; 1]>("create", "Record", [&north]), [of_php]);
        let mut record = db::transaction(async |_| {
            create!(Record {
                clinic: "south",
                ward: 7,
                beds: secret(12),
                round: Json(north.round.clone()),
                free: "free of south",
                by_key: "by_key of south",
                by_two: "by_two of south",
                by_place: "by_place of south",
                by_fields: "by_fields of south",
                by_raw_key: "by_raw_key of south",
                by_literal: "by_literal of south",
                by_key_and_literal: "by_key_and_literal of south",
            })
            .await
        })
        .await?;
        let mut rows = [north, RecordData::new(record.id, "south")];
        assert!(of_php < record.id);
        assert_both_open(&php, &rows).await?;

        // Each changes a column of the other's row that values are bound to.
        let changes = json!({ "id": record.id, "changes": { "ward": 8, "clinic": "east" } });
        assert!(php.run::<bool>("update", "Record", changes));
        (rows[1].ward, rows[1].clinic) = (8, "east".into());
        record = Record::find_or_fail(of_php).await?;
        db::transaction(async |_| {
            update!(record {
                ward: 9,
                clinic: "west"
            })
            .await
        })
        .await?;
        (rows[0].ward, rows[0].clinic) = (9, "west".into());
        assert_both_open(&php, &rows).await?;

        // The command binds what it encrypts.
        Record::query()
            .filter(Record::id.eq(of_php))
            .update_values(values! { by_two: "plain", beds: "3" })
            .await?;
        run("encrypt Record", 0).await;
        rows[0].texts.insert("by_two".into(), "plain".into());
        rows[0].beds = Some(3);
        assert_both_open(&php, &rows).await?;

        let row = json!([{ "id": of_php, "doctor": "Dr Lee", "note": "a note" }]);
        assert_eq!(php.run::<[Ulid; 1]>("create", "Visit", &row), [of_php]);
        let of_rust = db::transaction(async |_| {
            create!(Visit {
                doctor: "Dr Lee",
                note: None
            })
            .await
        })
        .await?
        .id;
        let mut expected = vec![(of_php, Some("a note")), (of_rust, None)];
        expected.sort_unstable();
        let ids: Vec<_> = expected.iter().map(|(id, _)| *id).collect();
        let expected: Vec<_> = expected
            .into_iter()
            .map(|(id, note)| Notes {
                id,
                doctor: "Dr Lee".into(),
                note: note.map(Into::into),
            })
            .collect();
        assert_eq!(php.run::<Vec<Notes>>("read", "Visit", ()), expected);
        let visits = Visit::query().order_by(Visit::id).get().await?;
        let visits: Vec<_> = visits
            .into_iter()
            .map(|visit| Notes {
                id: visit.id,
                doctor: (*visit.doctor).clone(),
                note: visit.note.as_deref().cloned(),
            })
            .collect();
        assert_eq!(visits, expected);

        let search = json!([{ "column": "doctor", "index": "doctor_index", "value": "Dr Lee" }]);
        assert_eq!(
            php.run::<[Vec<Ulid>; 1]>("find", "Visit", search),
            std::slice::from_ref(&ids)
        );
        let found = Visit::doctor_index
            .get(Visit::query().order_by(Visit::id), "Dr Lee")
            .await?;
        assert_eq!(found.into_iter().map(|visit| visit.id).collect::<Vec<_>>(), ids);
        run("check Visit", 0).await;
        Ok(())
    })
    .await
}

async fn each_validates_against_the_rows_of_the_other() -> laravel::Result<()> {
    with_each_backend(async |php| {
        php.run::<()>("migrate", "", "bigint");
        let [ann, _, other, _] = &rows()[..] else {
            unreachable!()
        };
        php.run::<Vec<i64>>("create", "Patient", [ann]);
        shared::add(other).await?;

        let of_rust = async |rule: Rule, ssn: &str| {
            let rules = Rules::new().field("ssn", [rule]);
            match rules.validate(json!({ "ssn": ssn }).as_object().unwrap()).await {
                Ok(()) => Ok(true),
                Err(ValidationError::Invalid(_)) => Ok(false),
                Err(ValidationError::Failed(error)) => Err(error),
            }
        };
        let of_php = |rule: &str, ssn: &str| -> bool {
            let input = json!({ "data": { "ssn": ssn }, "column": "ssn", "rule": rule, "index": "ssn_index" });
            php.run("validate", "Patient", input)
        };
        for (ssn, is_there) in [("123 45 6789", true), ("006789", true), ("123-45-6780", false)] {
            let index = shared::Patient::ssn_index;
            assert_eq!(of_rust(EncryptedUnique::new(index).into(), ssn).await?, !is_there);
            assert_eq!(of_rust(EncryptedExists::new(index).into(), ssn).await?, is_there);
            assert_eq!(of_php("encryptedUnique", ssn), !is_there);
            assert_eq!(of_php("encryptedExists", ssn), is_there);
        }
        Ok(())
    })
    .await
}

/// The steps of `docs/from-php.md`.
async fn an_application_can_move_from_php() -> laravel::Result<()> {
    with_each_backend(async |php| {
        php.run::<()>("migrate", "", "bigint");
        let rows = rows();
        let ids: Vec<i64> = php.run("create", "Patient", &rows);
        let rows: Vec<_> = ids.into_iter().zip(rows).collect();
        run("check shared::Patient", 0).await;
        let schema = db::default_connection()?;
        schema.schema().alter("blind_indexes", add_source).await?;
        let sources = async || {
            db::table("blind_indexes")
                .filter(col("source").is_not_null())
                .count()
                .await
        };

        // PHP's rows can be read and found as they are.
        let data: Vec<_> = rows.iter().map(|(_, data)| data.clone()).collect();
        assert_eq!(moved::all().await?, data);
        for (_, data) in &rows {
            assert_found(moved::find(data).await?, false, &rows, data);
        }
        assert_eq!(sources().await?, 0);

        run("encrypt moved::Patient", 0).await;
        run("check moved::Patient", 0).await;
        assert_eq!(sources().await?, db::table("blind_indexes").count().await?);
        assert_eq!(moved::all().await?, data);
        for (_, data) in &rows {
            assert_found(moved::find(data).await?, false, &rows, data);
        }
        let is_ann = moved::Patient::ssn_index.matches("123456789").await?;
        assert_eq!(moved::Patient::query().filter(is_ann).count().await?, 3);
        moved::add(&data[0]).await?;
        run("check moved::Patient", 0).await;
        Ok(())
    })
    .await
}
