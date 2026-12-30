//! Reading a column that isn't encrypted yet.
#![allow(clippy::unwrap_used, reason = "a failed unwrap fails the test")]
#![allow(missing_docs, reason = "the models are examples")]

mod support;

use std::io::Write;
use std::sync::{Arc, Mutex};

use laravel::Application;
use laravel::config::database::ConnectionConfig;
use laravel::db::{self, col};
use laravel::model::{create, model, row, update};
use laravel_waxjack::engine::OpenError;
use laravel_waxjack::{Ciphered, KeyType, Sealed, Waxjack, blind_indexes, secret, sync};
use tracing_subscriber::util::SubscriberInitExt;

#[model(hooks)]
#[derive(Waxjack)]
pub struct User {
    pub id: i64,
    #[serde(skip)]
    pub email: Ciphered<String, UserEmail>,
    #[serde(skip)]
    pub age: Option<Ciphered<i64, UserAge>>,
    #[serde(skip)]
    pub weight: Option<Ciphered<f64, UserWeight>>,
    #[serde(skip)]
    pub is_vip: Option<Ciphered<bool, UserIsVip>>,
    #[serde(skip)]
    pub note: Option<Sealed<String, UserNote>>,
}

#[model(hooks)]
#[derive(Waxjack)]
#[blind_index(all_columns(columns(email, note, town), fast))]
pub struct Member {
    pub id: i64,
    pub town: String,
    #[serde(skip)]
    #[blind_index(email_index(fast))]
    pub email: Ciphered<String, MemberEmail>,
    #[serde(skip)]
    #[blind_index(note_index(fast))]
    pub note: Option<Sealed<String, MemberNote>>,
}

support::on_each_database! {
    with crate::application_with_readings;
    a_column_that_became_text_is_read
}

#[model(hooks)]
#[derive(Waxjack)]
pub struct Reading {
    pub id: i64,
    #[serde(skip)]
    pub place: Ciphered<String, ReadingPlace>,
    #[serde(skip)]
    pub steps: Ciphered<i64, ReadingSteps>,
    #[serde(skip)]
    pub level: Sealed<f64, ReadingLevel>,
    #[serde(skip)]
    pub is_valid: Ciphered<bool, ReadingIsValid>,
    #[serde(skip)]
    pub token: Sealed<Vec<u8>, ReadingToken>,
}

fn application_with_readings(connection: ConnectionConfig) -> Application {
    let columns = "readings.place,readings.steps,readings.level,readings.is_valid,readings.token";

    support::configure(connection)
        .with_env("WAXJACK_PLAINTEXT_COLUMNS", columns)
        .create()
}

/// The way to encryption: a migration turns the columns into text, then the values are encrypted one by one.
async fn a_column_that_became_text_is_read() -> laravel::Result<()> {
    let connection = db::default_connection()?;
    connection
        .schema()
        .create("readings", |table| {
            table.id();
            table.string("place");
            table.big_integer("steps");
            table.double("level");
            table.boolean("is_valid");
            table.text("token");
        })
        .await?;
    for (steps, level, is_valid) in [(i64::MIN, -0.125, true), (42, 1e300, false)] {
        let row = db::values! { place: "Rób", steps: steps, level: level, is_valid: is_valid, token: "\\x00ff" };
        db::table("readings").insert(row).await?;
    }
    connection
        .schema()
        .alter("readings", |table| {
            for column in ["place", "steps", "level", "is_valid"] {
                table.text(column).change();
            }
        })
        .await?;

    let readings = Reading::query().order_by(Reading::id.asc()).get().await?;
    for (reading, (steps, level, is_valid)) in readings.iter().zip([(i64::MIN, -0.125, true), (42, 1e300, false)]) {
        assert_eq!(*reading.place, "Rób");
        assert_eq!(*reading.steps, steps);
        assert_eq!(reading.level.open()?.to_bits(), f64::to_bits(level));
        assert_eq!(*reading.is_valid, is_valid);
        // It could be six characters, or the two bytes that PostgreSQL writes in this way.
        let error = reading.token.open().unwrap_err();
        assert!(
            has(
                &error,
                &OpenError::WrongType {
                    expected: "byte string"
                }
            ),
            "{error:?}"
        );
    }
    Ok(())
}

#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl Write for Log {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().write(bytes)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Runs a test with one plaintext row, and returns what it logged.
async fn with_plaintext(columns: &str, test: impl AsyncFnOnce() -> laravel::Result<()>) -> laravel::Result<String> {
    let app = support::configure(support::sqlite())
        .with_env("WAXJACK_PLAINTEXT_COLUMNS", columns)
        .create();
    app.boot().await?;

    let log = Log::default();
    let writer = log.clone();
    let _guard = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .set_default();
    app.scope(async || {
        db::default_connection()?
            .schema()
            .create("users", |table| {
                table.id();
                for column in ["email", "age", "weight", "is_vip", "note"] {
                    table.text(column).nullable();
                }
            })
            .await?;
        let row = db::values! { email: "a@example.com", age: "42", weight: "81.5", is_vip: "1", note: "plain" };
        db::table("users").insert(row).await?;
        test().await
    })
    .await?;

    let log = log.0.lock().unwrap().clone();
    Ok(String::from_utf8(log)?)
}

fn has(error: &laravel::Error, wanted: &OpenError) -> bool {
    error.chain().any(|cause| cause.downcast_ref() == Some(wanted))
}

#[tokio::test]
async fn listed_columns_are_read_as_plaintext_with_one_warning_each() -> laravel::Result<()> {
    let log = with_plaintext(
        "users.email,users.age,users.weight,users.is_vip,users.note",
        async || {
            for _ in 0..3 {
                let user = User::query().first().await?.unwrap();
                assert_eq!(*user.email, "a@example.com");
                assert!(user.email.uses_previous_key());
                assert_eq!(user.age.as_deref(), Some(&42));
                assert_eq!(user.weight.as_deref(), Some(&81.5));
                assert_eq!(user.is_vip.as_deref(), Some(&true));
                assert_eq!(user.note.unwrap().open()?, "plain");
            }
            Ok(())
        },
    )
    .await?;

    for column in ["email", "age", "weight", "is_vip", "note"] {
        assert_eq!(
            log.matches(&format!("`users.{column}` holds plaintext")).count(),
            1,
            "{log}"
        );
    }
    assert!(!log.contains("a@example.com"), "{log}");
    Ok(())
}

#[tokio::test]
async fn a_listed_column_is_still_written_encrypted() -> laravel::Result<()> {
    with_plaintext(
        "users.email,users.age,users.weight,users.is_vip,users.note",
        async || {
            let mut user = User::query().first().await?.unwrap();
            update!(user { email: "b@example.com" }).await?;

            let stored: String = db::table("users").value("email").await?.unwrap();
            assert!(stored.starts_with("nacl:"), "{stored}");
            assert!(!User::query().first().await?.unwrap().email.uses_previous_key());
            Ok(())
        },
    )
    .await
    .map(drop)
}

#[tokio::test]
async fn setting_the_same_value_encrypts_it() -> laravel::Result<()> {
    with_plaintext("users.email,users.note", async || {
        db::table("users")
            .update(db::values! { age: None::<String>, weight: None::<String>, is_vip: None::<String> })
            .await?;
        let mut user = User::query().first().await?.unwrap();
        update!(user {
            email: "a@example.com",
            note: secret("plain")
        })
        .await?;

        for column in ["email", "note"] {
            let stored: String = db::table("users").value(column).await?.unwrap();
            assert!(stored.starts_with("nacl:"), "{stored}");
        }
        Ok(())
    })
    .await
    .map(drop)
}

/// The start of the plaintext would be the wrong thing to write down, and so would a ciphertext that isn't stored.
#[tokio::test]
async fn an_index_row_does_not_say_what_plaintext_it_was_made_from() -> laravel::Result<()> {
    with_plaintext("members.email,members.note", async || {
        let connection = db::default_connection()?;
        connection
            .schema()
            .create("members", |table| {
                table.id();
                table.string("town");
                table.text("email");
                table.text("note").nullable();
            })
            .await?;
        connection
            .schema()
            .create("blind_indexes", |table| blind_indexes(table, KeyType::Integer))
            .await?;
        let row = db::values! { town: "York", email: "a@example.com", note: "plain" };
        db::table("members").insert(row).await?;
        sync(Member::query()).await?;
        let rows = support::index_rows().await?;
        assert_eq!(rows.len(), 3);
        assert!(rows.iter().all(|row| row.source.is_none()), "{rows:?}");
        // So a search can't tell yet when the row has changed.
        let found = Member::query().filter(Member::email_index.matches("a@example.com").await?);
        assert_eq!(found.count().await?, 1);

        // A compound index is made again when another of its columns changes.
        let mut member = Member::query().first().await?.unwrap();
        update!(member { town: "Leeds" }).await?;
        let changed = support::index_rows().await?;
        assert_ne!(changed[0].value, rows[0].value);
        assert_eq!(changed[0].source, None);
        assert_eq!(changed[1..], rows[1..]);

        update!(member { email: "a@example.com" }).await?;
        let encrypted = support::index_rows().await?;
        assert_eq!(encrypted[0].value, changed[0].value);
        assert_eq!(encrypted[0].source, None);
        assert_eq!(encrypted[1].value, rows[1].value);
        assert!(encrypted[1].source.as_ref().unwrap()[16..].starts_with("nacl:"));

        update!(member { note: secret("plain") }).await?;
        assert!(support::index_rows().await?.iter().all(|row| row.source.is_some()));
        Ok(())
    })
    .await
    .map(drop)
}

/// A copy of a value that was read as plaintext must not bring the plaintext to another row.
#[tokio::test]
async fn a_copy_of_a_listed_value_is_encrypted() -> laravel::Result<()> {
    with_plaintext(
        "users.email,users.age,users.weight,users.is_vip,users.note",
        async || {
            let user = User::query().first().await?.unwrap();
            create!(User { ..user.replicate() }).await?;
            create!(User {
                email: user.email.clone(),
                note: user.note.clone()
            })
            .await?;
            User::insert(row!([User {
                email: user.email.clone(),
                note: user.note.clone()
            }]))
            .await?;
            let mut other = create!(User { email: "other" }).await?;
            update!(other {
                email: user.email.clone(),
                age: user.age.clone(),
                note: user.note.clone()
            })
            .await?;
            create!(User { email: "last" }).await?;
            update!(User::query().filter(User::id.eq(6)) { email: &user.email, note: user.note.clone() }).await?;

            for column in ["email", "age", "weight", "is_vip", "note"] {
                let texts: Vec<Option<String>> = db::table("users").filter(col("id").gt(1)).pluck(column).await?;
                assert_eq!(texts.len(), 5);
                for text in texts.into_iter().flatten() {
                    assert!(text.starts_with("nacl:"), "{column}: {text}");
                }
            }
            for copy in User::query().get().await? {
                assert_eq!(*copy.email, "a@example.com");
                assert_eq!(copy.note.unwrap().open()?, "plain");
                assert_eq!(copy.email.uses_previous_key(), copy.id == 1);
            }

            // Saving another column leaves the plaintext to the encrypt command.
            let mut user = user;
            update!(user { age: None }).await?;
            let stored: Option<String> = db::table("users").value("email").await?;
            assert_eq!(stored.as_deref(), Some("a@example.com"));
            Ok(())
        },
    )
    .await
    .map(drop)
}

#[tokio::test]
async fn a_column_that_is_not_listed_must_be_encrypted() -> laravel::Result<()> {
    let log = with_plaintext("users.email", async || {
        let error = User::query().first().await.unwrap_err();
        assert!(has(&error, &OpenError::NotCiphertext), "{error:?}");
        assert!(
            format!("{error:#}")
                .contains("can't read `User.age`. If its table is still being encrypted, add `users.age` to"),
            "{error:#}"
        );
        Ok(())
    })
    .await?;
    assert!(!log.contains("users.age"), "{log}");
    Ok(())
}

#[tokio::test]
async fn damage_stays_an_error_in_a_listed_column() -> laravel::Result<()> {
    with_plaintext(
        "users.email,users.age,users.weight,users.is_vip,users.note",
        async || {
            let mut user = User::query().first().await?.unwrap();
            update!(user { email: "b@example.com" }).await?;
            let sealed: String = db::table("users").value("email").await?.unwrap();

            // Cut off anywhere, a ciphertext is never taken for plaintext. The padding at its end holds no data.
            for length in "nacl:".len()..sealed.trim_end_matches('=').len() {
                db::table("users")
                    .update(db::values! { email: &sealed[..length] })
                    .await?;
                let error = User::query().first().await.unwrap_err();
                assert!(!has(&error, &OpenError::NotCiphertext), "{length}: {error:?}");
            }
            for text in [format!("\"{sealed}\""), sealed.to_uppercase()] {
                db::table("users").update(db::values! { email: text }).await?;
                let error = User::query().first().await.unwrap_err();
                assert!(has(&error, &OpenError::Damaged), "{error:?}");
            }
            db::table("users")
                .update(db::values! { email: sealed, age: "forty-two" })
                .await?;
            let error = User::query().first().await.unwrap_err();
            assert!(
                has(
                    &error,
                    &OpenError::WrongType {
                        expected: "integer in the range of its Rust type"
                    }
                ),
                "{error:?}"
            );
            assert!(!format!("{error:?}").contains("forty-two"), "{error:?}");
            Ok(())
        },
    )
    .await
    .map(drop)
}
