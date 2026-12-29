//! Reading a column that isn't encrypted yet.
#![allow(clippy::unwrap_used, reason = "a failed unwrap fails the test")]
#![allow(missing_docs, reason = "the models are examples")]

mod support;

use std::io::Write;
use std::sync::{Arc, Mutex};

use laravel::db;
use laravel::model::{model, update};
use laravel_waxjack::engine::OpenError;
use laravel_waxjack::{Ciphered, Sealed, Waxjack};
use tracing_subscriber::util::SubscriberInitExt;

#[model]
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
async fn a_column_that_is_not_listed_must_be_encrypted() -> laravel::Result<()> {
    let log = with_plaintext("users.email", async || {
        let error = User::query().first().await.unwrap_err();
        assert!(has(&error, &OpenError::NotCiphertext), "{error:?}");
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
