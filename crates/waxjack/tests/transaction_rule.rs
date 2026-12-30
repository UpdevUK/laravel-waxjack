//! When an indexed value can only be saved and deleted inside a transaction.
#![allow(clippy::unwrap_used, reason = "a failed unwrap fails the test")]
#![allow(missing_docs, reason = "the models are examples")]

mod support;

use laravel::config::app::Environment;
use laravel::db::{self, Connection};
use laravel::foundation::ApplicationBuilder;
use laravel::model::{HasMany, create, model, update};
use laravel::testing::MakesHttpRequests;
use laravel_waxjack::{Ciphered, KeyType, Waxjack, WaxjackConfig, blind_indexes, secret};

#[model(hooks)]
#[derive(Waxjack)]
pub struct User {
    pub id: i64,
    pub name: String,
    #[serde(skip)]
    #[blind_index(email_index(fast))]
    pub email: Ciphered<String, UserEmail>,
    #[serde(skip)]
    pub phone: Ciphered<String, UserPhone>,
    #[serde(skip)]
    #[blind_index(nickname_index(fast))]
    pub nickname: Option<Ciphered<String, UserNickname>>,
    #[has_many]
    pub notes: HasMany<Note>,
}

#[model(hooks)]
#[derive(Waxjack)]
pub struct Note {
    pub id: i64,
    pub user_id: i64,
    #[serde(skip)]
    #[blind_index(text_index(fast))]
    pub text: Ciphered<String, NoteText>,
}

/// It has a connection of its own.
#[model(hooks, connection = "archive")]
#[derive(Waxjack, serde::Deserialize)]
pub struct Letter {
    pub id: i64,
    #[serde(skip)]
    #[blind_index(body_index(fast))]
    pub body: Option<Ciphered<String, LetterBody>>,
}

/// Its index covers a column that isn't encrypted.
#[model(hooks)]
#[derive(Waxjack)]
#[blind_index(name_and_town(columns(name, town), fast))]
pub struct Guest {
    pub id: i64,
    #[serde(skip)]
    pub name: Ciphered<String, GuestName>,
    pub town: String,
    pub note: Option<String>,
}

/// It has an encrypted column, but no blind index.
#[model(hooks)]
#[derive(Waxjack)]
pub struct Visit {
    pub id: i64,
    #[serde(skip)]
    pub address: Ciphered<String, VisitAddress>,
}

fn configure(environment: Environment) -> ApplicationBuilder {
    support::configure(support::sqlite()).with_config(move |config, _| {
        config.app.env = environment.clone();
        config.database.add_connection("archive", support::sqlite());
    })
}

async fn create_tables(connection: &Connection) -> laravel::Result<()> {
    connection
        .schema()
        .create("users", |table| {
            table.id();
            table.string("name");
            table.text("email");
            table.text("phone");
            table.text("nickname").nullable();
        })
        .await?;
    connection
        .schema()
        .create("notes", |table| {
            table.id();
            table.foreign_id("user_id");
            table.text("text");
        })
        .await?;
    connection
        .schema()
        .create("letters", |table| {
            table.id();
            table.text("body").nullable();
        })
        .await?;
    connection
        .schema()
        .create("visits", |table| {
            table.id();
            table.text("address");
        })
        .await?;
    connection
        .schema()
        .create("blind_indexes", |table| blind_indexes(table, KeyType::Integer))
        .await
}

async fn create_user() -> laravel::Result<User> {
    create!(User {
        name: "Rob",
        email: "rob@example.com",
        phone: "01632 960001"
    })
    .await
}

fn count(connection: &Connection, table: &'static str) -> impl Future<Output = laravel::Result<u64>> + use<> {
    connection.table(table).count()
}

/// A command and a job run in the same way as this scope: in the application, outside a request.
#[tokio::test]
async fn nothing_is_saved_outside_a_transaction() -> laravel::Result<()> {
    let app = configure(Environment::Production).create();
    app.scope(async || {
        let connection = db::default_connection()?;
        create_tables(&connection).await?;

        let message = create_user().await.unwrap_err().to_string();
        assert!(message.contains("a blind index depends on `User.email`"), "{message}");
        assert!(message.contains("Nothing was saved"), "{message}");
        assert!(
            message.contains("db::transaction(async |_| create!(User { .. }).await).await?"),
            "{message}"
        );
        assert_eq!(count(&connection, "users").await?, 0);

        let mut user = db::transaction(async |_| create_user().await).await?;
        assert_eq!(count(&connection, "blind_indexes").await?, 1);

        let message = update!(user {
            email: "robert@example.com"
        })
        .await
        .unwrap_err()
        .to_string();
        assert!(message.contains("update!(user { .. })"), "{message}");
        user.refresh().await?;
        assert_eq!(*user.email, "rob@example.com");
        let message = update!(user {
            nickname: secret("Bobby")
        })
        .await
        .unwrap_err()
        .to_string();
        assert!(
            message.contains("a blind index depends on `User.nickname`"),
            "{message}"
        );
        user.refresh().await?;

        db::transaction(async |_| {
            update!(user {
                email: "robert@example.com"
            })
            .await
        })
        .await?;
        assert_eq!(*user.email, "robert@example.com");
        Ok(())
    })
    .await
}

#[tokio::test]
async fn only_indexed_values_need_a_transaction() -> laravel::Result<()> {
    let app = configure(Environment::Local).create();
    app.scope(async || {
        create_tables(&db::default_connection()?).await?;
        let visit = create!(Visit { address: "192.0.2.1" }).await?;
        visit.delete().await?;

        let mut user = db::transaction(async |_| create_user().await).await?;
        update!(user {
            name: "Robert",
            phone: "01632 960002"
        })
        .await?;
        assert_eq!(*user.phone, "01632 960002");
        Ok(())
    })
    .await
}

/// Otherwise a dropped request could leave the hashes of a user who is gone.
#[tokio::test]
async fn a_delete_needs_a_transaction_too() -> laravel::Result<()> {
    let app = configure(Environment::Production).create();
    app.scope(async || {
        let connection = db::default_connection()?;
        create_tables(&connection).await?;
        let user = db::transaction(async |_| create_user().await).await?;

        for delete in [user.clone().delete().await, User::destroy([user.id]).await.map(drop)] {
            let message = delete.unwrap_err().to_string();
            assert!(
                message.starts_with(
                    "a blind index depends on `User.email`, so both must be deleted in one transaction. Nothing was deleted."
                ),
                "{message}"
            );
            assert!(
                message.contains("db::transaction(async |_| user.delete().await).await?"),
                "{message}"
            );
        }
        assert_eq!(count(&connection, "users").await?, 1);
        assert_eq!(count(&connection, "blind_indexes").await?, 1);

        db::transaction(async |_| user.delete().await).await?;
        assert_eq!(count(&connection, "users").await?, 0);
        assert_eq!(count(&connection, "blind_indexes").await?, 0);
        Ok(())
    })
    .await
}

#[tokio::test]
async fn a_plain_column_of_a_compound_index_needs_a_transaction_too() -> laravel::Result<()> {
    let app = configure(Environment::Local).create();
    app.scope(async || {
        let connection = db::default_connection()?;
        create_tables(&connection).await?;
        connection
            .schema()
            .create("guests", |table| {
                table.id();
                table.text("name");
                table.string("town");
                table.string("note").nullable();
            })
            .await?;
        let create = async || {
            create!(Guest {
                name: "Rob",
                town: "York"
            })
            .await
        };
        assert!(create().await.is_err());
        let mut guest = db::transaction(async |_| create().await).await?;

        let message = update!(guest { town: "Leeds" }).await.unwrap_err().to_string();
        assert!(
            message.starts_with("a blind index depends on `Guest.town`"),
            "{message}"
        );
        assert!(message.contains("Nothing was saved"), "{message}");
        assert_eq!(count(&connection, "blind_indexes").await?, 1);

        update!(guest { note: "Hello" }).await?;
        Ok(())
    })
    .await
}

#[tokio::test]
async fn a_new_key_needs_a_transaction_too() -> laravel::Result<()> {
    let app = configure(Environment::Local).create();
    app.scope(async || {
        create_tables(&db::default_connection()?).await?;
        let mut user = db::transaction(async |_| create_user().await).await?;

        let message = update!(user { id: 9 }).await.unwrap_err().to_string();
        assert!(message.starts_with("a blind index depends on `User.id`"), "{message}");
        assert!(message.contains("Nothing was saved"), "{message}");
        db::transaction(async |_| update!(user { id: 9 }).await).await?;
        Ok(())
    })
    .await
}

#[tokio::test]
async fn a_setting_turns_the_rule_off() -> laravel::Result<()> {
    let app = configure(Environment::Production)
        .with_config(|config, _| {
            config.section_mut::<WaxjackConfig>().require_transaction = false;
        })
        .create();
    app.scope(async || {
        let connection = db::default_connection()?;
        create_tables(&connection).await?;

        let mut user = create_user().await?;
        update!(user {
            email: "robert@example.com"
        })
        .await?;
        assert_eq!(count(&connection, "blind_indexes").await?, 1);
        Ok(())
    })
    .await
}

#[tokio::test]
async fn a_test_needs_no_transaction_but_its_requests_do() -> laravel::Result<()> {
    let app = configure(Environment::Testing)
        .with_routing(|routing, _| {
            routing.api(|route| {
                route.post("/without", async || create_user().await.map(|_| "saved"));
                route.post("/within", async || {
                    db::transaction(async |_| create_user().await).await.map(|_| "saved")
                });
            });
        })
        .create();

    app.scope(async || {
        create_tables(&db::default_connection()?).await?;
        create_user().await
    })
    .await?;

    assert_eq!(app.post("/api/without").await.status().as_u16(), 500);
    app.post("/api/within").await.assert_ok();
    app.scope(async || {
        assert_eq!(count(&db::default_connection()?, "users").await?, 2);
        Ok(())
    })
    .await
}

#[tokio::test]
async fn the_transaction_must_be_on_the_connection_of_the_row() -> laravel::Result<()> {
    let app = configure(Environment::Local).create();
    app.scope(async || {
        let (default, archive) = (db::default_connection()?, db::connection("archive")?);
        create_tables(&default).await?;
        create_tables(&archive).await?;
        db::using_connection("archive", async {
            db::transaction(async |_| create_user().await).await
        })
        .await?;
        let mut user = User::query().connection("archive").first().await?.unwrap();

        let message = db::transaction(async |_| {
            update!(user {
                email: "robert@example.com"
            })
            .await
        })
        .await
        .unwrap_err()
        .to_string();
        assert!(message.contains("Nothing was saved"), "{message}");
        assert!(
            message.contains("db::connection(\"archive\")?.transaction("),
            "{message}"
        );
        assert!(!message.contains("can go to another connection"), "{message}");
        let saved = User::query().connection("archive").first().await?.unwrap();
        assert_eq!(saved.email.as_str(), "rob@example.com");

        // A create through a relation goes to the connection of the user.
        archive
            .transaction(async |_| create!(user.notes() { text: "Hello" }).await)
            .await?;
        assert_eq!(count(&archive, "blind_indexes").await?, 2);

        // Only the row itself tells that this one did too, so it's taken back.
        let message = db::transaction(async |_| create!(user.notes() { text: "Hello again" }).await)
            .await
            .unwrap_err()
            .to_string();
        assert!(message.contains("Nothing was saved"), "{message}");
        assert!(
            message.contains("db::connection(\"archive\")?.transaction("),
            "{message}"
        );
        assert!(!message.contains("can go to another connection"), "{message}");
        assert_eq!(count(&archive, "notes").await?, 1);
        assert_eq!(count(&archive, "blind_indexes").await?, 2);

        // Without any transaction it isn't known yet, and the message says so.
        let message = create!(user.notes() { text: "Hello" }).await.unwrap_err().to_string();
        assert!(message.contains("can go to another connection"), "{message}");
        assert_eq!(count(&archive, "notes").await?, 1);
        Ok(())
    })
    .await
}

#[tokio::test]
async fn a_model_with_its_own_connection_needs_a_transaction_there() -> laravel::Result<()> {
    let app = configure(Environment::Production).create();
    app.scope(async || {
        let archive = db::connection("archive")?;
        create_tables(&archive).await?;
        let create = async || create!(Letter { body: secret("Hello") }).await;
        let expected = "db::connection(\"archive\")?.transaction(";

        let message = create().await.unwrap_err().to_string();
        assert!(message.contains(expected), "{message}");
        let message = db::transaction(async |_| create().await).await.unwrap_err().to_string();
        assert!(message.contains(expected), "{message}");
        assert!(message.contains("Nothing was saved"), "{message}");
        assert_eq!(count(&archive, "letters").await?, 0);
        assert_eq!(count(&archive, "blind_indexes").await?, 0);

        let mut letter = archive.transaction(async |_| create().await).await?;
        let update = db::transaction(async |_| {
            update!(letter {
                body: secret("Goodbye")
            })
            .await
        });
        let message = update.await.unwrap_err().to_string();
        assert!(message.contains(expected), "{message}");
        letter.refresh().await?;
        assert_eq!(**letter.body.as_ref().unwrap(), "Hello");
        assert_eq!(count(&archive, "blind_indexes").await?, 1);

        // In JSON, as in the payload of a job, a model doesn't say where it's from.
        let letter: Letter = serde_json::from_value(serde_json::to_value(&letter)?)?;
        let delete = async || letter.clone().delete().await;
        let message = db::transaction(async |_| delete().await).await.unwrap_err().to_string();
        assert!(message.contains(expected), "{message}");
        archive.transaction(async |_| delete().await).await?;
        assert_eq!(count(&archive, "blind_indexes").await?, 0);
        Ok(())
    })
    .await
}
