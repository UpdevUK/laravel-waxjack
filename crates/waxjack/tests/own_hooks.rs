//! Models that implement `Hooks` themselves.
#![allow(clippy::unwrap_used, reason = "a failed unwrap fails the test")]
#![allow(missing_docs, reason = "the models are examples")]

mod support;

use laravel::Application;
use laravel::config::app::Environment;
use laravel::config::database::ConnectionConfig;
use laravel::db;
use laravel::model::{Changes, Draft, Hooks, create, model, update};
use laravel_waxjack::{Ciphered, KeyType, Waxjack, before_create, before_delete, before_update, blind_indexes};
use support::index_rows;

support::on_each_database! {
    with crate::application;
    the_helpers_do_the_work
    a_value_that_a_hook_sets_needs_a_transaction_too
    forgotten_helpers_do_not_hide_a_missing_transaction
}

fn application(connection: ConnectionConfig) -> Application {
    support::configure(connection)
        .with_config(|config, _| config.app.env = Environment::Local)
        .create()
}

#[model(hooks)]
#[derive(Waxjack)]
#[waxjack(own_hooks)]
pub struct User {
    pub id: i64,
    pub name: String,
    #[serde(skip)]
    #[blind_index(email_index(fast))]
    pub email: Ciphered<String, UserEmail>,
    #[serde(skip)]
    #[blind_index(copy_index(fast))]
    pub copy: Option<Ciphered<String, UserCopy>>,
}

/// A renamed user gets the copy of the email address.
impl Hooks for User {
    async fn creating(draft: &mut Draft<Self>) -> laravel::Result<()> {
        if draft.get(Self::name).is_none() {
            draft.set(Self::name, "Somebody".to_owned());
        }

        before_create(draft)
    }

    async fn updating(&mut self, changes: &Changes<Self>) -> laravel::Result<()> {
        if changes.has(Self::name) {
            self.copy = Some(Ciphered::new(format!("{} was {}", self.name, self.email.as_str()))?);
        }

        before_update(self, changes).await
    }

    async fn deleting(&self) -> laravel::Result<()> {
        before_delete(self)
    }
}

#[model(hooks)]
#[derive(Waxjack)]
#[waxjack(own_hooks)]
pub struct Careless {
    pub id: i64,
    #[serde(skip)]
    #[blind_index(email_index(fast))]
    pub email: Ciphered<String, CarelessEmail>,
}

impl Hooks for Careless {}

async fn create_tables() -> laravel::Result<()> {
    let connection = db::default_connection()?;
    connection
        .schema()
        .create("users", |table| {
            table.id();
            table.string("name");
            table.text("email");
            table.text("copy").nullable();
        })
        .await?;
    connection
        .schema()
        .create("carelesses", |table| {
            table.id();
            table.text("email");
        })
        .await?;
    connection
        .schema()
        .create("blind_indexes", |table| blind_indexes(table, KeyType::Integer))
        .await
}

async fn names() -> laravel::Result<Vec<String>> {
    Ok(index_rows().await?.into_iter().map(|row| row.name).collect())
}

async fn the_helpers_do_the_work() -> laravel::Result<()> {
    create_tables().await?;

    let mut user = db::transaction(async |_| {
        create!(User {
            email: "rob@example.com"
        })
        .await
    })
    .await?;
    assert_eq!(user.name, "Somebody");
    assert_eq!(names().await?, ["email_index"]);

    // The hook sets a column that the update doesn't.
    db::transaction(async |_| update!(user { name: "Rob" }).await).await?;
    assert_eq!(names().await?, ["copy_index", "email_index"]);
    let user = User::find(user.id).await?.unwrap();
    assert_eq!(user.copy.as_deref().unwrap(), "Rob was rob@example.com");

    let error = user.clone().delete().await.unwrap_err();
    assert!(error.to_string().contains("Nothing was deleted"), "{error}");
    db::transaction(async |_| user.delete().await).await?;
    assert_eq!(names().await?, [""; 0]);
    Ok(())
}

async fn a_value_that_a_hook_sets_needs_a_transaction_too() -> laravel::Result<()> {
    create_tables().await?;
    let create = async || {
        create!(User {
            email: "rob@example.com"
        })
        .await
    };
    let error = create().await.unwrap_err();
    assert!(error.to_string().contains("Nothing was saved"), "{error}");
    let mut user = db::transaction(async |_| create().await).await?;

    let error = update!(user { name: "Rob" }).await.unwrap_err();
    assert!(
        error.to_string().starts_with("a blind index depends on `User.copy`"),
        "{error}"
    );
    assert!(error.to_string().contains("Nothing was saved"), "{error}");
    assert_eq!(User::find(user.id).await?.unwrap().name, "Somebody");
    Ok(())
}

async fn forgotten_helpers_do_not_hide_a_missing_transaction() -> laravel::Result<()> {
    create_tables().await?;
    let create = async || {
        create!(Careless {
            email: "rob@example.com"
        })
        .await
    };
    let error = create().await.unwrap_err();
    assert!(error.to_string().contains("Nothing was saved"), "{error}");
    assert_eq!(Careless::query().count().await?, 0);

    let mut row = db::transaction(async |_| create().await).await?;
    let error = update!(row {
        email: "ann@example.com"
    })
    .await
    .unwrap_err();
    assert!(error.to_string().contains("The row was saved without one"), "{error}");
    assert!(error.to_string().contains("update!(careless { .. })"), "{error}");

    db::transaction(async |_| {
        update!(row {
            email: "zoe@example.com"
        })
        .await
    })
    .await?;

    let error = row.delete().await.unwrap_err();
    assert!(error.to_string().contains("The row was deleted without one"), "{error}");
    assert!(error.to_string().contains("careless.delete()"), "{error}");
    assert_eq!(names().await?, [""; 0]);
    Ok(())
}
