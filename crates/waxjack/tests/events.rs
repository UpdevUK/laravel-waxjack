//! What hooks, listeners and relations get to see.
#![allow(clippy::unwrap_used, reason = "a failed unwrap fails the test")]
#![allow(missing_docs, reason = "the models are examples")]

mod support;

use std::sync::Mutex;

use laravel::Application;
use laravel::config::database::ConnectionConfig;
use laravel::db::{self, values};
use laravel::event::Event;
use laravel::model::{Changes, Created, Draft, HasMany, Hooks, Updated, create, model, update};
use laravel_waxjack::{Ciphered, KeyType, Sealed, Waxjack, before_create, before_update, blind_indexes, secret};

support::on_each_database! { with crate::app;
    hooks_and_listeners_see_plain_values
    a_listener_sees_only_what_has_changed
    a_refused_save_can_be_repeated
    a_relation_reads_the_columns_of_its_model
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
    pub phone: Option<Sealed<String, UserPhone>>,
    #[has_many]
    pub notes: HasMany<Note>,
}

#[model(hooks)]
#[derive(Waxjack)]
pub struct Note {
    pub id: i64,
    pub user_id: i64,
    #[serde(skip)]
    pub text: Ciphered<String, NoteText>,
    #[serde(skip)]
    pub details: Sealed<String, NoteDetails>,
}

tokio::task_local! {
    /// What the hooks and listeners of a test have seen.
    static SEEN: Mutex<Vec<String>>;
}

fn see(text: String) {
    SEEN.with(|seen| seen.lock().unwrap().push(text));
}

fn seen() -> Vec<String> {
    SEEN.with(|seen| std::mem::take(&mut *seen.lock().unwrap()))
}

impl Hooks for User {
    async fn creating(draft: &mut Draft<Self>) -> laravel::Result<()> {
        see(format!("creating {}", **draft.get(User::email).unwrap()));
        before_create(draft)
    }

    async fn updating(&mut self, changes: &Changes<Self>) -> laravel::Result<()> {
        see(format!("updating {}", *self.email));
        before_update(self, changes).await?;
        if self.name == "refused" {
            return Err(laravel::Error::msg("this name isn't allowed"));
        }

        Ok(())
    }
}

async fn created(event: Event<Created<User>>) -> laravel::Result<()> {
    see(format!("created {}", *event.model.email));
    Ok(())
}

async fn updated(event: Event<Updated<User>>) -> laravel::Result<()> {
    let changes = &event.changes;
    if changes.has(User::email) {
        let (old, new) = (&**changes.old(User::email), &**changes.new(User::email));
        see(format!("updated {old} to {new}"));
    }
    see(changes.columns().collect::<Vec<_>>().join(", "));
    Ok(())
}

fn app(connection: ConnectionConfig) -> Application {
    support::configure(connection)
        .with_events(|events, _| {
            events.listen_at_dispatch(created).listen_at_dispatch(updated);
        })
        .create()
}

async fn create_user() -> laravel::Result<User> {
    let connection = db::default_connection()?;
    connection
        .schema()
        .create("users", |table| {
            table.id();
            table.string("name");
            table.text("email");
            table.text("phone").nullable();
        })
        .await?;
    connection
        .schema()
        .create("notes", |table| {
            table.id();
            table.big_integer("user_id");
            table.text("text");
            table.text("details");
        })
        .await?;
    connection
        .schema()
        .create("blind_indexes", |table| blind_indexes(table, KeyType::Integer))
        .await?;

    create!(User {
        name: "Ann",
        email: "ann@example.com",
        phone: secret("01632 960001"),
    })
    .await
}

async fn hooks_and_listeners_see_plain_values() -> laravel::Result<()> {
    SEEN.scope(Mutex::default(), async {
        let mut user = create_user().await?;
        assert_eq!(seen(), ["creating ann@example.com", "created ann@example.com"]);

        update!(user {
            email: "lee@example.com"
        })
        .await?;
        assert_eq!(
            seen(),
            [
                "updating lee@example.com",
                "updated ann@example.com to lee@example.com",
                "email"
            ]
        );
        assert_eq!(*user.email, "lee@example.com");
        Ok(())
    })
    .await
}

async fn a_listener_sees_only_what_has_changed() -> laravel::Result<()> {
    SEEN.scope(Mutex::default(), async {
        let mut user = create_user().await?;
        seen();

        // PHP has every encrypted column among the changes while it saves.
        update!(user {
            name: "Lee",
            email: "ann@example.com",
            phone: secret("01632 960001"),
        })
        .await?;
        assert_eq!(seen(), ["updating ann@example.com", "name"]);

        update!(user { phone: None }).await?;
        assert_eq!(seen(), ["updating ann@example.com", "phone"]);
        Ok(())
    })
    .await
}

async fn a_refused_save_can_be_repeated() -> laravel::Result<()> {
    SEEN.scope(Mutex::default(), async {
        let mut user = create_user().await?;

        let refused = update!(user {
            name: "refused",
            email: "lee@example.com"
        });
        assert!(refused.await.is_err());
        assert_eq!(*user.email, "ann@example.com");
        assert_eq!(*User::find_or_fail(user.id).await?.email, "ann@example.com");

        update!(user {
            name: "Lee",
            email: "lee@example.com"
        })
        .await?;
        assert_eq!(*User::find_or_fail(user.id).await?.email, "lee@example.com");
        assert!(
            User::email_index
                .first(User::query(), "lee@example.com")
                .await?
                .is_some()
        );
        assert!(
            User::email_index
                .first(User::query(), "ann@example.com")
                .await?
                .is_none()
        );
        Ok(())
    })
    .await
}

async fn a_relation_reads_the_columns_of_its_model() -> laravel::Result<()> {
    SEEN.scope(Mutex::default(), async {
        let user = create_user().await?;
        create!(Note {
            user_id: user.id,
            text: "first",
            details: "a detail",
        })
        .await?;

        let user = User::query().with(User::notes).first().await?.unwrap();

        assert_eq!(*user.notes[0].text, "first");
        assert_eq!(user.notes[0].details.open()?, "a detail");

        // A sealed column stays closed until somebody asks for it, as after PHP's `suspend`.
        db::table("notes").update(values! { details: "nacl:damaged" }).await?;
        let user = User::query().with(User::notes).first().await?.unwrap();
        assert_eq!(*user.notes[0].text, "first");
        assert!(user.notes[0].details.open().is_err());
        Ok(())
    })
    .await
}
