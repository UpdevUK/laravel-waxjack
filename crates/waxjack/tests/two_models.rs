//! Several models of one table. They are in a test of their own, because every application in this binary has them.
#![allow(clippy::unwrap_used, reason = "a failed unwrap fails the test")]
#![allow(missing_docs, reason = "the models are examples")]

mod support;

use laravel::db;
use laravel::model::{create, model, update};
use laravel_waxjack::{Ciphered, KeyType, Waxjack, blind_indexes, sync};
use support::commands::{run, set_app};

#[model(hooks)]
#[derive(Waxjack)]
pub struct User {
    pub id: i64,
    #[serde(skip)]
    #[blind_index(email_index(fast))]
    pub email: Ciphered<String, UserEmail>,
}

/// It shares the index rows of the users.
#[model(table = "users", morph = "user", hooks)]
#[derive(Waxjack)]
pub struct Clerk {
    pub id: i64,
    #[serde(skip)]
    #[blind_index(email_index(fast))]
    pub email: Ciphered<String, ClerkEmail>,
}

/// It has index rows of its own.
#[model(table = "users", hooks)]
#[derive(Waxjack)]
pub struct Admin {
    pub id: i64,
    #[serde(skip)]
    #[blind_index(email_index(fast))]
    pub email: Ciphered<String, AdminEmail>,
}

/// It has none, so there is nothing to leave out.
#[model(table = "users", hooks)]
#[derive(Waxjack)]
pub struct Reader {
    pub id: i64,
    #[serde(skip)]
    pub email: Ciphered<String, ReaderEmail>,
}

async fn find_user(email: &str) -> laravel::Result<Option<i64>> {
    let user = User::email_index.first(User::query(), email).await?;

    Ok(user.map(|user| user.id))
}

#[tokio::test]
async fn models_share_their_index_rows_only_under_one_morph_name() -> laravel::Result<()> {
    let app = support::app(support::sqlite());
    set_app(&app);
    app.scope(async || {
        let connection = db::default_connection()?;
        connection
            .schema()
            .create("users", |table| {
                table.id();
                table.text("email");
            })
            .await?;
        connection
            .schema()
            .create("blind_indexes", |table| blind_indexes(table, KeyType::Integer))
            .await?;
        let id = create!(User {
            email: "rob@example.com"
        })
        .await?
        .id;

        let mut clerk = Clerk::find_or_fail(id).await?;
        update!(clerk {
            email: "robert@example.com"
        })
        .await?;
        assert_eq!(find_user("rob@example.com").await?, None);
        assert_eq!(find_user("robert@example.com").await?, Some(id));

        let mut admin = Admin::find_or_fail(id).await?;
        update!(admin {
            email: "bob@example.com"
        })
        .await?;
        assert_eq!(find_user("bob@example.com").await?, None);
        sync(&User::find_or_fail(id).await?).await?;
        assert_eq!(find_user("bob@example.com").await?, Some(id));

        // The commands say whose index rows they don't see to.
        let hint = |model: &str, what: &str| {
            format!("`{model}` has blind indexes of its own for the table `users`, and they weren't {what}")
        };
        let text = run("encrypt Admin", 0).await;
        assert!(text.contains(&hint("User", "updated")), "{text}");
        assert!(text.contains(&hint("Clerk", "updated")), "{text}");
        let text = run("check User", 0).await;
        assert!(text.contains(&hint("Admin", "checked")), "{text}");
        assert!(!text.contains("`Clerk`") && !text.contains("`Reader`"), "{text}");
        for command in ["check User Admin", "check"] {
            let text = run(command, 0).await;
            assert!(!text.contains("of its own"), "{text}");
        }
        Ok(())
    })
    .await
}
