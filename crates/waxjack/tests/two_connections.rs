//! Two connections that lead to the same database. They are in a test of their own, because every application in this binary
//! needs both.
#![allow(clippy::unwrap_used, reason = "a failed unwrap fails the test")]
#![allow(missing_docs, reason = "the models are examples")]

mod support;

use laravel::config::database::ConnectionConfig;
use laravel::db;
use laravel::model::{create, model};
use laravel::testing::MakesConsoleRequests;
use laravel_waxjack::{Ciphered, KeyType, Waxjack, blind_indexes};

#[model(hooks)]
#[derive(Waxjack)]
pub struct User {
    pub id: i64,
    #[serde(skip)]
    #[blind_index(email_index(fast))]
    pub email: Ciphered<String, UserEmail>,
}

#[model(table = "users", morph = "user", connection = "reporting", hooks)]
#[derive(Waxjack)]
pub struct Reader {
    pub id: i64,
    #[serde(skip)]
    #[blind_index(domain_index(with = domain, fast))]
    pub email: Ciphered<String, ReaderEmail>,
}

/// The names of the connections don't tell whether it's another database. If it isn't, its index rows look like those of
/// users that are gone.
#[model(table = "admins", morph = "user", connection = "archive", hooks)]
#[derive(Waxjack)]
pub struct Admin {
    pub id: i64,
    #[serde(skip)]
    #[blind_index(admin_index(fast))]
    pub email: Ciphered<String, AdminEmail>,
}

fn domain(email: &[u8]) -> Vec<u8> {
    email
        .split(|byte| *byte == b'@')
        .next_back()
        .unwrap_or_default()
        .to_vec()
}

#[tokio::test]
async fn the_index_rows_of_models_on_other_connections_are_in_use() -> laravel::Result<()> {
    let file = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("two-connections.db");
    std::fs::write(&file, "")?;
    let connection = ConnectionConfig::new(format!("sqlite://{}", file.display()));
    let others = ["reporting", "archive"].map(|name| (name, connection.clone()));
    let app = support::configure(connection)
        .with_config(|config, _| {
            for (name, connection) in others {
                config.database.add_connection(name, connection);
            }
        })
        .create();

    app.scope(async || {
        let connection = db::default_connection()?;
        for name in ["users", "admins"] {
            connection
                .schema()
                .create(name, |table| {
                    table.id();
                    table.text("email");
                })
                .await?;
        }
        connection
            .schema()
            .create("blind_indexes", |table| blind_indexes(table, KeyType::Integer))
            .await?;
        create!(User {
            email: "rob@example.com"
        })
        .await?;
        // There is no user with this key.
        create!(Admin {
            id: 7,
            email: "sam@example.com"
        })
        .await?;
        let indexes = async || {
            db::table("blind_indexes")
                .order_by("name")
                .pluck::<String>("name")
                .await
        };

        for command in ["waxjack:encrypt --prune", "waxjack:check"] {
            let result = app.command(command).await;
            let text = format!("{}{}", result.output(), result.error_output());
            result.assert_exit_code(0);
            assert!(!text.contains("index rows that no model"), "{text}");
            assert!(!text.contains("deleted"), "{text}");
            assert_eq!(indexes().await?, ["admin_index", "domain_index", "email_index"]);
        }
        Ok(())
    })
    .await
}
