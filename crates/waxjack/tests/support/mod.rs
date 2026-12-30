//! Runs each test on SQLite, PostgreSQL, MySQL and MariaDB.
#![allow(
    dead_code,
    unused_imports,
    unused_macros,
    reason = "each test binary uses a part of it"
)]

pub mod commands;

use std::hash::{DefaultHasher, Hash, Hasher};

use laravel::Application;
use laravel::config::database::{ConnectionConfig, Database};
use laravel::db::{self, AssertSqlSafe, Connection, DatabaseManager, FromRow, col};
use laravel::foundation::ApplicationBuilder;
use laravel_waxjack::WaxjackServiceProvider;

/// Turns test functions into one test per database. Each gets an empty database of its own.
///
/// The servers come from `LARAVEL_TEST_POSTGRES_URL`, `LARAVEL_TEST_MYSQL_URL` and `LARAVEL_TEST_MARIADB_URL`. Their
/// tests are ignored by default, so that `cargo test` works without a server. The tests create and drop databases
/// whose names start with `waxjack_test_`.
///
/// `with crate::function;` before the tests names the function that makes the application, if it isn't [`app`]. An
/// attribute after it, such as `#[ignore = ".."]`, is for the tests on SQLite.
macro_rules! on_each_database {
    ($($test:ident)*) => {
        $crate::support::on_each_database!(with $crate::support::app; $($test)*);
    };
    (with $app:path; #[$attribute:meta] $($test:ident)*) => {
        $crate::support::on_each_database!(@all $app; [#[$attribute]] $($test)*);
    };
    (with $app:path; $($test:ident)*) => {
        $crate::support::on_each_database!(@all $app; [] $($test)*);
    };
    (@all $app:path; $attributes:tt $($test:ident)*) => {
        mod sqlite {
            $(
                $crate::support::on_each_database!(@sqlite $app; $attributes $test);
            )*
        }

        $crate::support::on_each_database!(
            @server postgres "database-postgres" "LARAVEL_TEST_POSTGRES_URL" "requires a PostgreSQL server" $app; $($test)*);
        $crate::support::on_each_database!(
            @server mysql "database-mysql" "LARAVEL_TEST_MYSQL_URL" "requires a MySQL server" $app; $($test)*);
        $crate::support::on_each_database!(
            @server mariadb "database-mysql" "LARAVEL_TEST_MARIADB_URL" "requires a MariaDB server" $app; $($test)*);
    };
    (@sqlite $app:path; [$($attribute:tt)*] $test:ident) => {
        #[tokio::test]
        $($attribute)*
        async fn $test() -> laravel::Result<()> {
            $app($crate::support::sqlite()).scope(super::$test).await
        }
    };
    (@server $module:ident $feature:literal $variable:literal $reason:literal $app:path; $($test:ident)*) => {
        #[cfg(feature = $feature)]
        mod $module {
            $(
                #[tokio::test]
                #[ignore = $reason]
                async fn $test() -> laravel::Result<()> {
                    let test = concat!(module_path!(), "::", stringify!($test));
                    let connection = $crate::support::empty_database($variable, test).await?;
                    $app(connection).scope(super::$test).await
                }
            )*
        }
    };
}
pub(crate) use on_each_database;

/// The key of the tests. It protects nothing.
pub const KEY: &str = "46414b452d544553542d4b45592d4e4f542d464f522d50524f44554354494f4e";

/// A key that they had before, with the `boring` backend. It protects nothing either.
pub const PREVIOUS_KEY: &str = "2222222222222222222222222222222222222222222222222222222222222222";

pub fn app(connection: ConnectionConfig) -> Application {
    configure(connection).create()
}

pub fn configure(connection: ConnectionConfig) -> ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_env("WAXJACK_KEY", KEY)
        .with_env("WAXJACK_PREVIOUS_KEYS", format!("boring:{PREVIOUS_KEY}"))
        .with_providers(|providers| {
            providers.add(WaxjackServiceProvider);
        })
        .with_config(move |config, _| {
            config.database.default = "app".into();
            config.database.add_connection("app", connection);
        })
}

pub fn sqlite() -> ConnectionConfig {
    let mut connection = ConnectionConfig::new("sqlite::memory:");
    // Each connection to it would open another empty database.
    connection.max_connections = 1;

    connection
}

/// Creates an empty database for a test, on the server that an environment variable names.
pub async fn empty_database(variable: &str, test: &str) -> laravel::Result<ConnectionConfig> {
    let url = std::env::var(variable).unwrap_or_else(|_| panic!("{variable} must name a server for tests"));
    let mut hasher = DefaultHasher::new();
    test.hash(&mut hasher);
    let name = format!("waxjack_test_{:016x}", hasher.finish());

    let server = DatabaseManager::new(&Database::default(), "/tmp").connect(ConnectionConfig::new(url.clone()))?;
    for sql in [
        format!("DROP DATABASE IF EXISTS {name}"),
        format!("CREATE DATABASE {name}"),
    ] {
        server.query(AssertSqlSafe(sql)).statement().await?;
    }
    server.close().await;

    let (server, _) = url.rsplit_once('/').expect("the URL names a database");
    Ok(ConnectionConfig::new(format!("{server}/{name}")))
}

/// A row of `blind_indexes`.
#[derive(Debug, Clone, PartialEq, FromRow)]
pub struct IndexRow {
    pub indexable_type: String,
    pub indexable_id: i64,
    pub name: String,
    pub value: String,
    pub source: Option<String>,
}

pub async fn index_rows() -> laravel::Result<Vec<IndexRow>> {
    index_rows_on(&db::default_connection()?).await
}

pub async fn index_rows_on(connection: &Connection) -> laravel::Result<Vec<IndexRow>> {
    connection
        .table("blind_indexes")
        .order_by(col("indexable_type"))
        .order_by(col("indexable_id"))
        .order_by(col("name"))
        .get()
        .await
}
