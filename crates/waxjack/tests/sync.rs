//! `sync` repairs the index after writes that it doesn't notice.
#![allow(clippy::unwrap_used, reason = "a failed unwrap fails the test")]
#![allow(missing_docs, reason = "the models are examples")]

mod support;

use laravel::db::{self, Connection, Driver, col, values};
use laravel::event;
use laravel::model::{create, model, row, update, without_events};
use laravel_waxjack::engine::OpenError;
use laravel_waxjack::{Ciphered, KeyType, Sealed, Waxjack, blind_indexes, secret, sync};
use support::{index_rows, index_rows_on};
use tokio::sync::Notify;

support::on_each_database! {
    a_query_syncs_the_rows_that_it_finds
    a_list_syncs_its_rows_as_they_are_now
    a_model_syncs_its_row_as_it_is_now
    a_row_that_is_gone_loses_its_index
    a_sync_uses_the_connection_of_the_rows
    an_unreadable_row_stops_the_sync
    a_sync_can_join_a_transaction
    a_sync_reads_the_current_row_and_locks_it
}

#[model(hooks)]
#[derive(Waxjack)]
#[blind_index(email_and_town(columns(email, town), fast))]
pub struct User {
    pub id: i64,
    pub town: String,
    #[serde(skip)]
    #[blind_index(email_index(lowercase, fast))]
    pub email: Ciphered<String, UserEmail>,
    #[serde(skip)]
    #[blind_index(phone_index(digits_only, fast))]
    pub phone: Option<Sealed<String, UserPhone>>,
}

/// It has an encrypted column, but no blind index and no index table.
#[model(hooks)]
#[derive(Waxjack)]
pub struct Visit {
    pub id: i64,
    #[serde(skip)]
    pub address: Ciphered<String, VisitAddress>,
}

async fn create_tables(connection: &Connection) -> laravel::Result<()> {
    connection
        .schema()
        .create("users", |table| {
            table.id();
            table.string("town");
            table.text("email");
            table.text("phone").nullable();
        })
        .await?;
    connection
        .schema()
        .create("blind_indexes", |table| blind_indexes(table, KeyType::Integer))
        .await
}

/// The index rows as `id`, `name` and `value`, without what they were made from.
async fn index() -> laravel::Result<Vec<(i64, String, String)>> {
    Ok(index_rows()
        .await?
        .into_iter()
        .map(|row| (row.indexable_id, row.name, row.value))
        .collect())
}

/// What the index has if the same users are saved one after the other, starting with the ID `id`.
async fn index_of(id: i64, users: &[(&str, &str, Option<&str>)]) -> laravel::Result<Vec<(i64, String, String)>> {
    db::table("blind_indexes").delete().await?;
    for (position, (town, email, phone)) in (0..).zip(users) {
        create!(User {
            id: 1000 + position,
            town: *town,
            email: *email,
            phone: secret(*phone)
        })
        .await?;
    }
    let rows = index().await?;
    db::table("users").filter(col("id").ge(1000)).delete().await?;
    db::table("blind_indexes").delete().await?;

    Ok(rows
        .into_iter()
        .map(|(key, name, value)| (key - 1000 + id, name, value))
        .collect())
}

async fn a_query_syncs_the_rows_that_it_finds() -> laravel::Result<()> {
    create_tables(&db::default_connection()?).await?;
    let expected = index_of(
        2,
        &[
            ("York", "Ann@example.com", None),
            ("York", "zoe@example.com", Some("01904 1")),
        ],
    )
    .await?;
    assert_eq!(expected.len(), 5);

    User::insert(row!([
        User {
            id: 1,
            town: "Leeds",
            email: "rob@example.com"
        },
        User {
            id: 2,
            town: "York",
            email: "Ann@example.com"
        },
        User {
            id: 3,
            town: "York",
            email: "zoe@example.com",
            phone: secret("01904 1")
        },
    ]))
    .await?;
    assert_eq!(index().await?, []);

    sync(User::query().filter(User::town.eq("York"))).await?;
    assert_eq!(index().await?, expected);
    let sources: Vec<_> = index_rows().await?.into_iter().map(|row| row.source.unwrap()).collect();
    let emails: Vec<String> = db::table("users").order_by(col("id")).pluck("email").await?;
    assert!(sources[0].ends_with(&emails[1][..40]));

    // It changes nothing that's right.
    let before = index_rows().await?;
    sync(User::query().filter(User::town.eq("York")).order_by(User::id.desc())).await?;
    assert_eq!(index_rows().await?, before);

    sync(User::query().order_by(User::id.asc()).limit(1)).await?;
    assert_eq!(index_rows().await?.len(), 7);
    sync(User::query().filter(User::town.eq("Bath"))).await?;
    assert_eq!(index_rows().await?.len(), 7);
    Ok(())
}

async fn a_list_syncs_its_rows_as_they_are_now() -> laravel::Result<()> {
    create_tables(&db::default_connection()?).await?;
    let expected = index_of(
        1,
        &[
            ("York", "rob@example.com", None),
            ("York", "ann@example.com", Some("2")),
        ],
    )
    .await?;

    without_events(async {
        create!(User {
            id: 1,
            town: "Leeds",
            email: "rob@example.com",
            phone: secret("1")
        })
        .await?;
        create!(User {
            id: 2,
            town: "Leeds",
            email: "Ann@example.com",
            phone: secret("2")
        })
        .await
    })
    .await?;
    let users = User::query().get().await?;
    assert_eq!(index().await?, []);
    sync(&users).await?;
    assert_eq!(index().await?.len(), 6);

    // The models don't know of these changes.
    update!(User::query() { town: "York" }).await?;
    update!(User::query().filter(User::id.eq(1)) { phone: None }).await?;
    update!(User::query().filter(User::id.eq(2)) { email: "ann@example.com" }).await?;
    assert_ne!(index().await?, expected);
    sync(users.as_slice()).await?;
    assert_eq!(index().await?, expected);

    sync(&Vec::<User>::new()).await?;
    assert_eq!(index().await?, expected);
    Ok(())
}

async fn a_model_syncs_its_row_as_it_is_now() -> laravel::Result<()> {
    create_tables(&db::default_connection()?).await?;
    let expected = index_of(1, &[("York", "robert@example.com", None)]).await?;

    let events = event::fake();
    let mut user = create!(User {
        id: 1,
        town: "York",
        email: "rob@example.com"
    })
    .await?;
    drop(events);
    assert_eq!(index().await?, []);
    sync(&user).await?;
    assert_eq!(index().await?.len(), 2);

    update!(user {
        email: "robert@example.com"
    })
    .quietly()
    .await?;
    assert_ne!(index().await?, expected);
    sync(&user).await?;
    assert_eq!(index().await?, expected);
    Ok(())
}

async fn a_row_that_is_gone_loses_its_index() -> laravel::Result<()> {
    create_tables(&db::default_connection()?).await?;
    let user = create!(User {
        town: "York",
        email: "rob@example.com"
    })
    .await?;
    let other = create!(User {
        town: "York",
        email: "ann@example.com"
    })
    .await?;

    User::query().filter(User::id.eq(user.id)).delete().await?;
    assert_eq!(index_rows().await?.len(), 4);
    sync(&user).await?;

    let rows = index_rows().await?;
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|row| row.indexable_id == other.id));
    Ok(())
}

async fn a_sync_uses_the_connection_of_the_rows() -> laravel::Result<()> {
    db::manager().add_connection("archive", support::sqlite());
    let (default, archive) = (db::default_connection()?, db::connection("archive")?);
    create_tables(&default).await?;
    create_tables(&archive).await?;
    let user = db::using_connection("archive", async {
        create!(User {
            town: "York",
            email: "rob@example.com"
        })
        .await
    })
    .await?;
    let expected = index_rows_on(&archive).await?;
    let clear = async || archive.table("blind_indexes").delete().await;

    clear().await?;
    sync(User::query().connection("archive")).await?;
    assert_eq!(index_rows_on(&archive).await?, expected);

    clear().await?;
    sync(&user).await?;
    assert_eq!(index_rows_on(&archive).await?, expected);

    clear().await?;
    db::using_connection("archive", async { sync(User::query()).await }).await?;
    assert_eq!(index_rows_on(&archive).await?, expected);

    assert_eq!(index_rows().await?, []);
    Ok(())
}

async fn an_unreadable_row_stops_the_sync() -> laravel::Result<()> {
    let connection = db::default_connection()?;
    create_tables(&connection).await?;
    connection
        .schema()
        .create("visits", |table| {
            table.id();
            table.text("address");
        })
        .await?;
    User::insert(row!([
        User {
            town: "York",
            email: "rob@example.com"
        },
        User {
            town: "York",
            email: "ann@example.com"
        },
    ]))
    .await?;
    db::table("users")
        .filter(col("id").eq(2))
        .update(values! { email: "ann@example.com" })
        .await?;

    let error = sync(User::query().order_by(User::id.asc())).await.unwrap_err();
    assert!(
        error
            .chain()
            .any(|error| error.downcast_ref() == Some(&OpenError::NotCiphertext)),
        "{error:?}"
    );
    assert!(index_rows().await?.iter().all(|row| row.indexable_id == 1));
    assert_eq!(index_rows().await?.len(), 2);

    // Without an index there is nothing to read, and nothing to do.
    db::table("visits").insert(values! { address: "192.0.2.1" }).await?;
    sync(Visit::query()).await?;
    Ok(())
}

async fn a_sync_can_join_a_transaction() -> laravel::Result<()> {
    create_tables(&db::default_connection()?).await?;

    let result = db::transaction(async |_| {
        User::insert(row!([User {
            town: "York",
            email: "rob@example.com"
        }]))
        .await?;
        // The future can go to another thread, as in a handler.
        fn is_send<T: Send>(future: T) -> T {
            future
        }
        is_send(sync(User::query())).await?;
        assert_eq!(index_rows().await?.len(), 2);
        Err::<(), _>(laravel::Error::msg("no"))
    })
    .await;

    assert_eq!(result.unwrap_err().to_string(), "no");
    assert_eq!(index_rows().await?, []);
    Ok(())
}

/// Otherwise an update could write its index rows first, and the sync those of the old values after them.
async fn a_sync_reads_the_current_row_and_locks_it() -> laravel::Result<()> {
    create_tables(&db::default_connection()?).await?;
    if db::default_connection()?.driver() == Driver::Sqlite {
        // It has one writer at a time, and the test has one connection.
        return Ok(());
    }
    let id = create!(User {
        town: "York",
        email: "rob@example.com"
    })
    .await?
    .id;
    let (has_read, has_saved, has_synced, has_looked) = (Notify::new(), Notify::new(), Notify::new(), Notify::new());

    let sync = db::transaction(async |_| {
        // From now on, MySQL shows this transaction the row as it is here.
        let user = User::find_or_fail(id).await?;
        has_read.notify_one();
        has_saved.notified().await;
        sync(&user).await?;
        has_synced.notify_one();
        has_looked.notified().await;
        Ok(())
    });
    let update = async {
        has_read.notified().await;
        db::transaction(async |_| {
            let mut user = User::find_or_fail(id).await?;
            update!(user {
                email: "robert@example.com"
            })
            .await
        })
        .await?;
        has_saved.notify_one();

        has_synced.notified().await;
        let free = User::query().filter(User::id.eq(id)).lock_for_update().skip_locked();
        let free = free.get().await?.len();
        has_looked.notify_one();
        Ok::<_, laravel::Error>(free)
    };
    let (sync, free) = tokio::join!(sync, update);
    sync?;
    assert_eq!(free?, 0);

    let rows = index().await?;
    assert_eq!(rows, index_of(id, &[("York", "robert@example.com", None)]).await?);
    Ok(())
}
