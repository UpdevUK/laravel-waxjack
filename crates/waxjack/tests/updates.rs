//! What an update writes, and what it leaves alone.
#![allow(clippy::unwrap_used, reason = "a failed unwrap fails the test")]
#![allow(missing_docs, reason = "the models are examples")]

mod support;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use laravel::db::{self, col, values};
use laravel::event;
use laravel::model::{Updated, create, model, update};
use laravel_waxjack::engine::{Boring, KeyRing, OpenError, Place, RootKey, Suite};
use laravel_waxjack::{Ciphered, KeyType, Sealed, Waxjack, blind_indexes, secret};
use support::index_rows;

support::on_each_database! {
    an_equal_value_is_no_change
    a_new_value_is_a_change
    an_equal_value_moves_from_a_previous_key_to_the_current_one
    a_copied_value_gets_a_ciphertext_of_its_own
    an_unreadable_value_can_be_replaced_but_not_copied
    index_rows_follow_a_new_key
    an_update_of_a_deleted_row_writes_nothing
}

#[model(hooks)]
#[derive(Waxjack)]
pub struct User {
    pub id: i64,
    pub name: String,
    #[serde(skip)]
    #[blind_index(email_index(fast))]
    pub email: Ciphered<String, UserEmail>,
    #[serde(skip)]
    #[blind_index(token_index(fast))]
    pub token: Sealed<String, UserToken>,
    #[serde(skip)]
    pub phone: Option<Sealed<String, UserPhone>>,
    #[serde(skip)]
    pub weight: Option<Ciphered<f64, UserWeight>>,
}

const ENCRYPTED: [&str; 4] = ["email", "token", "phone", "weight"];

async fn create_tables() -> laravel::Result<()> {
    let connection = db::default_connection()?;
    connection
        .schema()
        .create("users", |table| {
            table.id();
            table.string("name");
            for column in ENCRYPTED {
                table.text(column).nullable();
            }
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
        token: "a token",
        phone: secret("01632 960001"),
        weight: secret(f64::NAN),
    })
    .await
}

/// The encrypted columns as the database holds them.
async fn stored(id: i64) -> laravel::Result<[Option<String>; 4]> {
    let mut stored = [const { None }; 4];
    for (text, column) in stored.iter_mut().zip(ENCRYPTED) {
        let texts = db::table("users").filter(col("id").eq(id)).pluck(column).await?;
        *text = texts.into_iter().next().unwrap();
    }

    Ok(stored)
}

/// Counts the queries that run from now on.
fn count_queries() -> Arc<AtomicUsize> {
    let count = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&count);
    db::listen(move |_| {
        counted.fetch_add(1, Ordering::Relaxed);
    });

    count
}

async fn an_equal_value_is_no_change() -> laravel::Result<()> {
    create_tables().await?;
    let mut user = create_user().await?;
    let (before, index) = (stored(user.id).await?, index_rows().await?);

    let queries = count_queries();
    update!(user {
        email: "rob@example.com",
        token: "a token",
        phone: secret("01632 960001"),
        weight: secret(f64::NAN),
    })
    .await?;
    assert_eq!(queries.load(Ordering::Relaxed), 0);

    let events = event::fake();
    update!(user {
        name: "Robert",
        email: "rob@example.com",
        token: "a token",
        phone: secret("01632 960001"),
        weight: secret(f64::NAN),
    })
    .await?;
    events.assert_dispatched_where::<Updated<User>>(|event| event.changes.columns().eq(["name"]));
    drop(events);

    assert_eq!(stored(user.id).await?, before);
    assert_eq!(index_rows().await?, index);
    Ok(())
}

async fn a_new_value_is_a_change() -> laravel::Result<()> {
    create_tables().await?;
    let mut user = create_user().await?;
    let before = stored(user.id).await?;

    let events = event::fake();
    update!(user {
        email: "robert@example.com",
        token: "a token",
        phone: None,
        weight: secret(80.5),
    })
    .await?;
    events.assert_dispatched_where::<Updated<User>>(|event| {
        event.changes.columns().eq(["email", "phone", "weight"])
            && **event.changes.old(User::email) == "rob@example.com"
            && **event.changes.new(User::email) == "robert@example.com"
    });
    drop(events);

    let after = stored(user.id).await?;
    assert_ne!(after[0], before[0]);
    assert_eq!(after[1], before[1]);
    assert_eq!(after[2], None);
    let user = User::find(user.id).await?.unwrap();
    assert_eq!(*user.email, "robert@example.com");
    assert_eq!(user.weight.as_deref(), Some(&80.5));

    let mut user = user;
    update!(user {
        phone: secret("01632 960002")
    })
    .await?;
    let user = User::find(user.id).await?.unwrap();
    assert_eq!(user.phone.unwrap().open()?, "01632 960002");
    Ok(())
}

async fn an_equal_value_moves_from_a_previous_key_to_the_current_one() -> laravel::Result<()> {
    create_tables().await?;
    let old = KeyRing::new(Suite::new(Arc::new(Boring), RootKey::parse(support::PREVIOUS_KEY)?), []);
    let seal = |column, value: &[u8]| old.seal(Place { table: "users", column }, b"", value);
    let row = values! { name: "Old", email: seal("email", b"old@example.com")?, token: seal("token", b"a token")? };
    db::table("users").insert(row).await?;
    let mut user = User::query().first().await?.unwrap();

    update!(user {
        email: "old@example.com",
        token: "a token"
    })
    .await?;
    let [email, token, ..] = stored(user.id).await?;
    assert!(email.unwrap().starts_with("nacl:"));
    assert!(token.unwrap().starts_with("nacl:"));
    assert!(!user.email.uses_previous_key());

    // Now it's an equal value like any other.
    let before = stored(user.id).await?;
    update!(user {
        email: "old@example.com",
        token: "a token"
    })
    .await?;
    assert_eq!(stored(user.id).await?, before);
    Ok(())
}

async fn a_copied_value_gets_a_ciphertext_of_its_own() -> laravel::Result<()> {
    create_tables().await?;
    let user = create_user().await?;
    let mut other = create!(User {
        name: "Ann",
        email: "ann@example.com",
        token: "another token"
    })
    .await?;

    update!(other {
        email: user.email.clone(),
        token: user.token.clone(),
        phone: user.phone.clone()
    })
    .await?;
    let (ours, theirs) = (stored(user.id).await?, stored(other.id).await?);
    for (column, (ours, theirs)) in ENCRYPTED.into_iter().zip(ours.iter().zip(&theirs)).take(3) {
        assert_ne!(ours, theirs, "{column}");
    }
    let other = User::find(other.id).await?.unwrap();
    assert!(other.email == user.email);
    assert_eq!(other.token.open()?, "a token");
    assert_eq!(other.phone.unwrap().open()?, "01632 960001");
    Ok(())
}

async fn an_unreadable_value_can_be_replaced_but_not_copied() -> laravel::Result<()> {
    create_tables().await?;
    let user = create_user().await?;
    let mut other = create_user().await?;
    db::table("users")
        .filter(col("id").eq(user.id))
        .update(values! { token: "a token without encryption" })
        .await?;
    let mut user = User::find(user.id).await?.unwrap();

    // Otherwise the plaintext would get into the other row.
    let error = update!(other {
        token: user.token.clone()
    })
    .await
    .unwrap_err();
    assert!(
        error
            .chain()
            .any(|error| error.downcast_ref() == Some(&OpenError::NotCiphertext)),
        "{error:?}"
    );
    assert_eq!(User::find(other.id).await?.unwrap().token.open()?, "a token");

    update!(user {
        token: other.token.clone()
    })
    .await?;
    assert_eq!(User::find(user.id).await?.unwrap().token.open()?, "a token");
    let tokens: Vec<String> = db::table("users").pluck("token").await?;
    assert_ne!(tokens[0], tokens[1]);

    update!(user { token: "a new token" }).await?;
    assert_eq!(User::find(user.id).await?.unwrap().token.open()?, "a new token");
    Ok(())
}

/// The framework reports such an update as a success.
async fn an_update_of_a_deleted_row_writes_nothing() -> laravel::Result<()> {
    create_tables().await?;
    let user = create_user().await?;
    let mut copy = user.clone();
    user.delete().await?;

    update!(copy {
        email: "robert@example.com"
    })
    .await?;

    assert_eq!(index_rows().await?, []);
    Ok(())
}

async fn index_rows_follow_a_new_key() -> laravel::Result<()> {
    create_tables().await?;
    let mut user = create_user().await?;
    let other = create_user().await?;
    let before = index_rows().await?;
    assert_eq!(before.len(), 4);

    update!(user { id: other.id + 1 }).await?;

    let after = index_rows().await?;
    assert_eq!(after.len(), 4);
    // The rows of the other user come first now.
    assert_eq!(after[..2], before[2..]);
    for (after, before) in after[2..].iter().zip(&before[..2]) {
        assert_eq!(after.indexable_id, user.id);
        assert_eq!((&after.name, &after.value), (&before.name, &before.value));
    }
    Ok(())
}
