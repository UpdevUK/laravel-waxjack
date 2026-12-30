//! Encrypted columns, on each database. The tests look at what the database holds, not only at what a model returns.
#![allow(clippy::unwrap_used, reason = "a failed unwrap fails the test")]
#![allow(missing_docs, reason = "the models are examples")]

mod support;

use std::borrow::Cow;
use std::sync::Arc;

use laravel::db::{self, FromRow, col};
use laravel::model::{Faker, Fill, IntoCreate, create, factory, model, row, update};
use laravel::validation::Sometimes;
use laravel_waxjack::engine::{Boring, KeyRing, OpenError, Place, RootKey, Suite};
use laravel_waxjack::{Ciphered, Sealed, Waxjack, key_ring, secret};

support::on_each_database! {
    every_type_is_stored_encrypted_and_read_back
    null_stays_null
    a_sealed_value_opens_on_request
    a_nullable_column_takes_a_secret
    every_way_to_write_encrypts
    a_value_that_looks_like_a_ciphertext_is_encrypted
    a_partial_update_keeps_what_the_form_leaves_out
    an_untyped_condition_can_not_store_plaintext
    a_condition_can_store_null
    an_unreadable_column_is_named
    a_column_that_is_not_text_is_named
    a_value_of_a_previous_key_is_replaced_when_it_is_set
    a_renamed_table_and_column_keep_their_keys
}

#[model(hooks)]
#[derive(Waxjack)]
pub struct User {
    pub id: i64,
    pub name: String,
    #[serde(skip)]
    pub email: Ciphered<String, UserEmail>,
    #[serde(skip)]
    pub token: Sealed<Vec<u8>, UserToken>,
    #[serde(skip)]
    pub age: Option<Ciphered<i64, UserAge>>,
    #[serde(skip)]
    pub weight: Option<Ciphered<f64, UserWeight>>,
    #[serde(skip)]
    pub is_vip: Option<Ciphered<bool, UserIsVip>>,
    #[serde(skip)]
    pub note: Option<Sealed<String, UserNote>>,
}

#[factory(User)]
pub struct UserFactory;

impl UserFactory {
    fn definition(fake: &mut Faker) -> impl IntoCreate<User> {
        create!(User {
            name: fake.name(),
            email: "factory@example.com",
            token: vec![1, 2, 3],
        })
    }
}

#[derive(Fill)]
#[fills(User)]
struct Registration {
    name: String,
    email: String,
    token: Vec<u8>,
    #[fill(skip)]
    note: Option<String>,
}

/// The table and the column had other names when their values were encrypted.
#[model(table = "users", hooks)]
#[derive(Waxjack)]
#[waxjack(table = "members")]
pub struct Member {
    pub id: i64,
    #[serde(skip)]
    #[encrypted(column = "mail")]
    pub email: Ciphered<String, MemberEmail>,
}

#[derive(FromRow)]
struct Listed {
    name: String,
    email: Sealed<String, UserEmail>,
}

async fn create_users() -> laravel::Result<()> {
    db::default_connection()?
        .schema()
        .create("users", |table| {
            table.id();
            table.string("name").unique();
            for column in ["email", "token", "age", "weight", "is_vip", "note"] {
                table.text(column).nullable();
            }
        })
        .await
}

async fn stored(id: i64, column: &str) -> laravel::Result<Option<String>> {
    let value = db::table("users")
        .filter(col("id").eq(id))
        .value::<Option<String>>(column)
        .await?;

    Ok(value.flatten())
}

/// Decrypts what the database holds without the help of a model.
async fn opened(id: i64, column: &str) -> laravel::Result<Vec<u8>> {
    let text = stored(id, column).await?.unwrap();
    assert!(text.starts_with("nacl:"), "{column}: {text}");
    let place = Place { table: "users", column };

    Ok(key_ring()?.open(place, b"", &text)?.bytes.to_vec())
}

async fn every_type_is_stored_encrypted_and_read_back() -> laravel::Result<()> {
    create_users().await?;
    let user = create!(User {
        name: "Rob",
        email: "Rób 🔑",
        token: vec![0, 255, 10],
        age: secret(-42),
        weight: secret(81.25),
        is_vip: secret(true),
        note: secret(""),
    })
    .await?;
    assert_eq!(*user.email, "Rób 🔑");

    assert_eq!(opened(user.id, "email").await?, "Rób 🔑".as_bytes());
    assert_eq!(opened(user.id, "token").await?, [0, 255, 10]);
    assert_eq!(opened(user.id, "age").await?, (-42_i64).to_le_bytes());
    assert_eq!(opened(user.id, "weight").await?, 81.25_f64.to_le_bytes());
    assert_eq!(opened(user.id, "is_vip").await?, [2]);
    assert_eq!(opened(user.id, "note").await?, b"");

    let user = User::find(user.id).await?.unwrap();
    assert_eq!(*user.email, "Rób 🔑");
    assert_eq!(user.token.open()?, [0, 255, 10]);
    assert_eq!(user.age.as_deref(), Some(&-42));
    assert_eq!(user.weight.as_deref(), Some(&81.25));
    assert_eq!(user.is_vip.as_deref(), Some(&true));
    assert_eq!(user.note.unwrap().open()?, "");
    assert!(!user.email.uses_previous_key());
    Ok(())
}

async fn null_stays_null() -> laravel::Result<()> {
    create_users().await?;
    let user = create!(User {
        name: "Rob",
        email: "r",
        token: vec![],
        age: None,
        note: secret(None::<String>)
    })
    .await?;
    for column in ["age", "weight", "is_vip", "note"] {
        assert_eq!(stored(user.id, column).await?, None, "{column}");
    }

    let mut user = User::find(user.id).await?.unwrap();
    assert!(user.age.is_none() && user.weight.is_none() && user.is_vip.is_none() && user.note.is_none());

    update!(user { age: secret(1) }).await?;
    assert!(stored(user.id, "age").await?.is_some());
    update!(user { age: None }).await?;
    assert_eq!(stored(user.id, "age").await?, None);
    Ok(())
}

async fn a_sealed_value_opens_on_request() -> laravel::Result<()> {
    create_users().await?;
    let user = User::factory().create().await?;
    create!(User {
        name: "Damaged",
        email: "d@example.com",
        token: vec![]
    })
    .await?;
    db::table("users")
        .filter(col("name").eq("Damaged"))
        .update(db::values! { email: "nacl:damaged" })
        .await?;

    // The damaged value doesn't matter to a list that never opens it.
    let users: Vec<Listed> = db::table("users")
        .select(["name", "email"])
        .order_by(col("id").asc())
        .get()
        .await?;
    assert_eq!(users[0].name, user.name);
    assert_eq!(users[0].email.open()?, "factory@example.com");
    assert!(users[1].email.open().is_err());
    Ok(())
}

async fn a_nullable_column_takes_a_secret() -> laravel::Result<()> {
    create_users().await?;
    let mut user = User::factory().create().await?;

    let (owned, borrowed) = (Some("owned".to_owned()), Some("borrowed"));
    update!(user { note: secret(&owned) }).await?;
    assert_eq!(opened(user.id, "note").await?, b"owned");
    update!(user { note: secret(borrowed) }).await?;
    assert_eq!(opened(user.id, "note").await?, b"borrowed");
    update!(user {
        note: secret(owned),
        email: secret("a column that isn't nullable takes one too")
    })
    .await?;
    assert_eq!(opened(user.id, "note").await?, b"owned");
    assert!(user.email.starts_with("a column"));

    let (text, bytes): (Cow<'_, str>, &[u8]) = (Cow::Borrowed("text"), &[1, 2]);
    update!(user {
        email: text.clone(),
        note: secret(text),
        token: bytes
    })
    .await?;
    assert_eq!(opened(user.id, "email").await?, b"text");
    assert_eq!(opened(user.id, "note").await?, b"text");
    assert_eq!(opened(user.id, "token").await?, [1, 2]);
    Ok(())
}

async fn every_way_to_write_encrypts() -> laravel::Result<()> {
    create_users().await?;
    let id = async |name: &str| {
        let id = User::query().filter(User::name.eq(name)).value(User::id).await?;
        Ok::<_, laravel::Error>(id.unwrap())
    };

    let made = User::factory().create().await?;
    assert_eq!(opened(made.id, "email").await?, b"factory@example.com");

    let input = Registration {
        name: "filled".into(),
        email: "filled@example.com".into(),
        token: vec![9],
        note: Some("a form can't fill it by itself".into()),
    };
    let mut filled = create!(User {
        note: secret(&input.note),
        ..&input
    })
    .await?;
    assert_eq!(opened(filled.id, "note").await?, b"a form can't fill it by itself");
    assert_eq!(opened(filled.id, "email").await?, b"filled@example.com");
    assert_eq!(opened(filled.id, "token").await?, [9]);

    update!(filled {
        email: "updated@example.com"
    })
    .await?;
    assert_eq!(*filled.email, "updated@example.com");
    assert_eq!(opened(filled.id, "email").await?, b"updated@example.com");
    update!(filled {
        email: "quiet@example.com"
    })
    .quietly()
    .await?;
    assert_eq!(opened(filled.id, "email").await?, b"quiet@example.com");

    User::insert(row!([
        User {
            name: "one",
            email: "one@example.com",
            token: vec![1]
        },
        User {
            name: "two",
            email: "two@example.com",
            token: vec![2]
        },
    ]))
    .await?;
    assert_eq!(opened(id("one").await?, "email").await?, b"one@example.com");
    assert_eq!(opened(id("two").await?, "token").await?, [2]);

    let rows = row!([
        User {
            name: "one",
            email: "changed@example.com",
            token: vec![1]
        },
        User {
            name: "three",
            email: "three@example.com",
            token: vec![3]
        },
    ]);
    User::upsert(rows, [User::name], [User::email]).await?;
    assert_eq!(opened(id("one").await?, "email").await?, b"changed@example.com");
    assert_eq!(opened(id("three").await?, "email").await?, b"three@example.com");

    let read = User::find(made.id).await?.unwrap();
    let copy = create!(User {
        name: "copy",
        ..read.replicate()
    })
    .await?;
    assert_eq!(opened(copy.id, "email").await?, b"factory@example.com");
    assert_eq!(opened(copy.id, "token").await?, [1, 2, 3]);
    update!(User::query().filter(User::name.eq("copy")) { email: &filled.email, token: &filled.token }).await?;
    assert_eq!(opened(copy.id, "email").await?, b"quiet@example.com");
    assert_eq!(opened(copy.id, "token").await?, [9]);
    let filled = User::find(filled.id).await?.unwrap();
    update!(User::query().filter(User::name.eq("copy")) { email: read.email }).await?;
    assert_eq!(opened(copy.id, "email").await?, b"factory@example.com");
    assert_eq!(*filled.email, "quiet@example.com");

    update!(User::query().filter(User::name.eq("two")) { email: "query@example.com", age: secret(7) }).await?;
    assert_eq!(opened(id("two").await?, "email").await?, b"query@example.com");
    assert_eq!(opened(id("two").await?, "age").await?, 7_i64.to_le_bytes());
    assert_eq!(opened(id("one").await?, "email").await?, b"changed@example.com");
    Ok(())
}

async fn a_value_that_looks_like_a_ciphertext_is_encrypted() -> laravel::Result<()> {
    create_users().await?;
    let mut user = User::factory().create().await?;
    let stored: String = db::table("users").value("email").await?.unwrap();

    update!(user { email: &stored }).await?;

    assert_eq!(opened(user.id, "email").await?, stored.as_bytes());
    assert_eq!(*User::find_or_fail(user.id).await?.email, stored);
    Ok(())
}

/// As the documentation of `secret` has it.
async fn a_partial_update_keeps_what_the_form_leaves_out() -> laravel::Result<()> {
    #[derive(Fill)]
    #[fills(User)]
    struct Form {
        name: Sometimes<String>,
        #[fill(skip)]
        note: Sometimes<Option<String>>,
    }

    create_users().await?;
    let mut user = User::factory().create().await?;
    for (note, expected) in [
        (Sometimes::Present(Some("calm".to_owned())), Some("calm")),
        (Sometimes::Missing, Some("calm")),
        (Sometimes::Present(None), None),
    ] {
        let form = Form {
            name: Sometimes::Missing,
            note,
        };
        let mut update = user.update().fill(&form);
        if let Some(note) = form.note.present() {
            update = update.note(secret(note));
        }
        update.await?;

        user.refresh().await?;
        let note = user.note.as_ref().map(|note| note.open()).transpose()?;
        assert_eq!(note.as_deref(), expected);
    }
    Ok(())
}

async fn an_untyped_condition_can_not_store_plaintext() -> laravel::Result<()> {
    create_users().await?;
    let email = User::first_or_create(
        col("email").eq("plain@example.com"),
        create!(User {
            name: "Rob",
            token: vec![]
        }),
    )
    .await;
    let note = User::first_or_create(
        User::name.eq("Rob") & col("users.note").eq("plain"),
        create!(User {
            email: "rob@example.com",
            token: vec![]
        }),
    )
    .await;
    for (column, result) in [("email", email), ("note", note)] {
        let message = result.unwrap_err().to_string();
        assert!(
            message.contains(&format!("`User.{column}` can't be encrypted")),
            "{message}"
        );
        assert!(!message.contains("plain"), "{message}");
    }
    assert_eq!(db::table("users").count().await?, 0);

    // `create!` replaces what the condition says about the column. Other columns are no problem.
    let condition = col("name").eq("Rob") & col("email").eq("plain@example.com");
    let user = User::first_or_create(
        condition,
        create!(User {
            email: "rob@example.com",
            token: vec![]
        }),
    )
    .await?;
    assert_eq!(opened(user.id, "email").await?, b"rob@example.com");
    Ok(())
}

async fn a_condition_can_store_null() -> laravel::Result<()> {
    create_users().await?;
    let values = || {
        create!(User {
            email: "rob@example.com",
            token: vec![]
        })
    };

    let error = User::first_or_create(User::name.eq("Rob") & User::note.is_null(), values())
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("For NULL, write `User::note.eq(None)`"), "{error}");
    assert_eq!(User::query().count().await?, 0);

    for _ in 0..2 {
        let user = User::first_or_create(User::name.eq("Rob") & User::note.eq(None), values()).await?;
        assert!(user.note.is_none());
        assert_eq!(User::query().count().await?, 1);
    }
    Ok(())
}

async fn an_unreadable_column_is_named() -> laravel::Result<()> {
    create_users().await?;
    let user = User::factory().create().await?;
    let sealed = stored(user.id, "email").await?.unwrap();
    let last = sealed.len() - 5;
    let changed = if &sealed[last..=last] == "A" { "B" } else { "A" };
    let changed = format!("{}{changed}{}", &sealed[..last], &sealed[last + 1..]);

    for (text, wanted) in [
        (changed.as_str(), OpenError::NotAuthentic),
        ("plain@example.com", OpenError::NotCiphertext),
    ] {
        db::table("users").update(db::values! { email: text }).await?;
        let error = User::find(user.id).await.unwrap_err();
        assert!(format!("{error:#}").contains("can't read `User.email`"), "{error:#}");
        assert!(
            error.chain().any(|cause| cause.downcast_ref() == Some(&wanted)),
            "{text}: {error:?}"
        );
        assert!(!format!("{error:?} {error:#}").contains("plain@example.com"));
    }
    Ok(())
}

async fn a_column_that_is_not_text_is_named() -> laravel::Result<()> {
    db::default_connection()?
        .schema()
        .create("users", |table| {
            table.id();
            table.big_integer("email");
        })
        .await?;
    db::table("users").insert(db::values! { email: 42 }).await?;

    let error = Member::query().first().await.unwrap_err();
    let message = format!("{error:#}");
    assert!(
        message.contains("can't read `Member.email`: an encrypted column must be a text column"),
        "{message}"
    );
    Ok(())
}

async fn a_value_of_a_previous_key_is_replaced_when_it_is_set() -> laravel::Result<()> {
    create_users().await?;
    let old = KeyRing::new(Suite::new(Arc::new(Boring), RootKey::parse(support::PREVIOUS_KEY)?), []);
    let seal = |column, value: &[u8]| old.seal(Place { table: "users", column }, b"", value);
    let row = db::values! { name: "Old", email: seal("email", b"old@example.com")?, token: seal("token", b"")? };
    db::table("users").insert(row).await?;

    let mut user = User::query().first().await?.unwrap();
    assert_eq!(*user.email, "old@example.com");
    assert!(user.email.uses_previous_key());
    assert!(user.email.clone().uses_previous_key());

    update!(user {
        email: "new@example.com"
    })
    .await?;
    assert!(!user.email.uses_previous_key());
    assert_eq!(opened(user.id, "email").await?, b"new@example.com");
    Ok(())
}

async fn a_renamed_table_and_column_keep_their_keys() -> laravel::Result<()> {
    create_users().await?;
    let place = Place {
        table: "members",
        column: "mail",
    };
    let sealed = key_ring()?.seal(place, b"", b"old@example.com")?;
    let token = key_ring()?.seal(place, b"", b"")?;
    let old = db::values! { name: "Old", email: sealed, token: token };
    db::table("users").insert(old).await?;

    let mut member = Member::query().first().await?.unwrap();
    assert_eq!(*member.email, "old@example.com");
    update!(member {
        email: "new@example.com"
    })
    .await?;
    let text = stored(member.id, "email").await?.unwrap();
    assert_eq!(&**key_ring()?.open(place, b"", &text)?.bytes, b"new@example.com");
    Ok(())
}

#[tokio::test]
async fn nothing_that_can_be_printed_shows_a_value() -> laravel::Result<()> {
    support::app(support::sqlite())
        .scope(async || {
            create_users().await?;
            let user = create!(User {
                name: "Rob",
                email: "hidden@example.com",
                token: b"hidden".to_vec(),
                age: secret(271_828),
            })
            .await?;

            let printed = format!(
                "{user:?} {:?} {:?}",
                secret("hidden"),
                secret("hidden").for_row("hidden")
            );
            assert!(
                printed.contains("Ciphered(..)") && printed.contains("Sealed(..)"),
                "{printed}"
            );
            let sent = serde_json::to_string(&user)?;
            assert!(sent.contains("Rob"), "{sent}");
            for hidden in ["hidden", "271828", "nacl:"] {
                assert!(!printed.contains(hidden) && !sent.contains(hidden), "{printed} {sent}");
            }
            Ok(())
        })
        .await
}
