//! Models whose rows belong to tenants with keys of their own.
#![allow(clippy::unwrap_used, reason = "a failed unwrap fails the test")]
#![allow(missing_docs, reason = "the models are examples")]

mod support;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use laravel::config::database::ConnectionConfig;
use laravel::db::{self, col};
use laravel::model::{Changes, Draft, Hooks, create, model, update};
use laravel::{Application, Enum};
use laravel_waxjack::engine::{Boring, KeyRing, RootKey, Suite};
use laravel_waxjack::{
    Ciphered, IndexedEnum, KeyType, TenantKeyProvider, Waxjack, WaxjackConfig, before_create, before_update,
    blind_indexes, for_tenant, secret, sync,
};

use serde::{Deserialize, Serialize};

use crate::support::{index_rows, on_each_database};

/// Its rows belong to an account.
#[model(hooks)]
#[derive(Waxjack)]
#[waxjack(tenant = "account_id")]
#[blind_index(name_and_town(columns(name, town), fast))]
pub struct Patient {
    pub id: i64,
    pub account_id: i64,
    pub town: Option<String>,
    #[serde(skip)]
    pub name: Option<Ciphered<String, PatientName>>,
}

/// Its text has no index, and is bound to the row and its account.
#[model(hooks)]
#[derive(Waxjack)]
#[waxjack(tenant = "account_id")]
pub struct Chart {
    pub id: i64,
    pub account_id: i64,
    pub page: i64,
    #[serde(skip)]
    #[encrypted(bind(account_id, page))]
    pub text: Option<Ciphered<String, ChartText>>,
    #[serde(skip)]
    pub remark: Option<Ciphered<String, ChartRemark>>,
}

/// Its tenant can be missing, and its hooks don't call those of the package.
#[model(hooks)]
#[derive(Waxjack)]
#[waxjack(tenant = "type", own_hooks)]
pub struct Letter {
    pub id: i64,
    #[column("letter_type")]
    pub r#type: Option<Kind>,
    #[serde(skip)]
    pub text: Ciphered<String, LetterText>,
}

impl Hooks for Letter {}

/// Its hooks do it right.
#[model(hooks, table = "letters")]
#[derive(Waxjack)]
#[waxjack(tenant = "type", own_hooks)]
pub struct Note {
    pub id: i64,
    #[column("letter_type")]
    pub r#type: Option<Kind>,
    #[serde(skip)]
    pub text: Ciphered<String, NoteText>,
}

impl Hooks for Note {
    async fn creating(draft: &mut Draft<Self>) -> laravel::Result<()> {
        before_create(draft)
    }

    async fn updating(&mut self, changes: &Changes<Self>) -> laravel::Result<()> {
        before_update(self, changes).await
    }
}

#[derive(Enum, Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Private,
    Work,
}

impl IndexedEnum for Kind {}

/// Has a key for every tenant.
struct Accounts;

impl TenantKeyProvider for Accounts {
    async fn load(&self, tenant: &str) -> laravel::Result<KeyRing> {
        let first = tenant.bytes().next().unwrap_or_default();
        let key = RootKey::parse(&format!("{first:02x}").repeat(32))?;

        Ok(KeyRing::new(Suite::new(Arc::new(Boring), key), []))
    }
}

fn app(connection: ConnectionConfig) -> Application {
    support::configure(connection)
        .with_config(|config, _| {
            config.section_mut::<WaxjackConfig>().use_tenant_provider(Accounts);
        })
        .create()
}

async fn create_tables() -> laravel::Result<()> {
    let connection = db::default_connection()?;
    connection
        .schema()
        .create("patients", |table| {
            table.id();
            table.big_integer("account_id");
            table.string("town").nullable();
            table.text("name").nullable();
        })
        .await?;
    connection
        .schema()
        .create("charts", |table| {
            table.id();
            table.big_integer("account_id");
            table.big_integer("page");
            table.text("text").nullable();
            table.text("remark").nullable();
        })
        .await?;
    connection
        .schema()
        .create("letters", |table| {
            table.id();
            table.string("letter_type").nullable();
            table.text("text");
        })
        .await?;

    connection
        .schema()
        .create("blind_indexes", |table| blind_indexes(table, KeyType::Integer))
        .await
}

async fn add(account: i64, name: &str) -> laravel::Result<Patient> {
    for_tenant(
        account,
        create!(Patient {
            account_id: account,
            name: secret(name)
        }),
    )
    .await
}

async fn add_chart(id: i64, account: i64) -> laravel::Result<Chart> {
    for_tenant(
        account,
        create!(Chart {
            id,
            account_id: account,
            page: 1,
            text: secret("Knee"),
            remark: secret("Call back")
        }),
    )
    .await
}

type Stored = (i64, i64, Option<String>, Option<String>);

async fn stored_charts() -> laravel::Result<Vec<Stored>> {
    db::table("charts")
        .order_by(col("id"))
        .select(["id", "account_id", "text", "remark"])
        .get()
        .await
}

async fn stored() -> laravel::Result<Vec<Stored>> {
    db::table("patients")
        .order_by(col("id"))
        .select(["id", "account_id", "town", "name"])
        .get()
        .await
}

#[track_caller]
fn assert_error<T>(result: laravel::Result<T>, parts: &[&str]) {
    let error = result.map(|_| ()).unwrap_err();
    let text = error.chain().map(ToString::to_string).collect::<Vec<_>>().join(": ");
    for part in parts {
        assert!(text.contains(part), "`{part}` is missing in: {text}");
    }
}

on_each_database! {
    with crate::app;
    a_row_is_created_for_its_own_tenant_only
    a_row_of_another_tenant_is_not_updated
    a_row_does_not_move_to_another_tenant
    an_assigned_tenant_does_not_count
    an_outdated_model_does_not_write_to_the_row_of_another_tenant
    an_update_without_an_encrypted_value_does_not_read_the_row
    a_row_of_another_tenant_can_be_deleted
    the_index_rows_of_another_tenant_are_left_alone
    a_missing_tenant_is_none
    hooks_that_forget_the_tenant_are_noticed
}

async fn a_row_is_created_for_its_own_tenant_only() -> laravel::Result<()> {
    create_tables().await?;
    add(1, "Ann").await?;
    let before = (stored().await?, index_rows().await?);

    let foreign = for_tenant(
        2,
        create!(Patient {
            account_id: 1,
            name: secret("Eve")
        }),
    )
    .await;
    assert_error(
        foreign,
        &[
            "`Patient.account_id` says which tenant a row belongs to",
            "this one belongs to tenant `1`, but the keys of tenant `2` are active",
            "Nothing was saved",
        ],
    );
    let missing = for_tenant(2, create!(Patient { name: secret("Eve") })).await;
    assert_error(missing, &["so a new row needs a value for it. Nothing was saved"]);
    let quiet = for_tenant(
        2,
        create!(Patient {
            account_id: 1,
            name: secret("Eve")
        })
        .quietly(),
    )
    .await;
    assert_error(quiet, &["keys of tenant `2` are active", "Nothing was saved"]);
    // Also without an encrypted value.
    assert_error(
        for_tenant(
            2,
            create!(Patient {
                account_id: 1,
                town: "York"
            }),
        )
        .await,
        &["Nothing was saved"],
    );
    assert_error(
        create!(Patient {
            account_id: 1,
            town: "York"
        })
        .await,
        &["none is active here"],
    );
    let untyped = Patient::first_or_create(col("account_id").eq(2), create!(Patient { name: secret("Eve") }));
    assert_error(
        for_tenant(2, untyped).await,
        &["condition without a type", "Nothing was saved"],
    );
    assert_eq!((stored().await?, index_rows().await?), before);

    let typed = Patient::first_or_create(Patient::account_id.eq(2), create!(Patient { name: secret("Eve") }));
    let eve = for_tenant(2, typed).await?;
    assert_eq!(eve.account_id, 2);
    Ok(())
}

async fn a_row_of_another_tenant_is_not_updated() -> laravel::Result<()> {
    create_tables().await?;
    let mut ann = add(1, "Ann").await?;
    let before = (stored().await?, index_rows().await?);

    let parts = &[
        "this one belongs to tenant `1`, but the keys of tenant `2` are active",
        "Nothing was saved",
    ];
    assert_error(for_tenant(2, update!(ann { name: secret("Eve") })).await, parts);
    assert_error(for_tenant(2, update!(ann { name: None })).await, parts);
    assert_error(for_tenant(2, update!(ann { town: "York" })).await, parts);
    // The row and its new tenant.
    assert_error(
        for_tenant(
            2,
            update!(ann {
                account_id: 2,
                name: secret("Eve")
            }),
        )
        .await,
        parts,
    );
    assert_error(update!(ann { town: "York" }).await, &["none is active here"]);
    assert_eq!((stored().await?, index_rows().await?), before);

    let mut ann = for_tenant(1, Patient::find_or_fail(ann.id)).await?;
    for_tenant(
        1,
        update!(ann {
            town: "York",
            name: secret("Anna")
        }),
    )
    .await?;
    let anna = for_tenant(1, Patient::name_and_town.first(Patient::query(), ("Anna", "York"))).await?;
    assert_eq!(anna.unwrap().id, ann.id);
    Ok(())
}

async fn a_row_does_not_move_to_another_tenant() -> laravel::Result<()> {
    create_tables().await?;
    let mut ann = add(1, "Ann").await?;
    let before = (stored().await?, index_rows().await?);

    assert_error(
        for_tenant(1, update!(ann { account_id: 2 })).await,
        &[
            "this update gives the row to tenant `2`, but its values have the keys of tenant `1`",
            "Create it anew for the other tenant, and delete this one. Nothing was saved",
        ],
    );
    assert_eq!((stored().await?, index_rows().await?), before);
    Ok(())
}

/// The framework doesn't save a field that was assigned before `update!`.
async fn an_assigned_tenant_does_not_count() -> laravel::Result<()> {
    create_tables().await?;
    let mut ann = add(1, "Ann").await?;
    let mut chart = add_chart(1, 1).await?;
    let before = (stored().await?, index_rows().await?, stored_charts().await?);

    let parts = &[
        "this one belongs to tenant `1`, but the keys of tenant `2` are active",
        "Nothing was saved",
    ];
    ann.account_id = 2;
    chart.account_id = 2;
    assert_error(for_tenant(2, update!(ann { name: secret("Eve") })).await, parts);
    assert_error(for_tenant(2, update!(ann { name: None })).await, parts);
    assert_error(for_tenant(2, update!(chart { remark: secret("Eve") })).await, parts);
    let bound = db::transaction(async |_| for_tenant(2, update!(chart { text: secret("Eve") })).await);
    assert_error(bound.await, parts);

    assert_eq!((stored().await?, index_rows().await?, stored_charts().await?), before);
    Ok(())
}

async fn an_outdated_model_does_not_write_to_the_row_of_another_tenant() -> laravel::Result<()> {
    create_tables().await?;
    let mut outdated = add_chart(1, 1).await?;
    for_tenant(1, async { Chart::find_or_fail(1).await?.delete().await }).await?;
    add_chart(1, 2).await?;
    let before = stored_charts().await?;

    let parts = &[
        "this one belongs to tenant `2`, but the keys of tenant `1` are active",
        "Nothing was saved",
    ];
    assert_error(for_tenant(1, update!(outdated { remark: secret("Eve") })).await, parts);
    assert_error(
        for_tenant(1, update!(outdated { remark: secret("Eve") }).quietly()).await,
        parts,
    );
    for quietly in [false, true] {
        let mut outdated = outdated.clone();
        let bound = db::transaction(async |_| {
            for_tenant(1, async {
                let update = update!(outdated { text: secret("Eve") });
                if quietly { update.quietly().await } else { update.await }
            })
            .await
        });
        assert_error(bound.await, parts);
    }
    assert_eq!(stored_charts().await?, before);

    // A row that is gone is left to the framework.
    let gone = for_tenant(2, Chart::find_or_fail(1)).await?;
    for_tenant(2, async { gone.clone().delete().await }).await?;
    let mut gone = gone;
    let _ = for_tenant(2, update!(gone { remark: secret("Eve") })).await;
    assert_eq!(stored_charts().await?, []);
    Ok(())
}

async fn an_update_without_an_encrypted_value_does_not_read_the_row() -> laravel::Result<()> {
    create_tables().await?;
    let mut chart = add_chart(1, 1).await?;
    let mut letter = for_tenant(
        "Work",
        create!(Note {
            r#type: Kind::Work,
            text: "Hello"
        }),
    )
    .await?;

    let queries = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&queries);
    db::listen(move |_| {
        counter.fetch_add(1, Ordering::Relaxed);
    });
    let sent = || queries.swap(0, Ordering::Relaxed);
    for_tenant(
        1,
        update!(chart {
            remark: secret("Call back")
        }),
    )
    .await?;
    for_tenant("Work", update!(letter { text: "Hello" })).await?;
    assert_eq!(sent(), 0, "the values are the same");
    for_tenant("Work", update!(letter { text: "Goodbye" })).await?;
    assert_eq!(sent(), 2, "the tenant is read, and the value is written");
    Ok(())
}

async fn a_row_of_another_tenant_can_be_deleted() -> laravel::Result<()> {
    create_tables().await?;
    let ann = add(1, "Ann").await?;
    let bob = add(1, "Bob").await?;

    for_tenant(2, async { ann.delete().await }).await?;
    bob.delete().await?;

    assert_eq!(stored().await?, []);
    assert_eq!(index_rows().await?, []);
    Ok(())
}

async fn the_index_rows_of_another_tenant_are_left_alone() -> laravel::Result<()> {
    create_tables().await?;
    // There is no value in this one that the wrong keys couldn't open. Only the hash would be wrong.
    let nobody = for_tenant(
        1,
        create!(Patient {
            account_id: 1,
            town: "York"
        }),
    )
    .await?;
    let before = index_rows().await?;
    assert_eq!(before.len(), 1);

    assert_error(
        for_tenant(2, sync(&nobody)).await,
        &["this one belongs to tenant `1`, but the keys of tenant `2` are active"],
    );
    assert_eq!(index_rows().await?, before);

    db::table("blind_indexes").delete().await?;
    for_tenant(1, sync(&nobody)).await?;
    assert_eq!(index_rows().await?, before);
    Ok(())
}

async fn a_missing_tenant_is_none() -> laravel::Result<()> {
    create_tables().await?;

    assert_error(
        for_tenant(
            "Work",
            create!(Note {
                r#type: None,
                text: "Hello"
            }),
        )
        .await,
        &[
            "`Note.letter_type`",
            "this one belongs to none, because the column is NULL",
        ],
    );
    let mut note = for_tenant(
        "Work",
        create!(Note {
            r#type: Kind::Work,
            text: "Hello"
        }),
    )
    .await?;
    assert_error(
        for_tenant("Work", update!(note { r#type: None })).await,
        &["this update gives the row to none, because the column is NULL"],
    );
    let letters: Vec<Option<String>> = db::table("letters").pluck("letter_type").await?;
    assert_eq!(letters, [Some("Work".to_owned())]);
    Ok(())
}

async fn hooks_that_forget_the_tenant_are_noticed() -> laravel::Result<()> {
    create_tables().await?;

    // The row is taken back, also if nothing rolls it back.
    let created = for_tenant(
        "Work",
        create!(Letter {
            r#type: Kind::Private,
            text: "Hello"
        }),
    );
    assert_error(
        created.await,
        &[
            "keys of tenant `Work`",
            "The `creating` hook of the model has to call `before_create(draft)`",
        ],
    );
    assert_eq!(db::table("letters").count().await?, 0);

    let mut letter = for_tenant(
        "Work",
        create!(Letter {
            r#type: Kind::Work,
            text: "Hello"
        }),
    )
    .await?;
    let updated = db::transaction(async |_| for_tenant("Work", update!(letter { r#type: Kind::Private })).await);
    assert_error(
        updated.await,
        &[
            "keys of tenant `Work`",
            "The row was saved",
            "The `updating` hook of the model has to call `before_update(self, changes).await`",
        ],
    );
    let kinds: Vec<Option<String>> = db::table("letters").pluck("letter_type").await?;
    assert_eq!(kinds, [Some("Work".to_owned())]);
    Ok(())
}

#[cfg(feature = "database-sqlite")]
#[tokio::test]
async fn an_application_with_one_key_does_not_start() {
    let error = support::app(support::sqlite()).boot().await.unwrap_err().to_string();

    assert!(error.contains("`#[waxjack(tenant = ..)]` on `"), "{error}");
    assert!(error.contains("`WaxjackConfig::use_tenant_provider`"), "{error}");
}
