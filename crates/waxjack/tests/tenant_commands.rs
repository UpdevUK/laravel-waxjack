//! The commands for tables whose rows belong to tenants with keys of their own.
#![allow(clippy::unwrap_used, reason = "a failed unwrap fails the test")]
#![allow(missing_docs, reason = "the models are examples")]

mod support;

use std::sync::Arc;
use std::time::Duration;

use laravel::config::database::ConnectionConfig;
use laravel::db::{self, Driver, Values, col, values};
use laravel::model::model;
use laravel::str::{Ulid, Uuid};
use laravel::{Application, Enum};
use laravel_waxjack::engine::{Boring, KeyRing, RootKey, Suite};
use laravel_waxjack::{
    Ciphered, IndexedEnum, KeyType, TenantKeyProvider, Waxjack, WaxjackConfig, blind_indexes, for_tenant, key_ring,
};
use serde::{Deserialize, Serialize};
use tokio::sync::Notify;

use crate::support::commands::{run, set_app};
use crate::support::{index_rows, on_each_database};

#[model(hooks)]
#[derive(Waxjack)]
#[waxjack(tenant = "clinic")]
pub struct Patient {
    pub id: i64,
    pub clinic: Option<String>,
    #[serde(skip)]
    #[blind_index(name_index(fast))]
    pub name: Ciphered<String, PatientName>,
}

/// Its tenant is a number.
#[model(hooks)]
#[derive(Waxjack)]
#[waxjack(tenant = "account_id")]
pub struct Invoice {
    pub id: i64,
    pub account_id: i64,
    #[serde(skip)]
    pub text: Ciphered<String, InvoiceText>,
}

/// Nothing says which tenant its rows belong to.
#[model(hooks)]
#[derive(Waxjack)]
pub struct Letter {
    pub id: i64,
    #[serde(skip)]
    pub text: Ciphered<String, LetterText>,
}

/// Three models of one table, each with a tenant of another type.
macro_rules! things {
    ($($model:ident $marker:ident $tenant:literal $field:ident: $type:ty;)*) => {$(
        #[model(hooks, table = "things")]
        #[derive(Waxjack)]
        #[waxjack(tenant = $tenant)]
        pub struct $model {
            pub id: i64,
            pub $field: $type,
            #[serde(skip)]
            pub text: Ciphered<String, $marker>,
        }
    )*};
}

things! {
    Owned OwnedText "owner" owner: Uuid;
    Sorted SortedText "kind" kind: Option<Kind>;
    Marked MarkedText "internal" internal: bool;
}

/// Its tenant is an id in a text column.
#[model(hooks, table = "parcels")]
#[derive(Waxjack)]
#[waxjack(tenant = "sender")]
pub struct Sent {
    pub id: i64,
    pub sender: Ulid,
    #[serde(skip)]
    #[blind_index(text_index(fast))]
    pub text: Ciphered<String, SentText>,
}

#[model(hooks, table = "parcels")]
#[derive(Waxjack)]
#[waxjack(tenant = "receiver")]
pub struct Received {
    pub id: i64,
    pub receiver: Uuid,
    #[serde(skip)]
    #[blind_index(text_index(fast))]
    pub text: Ciphered<String, ReceivedText>,
}

/// Forgets to say whose the rows are.
#[model(hooks, table = "patients")]
#[derive(Waxjack)]
pub struct Visitor {
    pub id: i64,
    #[serde(skip)]
    pub name: Ciphered<String, VisitorName>,
}

#[derive(Enum, Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Private,
    Work,
}

impl IndexedEnum for Kind {}

/// Has a key for every tenant but `closed`. All of them had the same one before.
struct Clinics;

/// The key that all tenants had.
fn old_key() -> Suite {
    Suite::new(Arc::new(Boring), RootKey::parse(&"0f".repeat(32)).unwrap())
}

impl TenantKeyProvider for Clinics {
    async fn load(&self, tenant: &str) -> laravel::Result<KeyRing> {
        if tenant == "closed" {
            return Err(laravel::Error::msg("the vault knows no such clinic"));
        }
        let first = tenant.bytes().next().unwrap_or_default();
        let key = RootKey::parse(&format!("{first:02x}").repeat(32))?;

        Ok(KeyRing::new(Suite::new(Arc::new(Boring), key), [old_key()]))
    }
}

fn app(connection: ConnectionConfig) -> Application {
    let app = support::configure(connection)
        .with_config(|config, _| {
            config.section_mut::<WaxjackConfig>().use_tenant_provider(Clinics);
        })
        .create();
    set_app(&app);

    app
}

async fn create_tables() -> laravel::Result<()> {
    let connection = db::default_connection()?;
    connection
        .schema()
        .create("patients", |table| {
            table.id();
            table.string("clinic").nullable();
            table.text("name");
        })
        .await?;
    connection
        .schema()
        .create("invoices", |table| {
            table.id();
            table.big_integer("account_id");
            table.text("text");
        })
        .await?;
    connection
        .schema()
        .create("letters", |table| {
            table.id();
            table.text("text");
        })
        .await?;

    connection
        .schema()
        .create("blind_indexes", |table| blind_indexes(table, KeyType::Integer))
        .await
}

/// Adds patients as they were before their names were encrypted.
async fn insert<const N: usize>(patients: [(&str, &str); N]) -> laravel::Result<()> {
    let rows: Vec<Values> = patients
        .into_iter()
        .map(|(clinic, name)| values! { clinic: clinic, name: name })
        .collect();
    db::table("patients").insert(rows).await?;

    Ok(())
}

async fn stored() -> laravel::Result<Vec<(i64, Option<String>, String)>> {
    db::table("patients")
        .order_by(col("id"))
        .select(["id", "clinic", "name"])
        .get()
        .await
}

/// The names that a tenant can read, with a search for each of them.
async fn readable(tenant: &str) -> laravel::Result<Vec<String>> {
    for_tenant(tenant, async {
        let own = || Patient::query().filter(Patient::clinic.eq(tenant));
        let patients = own().order_by(Patient::id).get().await?;
        for patient in &patients {
            let found = Patient::name_index.get(own(), &*patient.name).await?;
            assert!(found.iter().any(|found| found.id == patient.id));
        }

        Ok(patients.iter().map(|patient| patient.name.to_string()).collect())
    })
    .await
}

on_each_database! {
    with crate::app;
    a_run_encrypts_the_rows_of_its_tenant
    a_check_looks_at_the_rows_of_its_tenant
    one_key_becomes_one_for_each_tenant
    rows_without_a_tenant_are_reported
    a_number_can_name_the_tenant
    a_whole_table_can_belong_to_a_tenant
    a_key_of_another_tenant_is_noticed
    a_tenant_is_not_mixed_up_with_one_in_other_case
    old_index_rows_of_other_tenants_are_kept
    a_missing_tenant_column_stops_the_run
    a_tenant_can_have_any_type_that_a_value_can_be_bound_to
    an_id_in_capital_letters_is_the_same_tenant
    a_row_that_goes_to_another_tenant_meanwhile_is_left_alone
}

async fn a_run_encrypts_the_rows_of_its_tenant() -> laravel::Result<()> {
    create_tables().await?;
    insert([("north", "Ann"), ("south", "Bob"), ("north", "Cid")]).await?;

    let text = run("encrypt Patient --tenant=north", 0).await;
    assert!(
        text.contains("`Patient`: 2 rows, 2 values encrypted, 2 index rows written"),
        "{text}"
    );
    assert!(
        text.contains("Tenant `north`: `Patient` is encrypted with the current key."),
        "{text}"
    );
    let rows = stored().await?;
    assert!(rows[0].2.starts_with("brng:") && rows[2].2.starts_with("brng:"));
    assert_eq!(rows[1].2, "Bob");
    assert_eq!(readable("north").await?, ["Ann", "Cid"]);

    // The rows of the first tenant say nothing about the key of the second.
    run("encrypt Patient --tenant=south", 0).await;
    assert_eq!(readable("south").await?, ["Bob"]);
    let after = stored().await?;
    assert_eq!((&after[0], &after[2]), (&rows[0], &rows[2]));
    assert_eq!(index_rows().await?.len(), 3);
    Ok(())
}

async fn a_check_looks_at_the_rows_of_its_tenant() -> laravel::Result<()> {
    create_tables().await?;
    insert([("north", "Ann"), ("south", "Bob")]).await?;
    run("encrypt Patient --tenant=north", 0).await;
    let before = (stored().await?, index_rows().await?);

    let text = run("check Patient --tenant=north", 0).await;
    let id = for_tenant("north", async { Ok(key_ring()?.current().key().id()) }).await?;
    assert!(
        text.contains(&format!(
            "Tenant `north`: `Patient` is encrypted with the current key (`{id}`)."
        )),
        "{text}"
    );
    let text = run("check Patient --tenant=south", 1).await;
    assert!(
        text.contains("`Patient`: 1 row, 1 value not encrypted, 1 index row missing"),
        "{text}"
    );
    assert_eq!((stored().await?, index_rows().await?), before);
    Ok(())
}

async fn one_key_becomes_one_for_each_tenant() -> laravel::Result<()> {
    create_tables().await?;
    let place = laravel_waxjack::engine::Place {
        table: "patients",
        column: "name",
    };
    let old = KeyRing::new(old_key(), []);
    let [ann, bob] = ["Ann", "Bob"].map(|name| old.seal(place, b"", name.as_bytes()).unwrap());
    insert([("north", &ann), ("south", &bob)]).await?;

    // Every tenant can read its rows before the run too.
    for tenant in ["north", "south"] {
        let names = for_tenant(tenant, Patient::query().filter(Patient::clinic.eq(tenant)).get()).await?;
        assert_eq!(names.len(), 1);
    }
    for tenant in ["north", "south"] {
        let text = run(&format!("encrypt Patient --tenant={tenant}"), 0).await;
        assert!(
            text.contains("`Patient`: 1 row, 1 value moved to the current key"),
            "{text}"
        );
    }
    let rows = stored().await?;
    assert!(rows.iter().all(|(_, _, name)| old.open(place, b"", name).is_err()));
    assert_eq!(readable("north").await?, ["Ann"]);
    assert_eq!(readable("south").await?, ["Bob"]);
    Ok(())
}

async fn rows_without_a_tenant_are_reported() -> laravel::Result<()> {
    create_tables().await?;
    insert([("north", "Ann")]).await?;
    let nobody: Vec<_> = ["Bob", "Cid"].map(|name| values! { name: name }).into();
    db::table("patients").insert(nobody).await?;

    for command in ["encrypt", "check"] {
        let text = run(&format!("{command} Patient --tenant=north"), 1).await;
        assert!(
            text.contains("`Patient`: left out 2 rows of no tenant, because the column for it is NULL or empty there"),
            "{text}"
        );
        assert!(!text.contains("is encrypted with the current key"), "{text}");
    }
    let rows = stored().await?;
    assert!(rows[0].2.starts_with("brng:"));
    assert_eq!((&*rows[1].2, &*rows[2].2), ("Bob", "Cid"));

    db::table("patients")
        .filter(col("id").eq(3))
        .update(values! { clinic: "south" })
        .await?;
    let text = run("check Patient --tenant=north", 1).await;
    assert!(text.contains("`Patient`: left out 1 row of no tenant"), "{text}");
    db::table("patients")
        .filter(col("id").eq(2))
        .update(values! { clinic: "" })
        .await?;
    let text = run("check Patient --tenant=north", 1).await;
    assert!(text.contains("`Patient`: left out 1 row of no tenant"), "{text}");
    Ok(())
}

async fn a_number_can_name_the_tenant() -> laravel::Result<()> {
    create_tables().await?;
    let rows: Vec<_> = [1_i64, 2, 1]
        .map(|account| values! { account_id: account, text: "Hello" })
        .into();
    db::table("invoices").insert(rows).await?;

    let text = run("encrypt Invoice --tenant=1", 0).await;
    assert!(text.contains("`Invoice`: 2 rows, 2 values encrypted"), "{text}");
    let invoices = for_tenant(1, Invoice::query().filter(Invoice::account_id.eq(1)).get()).await?;
    assert_eq!(
        invoices.iter().map(|invoice| &**invoice.text).collect::<Vec<_>>(),
        ["Hello"; 2]
    );
    for wrong in ["north", "01"] {
        let text = run(&format!("encrypt Invoice --tenant={wrong}"), 2).await;
        assert!(
            text.contains(&format!("no row of `Invoice` can belong to `{wrong}`")),
            "{text}"
        );
        assert_eq!(text.contains("There it would be `1`"), wrong == "01", "{text}");
    }
    Ok(())
}

async fn a_whole_table_can_belong_to_a_tenant() -> laravel::Result<()> {
    create_tables().await?;
    insert([("north", "Ann"), ("south", "Bob")]).await?;
    db::table("letters").insert(values! { text: "Hello" }).await?;

    let text = run("encrypt Letter --tenant=north", 2).await;
    assert!(text.contains("add `--whole-table`"), "{text}");
    let text = run("encrypt Visitor --tenant=north --whole-table", 2).await;
    assert!(
        text.contains("`Patient` says that the column `clinic` of `patients` names the tenant of a row"),
        "{text}"
    );
    assert!(
        text.contains("put `#[waxjack(tenant = \"clinic\")]` on `Visitor` too"),
        "{text}"
    );
    assert!(stored().await?.iter().all(|(_, _, name)| !name.starts_with("brng:")));
    // A column that says whose the rows are still counts.
    let text = run("encrypt Letter Patient --tenant=north --whole-table", 0).await;
    assert!(
        text.contains("Tenant `north`: `Letter` and `Patient` are encrypted with the current key."),
        "{text}"
    );
    let letters = for_tenant("north", Letter::all()).await?;
    assert_eq!(*letters[0].text, "Hello");
    assert_eq!(stored().await?[1].2, "Bob");
    run("check Letter --tenant=north --whole-table", 0).await;
    let text = run("check Letter --tenant=south --whole-table", 1).await;
    assert!(
        text.contains("no configured key of tenant `south` opens any of the encrypted values"),
        "{text}"
    );
    assert!(
        text.contains("let the `TenantKeyProvider` return the old one as a previous key of this tenant"),
        "{text}"
    );
    assert!(!text.contains("WAXJACK_PREVIOUS_KEYS"), "{text}");
    Ok(())
}

async fn a_key_of_another_tenant_is_noticed() -> laravel::Result<()> {
    create_tables().await?;
    insert([("north", "Ann"), ("north", "Bob")]).await?;
    run("encrypt Patient --tenant=north", 0).await;
    // Somebody gives the rows to another tenant with a query.
    db::table("patients").update(values! { clinic: "south" }).await?;
    insert([("south", "Cid")]).await?;
    let before = (stored().await?, index_rows().await?);

    let text = run("encrypt Patient --tenant=south", 1).await;
    assert!(
        text.contains("If the rows belong to another tenant, because a query has given them to this one"),
        "{text}"
    );
    assert!(text.contains("Nothing was changed."), "{text}");
    assert_eq!((stored().await?, index_rows().await?), before);

    // With one that can be read, the others are named.
    db::table("patients").filter(col("id").eq(1)).delete().await?;
    let place = laravel_waxjack::engine::Place {
        table: "patients",
        column: "name",
    };
    let dan = for_tenant("south", async { Ok(key_ring()?.seal(place, b"", b"Dan")?) }).await?;
    insert([("south", &dan)]).await?;
    let text = run("encrypt Patient --tenant=south", 1).await;
    assert!(
        text.contains("can't read `Patient.name` with the keys of tenant `south`"),
        "{text}"
    );
    assert!(text.contains("`Patient`: 3 rows, 1 value encrypted"), "{text}");
    Ok(())
}

/// To MySQL it's the same text, so it finds the rows of both.
async fn a_tenant_is_not_mixed_up_with_one_in_other_case() -> laravel::Result<()> {
    create_tables().await?;
    insert([("north", "Ann"), ("North", "Bob")]).await?;

    let driver = db::default_connection()?.driver();
    let is_same = matches!(driver, Driver::MySql | Driver::MariaDb);
    let text = run("encrypt Patient --tenant=north", u8::from(is_same)).await;
    assert_eq!(
        text.contains("this one belongs to tenant `North`, but the keys of tenant `north` are active"),
        is_same,
        "{text}"
    );
    let rows = stored().await?;
    assert!(rows[0].2.starts_with("brng:"));
    assert_eq!(rows[1].2, "Bob");
    assert_eq!(index_rows().await?.len(), 1);

    // The rows of the first one say nothing about the keys of the second.
    let others: Vec<_> = (0..60).map(|_| ("north", &*rows[0].2)).collect();
    let others: Vec<Values> = others
        .into_iter()
        .map(|(clinic, name)| values! { clinic: clinic, name: name })
        .collect();
    db::table("patients").insert(others).await?;
    let text = run("encrypt Patient --tenant=North", u8::from(is_same)).await;
    assert!(!text.contains("Nothing was changed"), "{text}");
    assert_eq!(readable("North").await.is_ok(), !is_same);
    assert!(stored().await?[1].2.starts_with("brng:"));

    // A wrong key is noticed too, however many rows of the first one are around.
    let place = laravel_waxjack::engine::Place {
        table: "patients",
        column: "name",
    };
    let closed = for_tenant("south", async { Ok(key_ring()?.seal(place, b"", b"Dan")?) }).await?;
    db::table("patients").delete().await?;
    let mut all = [("north", &*rows[0].2); 201];
    all[130] = ("North", &closed);
    insert(all).await?;
    let text = run("encrypt Patient --tenant=North", 1).await;
    assert!(text.contains("Nothing was changed"), "{text}");
    Ok(())
}

async fn old_index_rows_of_other_tenants_are_kept() -> laravel::Result<()> {
    create_tables().await?;
    insert([("north", "Ann"), ("south", "Bob"), ("north", "Cid")]).await?;
    let old: Vec<_> = [1_i64, 2, 3, 4]
        .map(|id| {
            values! {
                indexable_type: "member", indexable_id: id, name: "name_index", value: "0123", source: None::<String>,
            }
        })
        .into();
    db::table("blind_indexes").insert(old).await?;
    let old = async || -> laravel::Result<Vec<i64>> {
        let rows = index_rows().await?.into_iter();
        Ok(rows
            .filter(|row| row.indexable_type == "member")
            .map(|row| row.indexable_id)
            .collect())
    };

    let text = run("encrypt Patient --tenant=north --prune-morph=member", 0).await;
    // The fourth one belongs to no row.
    assert!(text.contains("`Patient`: deleted 3 index rows of `member`."), "{text}");
    assert_eq!(old().await?, [2]);
    let text = run("encrypt Patient --tenant=south --prune-morph=member", 0).await;
    assert!(text.contains("`Patient`: deleted 1 index row of `member`."), "{text}");
    assert!(old().await?.is_empty());
    assert_eq!(index_rows().await?.len(), 3);
    Ok(())
}

async fn a_missing_tenant_column_stops_the_run() -> laravel::Result<()> {
    create_tables().await?;
    insert([("north", "Ann")]).await?;
    let connection = db::default_connection()?;
    connection
        .schema()
        .alter("patients", |table| {
            table.drop_column("clinic");
        })
        .await?;

    let text = run("encrypt Patient --tenant=north", 1).await;
    assert!(
        text.contains("`patients` has no column `clinic`, which would say whose rows these are"),
        "{text}"
    );
    let names: Vec<String> = db::table("patients").pluck("name").await?;
    assert_eq!(names, ["Ann"]);
    Ok(())
}

async fn a_tenant_can_have_any_type_that_a_value_can_be_bound_to() -> laravel::Result<()> {
    let connection = db::default_connection()?;
    connection
        .schema()
        .create("things", |table| {
            table.id();
            table.uuid("owner");
            table.string("kind").nullable();
            table.boolean("internal");
            table.text("text");
        })
        .await?;
    let owners = [Uuid::from_u128(0xa1), Uuid::from_u128(0xb2)];
    let rows: Vec<_> = [(owners[0], Kind::Work, true), (owners[1], Kind::Private, false)]
        .map(|(owner, kind, internal)| values! { owner: owner, kind: kind, internal: internal, text: "Hello" })
        .into();

    let owner = owners[0].to_string();
    for (model, tenant, row) in [
        ("Owned", &*owner, 0),
        ("Sorted", "Work", 0),
        ("Marked", "1", 0),
        ("Marked", "0", 1),
    ] {
        db::table("things").delete().await?;
        db::table("things").insert(rows.clone()).await?;
        let text = run(&format!("encrypt {model} --tenant={tenant}"), 0).await;
        assert!(text.contains(&format!("`{model}`: 1 row, 1 value encrypted")), "{text}");
        let texts: Vec<String> = db::table("things").order_by(col("id")).pluck("text").await?;
        assert!(texts[row].starts_with("brng:"));
        assert_eq!(texts[1 - row], "Hello");
    }
    for (model, tenant, written) in [
        ("Owned", owner.to_uppercase(), &*owner),
        ("Marked", "true".to_owned(), "1"),
    ] {
        let text = run(&format!("encrypt {model} --tenant={tenant}"), 2).await;
        assert!(text.contains(&format!("There it would be `{written}`")), "{text}");
    }
    Ok(())
}

/// PHP or an import can have written them like this, and the models read both spellings.
async fn an_id_in_capital_letters_is_the_same_tenant() -> laravel::Result<()> {
    let connection = db::default_connection()?;
    connection
        .schema()
        .create("parcels", |table| {
            table.id();
            table.string("sender");
            table.string("receiver");
            table.text("text");
        })
        .await?;
    connection
        .schema()
        .create("blind_indexes", |table| blind_indexes(table, KeyType::Integer))
        .await?;
    let ulid = "01arz3ndektsv4rrffq69g5fav";
    let uuid = Uuid::from_u128(0xa1).to_string();
    let rows: Vec<_> = [
        (ulid.to_owned(), uuid.clone()),
        (ulid.to_uppercase(), uuid.to_uppercase()),
        (ulid.replace("01arz", "01brz"), Uuid::from_u128(0xb2).to_string()),
    ]
    .map(|(sender, receiver)| values! { sender: sender, receiver: receiver, text: "Hello" })
    .into();

    for (model, tenant) in [("Sent", ulid), ("Received", &uuid)] {
        db::table("parcels").delete().await?;
        db::table("parcels").insert(rows.clone()).await?;
        db::table("blind_indexes").delete().await?;
        let ids: Vec<i64> = db::table("parcels").order_by(col("id")).pluck("id").await?;
        let old: Vec<_> = ids
            .iter()
            .map(|id| {
                values! {
                    indexable_type: "letter", indexable_id: id, name: "text_index", value: "0123", source: None::<String>,
                }
            })
            .collect();
        db::table("blind_indexes").insert(old).await?;

        let text = run(&format!("check {model} --tenant={tenant}"), 1).await;
        assert!(
            text.contains(&format!("`{model}`: 2 rows, 2 values not encrypted")),
            "{text}"
        );
        let text = run(&format!("encrypt {model} --tenant={tenant} --prune-morph=letter"), 0).await;
        assert!(
            text.contains(&format!("`{model}`: 2 rows, 2 values encrypted")),
            "{text}"
        );
        assert!(text.contains("deleted 2 index rows of `letter`"), "{text}");
        run(&format!("check {model} --tenant={tenant}"), 0).await;
        let texts: Vec<String> = db::table("parcels").order_by(col("id")).pluck("text").await?;
        assert!(texts[0].starts_with("brng:") && texts[1].starts_with("brng:"));
        assert_eq!(texts[2], "Hello");
    }
    Ok(())
}

async fn a_row_that_goes_to_another_tenant_meanwhile_is_left_alone() -> laravel::Result<()> {
    create_tables().await?;
    insert([("north", "Ann")]).await?;
    let is_moved = Notify::new();

    let transaction = db::transaction(async |_| {
        db::table("patients").update(values! { clinic: "south" }).await?;
        is_moved.notify_one();
        // Time for the command to get to the row.
        tokio::time::sleep(Duration::from_millis(500)).await;
        Ok(())
    });
    let command = async {
        is_moved.notified().await;
        run("encrypt Patient --tenant=north", 0).await
    };
    let (moved, text) = tokio::join!(transaction, command);
    moved?;

    assert!(text.contains("`Patient`: 0 rows, nothing to do"), "{text}");
    assert_eq!(stored().await?, [(1, Some("south".to_owned()), "Ann".to_owned())]);
    assert!(index_rows().await?.is_empty());
    Ok(())
}

#[cfg(feature = "database-sqlite")]
#[tokio::test]
async fn a_run_needs_a_tenant_exactly_if_the_keys_do() -> laravel::Result<()> {
    app(support::sqlite())
        .scope(async || {
            create_tables().await?;
            insert([("north", "Ann")]).await?;
            let before = stored().await?;

            for command in ["encrypt", "check"] {
                for models in ["", " Patient", " Letter"] {
                    let text = run(&format!("{command}{models}"), 2).await;
                    assert!(text.contains("say whose rows this is about, with `--tenant`"), "{text}");
                }
                let text = run(&format!("{command} --tenant=north"), 2).await;
                assert!(text.contains("no row of `Invoice` can belong to `north`"), "{text}");
                let text = run(&format!("{command} --tenant=1"), 2).await;
                assert!(
                    text.contains("nothing says which rows of `Letter` belong to this tenant"),
                    "{text}"
                );
                run(&format!("{command} Letter --whole-table"), 2).await;
                run(&format!("{command} Patient --tenant=closed"), 1).await;
            }
            assert_eq!(stored().await?, before);
            Ok(())
        })
        .await
}
