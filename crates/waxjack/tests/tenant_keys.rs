//! Keys for each tenant: which ones apply where, and what happens without a tenant.
#![cfg(feature = "database-sqlite")]
#![allow(clippy::unwrap_used, reason = "a failed unwrap fails the test")]
#![allow(missing_docs, reason = "the models are examples")]

mod support;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use laravel::Application;
use laravel::config::database::ConnectionConfig;
use laravel::db::{self, Values, col, values};
use laravel::foundation::ApplicationBuilder;
use laravel::model::{create, model, update};
use laravel::task;
use laravel_waxjack::engine::{
    Backend, Boring, FieldKey, FipsAlgorithms, IndexError, IndexKey, KeyRing, Nacl, OpenError, Place, RootKey,
    SealError, SlowCost, Suite,
};
use laravel_waxjack::{
    Ciphered, Sealed, TenantKeyProvider, Waxjack, WaxjackConfig, active_tenant, blind_indexes, for_tenant, key_ring,
    secret, sync,
};

use zeroize::Zeroizing;

use crate::support::{IndexRow, index_rows, on_each_database};

#[model(hooks)]
#[derive(Waxjack)]
pub struct Patient {
    pub id: i64,
    pub clinic: String,
    #[serde(skip)]
    #[blind_index(name_index(lowercase))]
    pub name: Ciphered<String, PatientName>,
    #[serde(skip)]
    pub note: Option<Sealed<String, PatientNote>>,
}

/// Has a key for `north`, `south` and `east`. For other tenants it does something wrong.
struct Clinics;

/// A key made of one digit. It protects nothing.
fn key(digit: &str) -> laravel::Result<RootKey> {
    Ok(RootKey::parse(&digit.repeat(64))?)
}

impl TenantKeyProvider for Clinics {
    async fn load(&self, tenant: &str) -> laravel::Result<KeyRing> {
        // Two scopes that open at the same time take turns here.
        task::sleep(std::time::Duration::from_millis(2)).await;
        let boring = |digit| Ok::<_, laravel::Error>(Suite::new(Arc::new(Boring), key(digit)?));

        Ok(match tenant {
            "north" => KeyRing::new(boring("1")?, []),
            "south" => KeyRing::new(boring("2")?, []),
            "east" => KeyRing::new(Suite::new(Arc::new(FipsAlgorithms), key("3")?), []),
            "nacl" => KeyRing::new(Suite::new(Arc::new(Nacl), key("4")?), []),
            "once nacl" => KeyRing::new(boring("5")?, [Suite::new(Arc::new(Nacl), key("4")?)]),
            "north with shared indexes" => {
                KeyRing::new(boring("1")?, []).with_index_keys_of(&KeyRing::new(boring("9")?, []))
            }
            "south with shared indexes" => {
                KeyRing::new(boring("2")?, []).with_index_keys_of(&KeyRing::new(boring("9")?, []))
            }
            "north after the move" => {
                KeyRing::new(boring("1")?, []).with_index_keys_of(&KeyRing::new(boring("9")?, [boring("1")?]))
            }
            "own backend" => KeyRing::new(Suite::new(Arc::new(Own::CORRECT), key("6")?), []),
            "careless backend" => KeyRing::new(boring("7")?, [Suite::new(Arc::new(Own::CARELESS), key("6")?)]),
            _ => return Err(laravel::Error::msg("the vault knows no such clinic")),
        })
    }
}

fn app(connection: ConnectionConfig) -> Application {
    configure(connection).create()
}

fn configure(connection: ConnectionConfig) -> ApplicationBuilder {
    support::configure(connection)
        .with_env("WAXJACK_RETIRED_PREFIXES", "kms1:")
        .with_config(|config, _| {
            config.section_mut::<WaxjackConfig>().use_tenant_provider(Clinics);
        })
}

async fn create_tables() -> laravel::Result<()> {
    let connection = db::default_connection()?;
    connection
        .schema()
        .create("patients", |table| {
            table.id();
            table.string("clinic");
            table.text("name");
            table.text("note").nullable();
        })
        .await?;

    connection
        .schema()
        .create("blind_indexes", |table| {
            blind_indexes(table, laravel_waxjack::KeyType::Integer);
        })
        .await
}

async fn add(clinic: &str, name: &str) -> laravel::Result<Patient> {
    for_tenant(
        clinic,
        create!(Patient {
            clinic: clinic,
            name: name,
            note: secret("calm")
        }),
    )
    .await
}

/// What the table of the patients holds.
async fn stored() -> laravel::Result<Vec<(String, String, Option<String>)>> {
    db::table("patients")
        .order_by(col("id"))
        .select(["clinic", "name", "note"])
        .get()
        .await
}

/// The whole chain of an error.
fn text(error: &laravel::Error) -> String {
    error.chain().map(ToString::to_string).collect::<Vec<_>>().join(": ")
}

fn is_unauthentic(error: &laravel::Error) -> bool {
    error
        .chain()
        .any(|cause| cause.downcast_ref() == Some(&OpenError::NotAuthentic))
}

on_each_database! {
    with crate::app;
    each_tenant_has_its_own_keys
    nothing_works_without_a_tenant
    two_tenants_at_the_same_time_do_not_mix
    a_value_of_one_tenant_is_not_saved_for_another
    all_tenants_can_be_searched_with_shared_index_keys
    old_index_keys_belong_in_the_shared_ring
}

async fn each_tenant_has_its_own_keys() -> laravel::Result<()> {
    create_tables().await?;
    let ann = add("north", "Ann").await?;
    let bob = add("south", "Bob").await?;

    let found = for_tenant("north", Patient::find_or_fail(ann.id)).await?;
    assert_eq!(*found.name, "Ann");
    let error = for_tenant("north", Patient::find_or_fail(bob.id)).await.unwrap_err();
    assert!(is_unauthentic(&error));
    assert!(
        text(&error).contains("can't read `Patient.name` with the keys of tenant `north`"),
        "{}",
        text(&error)
    );

    let search = async |tenant, name| for_tenant(tenant, Patient::name_index.first(Patient::query(), name)).await;
    assert_eq!(search("north", "ann").await?.unwrap().id, ann.id);
    assert_eq!(search("south", "bob").await?.unwrap().id, bob.id);
    assert!(search("north", "bob").await?.is_none());

    // A list of all tenants has the values sealed, and opens each of them with the keys of its tenant.
    #[derive(db::FromRow)]
    struct Listed {
        clinic: String,
        name: Sealed<String, PatientName>,
    }
    let all: Vec<Listed> = for_tenant("north", db::table("patients").order_by(col("id")).get()).await?;
    let mut names = Vec::new();
    for Listed { clinic, name } in all {
        names.push(for_tenant(clinic, async { name.open() }).await?);
    }
    assert_eq!(names, ["Ann", "Bob"]);
    Ok(())
}

async fn nothing_works_without_a_tenant() -> laravel::Result<()> {
    create_tables().await?;
    let mut ann = add("north", "Ann").await?;
    let before = (stored().await?, index_rows().await?);

    let is_refused = |error: laravel::Error| {
        assert!(text(&error).contains("none is active here"), "{}", text(&error));
    };
    is_refused(key_ring().unwrap_err());
    is_refused(
        create!(Patient {
            clinic: "north",
            name: "Eve"
        })
        .await
        .unwrap_err(),
    );
    is_refused(update!(ann { name: "Eve" }).await.unwrap_err());
    is_refused(update!(Patient::query() { name: "Eve" }).await.unwrap_err());
    is_refused(Patient::all().await.unwrap_err());
    is_refused(Patient::name_index.matches("ann").await.unwrap_err());
    is_refused(Patient::name_index.first(Patient::query(), "ann").await.unwrap_err());
    is_refused(ann.note.as_ref().unwrap().open().unwrap_err());
    is_refused(sync(&ann).await.unwrap_err());
    is_refused(Ciphered::<_, PatientName>::new("Eve".to_owned()).unwrap_err());
    // A task that this one starts is outside too.
    let inside = for_tenant("north", async { Ok(task::spawn(async { key_ring() }).await?) }).await?;
    is_refused(inside.unwrap_err());
    let own = task::spawn(for_tenant("south", async { key_ring() })).await??;
    assert_eq!(own.current().key().id(), key("2")?.id());

    assert_eq!((stored().await?, index_rows().await?), before);
    Ok(())
}

async fn two_tenants_at_the_same_time_do_not_mix() -> laravel::Result<()> {
    create_tables().await?;
    let work = async |tenant: &str| -> laravel::Result<()> {
        for number in 0..5 {
            let name = format!("Ann {number}");
            for_tenant(tenant, async {
                let id = key_ring()?.current().key().id();
                task::sleep(std::time::Duration::from_millis(1)).await;
                let patient = create!(Patient {
                    clinic: tenant,
                    name: name.clone()
                })
                .await?;
                task::sleep(std::time::Duration::from_millis(1)).await;
                let found = Patient::name_index
                    .first(Patient::query().filter(Patient::clinic.eq(tenant)), &name)
                    .await?;
                assert_eq!(found.unwrap().id, patient.id);
                assert_eq!(key_ring()?.current().key().id(), id);
                Ok(())
            })
            .await?;
        }
        Ok(())
    };
    let (north, south, east) = task::join!(work("north"), work("south"), work("east"));
    north.and(south).and(east)?;

    for tenant in ["north", "south", "east"] {
        let patients = Patient::query().filter(Patient::clinic.eq(tenant)).get();
        assert_eq!(for_tenant(tenant, patients).await?.len(), 5);
    }
    Ok(())
}

async fn a_value_of_one_tenant_is_not_saved_for_another() -> laravel::Result<()> {
    create_tables().await?;
    let ann = add("north", "Ann").await?;
    let mut bob = add("south", "Bob").await?;
    let before = (stored().await?, index_rows().await?);

    let error = for_tenant(
        "south",
        create!(Patient {
            clinic: "south",
            name: ann.name.clone()
        }),
    )
    .await;
    let refused = |error: laravel::Error| {
        assert!(is_unauthentic(&error));
        assert!(
            text(&error).contains(
                "can't save a copy in `Patient.name`: it was encrypted with other keys than those of tenant `south`. Give \
                 the plain value"
            ),
            "{}",
            text(&error)
        );
    };
    refused(error.unwrap_err());
    let error = for_tenant("south", update!(bob { name: ann.name.clone() })).await;
    refused(error.unwrap_err());

    assert_eq!((stored().await?, index_rows().await?), before);
    // The plain value can go there.
    let copy = for_tenant(
        "south",
        create!(Patient {
            clinic: "south",
            name: ann.name.to_string()
        }),
    )
    .await?;
    assert_eq!(*for_tenant("south", Patient::find_or_fail(copy.id)).await?.name, "Ann");
    Ok(())
}

async fn all_tenants_can_be_searched_with_shared_index_keys() -> laravel::Result<()> {
    create_tables().await?;
    let mut ids = Vec::new();
    for clinic in ["north", "south"] {
        let tenant = format!("{clinic} with shared indexes");
        ids.push(
            for_tenant(
                tenant,
                create!(Patient {
                    clinic: clinic,
                    name: "Ann"
                }),
            )
            .await?
            .id,
        );
    }
    // With keys of its own, this one isn't found.
    add("south", "Ann").await?;

    let values: Vec<_> = index_rows()
        .await?
        .into_iter()
        .map(|IndexRow { value, .. }| value)
        .collect();
    assert_eq!(values[0], values[1]);
    assert_ne!(values[0], values[2]);
    let found: Vec<i64> = for_tenant("north with shared indexes", async {
        let is_it = Patient::name_index.matches("ann").await?;
        Patient::query()
            .filter(is_it)
            .order_by(Patient::id)
            .pluck(Patient::id)
            .await
    })
    .await?;
    assert_eq!(found, ids);

    // The rows of the others can't be decrypted. With a filter for the tenant they are left out before that.
    let query = Patient::query().filter(Patient::clinic.eq("south"));
    let ann = for_tenant("south with shared indexes", Patient::name_index.get(query, "ann")).await?;
    assert_eq!(ann.len(), 1);
    assert_eq!(ann[0].id, ids[1]);
    Ok(())
}

/// The row is moved to keys of its tenant, and on the way the indexes to keys that all tenants share.
async fn old_index_keys_belong_in_the_shared_ring() -> laravel::Result<()> {
    create_tables().await?;
    let ann = add("north", "Ann").await?;

    let search = async |tenant| {
        let found = for_tenant(tenant, Patient::name_index.first(Patient::query(), "ann")).await?;
        Ok::<_, laravel::Error>(found.map(|found| found.id))
    };
    // The values can be read either way.
    for tenant in ["north with shared indexes", "north after the move"] {
        assert_eq!(*for_tenant(tenant, Patient::find_or_fail(ann.id)).await?.name, "Ann");
    }
    assert_eq!(search("north with shared indexes").await?, None);
    assert_eq!(search("north after the move").await?, Some(ann.id));
    Ok(())
}

/// Whose keys are active while the rows are read doesn't matter, also if a column isn't encrypted yet.
#[tokio::test]
async fn a_list_of_all_tenants_opens_plaintext_too() -> laravel::Result<()> {
    #[derive(db::FromRow)]
    struct Listed {
        clinic: String,
        name: Sealed<String, PatientName>,
    }

    configure(support::sqlite())
        .with_env("WAXJACK_PLAINTEXT_COLUMNS", "patients.name,patients.note")
        .create()
        .scope(async || {
            create_tables().await?;
            add("north", "Ann").await?;
            let bob: Values = values! { clinic: "south", name: "Bob", note: "calm" };
            db::table("patients").insert(bob).await?;

            let all: Vec<Listed> = for_tenant("north", db::table("patients").order_by(col("id")).get()).await?;
            let mut names = Vec::new();
            for Listed { clinic, name } in all {
                names.push(for_tenant(clinic, async { name.open() }).await?);
            }
            assert_eq!(names, ["Ann", "Bob"]);

            // A copy gets the keys of the tenant that saves it.
            let bob = for_tenant("north", Patient::find_or_fail(2)).await?;
            let copy = for_tenant(
                "south",
                create!(Patient {
                    clinic: "south",
                    name: bob.name.clone(),
                    note: bob.note.clone()
                }),
            )
            .await?;
            for_tenant("south", async {
                let copy = Patient::find_or_fail(copy.id).await?;
                assert_eq!((&**copy.name, &*copy.note.unwrap().open()?), ("Bob", "calm"));
                Ok(())
            })
            .await?;
            assert!(stored().await?[2].1.starts_with("brng:"));
            Ok(())
        })
        .await
}

#[tokio::test]
async fn code_can_ask_for_the_active_tenant() -> laravel::Result<()> {
    app(support::sqlite())
        .scope(async || {
            assert_eq!(active_tenant(), None);
            let tenant = for_tenant("north", async { Ok(active_tenant()) }).await?;
            assert_eq!(tenant.as_deref(), Some("north"));
            assert_eq!(active_tenant(), None);
            Ok(())
        })
        .await
}

const EMAIL: Place<'_> = Place {
    table: "users",
    column: "email",
};

#[tokio::test]
async fn a_scope_inside_another_one_takes_its_place() -> laravel::Result<()> {
    let id = || Ok::<_, laravel::Error>(key_ring()?.current().key().id());

    app(support::sqlite())
        .scope(async || {
            let ids = for_tenant("north", async {
                let inner = for_tenant("south", async { id() }).await?;
                Ok([inner, id()?])
            });

            assert_eq!(ids.await?, [key("2")?.id(), key("1")?.id()]);
            assert!(key_ring().is_err());
            Ok(())
        })
        .await
}

#[tokio::test]
async fn a_scope_without_usable_keys_does_not_start() -> laravel::Result<()> {
    app(support::sqlite())
        .scope(async || {
            for (tenant, reason) in [
                ("nacl", "need the backend `boring` or `fips`"),
                ("once nacl", "need the backend `boring` or `fips`"),
                ("west", "the vault knows no such clinic"),
                ("careless backend", "the custom backend can't be used"),
                ("careless backend", "the custom backend can't be used"),
            ] {
                let error = for_tenant::<()>(tenant, async { panic!("the work of `{tenant}` runs") });
                let error = text(&error.await.unwrap_err());
                assert!(error.contains(reason), "{error}");
                assert!(
                    error.contains(&format!("can't use the keys of tenant `{tenant}`")),
                    "{error}"
                );
            }
            let error = for_tenant("", async { key_ring() }).await.unwrap_err();
            assert!(text(&error).contains("is empty"), "{}", text(&error));
            Ok(())
        })
        .await
}

#[tokio::test]
async fn the_keys_of_one_application_do_not_depend_on_the_tenant() -> laravel::Result<()> {
    support::app(support::sqlite())
        .scope(async || {
            let error = for_tenant("north", async { key_ring() }).await.unwrap_err();
            assert!(
                text(&error).contains("`WaxjackConfig::use_tenant_provider`"),
                "{}",
                text(&error)
            );
            Ok(())
        })
        .await
}

#[tokio::test]
async fn the_keys_of_a_tenant_know_the_retired_prefixes() -> laravel::Result<()> {
    app(support::sqlite())
        .scope(async || {
            let ring = for_tenant("north", async { key_ring() }).await?;
            assert!(ring.prefixes().contains(&"kms1:"));
            Ok(())
        })
        .await
}

#[tokio::test]
async fn a_backend_of_the_application_is_checked_once() -> laravel::Result<()> {
    app(support::sqlite())
        .scope(async || {
            let sealed = async || {
                let sealed = for_tenant("own backend", async { Ok(key_ring()?.seal(EMAIL, b"", b"rob")?) }).await?;
                Ok::<_, laravel::Error>((sealed, SEALED.swap(0, Ordering::Relaxed)))
            };

            let (text, count) = sealed().await?;
            assert!(text.starts_with("own1:"), "{text}");
            assert!(count > 1, "it wasn't checked");
            assert_eq!(sealed().await?.1, 1);
            Ok(())
        })
        .await
}

/// How many values [`Own`] has encrypted.
static SEALED: AtomicUsize = AtomicUsize::new(0);

/// The `boring` cipher under another prefix. It can forget to look at what a value is bound to.
struct Own {
    prefix: &'static str,
    checks_the_row: bool,
}

impl Own {
    const CORRECT: Self = Self {
        prefix: "own1:",
        checks_the_row: true,
    };
    const CARELESS: Self = Self {
        prefix: "own2:",
        checks_the_row: false,
    };

    fn bound_to<'a>(&self, aad: &'a [u8]) -> &'a [u8] {
        if self.checks_the_row { aad } else { b"" }
    }
}

impl Backend for Own {
    fn prefix(&self) -> &'static str {
        self.prefix
    }

    fn seal(&self, key: &FieldKey, aad: &[u8], plaintext: &[u8]) -> Result<String, SealError> {
        SEALED.fetch_add(1, Ordering::Relaxed);
        Boring.seal(key, self.bound_to(aad), plaintext)
    }

    fn open(&self, key: &FieldKey, aad: &[u8], body: &str) -> Result<Zeroizing<Vec<u8>>, OpenError> {
        Boring.open(key, self.bound_to(aad), body)
    }

    fn index_fast(&self, key: &IndexKey, input: &[u8], bits: u16) -> Result<Zeroizing<Vec<u8>>, IndexError> {
        Boring.index_fast(key, input, bits)
    }

    fn index_slow(
        &self,
        key: &IndexKey,
        input: &[u8],
        bits: u16,
        cost: SlowCost,
    ) -> Result<Zeroizing<Vec<u8>>, IndexError> {
        Boring.index_slow(key, input, bits, cost)
    }

    fn commits_to_key(&self) -> bool {
        true
    }
}
