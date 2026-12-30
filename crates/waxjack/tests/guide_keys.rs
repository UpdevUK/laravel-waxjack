//! The part of the guide's application whose keys come from a provider of its own. See `guide.rs`.
#![allow(clippy::unwrap_used, reason = "a failed unwrap fails the test")]
#![allow(missing_docs, missing_debug_implementations, reason = "the types are examples")]

mod support;

use std::sync::Arc;

use laravel::Application;
use laravel::db;
use laravel::model::{create, model};
use laravel_waxjack::engine::{Boring, KeyRing, Nacl, RootKey, Suite};
use laravel_waxjack::{
    Ciphered, KeyProvider, TenantKeyProvider, Waxjack, WaxjackConfig, WaxjackServiceProvider, for_tenant,
};

pub struct Vault;

impl Vault {
    async fn read(&self, name: &str) -> laravel::Result<String> {
        Ok(format!("{:02x}", name.len()).repeat(32))
    }
}

impl KeyProvider for Vault {
    async fn load(&self) -> laravel::Result<KeyRing> {
        let key = RootKey::parse(&self.read("waxjack").await?)?;

        Ok(KeyRing::new(Suite::new(Arc::new(Nacl), key), []))
    }
}

impl TenantKeyProvider for Vault {
    async fn load(&self, tenant: &str) -> laravel::Result<KeyRing> {
        let key = RootKey::parse(&self.read(tenant).await?)?;

        Ok(KeyRing::new(Suite::new(Arc::new(Boring), key), []))
    }
}

#[model(hooks)]
#[derive(Waxjack)]
#[waxjack(tenant = "clinic")]
pub struct Note {
    pub id: i64,
    pub clinic: String,
    #[serde(skip)]
    pub text: Ciphered<String, NoteText>,
}

pub async fn read(clinic: &str) -> laravel::Result<Vec<String>> {
    let notes = for_tenant(clinic, async {
        Note::query().filter(Note::clinic.eq(clinic)).get().await
    })
    .await?;

    Ok(notes.into_iter().map(|note| note.text.to_string()).collect())
}

fn app() -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_config(|config, _| {
            config.database.default = "app".into();
            config.database.add_connection("app", support::sqlite());
        })
        .with_providers(|providers| {
            providers.add(WaxjackServiceProvider);
        })
        .with_config(|config, _| {
            config.section_mut::<WaxjackConfig>().use_tenant_provider(Vault);
        })
        .create()
}

#[laravel::test(app = app)]
async fn each_clinic_reads_its_notes() -> laravel::Result<()> {
    db::default_connection()?
        .schema()
        .create("notes", |table| {
            table.id();
            table.string("clinic");
            table.text("text");
        })
        .await?;
    for clinic in ["north", "southwest"] {
        for_tenant(clinic, async {
            create!(Note {
                clinic: clinic,
                text: format!("from {clinic}")
            })
            .await
        })
        .await?;
    }

    assert_eq!(read("north").await?, ["from north"]);
    assert_eq!(read("southwest").await?, ["from southwest"]);
    assert!(Note::query().get().await.is_err());
    Ok(())
}

#[laravel::test]
async fn one_key_can_come_from_the_provider() -> laravel::Result<()> {
    let ring = KeyProvider::load(&Vault).await?;

    let expected = RootKey::parse(&Vault.read("waxjack").await?)?;
    assert_eq!(ring.current().key().id(), expected.id());
    Ok(())
}
