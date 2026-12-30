use std::any::{Any, TypeId};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use laravel::ErrorContext;
use laravel::config::app::App;
use zeroize::Zeroizing;

use crate::commands::is_making_a_key;
use crate::engine::{
    Backend, BackendFault, Boring, FipsAlgorithms, KeyError, KeyRing, Nacl, RootKey, Suite, check_backend, is_prefix,
};
use crate::{BackendName, KeyFileFormat, ProviderName, WaxjackConfig, slow, tenant};

/// The keys of the running application, with the cipher of each. If they depend on the tenant, these are the keys of the
/// one that [`for_tenant`](crate::for_tenant) names.
///
/// The columns and commands of this package use them. Call this only to encrypt something that isn't in a column.
///
/// ```no_run
/// use laravel_waxjack::engine::Place;
///
/// # fn seal() -> laravel::Result<String> {
/// let place = Place { table: "exports", column: "token" };
/// let text = laravel_waxjack::key_ring()?.seal(place, b"", b"a secret")?;
/// # Ok(text)
/// # }
/// ```
///
/// # Errors
///
/// If `WAXJACK_KEY` is missing or malformed, if the application doesn't have
/// [`WaxjackServiceProvider`](crate::WaxjackServiceProvider), if a service provider that comes before it asks for
/// the keys, or if they depend on the tenant and none is active.
///
/// # Panics
///
/// Outside the application, as [`laravel::config()`] does. A task started with `tokio::spawn` is outside, and one
/// started with [`laravel::task::spawn`] isn't.
pub fn key_ring() -> laravel::Result<Arc<KeyRing>> {
    let config = laravel::config();
    let keys = config.get::<Keys>().ok_or(SetupError::NoServiceProvider)?;

    match keys.loaded()? {
        Loaded::ForAll(ring) => ring.clone(),
        Loaded::ForEachTenant(_) => tenant::ring(),
    }
}

/// Asks the application's provider for the keys of a tenant.
pub(crate) async fn load_for_tenant(tenant: &str) -> laravel::Result<Arc<KeyRing>> {
    let config = laravel::config();
    let keys = config.get::<Keys>().ok_or(SetupError::NoServiceProvider)?;
    let Loaded::ForEachTenant(keys) = keys.loaded()? else {
        return Err(SetupError::SameForAllTenants.into());
    };
    if tenant.is_empty() {
        return Err(SetupError::NamelessTenant.into());
    }

    let ring = keys.load(tenant, config.section()).await;
    ring.with_context(|| format!("can't use the keys of tenant `{tenant}`"))
}

/// The keys, once the application has started. They are in the configuration because reading a column isn't async, so
/// it can't ask the service container.
#[derive(Default)]
pub(crate) struct Keys(OnceLock<Loaded>);

enum Loaded {
    ForAll(laravel::Result<Arc<KeyRing>>),
    ForEachTenant(TenantKeys),
}

impl Keys {
    pub(crate) async fn load(&self, config: &WaxjackConfig, app: &App) -> laravel::Result<()> {
        // Mistakes that stop the application come first, so that a missing key doesn't hide them.
        config.check()?;
        let loaded = if let Some(provider) = config.tenant_provider() {
            Loaded::ForEachTenant(TenantKeys::new(provider))
        } else {
            Loaded::ForAll(match config.load_key_ring(app).await {
                Ok(ring) => Ok(Arc::new(ring)),
                // The key that a file or a provider doesn't have yet can come from this command.
                Err(error) if is_making_a_key() => Err(error),
                Err(error) if error.downcast_ref().is_some_and(SetupError::can_wait) => {
                    laravel::report(error.clone());
                    Err(error)
                }
                Err(error) => return Err(error),
            })
        };
        // An application starts once.
        let _ = self.0.set(loaded);

        Ok(())
    }

    fn loaded(&self) -> Result<&Loaded, SetupError> {
        self.0.get().ok_or(SetupError::NotLoaded)
    }
}

/// Where the keys of the tenants come from.
struct TenantKeys {
    provider: Arc<dyn DynTenantKeyProvider>,
    /// The custom backends that have passed their check, which takes a while. A provider can make a new one for each
    /// tenant, so this has their types and prefixes.
    checked: Mutex<HashSet<(TypeId, &'static str)>>,
}

impl TenantKeys {
    fn new(provider: Arc<dyn DynTenantKeyProvider>) -> Self {
        Self {
            provider,
            checked: Mutex::default(),
        }
    }

    async fn load(&self, tenant: &str, config: &WaxjackConfig) -> laravel::Result<Arc<KeyRing>> {
        let ring = self.provider.load(tenant).await?;
        if !ring.commits_to_keys() {
            return Err(SetupError::OpensWithOtherKeys.into());
        }
        for backend in ring.custom_backends() {
            self.check(backend).await?;
        }

        config.finish(ring).map(Arc::new)
    }

    async fn check(&self, backend: &Arc<dyn Backend>) -> laravel::Result<()> {
        let any: &dyn Any = &**backend;
        let kind = (any.type_id(), backend.prefix());
        let checked = || self.checked.lock().unwrap_or_else(PoisonError::into_inner);
        if checked().contains(&kind) {
            return Ok(());
        }

        let backend = Arc::clone(backend);
        slow::run(move || check_backend(&*backend))
            .await?
            .map_err(SetupError::CustomBackend)?;
        checked().insert(kind);

        Ok(())
    }
}

/// Gives the application its keys, for example from a vault or a key management service.
///
/// If each tenant has keys of its own, implement [`TenantKeyProvider`] instead.
///
/// Pass one to [`WaxjackConfig::use_provider`]. The application asks it once, while it starts, and doesn't start if
/// it fails. A new key therefore needs a restart. `WAXJACK_BACKEND` and the settings for previous keys don't apply to
/// the ring, but `WAXJACK_RETIRED_PREFIXES` does. The application doesn't start either if a backend of its own in the
/// ring fails [`check_backend`](crate::engine::check_backend).
///
/// ```
/// use std::sync::Arc;
///
/// use laravel_waxjack::KeyProvider;
/// use laravel_waxjack::engine::{KeyRing, Nacl, RootKey, Suite};
///
/// struct Vault;
///
/// impl Vault {
///     async fn read(&self, name: &str) -> laravel::Result<String> {
///         // ...
/// #       Ok("4e1c44f87b4cdf21808762970b356891db180a9dd9850e7baf2a79ff3ab8a2fc".to_owned())
///     }
/// }
///
/// impl KeyProvider for Vault {
///     async fn load(&self) -> laravel::Result<KeyRing> {
///         let key = RootKey::parse(&self.read("waxjack").await?)?;
///
///         Ok(KeyRing::new(Suite::new(Arc::new(Nacl), key), []))
///     }
/// }
/// ```
pub trait KeyProvider: Send + Sync + 'static {
    /// Returns the current key and the previous ones.
    ///
    /// The application waits for it however long it takes, and so does each command. Give requests a timeout.
    fn load(&self) -> impl Future<Output = laravel::Result<KeyRing>> + Send;
}

/// Gives the application keys for each tenant, so that the key of one tells nothing about the data of the others.
///
/// Pass one to [`WaxjackConfig::use_tenant_provider`]. From then on, everything that encrypts, decrypts or searches
/// has to run inside [`for_tenant`](crate::for_tenant), which asks the provider for the keys.
///
/// It's asked each time a scope opens, and nothing keeps the keys afterwards. So a new key needs no restart, and a tenant
/// whose keys are gone can't be read any more. If the keys come over the network, let the provider keep them for a while.
///
/// ```
/// use std::sync::Arc;
///
/// use laravel::Application;
/// use laravel_waxjack::engine::{Boring, KeyRing, RootKey, Suite};
/// use laravel_waxjack::{WaxjackConfig, TenantKeyProvider};
///
/// struct Vault;
///
/// impl Vault {
///     async fn read(&self, name: &str) -> laravel::Result<String> {
///         // ...
/// #       Ok("4e1c44f87b4cdf21808762970b356891db180a9dd9850e7baf2a79ff3ab8a2fc".to_owned())
///     }
/// }
///
/// impl TenantKeyProvider for Vault {
///     async fn load(&self, tenant: &str) -> laravel::Result<KeyRing> {
///         let key = RootKey::parse(&self.read(&format!("tenants/{tenant}")).await?)?;
///
///         Ok(KeyRing::new(Suite::new(Arc::new(Boring), key), []))
///     }
/// }
///
/// Application::configure().with_config(|config, _| {
///     config.section_mut::<WaxjackConfig>().use_tenant_provider(Vault);
/// });
/// ```
///
/// # The backend
///
/// The keys have to be for [`Boring`] or [`FipsAlgorithms`]. With [`Nacl`], somebody who chooses the keys of two tenants
/// can make a ciphertext that both of them can open, with a different value for each. So a ring with such a key is
/// refused, also with a previous one.
///
/// A backend of your own is checked when a tenant uses it for the first time, but only once for each type and prefix. So
/// if two values of one type encrypt differently, they need different prefixes.
///
/// # From one key to many
///
/// An application that had one key for all tenants can move to this one step at a time:
///
/// 1. If its backend is `nacl`, run `laravel waxjack:generate-key --rotate`, set `WAXJACK_BACKEND=boring`, and run
///    `laravel waxjack:encrypt`.
/// 2. In one release, add the provider, name the [tenant column](crate::for_tenant#rows-of-several-tenants-in-one-table)
///    on each model whose table has rows of several tenants, and open a scope wherever encrypted columns are used. The
///    provider gives each tenant a new key, and the old one as a previous key.
/// 3. Run `laravel waxjack:encrypt --tenant=..` and `laravel waxjack:check --tenant=..` for every tenant that the
///    tables have rows of. When all of them succeed, take the old key out of the provider, and keep it with the backups
///    that need it.
///
/// Until then, the old key opens the rows of all tenants, as it did before. So a query without a filter for the tenant
/// can return those of others.
///
/// If several instances of the application run at the same time, one without the release can't read what a new key has
/// encrypted. So let the provider return the old key as the current one at first, and the new one as a previous key. When
/// all instances have the release, swap the two.
///
/// # Searching all tenants at once
///
/// The blind indexes depend on the keys too, so a search finds the rows of the active tenant only. An index with less than
/// 64 bits can also find one of another tenant by chance, which can't be decrypted. So give its searches and rules a filter
/// for the tenant.
///
/// If all tenants log in on the same page, a search has to find any of them, because the email address tells which tenant
/// it is. Then let all of them have the index keys of one ring, with [`KeyRing::with_index_keys_of`]. In PHP this is the
/// static tenant of a `StaticBlindIndexKeyProviderInterface`:
///
/// ```
/// # use std::sync::Arc;
/// # use laravel::db;
/// # use laravel::model::model;
/// # use laravel_waxjack::engine::{Boring, KeyRing, RootKey, Suite};
/// # use laravel_waxjack::{Ciphered, TenantKeyProvider, Waxjack, for_tenant};
/// # struct Vault;
/// # impl Vault {
/// #     async fn read(&self, tenant: &str) -> laravel::Result<KeyRing> {
/// #         Ok(KeyRing::new(Suite::new(Arc::new(Boring), RootKey::generate()?), []))
/// #     }
/// # }
/// # #[model(hooks)]
/// # #[derive(Waxjack)]
/// # pub struct User {
/// #     pub id: i64,
/// #     pub clinic: String,
/// #     #[serde(skip)] #[blind_index(email_index)] pub email: Ciphered<String, UserEmail>,
/// # }
/// impl TenantKeyProvider for Vault {
///     async fn load(&self, tenant: &str) -> laravel::Result<KeyRing> {
///         let ring = self.read(tenant).await?;
///
///         Ok(ring.with_index_keys_of(&self.read("indexes").await?))
///     }
/// }
///
/// # async fn find(email: &str) -> laravel::Result<Option<User>> {
/// // This doesn't read the address, so it doesn't matter which tenant the row belongs to.
/// let clinic: Option<String> = for_tenant("indexes", async {
///     let is_it = User::email_index.matches(email).await?;
///     db::table("users").filter(is_it).value("clinic").await
/// })
/// .await?;
/// let Some(clinic) = clinic else {
///     return Ok(None);
/// };
///
/// for_tenant(&clinic, async {
///     let users = User::query().filter(User::clinic.eq(&clinic));
///     User::email_index.first(users, email).await
/// })
/// .await
/// # }
/// ```
///
/// Call `auth.login(&user)` in such a scope too, and then put the clinic into the session, where the
/// [middleware](crate::for_tenant) finds it.
///
/// Shared index keys have consequences:
///
/// - Equal values of two tenants have equal hashes, and whoever can read the database can see that they are equal.
/// - `first`, `get` and the validation rules find rows of other tenants too, which they can't decrypt. So give their query
///   a filter for the tenant, as above.
/// - An address has to be unique over all tenants, or the first one that has it wins.
///   [`EncryptedUnique`](crate::EncryptedUnique) can't tell, because it would have to decrypt the rows of the others. So
///   look with `matches` as above, and let the unique index in the
///   [documentation of that rule](crate::EncryptedUnique#a-check-not-a-guarantee) close the gap between two requests. It
///   covers all tenants here.
/// - Searches use the keys of that ring alone, and not the previous keys of the tenant. So if the rows have indexes
///   already, it needs the key that they were made with: `KeyRing::new(indexes, [old])`. Without it, searches miss these
///   rows until `laravel waxjack:encrypt` has run for their tenant.
pub trait TenantKeyProvider: Send + Sync + 'static {
    /// Returns the current key of a tenant and the previous ones. It fails if there is no such tenant.
    ///
    /// Give requests a timeout, because the work of the scope waits for them.
    fn load(&self, tenant: &str) -> impl Future<Output = laravel::Result<KeyRing>> + Send;
}

type Loading<'a> = Pin<Box<dyn Future<Output = laravel::Result<KeyRing>> + Send + 'a>>;

/// [`KeyProvider`] as a trait object. A trait with an `async` method can't be one itself.
pub(crate) trait DynKeyProvider: Send + Sync {
    fn load(&self) -> Loading<'_>;
}

impl<P: KeyProvider> DynKeyProvider for P {
    fn load(&self) -> Loading<'_> {
        Box::pin(KeyProvider::load(self))
    }
}

/// [`TenantKeyProvider`] as a trait object.
pub(crate) trait DynTenantKeyProvider: Send + Sync {
    fn load<'a>(&'a self, tenant: &'a str) -> Loading<'a>;
}

impl<P: TenantKeyProvider> DynTenantKeyProvider for P {
    fn load<'a>(&'a self, tenant: &'a str) -> Loading<'a> {
        Box::pin(TenantKeyProvider::load(self, tenant))
    }
}

#[derive(Clone)]
pub(crate) enum CustomProvider {
    ForAll(Arc<dyn DynKeyProvider>),
    ForEachTenant(Arc<dyn DynTenantKeyProvider>),
}

impl CustomProvider {
    pub(crate) fn for_all(provider: impl KeyProvider) -> Self {
        Self::ForAll(Arc::new(provider))
    }

    pub(crate) fn for_each_tenant(provider: impl TenantKeyProvider) -> Self {
        Self::ForEachTenant(Arc::new(provider))
    }
}

/// Why the settings don't give keys.
#[derive(Debug, thiserror::Error)]
enum SetupError {
    #[error("add `WaxjackServiceProvider` to the application's `with_providers`")]
    NoServiceProvider,
    #[error(
        "the keys aren't loaded yet: a service provider that uses them must come after `WaxjackServiceProvider`, \
         and tests must use `seed` instead of `seed_once` for a seeder with encrypted columns"
    )]
    NotLoaded,

    #[error(
        "`for_tenant` needs keys that depend on the tenant: pass a provider for them to \
         `WaxjackConfig::use_tenant_provider`"
    )]
    SameForAllTenants,
    #[error("the name of the tenant for `for_tenant` is empty")]
    NamelessTenant,
    #[error(
        "one of them belongs to the `nacl` backend, or to another one whose ciphertexts can open under several keys. Keys \
         that depend on the tenant need the backend `boring` or `fips`, also the previous ones"
    )]
    OpensWithOtherKeys,

    #[error(
        "`WAXJACK_KEY` isn't set: run `laravel waxjack:generate-key`, or name a key file with \
         `WAXJACK_PROVIDER=file` and `WAXJACK_FILE_PATH`. If the tables hold encrypted values already, don't make a new \
         key: set `WAXJACK_KEY` to the one that encrypted them, which PHP has in `CIPHERSWEET_KEY`"
    )]
    NoKey,
    #[error("`WAXJACK_KEY` can't be used: {0}")]
    Key(#[source] KeyError),
    #[error("key {number} in `WAXJACK_PREVIOUS_KEYS` can't be used: {source}")]
    PreviousKey { number: usize, source: KeyError },
    #[error(
        "key {number} in `WAXJACK_PREVIOUS_KEYS` can't be used: it isn't a key, or the backend in front of it isn't \
         one of `{}`",
        BackendName::NAMES.join("`, `")
    )]
    PreviousBackend { number: usize },

    #[error("`WAXJACK_PROVIDER=file` needs the path of the key file in `WAXJACK_FILE_PATH`")]
    NoFilePath,
    #[error(
        "`WAXJACK_FILE_PATH` is set, but the key comes from `WAXJACK_KEY`: set `WAXJACK_PROVIDER=file` too, \
         or remove the path"
    )]
    UnusedFilePath,
    #[error("the key file `{}` in `{variable}` can't be read: {source}", path.display())]
    UnreadableFile {
        variable: &'static str,
        path: PathBuf,
        source: std::io::Error,
    },
    #[error(
        "`{variable}` can't be read as a file: {source}. Its value isn't shown, because it looks like a key, and keys \
         belong in `WAXJACK_KEY` and `WAXJACK_PREVIOUS_KEYS`"
    )]
    KeyAsPath {
        variable: &'static str,
        source: std::io::Error,
    },
    #[error(
        "`{text}` in `WAXJACK_PREVIOUS_FILE_PATHS` can't be read: {source}. If the part before the colon is meant \
         as a backend, use one of `{}`",
        BackendName::NAMES.join("`, `")
    )]
    PreviousFileBackend { text: String, source: std::io::Error },
    #[error("the key file `{}` in `{variable}` can't be used: {source}", path.display())]
    File {
        variable: &'static str,
        path: PathBuf,
        source: KeyError,
    },
    #[error(
        "the key file `{}` has {length} bytes, and a current key needs at least 32. To go on reading what it encrypted, \
         make a new key and put this file in `WAXJACK_PREVIOUS_FILE_PATHS`",
        path.display()
    )]
    ShortFile { path: PathBuf, length: usize },
    #[error(
        "the key file `{}` in `{variable}` doesn't have exactly 32 bytes, so set `WAXJACK_FILE_FORMAT`: `text` if \
         it holds the text of a key, or `exact` if every byte belongs to the key, as in the PHP package",
        path.display()
    )]
    NoFileFormat { variable: &'static str, path: PathBuf },

    #[error(
        "`WAXJACK_PROVIDER=random` can't be used in production, because its key is lost when the application stops"
    )]
    RandomInProduction,
    #[error("a random key can't be made: {0}")]
    Random(#[source] KeyError),
    #[error(
        "`WAXJACK_PROVIDER=custom` needs a provider: pass one to `WaxjackConfig::use_provider`, or to \
         `use_tenant_provider`"
    )]
    NoCustomProvider,
    #[error("the `custom` backend is missing: pass one to `WaxjackConfig::use_backend`")]
    NoCustomBackend,
    #[error("the custom backend can't be used: {0}")]
    CustomBackend(#[source] BackendFault),

    #[error("`{0}` in `WAXJACK_RETIRED_PREFIXES` isn't a prefix, which looks like `kms1:`")]
    RetiredPrefix(String),
    #[error(
        "`{0}` in `WAXJACK_PLAINTEXT_COLUMNS` isn't a table and a column, which look like `users.email`. Commas \
         separate them"
    )]
    PlaintextColumn(String),
}

impl SetupError {
    /// Whether the application starts all the same, because the command that generates a key has to run.
    fn can_wait(&self) -> bool {
        matches!(self, Self::NoKey | Self::Key(_))
    }
}

const FILE_PATH: &str = "WAXJACK_FILE_PATH";
const PREVIOUS_FILE_PATHS: &str = "WAXJACK_PREVIOUS_FILE_PATHS";

impl WaxjackConfig {
    async fn load_key_ring(&self, app: &App) -> laravel::Result<KeyRing> {
        let ring = if let Some(CustomProvider::ForAll(provider)) = self.own_provider()? {
            let ring = provider.load().await?;
            ring.check_backends().map_err(SetupError::CustomBackend)?;

            ring
        } else {
            let backend = self.backend_named(self.backend)?;
            let previous = [self.previous_key_suites()?, self.previous_file_suites(app)?].concat();

            KeyRing::new(Suite::new(backend, self.current_key(app)?), previous)
        };

        self.finish(ring)
    }

    /// The application's provider, if the settings name one.
    fn own_provider(&self) -> Result<Option<&CustomProvider>, SetupError> {
        if self.provider != ProviderName::Custom {
            return Ok(None);
        }

        self.custom_provider
            .as_ref()
            .ok_or(SetupError::NoCustomProvider)
            .map(Some)
    }

    /// Whether the keys depend on the tenant.
    pub(crate) fn has_tenants(&self) -> bool {
        self.tenant_provider().is_some()
    }

    fn tenant_provider(&self) -> Option<Arc<dyn DynTenantKeyProvider>> {
        match self.own_provider() {
            Ok(Some(CustomProvider::ForEachTenant(provider))) => Some(Arc::clone(provider)),
            _ => None,
        }
    }

    /// Adds to a ring what holds whatever provider it comes from.
    fn finish(&self, ring: KeyRing) -> laravel::Result<KeyRing> {
        Ok(ring.with_retired_prefixes(self.retired_prefixes.iter().cloned())?)
    }

    fn check(&self) -> Result<(), SetupError> {
        self.check_lists()?;
        match &self.custom_backend {
            Some(backend) => check_backend(&**backend).map_err(SetupError::CustomBackend),
            None => Ok(()),
        }
    }

    fn check_lists(&self) -> Result<(), SetupError> {
        if let Some(text) = self.retired_prefixes.iter().find(|text| !is_prefix(text)) {
            return Err(SetupError::RetiredPrefix(text.clone()));
        }
        if let Some(text) = self.plaintext_columns.iter().find(|text| !is_column(text)) {
            return Err(SetupError::PlaintextColumn(text.clone()));
        }

        Ok(())
    }

    fn backend_named(&self, name: BackendName) -> Result<Arc<dyn Backend>, SetupError> {
        match name {
            BackendName::Nacl => Ok(Arc::new(Nacl)),
            BackendName::Boring => Ok(Arc::new(Boring)),
            BackendName::Fips => Ok(Arc::new(FipsAlgorithms)),
            BackendName::Custom => self.custom_backend.clone().ok_or(SetupError::NoCustomBackend),
        }
    }

    fn current_key(&self, app: &App) -> Result<RootKey, SetupError> {
        match self.provider {
            ProviderName::String if self.file_path.is_some() => Err(SetupError::UnusedFilePath),
            ProviderName::String | ProviderName::Custom => {
                let text = self.key.as_deref().ok_or(SetupError::NoKey)?;
                RootKey::parse(text).map_err(SetupError::Key)
            }
            ProviderName::File => {
                let path = self.file_path.as_deref().ok_or(SetupError::NoFilePath)?;
                self.key_from_file(app, FILE_PATH, path, RootKey::from_file)
                    .map_err(|error| match error {
                        SetupError::File {
                            path,
                            source: KeyError::TooShort(length),
                            ..
                        } => SetupError::ShortFile { path, length },
                        other => other,
                    })
            }
            ProviderName::Random if app.env.is_production() => Err(SetupError::RandomInProduction),
            ProviderName::Random => RootKey::generate().map_err(SetupError::Random),
        }
    }

    fn previous_key_suites(&self) -> Result<Vec<Suite>, SetupError> {
        self.previous_keys
            .iter()
            .zip(1..)
            .map(|(text, number)| {
                let (backend, key) = split_backend(text);
                let key = RootKey::parse(key).map_err(|source| {
                    // What is in front of the colon may be a part of the key, so the message can't show it.
                    if backend.is_none() && text.contains(':') {
                        SetupError::PreviousBackend { number }
                    } else {
                        SetupError::PreviousKey { number, source }
                    }
                })?;

                Ok(Suite::new(self.backend_named(backend.unwrap_or(self.backend))?, key))
            })
            .collect()
    }

    fn previous_file_suites(&self, app: &App) -> Result<Vec<Suite>, SetupError> {
        self.previous_file_paths
            .iter()
            .map(|text| {
                let (backend, path) = split_backend(text);
                let key = self
                    .key_from_file(app, PREVIOUS_FILE_PATHS, Path::new(path), RootKey::from_previous_file)
                    .map_err(|error| match error {
                        SetupError::UnreadableFile { source, .. } if backend.is_none() && text.contains(':') => {
                            let text = text.clone();
                            SetupError::PreviousFileBackend { text, source }
                        }
                        other => other,
                    })?;

                Ok(Suite::new(self.backend_named(backend.unwrap_or(self.backend))?, key))
            })
            .collect()
    }

    /// Reads a key file. `exact` makes a key of its bytes.
    fn key_from_file(
        &self,
        app: &App,
        variable: &'static str,
        path: &Path,
        exact: fn(Vec<u8>) -> Result<RootKey, KeyError>,
    ) -> Result<RootKey, SetupError> {
        let full_path = app.base_path.join(path);
        let bytes = match std::fs::read(&full_path) {
            Ok(bytes) => bytes,
            Err(source) if looks_like_a_key(path) => return Err(SetupError::KeyAsPath { variable, source }),
            Err(source) => {
                return Err(SetupError::UnreadableFile {
                    variable,
                    path: full_path,
                    source,
                });
            }
        };
        let key = match self.file_format {
            Some(KeyFileFormat::Text) => key_from_text(bytes),
            None if bytes.len() != 32 && !bytes.is_empty() => {
                return Err(SetupError::NoFileFormat {
                    variable,
                    path: full_path,
                });
            }
            Some(KeyFileFormat::Exact) | None => exact(bytes),
        };

        key.map_err(|source| SetupError::File {
            variable,
            path: full_path,
            source,
        })
    }
}

/// Whether the text can name a column, such as `users.email` or `shop.users.email`.
fn is_column(text: &str) -> bool {
    let is_name = |name: &str| {
        !name.is_empty() && !name.contains(|character: char| character.is_whitespace() || "'\"`;*".contains(character))
    };

    text.contains('.') && text.split('.').all(is_name)
}

/// Whether a path is really a key, alone or behind the name of a backend, so that an error can't show it. The key can
/// have colons itself.
fn looks_like_a_key(path: &Path) -> bool {
    let text = path.to_string_lossy();
    let after_colons = text.match_indices(':').map(|(colon, _)| &text[colon + 1..]);

    [&*text]
        .into_iter()
        .chain(after_colons)
        .any(|key| RootKey::parse(key).is_ok())
}

/// Splits `fips:rest` if the part before the colon is the name of a backend.
pub(crate) fn split_backend(text: &str) -> (Option<BackendName>, &str) {
    text.split_once(':')
        .and_then(|(name, rest)| Some((Some(name.parse().ok()?), rest)))
        .unwrap_or((None, text))
}

fn key_from_text(bytes: Vec<u8>) -> Result<RootKey, KeyError> {
    let bytes = Zeroizing::new(bytes);
    let text = str::from_utf8(&bytes).map_err(|_| KeyError::Malformed)?;
    let line = text.strip_suffix('\n').unwrap_or(text);

    RootKey::parse(line.strip_suffix('\r').unwrap_or(line))
}
