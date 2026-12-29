use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, OnceLock};

use laravel::config::app::Environment;
use zeroize::Zeroizing;

use crate::engine::{
    Backend, BackendFault, Boring, FipsAlgorithms, KeyError, KeyRing, Nacl, RootKey, Suite, check_backend,
};
use crate::{BackendName, KeyFileFormat, ProviderName, WaxjackConfig};

/// The keys of the running application, with the cipher of each.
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
/// If `WAXJACK_KEY` is missing or malformed, or if the application doesn't have
/// [`WaxjackServiceProvider`](crate::WaxjackServiceProvider).
pub fn key_ring() -> laravel::Result<Arc<KeyRing>> {
    let config = laravel::config();
    let keys = config.get::<Keys>().ok_or(SetupError::NoServiceProvider)?;

    keys.0
        .get()
        .cloned()
        .unwrap_or_else(|| Err(SetupError::NotLoaded.into()))
}

/// The keys, once the application has started. They are in the configuration because reading a column isn't async, so
/// it can't ask the service container.
#[derive(Default)]
pub(crate) struct Keys(OnceLock<laravel::Result<Arc<KeyRing>>>);

impl Keys {
    pub(crate) async fn load(&self, config: &WaxjackConfig, environment: &Environment) -> laravel::Result<()> {
        let ring = match config.load_key_ring(environment).await {
            Ok(ring) => Ok(Arc::new(ring)),
            Err(error) if error.downcast_ref().is_some_and(SetupError::can_wait) => {
                laravel::report(error.clone());
                Err(error)
            }
            Err(error) => return Err(error),
        };
        // An application starts once.
        let _ = self.0.set(ring);

        Ok(())
    }
}

/// Gives the application its keys, for example from a vault or a key management service.
///
/// Pass one to [`WaxjackConfig::use_provider`]. The application asks it once, while it starts, and doesn't start if
/// it fails. A new key therefore needs a restart. The ring is used as it is: `WAXJACK_BACKEND` and the settings for
/// previous keys don't apply to it.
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
    fn load(&self) -> impl Future<Output = laravel::Result<KeyRing>> + Send;
}

type Loading<'a> = Pin<Box<dyn Future<Output = laravel::Result<KeyRing>> + Send + 'a>>;

/// [`KeyProvider`] as a trait object. A trait with an `async` method can't be one itself.
trait DynKeyProvider: Send + Sync {
    fn load(&self) -> Loading<'_>;
}

impl<P: KeyProvider> DynKeyProvider for P {
    fn load(&self) -> Loading<'_> {
        Box::pin(KeyProvider::load(self))
    }
}

#[derive(Clone)]
pub(crate) struct CustomProvider(Arc<dyn DynKeyProvider>);

impl CustomProvider {
    pub(crate) fn new(provider: impl KeyProvider) -> Self {
        Self(Arc::new(provider))
    }
}

/// Why the settings don't give keys.
#[derive(Debug, thiserror::Error)]
enum SetupError {
    #[error("add `WaxjackServiceProvider` to the application's `with_providers`")]
    NoServiceProvider,
    #[error("the keys aren't loaded yet: a service provider that uses them must come after `WaxjackServiceProvider`")]
    NotLoaded,

    #[error("`WAXJACK_KEY` isn't set")]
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
    #[error("the key file `{}` can't be read: {source}", path.display())]
    UnreadableFile { path: PathBuf, source: std::io::Error },
    #[error("the key file `{}` can't be used: {source}", path.display())]
    File { path: PathBuf, source: KeyError },
    #[error(
        "the key file `{}` doesn't have exactly 32 bytes, so set `WAXJACK_FILE_FORMAT`: `text` if it holds the text \
         of a key, or `exact` if every byte belongs to the key, as in the PHP package",
        path.display()
    )]
    NoFileFormat { path: PathBuf },

    #[error(
        "`WAXJACK_PROVIDER=random` can't be used in production, because its key is lost when the application stops"
    )]
    RandomInProduction,
    #[error("a random key can't be made: {0}")]
    Random(#[source] KeyError),
    #[error("`WAXJACK_PROVIDER=custom` needs a provider: pass one to `WaxjackConfig::use_provider`")]
    NoCustomProvider,
    #[error("the `custom` backend is missing: pass one to `WaxjackConfig::use_backend`")]
    NoCustomBackend,
    #[error("the custom backend can't be used: {0}")]
    CustomBackend(#[source] BackendFault),

    #[error("`{0}` in `WAXJACK_RETIRED_PREFIXES` isn't a prefix, which looks like `kms1:`")]
    RetiredPrefix(String),
    #[error("`{0}` in `WAXJACK_PLAINTEXT_COLUMNS` isn't a table and a column, which look like `users.email`")]
    PlaintextColumn(String),
}

impl SetupError {
    /// Whether the application starts all the same, because the command that generates a key has to run.
    fn can_wait(&self) -> bool {
        matches!(self, Self::NoKey | Self::Key(_))
    }
}

impl WaxjackConfig {
    async fn load_key_ring(&self, environment: &Environment) -> laravel::Result<KeyRing> {
        self.check_plaintext_columns()?;
        if let Some(backend) = &self.custom_backend {
            check_backend(&**backend).map_err(SetupError::CustomBackend)?;
        }

        let mut ring = if self.provider == ProviderName::Custom {
            let CustomProvider(provider) = self.custom_provider.as_ref().ok_or(SetupError::NoCustomProvider)?;
            provider.load().await?
        } else {
            // Mistakes that stop the application come first, so that a missing key doesn't hide them.
            let backend = self.backend_named(self.backend)?;
            let previous = [self.previous_key_suites()?, self.previous_file_suites()?].concat();

            KeyRing::new(Suite::new(backend, self.current_key(environment)?), previous)
        };
        for prefix in &self.retired_prefixes {
            ring = ring
                .with_retired_prefixes([prefix.clone()])
                .map_err(|_| SetupError::RetiredPrefix(prefix.clone()))?;
        }

        Ok(ring)
    }

    fn check_plaintext_columns(&self) -> Result<(), SetupError> {
        let is_column = |text: &str| {
            text.rsplit_once('.')
                .is_some_and(|(table, column)| !table.is_empty() && !column.is_empty())
        };

        match self.plaintext_columns.iter().find(|text| !is_column(text)) {
            Some(text) => Err(SetupError::PlaintextColumn(text.clone())),
            None => Ok(()),
        }
    }

    fn backend_named(&self, name: BackendName) -> Result<Arc<dyn Backend>, SetupError> {
        match name {
            BackendName::Nacl => Ok(Arc::new(Nacl)),
            BackendName::Boring => Ok(Arc::new(Boring)),
            BackendName::Fips => Ok(Arc::new(FipsAlgorithms)),
            BackendName::Custom => self.custom_backend.clone().ok_or(SetupError::NoCustomBackend),
        }
    }

    fn current_key(&self, environment: &Environment) -> Result<RootKey, SetupError> {
        match self.provider {
            ProviderName::String | ProviderName::Custom => {
                let text = self.key.as_deref().ok_or(SetupError::NoKey)?;
                RootKey::parse(text).map_err(SetupError::Key)
            }
            ProviderName::File => {
                let path = self.file_path.as_deref().ok_or(SetupError::NoFilePath)?;
                self.key_from_file(path, RootKey::from_file)
            }
            ProviderName::Random if environment.is_production() => Err(SetupError::RandomInProduction),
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

    fn previous_file_suites(&self) -> Result<Vec<Suite>, SetupError> {
        self.previous_file_paths
            .iter()
            .map(|text| {
                let (backend, path) = split_backend(text);
                let key = self.key_from_file(Path::new(path), RootKey::from_previous_file)?;

                Ok(Suite::new(self.backend_named(backend.unwrap_or(self.backend))?, key))
            })
            .collect()
    }

    fn key_from_file(
        &self,
        path: &Path,
        exact: fn(Vec<u8>) -> Result<RootKey, KeyError>,
    ) -> Result<RootKey, SetupError> {
        let bytes = std::fs::read(path).map_err(|source| SetupError::UnreadableFile {
            path: path.into(),
            source,
        })?;
        let key = match self.file_format {
            Some(KeyFileFormat::Text) => key_from_text(bytes),
            None if bytes.len() != 32 && !bytes.is_empty() => {
                return Err(SetupError::NoFileFormat { path: path.into() });
            }
            Some(KeyFileFormat::Exact) | None => exact(bytes),
        };

        key.map_err(|source| SetupError::File {
            path: path.into(),
            source,
        })
    }
}

/// Splits `fips:rest` if the part before the colon is the name of a backend.
fn split_backend(text: &str) -> (Option<BackendName>, &str) {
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
