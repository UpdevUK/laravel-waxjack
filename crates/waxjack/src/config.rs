use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;

use laravel::config::Section;

use crate::engine::Backend;
use crate::keys::CustomProvider;
use crate::{KeyProvider, TenantKeyProvider};

/// The settings of this package.
///
/// They come from the environment. Change them in the application's `with_config`:
///
/// ```
/// use laravel::Application;
/// use laravel_waxjack::{WaxjackConfig, WaxjackServiceProvider};
///
/// Application::configure()
///     .with_providers(|providers| {
///         providers.add(WaxjackServiceProvider);
///     })
///     .with_config(|config, _| {
///         config.section_mut::<WaxjackConfig>().require_transaction = false;
///     });
/// ```
///
/// # Making and replacing a key
///
/// `laravel waxjack:generate-key` writes a new key into the `.env` file of the working directory, and makes that
/// file from `.env.example` if there is none. `--base64` writes the key in its shorter form.
///
/// A key that is already set stays, because without it nothing that it encrypted can be read again. There are two ways
/// to replace it:
///
/// - `--rotate` moves the old key to the front of [`previous_keys`](Self::previous_keys), so its values can still be
///   read and found.
/// - `--force` drops the old key.
///
/// `laravel waxjack:encrypt` then encrypts everything with the new key. Remove the old one when
/// `laravel waxjack:check` succeeds, and keep it with the backups that need it.
///
/// If several instances of the application run at the same time, one that doesn't have the new key yet can't read what
/// another one writes. So add the new key to `WAXJACK_PREVIOUS_KEYS` on all of them first. When they have restarted,
/// swap the two keys. A PHP application that shares the tables can't do that, because it has only one key. See
/// [`derive@crate::Waxjack`] for what to do then.
///
/// `--show` only prints a new key. Use it when the key belongs somewhere else, for example in the settings of a server.
/// Before you replace a key there, put the old one at the front of `WAXJACK_PREVIOUS_KEYS`. For a key file that is its
/// path in `WAXJACK_PREVIOUS_FILE_PATHS`, and the new key goes into another file.
///
/// Every process of the application needs a restart to see a new key. A variable that the server sets comes before the
/// one in `.env`, even if it's empty.
///
/// The command replaces `.env` in one step and keeps its owner and permissions, but not an access control list. It can't
/// do that if the file alone is mounted into a container.
///
/// # For users of the PHP package
///
/// The environment variables of the PHP package start with `WAXJACK_` here, so `CIPHERSWEET_KEY` becomes `WAXJACK_KEY`.
/// The old names have no effect. The meaning is the same, except for these differences:
///
/// - Nothing takes the place of `CIPHERSWEET_PERMIT_EMPTY`. In PHP it decides whether a query may leave out an encrypted
///   column of a model. Here a query that selects some columns gives another type than the model.
/// - A backend or provider that doesn't exist stops the application. PHP takes `nacl` for an unknown backend, and
///   random keys for an unknown provider.
/// - `WAXJACK_PROVIDER=random` makes one key when the application starts. PHP makes a new one each time it needs a
///   key, so it can't read what it has just written.
/// - A `WAXJACK_FILE_PATH` without `WAXJACK_PROVIDER=file` stops the application. PHP ignores it.
/// - A current key file needs at least 32 bytes. To read what a shorter one encrypted, make a new key and put the old
///   file in `WAXJACK_PREVIOUS_FILE_PATHS`.
/// - `waxjack:generate-key` doesn't replace a key without `--rotate` or `--force`. In PHP it asks in production, and
///   replaces it without a question everywhere else.
#[derive(Clone, Section)]
pub struct WaxjackConfig {
    /// The key for new values: 64 hex digits, 44 base64url characters or 32 characters of text.
    ///
    /// `laravel waxjack:generate-key` makes one and writes it into `.env`.
    ///
    /// A missing or malformed key doesn't stop the application from starting, because that command has to run. It's
    /// reported, and reading or writing an encrypted column fails.
    #[env("WAXJACK_KEY")]
    pub key: Option<String>,
    /// Earlier keys, newest first. Values under them can be read and found until `laravel waxjack:encrypt` moves
    /// them to the current one.
    ///
    /// A key belongs to the current backend, unless the name of another one comes first, as in `fips:<key>`. A comma
    /// separates the keys, so write a key of 32 characters that contains one as hex.
    #[env("WAXJACK_PREVIOUS_KEYS", separator = ",")]
    pub previous_keys: Vec<String>,
    /// The cipher for new values.
    #[env("WAXJACK_BACKEND", default = BackendName::Nacl)]
    pub backend: BackendName,
    /// Where the current key comes from.
    #[env("WAXJACK_PROVIDER", default = ProviderName::String)]
    pub provider: ProviderName,
    /// The key file of [`ProviderName::File`], with at least 32 bytes.
    ///
    /// A relative path starts at the application's base path (`APP_BASE_PATH`).
    #[env("WAXJACK_FILE_PATH")]
    pub file_path: Option<PathBuf>,
    /// The paths of earlier key files, newest first. Unlike the current one they may be short.
    ///
    /// They come after [`Self::previous_keys`]. The key in a file belongs to the current backend, unless the name of
    /// another one comes first, as in `fips:/run/secrets/old-key`.
    #[env("WAXJACK_PREVIOUS_FILE_PATHS", separator = ",")]
    pub previous_file_paths: Vec<String>,
    /// How to read key files. It may be left out for files of exactly 32 bytes.
    #[env("WAXJACK_FILE_FORMAT")]
    pub file_format: Option<KeyFileFormat>,
    /// Whether a value with a blind index can only be saved and deleted inside a database transaction, so that a row and
    /// its index can't get apart.
    ///
    /// Without it, a request that ends in the middle of a save can leave a row that no search finds. After a delete, the
    /// hashes can stay, until `laravel waxjack:encrypt --prune` deletes them.
    ///
    /// An update that has to read its row first, because a value is bound to other columns, needs a transaction whatever
    /// this says. Without one, another update in between could make the value unreadable.
    ///
    /// While `APP_ENV` is `testing`, only the requests that a test sends need a transaction. What a test writes itself
    /// doesn't, so factories work as usual. Jobs, commands and scheduled tasks aren't checked in tests either, not even
    /// a job that a request dispatches. In production they need a transaction.
    #[env("WAXJACK_REQUIRE_TRANSACTION", default = true)]
    pub require_transaction: bool,
    /// Columns, such as `users.email`, whose plaintext may still be read while `laravel waxjack:encrypt` is
    /// encrypting a table. What a model writes is encrypted all the same.
    ///
    /// A column of bytes can't be read before it's encrypted, because its text doesn't tell which bytes it stands for.
    #[env("WAXJACK_PLAINTEXT_COLUMNS", separator = ",")]
    pub plaintext_columns: Vec<String>,
    /// The prefixes of custom backends that are no longer configured, such as `kms1:`. Their values are never taken
    /// for plaintext.
    #[env("WAXJACK_RETIRED_PREFIXES", separator = ",")]
    pub retired_prefixes: Vec<String>,
    pub(crate) custom_provider: Option<CustomProvider>,
    pub(crate) custom_backend: Option<Arc<dyn Backend>>,
}

impl WaxjackConfig {
    /// Takes the keys from a provider of the application's own, and sets [`Self::provider`] to
    /// [`ProviderName::Custom`].
    pub fn use_provider(&mut self, provider: impl KeyProvider) -> &mut Self {
        self.custom_provider = Some(CustomProvider::for_all(provider));
        self.provider = ProviderName::Custom;
        self
    }

    /// Takes the keys of each tenant from a provider of the application's own, and sets [`Self::provider`] to
    /// [`ProviderName::Custom`]. Then encrypted columns can only be used inside [`for_tenant`](crate::for_tenant).
    pub fn use_tenant_provider(&mut self, provider: impl TenantKeyProvider) -> &mut Self {
        self.custom_provider = Some(CustomProvider::for_each_tenant(provider));
        self.provider = ProviderName::Custom;
        self
    }

    /// Encrypts with a backend of the application's own, and sets [`Self::backend`] to [`BackendName::Custom`].
    ///
    /// The application doesn't start if the backend fails [`check_backend`](crate::engine::check_backend). To keep it
    /// for old values only, set [`Self::backend`] to another one afterwards and write `custom:` in front of its key in
    /// [`Self::previous_keys`].
    pub fn use_backend(&mut self, backend: impl Backend) -> &mut Self {
        self.custom_backend = Some(Arc::new(backend));
        self.backend = BackendName::Custom;
        self
    }
}

/// Shows no key.
impl fmt::Debug for WaxjackConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WaxjackConfig")
            .field("key", &self.key.as_ref().map(|_| "[hidden]"))
            .field("previous_keys", &vec!["[hidden]"; self.previous_keys.len()])
            .field("backend", &self.backend)
            .field("provider", &self.provider)
            .field("file_path", &self.file_path)
            .field("previous_file_paths", &self.previous_file_paths)
            .field("file_format", &self.file_format)
            .field("require_transaction", &self.require_transaction)
            .field("plaintext_columns", &self.plaintext_columns)
            .field("retired_prefixes", &self.retired_prefixes)
            .finish_non_exhaustive()
    }
}

/// Writes an enum whose variants are the values of an environment variable.
macro_rules! setting {
    ($(#[$meta:meta])* $name:ident { $($(#[$variant_meta:meta])* $variant:ident = $text:literal,)+ }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        #[non_exhaustive]
        pub enum $name {
            $($(#[$variant_meta])* $variant,)+
        }

        impl $name {
            pub(crate) const NAMES: &[&str] = &[$($text),+];
        }

        /// Its name in the environment.
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(match self {
                    $(Self::$variant => $text,)+
                })
            }
        }

        impl FromStr for $name {
            type Err = UnknownName;

            fn from_str(text: &str) -> Result<Self, UnknownName> {
                match text {
                    $($text => Ok(Self::$variant),)+
                    _ => Err(UnknownName(Self::NAMES)),
                }
            }
        }
    };
}

setting! {
    /// A backend, by the name it has in the settings of the PHP package.
    BackendName {
        /// XChaCha20-Poly1305, the default. Choose this one unless there are rules that ask for another.
        Nacl = "nacl",
        /// XChaCha20 with BLAKE2b.
        Boring = "boring",
        /// AES-256-CTR with HMAC-SHA384. These are algorithms that FIPS 140 allows. This package isn't certified.
        /// [`Exact`](crate::Exact) says what its indexes do with zero bytes.
        Fips = "fips",
        /// The backend given to [`WaxjackConfig::use_backend`].
        Custom = "custom",
    }
}

setting! {
    /// Where the current key comes from.
    ProviderName {
        /// [`WaxjackConfig::key`], the default.
        String = "string",
        /// [`WaxjackConfig::file_path`].
        File = "file",
        /// A new key each time the application starts, for tests. Nothing it encrypts can be read after that, so it's
        /// refused in production.
        Random = "random",
        /// The provider given to [`WaxjackConfig::use_provider`] or [`WaxjackConfig::use_tenant_provider`].
        Custom = "custom",
    }
}

setting! {
    /// How to read a key file.
    KeyFileFormat {
        /// The text of a key, as in `WAXJACK_KEY`. One newline at the end is ignored.
        Text = "text",
        /// The bytes of the file are the key, a newline at the end included. The PHP package reads files this way.
        Exact = "exact",
    }
}

/// A setting has a value that doesn't exist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnknownName(&'static [&'static str]);

impl fmt::Display for UnknownName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "use one of `{}`", self.0.join("`, `"))
    }
}

impl std::error::Error for UnknownName {}
