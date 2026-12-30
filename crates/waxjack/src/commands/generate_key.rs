use std::env;
use std::path::Path;

use laravel::config::{Env, Section};
use laravel::console::{Console, command};
use zeroize::Zeroizing;

use super::env_file::{BY_HAND, EnvFile, EnvFileError};
use crate::engine::{KeyError, RootKey};
use crate::keys::split_backend;
use crate::{BackendName, ProviderName, WaxjackConfig};

const KEY: &str = "WAXJACK_KEY";
const PREVIOUS_KEYS: &str = "WAXJACK_PREVIOUS_KEYS";
const PROVIDER: &str = "WAXJACK_PROVIDER";

const NAME: &str = "waxjack:generate-key";

/// Whether this process was started to make a key. That there is none yet isn't an error then.
pub(crate) fn is_making_a_key() -> bool {
    env::args_os().any(|argument| argument == NAME)
}

/// Set the key of the encrypted columns.
///
/// It goes into the `.env` file of the working directory, as `WAXJACK_KEY`. A key that is already set stays, unless
/// you pass `--rotate` or `--force`.
#[command("waxjack:generate-key")]
async fn generate_key(
    /// Print a new key without changing `.env`.
    #[arg(long, conflicts_with_all = ["rotate", "force"])]
    show: bool,
    /// Write the key as base64 instead of hex.
    #[arg(long)]
    base64: bool,
    /// Replace the key, and keep the old one in `WAXJACK_PREVIOUS_KEYS` so that its values can still be read.
    #[arg(long, conflicts_with = "force")]
    rotate: bool,
    /// Replace the key, making everything that is encrypted under it unreadable.
    #[arg(long)]
    force: bool,
    config: Section<WaxjackConfig>,
    console: &mut Console,
) -> laravel::Result<u8> {
    let key = RootKey::generate()?;
    let key = if base64 { key.expose_base64() } else { key.expose_text() };
    let key = key.expect("a new key has 32 bytes");
    if show {
        console.line(&*key);
        return Ok(0);
    }

    let file = EnvFile::read(Path::new(".env"))?;
    let changes = match changes(&file, &config, key, rotate, force) {
        Ok(changes) => changes,
        Err(refusal) => {
            console.error(refusal.to_string());
            return Ok(1);
        }
    };
    if let Err(refusal) = file.set(&changes) {
        console.error(refusal.to_string());
        return Ok(1);
    }

    console.success("Waxjack key set.");
    if rotate {
        console.info(format!(
            "The old key is now the first one in `{PREVIOUS_KEYS}`. `waxjack:encrypt` moves its values to the new one."
        ));
    }
    // The command can't see this, because the framework has added the variables of `.env` to those of the process.
    console.info(format!(
        "Restart the application, so that it uses the new key. If the environment of the server has a `{KEY}` too, change \
         it there as well, because it comes before `.env`."
    ));
    Ok(0)
}

/// Why the command leaves the key as it is.
#[derive(Debug, thiserror::Error)]
enum Refusal {
    #[error(
        "the key comes from a file, because `{PROVIDER}` is `file`. To replace it, run this command with `--show`, put the \
         new key into another file and set `WAXJACK_FILE_PATH` to its path. Add the old path to \
         `WAXJACK_PREVIOUS_FILE_PATHS`, because without the old key nothing that it encrypted can be read"
    )]
    KeyFile,
    #[error(
        "`{PROVIDER}` is `random`, so the application makes a new key each time it starts. Remove that setting to use a \
         key from `.env`"
    )]
    RandomKey,
    #[error(
        "the key comes from a provider of the application's own, so replace it there. `--show` prints a new key. The \
         provider has to keep the old one, because without it nothing that it encrypted can be read"
    )]
    OwnProvider,
    #[error(
        "the application uses another value for `{0}` than `.env` has, so a change of the file would do nothing. Look for \
         it in the environment of the server, where an empty value counts too, and in `with_config`. {BY_HAND}"
    )]
    SetElsewhere(&'static str),
    #[error(
        "a key is already set. `--rotate` replaces it and goes on reading what it encrypted. `--force` replaces it and \
         makes all of that unreadable"
    )]
    AlreadySet,
    #[error(
        "there is no `.env`, and `.env.example` has a key already. Copy that file to `.env` to use its key, or pass \
         `--force` to get a new one"
    )]
    InExample,
    #[error("there is no key to rotate. Run this command without `--rotate`")]
    NothingToRotate,
    #[error("the key that is set can't be used: {0}. Correct it, or replace it with `--force`")]
    Unusable(#[source] KeyError),
    #[error("key {number} in `{PREVIOUS_KEYS}` can't be used: {source}. Correct it first")]
    UnusablePrevious { number: usize, source: KeyError },
    #[error(transparent)]
    File(#[from] EnvFileError),
}

/// The variables to write.
fn changes(
    file: &EnvFile,
    config: &WaxjackConfig,
    key: Zeroizing<String>,
    rotate: bool,
    force: bool,
) -> Result<Vec<(&'static str, Zeroizing<String>)>, Refusal> {
    let variables = file.variables([KEY, PREVIOUS_KEYS, PROVIDER])?;
    // What the server sets comes before `.env`, even if it's empty. If the file has the variable too, this can't tell
    // where the process has it from.
    let is_elsewhere = |name| {
        let is_loaded = file.exists() && variables.iter().any(|(other, _)| other == name);
        env::var_os(name).is_some() && !is_loaded
    };
    let in_file = WaxjackConfig::from_env(&variables.iter().cloned().collect::<Env>());

    let mut provider = config.provider;
    if provider == ProviderName::String && !file.exists() && !is_elsewhere(PROVIDER) {
        // The application hasn't read what will be in `.env`.
        provider = in_file.provider;
    }
    match provider {
        ProviderName::String => {}
        ProviderName::File => return Err(Refusal::KeyFile),
        ProviderName::Random => return Err(Refusal::RandomKey),
        ProviderName::Custom => return Err(Refusal::OwnProvider),
    }

    let loaded = in_file.key.as_ref().filter(|_| file.exists());
    if loaded != config.key.as_ref() || is_elsewhere(KEY) {
        return Err(Refusal::SetElsewhere(KEY));
    }
    if in_file.key.is_some() && !file.exists() && !force {
        return Err(Refusal::InExample);
    }
    let Some(old) = in_file.key.as_deref() else {
        return if rotate {
            Err(Refusal::NothingToRotate)
        } else {
            Ok(vec![(KEY, key)])
        };
    };
    if force {
        return Ok(vec![(KEY, key)]);
    }
    let mut previous = entry(config.backend, old).map_err(Refusal::Unusable)?;
    if !rotate {
        return Err(Refusal::AlreadySet);
    }

    if in_file.previous_keys != config.previous_keys || is_elsewhere(PREVIOUS_KEYS) {
        return Err(Refusal::SetElsewhere(PREVIOUS_KEYS));
    }
    for (text, number) in config.previous_keys.iter().zip(1..) {
        let (backend, text) = split_backend(text);
        let entry = entry(backend.unwrap_or(config.backend), text)
            .map_err(|source| Refusal::UnusablePrevious { number, source })?;
        previous.push(',');
        previous.push_str(&entry);
    }

    Ok(vec![(KEY, key), (PREVIOUS_KEYS, previous)])
}

/// A key as `WAXJACK_PREVIOUS_KEYS` holds it. With its backend it stays readable when the current one changes, and
/// as hex it has no character that means something in the list or in `.env`.
fn entry(backend: BackendName, text: &str) -> Result<Zeroizing<String>, KeyError> {
    let key = RootKey::parse(text)?;
    let text = key.expose_text().ok_or(KeyError::Malformed)?;

    Ok(Zeroizing::new(format!("{backend}:{}", *text)))
}
