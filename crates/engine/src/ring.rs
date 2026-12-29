use std::fmt;
use std::sync::Arc;

use zeroize::Zeroizing;

use crate::{Backend, FieldKey, JsonPath, OpenError, Place, RootKey, SealError};

/// The prefixes of the backends in this crate.
const BUILT_IN: [&str; 3] = ["nacl:", "brng:", "fips:"];

/// A backend and the key it uses.
#[derive(Clone)]
pub struct Suite {
    backend: Arc<dyn Backend>,
    key: RootKey,
}

impl Suite {
    /// Pairs a backend with a key.
    pub fn new(backend: Arc<dyn Backend>, key: RootKey) -> Self {
        Self { backend, key }
    }

    /// The backend.
    pub fn backend(&self) -> &dyn Backend {
        &*self.backend
    }

    /// The key.
    pub fn key(&self) -> &RootKey {
        &self.key
    }
}

impl fmt::Debug for Suite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Suite({} {})", self.backend.prefix(), self.key.id())
    }
}

/// A decrypted value.
pub struct Opened {
    /// The value. It is overwritten when dropped.
    pub bytes: Zeroizing<Vec<u8>>,
    /// Whether the current suite opened it. If not, it should be sealed again.
    pub current: bool,
}

impl fmt::Debug for Opened {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Opened")
            .field("current", &self.current)
            .finish_non_exhaustive()
    }
}

/// The suite that new values are written with, and the previous ones that may still be read.
#[derive(Debug, Clone)]
pub struct KeyRing {
    current: Suite,
    previous: Vec<Suite>,
    retired_prefixes: Vec<String>,
}

impl KeyRing {
    /// Makes a ring. `previous` is searched in the given order.
    pub fn new(current: Suite, previous: impl IntoIterator<Item = Suite>) -> Self {
        Self {
            current,
            previous: previous.into_iter().collect(),
            retired_prefixes: Vec::new(),
        }
    }

    /// Names the prefixes of custom backends that are no longer configured, so that their values are never taken for
    /// plaintext.
    #[must_use]
    pub fn with_retired_prefixes(mut self, prefixes: impl IntoIterator<Item = String>) -> Self {
        self.retired_prefixes.extend(prefixes);
        self
    }

    /// The suite that new values are written with.
    pub fn current(&self) -> &Suite {
        &self.current
    }

    /// Whether every suite's ciphertexts open under one key only. See [`Backend::commits_to_key`].
    pub fn commits_to_keys(&self) -> bool {
        self.suites().all(|suite| suite.backend.commits_to_key())
    }

    /// Every prefix that marks a value as ciphertext.
    pub fn prefixes(&self) -> Vec<&str> {
        let mut prefixes = BUILT_IN.to_vec();
        for prefix in self.suites().map(|suite| suite.backend.prefix()).chain(self.retired()) {
            if !prefixes.contains(&prefix) {
                prefixes.push(prefix);
            }
        }

        prefixes
    }

    /// Encrypts a value of a column with the current suite. `aad` comes from [`Binding::encode`](crate::Binding).
    ///
    /// # Errors
    ///
    /// If there is no randomness or the cipher refuses the value.
    pub fn seal(&self, place: Place<'_>, aad: &[u8], plaintext: &[u8]) -> Result<String, SealError> {
        self.seal_with(&self.current.key.field(place), aad, plaintext)
    }

    /// Encrypts one leaf of a JSON column with the current suite.
    ///
    /// # Errors
    ///
    /// As [`Self::seal`].
    pub fn seal_json_leaf(
        &self,
        place: Place<'_>,
        path: JsonPath,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<String, SealError> {
        self.seal_with(&self.current.key.field(place).json_leaf(path), aad, plaintext)
    }

    /// Decrypts a stored value of a column with whichever suite made it.
    ///
    /// # Errors
    ///
    /// See [`OpenError`]. A value that has a known prefix never gives [`OpenError::NotCiphertext`].
    pub fn open(&self, place: Place<'_>, aad: &[u8], text: &str) -> Result<Opened, OpenError> {
        self.open_with(aad, text, |key| key.field(place))
    }

    /// Decrypts one leaf of a JSON column.
    ///
    /// # Errors
    ///
    /// As [`Self::open`].
    pub fn open_json_leaf(
        &self,
        place: Place<'_>,
        path: JsonPath,
        aad: &[u8],
        text: &str,
    ) -> Result<Opened, OpenError> {
        self.open_with(aad, text, |key| key.field(place).json_leaf(path))
    }

    fn suites(&self) -> impl Iterator<Item = &Suite> {
        std::iter::once(&self.current).chain(&self.previous)
    }

    fn retired(&self) -> impl Iterator<Item = &str> {
        self.retired_prefixes.iter().map(String::as_str)
    }

    fn seal_with(&self, key: &FieldKey, aad: &[u8], plaintext: &[u8]) -> Result<String, SealError> {
        let body = self.current.backend.seal(key, aad, plaintext)?;

        Ok(format!("{}{body}", self.current.backend.prefix()))
    }

    fn open_with(&self, aad: &[u8], text: &str, key: impl Fn(&RootKey) -> FieldKey) -> Result<Opened, OpenError> {
        let mut has_known_prefix = false;
        for (position, suite) in self.suites().enumerate() {
            let Some(body) = text.strip_prefix(suite.backend.prefix()) else {
                continue;
            };
            has_known_prefix = true;
            match suite.backend.open(&key(&suite.key), aad, body) {
                Ok(bytes) => {
                    return Ok(Opened {
                        bytes,
                        current: position == 0,
                    });
                }
                // Another suite may have the right key.
                Err(OpenError::NotAuthentic) => {}
                Err(error) => return Err(error),
            }
        }

        if has_known_prefix {
            return Err(OpenError::NotAuthentic);
        }
        if let Some(prefix) = BUILT_IN
            .into_iter()
            .chain(self.retired())
            .find(|prefix| text.starts_with(prefix))
        {
            return Err(OpenError::BackendNotConfigured { found: prefix.into() });
        }

        Err(match unknown_prefix(text) {
            Some(prefix) => OpenError::UnknownPrefix { found: prefix.into() },
            None => OpenError::NotCiphertext,
        })
    }
}

/// The prefix of a value that a backend we don't know could have written.
///
/// A false alarm is harmless, because such a value is reported and left alone. A miss could encrypt it twice. So this
/// also accepts the characters of ordinary base64, except for the `//` of a URL.
fn unknown_prefix(text: &str) -> Option<&str> {
    let (name, body) = text.split_once(':')?;
    let is_sealed = is_prefix_name(name)
        && body.len() >= MINIMUM_BODY
        && !body.starts_with("//")
        && body
            .bytes()
            .all(|byte| is_base64url(byte) || matches!(byte, b'+' | b'/'));

    is_sealed.then(|| &text[..=name.len()])
}

/// How many characters at least follow a prefix. No cipher needs less for its randomness and tag.
pub(crate) const MINIMUM_BODY: usize = 40;

pub(crate) fn is_prefix_name(name: &str) -> bool {
    (2..=16).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
}

pub(crate) fn is_base64url(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'=')
}
