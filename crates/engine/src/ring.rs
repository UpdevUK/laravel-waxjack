use std::fmt;
use std::sync::Arc;

use sha2::{Digest, Sha384};
use zeroize::Zeroizing;

use crate::backend::{BUILT_IN, is_built_in};
use crate::index::first_bits;
use crate::key::pack;
use crate::{
    Backend, BackendFault, FieldKey, IndexError, IndexHash, IndexSpec, JsonPath, OpenError, Place, RootKey, SealError,
    Transform, check_backend,
};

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
    /// The ring with the suites of the blind indexes, if they aren't those of the values.
    indexes: Option<Arc<Self>>,
    retired_prefixes: Vec<String>,
}

impl KeyRing {
    /// Makes a ring. `previous` is searched in the given order.
    pub fn new(current: Suite, previous: impl IntoIterator<Item = Suite>) -> Self {
        Self {
            current,
            previous: previous.into_iter().collect(),
            indexes: None,
            retired_prefixes: Vec::new(),
        }
    }

    /// Makes blind indexes with the keys and backends of another ring. The values keep those of this one.
    ///
    /// This is for tenants with keys of their own. If all their rings take the index keys from one ring, a single search
    /// finds the rows of every tenant. But then equal values of two tenants have equal hashes, so whoever can read the
    /// database sees that they are equal.
    ///
    /// The previous keys of this ring don't count for searches any more, only those of the other one. So if there are
    /// index rows already, the other ring needs the key that they were made with as a previous one.
    #[must_use]
    pub fn with_index_keys_of(mut self, other: &Self) -> Self {
        self.indexes = Some(Arc::new(other.index_ring().clone()));
        self
    }

    /// Names the prefixes of custom backends that are no longer configured, such as `kms1:`, so that their values are
    /// never taken for plaintext.
    ///
    /// # Errors
    ///
    /// [`BackendFault::Prefix`] if one of them isn't a prefix that a backend can have.
    pub fn with_retired_prefixes(mut self, prefixes: impl IntoIterator<Item = String>) -> Result<Self, BackendFault> {
        for prefix in prefixes {
            if !is_prefix(&prefix) {
                return Err(BackendFault::Prefix);
            }
            self.retired_prefixes.push(prefix);
        }

        Ok(self)
    }

    /// Runs [`check_backend`] on each backend that isn't one of this crate's.
    ///
    /// # Errors
    ///
    /// The first requirement that one of them doesn't meet.
    pub fn check_backends(&self) -> Result<(), BackendFault> {
        self.custom_backends()
            .into_iter()
            .try_for_each(|backend| check_backend(&**backend))
    }

    /// The backends that aren't this crate's, each of them once.
    pub fn custom_backends(&self) -> Vec<&Arc<dyn Backend>> {
        let mut backends: Vec<&Arc<dyn Backend>> = Vec::new();
        for Suite { backend, .. } in self.suites().chain(self.index_ring().suites()) {
            if !is_built_in(&**backend) && !backends.iter().any(|other| Arc::ptr_eq(other, backend)) {
                backends.push(backend);
            }
        }

        backends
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
        let mut prefixes = Vec::new();
        for prefix in self.known_prefixes() {
            if !prefixes.contains(&prefix) {
                prefixes.push(prefix);
            }
        }

        prefixes
    }

    /// Whether anything marks a stored value as ciphertext, also one that can't be opened.
    ///
    /// Only a value without such a mark may be taken for plaintext. [`Self::open`] calls it
    /// [`OpenError::NotCiphertext`].
    pub fn is_ciphertext(&self, text: &str) -> bool {
        let trimmed = trim(text);

        self.known_prefixes().any(|prefix| trimmed.starts_with(prefix))
            || unknown_prefix(trimmed).is_some()
            || self.has_damaged_prefix(trimmed)
    }

    /// The prefix of a value that looks like the ciphertext of a backend that isn't known. It can be plaintext after all.
    /// [`Self::open`] calls it [`OpenError::UnknownPrefix`].
    pub fn unknown_prefix<'t>(&self, text: &'t str) -> Option<&'t str> {
        let trimmed = trim(text);
        let is_known = self.known_prefixes().any(|prefix| trimmed.starts_with(prefix));

        if is_known { None } else { unknown_prefix(trimmed) }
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
        path: JsonPath<'_>,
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
        path: JsonPath<'_>,
        aad: &[u8],
        text: &str,
    ) -> Result<Opened, OpenError> {
        self.open_with(aad, text, |key| key.field(place).json_leaf(path))
    }

    /// Computes the value of a blind index with the current suite. This is what an index row stores.
    ///
    /// `input` is the value after its transformations, or the result of [`compound_input`](crate::compound_input) with
    /// [`COMPOUND_INDEXES`](crate::COMPOUND_INDEXES) as the column.
    ///
    /// # Errors
    ///
    /// If the size or cost isn't possible.
    pub fn index(&self, place: Place<'_>, spec: IndexSpec<'_>, input: &[u8]) -> Result<String, IndexError> {
        Self::index_with(&self.index_ring().current, place, spec, input)
    }

    /// Computes the values that a search has to look for: one per suite, without duplicates. So a search also finds
    /// rows whose index was made with a previous key.
    ///
    /// # Errors
    ///
    /// As [`Self::index`].
    pub fn index_candidates(
        &self,
        place: Place<'_>,
        spec: IndexSpec<'_>,
        input: &[u8],
    ) -> Result<Vec<String>, IndexError> {
        let mut candidates = Vec::new();
        for suite in self.index_ring().suites() {
            let candidate = Self::index_with(suite, place, spec, input)?;
            if !candidates.contains(&candidate) {
                candidates.push(candidate);
            }
        }

        Ok(candidates)
    }

    /// Says how the current suite of the indexes makes one, in 16 hex digits: [`RootKey::id`], then 8 for the backend and the
    /// definition of the index. An index with another label has to be made again.
    ///
    /// `columns` has the name and the transformations of each column. `functions` has the names of the functions in
    /// [`Transform::Custom`], in the same order, and at the end that of the [`Pack`](crate::Pack) function, if the index
    /// has one. When such a function changes and keeps its name, the label stays.
    pub fn index_label(
        &self,
        place: Place<'_>,
        spec: IndexSpec<'_>,
        columns: &[(&str, &[Transform])],
        functions: &[&str],
    ) -> String {
        let hash = match spec.hash {
            IndexHash::Fast => "fast".to_owned(),
            IndexHash::Slow(cost) => {
                let cost = cost.at_least_default();
                format!("{} {} {}", cost.opslimit, cost.memlimit, cost.iterations)
            }
        };
        let columns: Vec<_> = columns
            .iter()
            .flat_map(|(name, transforms)| [(*name).to_owned(), format!("{transforms:?}")])
            .collect();
        let bits = spec.bits.to_string();
        let suite = &self.index_ring().current;
        let mut parts = vec![
            suite.backend.prefix().as_bytes(),
            place.table.as_bytes(),
            place.column.as_bytes(),
            spec.name.as_bytes(),
            bits.as_bytes(),
            hash.as_bytes(),
        ];
        parts.extend(columns.iter().map(String::as_bytes));
        parts.extend(functions.iter().map(|name| name.as_bytes()));
        let definition = Sha384::digest(pack(&parts));

        format!("{}{}", suite.key.id(), base16ct::lower::encode_string(&definition[..4]))
    }

    fn index_with(suite: &Suite, place: Place<'_>, spec: IndexSpec<'_>, input: &[u8]) -> Result<String, IndexError> {
        spec.check()?;
        let key = suite.key.index(place, spec.name);
        let hash = match spec.hash {
            IndexHash::Fast => suite.backend.index_fast(&key, input, spec.bits)?,
            IndexHash::Slow(cost) => suite
                .backend
                .index_slow(&key, input, spec.bits, cost.at_least_default())?,
        };

        Ok(base16ct::lower::encode_string(&first_bits(hash, spec.bits)))
    }

    fn suites(&self) -> impl Iterator<Item = &Suite> {
        std::iter::once(&self.current).chain(&self.previous)
    }

    /// The ring whose suites make the blind indexes.
    fn index_ring(&self) -> &Self {
        self.indexes.as_deref().unwrap_or(self)
    }

    fn retired(&self) -> impl Iterator<Item = &str> {
        self.retired_prefixes.iter().map(String::as_str)
    }

    fn seal_with(&self, key: &FieldKey, aad: &[u8], plaintext: &[u8]) -> Result<String, SealError> {
        let body = self.current.backend.seal(key, aad, plaintext)?;

        Ok(format!("{}{body}", self.current.backend.prefix()))
    }

    fn open_with(&self, aad: &[u8], text: &str, key: impl Fn(&RootKey) -> FieldKey) -> Result<Opened, OpenError> {
        let trimmed = trim(text);
        let is_trimmed = trimmed.len() < text.len();

        let mut has_known_prefix = false;
        for (position, suite) in self.suites().enumerate() {
            let Some(body) = trimmed.strip_prefix(suite.backend.prefix()) else {
                continue;
            };
            if is_trimmed {
                return Err(OpenError::Damaged);
            }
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
                // Whatever a custom backend says, a value with its prefix is no plaintext.
                Err(_) => return Err(OpenError::Damaged),
            }
        }

        if has_known_prefix {
            return Err(OpenError::NotAuthentic);
        }
        if let Some(prefix) = BUILT_IN
            .into_iter()
            .chain(self.retired())
            .find(|prefix| trimmed.starts_with(prefix))
        {
            return Err(OpenError::BackendNotConfigured { found: prefix.into() });
        }

        Err(match unknown_prefix(trimmed) {
            Some(prefix) => OpenError::UnknownPrefix { found: prefix.into() },
            None if self.has_damaged_prefix(trimmed) => OpenError::Damaged,
            None => OpenError::NotCiphertext,
        })
    }

    /// Whether a ciphertext is in the text, but not at its start or with its prefix in another spelling: an import can
    /// leave quotes around a value, change its case or encode its colon.
    fn has_damaged_prefix(&self, text: &str) -> bool {
        let colons = [":", "%3a", "%3A"].map(|colon| text.match_indices(colon));

        colons.into_iter().flatten().any(|(position, colon)| {
            let (before, body) = text.as_bytes().split_at(position);
            let is_sealed = body[colon.len()..]
                .get(..MINIMUM_BODY)
                .is_some_and(|start| start.iter().copied().all(is_base64url));

            is_sealed
                && self.known_prefixes().any(|prefix| {
                    let name = prefix.trim_end_matches(':').as_bytes();
                    let start = before.len().checked_sub(name.len());
                    start.is_some_and(|start| before[start..].eq_ignore_ascii_case(name))
                })
        })
    }

    /// Every prefix, some of them twice.
    fn known_prefixes(&self) -> impl Iterator<Item = &str> {
        let configured = self.suites().map(|suite| suite.backend.prefix());

        BUILT_IN.into_iter().chain(configured).chain(self.retired())
    }
}

/// Removes the blanks that a `char` column or an export can add around a ciphertext. With them it's still no plaintext.
fn trim(text: &str) -> &str {
    text.trim_matches(|character: char| character.is_ascii_whitespace() || character == '\u{feff}')
}

/// The prefix of a value that a backend we don't know could have written.
///
/// A false alarm leaves a value unencrypted and reports it. A miss could encrypt it twice. So this also accepts the
/// characters of ordinary base64, except in a web address.
fn unknown_prefix(text: &str) -> Option<&str> {
    let (name, body) = text.split_once(':')?;
    let is_sealed = is_prefix_name(name)
        && !matches!(name, "http" | "https")
        && body.len() >= MINIMUM_BODY
        && body
            .bytes()
            .all(|byte| is_base64url(byte) || matches!(byte, b'+' | b'/'));

    is_sealed.then(|| &text[..=name.len()])
}

/// How many characters at least follow a prefix. A shorter value couldn't be told from plaintext once its backend isn't
/// configured any more.
pub(crate) const MINIMUM_BODY: usize = 40;

/// Whether a backend can have this prefix, such as `kms1:`: 2 to 16 lower-case letters or digits and a colon.
pub fn is_prefix(prefix: &str) -> bool {
    prefix.strip_suffix(':').is_some_and(is_prefix_name)
}

fn is_prefix_name(name: &str) -> bool {
    (2..=16).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
}

pub(crate) fn is_base64url(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'=')
}
