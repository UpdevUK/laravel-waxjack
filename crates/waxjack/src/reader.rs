//! Opens stored values, also those that were encrypted under other circumstances.

use std::borrow::Cow;

use crate::engine::{JsonPath, KeyRing, OpenError, Opened, Place};

/// What a value is encrypted with, apart from the key.
pub(crate) struct Context<'a> {
    /// The names that the keys depend on.
    pub(crate) place: Place<'a>,
    /// The bytes that tie the value to its row.
    pub(crate) aad: Cow<'a, [u8]>,
}

/// How a value is stored. The later ones need more work.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Form {
    /// Encrypted with the current key and backend.
    Current,
    /// Encrypted with a previous key.
    Previous,
    /// Encrypted in another context than the one that its column has now.
    Misplaced,
    /// Not encrypted, at least not all of it.
    Plaintext,
}

/// Opens the values of a column in one row.
pub(crate) struct Reader<'a> {
    pub(crate) ring: &'a KeyRing,
    /// The context that the values should have. After it, those that they may have had before.
    pub(crate) contexts: &'a [Context<'a>],
    /// Prefixes that belong to plaintext, although they look like those of a backend.
    pub(crate) plaintext_prefixes: &'a [String],
}

impl<'a> Reader<'a> {
    /// For values that are as they should be.
    pub(crate) const fn of(ring: &'a KeyRing, contexts: &'a [Context<'a>; 1]) -> Self {
        Self {
            ring,
            contexts,
            plaintext_prefixes: &[],
        }
    }

    pub(crate) fn is_ciphertext(&self, text: &str) -> bool {
        self.ring.is_ciphertext(text) && !self.has_plaintext_prefix(text)
    }

    pub(crate) fn open(&self, text: &str) -> Result<(Opened, Form), OpenError> {
        self.try_contexts(text, |context| self.ring.open(context.place, &context.aad, text))
    }

    /// Opens an encrypted key of a JSON document.
    pub(crate) fn open_json_leaf(&self, path: JsonPath<'_>, text: &str) -> Result<(Opened, Form), OpenError> {
        self.try_contexts(text, |context| {
            self.ring.open_json_leaf(context.place, path, &context.aad, text)
        })
    }

    fn try_contexts(
        &self,
        text: &str,
        open: impl Fn(&Context<'_>) -> Result<Opened, OpenError>,
    ) -> Result<(Opened, Form), OpenError> {
        for (position, context) in self.contexts.iter().enumerate() {
            match open(context) {
                Ok(opened) => {
                    let form = match (position, opened.current) {
                        (0, true) => Form::Current,
                        (0, false) => Form::Previous,
                        _ => Form::Misplaced,
                    };
                    return Ok((opened, form));
                }
                // Another context can be the right one. The other errors don't depend on it.
                Err(OpenError::NotAuthentic) => {}
                Err(OpenError::UnknownPrefix { .. }) if self.has_plaintext_prefix(text) => {
                    return Err(OpenError::NotCiphertext);
                }
                Err(error) => return Err(error),
            }
        }

        Err(OpenError::NotAuthentic)
    }

    fn has_plaintext_prefix(&self, text: &str) -> bool {
        self.ring
            .unknown_prefix(text)
            .is_some_and(|found| self.plaintext_prefixes.iter().any(|prefix| prefix == found))
    }
}
