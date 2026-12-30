use thiserror::Error;

/// Why a stored value can't be opened.
///
/// The variants are separate because the difference decides what may happen to the value: only [`Self::NotCiphertext`]
/// allows a caller to treat it as plaintext and encrypt it.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum OpenError {
    /// Nothing marks the value as ciphertext.
    #[error("the stored value isn't encrypted")]
    NotCiphertext,
    /// The value has the shape of ciphertext, under a prefix that no backend has.
    #[error("the stored value looks like the ciphertext of a backend that isn't known")]
    UnknownPrefix {
        /// The prefix, with its colon. It isn't in the message, because the value could be plaintext after all.
        found: Box<str>,
    },
    /// The value was encrypted by a backend that isn't among the configured ones.
    #[error("the stored value was encrypted by the `{found}` backend, which isn't configured")]
    BackendNotConfigured {
        /// The prefix, with its colon.
        found: Box<str>,
    },
    /// The value has a known prefix, but the rest is too short or isn't base64url, or there are blanks around it.
    #[error("the ciphertext is cut short or malformed")]
    Damaged,
    /// No configured key opens the value: another key made it, it belongs to another row or column, or it was altered.
    #[error("no configured key opens the ciphertext in this row and column")]
    NotAuthentic,
    /// The value was decrypted, but isn't of the expected type.
    #[error("the decrypted value isn't {expected}")]
    WrongType {
        /// The expected type, from [`Plaintext::NAME`](crate::Plaintext::NAME).
        expected: &'static str,
    },
}

/// Why a value can't be encrypted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum SealError {
    /// The operating system gave no random bytes.
    #[error("the operating system gave no random bytes")]
    Entropy,
    /// The cipher refused the value.
    #[error("the value couldn't be encrypted")]
    Failed,
    /// The value can't be written in the stored format, such as a JSON document with a number that isn't finite.
    #[error("the value can't be written in the stored format")]
    Unrepresentable,
    /// The number of values doesn't match the columns of the [`Binding`](crate::Binding).
    #[error("the value is bound to {expected} column(s) of its row, but {given} value(s) were given")]
    BindingValues {
        /// How many columns the binding names.
        expected: usize,
        /// How many values were given.
        given: usize,
    },
    /// A column that the value is bound to is empty, so it would tie the value to nothing.
    #[error("the value is bound to `{column}`, which is empty")]
    EmptyBinding {
        /// The name of the column inside the binding.
        column: &'static str,
    },
}

/// Why a key can't be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum KeyError {
    /// The key is empty.
    #[error("the key is empty")]
    Empty,
    /// The text isn't in one of the three accepted forms.
    #[error("the key isn't 64 hex digits, 44 base64url characters or 32 characters of text")]
    Malformed,
    /// A key from a file has fewer than 32 bytes.
    #[error("the key has {0} bytes, and needs at least 32")]
    TooShort(usize),
    /// The operating system gave no random bytes.
    #[error("the operating system gave no random bytes")]
    Entropy,
}

/// Why a blind index can't be computed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum IndexError {
    /// The size isn't between 1 and 512 bits.
    #[error("a blind index has 1 to 512 bits, not {0}")]
    Size(u16),
    /// The slow hash doesn't accept the configured cost.
    #[error("the slow hash doesn't accept this cost")]
    Cost,
    /// The hash couldn't be computed.
    #[error("the blind index couldn't be computed")]
    Failed,
}

/// What [`check_backend`](crate::check_backend) found wrong with a backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum BackendFault {
    /// The prefix isn't 2 to 16 lower-case letters or digits and a colon.
    #[error("the prefix must be 2 to 16 lower-case letters or digits, then a colon")]
    Prefix,
    /// The prefix is that of a backend in this crate, whose values would be opened with the wrong cipher.
    #[error("the prefixes `nacl:`, `brng:` and `fips:` belong to the built-in backends")]
    TakenPrefix,
    /// The backend can't encrypt.
    #[error("the backend couldn't encrypt: {0}")]
    Seal(#[source] SealError),
    /// A ciphertext has fewer than 40 characters, or others than base64url's.
    #[error("a ciphertext must be at least 40 base64url characters after the prefix")]
    Encoding,
    /// Two ciphertexts of one value start alike.
    #[error("equal values must not give ciphertexts that start with the same 40 characters")]
    RepeatedRandomness,
    /// A ciphertext doesn't open to the value it was made from.
    #[error("a ciphertext must open to the value it was made from")]
    RoundTrip,
    /// A ciphertext opens under another key, or fails with the wrong error.
    #[error("another key must give `OpenError::NotAuthentic`")]
    OtherKey,
    /// A ciphertext opens in another row, or fails with the wrong error.
    #[error("another binding must give `OpenError::NotAuthentic`")]
    OtherBinding,
    /// A ciphertext that was cut short opens, or fails with the wrong error.
    #[error("a ciphertext that was cut short must give `OpenError::Damaged` or `OpenError::NotAuthentic`")]
    CutShort,
    /// A ciphertext with a changed character opens, or fails with the wrong error.
    #[error("a ciphertext with a changed character must give `OpenError::Damaged` or `OpenError::NotAuthentic`")]
    Altered,
    /// The backend can't compute a blind index.
    #[error("the backend couldn't compute a blind index: {0}")]
    Index(#[source] IndexError),
    /// A hash for a blind index doesn't have the bytes that the index needs.
    #[error("the hash for an index of {bits} bits must have at least `bits / 8` bytes, and at least one")]
    IndexTooShort {
        /// The size of the index.
        bits: u16,
    },
    /// A blind index is another one each time.
    #[error("a value must always have the same blind index")]
    IndexChanges,
    /// Two keys or two values have the same blind index.
    #[error("the first bits of a blind index must depend on the key and on every byte of the value")]
    IndexRepeats,
    /// The slow hash is the fast one.
    #[error("the slow hash must differ from the fast one")]
    SameHashes,
}
