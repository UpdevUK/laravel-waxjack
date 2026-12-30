use std::fmt;

use laravel::ErrorContext;
use laravel::db::{Decode, Row};
use thiserror::Error;
use zeroize::Zeroize;

use crate::bound::Tie;
use crate::engine::{Binding, OpenError, Place};
use crate::json::{ClosedKey, JsonMap, Unencrypted};
use crate::{Plaintext, key_ring, plaintext};

/// One encrypted column of a model. `#[derive(Waxjack)]` declares a type for each, such as `UserEmail`.
pub trait ColumnSpec: Send + Sync + 'static {
    /// The type of the column's values.
    type Value: Plaintext;

    #[doc(hidden)]
    const FIELD: Field;
}

/// What the derive knows about an encrypted column.
#[doc(hidden)]
#[derive(Debug, Clone, Copy)]
pub struct Field {
    /// The model's name, for messages.
    pub model: &'static str,
    /// The table's name in the database.
    pub table: &'static str,
    /// The column's name in the database.
    pub column: &'static str,
    /// The names that the keys depend on. They stay the same when the table or column gets another name.
    pub place: Place<'static>,
    /// Which keys of a JSON document are encrypted. `None` if the whole value is.
    pub json: Option<JsonMap>,
    /// What ties its values to their row.
    pub binding: Binding,
    /// The columns of the binding, in the same order.
    pub sources: &'static [Source],
}

/// The name of a column in messages.
#[doc(hidden)]
#[derive(Debug, Clone, Copy)]
pub struct ColumnName {
    model: &'static str,
    column: &'static str,
}

impl fmt::Display for ColumnName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "`{}.{}`", self.model, self.column)
    }
}

/// A column that another one is bound to.
#[doc(hidden)]
#[derive(Debug, Clone, Copy)]
pub struct Source {
    pub column: &'static str,
    /// Reads the column of a row, under the name that it has there.
    pub read: fn(&Row, &str) -> laravel::Result<SourceValue>,
}

/// The value of such a column as text. It's `None` if the column is NULL, or if nothing sets it.
#[doc(hidden)]
pub type SourceValue = Option<String>;

/// A read error with the column's name.
///
/// It's private, because the framework's own error around it hides its type when a model is read. Its source can be found
/// in the error's chain either way.
#[derive(Debug, Error)]
#[error("can't read {name}")]
struct Unreadable<E: std::error::Error + 'static> {
    name: ColumnName,
    source: E,
}

/// A value that is bound to other columns doesn't open with the values that these have.
#[derive(Debug, Error)]
#[error(
    "can't read {name}. It opens only with the {} that it was saved with. Look for an update with a query that has changed \
     that, or for another column of the same name in this query",
    names(.others)
)]
struct Elsewhere {
    name: ColumnName,
    others: &'static [Source],
    source: OpenError,
}

/// The same for a key of a JSON document. That one is tied to its place in the document too.
#[derive(Debug, Error)]
#[error(
    "can't read {name}, because its key `{key}` opens only at its own place in the document and with the {} that it was \
     saved with. Look for an update with a query that has moved the value or changed that, or for another column of the \
     same name in this query",
    names(.others)
)]
struct KeyElsewhere {
    name: ColumnName,
    key: String,
    others: &'static [Source],
    source: OpenError,
}

fn names(columns: &[Source]) -> String {
    let names: Vec<_> = columns.iter().map(|column| format!("`{}`", column.column)).collect();

    names.join(" and ")
}

/// A column that a value is bound to is empty. Then the value would belong to every such row, so PHP refuses it too.
#[derive(Debug, Clone, Copy, Error)]
#[error(
    "{name} is bound to `{other}`, which is {}",
    if *.is_new_row { NOT_SET } else { "empty" }
)]
pub(crate) struct NoSource {
    name: ColumnName,
    other: &'static str,
    is_new_row: bool,
}

const NOT_SET: &str = "empty or isn't set. The value is sealed before the row exists, so it can't be bound to a key or \
                       another value that the database makes: set it, or use a `Uuid` or `Ulid` key";

impl NoSource {
    pub(crate) const fn other(&self) -> &'static str {
        self.other
    }

    /// The same for a row that is about to be created.
    pub(crate) fn in_new_row(self) -> Self {
        Self {
            is_new_row: true,
            ..self
        }
    }
}

/// A decrypted value.
pub(crate) struct Opened<T> {
    pub(crate) value: T,
    /// Whether the current key and backend made the ciphertext.
    pub(crate) is_current: bool,
}

/// How a value is stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Form {
    /// Encrypted with the current key and backend.
    Current,
    /// Encrypted with a previous key.
    Previous,
    /// Not encrypted, at least not all of it.
    Plaintext,
}

/// What a row holds for an encrypted column.
pub(crate) enum Read<T> {
    Ciphertext(String, Tie),
    /// It isn't encrypted yet, at least not all of it, and `WAXJACK_PLAINTEXT_COLUMNS` lists the column.
    Plaintext(T, Tie),
}

impl Field {
    pub(crate) const fn name(&self) -> ColumnName {
        ColumnName {
            model: self.model,
            column: self.column,
        }
    }

    /// Whether a value of the column belongs to one row.
    pub(crate) const fn is_row_bound(&self) -> bool {
        !self.sources.is_empty()
    }

    /// The bytes that tie a value to a row with these values.
    pub(crate) fn aad(&self, values: &[SourceValue]) -> laravel::Result<Vec<u8>> {
        let values: Vec<_> = self
            .sources
            .iter()
            .zip(values)
            .map(|(source, value)| {
                value.as_deref().filter(|value| !value.is_empty()).ok_or(NoSource {
                    name: self.name(),
                    other: source.column,
                    is_new_row: false,
                })
            })
            .collect::<Result<_, _>>()?;

        Ok(self.binding.encode(self.place, &values)?)
    }

    /// The same for a row that a query has read. `index` is the position of the encrypted column.
    pub(crate) fn aad_of(&self, row: &Row, index: usize) -> laravel::Result<Vec<u8>> {
        if !self.is_row_bound() {
            return self.aad(&[]);
        }

        // A query that joins tables can put the same text before the names of all columns of one.
        let names = row.column_names();
        let prefix = names[index].strip_suffix(self.column).unwrap_or_default();
        let values: Vec<_> = self
            .sources
            .iter()
            .map(|source| {
                let prefixed = format!("{prefix}{}", source.column);
                let name = [prefixed.as_str(), source.column]
                    .into_iter()
                    .find(|name| names.contains(name))
                    .ok_or(NotSelected {
                        name: self.name(),
                        other: source.column,
                    })?;

                (source.read)(row, name)
            })
            .collect::<laravel::Result<_>>()?;

        self.aad(&values)
            .map_err(|error| match error.downcast_ref::<NoSource>() {
                Some(source) => self.unreadable(*source),
                None => error,
            })
    }

    pub(crate) fn seal<T: Plaintext>(&self, value: &T, aad: &[u8]) -> laravel::Result<String> {
        self.seal_with(value, aad)
            .with_context(|| format!("can't save {}", self.name()))
    }

    fn seal_with<T: Plaintext>(&self, value: &T, aad: &[u8]) -> laravel::Result<String> {
        let ring = key_ring()?;

        match &self.json {
            Some(map) => map.seal(&ring, self.place, aad, value.to_document(map)?),
            None => Ok(ring.seal(self.place, aad, &value.to_bytes()?)?),
        }
    }

    /// Reads what a row holds for this column.
    pub(crate) fn read<T: Plaintext>(&self, row: &Row, index: usize) -> laravel::Result<Read<T>> {
        let mut text = self.text(row, index)?;
        let tie = match self.unencrypted(&text)? {
            Unencrypted::Everything => Tie::of_plaintext(self, row, index)?,
            Unencrypted::Something => Tie::of_row(self, row, index)?,
            Unencrypted::Nothing => return Ok(Read::Ciphertext(text, Tie::of_row(self, row, index)?)),
        };
        let value = if self.json.is_some() {
            self.open(&text, tie.aad()).ok().map(|opened| opened.value)
        } else {
            T::from_text(&text)
        };
        // Opening it says what is wrong with it. The rest of the row can be read.
        let Some(value) = value else {
            return Ok(Read::Ciphertext(text, Tie::of_row(self, row, index)?));
        };
        text.zeroize();

        Ok(Read::Plaintext(value, tie))
    }

    pub(crate) fn text(&self, row: &Row, index: usize) -> laravel::Result<String> {
        String::decode(row, index)
            .with_context(|| format!("can't read {}: an encrypted column must be a text column", self.name()))
    }

    /// How much of a stored value may be read as plaintext, because `WAXJACK_PLAINTEXT_COLUMNS` lists the column.
    fn unencrypted(&self, text: &str) -> laravel::Result<Unencrypted> {
        let ring = key_ring()?;
        let found = match &self.json {
            Some(map) if plaintext::is_listed(self) => map.unencrypted(&ring, text).unwrap_or(Unencrypted::Nothing),
            Some(_) => Unencrypted::Nothing,
            None if ring.is_ciphertext(text) => Unencrypted::Nothing,
            None => Unencrypted::Everything,
        };

        Ok(if found != Unencrypted::Nothing && plaintext::is_allowed(self) {
            found
        } else {
            Unencrypted::Nothing
        })
    }

    pub(crate) fn open<T: Plaintext>(&self, text: &str, aad: &[u8]) -> laravel::Result<Opened<T>> {
        self.open_with(text, aad).map_err(|error| self.explain(error))
    }

    fn explain(&self, error: laravel::Error) -> laravel::Error {
        let is_elsewhere = error
            .chain()
            .any(|cause| cause.downcast_ref() == Some(&OpenError::NotAuthentic));

        if self.is_row_bound() && is_elsewhere {
            self.elsewhere(error.downcast_ref())
        } else if let Some(source) = error.downcast_ref::<OpenError>() {
            self.unreadable(source.clone())
        } else {
            error.context(format!("can't read {}", self.name()))
        }
    }

    /// Reads a value in whatever form it's stored. There is none if PHP has encrypted a NULL.
    pub(crate) fn recognize<T: Plaintext>(&self, text: &str, aad: &[u8]) -> laravel::Result<(Option<T>, Form)> {
        self.recognize_with(text, aad).map_err(|error| self.explain(error))
    }

    fn recognize_with<T: Plaintext>(&self, text: &str, aad: &[u8]) -> laravel::Result<(Option<T>, Form)> {
        let ring = key_ring()?;
        let form = |is_current| if is_current { Form::Current } else { Form::Previous };
        if let Some(map) = &self.json {
            let is_encrypted = map.unencrypted(&ring, text)? == Unencrypted::Nothing;
            let (document, is_current) = map.open(&ring, self.place, aad, text, || true)?;
            let form = if is_encrypted {
                form(is_current)
            } else {
                Form::Plaintext
            };

            return Ok((Some(T::from_document(document)?), form));
        }

        match ring.open(self.place, aad, text) {
            Ok(opened) if T::is_null_of_php(&opened.bytes) => Ok((None, form(opened.current))),
            Ok(opened) => Ok((Some(T::from_bytes(&opened.bytes)?), form(opened.current))),
            Err(OpenError::NotCiphertext) => {
                let value = T::from_text(text).ok_or(Unencryptable {
                    expected: T::HAS_TEXT.then_some(T::NAME),
                })?;

                Ok((Some(value), Form::Plaintext))
            }
            Err(error) => Err(error.into()),
        }
    }

    fn open_with<T: Plaintext>(&self, text: &str, aad: &[u8]) -> laravel::Result<Opened<T>> {
        let ring = key_ring()?;
        if let Some(map) = &self.json {
            let (document, is_current) = map.open(&ring, self.place, aad, text, || plaintext::is_allowed(self))?;

            return Ok(Opened {
                value: T::from_document(document)?,
                is_current,
            });
        }

        match ring.open(self.place, aad, text) {
            Ok(opened) => Ok(Opened {
                value: T::from_bytes(&opened.bytes)?,
                is_current: opened.current,
            }),
            Err(OpenError::NotCiphertext) if plaintext::is_allowed(self) => {
                Err(OpenError::WrongType { expected: T::NAME }.into())
            }
            Err(error) => Err(error.into()),
        }
    }

    /// The error for a value that isn't where it was saved.
    fn elsewhere(&self, key: Option<&ClosedKey>) -> laravel::Error {
        let (name, others, source) = (self.name(), self.sources, OpenError::NotAuthentic);

        match key {
            Some(ClosedKey { key, .. }) => KeyElsewhere {
                name,
                key: key.clone(),
                others,
                source,
            }
            .into(),
            None => Elsewhere { name, others, source }.into(),
        }
    }

    fn unreadable(&self, source: impl std::error::Error + Send + Sync + 'static) -> laravel::Error {
        Unreadable {
            name: self.name(),
            source,
        }
        .into()
    }
}

/// A plain value that can't be encrypted.
#[derive(Debug, Error)]
#[error(
    "it holds plaintext, and {}",
    .expected.map_or_else(
        || "a text doesn't say which bytes it stands for. Encrypt it with code of your own".to_owned(),
        |expected| format!("that isn't the text of a value of type `{expected}`"),
    )
)]
struct Unencryptable {
    expected: Option<&'static str>,
}

/// A query reads a bound value without the columns that it's bound to.
#[derive(Debug, Error)]
#[error("{name} is bound to `{other}`, so it can only be read together with it: select `{other}` in the same query")]
struct NotSelected {
    name: ColumnName,
    other: &'static str,
}
