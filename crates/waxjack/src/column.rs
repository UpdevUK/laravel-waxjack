use std::fmt;
use std::sync::Arc;

use laravel::ErrorContext;
use laravel::db::{self, Decode, Row};
use serde_json::Value;
use thiserror::Error;
use zeroize::Zeroize;

use crate::bound::{Binds, Tie};
use crate::engine::{Binding, KeyRing, OpenError, Place};
use crate::index::Bytes;
use crate::json::{ClosedKey, JsonMap, Unencrypted};
use crate::reader::{Context, Form, Reader};
use crate::{Plaintext, active_tenant, key_ring, plaintext, tenant};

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
    pub(crate) column: &'static str,
    /// Reads the column of a row, under the name that it has there.
    pub(crate) read: fn(&Row, &str) -> laravel::Result<SourceValue>,
    /// See [`Binds::source_of_text`].
    pub(crate) of_text: fn(&str) -> Option<String>,
    /// See [`Binds::values_of_text`].
    pub(crate) values: fn(&str) -> Vec<db::Value<'static>>,
}

impl Source {
    /// Describes a column with values of this type.
    pub const fn of<C: Binds + Decode>(column: &'static str) -> Self {
        Self {
            column,
            read: |row, name| row.try_get::<C>(name)?.source(),
            of_text: C::source_of_text,
            values: C::values_of_text,
        }
    }
}

/// The value of such a column as text. It's `None` if the column is NULL, or if nothing sets it.
#[doc(hidden)]
pub type SourceValue = Option<String>;

/// A read error with the column's name.
///
/// It's private, because the framework's own error around it hides its type when a model is read. Its source can be found
/// in the error's chain either way.
#[derive(Debug, Error)]
#[error("can't read {name}{whose_keys}")]
struct Unreadable<E: std::error::Error + 'static> {
    name: ColumnName,
    /// See [`tenant::whose_keys`].
    whose_keys: String,
    source: E,
}

/// The application reads a column that isn't encrypted, or not for every row yet.
#[derive(Debug, Error)]
#[error(
    "can't read {name}. If its table is still being encrypted, add `{table}.{column}` to `WAXJACK_PLAINTEXT_COLUMNS`"
)]
struct NotEncryptedYet {
    name: ColumnName,
    table: &'static str,
    column: &'static str,
    source: OpenError,
}

/// A value that is bound to other columns doesn't open with the values that these have.
#[derive(Debug, Error)]
#[error(
    "can't read {name}{whose_keys}. It opens only with the {} that it was saved with, so look for an update with a query \
     that has changed that, and for another column of the same name in this query. If the value is older than its binding \
     or the name of the table, it doesn't open either. `waxjack:encrypt --help` says how to repair such values",
    names(.others)
)]
struct Elsewhere {
    name: ColumnName,
    whose_keys: String,
    others: &'static [Source],
    source: OpenError,
}

/// The same for a key of a JSON document. That one is tied to its place in the document too.
#[derive(Debug, Error)]
#[error(
    "can't read {name}{whose_keys}, because its key `{key}` opens only at its own place in the document and with the {} \
     that it was saved with. So look for an update with a query that has moved the value or changed the other column, and \
     for another column of the same name in this query. If the value is older than its binding or the name of the table, \
     it doesn't open either. `waxjack:encrypt --help` says how to repair such values",
    names(.others)
)]
struct KeyElsewhere {
    name: ColumnName,
    whose_keys: String,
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

/// What a row holds for an encrypted column.
pub(crate) enum Read<T> {
    Ciphertext(String, Tie),
    /// It isn't encrypted yet, at least not all of it, and `WAXJACK_PLAINTEXT_COLUMNS` lists the column.
    Plaintext {
        value: T,
        /// The stored value, encrypted now with the keys of `ring`.
        ciphertext: String,
        ring: Arc<KeyRing>,
        tie: Tie,
    },
}

/// A stored value in whatever form it was.
pub(crate) struct Recognized<T> {
    /// `None` if PHP has encrypted a NULL.
    pub(crate) value: Option<T>,
    pub(crate) form: Form,
    /// The value under the current key, unless the stored one is or there is no value.
    pub(crate) sealed: Option<String>,
}

/// What a value holds before it becomes one of the column's type. That type can leave out some of a JSON document, so
/// everything that gets a new ciphertext is sealed from this.
#[derive(Clone)]
enum Content {
    Bytes(Bytes),
    /// A document with some encrypted keys.
    Document(Value, JsonMap),
}

impl Content {
    fn into_value<T: Plaintext>(self) -> laravel::Result<T> {
        match self {
            Self::Bytes(bytes) => T::from_bytes(&bytes),
            Self::Document(document, _) => T::from_document(document),
        }
    }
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
        self.encode(self.place, values)
    }

    fn encode(&self, place: Place<'_>, values: &[SourceValue]) -> laravel::Result<Vec<u8>> {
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

        Ok(self.binding.encode(place, &values)?)
    }

    /// The same for a row that a query has read. `index` is the position of the encrypted column.
    pub(crate) fn aad_of(&self, row: &Row, index: usize) -> laravel::Result<Vec<u8>> {
        self.aad_of_values(self.place, &self.sources_of(row, index)?)
    }

    /// The same if the keys depend on these names, and if the other columns have these values.
    pub(crate) fn aad_of_values(&self, place: Place<'_>, values: &[SourceValue]) -> laravel::Result<Vec<u8>> {
        self.encode(place, values)
            .map_err(|error| match error.downcast_ref::<NoSource>() {
                Some(source) => self.unreadable(*source),
                None => error,
            })
    }

    /// What a row has in the columns that the encrypted one is bound to.
    pub(crate) fn sources_of(&self, row: &Row, index: usize) -> laravel::Result<Vec<SourceValue>> {
        if !self.is_row_bound() {
            return Ok(Vec::new());
        }

        // A query that joins tables can put the same text before the names of all columns of one.
        let names = row.column_names();
        let prefix = names[index].strip_suffix(self.column).unwrap_or_default();
        self.sources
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
            .collect()
    }

    pub(crate) fn seal<T: Plaintext>(&self, value: &T, aad: &[u8]) -> laravel::Result<String> {
        self.seal_with(value, aad)
            .with_context(|| format!("can't save {}", self.name()))
    }

    fn seal_with<T: Plaintext>(&self, value: &T, aad: &[u8]) -> laravel::Result<String> {
        let content = match self.json {
            Some(map) => Content::Document(value.to_document(&map)?, map),
            None => Content::Bytes(value.to_bytes()?),
        };

        self.seal_content(content, aad)
    }

    fn seal_content(&self, content: Content, aad: &[u8]) -> laravel::Result<String> {
        let ring = key_ring()?;

        match content {
            Content::Bytes(bytes) => Ok(ring.seal(self.place, aad, &bytes)?),
            Content::Document(document, map) => map.seal(&ring, self.place, aad, document),
        }
    }

    /// Encrypts the value of a ciphertext again, for the row that `to` belongs to.
    /// `ring` has the keys of the ciphertext.
    pub(crate) fn seal_again(
        &self,
        ring: &KeyRing,
        ciphertext: &str,
        from: &[u8],
        to: &[u8],
    ) -> laravel::Result<String> {
        // Somebody has read it, so only the keys can be others now.
        let (content, _) = self
            .decrypt(&Reader::of(ring, &[self.context(from)]), ciphertext, || false)
            .with_context(|| {
                let active = active_tenant().map_or_else(|| "in use".to_owned(), |tenant| format!("of tenant `{tenant}`"));
                format!(
                    "can't save a copy in {}: it was encrypted with other keys than those {active}. Give the plain value",
                    self.name(),
                )
            })?;

        self.seal_content(content, to)
            .with_context(|| format!("can't save {}", self.name()))
    }

    /// What the column's values are encrypted with in a row with these bytes.
    pub(crate) fn context<'a>(&self, aad: &'a [u8]) -> Context<'a> {
        Context {
            place: self.place,
            aad: aad.into(),
        }
    }

    /// Decrypts a stored value.
    fn decrypt(
        &self,
        reader: &Reader<'_>,
        text: &str,
        is_plaintext_allowed: impl Fn() -> bool,
    ) -> laravel::Result<(Content, Form)> {
        if let Some(map) = self.json {
            let (document, form) = map.open(reader, text, is_plaintext_allowed)?;

            return Ok((Content::Document(document, map), form));
        }
        let (opened, form) = reader.open(text)?;

        Ok((Content::Bytes(opened.bytes), form))
    }

    /// Reads what a row holds for this column.
    pub(crate) fn read<T: Plaintext>(&self, row: &Row, index: usize) -> laravel::Result<Read<T>> {
        let mut text = self.text(row, index)?;
        let tie = match self.unencrypted(&text)? {
            Unencrypted::Everything => Tie::of_plaintext(self, row, index)?,
            Unencrypted::Something => Tie::of_row(self, row, index)?,
            Unencrypted::Nothing => return Ok(Read::Ciphertext(text, Tie::of_row(self, row, index)?)),
        };
        let Ok(Recognized {
            value: Some(value),
            sealed: Some(ciphertext),
            ..
        }) = self.recognize(&text, &[self.context(tie.aad())], &[])
        else {
            // Opening it says what is wrong with it. The rest of the row can be read.
            return Ok(Read::Ciphertext(text, Tie::of_row(self, row, index)?));
        };
        text.zeroize();

        Ok(Read::Plaintext {
            value,
            ciphertext,
            ring: key_ring()?,
            tie,
        })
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

    pub(crate) fn open<T: Plaintext>(&self, ring: &KeyRing, text: &str, aad: &[u8]) -> laravel::Result<Opened<T>> {
        self.open_with(ring, text, aad)
            .map_err(|error| match error.downcast_ref() {
                Some(source @ OpenError::NotCiphertext) if !plaintext::is_listed(self) => NotEncryptedYet {
                    name: self.name(),
                    table: self.table,
                    column: self.column,
                    source: source.clone(),
                }
                .into(),
                _ => self.explain(error),
            })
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

    /// Reads a value in whatever form it's stored.
    pub(crate) fn recognize<T: Plaintext>(
        &self,
        text: &str,
        contexts: &[Context<'_>],
        plaintext_prefixes: &[String],
    ) -> laravel::Result<Recognized<T>> {
        let ring = key_ring()?;
        let reader = Reader {
            ring: &ring,
            contexts,
            plaintext_prefixes,
        };

        self.recognize_with(&reader, text).map_err(|error| self.explain(error))
    }

    fn recognize_with<T: Plaintext>(&self, reader: &Reader<'_>, text: &str) -> laravel::Result<Recognized<T>> {
        let (content, form) = match self.decrypt(reader, text, || true) {
            Ok((Content::Bytes(bytes), form)) if T::is_null_of_php(&bytes) => {
                return Ok(Recognized {
                    value: None,
                    form,
                    sealed: None,
                });
            }
            Ok(found) => found,
            Err(error) if self.json.is_none() && error.downcast_ref() == Some(&OpenError::NotCiphertext) => {
                let bytes = T::bytes_of_text(text).ok_or(Unencryptable {
                    expected: T::HAS_TEXT.then_some(T::NAME),
                })?;

                (Content::Bytes(bytes?), Form::Plaintext)
            }
            Err(error) => return Err(error),
        };
        let value = content.clone().into_value()?;
        let sealed = (form != Form::Current).then(|| self.seal_content(content, &reader.contexts[0].aad));

        Ok(Recognized {
            value: Some(value),
            form,
            sealed: sealed.transpose()?,
        })
    }

    /// What comes of each ciphertext of a stored value, whether or not the rest of it is as it should be.
    pub(crate) fn try_to_open(&self, reader: &Reader<'_>, text: &str) -> Vec<Result<(), OpenError>> {
        match self.json {
            Some(map) => map.try_to_open(reader, text),
            None => vec![reader.open(text).map(drop)],
        }
    }

    fn open_with<T: Plaintext>(&self, ring: &KeyRing, text: &str, aad: &[u8]) -> laravel::Result<Opened<T>> {
        let is_plaintext_allowed = || plaintext::is_allowed(self);
        let opened = self.decrypt(&Reader::of(ring, &[self.context(aad)]), text, is_plaintext_allowed);
        let (content, form) = opened.map_err(|error| {
            let is_plaintext = self.json.is_none() && error.downcast_ref() == Some(&OpenError::NotCiphertext);
            if is_plaintext && is_plaintext_allowed() {
                OpenError::WrongType { expected: T::NAME }.into()
            } else {
                error
            }
        })?;

        Ok(Opened {
            value: content.into_value()?,
            is_current: form == Form::Current,
        })
    }

    /// The error for a value that isn't where it was saved.
    fn elsewhere(&self, key: Option<&ClosedKey>) -> laravel::Error {
        let (name, others, source) = (self.name(), self.sources, OpenError::NotAuthentic);
        let whose_keys = tenant::whose_keys();

        match key {
            Some(ClosedKey { key, .. }) => KeyElsewhere {
                name,
                whose_keys,
                key: key.clone(),
                others,
                source,
            }
            .into(),
            None => Elsewhere {
                name,
                whose_keys,
                others,
                source,
            }
            .into(),
        }
    }

    fn unreadable(&self, source: impl std::error::Error + Send + Sync + 'static) -> laravel::Error {
        Unreadable {
            name: self.name(),
            whose_keys: tenant::whose_keys(),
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
