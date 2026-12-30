//! JSON documents in encrypted columns.

use std::fmt;

use laravel::db::Json;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::engine::{JsonKey, JsonPath, KeyRing, OpenError, Place};
use crate::index::Bytes;
use crate::plaintext::Closed;
use crate::reader::{Form, Reader};
use crate::{Plaintext, engine};

/// Stops the compiler if a column of another type has `leaves`.
#[doc(hidden)]
#[track_caller]
pub const fn has_keys<T: Plaintext>() {
    assert!(
        T::IS_JSON,
        "only a JSON column has keys: write the type as `Ciphered<Json<..>, ..>`"
    );
}

/// Stops the compiler if a JSON column has a blind index.
#[doc(hidden)]
#[track_caller]
pub const fn has_index<T: Plaintext>() {
    assert!(
        !T::IS_JSON,
        "a JSON column can't have a blind index, because one document can be written in several ways: keep the value to \
         search for in a column of its own"
    );
}

const DOCUMENT: &str = "JSON document of the column's type";

impl<T> Closed for Json<T> {}

/// The document isn't overwritten in memory when it's dropped, because only its own type can do that.
impl<T> Plaintext for Json<T>
where
    T: Serialize + DeserializeOwned + Clone + PartialEq + Send + Sync + 'static,
{
    const NAME: &'static str = DOCUMENT;

    const IS_JSON: bool = true;

    fn to_bytes(&self) -> laravel::Result<Bytes> {
        let bytes = Zeroizing::new(serde_json::to_vec(&self.0).map_err(|error| Unsaved::unwritten(&error))?);
        // A document that can't be read again, such as one with a number that isn't finite, would be lost.
        serde_json::from_slice::<T>(&bytes).map_err(|error| Unsaved::unreadable(&error))?;

        Ok(bytes)
    }

    fn from_bytes(bytes: &[u8]) -> laravel::Result<Self> {
        Ok(serde_json::from_slice(bytes)
            .map(Json)
            .map_err(|error| Misfit::new(&error))?)
    }

    fn from_text(text: &str) -> Option<Self> {
        serde_json::from_str(text).ok().map(Json)
    }

    /// The document as it's written, because its type can leave some of it out.
    fn bytes_of_text(text: &str) -> Option<laravel::Result<Bytes>> {
        Self::from_text(text).map(|_| Ok(Zeroizing::new(text.as_bytes().to_vec())))
    }

    fn wipe(&mut self) {}

    /// As the framework compares its JSON columns. The order of the keys doesn't count, because a `HashMap` has another
    /// one each time, and some databases change it.
    fn is_same(&self, other: &Self) -> laravel::Result<bool> {
        let document = |json: &Self| serde_json::to_value(&json.0).map_err(|error| Unsaved::unwritten(&error));

        Ok(document(self)? == document(other)?)
    }

    fn to_document(&self, map: &JsonMap) -> laravel::Result<Value> {
        let mut document = serde_json::to_value(&self.0).map_err(|error| Unsaved::unwritten(&error))?;
        map.make_as_read(&mut document)?;
        T::deserialize(&document).map_err(|error| Unsaved::unreadable(&error))?;

        Ok(document)
    }

    fn from_document(document: Value) -> laravel::Result<Self> {
        Ok(serde_json::from_value(document)
            .map(Json)
            .map_err(|error| Misfit::new(&error))?)
    }
}

/// A document that can't be written, or that couldn't be read again.
#[derive(Debug, Error)]
#[error("the document can't be saved, because {0}")]
struct Unsaved(String);

impl Unsaved {
    fn unwritten(error: &serde_json::Error) -> Self {
        // The other texts can come from the document's own type.
        let known = ["key must be a string", "float key must be finite"];
        let message = error.to_string();
        let reason = known.iter().find(|known| message.starts_with(**known));

        Self(reason.map_or_else(
            || "it can't be written as JSON".to_owned(),
            |reason| format!("it can't be written as JSON: {reason}"),
        ))
    }

    fn unreadable(error: &serde_json::Error) -> Self {
        if error.to_string().starts_with("recursion limit exceeded") {
            return Self("it has more than 127 levels".to_owned());
        }

        Self(format!("its type couldn't read it again: {}", reason(error)))
    }
}

/// A decrypted document that doesn't fit its type.
#[derive(Debug, Error)]
#[error("the document doesn't fit the type of the column: {reason}")]
struct Misfit {
    reason: String,
    source: OpenError,
}

impl Misfit {
    fn new(error: &serde_json::Error) -> Self {
        Self {
            reason: reason(error),
            source: OpenError::WrongType { expected: DOCUMENT },
        }
    }
}

/// What an error of Serde says about the type. The rest of it, and any text that an application's own type writes, can have
/// a value from the document, which must not get into a log.
fn reason(error: &serde_json::Error) -> String {
    let message = error.to_string();
    if let Some((field, _)) = message
        .strip_prefix("missing field `")
        .and_then(|rest| rest.split_once('`'))
    {
        return format!("the field `{field}` is missing");
    }

    ["invalid type: ", "invalid value: ", "invalid length "]
        .iter()
        .any(|start| message.starts_with(start))
        .then(|| message.rsplit_once(", expected "))
        .flatten()
        .and_then(|(_, expected)| known_type(expected))
        .map_or_else(
            || "it can't be read as this type".to_owned(),
            |expected| format!("a value isn't {expected}"),
        )
}

/// The start of a text, if that is how Serde names a type.
fn known_type(text: &str) -> Option<&str> {
    const WORDS: [&str; 9] = [
        "a string",
        "a borrowed string",
        "a character",
        "a boolean",
        "a sequence",
        "a map",
        "a tuple",
        "an array",
        "unit",
    ];
    const NUMBERS: [&str; 14] = [
        "i8", "i16", "i32", "i64", "i128", "isize", "u8", "u16", "u32", "u64", "u128", "usize", "f32", "f64",
    ];
    // `from_str` puts the place in the text behind it.
    let text = text.split_once(" at line ").map_or(text, |(text, _)| text);
    if WORDS.contains(&text) || NUMBERS.contains(&text) {
        return Some(text);
    }

    // `struct Contact with 2 elements`
    let name = ["struct ", "tuple struct ", "unit struct ", "enum "]
        .iter()
        .find_map(|kind| text.strip_prefix(kind))?;
    let end = name.find(' ').unwrap_or(name.len());
    let is_name = !name[..end].is_empty()
        && name[..end]
            .chars()
            .all(|character| character == '_' || character.is_alphanumeric());
    let is_whole = name[end..].is_empty() || name[end..].starts_with(" with ");

    (is_name && is_whole).then(|| &text[..text.len() - name.len() + end])
}

/// Which keys of a JSON column are encrypted, from `#[encrypted(leaves(..), clear(..))]`.
#[doc(hidden)]
#[derive(Debug, Clone, Copy)]
pub struct JsonMap {
    /// The keys that the attribute lists. None of them is inside another.
    pub listed: &'static [Listed],
    /// Whether each encrypted key has to be there.
    pub is_strict: bool,
}

/// A key that the attribute lists.
#[doc(hidden)]
#[derive(Debug)]
pub struct Listed {
    pub path: &'static [Step],
    /// How the value is encrypted. `None` if it's stored as it is.
    pub kind: Option<Kind>,
}

/// One step of the path to a key.
#[doc(hidden)]
#[derive(Debug)]
pub enum Step {
    Key(&'static str),
    Position(u64),
    /// Every position that isn't listed by its number.
    Each,
}

/// What an encrypted key holds. PHP writes each of them in another way.
#[doc(hidden)]
#[derive(Debug, Clone, Copy)]
pub enum Kind {
    Text,
    Int,
    Float,
    Bool,
}

/// Where a value is in a document.
enum Here {
    Key(String),
    Position(u64),
}

/// The way to a value. It's written as in the attribute.
struct Path<'a>(&'a [Here]);

/// An encrypted key of a document.
struct Leaf<'a> {
    at: &'a [Here],
    path: Vec<JsonKey>,
    kind: Kind,
    value: &'a mut Value,
}

/// What a stored document still has as plaintext.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Unencrypted {
    Nothing,
    Something,
    Everything,
}

impl JsonMap {
    /// Makes a new document what it will be when it's read again.
    fn make_as_read(&self, document: &mut Value) -> laravel::Result<()> {
        self.restore_objects(document);

        self.each_leaf(document, &mut |mut leaf| {
            // `5` comes back as `5.0`. The other kinds stay as they are.
            if matches!(leaf.kind, Kind::Float) {
                *leaf.value = leaf.kind.read(&leaf.take_bytes()?)?;
            }

            Ok(())
        })
    }

    /// Encrypts the listed keys of a document.
    pub(crate) fn seal(
        &self,
        ring: &KeyRing,
        place: Place<'_>,
        aad: &[u8],
        mut document: Value,
    ) -> laravel::Result<String> {
        self.each_leaf(&mut document, &mut |mut leaf| {
            let bytes = leaf.take_bytes()?;
            *leaf.value = ring
                .seal_json_leaf(place, JsonPath(&leaf.path), aad, &bytes)
                .map(Value::String)?;

            Ok(())
        })?;

        let text = document.to_string();
        // Serde builds a deeper document than it reads.
        serde_json::from_str::<Value>(&text).map_err(|error| Unsaved::unreadable(&error))?;

        Ok(text)
    }

    /// Decrypts a stored document. Its form is that of the key that needs most work. A key that isn't encrypted yet stays
    /// as it is if `is_plaintext_allowed` says so.
    pub(crate) fn open(
        &self,
        reader: &Reader<'_>,
        text: &str,
        is_plaintext_allowed: impl Fn() -> bool,
    ) -> laravel::Result<(Value, Form)> {
        let mut document = self.read(text)?;
        // A key that isn't listed says more than one that can't be decrypted.
        self.each_leaf(&mut document, &mut |_| Ok(()))?;
        let mut form = Form::Current;
        self.each_leaf(&mut document, &mut |mut leaf| {
            let is_ciphertext = leaf.value.as_str().is_some_and(|text| reader.is_ciphertext(text));
            if !is_ciphertext && is_plaintext_allowed() {
                // It has to be one that can be encrypted.
                let value = leaf.value.clone();
                leaf.take_bytes()?;
                *leaf.value = value;
                form = Form::Plaintext;

                return Ok(());
            }
            let text = leaf.value.as_str().ok_or(OpenError::NotCiphertext);
            let opened = text
                .and_then(|text| reader.open_json_leaf(JsonPath(&leaf.path), text))
                .and_then(|(opened, form)| Ok((leaf.kind.read(&opened.bytes)?, form)));
            let (value, leaf_form) = opened.map_err(|source| ClosedKey {
                key: leaf.name(),
                source,
            })?;
            *leaf.value = value;
            form = form.max(leaf_form);

            Ok(())
        })?;

        Ok((document, form))
    }

    /// What comes of each ciphertext of a stored document. If the document isn't as it should be, some can be missing.
    pub(crate) fn try_to_open(&self, reader: &Reader<'_>, text: &str) -> Vec<Result<(), OpenError>> {
        let mut tried = Vec::new();
        let Ok(mut document) = self.read(text) else {
            return tried;
        };
        // A key that isn't listed ends the walk. What was found before it counts.
        let _ = self.each_leaf(&mut document, &mut |leaf| {
            if let Some(text) = leaf.value.as_str().filter(|text| reader.is_ciphertext(text)) {
                tried.push(reader.open_json_leaf(JsonPath(&leaf.path), text).map(drop));
            }

            Ok(())
        });

        tried
    }

    /// Whether the listed keys of a stored document are encrypted.
    pub(crate) fn unencrypted(&self, ring: &KeyRing, text: &str) -> laravel::Result<Unencrypted> {
        let mut document = self.read(text)?;
        let (mut encrypted, mut plain) = (false, false);
        self.each_leaf(&mut document, &mut |leaf| {
            let found = if is_ciphertext(ring, leaf.value) {
                &mut encrypted
            } else {
                &mut plain
            };
            *found = true;

            Ok(())
        })?;

        Ok(match (plain, encrypted) {
            (false, _) => Unencrypted::Nothing,
            (true, true) => Unencrypted::Something,
            (true, false) => Unencrypted::Everything,
        })
    }

    fn read(&self, text: &str) -> laravel::Result<Value> {
        let mut document = serde_json::from_str(text).map_err(|_| OpenError::WrongType {
            expected: "JSON document",
        })?;
        self.restore_objects(&mut document);

        Ok(document)
    }

    /// PHP writes `[]` for an object without keys, so that becomes an object again wherever the attribute lists keys.
    fn restore_objects(&self, document: &mut Value) {
        for listed in self.listed {
            restore_objects(document, listed.path);
        }
    }

    /// Visits the encrypted keys of a document that aren't null. It fails if the document has a key that isn't listed.
    fn each_leaf(&self, document: &mut Value, visit: &mut Visit<'_>) -> laravel::Result<()> {
        let listed: Vec<_> = self.listed.iter().collect();

        self.walk(document, &mut Vec::new(), &listed, visit)
    }

    /// `listed` has the listed keys at or below this value.
    fn walk(
        &self,
        value: &mut Value,
        at: &mut Vec<Here>,
        listed: &[&Listed],
        visit: &mut Visit<'_>,
    ) -> laravel::Result<()> {
        let depth = at.len();
        // None of them is inside another, so this one is alone.
        if let [Listed { path, kind }] = listed
            && path.len() == depth
        {
            return match kind {
                Some(kind) if !value.is_null() => visit(Leaf {
                    at,
                    path: path.iter().zip(&*at).map(|(step, here)| step.key(here)).collect(),
                    kind: *kind,
                    value,
                }),
                _ => Ok(()),
            };
        }

        if self.is_strict {
            self::check_complete(value, at, listed)?;
        }
        let children: Vec<_> = match value {
            Value::Null => Vec::new(),
            Value::Object(object) => object
                .iter_mut()
                .map(|(key, value)| (Here::Key(key.clone()), value))
                .collect(),
            Value::Array(list) => (0..).map(Here::Position).zip(list).collect(),
            _ => return Err(NotAnObject(Path(at).to_string()).into()),
        };
        for (here, value) in children {
            let below = below(listed, depth, &here);
            at.push(here);
            if below.is_empty() {
                return Err(Unlisted(Path(at).to_string()).into());
            }
            self.walk(value, at, &below, visit)?;
            at.pop();
        }

        Ok(())
    }
}

type Visit<'a> = dyn FnMut(Leaf<'_>) -> laravel::Result<()> + 'a;

/// The listed keys that are at or below a child of a value.
fn below<'a>(listed: &[&'a Listed], depth: usize, here: &Here) -> Vec<&'a Listed> {
    let those = |is_there: &dyn Fn(&Step) -> bool| -> Vec<_> {
        let there = listed.iter().filter(|listed| is_there(&listed.path[depth]));

        there.copied().collect()
    };
    let named = those(&|step| step.is(here));

    match here {
        Here::Position(_) if named.is_empty() => those(&|step| matches!(step, Step::Each)),
        _ => named,
    }
}

/// Fails if a value lacks a child that leads to an encrypted key.
fn check_complete(value: &Value, at: &[Here], listed: &[&Listed]) -> laravel::Result<()> {
    let is_there = |step: &Step| match (step, value) {
        (Step::Each, _) => true,
        (_, Value::Object(object)) => object.keys().any(|key| step.is(&Here::Key(key.clone()))),
        (_, Value::Array(list)) => (0..).zip(list).any(|(position, _)| step.is(&Here::Position(position))),
        _ => false,
    };
    let missing = listed
        .iter()
        .filter(|listed| listed.kind.is_some())
        .find(|listed| !is_there(&listed.path[at.len()]));

    match missing {
        Some(listed) => Err(Missing(listed.to_string()).into()),
        None => Ok(()),
    }
}

/// Turns the empty lists on the way to a listed key into empty objects, if the attribute has a name for what is in them.
fn restore_objects(value: &mut Value, path: &[Step]) {
    let Some((step, rest)) = path.split_first() else {
        return;
    };
    match (step, value) {
        // In PHP, `"0"` is a position too, so that one can be meant for a list.
        (Step::Key(key), value) if !is_position(key) && value.as_array().is_some_and(Vec::is_empty) => {
            *value = Value::Object(serde_json::Map::new());
        }
        (Step::Key(key), Value::Object(object)) => {
            if let Some(value) = object.get_mut(*key) {
                restore_objects(value, rest);
            }
        }
        (Step::Position(position), Value::Array(list)) => {
            let position = usize::try_from(*position).ok();
            if let Some(value) = position.and_then(|position| list.get_mut(position)) {
                restore_objects(value, rest);
            }
        }
        (Step::Each, Value::Array(list)) => list.iter_mut().for_each(|value| restore_objects(value, rest)),
        _ => {}
    }
}

fn is_position(key: &str) -> bool {
    key.parse::<u64>().is_ok_and(|position| position.to_string() == key)
}

fn is_ciphertext(ring: &KeyRing, value: &Value) -> bool {
    value.as_str().is_some_and(|text| ring.is_ciphertext(text))
}

impl Leaf<'_> {
    fn name(&self) -> String {
        Path(self.at).to_string()
    }

    /// Takes the value out of the document, to encrypt it.
    fn take_bytes(&mut self) -> laravel::Result<Bytes> {
        let found = Found::of(self.value, self.kind);
        let bytes = self.kind.to_bytes(self.value.take());

        Ok(bytes.ok_or_else(|| WrongKind {
            key: self.name(),
            kind: self.kind,
            found,
        })?)
    }
}

impl Step {
    /// Whether this leads to a child. PHP's arrays don't tell `5` from `"5"`, so neither does this.
    fn is(&self, here: &Here) -> bool {
        match (self, here) {
            (Self::Key(step), Here::Key(key)) => step == key,
            (Self::Key(step), Here::Position(position)) => *step == position.to_string(),
            (Self::Position(step), Here::Key(key)) => step.to_string() == *key,
            (Self::Position(step), Here::Position(position)) => step == position,
            (Self::Each, _) => false,
        }
    }

    /// The step for the key that encrypts the value.
    fn key(&self, here: &Here) -> JsonKey {
        match (self, here) {
            (Self::Key(key), _) => JsonKey::Name(key),
            (Self::Position(position), _) | (Self::Each, Here::Position(position)) => JsonKey::Position(*position),
            (Self::Each, Here::Key(_)) => unreachable!("only a position leads to `Each`"),
        }
    }
}

impl Kind {
    /// `None` if the value is of another kind.
    fn to_bytes(self, value: Value) -> Option<Bytes> {
        let bytes = match (self, value) {
            (Self::Text, Value::String(text)) => return Some(Zeroizing::new(text.into_bytes())),
            (Self::Int, Value::Number(number)) => number.as_i64()?.to_bytes(),
            // A document from a browser has `5` for `5.0`.
            (Self::Float, Value::Number(number)) => number
                .as_f64()
                .filter(|float| number.is_f64() || float.to_string() == number.to_string())?
                .to_bytes(),
            (Self::Bool, Value::Bool(boolean)) => boolean.to_bytes(),
            _ => return None,
        };

        bytes.ok()
    }

    fn read(self, bytes: &[u8]) -> Result<Value, OpenError> {
        fn read<T: engine::Plaintext + Into<Value>>(bytes: &[u8]) -> Result<Value, OpenError> {
            T::from_bytes(bytes).map(Into::into)
        }

        match self {
            Self::Text => read::<String>(bytes),
            Self::Int => read::<i64>(bytes),
            // JSON has no infinity.
            Self::Float => read::<f64>(bytes).and_then(|value| {
                (!value.is_null())
                    .then_some(value)
                    .ok_or(OpenError::WrongType { expected: "float" })
            }),
            Self::Bool => read::<bool>(bytes),
        }
    }
}

/// As the attribute has it.
impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Text => "text",
            Self::Int => "int",
            Self::Float => "float",
            Self::Bool => "bool",
        })
    }
}

impl fmt::Display for Path<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, here) in self.0.iter().enumerate() {
            match here {
                Here::Key(key) => write_key(f, key, index == 0)?,
                Here::Position(position) => write!(f, "[{position}]")?,
            }
        }

        Ok(())
    }
}

impl fmt::Display for Listed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, step) in self.path.iter().enumerate() {
            match step {
                Step::Key(key) => write_key(f, key, index == 0)?,
                Step::Position(position) => write!(f, "[{position}]")?,
                Step::Each => f.write_str("[*]")?,
            }
        }

        Ok(())
    }
}

fn write_key(f: &mut fmt::Formatter<'_>, key: &str, is_first: bool) -> fmt::Result {
    let is_name = !key.starts_with(|first: char| first.is_ascii_digit())
        && key
            .chars()
            .all(|character| character == '_' || character.is_ascii_alphanumeric())
        && !key.is_empty();

    match (is_name, is_first) {
        (true, true) => f.write_str(key),
        (true, false) => write!(f, ".{key}"),
        (false, _) => write!(f, "[{key:?}]"),
    }
}

/// A key that would be stored without encryption, and nobody has said so.
#[derive(Debug, Error)]
#[error(
    "the document has the key `{0}`, and `#[encrypted(..)]` doesn't list it. Add it to `leaves(..)` to encrypt it, or to \
     `clear(..)` to store it as it is"
)]
struct Unlisted(String);

#[derive(Debug, Error)]
#[error("the document has no `{0}`, and the column is `strict`")]
struct Missing(String);

#[derive(Debug, Error)]
#[error(
    "{} holds a single value, and `#[encrypted(..)]` lists keys inside it",
    if .0.is_empty() { "the document".to_owned() } else { format!("`{}`", .0) }
)]
struct NotAnObject(String);

#[derive(Debug, Error)]
#[error("`{key}` can't be encrypted as `{kind}`, because it holds {found}")]
struct WrongKind {
    key: String,
    kind: Kind,
    found: Found,
}

/// What is in the place of a value that can't be encrypted, and what to do about it.
#[derive(Debug)]
enum Found {
    Object,
    List,
    Other(Kind),
    NoRoom(Kind),
}

impl Found {
    fn of(value: &Value, wanted: Kind) -> Self {
        match (value, wanted) {
            (Value::Object(_), _) => Self::Object,
            (Value::Array(_), _) => Self::List,
            (Value::Bool(_), _) => Self::Other(Kind::Bool),
            (Value::Number(number), Kind::Int) if number.is_f64() => Self::Other(Kind::Float),
            (Value::Number(_), Kind::Int) => Self::NoRoom(Kind::Int),
            (Value::Number(number), _) if number.is_f64() => Self::Other(Kind::Float),
            (Value::Number(number), _) if number.is_i64() => Self::Other(Kind::Int),
            (Value::Number(_), kind) => Self::NoRoom(kind),
            (Value::String(_) | Value::Null, _) => Self::Other(Kind::Text),
        }
    }
}

impl fmt::Display for Found {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Object => f.write_str("an object. In `leaves(..)`, list the keys inside it"),
            Self::List => f.write_str("a list. In `leaves(..)`, list its positions, with `[*]` for all of them"),
            Self::Other(kind) => write!(f, "another type. In `leaves(..)`, that is `= {kind}`"),
            Self::NoRoom(kind) => write!(f, "a number that is too large for `{kind}`"),
        }
    }
}

/// An encrypted key that can't be read.
#[derive(Debug, Error)]
#[error("its key `{key}`")]
pub(crate) struct ClosedKey {
    pub(crate) key: String,
    source: OpenError,
}

#[cfg(test)]
mod tests {
    use super::known_type;

    #[test]
    fn only_names_of_types_are_kept() {
        for text in [
            "a string",
            "u64",
            "unit",
            "struct Contact",
            "enum Kind",
            "tuple struct Pair",
        ] {
            assert_eq!(known_type(text), Some(text));
        }
        assert_eq!(known_type("struct Pair with 2 elements"), Some("struct Pair"));
        assert_eq!(known_type("i64 at line 1 column 9"), Some("i64"));

        for text in [
            "",
            "11 digits, found 5",
            "a string like 5",
            "struct ",
            "struct 5, 6",
            "struct Pair or 5",
            "5",
        ] {
            assert_eq!(known_type(text), None, "{text}");
        }
    }
}
