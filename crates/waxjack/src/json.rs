//! JSON documents in encrypted columns.

use laravel::db::Json;
use serde::Serialize;
use serde::de::DeserializeOwned;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::Plaintext;
use crate::engine::OpenError;
use crate::index::Bytes;
use crate::plaintext::Closed;

const DOCUMENT: &str = "JSON document of the column's type";

impl<T> Closed for Json<T> {}

/// The document isn't overwritten in memory when it's dropped, because only its own type can do that.
impl<T> Plaintext for Json<T>
where
    T: Serialize + DeserializeOwned + Clone + PartialEq + Send + Sync + 'static,
{
    const NAME: &'static str = DOCUMENT;

    fn to_bytes(&self) -> laravel::Result<Bytes> {
        let bytes = Zeroizing::new(serde_json::to_vec(&self.0).map_err(|error| Unsaved::new(&error))?);
        // A document that can't be read again, such as one with a number that isn't finite, would be lost.
        serde_json::from_slice::<T>(&bytes).map_err(|error| Unsaved::new(&error))?;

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

    fn wipe(&mut self) {}
}

/// A document that wouldn't fit its type any more after it's written and read.
#[derive(Debug, Error)]
#[error("the document can't be saved, because its type couldn't read it again: {0}")]
struct Unsaved(String);

impl Unsaved {
    fn new(error: &serde_json::Error) -> Self {
        Self(reason(error))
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

/// What an error of Serde says about the type. The rest of it can have a value from the document, which must not get into
/// a log.
fn reason(error: &serde_json::Error) -> String {
    let message = error.to_string();
    if message.starts_with("missing field `") {
        return message;
    }
    let expected = ["invalid type: ", "invalid value: ", "invalid length "]
        .iter()
        .any(|start| message.starts_with(start))
        .then(|| message.rsplit_once(", expected "))
        .flatten();

    expected.map_or_else(
        || "it can't be read as this type".to_owned(),
        |(_, expected)| format!("a value isn't {expected}"),
    )
}
