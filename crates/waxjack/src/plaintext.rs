use std::collections::HashSet;
use std::sync::{Mutex, PoisonError};

use serde_json::Value;

use crate::column::Field;
use crate::engine::SealError;
use crate::index::Bytes;
use crate::json::JsonMap;
use crate::{WaxjackConfig, engine};

/// A type that an encrypted column can hold: `String`, `Vec<u8>`, `f64`, `bool`, `i8` to `i64`, `u8` to `u32`, and
/// [`Json`](struct@laravel::db::Json) for anything that Serde can write and read.
///
/// The stored formats are those of the PHP package. It has no format for a `u64`, because PHP's integers are signed.
///
/// Only this crate implements it.
#[diagnostic::on_unimplemented(
    message = "an encrypted column can't hold a `{Self}`",
    label = "expected `String`, `Vec<u8>`, `f64`, `bool`, `i8` to `i64`, `u8` to `u32` or `laravel::db::Json<..>`"
)]
pub trait Plaintext: Clone + PartialEq + Send + Sync + 'static + Closed {
    /// What the type is called in an error.
    #[doc(hidden)]
    const NAME: &'static str;

    /// Whether this is a JSON document.
    #[doc(hidden)]
    const IS_JSON: bool = false;

    /// The bytes to encrypt.
    #[doc(hidden)]
    fn to_bytes(&self) -> laravel::Result<Bytes>;

    #[doc(hidden)]
    fn from_bytes(bytes: &[u8]) -> laravel::Result<Self>;

    /// Whether the text of a column that isn't encrypted yet says what its value is.
    #[doc(hidden)]
    const HAS_TEXT: bool = true;

    /// Reads that text.
    #[doc(hidden)]
    fn from_text(text: &str) -> Option<Self>;

    /// The bytes to encrypt for that text.
    #[doc(hidden)]
    fn bytes_of_text(text: &str) -> Option<laravel::Result<Bytes>> {
        Self::from_text(text).map(|mut value| {
            let bytes = value.to_bytes();
            value.wipe();

            bytes
        })
    }

    /// Whether these decrypted bytes are how PHP writes NULL.
    #[doc(hidden)]
    fn is_null_of_php(_: &[u8]) -> bool {
        false
    }

    /// The bytes that PHP makes a blind index of for a NULL. It can't have an index over a number that is NULL.
    #[doc(hidden)]
    const NULL_IN_INDEX_OF_PHP: Option<&'static [u8]> = None;

    /// Overwrites the value in memory, as far as the type allows.
    #[doc(hidden)]
    fn wipe(&mut self);

    /// Whether this is the same value, so that the stored one can stay.
    #[doc(hidden)]
    fn is_same(&self, other: &Self) -> laravel::Result<bool> {
        // As bytes, because a float that isn't a number doesn't equal itself.
        Ok(self.to_bytes()? == other.to_bytes()?)
    }

    /// The document, for a column that encrypts some of its keys. It fails if the document couldn't be read again.
    #[doc(hidden)]
    fn to_document(&self, _: &JsonMap) -> laravel::Result<Value> {
        Err(SealError::Unrepresentable.into())
    }

    #[doc(hidden)]
    fn from_document(_: Value) -> laravel::Result<Self> {
        Err(engine::OpenError::WrongType { expected: Self::NAME }.into())
    }
}

/// Keeps other crates from implementing a trait, so that it can still get more methods.
pub trait Closed {}

/// The formats of the engine.
macro_rules! of_engine {
    () => {
        const NAME: &'static str = <Self as engine::Plaintext>::NAME;

        fn to_bytes(&self) -> laravel::Result<Bytes> {
            Ok(engine::Plaintext::to_bytes(self)?)
        }

        fn from_bytes(bytes: &[u8]) -> laravel::Result<Self> {
            Ok(engine::Plaintext::from_bytes(bytes)?)
        }

        fn wipe(&mut self) {
            engine::Plaintext::wipe(self);
        }
    };
}

impl Closed for String {}

impl Plaintext for String {
    of_engine!();

    const NULL_IN_INDEX_OF_PHP: Option<&'static [u8]> = Some(b"");

    fn from_text(text: &str) -> Option<Self> {
        Some(text.to_owned())
    }
}

impl Closed for Vec<u8> {}

impl Plaintext for Vec<u8> {
    of_engine!();

    const NULL_IN_INDEX_OF_PHP: Option<&'static [u8]> = Some(b"");

    /// PostgreSQL turns a `bytea` column into text like `\x00ff`, which could also be these six characters.
    const HAS_TEXT: bool = false;

    fn from_text(_: &str) -> Option<Self> {
        None
    }
}

impl Closed for bool {}

impl Plaintext for bool {
    of_engine!();

    const NULL_IN_INDEX_OF_PHP: Option<&'static [u8]> = Some(&[0]);

    fn from_text(text: &str) -> Option<Self> {
        match text.trim() {
            "1" | "true" => Some(true),
            "0" | "false" => Some(false),
            _ => None,
        }
    }

    /// It does so for a boolean column that isn't declared as optional.
    fn is_null_of_php(bytes: &[u8]) -> bool {
        bytes == [0]
    }
}

macro_rules! number {
    ($($type:ty)*) => {$(
        impl Closed for $type {}

        impl Plaintext for $type {
            of_engine!();

            fn from_text(text: &str) -> Option<Self> {
                text.trim().parse().ok()
            }
        }
    )*};
}

number!(f64 i8 i16 i32 i64 u8 u16 u32);

/// Whether `WAXJACK_PLAINTEXT_COLUMNS` lists the column. The first time it's asked for a listed column, it warns.
pub(crate) fn is_allowed(field: &Field) -> bool {
    let is_listed = is_listed(field);
    if is_listed
        && laravel::config()
            .get::<Warned>()
            .is_some_and(|warned| warned.is_first(field))
    {
        tracing::warn!(
            "`{}.{}` holds plaintext. Encrypt the table, then remove the column from `WAXJACK_PLAINTEXT_COLUMNS`.",
            field.table,
            field.column
        );
    }

    is_listed
}

/// The same without the warning, for a column that may turn out to be encrypted.
pub(crate) fn is_listed(field: &Field) -> bool {
    laravel::config()
        .get::<WaxjackConfig>()
        .is_some_and(|config| lists(&config.plaintext_columns, field))
}

fn lists(columns: &[String], field: &Field) -> bool {
    columns
        .iter()
        .any(|name| name.rsplit_once('.') == Some((field.table, field.column)))
}

/// The columns that the running application has warned about.
#[derive(Default)]
pub(crate) struct Warned(Mutex<HashSet<(&'static str, &'static str)>>);

impl Warned {
    fn is_first(&self, field: &Field) -> bool {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert((field.table, field.column))
    }
}

#[cfg(test)]
mod tests {
    use super::{Plaintext, lists};
    use crate::column::Field;
    use crate::engine::{Binding, Place};

    #[test]
    fn a_listed_column_is_named_by_its_current_table() {
        let field = Field {
            model: "User",
            table: "shop.users",
            column: "email",
            place: Place {
                table: "members",
                column: "mail",
            },
            json: None,
            binding: Binding::None,
            sources: &[],
        };

        assert!(lists(&["shop.orders.note".into(), "shop.users.email".into()], &field));
        for other in [
            "email",
            "users.email",
            "shop.users.mail",
            "members.mail",
            "members.email",
            "shop.members.email",
            "shop.orders.email",
        ] {
            assert!(!lists(&[other.into()], &field), "{other}");
        }
    }

    #[test]
    fn the_text_of_a_value_depends_on_the_database() {
        for (text, value) in [
            ("1", true),
            ("true", true),
            (" 1 ", true),
            ("0", false),
            ("false", false),
        ] {
            assert_eq!(bool::from_text(text), Some(value), "{text}");
        }
        for text in ["", "2", "yes", "TRUE"] {
            assert_eq!(bool::from_text(text), None, "{text}");
        }

        assert_eq!(i64::from_text(" -42\n"), Some(-42));
        assert_eq!(i8::from_text("128"), None);
        assert_eq!(i64::from_text("42.0"), None);
        assert_eq!(f64::from_text(" 1e+300 "), Some(1e300));
        assert_eq!(f64::from_text("42"), Some(42.0));
        assert_eq!(String::from_text(" as it is ").as_deref(), Some(" as it is "));
        assert_eq!(Vec::<u8>::from_text("\\x00ff"), None);
    }
}
