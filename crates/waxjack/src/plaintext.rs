use std::collections::HashSet;
use std::sync::{Mutex, PoisonError};

use crate::column::Field;
use crate::{WaxjackConfig, engine};

/// A type that an encrypted column can hold: `String`, `Vec<u8>`, `f64`, `bool`, `i8` to `i64` and `u8` to `u32`.
///
/// The stored formats are those of the PHP package. It has no format for a `u64`, because PHP's integers are signed.
///
/// Only this crate implements it.
#[diagnostic::on_unimplemented(
    message = "an encrypted column can't hold a `{Self}`",
    label = "expected `String`, `Vec<u8>`, `f64`, `bool`, `i8` to `i64` or `u8` to `u32`"
)]
pub trait Plaintext: engine::Plaintext + Closed {
    /// Reads the text of a column that isn't encrypted yet.
    #[doc(hidden)]
    fn from_text(text: &str) -> Option<Self>;
}

/// Keeps other crates from implementing a trait, so that it can still get more methods.
pub trait Closed {}

impl Plaintext for String {
    fn from_text(text: &str) -> Option<Self> {
        Some(text.to_owned())
    }
}

impl Plaintext for Vec<u8> {
    /// The text doesn't tell: PostgreSQL turns a `bytea` column into text like `\x00ff`.
    fn from_text(_: &str) -> Option<Self> {
        None
    }
}

impl Plaintext for bool {
    fn from_text(text: &str) -> Option<Self> {
        match text.trim() {
            "1" | "true" => Some(true),
            "0" | "false" => Some(false),
            _ => None,
        }
    }
}

macro_rules! number {
    ($($type:ty)*) => {$(
        impl Plaintext for $type {
            fn from_text(text: &str) -> Option<Self> {
                text.trim().parse().ok()
            }
        }
    )*};
}

number!(f64 i8 i16 i32 i64 u8 u16 u32);

/// Whether `WAXJACK_PLAINTEXT_COLUMNS` lists the column. The first time it's asked for a listed column, it warns.
pub(crate) fn is_allowed(field: &Field) -> bool {
    let config = laravel::config();
    let is_listed = config
        .get::<WaxjackConfig>()
        .is_some_and(|config| lists(&config.plaintext_columns, field));
    if is_listed && config.get::<Warned>().is_some_and(|warned| warned.is_first(field)) {
        tracing::warn!(
            "`{}.{}` holds plaintext. Encrypt the table, then remove the column from `WAXJACK_PLAINTEXT_COLUMNS`.",
            field.table,
            field.column
        );
    }

    is_listed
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
