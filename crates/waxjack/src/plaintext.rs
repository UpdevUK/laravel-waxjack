use std::collections::HashSet;
use std::sync::{Mutex, PoisonError};

use crate::column::Field;
use crate::{WaxjackConfig, engine};

/// A type that an encrypted column can hold: `String`, `Vec<u8>`, `f64`, `bool` and the integers up to 64 bits.
///
/// The stored formats are those of the PHP package.
pub trait Plaintext: engine::Plaintext {
    /// Reads the text of a column that isn't encrypted yet.
    #[doc(hidden)]
    fn from_text(text: &str) -> Option<Self>;
}

impl Plaintext for String {
    fn from_text(text: &str) -> Option<Self> {
        Some(text.to_owned())
    }
}

impl Plaintext for Vec<u8> {
    fn from_text(text: &str) -> Option<Self> {
        Some(text.as_bytes().to_vec())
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
    let is_listed = config.get::<WaxjackConfig>().is_some_and(|config| {
        config
            .plaintext_columns
            .iter()
            .any(|name| name.rsplit_once('.') == Some((field.table, field.column)))
    });
    if is_listed && config.get::<Warned>().is_some_and(|warned| warned.is_first(field)) {
        tracing::warn!(
            "`{}.{}` holds plaintext. Encrypt the table, then remove the column from `WAXJACK_PLAINTEXT_COLUMNS`.",
            field.table,
            field.column
        );
    }

    is_listed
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
