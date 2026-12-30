//! What a blind index needs to know of a column.

use laravel::db::Value;
use laravel::str::{Ulid, Uuid};
use laravel::time::civil::Date;
use zeroize::Zeroizing;

use crate::engine::Piece;
use crate::stored::Stored;
use crate::{Ciphered, ColumnSpec, Plaintext, Sealed};

/// The value of a column under a blind index.
#[doc(hidden)]
#[derive(Debug)]
pub struct Covered {
    pub(crate) value: Piece,
    pub(crate) origin: Origin,
    /// See [`Plaintext::NULL_IN_INDEX_OF_PHP`].
    pub(crate) null_of_php: Option<&'static [u8]>,
}

/// How the database holds the value.
#[derive(Debug)]
pub(crate) enum Origin {
    /// In a column that isn't encrypted.
    Clear,
    /// As this ciphertext, or as NULL.
    Ciphertext(Option<String>),
    /// As plaintext, although the column is an encrypted one.
    Plaintext,
}

impl Origin {
    fn of(column: &impl Stored) -> Self {
        if column.is_plaintext() {
            Self::Plaintext
        } else {
            Self::Ciphertext(column.ciphertext().map(str::to_owned))
        }
    }
}

/// The column of an index that covers no other. PHP hashes the same bytes that it encrypts.
#[doc(hidden)]
pub fn alone<C: Stored>(column: &C) -> laravel::Result<Covered> {
    Ok(Covered {
        value: column.plaintext()?.map_or(Piece::Null, Piece::Text),
        origin: Origin::of(column),
        null_of_php: <C::Spec as ColumnSpec>::Value::NULL_IN_INDEX_OF_PHP,
    })
}

/// A column of a compound index.
#[doc(hidden)]
pub fn part(column: &impl Part) -> laravel::Result<Covered> {
    column.covered()
}

/// Whether an update changes what the database holds.
#[doc(hidden)]
pub fn is_changed<'a, T>(new: &'a T, old: &'a T) -> bool
where
    &'a T: Into<Value<'a>>,
{
    let [new, old]: [Value<'a>; 2] = [new, old].map(Into::into);

    new != old
}

/// A column that a compound index can cover. PHP joins the columns as JSON, where an integer isn't text.
#[doc(hidden)]
#[diagnostic::on_unimplemented(
    message = "a compound index can't cover a `{Self}`",
    label = "expected text, bytes, an integer, a boolean, a `Date`, a `Uuid` or a `Ulid`",
    note = "for an enum, write `impl laravel_waxjack::IndexedEnum for ..`",
    note = "floats, decimals and times have several forms as text, and PHP's depends on the server, so two of them can \
            disagree about the index"
)]
pub trait Part {
    const IS_ENCRYPTED: bool = false;

    fn covered(&self) -> laravel::Result<Covered>;
}

macro_rules! parts {
    ($($type:ty => |$value:ident| $piece:expr;)*) => {$(
        impl Part for $type {
            fn covered(&self) -> laravel::Result<Covered> {
                let $value = self;

                Ok(Covered {
                    value: $piece,
                    origin: Origin::Clear,
                    null_of_php: None,
                })
            }
        }
    )*};
}

parts! {
    String => |text| Piece::Text(Zeroizing::new(text.clone().into_bytes()));
    Vec<u8> => |bytes| Piece::Text(Zeroizing::new(bytes.clone()));
    bool => |boolean| Piece::Boolean(*boolean);
    i8 => |integer| Piece::Integer((*integer).into());
    i16 => |integer| Piece::Integer((*integer).into());
    i32 => |integer| Piece::Integer((*integer).into());
    i64 => |integer| Piece::Integer(*integer);
    u8 => |integer| Piece::Integer((*integer).into());
    u16 => |integer| Piece::Integer((*integer).into());
    u32 => |integer| Piece::Integer((*integer).into());
    // As the framework and PHP store these on databases without a type for them.
    Date => |date| Piece::Text(Zeroizing::new(date.to_string().into_bytes()));
    Uuid => |uuid| Piece::Text(Zeroizing::new(uuid.to_string().into_bytes()));
    Ulid => |ulid| Piece::Text(Zeroizing::new(ulid.to_string().into_bytes()));
}

/// An enum of the application that a compound index can cover, in a column that isn't encrypted. The index has the text
/// that the database stores, as with PHP.
///
/// ```
/// use laravel::Enum;
/// use laravel::model::model;
/// use laravel_waxjack::{Ciphered, IndexedEnum, Waxjack};
/// use serde::{Deserialize, Serialize};
///
/// #[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize, Enum)]
/// #[serde(rename_all = "snake_case")]
/// pub enum Status {
///     Admitted,
///     Discharged,
/// }
///
/// impl IndexedEnum for Status {}
///
/// #[model(hooks)]
/// #[derive(Waxjack)]
/// #[blind_index(name_and_status(columns(last_name, status)))]
/// pub struct Patient {
///     pub id: i64,
///     #[serde(skip)]
///     pub last_name: Ciphered<String, PatientLastName>,
///     pub status: Status,
/// }
/// ```
pub trait IndexedEnum: laravel::Enum
where
    for<'a> &'a Self: Into<Value<'a>>,
{
}

impl<T: IndexedEnum> Part for T
where
    for<'a> &'a T: Into<Value<'a>>,
{
    fn covered(&self) -> laravel::Result<Covered> {
        match self.into() {
            Value::Text(Some(text)) => Ok(Covered {
                value: Piece::Text(Zeroizing::new(text.into_owned().into_bytes())),
                origin: Origin::Clear,
                null_of_php: None,
            }),
            _ => Err(laravel::Error::msg(
                "an enum under a blind index has to be stored as text",
            )),
        }
    }
}

impl<T: Plaintext + Part, S: ColumnSpec<Value = T>> Part for Ciphered<T, S> {
    const IS_ENCRYPTED: bool = true;

    fn covered(&self) -> laravel::Result<Covered> {
        Ok(Covered {
            origin: Origin::of(self),
            null_of_php: None,
            ..T::covered(self)?
        })
    }
}

impl<T: Plaintext + Part, S: ColumnSpec<Value = T>> Part for Sealed<T, S> {
    const IS_ENCRYPTED: bool = true;

    fn covered(&self) -> laravel::Result<Covered> {
        self.to_ciphered()?.covered()
    }
}

impl<C: Part> Part for Option<C> {
    const IS_ENCRYPTED: bool = C::IS_ENCRYPTED;

    fn covered(&self) -> laravel::Result<Covered> {
        self.as_ref().map_or_else(
            || {
                Ok(Covered {
                    value: Piece::Null,
                    origin: if C::IS_ENCRYPTED {
                        Origin::Ciphertext(None)
                    } else {
                        Origin::Clear
                    },
                    null_of_php: None,
                })
            },
            C::covered,
        )
    }
}
