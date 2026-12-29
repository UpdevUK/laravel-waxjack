//! What a blind index needs to know of a column.

use laravel::db::Value;
use laravel::str::{Ulid, Uuid};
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
pub fn alone(column: &impl Stored) -> laravel::Result<Covered> {
    Ok(Covered {
        value: column.plaintext()?.map_or(Piece::Null, Piece::Text),
        origin: Origin::of(column),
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
    label = "expected text, bytes, an integer, a boolean, a `Uuid` or a `Ulid`",
    note = "PHP writes a float with as many digits as the server is configured to, so two servers can disagree about it"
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
    // As the framework and PHP store them on databases without a type for it.
    Uuid => |uuid| Piece::Text(Zeroizing::new(uuid.to_string().into_bytes()));
    Ulid => |ulid| Piece::Text(Zeroizing::new(ulid.to_string().into_bytes()));
}

impl<T: Plaintext + Part, S: ColumnSpec<Value = T>> Part for Ciphered<T, S> {
    const IS_ENCRYPTED: bool = true;

    fn covered(&self) -> laravel::Result<Covered> {
        Ok(Covered {
            origin: Origin::of(self),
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
                })
            },
            C::covered,
        )
    }
}
