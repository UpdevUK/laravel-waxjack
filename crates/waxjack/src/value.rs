use std::borrow::Cow;
use std::marker::PhantomData;
use std::ops::Deref;
use std::{fmt, mem};

use laravel::db::{Decode, Nullable, Row, Value};

use crate::{ColumnSpec, Plaintext};

/// The value of an encrypted column. It is decrypted when its row is read, and encrypted when it's set.
///
/// It can be used like the plain value: `user.email.len()`, `*user.age + 1`. An `Option` of it is a nullable column.
///
/// The second parameter is a name of your choice, one for each column. [`derive@crate::Waxjack`] declares it.
///
/// A row with a value that can't be decrypted isn't read. The error names the column, and an
/// [`OpenError`](crate::engine::OpenError) in its chain has the reason. Use [`Sealed`] where the other rows and columns
/// matter more.
///
/// The value can't be displayed or serialized, so it doesn't get into a page or a log by accident. It is overwritten in
/// memory when it's dropped. Copies that you make aren't.
pub struct Ciphered<T: Plaintext, S> {
    value: T,
    ciphertext: String,
    is_current: bool,
    column: PhantomData<fn() -> S>,
}

impl<T: Plaintext, S: ColumnSpec> Ciphered<T, S> {
    pub(crate) fn new(value: T) -> laravel::Result<Self> {
        // It wipes the value when it's dropped, also if encrypting fails.
        let mut ciphered = Self {
            value,
            ciphertext: String::new(),
            is_current: true,
            column: PhantomData,
        };
        ciphered.ciphertext = S::FIELD.seal(&ciphered.value)?;

        Ok(ciphered)
    }

    /// Whether the stored value isn't encrypted with the current key and backend: a previous key made it, or the column
    /// hasn't been encrypted yet.
    pub fn uses_previous_key(&self) -> bool {
        !self.is_current
    }
}

impl<T: Plaintext, S: ColumnSpec> Decode for Ciphered<T, S> {
    fn decode(row: &Row, index: usize) -> laravel::Result<Self> {
        let ciphertext = String::decode(row, index)?;
        let opened = S::FIELD.open(&ciphertext)?;

        Ok(Self {
            value: opened.value,
            ciphertext,
            is_current: opened.is_current,
            column: PhantomData,
        })
    }
}

impl<T: Plaintext, S> Deref for Ciphered<T, S> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.value
    }
}

impl<S> AsRef<str> for Ciphered<String, S> {
    fn as_ref(&self) -> &str {
        &self.value
    }
}

impl<T: Plaintext, S> Clone for Ciphered<T, S> {
    fn clone(&self) -> Self {
        Self {
            value: self.value.clone(),
            ciphertext: self.ciphertext.clone(),
            is_current: self.is_current,
            column: PhantomData,
        }
    }
}

/// Compares the values. Two ciphertexts of one value are never equal.
impl<T: Plaintext, S> PartialEq for Ciphered<T, S> {
    fn eq(&self, other: &Self) -> bool {
        self.value == other.value
    }
}

impl<T: Plaintext + Eq, S> Eq for Ciphered<T, S> {}

impl<T: Plaintext, S> Drop for Ciphered<T, S> {
    fn drop(&mut self) {
        self.value.wipe();
    }
}

/// The value of an encrypted column that stays encrypted until [`Self::open`] is called.
///
/// Use it instead of [`Ciphered`] where most rows are read without this value, such as in a list, or where it should be
/// in memory only while it's needed. A model can have it, and so can a struct that reads a few columns:
///
/// ```
/// # use laravel::model::model;
/// # use laravel_waxjack::{Ciphered, Waxjack};
/// use laravel::db::{self, FromRow};
/// use laravel_waxjack::Sealed;
///
/// # #[model]
/// # #[derive(Waxjack)]
/// # pub struct User { pub id: i64, pub name: String, #[serde(skip)] pub email: Ciphered<String, UserEmail> }
/// #[derive(FromRow)]
/// struct Listed {
///     name: String,
///     email: Sealed<String, UserEmail>,
/// }
///
/// # async fn list() -> laravel::Result<()> {
/// let users: Vec<Listed> = db::table("users").select(["name", "email"]).get().await?;
/// let email = users[0].email.open()?;
/// # Ok(())
/// # }
/// ```
pub struct Sealed<T, S> {
    ciphertext: String,
    column: PhantomData<fn() -> (T, S)>,
}

impl<T: Plaintext, S: ColumnSpec> Sealed<T, S> {
    pub(crate) fn new(mut value: T) -> laravel::Result<Self> {
        let ciphertext = S::FIELD.seal(&value);
        value.wipe();

        Ok(Self {
            ciphertext: ciphertext?,
            column: PhantomData,
        })
    }

    /// Decrypts the value.
    ///
    /// # Errors
    ///
    /// If the value can't be decrypted. The error names the column, and an [`OpenError`](crate::engine::OpenError) in its
    /// chain has the reason.
    pub fn open(&self) -> laravel::Result<T> {
        S::FIELD.open(&self.ciphertext).map(|opened| opened.value)
    }
}

impl<T, S> Decode for Sealed<T, S> {
    fn decode(row: &Row, index: usize) -> laravel::Result<Self> {
        Ok(Self {
            ciphertext: String::decode(row, index)?,
            column: PhantomData,
        })
    }
}

impl<T, S> Clone for Sealed<T, S> {
    fn clone(&self) -> Self {
        Self {
            ciphertext: self.ciphertext.clone(),
            column: PhantomData,
        }
    }
}

/// What the two types have in common: they show nothing, and the database gets the ciphertext.
macro_rules! encrypted_column {
    ($name:ident<T $(: $bound:ident)?, S>) => {
        impl<T $(: $bound)?, S> fmt::Debug for $name<T, S> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "(..)"))
            }
        }

        impl<T $(: $bound)?, S> Nullable for $name<T, S> {
            fn null() -> Value<'static> {
                Value::Text(None)
            }
        }

        impl<T $(: $bound)?, S> From<$name<T, S>> for Value<'_> {
            fn from(mut value: $name<T, S>) -> Self {
                Self::Text(Some(Cow::Owned(mem::take(&mut value.ciphertext))))
            }
        }

        impl<'a, T $(: $bound)?, S> From<&'a $name<T, S>> for Value<'a> {
            fn from(value: &'a $name<T, S>) -> Self {
                Self::Text(Some(Cow::Borrowed(&value.ciphertext)))
            }
        }

        impl<'a, T $(: $bound)?, S> From<&&'a $name<T, S>> for Value<'a> {
            fn from(value: &&'a $name<T, S>) -> Self {
                (*value).into()
            }
        }
    };
}

encrypted_column!(Ciphered<T: Plaintext, S>);
encrypted_column!(Sealed<T, S>);
