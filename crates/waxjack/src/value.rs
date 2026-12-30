use std::borrow::Cow;
use std::marker::PhantomData;
use std::ops::Deref;
use std::sync::Arc;
use std::{fmt, mem};

use laravel::db::{Decode, Nullable, Row, Value};

use crate::bound::{Tie, Unsealed};
use crate::column::{Opened, Read};
use crate::engine::KeyRing;
use crate::{ColumnSpec, Plaintext, key_ring};

/// The keys that have encrypted a value while its row was read, because the database still holds the plaintext. They can
/// be those of another tenant than the one whose keys are active when it's opened.
type PlaintextRing = Option<Arc<KeyRing>>;

/// The keys that open a value.
fn ring_of(plaintext_ring: &PlaintextRing) -> laravel::Result<Arc<KeyRing>> {
    plaintext_ring
        .as_ref()
        .map_or_else(key_ring, |ring| Ok(Arc::clone(ring)))
}

/// The value of an encrypted column. It is decrypted when its row is read, and encrypted when it's set.
///
/// It can be used like the plain value: `user.email.len()`, `*user.age + 1`. An `Option` of it is a nullable column, which
/// is set with [`secret`](crate::secret()).
///
/// The second parameter is a name of your choice, one for each column. [`derive@crate::Waxjack`] declares it.
///
/// The database column must be a text column, such as `table.text("email")`, whatever the type of the value is. The
/// ciphertext is longer than the value. Only a JSON document with some encrypted keys can be in a JSON column.
///
/// A row with a value that can't be decrypted isn't read. The error names the column, and an
/// [`OpenError`](crate::engine::OpenError) in its chain has the reason. Use [`Sealed`] where the other rows and columns
/// matter more.
///
/// The value can't be displayed or serialized, so it doesn't get into a page or a log by accident. It is overwritten in
/// memory when it's dropped, unless it's a JSON document. Copies that you make aren't.
pub struct Ciphered<T: Plaintext, S> {
    value: T,
    ciphertext: String,
    is_current: bool,
    plaintext_ring: PlaintextRing,
    tie: Tie,
    column: PhantomData<fn() -> S>,
}

impl<T: Plaintext, S: ColumnSpec<Value = T>> Ciphered<T, S> {
    /// Encrypts a value. The macros such as `create!` do that by themselves, so this is for hooks and other code that has
    /// to set the column of a model or a draft.
    ///
    /// A value that is bound to other columns gets its row from [`before_create`](crate::before_create) or
    /// [`before_update`](crate::before_update).
    ///
    /// # Errors
    ///
    /// If there is no key.
    pub fn new(value: T) -> laravel::Result<Self> {
        Self::seal_with(value, Tie::of_new(&S::FIELD)?)
    }

    pub(crate) fn seal_with(value: T, tie: Tie) -> laravel::Result<Self> {
        // It wipes the value when it's dropped, also if encrypting fails.
        let mut ciphered = Self {
            value,
            ciphertext: String::new(),
            is_current: true,
            plaintext_ring: None,
            tie,
            column: PhantomData,
        };
        ciphered.ciphertext = S::FIELD.seal(&ciphered.value, ciphered.tie.aad())?;

        Ok(ciphered)
    }

    fn open(ciphertext: String, plaintext_ring: PlaintextRing, tie: Tie) -> laravel::Result<Self> {
        let ring = ring_of(&plaintext_ring)?;
        let Opened { value, is_current } = S::FIELD.open(&ring, &ciphertext, tie.aad())?;

        Ok(Self {
            value,
            ciphertext,
            is_current: is_current && plaintext_ring.is_none(),
            plaintext_ring,
            tie,
            column: PhantomData,
        })
    }

    /// A value whose ciphertext is known to be current.
    pub(crate) fn opened(value: T, ciphertext: String, tie: Tie) -> Self {
        Self {
            value,
            ciphertext,
            is_current: true,
            plaintext_ring: None,
            tie,
            column: PhantomData,
        }
    }

    /// The same value for another row.
    pub(crate) fn seal_again(&self, tie: Tie) -> laravel::Result<Self> {
        let ring = ring_of(&self.plaintext_ring)?;
        let ciphertext = S::FIELD.seal_again(&ring, &self.ciphertext, self.tie.aad(), tie.aad())?;

        Ok(Self::opened(self.value.clone(), ciphertext, tie))
    }

    pub(crate) const fn tie(&self) -> &Tie {
        &self.tie
    }

    pub(crate) fn as_ciphertext(&self) -> &str {
        &self.ciphertext
    }

    /// Whether the database still holds the plaintext. Then the ciphertext is one that isn't stored.
    pub(crate) const fn is_plaintext(&self) -> bool {
        self.plaintext_ring.is_some()
    }

    /// Whether the stored value isn't encrypted with the current key and backend: a previous key made it, or the column
    /// hasn't been encrypted yet.
    ///
    /// `laravel waxjack:encrypt` moves whole tables to the current key. For a single value, set the column to its
    /// plain value. A clone would bring its ciphertext along, and nothing
    /// would change:
    ///
    /// ```
    /// # use laravel::model::{model, update};
    /// # use laravel_waxjack::{Ciphered, Waxjack};
    /// # #[model(hooks)]
    /// # #[derive(Waxjack)]
    /// # pub struct User { pub id: i64, #[serde(skip)] pub email: Ciphered<String, UserEmail> }
    /// # async fn move_to_the_current_key(mut user: User) -> laravel::Result<()> {
    /// if user.email.uses_previous_key() {
    ///     update!(user { email: user.email.to_string() }).await?;
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub fn uses_previous_key(&self) -> bool {
        !self.is_current
    }
}

impl<T: Plaintext, S: ColumnSpec<Value = T>> Decode for Ciphered<T, S> {
    fn decode(row: &Row, index: usize) -> laravel::Result<Self> {
        match S::FIELD.read(row, index)? {
            Read::Ciphertext(ciphertext, tie) => Self::open(ciphertext, None, tie),
            // It's encrypted here, so that a copy of the value can't bring the plaintext to another row.
            Read::Plaintext {
                value,
                ciphertext,
                ring,
                tie,
            } => Ok(Self {
                value,
                ciphertext,
                is_current: false,
                plaintext_ring: Some(ring),
                tie,
                column: PhantomData,
            }),
        }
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
            plaintext_ring: self.plaintext_ring.clone(),
            tie: self.tie.clone(),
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
/// It can't be compared, because that takes the plain values.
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
/// # #[model(hooks)]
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
    plaintext_ring: PlaintextRing,
    tie: Tie,
    column: PhantomData<fn() -> (T, S)>,
}

impl<T: Plaintext, S: ColumnSpec<Value = T>> Sealed<T, S> {
    /// Encrypts a value. See [`Ciphered::new`].
    ///
    /// # Errors
    ///
    /// If there is no key.
    pub fn new(value: T) -> laravel::Result<Self> {
        Self::seal_with(value, Tie::of_new(&S::FIELD)?)
    }

    pub(crate) fn seal_with(mut value: T, tie: Tie) -> laravel::Result<Self> {
        let ciphertext = S::FIELD.seal(&value, tie.aad());
        value.wipe();

        Ok(Self {
            ciphertext: ciphertext?,
            plaintext_ring: None,
            tie,
            column: PhantomData,
        })
    }

    pub(crate) const fn tie(&self) -> &Tie {
        &self.tie
    }

    pub(crate) fn as_ciphertext(&self) -> &str {
        &self.ciphertext
    }

    /// As in [`Ciphered`].
    pub(crate) const fn is_plaintext(&self) -> bool {
        self.plaintext_ring.is_some()
    }

    pub(crate) fn to_ciphered(&self) -> laravel::Result<Ciphered<T, S>> {
        Ciphered::open(self.ciphertext.clone(), self.plaintext_ring.clone(), self.tie.clone())
    }

    /// Decrypts the value.
    ///
    /// # Errors
    ///
    /// If the value can't be decrypted. The error names the column, and an [`OpenError`](crate::engine::OpenError) in its
    /// chain has the reason.
    pub fn open(&self) -> laravel::Result<T> {
        S::FIELD
            .open(&*ring_of(&self.plaintext_ring)?, &self.ciphertext, self.tie.aad())
            .map(|opened| opened.value)
    }
}

impl<T: Plaintext, S> From<Ciphered<T, S>> for Sealed<T, S> {
    fn from(mut ciphered: Ciphered<T, S>) -> Self {
        Self {
            ciphertext: mem::take(&mut ciphered.ciphertext),
            plaintext_ring: ciphered.plaintext_ring.take(),
            tie: ciphered.tie.clone(),
            column: PhantomData,
        }
    }
}

impl<T: Plaintext, S: ColumnSpec<Value = T>> Decode for Sealed<T, S> {
    fn decode(row: &Row, index: usize) -> laravel::Result<Self> {
        Ok(match S::FIELD.read::<T>(row, index)? {
            Read::Ciphertext(ciphertext, tie) => Self {
                ciphertext,
                plaintext_ring: None,
                tie,
                column: PhantomData,
            },
            // As in `Ciphered`.
            Read::Plaintext {
                mut value,
                ciphertext,
                ring,
                tie,
            } => {
                value.wipe();

                Self {
                    ciphertext,
                    plaintext_ring: Some(ring),
                    tie,
                    column: PhantomData,
                }
            }
        })
    }
}

impl<T, S> Clone for Sealed<T, S> {
    fn clone(&self) -> Self {
        Self {
            ciphertext: self.ciphertext.clone(),
            plaintext_ring: self.plaintext_ring.clone(),
            tie: self.tie.clone(),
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

        /// The framework writes the values of `create!`, `insert`, `upsert` and updates with a query like this. They can
        /// be copies from another row.
        impl<T $(: $bound)?, S> From<$name<T, S>> for Value<'_> {
            fn from(mut value: $name<T, S>) -> Self {
                match value.tie {
                    Tie::Ready(_) => Self::Text(Some(Cow::Owned(mem::take(&mut value.ciphertext)))),
                    Tie::Kept(_, name) => Unsealed::Kept(name).into_value(),
                    Tie::Waiting(name) => Unsealed::Waiting(name).into_value(),
                }
            }
        }

        /// The framework compares and writes the columns of a model like this.
        impl<'a, T $(: $bound)?, S> From<&'a $name<T, S>> for Value<'a> {
            fn from(value: &'a $name<T, S>) -> Self {
                match value.tie {
                    Tie::Ready(_) | Tie::Kept(..) => Self::Text(Some(Cow::Borrowed(&value.ciphertext))),
                    Tie::Waiting(name) => Unsealed::Waiting(name).into_value(),
                }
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

#[cfg(all(test, feature = "database-sqlite"))]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::column::Field;
    use crate::engine::{Binding, Place, SealError};
    use crate::index::Bytes;
    use crate::plaintext::Closed;
    use crate::support;

    /// A value that counts how many values were wiped, and that can't be encrypted if it's `false`.
    #[derive(Clone, PartialEq)]
    struct Counted(bool);

    static WIPED: AtomicUsize = AtomicUsize::new(0);

    impl Closed for Counted {}

    impl Plaintext for Counted {
        const NAME: &'static str = "value";

        fn to_bytes(&self) -> laravel::Result<Bytes> {
            Ok(self.0.then(Bytes::default).ok_or(SealError::Unrepresentable)?)
        }

        fn from_bytes(_: &[u8]) -> laravel::Result<Self> {
            Ok(Self(true))
        }

        fn wipe(&mut self) {
            WIPED.fetch_add(1, Ordering::Relaxed);
        }

        fn from_text(_: &str) -> Option<Self> {
            None
        }
    }

    struct Column<T>(PhantomData<fn() -> T>);

    impl<T: Plaintext> ColumnSpec for Column<T> {
        type Value = T;

        const FIELD: Field = Field {
            model: "User",
            table: "users",
            column: "email",
            place: Place {
                table: "users",
                column: "email",
            },
            json: None,
            binding: Binding::None,
            sources: &[],
        };
    }

    #[tokio::test]
    async fn plain_values_are_wiped() -> laravel::Result<()> {
        support::app(support::sqlite())
            .scope(async || {
                let wiped = || WIPED.swap(0, Ordering::Relaxed);

                let value = Ciphered::<_, Column<_>>::new(Counted(true))?;
                assert_eq!(wiped(), 0);
                let copy = value.clone();
                drop(value);
                assert_eq!(wiped(), 1);
                drop::<Value<'_>>(copy.into());
                assert_eq!(wiped(), 1);
                assert!(Ciphered::<_, Column<_>>::new(Counted(false)).is_err());
                assert_eq!(wiped(), 1);

                Sealed::<_, Column<_>>::new(Counted(true))?;
                assert_eq!(wiped(), 1);
                assert!(Sealed::<_, Column<_>>::new(Counted(false)).is_err());
                assert_eq!(wiped(), 1);
                Ok(())
            })
            .await
    }

    #[tokio::test]
    async fn values_are_compared_and_not_ciphertexts() -> laravel::Result<()> {
        support::app(support::sqlite())
            .scope(async || {
                let new = |value: &str| Ciphered::<_, Column<_>>::new(value.to_owned());

                assert_ne!(new("rob")?.ciphertext, new("rob")?.ciphertext);
                assert!(new("rob")? == new("rob")?);
                assert!(new("rob")? != new("ann")?);
                assert_eq!(AsRef::<str>::as_ref(&new("rob")?), "rob");
                assert!(!new("rob")?.uses_previous_key());
                Ok(())
            })
            .await
    }
}
