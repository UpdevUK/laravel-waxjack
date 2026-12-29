use zeroize::{Zeroize, Zeroizing};

use crate::{OpenError, SealError};

/// A type whose values can be encrypted.
///
/// The bytes are those that CipherSweet writes for text, integers, floats and booleans.
pub trait Plaintext: Clone + PartialEq + Send + Sync + 'static {
    /// What the type is called in an error, such as `integer`.
    const NAME: &'static str;

    /// The bytes to encrypt.
    ///
    /// # Errors
    ///
    /// [`SealError::Unrepresentable`] if the type has values that can't be written.
    fn to_bytes(&self) -> Result<Zeroizing<Vec<u8>>, SealError>;

    /// Reads the bytes back.
    ///
    /// # Errors
    ///
    /// [`OpenError::WrongType`] if they don't stand for a value of this type.
    fn from_bytes(bytes: &[u8]) -> Result<Self, OpenError>;

    /// Overwrites the value in memory, as far as the type allows.
    fn wipe(&mut self);
}

macro_rules! plaintext {
    ($type:ty, $name:literal, $to_bytes:expr, $from_bytes:expr) => {
        impl Plaintext for $type {
            const NAME: &'static str = $name;

            fn to_bytes(&self) -> Result<Zeroizing<Vec<u8>>, SealError> {
                let to_bytes: fn(&Self) -> Vec<u8> = $to_bytes;

                Ok(Zeroizing::new(to_bytes(self)))
            }

            fn from_bytes(bytes: &[u8]) -> Result<Self, OpenError> {
                let from_bytes: fn(&[u8]) -> Option<Self> = $from_bytes;

                from_bytes(bytes).ok_or(OpenError::WrongType { expected: $name })
            }

            fn wipe(&mut self) {
                self.zeroize();
            }
        }
    };
}

plaintext!(String, "UTF-8 text", |text| text.as_bytes().to_vec(), |bytes| {
    std::str::from_utf8(bytes).ok().map(str::to_owned)
});
plaintext!(Vec<u8>, "byte string", Clone::clone, |bytes| Some(bytes.to_vec()));
plaintext!(f64, "float", |float| float.to_le_bytes().to_vec(), |bytes| {
    bytes.try_into().ok().map(f64::from_le_bytes)
});
// PHP writes 0 for NULL in a boolean column that isn't optional. Reading that as `false` would invent a value.
plaintext!(
    bool,
    "boolean",
    |boolean| vec![if *boolean { 2 } else { 1 }],
    |bytes| match bytes {
        [1] => Some(false),
        [2] => Some(true),
        _ => None,
    }
);

// PHP has one integer type, with 64 bits. All integers are written that way, and the range is checked on reading.
macro_rules! integer {
    ($($type:ident)*) => {$(
        plaintext!(
            $type,
            "integer in the range of its Rust type",
            |integer| i64::from(*integer).to_le_bytes().to_vec(),
            |bytes| $type::try_from(i64::from_le_bytes(bytes.try_into().ok()?)).ok()
        );
    )*};
}

integer!(i8 i16 i32 i64 u8 u16 u32);
