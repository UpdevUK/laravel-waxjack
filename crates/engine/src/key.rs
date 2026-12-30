use std::fmt;

use base64ct::Encoding;
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Sha256, Sha384};
use zeroize::Zeroizing;

use crate::{JsonPath, KeyError, Place};

/// The column whose keys the compound indexes of a table use.
pub const COMPOUND_INDEXES: &str = "special__compound__indexes";

// What keeps the three kinds of derived key apart. The values are CipherSweet's.
const FIELD_ENCRYPTION: [u8; 32] = [0xb4; 32];
const BLIND_INDEX: [u8; 32] = [0x7e; 32];
const JSON_LEAF: [u8; 32] = [
    0xd9, 0xa7, 0x36, 0xff, 0x8e, 0xb9, 0xd8, 0xcc, 0x6d, 0xd2, 0xf9, 0x1a, 0x6e, 0x55, 0xe7, 0x8e, 0x44, 0x43, 0x37,
    0x36, 0x57, 0x3b, 0x4e, 0xda, 0x34, 0xbb, 0x23, 0x46, 0x09, 0xc8, 0xb6, 0xa5,
];

const KEY_LENGTH: usize = 32;

/// The key of an application. Every other key is derived from it.
#[derive(Clone)]
pub struct RootKey(Zeroizing<Vec<u8>>);

impl RootKey {
    /// Reads a key as an environment variable holds it: 64 hex digits, 44 base64url characters or 32 characters of
    /// text.
    ///
    /// Any 44 letters and digits are accepted, as in CipherSweet. They stand for 33 bytes, or 31 if they end in `==`.
    ///
    /// Nothing is trimmed. The time it takes doesn't depend on the characters.
    ///
    /// # Errors
    ///
    /// If the text is empty or has none of these forms.
    pub fn parse(text: &str) -> Result<Self, KeyError> {
        let bytes = match text.len() {
            0 => return Err(KeyError::Empty),
            64 => {
                let mut bytes = Zeroizing::new(vec![0; KEY_LENGTH]);
                base16ct::mixed::decode(text, &mut bytes).map_err(|_| KeyError::Malformed)?;
                bytes
            }
            44 => decode_base64url(text)?,
            KEY_LENGTH => Zeroizing::new(text.as_bytes().to_vec()),
            _ => return Err(KeyError::Malformed),
        };

        Ok(Self(bytes))
    }

    /// Takes the bytes of a key file as they are, a final newline included, as CipherSweet's `FileProvider` does.
    ///
    /// # Errors
    ///
    /// If there are fewer than 32 bytes. CipherSweet accepts shorter files too, but not an empty one.
    pub fn from_file(bytes: Vec<u8>) -> Result<Self, KeyError> {
        let key = Self::from_previous_file(bytes)?;
        if key.0.len() < KEY_LENGTH {
            return Err(KeyError::TooShort(key.0.len()));
        }

        Ok(key)
    }

    /// Like [`Self::from_file`], for a key that only has to open old values. It may be shorter than 32 bytes, so that
    /// data under a weak key can be moved to a proper one.
    ///
    /// # Errors
    ///
    /// If there are no bytes.
    pub fn from_previous_file(bytes: Vec<u8>) -> Result<Self, KeyError> {
        if bytes.is_empty() {
            Err(KeyError::Empty)
        } else {
            Ok(Self(Zeroizing::new(bytes)))
        }
    }

    /// Makes a new random key.
    ///
    /// # Errors
    ///
    /// If the operating system gives no random bytes.
    pub fn generate() -> Result<Self, KeyError> {
        let mut bytes = Zeroizing::new(vec![0; KEY_LENGTH]);
        getrandom::fill(&mut bytes).map_err(|_| KeyError::Entropy)?;

        Ok(Self(bytes))
    }

    /// The key itself as text that [`Self::parse`] reads back, for writing it to a configuration file.
    ///
    /// `None` if there is no such text, because the key came from a file and has another length.
    pub fn expose_text(&self) -> Option<Zeroizing<String>> {
        match self.0.len() {
            KEY_LENGTH => Some(base16ct::lower::encode_string(&self.0)),
            31 | 33 => Some(base64ct::Base64Url::encode_string(&self.0)),
            _ => None,
        }
        .map(Zeroizing::new)
    }

    /// The key itself as 44 base64url characters, the other form that [`Self::parse`] reads back.
    ///
    /// `None` if the key has another length than 32 bytes.
    pub fn expose_base64(&self) -> Option<Zeroizing<String>> {
        (self.0.len() == KEY_LENGTH).then(|| Zeroizing::new(base64ct::Base64Url::encode_string(&self.0)))
    }

    /// Eight hex digits that tell keys apart. They reveal nothing about the key.
    pub fn id(&self) -> String {
        let id = derive(&self.0, None, &[b"laravel-waxjack key id"]);

        base16ct::lower::encode_string(&id[..4])
    }

    /// The key that encrypts a column.
    pub fn field(&self, place: Place<'_>) -> FieldKey {
        FieldKey(derive(
            &self.0,
            Some(place.table.as_bytes()),
            &[&FIELD_ENCRYPTION, place.column.as_bytes()],
        ))
    }

    /// The key of a blind index. A compound index has [`COMPOUND_INDEXES`] as its column.
    pub fn index(&self, place: Place<'_>, name: &str) -> IndexKey {
        let root = derive(
            &self.0,
            Some(place.table.as_bytes()),
            &[&BLIND_INDEX, place.column.as_bytes()],
        );
        let mut mac = Hmac::<Sha256>::new_from_slice(root.as_ref()).expect("HMAC takes a key of any length");
        mac.update(&pack(&[
            place.table.as_bytes(),
            place.column.as_bytes(),
            name.as_bytes(),
        ]));

        IndexKey(Zeroizing::new(mac.finalize().into_bytes().into()))
    }
}

impl fmt::Debug for RootKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RootKey(..)")
    }
}

/// The key that encrypts one column, or one leaf of a JSON column.
#[derive(Clone)]
pub struct FieldKey(Zeroizing<[u8; KEY_LENGTH]>);

impl FieldKey {
    /// The key of one leaf, if this is the key of a JSON column.
    pub fn json_leaf(&self, path: JsonPath<'_>) -> Self {
        Self(derive(self.0.as_ref(), None, &[&JSON_LEAF, path.flat().as_bytes()]))
    }

    /// The key itself, for a [`Backend`](crate::Backend).
    pub fn expose(&self) -> &[u8; KEY_LENGTH] {
        &self.0
    }
}

impl fmt::Debug for FieldKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FieldKey(..)")
    }
}

/// The key of one blind index.
#[derive(Clone)]
pub struct IndexKey(Zeroizing<[u8; KEY_LENGTH]>);

impl IndexKey {
    /// The key itself, for a [`Backend`](crate::Backend).
    pub fn expose(&self) -> &[u8; KEY_LENGTH] {
        &self.0
    }
}

impl fmt::Debug for IndexKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IndexKey(..)")
    }
}

/// Decodes 44 base64url characters, of which the last two may be padding.
///
/// Like PHP's decoder, this ignores spare bits in the last character.
fn decode_base64url(text: &str) -> Result<Zeroizing<Vec<u8>>, KeyError> {
    let content = text.trim_end_matches('=');
    let padding = text.len() - content.len();
    if padding > 2 {
        return Err(KeyError::Malformed);
    }

    // `A` stands for zero bits, so the bytes in front of it don't change.
    let mut filled = Zeroizing::new(String::with_capacity(text.len()));
    filled.push_str(content);
    filled.push_str(&"AA"[..padding]);
    let mut bytes = Zeroizing::new(vec![0; 33]);
    base64ct::Base64Url::decode(filled.as_str(), &mut bytes).map_err(|_| KeyError::Malformed)?;
    bytes.truncate(33 - padding);

    Ok(bytes)
}

/// HKDF-SHA384 with 32 bytes of output.
pub(crate) fn derive(key: &[u8], salt: Option<&[u8]>, info: &[&[u8]]) -> Zeroizing<[u8; KEY_LENGTH]> {
    let mut derived = Zeroizing::new([0; KEY_LENGTH]);
    Hkdf::<Sha384>::new(salt, key)
        .expand_multi_info(info, derived.as_mut())
        .expect("HKDF-SHA384 gives up to 12,240 bytes");

    derived
}

/// Joins parts so that no two lists give the same bytes: the number of parts, then each with its length.
pub(crate) fn pack(parts: &[&[u8]]) -> Vec<u8> {
    let count = u32::try_from(parts.len()).expect("callers pass a handful of parts");
    let mut packed = count.to_le_bytes().to_vec();
    for part in parts {
        packed.extend((part.len() as u64).to_le_bytes());
        packed.extend_from_slice(part);
    }

    packed
}
