use std::fmt;

use zeroize::Zeroizing;

/// A change to a value before it is hashed for a blind index, so that a search can ignore case, punctuation and so on.
///
/// Except for [`Self::Custom`] these work on bytes and know only ASCII, as in PHP.
#[derive(Clone, Copy)]
#[non_exhaustive]
pub enum Transform {
    /// Turns `A` to `Z` into lower case. Other letters stay as they are.
    Lowercase,
    /// Keeps the letters `A` to `Z` and `a` to `z`.
    AlphaCharactersOnly,
    /// Keeps the letters `A` to `Z` and `a` to `z`, and the digits.
    AlphaNumericCharactersOnly,
    /// Keeps the digits.
    DigitsOnly,
    /// Keeps the first byte. If the text starts with a letter outside ASCII, that is only a part of it.
    FirstCharacter,
    /// Keeps the last four digits, with zeros in front if there are fewer.
    LastFourDigits,
    /// Calls a function. It must always give the same result for the same value.
    Custom(fn(&[u8]) -> Vec<u8>),
}

impl Transform {
    /// Applies the change.
    pub fn apply(self, value: &[u8]) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(match self {
            Self::Lowercase => value.to_ascii_lowercase(),
            Self::AlphaCharactersOnly => keep(value, u8::is_ascii_alphabetic),
            Self::AlphaNumericCharactersOnly => keep(value, u8::is_ascii_alphanumeric),
            Self::DigitsOnly => keep(value, u8::is_ascii_digit),
            Self::FirstCharacter => value.iter().take(1).copied().collect(),
            Self::LastFourDigits => {
                let mut last = vec![b'0'; 4];
                let digits = value.iter().rev().filter(|byte| byte.is_ascii_digit());
                for (place, digit) in last.iter_mut().rev().zip(digits) {
                    *place = *digit;
                }
                last
            }
            Self::Custom(function) => function(value),
        })
    }

    /// Applies several changes in order.
    pub fn apply_all(transforms: &[Self], value: &[u8]) -> Zeroizing<Vec<u8>> {
        let value = Zeroizing::new(value.to_vec());

        transforms
            .iter()
            .fold(value, |value, transform| transform.apply(&value))
    }
}

impl fmt::Debug for Transform {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The address of a custom function would differ between two builds of an application.
        f.write_str(match self {
            Self::Lowercase => "Lowercase",
            Self::AlphaCharactersOnly => "AlphaCharactersOnly",
            Self::AlphaNumericCharactersOnly => "AlphaNumericCharactersOnly",
            Self::DigitsOnly => "DigitsOnly",
            Self::FirstCharacter => "FirstCharacter",
            Self::LastFourDigits => "LastFourDigits",
            Self::Custom(_) => "Custom",
        })
    }
}

fn keep(value: &[u8], is_kept: impl Fn(&u8) -> bool) -> Vec<u8> {
    // A buffer that grows leaves copies of its content behind.
    let mut kept = Vec::with_capacity(value.len());
    kept.extend(value.iter().filter(|byte| is_kept(byte)));

    kept
}
