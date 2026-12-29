//! `check_backend` accepts the backends of this crate and finds each kind of mistake in others.

use zeroize::Zeroizing;

use super::backends;
use crate::{
    Backend, BackendFault, Boring, FieldKey, IndexError, IndexKey, OpenError, SealError, SlowCost, check_backend,
};

/// A backend that works, except for one mistake.
pub(super) struct Faulty(pub(super) Mistake);

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Mistake {
    Prefix(&'static str),
    TooShort,
    OtherCharacters,
    RepeatedRandomness,
    CantSeal,
    LosesTheLastByte,
    KeepsTextOnly,
    KeepsSixteenBytes,
    OtherCharactersInLongText,
    CallsDamagedTextPlaintext,
    WrongErrorForOtherKey,
    IgnoresKey,
    IgnoresBinding,
    AcceptsCutText,
    IgnoresTag,
    IndexIgnoresKey,
    IndexIgnoresValue,
    IndexTooShort,
    SlowIndexFails,
}

impl Backend for Faulty {
    fn prefix(&self) -> &'static str {
        if let Mistake::Prefix(prefix) = self.0 {
            prefix
        } else {
            "faulty:"
        }
    }

    fn seal(&self, key: &FieldKey, aad: &[u8], plaintext: &[u8]) -> Result<String, SealError> {
        match self.0 {
            Mistake::TooShort => Ok("A".repeat(39)),
            Mistake::OtherCharacters => Ok(Boring.seal(key, aad, plaintext)?.replace('A', "+") + "+"),
            Mistake::RepeatedRandomness => Ok(crate::backend::with_fixed_randomness::boring(
                key, aad, plaintext, &[7; 24],
            )),
            Mistake::LosesTheLastByte => Boring.seal(key, aad, &plaintext[..plaintext.len().saturating_sub(1)]),
            Mistake::CantSeal => Err(SealError::Entropy),
            Mistake::KeepsTextOnly => Boring.seal(key, aad, String::from_utf8_lossy(plaintext).as_bytes()),
            Mistake::KeepsSixteenBytes => Boring.seal(key, aad, &plaintext[..plaintext.len().min(16)]),
            Mistake::OtherCharactersInLongText if !plaintext.is_empty() => Ok(Boring.seal(key, aad, plaintext)? + "é"),
            Mistake::IgnoresKey => Boring.seal(&fixed_key(), aad, plaintext),
            Mistake::IgnoresBinding => Boring.seal(key, b"", plaintext),
            _ => Boring.seal(key, aad, plaintext),
        }
    }

    fn open(&self, key: &FieldKey, aad: &[u8], body: &str) -> Result<Zeroizing<Vec<u8>>, OpenError> {
        match self.0 {
            Mistake::WrongErrorForOtherKey => Boring.open(key, aad, body).map_err(|_| OpenError::Damaged),
            Mistake::CallsDamagedTextPlaintext => Boring.open(key, aad, body).map_err(|error| match error {
                OpenError::Damaged => OpenError::NotCiphertext,
                error => error,
            }),
            Mistake::IgnoresKey => Boring.open(&fixed_key(), aad, body),
            Mistake::IgnoresBinding => Boring.open(key, b"", body),
            Mistake::AcceptsCutText if body.len() < 40 => Ok(Zeroizing::new(Vec::new())),
            // Only a wrong key or binding is noticed.
            Mistake::IgnoresTag => match Boring.open(key, aad, body) {
                Err(OpenError::NotAuthentic) if aad == b"row" && key.expose() == expected_key().expose() => {
                    Ok(Zeroizing::new(Vec::new()))
                }
                result => result,
            },
            _ => Boring.open(key, aad, body),
        }
    }

    fn index_fast(&self, key: &IndexKey, input: &[u8], bits: u16) -> Result<Vec<u8>, IndexError> {
        match self.0 {
            Mistake::IndexIgnoresKey => Ok([input, &[0; 32]].concat()),
            Mistake::IndexIgnoresValue => Ok(key.expose().to_vec()),
            Mistake::IndexTooShort => Ok(Boring.index_fast(key, input, bits)?[..31].to_vec()),
            _ => Boring.index_fast(key, input, bits),
        }
    }

    fn index_slow(&self, key: &IndexKey, input: &[u8], bits: u16, cost: SlowCost) -> Result<Vec<u8>, IndexError> {
        if self.0 == Mistake::SlowIndexFails {
            Err(IndexError::Failed)
        } else {
            Boring.index_slow(key, input, bits, cost)
        }
    }
}

fn fixed_key() -> FieldKey {
    crate::RootKey::from_file(vec![9; 32]).unwrap().field(super::EMAIL)
}

/// The key that `check_backend` uses.
fn expected_key() -> FieldKey {
    let place = crate::Place {
        table: "table",
        column: "column",
    };

    crate::RootKey::from_file(vec![1; 32]).unwrap().field(place)
}

#[test]
fn the_backends_of_this_crate_pass() {
    for backend in backends() {
        assert_eq!(check_backend(&*backend), Ok(()), "{}", backend.prefix());
    }
}

#[test]
fn a_prefix_has_up_to_sixteen_characters() {
    assert_eq!(check_backend(&Faulty(Mistake::Prefix("sixteencharacter:"))), Ok(()));
}

#[test]
fn each_mistake_is_found() {
    let mistakes = [
        (Mistake::Prefix("faulty"), BackendFault::Prefix),
        (Mistake::Prefix("Faulty:"), BackendFault::Prefix),
        (Mistake::Prefix("f:"), BackendFault::Prefix),
        (Mistake::Prefix("a-prefix:"), BackendFault::Prefix),
        (Mistake::TooShort, BackendFault::Encoding),
        (Mistake::OtherCharacters, BackendFault::Encoding),
        (Mistake::RepeatedRandomness, BackendFault::RepeatedRandomness),
        (Mistake::Prefix("aseventeenletters:"), BackendFault::Prefix),
        (Mistake::CantSeal, BackendFault::Seal(SealError::Entropy)),
        (Mistake::OtherCharactersInLongText, BackendFault::Encoding),
        (Mistake::LosesTheLastByte, BackendFault::RoundTrip),
        (Mistake::KeepsTextOnly, BackendFault::RoundTrip),
        (Mistake::KeepsSixteenBytes, BackendFault::RoundTrip),
        (Mistake::CallsDamagedTextPlaintext, BackendFault::CutShort),
        (Mistake::WrongErrorForOtherKey, BackendFault::OtherKey),
        (Mistake::IgnoresKey, BackendFault::OtherKey),
        (Mistake::IgnoresBinding, BackendFault::OtherBinding),
        (Mistake::AcceptsCutText, BackendFault::CutShort),
        (Mistake::IgnoresTag, BackendFault::Altered),
        (Mistake::IndexIgnoresKey, BackendFault::BlindIndex),
        (Mistake::IndexIgnoresValue, BackendFault::BlindIndex),
        (Mistake::IndexTooShort, BackendFault::BlindIndex),
        (Mistake::SlowIndexFails, BackendFault::BlindIndex),
    ];
    for (mistake, fault) in mistakes {
        assert_eq!(check_backend(&Faulty(mistake)), Err(fault));
    }
}
