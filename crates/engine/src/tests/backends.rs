//! `check_backend` accepts the backends of this crate and finds each kind of mistake in others.

use std::sync::Arc;

use zeroize::Zeroizing;

use super::backends;
use crate::{
    Backend, BackendFault, Boring, FieldKey, IndexError, IndexKey, KeyRing, OpenError, RootKey, SealError, SlowCost,
    Suite, check_backend,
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
    IndexIsRandom,
    IndexTooShort,
    IndexHasAHeader,
    IndexReadsTheStart,
    IndexStopsAtZero,
    IndexKeepsTextOnly,
    IndexRefusesEmptyValues,
    SmallIndexIsEmpty,
    SmallIndexIsConstant,
    SlowIndexFails,
    SlowIndexIsFast,
    SlowIndexReadsTheStart,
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

    fn index_fast(&self, key: &IndexKey, input: &[u8], bits: u16) -> Result<Zeroizing<Vec<u8>>, IndexError> {
        self.index(Boring.index_fast(key, self.read(input), bits), key, input, bits)
    }

    fn index_slow(
        &self,
        key: &IndexKey,
        input: &[u8],
        bits: u16,
        cost: SlowCost,
    ) -> Result<Zeroizing<Vec<u8>>, IndexError> {
        match self.0 {
            Mistake::SlowIndexFails => Err(IndexError::Cost),
            Mistake::SlowIndexIsFast => Boring.index_fast(key, input, bits),
            Mistake::SlowIndexReadsTheStart => Boring.index_slow(key, &input[..input.len().min(72)], bits, cost),
            _ => Boring.index_slow(key, input, bits, cost),
        }
    }
}

impl Faulty {
    /// The part of a value that the fast hash uses.
    fn read<'a>(&self, input: &'a [u8]) -> &'a [u8] {
        match self.0 {
            Mistake::IndexReadsTheStart => &input[..input.len().min(72)],
            Mistake::IndexStopsAtZero => input.split(|byte| *byte == 0).next().unwrap(),
            _ => input,
        }
    }

    fn index(
        &self,
        hash: Result<Zeroizing<Vec<u8>>, IndexError>,
        key: &IndexKey,
        input: &[u8],
        bits: u16,
    ) -> Result<Zeroizing<Vec<u8>>, IndexError> {
        let hash = hash?;
        let bytes = match self.0 {
            Mistake::IndexIgnoresKey => [&input[input.len().saturating_sub(32)..], &[0; 64]].concat(),
            Mistake::IndexIgnoresValue => [*key.expose(); 2].concat(),
            Mistake::IndexIsRandom => crate::RootKey::generate()
                .unwrap()
                .index(super::EMAIL, "")
                .expose()
                .to_vec(),
            Mistake::IndexRefusesEmptyValues if input.is_empty() => return Err(IndexError::Failed),
            Mistake::IndexKeepsTextOnly => {
                return Boring.index_fast(key, String::from_utf8_lossy(input).as_bytes(), bits);
            }
            Mistake::IndexHasAHeader => [b"$hash$v=1$and-32-bytes-or-more$", &hash[..]].concat(),
            Mistake::IndexTooShort => hash[..hash.len() - 1].to_vec(),
            // As PHP's `FIPSCrypto` would without its special case.
            Mistake::SmallIndexIsEmpty => hash[..usize::from(bits / 8).min(hash.len())].to_vec(),
            Mistake::SmallIndexIsConstant if bits < 8 => vec![0],
            _ => return Ok(hash),
        };

        Ok(Zeroizing::new(bytes))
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
        (Mistake::Prefix("nacl:"), BackendFault::TakenPrefix),
        (Mistake::Prefix("brng:"), BackendFault::TakenPrefix),
        (Mistake::Prefix("fips:"), BackendFault::TakenPrefix),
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
        (Mistake::IndexIgnoresKey, BackendFault::IndexRepeats),
        (Mistake::IndexIgnoresValue, BackendFault::IndexRepeats),
        (Mistake::IndexIsRandom, BackendFault::IndexChanges),
        (Mistake::IndexTooShort, BackendFault::IndexTooShort { bits: 256 }),
        (Mistake::IndexHasAHeader, BackendFault::IndexRepeats),
        (Mistake::IndexReadsTheStart, BackendFault::IndexRepeats),
        (Mistake::IndexStopsAtZero, BackendFault::IndexRepeats),
        (Mistake::IndexKeepsTextOnly, BackendFault::IndexRepeats),
        (
            Mistake::IndexRefusesEmptyValues,
            BackendFault::Index(IndexError::Failed),
        ),
        (Mistake::SmallIndexIsEmpty, BackendFault::IndexTooShort { bits: 1 }),
        (Mistake::SmallIndexIsConstant, BackendFault::IndexRepeats),
        (Mistake::SlowIndexFails, BackendFault::Index(IndexError::Cost)),
        (Mistake::SlowIndexIsFast, BackendFault::SameHashes),
        (Mistake::SlowIndexReadsTheStart, BackendFault::IndexRepeats),
    ];
    for (mistake, fault) in mistakes {
        assert_eq!(check_backend(&Faulty(mistake)), Err(fault));
    }
}

#[test]
fn a_ring_checks_the_backends_of_all_its_suites() {
    let suite = |backend: Arc<dyn Backend>| Suite::new(backend, RootKey::from_file(vec![1; 32]).unwrap());
    let good = || suite(Arc::new(Faulty(Mistake::Prefix("good:"))));
    let bad = || suite(Arc::new(Faulty(Mistake::IgnoresKey)));

    assert_eq!(KeyRing::new(suite(Arc::new(Boring)), [good()]).check_backends(), Ok(()));
    for ring in [
        KeyRing::new(bad(), [good()]),
        KeyRing::new(good(), [good(), bad()]),
        KeyRing::new(good(), []).with_index_keys_of(&KeyRing::new(good(), [bad()])),
    ] {
        assert_eq!(ring.check_backends(), Err(BackendFault::OtherKey));
    }
}

#[test]
fn a_ring_names_each_custom_backend_once() {
    let suite = |backend| Suite::new(backend, RootKey::generate().unwrap());
    let backend: Arc<dyn Backend> = Arc::new(Faulty(Mistake::Prefix("good:")));
    let ring = KeyRing::new(suite(Arc::new(Boring)), [suite(Arc::clone(&backend)), suite(backend)]);

    assert_eq!(ring.custom_backends().len(), 1);
    assert_eq!(ring.clone().with_index_keys_of(&ring).custom_backends().len(), 1);
}
