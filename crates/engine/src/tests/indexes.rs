use std::sync::Arc;

use super::{EMAIL, backends, ring};
use crate::{
    Boring, FipsAlgorithms, IndexError, IndexHash, IndexSpec, KeyRing, Nacl, Place, RootKey, SlowCost, Suite, Transform,
};

const FAST: IndexSpec<'static> = IndexSpec {
    name: "email_index",
    bits: 256,
    hash: IndexHash::Fast,
};

#[test]
fn an_index_depends_on_the_value_the_key_and_every_name() {
    for backend in backends() {
        let own = ring(backend.clone());
        let index = |ring: &KeyRing, place, spec, value: &[u8]| ring.index(place, spec, value).unwrap();

        let mut values = vec![
            index(&own, EMAIL, FAST, b"rob@example.com"),
            index(&own, EMAIL, FAST, b"Rob@example.com"),
            index(
                &own,
                EMAIL,
                IndexSpec {
                    name: "other_index",
                    ..FAST
                },
                b"rob@example.com",
            ),
            index(
                &own,
                Place {
                    column: "name",
                    ..EMAIL
                },
                FAST,
                b"rob@example.com",
            ),
            index(
                &own,
                Place {
                    table: "admins",
                    ..EMAIL
                },
                FAST,
                b"rob@example.com",
            ),
            index(
                &own,
                EMAIL,
                IndexSpec {
                    hash: IndexHash::Slow(SlowCost::default()),
                    ..FAST
                },
                b"rob@example.com",
            ),
            index(&ring(backend), EMAIL, FAST, b"rob@example.com"),
        ];
        assert_eq!(values[0], index(&own, EMAIL, FAST, b"rob@example.com"));
        assert!(values.iter().all(|value| value.len() == 64));

        values.sort_unstable();
        values.dedup();
        assert_eq!(values.len(), 7);
    }
}

#[test]
fn an_impossible_size_or_cost_is_an_error() {
    let ring = ring(Arc::new(Nacl));

    for bits in [0, 513] {
        assert_eq!(
            ring.index(EMAIL, IndexSpec { bits, ..FAST }, b"x"),
            Err(IndexError::Size(bits))
        );
        assert_eq!(
            ring.index_candidates(EMAIL, IndexSpec { bits, ..FAST }, b"x"),
            Err(IndexError::Size(bits))
        );
    }
}

#[test]
fn a_search_looks_for_one_value_per_key() {
    let suite = |backend| Suite::new(backend, RootKey::generate().unwrap());
    let (current, old) = (suite(Arc::new(Nacl)), suite(Arc::new(FipsAlgorithms)));
    // The hashes of nacl and boring are the same, so one key gives one value for both.
    let same_key = Suite::new(Arc::new(Boring), current.key().clone());
    let ring = KeyRing::new(current.clone(), [old.clone(), same_key, current.clone()]);

    let candidates = ring.index_candidates(EMAIL, FAST, b"x").unwrap();

    assert_eq!(
        candidates,
        [current, old].map(|suite| KeyRing::new(suite, []).index(EMAIL, FAST, b"x").unwrap())
    );
    assert_eq!(candidates[0], ring.index(EMAIL, FAST, b"x").unwrap());
}

#[test]
fn transformations_run_in_order() {
    let reverse = Transform::Custom(|value| value.iter().rev().copied().collect());

    assert_eq!(*Transform::apply_all(&[], b"Ab"), b"Ab");
    assert_eq!(
        *Transform::apply_all(&[Transform::FirstCharacter, reverse], b"Ab"),
        b"A"
    );
    assert_eq!(
        *Transform::apply_all(&[reverse, Transform::FirstCharacter, Transform::Lowercase], b"aB"),
        b"b"
    );
}
