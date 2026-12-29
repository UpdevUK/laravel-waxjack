use std::sync::Arc;

use super::{EMAIL, backends, ring};
use crate::{
    Backend, Boring, FipsAlgorithms, IndexError, IndexHash, IndexSpec, KeyRing, Nacl, Piece, Place, RootKey, SlowCost,
    Suite, Transform,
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
                    hash: IndexHash::Slow(SlowCost::DEFAULT),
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

    let cost = SlowCost {
        opslimit: 0,
        ..SlowCost::DEFAULT
    };
    let key = ring.current().key().index(EMAIL, "email_index");
    assert_eq!(Nacl.index_slow(&key, b"x", 256, cost), Err(IndexError::Cost));
    // A ring raises the cost before that.
    let spec = |cost| IndexSpec {
        hash: IndexHash::Slow(cost),
        ..FAST
    };
    assert_eq!(
        ring.index(EMAIL, spec(cost), b"x"),
        ring.index(EMAIL, spec(SlowCost::DEFAULT), b"x")
    );
}

#[test]
fn a_new_index_uses_the_current_key() {
    let suite = || Suite::new(Arc::new(Nacl), RootKey::generate().unwrap());
    let (current, old) = (suite(), suite());

    assert_eq!(
        KeyRing::new(current.clone(), [old]).index(EMAIL, FAST, b"x"),
        KeyRing::new(current, []).index(EMAIL, FAST, b"x")
    );
}

#[test]
fn printing_a_value_or_a_step_shows_no_value() {
    assert_eq!(format!("{:?}", Piece::Text(b"Ann".to_vec().into())), "Piece(..)");
    assert_eq!(format!("{:?}", Piece::Integer(42)), "Piece(..)");
    assert_eq!(
        format!(
            "{:?}",
            [
                Transform::AlphaCharactersOnly,
                Transform::DigitsOnly,
                Transform::Custom(<[u8]>::to_vec)
            ]
        ),
        "[AlphaCharactersOnly, DigitsOnly, Custom]"
    );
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

#[test]
fn a_label_tells_how_an_index_was_made() {
    let key = || RootKey::from_file(vec![7; 32]).unwrap();
    let ring = |backend: Arc<dyn Backend>, key| KeyRing::new(Suite::new(backend, key), []);
    let own = ring(Arc::new(Nacl), key());
    let slow = |opslimit| IndexSpec {
        hash: IndexHash::Slow(SlowCost {
            opslimit,
            ..SlowCost::DEFAULT
        }),
        ..FAST
    };
    let steps: &[Transform] = &[Transform::Lowercase, Transform::DigitsOnly];
    let label = own.index_label(EMAIL, FAST, &[("email", steps)]);

    // It is stored, so a new version must not change it.
    assert_eq!(label, "0950a828b152b873");
    assert_eq!(label[..8], key().id());

    let mut labels = vec![
        label,
        own.index_label(EMAIL, FAST, &[("email", &[])]),
        own.index_label(EMAIL, FAST, &[("email", &steps[..1])]),
        own.index_label(EMAIL, FAST, &[("mail", steps)]),
        own.index_label(EMAIL, FAST, &[("email", steps), ("name", &[])]),
        own.index_label(EMAIL, IndexSpec { bits: 128, ..FAST }, &[("email", steps)]),
        own.index_label(EMAIL, IndexSpec { name: "index", ..FAST }, &[("email", steps)]),
        own.index_label(EMAIL, slow(4), &[("email", steps)]),
        own.index_label(EMAIL, slow(5), &[("email", steps)]),
        own.index_label(
            Place {
                table: "admins",
                ..EMAIL
            },
            FAST,
            &[("email", steps)],
        ),
        own.index_label(
            Place {
                column: "name",
                ..EMAIL
            },
            FAST,
            &[("email", steps)],
        ),
        ring(Arc::new(Boring), key()).index_label(EMAIL, FAST, &[("email", steps)]),
        ring(Arc::new(Nacl), RootKey::generate().unwrap()).index_label(EMAIL, FAST, &[("email", steps)]),
    ];
    // A cost below the default isn't used.
    assert_eq!(own.index_label(EMAIL, slow(1), &[("email", steps)]), labels[7]);

    assert!(labels.iter().all(|label| label.len() == 16));
    labels.sort_unstable();
    labels.dedup();
    assert_eq!(labels.len(), 13);
}
