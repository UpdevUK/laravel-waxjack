use std::collections::HashSet;
use std::sync::Arc;

use super::{EMAIL, backends, ring};
use crate::{Binding, Boring, FipsAlgorithms, JsonKey, JsonPath, KeyRing, Nacl, OpenError, Place, RootKey, Suite};

#[test]
fn equal_values_never_give_equal_ciphertexts() {
    for backend in backends() {
        let ring = ring(backend);
        let starts: HashSet<_> = (0..2000)
            .map(|_| ring.seal(EMAIL, b"", b"same").unwrap()[..40].to_owned())
            .collect();

        assert_eq!(starts.len(), 2000);
    }
}

#[test]
fn a_damaged_ciphertext_never_opens_and_is_never_plaintext() {
    for backend in backends() {
        let ring = ring(backend);
        for plaintext in [&b""[..], b"a", b"rob@example.com"] {
            let sealed = ring.seal(EMAIL, b"row", plaintext).unwrap();
            let content = sealed.trim_end_matches('=');
            assert_eq!(*ring.open(EMAIL, b"row", &sealed).unwrap().bytes, plaintext);

            // From the bare prefix up to the last character.
            for length in 5..content.len() {
                let error = ring.open(EMAIL, b"row", &content[..length]).unwrap_err();
                assert!(
                    matches!(error, OpenError::Damaged | OpenError::NotAuthentic),
                    "cut at {length}: {error:?}"
                );
            }

            for position in 5..content.len() {
                let mut altered = sealed.clone();
                let replacement = if altered[position..].starts_with('A') { "B" } else { "A" };
                altered.replace_range(position..=position, replacement);
                let error = ring.open(EMAIL, b"row", &altered).unwrap_err();
                assert!(
                    matches!(error, OpenError::Damaged | OpenError::NotAuthentic),
                    "at {position}: {error:?}"
                );
            }

            let longer = format!("{content}AAAA");
            assert!(ring.open(EMAIL, b"row", &longer).is_err());
        }
    }
}

#[test]
fn a_ciphertext_too_short_for_its_fixed_parts_is_damaged() {
    for (backend, fixed) in backends().into_iter().zip([24 + 16, 24 + 32, 32 + 16 + 48]) {
        let ring = ring(backend);
        let open = |length: usize| {
            let body = crate::backend::encode(&[&vec![0; length]]);
            ring.open(EMAIL, b"", &format!("{}{body}", ring.current().backend().prefix()))
                .unwrap_err()
        };

        assert_eq!(open(0), OpenError::Damaged);
        assert_eq!(open(fixed - 1), OpenError::Damaged);
        assert_eq!(open(fixed), OpenError::NotAuthentic);
    }
}

#[test]
fn a_ciphertext_opens_only_where_it_was_made() {
    let binding = Binding::Canonical {
        columns: &["id"],
        literals: &[],
        context: true,
    };
    for backend in backends() {
        let ring = ring(backend.clone());
        let (one, two) = (
            binding.encode(EMAIL, &["1"]).unwrap(),
            binding.encode(EMAIL, &["2"]).unwrap(),
        );
        let sealed = ring.seal(EMAIL, &one, b"x").unwrap();
        let open = |ring: &KeyRing, place, aad: &[u8]| ring.open(place, aad, &sealed).map(|opened| opened.current);

        assert_eq!(open(&ring, EMAIL, &one), Ok(true));
        assert_eq!(open(&ring, EMAIL, &two), Err(OpenError::NotAuthentic));
        assert_eq!(open(&ring, EMAIL, b""), Err(OpenError::NotAuthentic));
        assert_eq!(
            open(
                &ring,
                Place {
                    column: "name",
                    ..EMAIL
                },
                &one
            ),
            Err(OpenError::NotAuthentic)
        );
        assert_eq!(
            open(
                &ring,
                Place {
                    table: "admins",
                    ..EMAIL
                },
                &one
            ),
            Err(OpenError::NotAuthentic)
        );
        assert_eq!(open(&super::ring(backend), EMAIL, &one), Err(OpenError::NotAuthentic));
    }
}

#[test]
fn a_json_leaf_opens_only_at_its_path() {
    let (name, tag) = (
        JsonPath(&[JsonKey::Name("name")]),
        JsonPath(&[JsonKey::Name("tags"), JsonKey::Position(0)]),
    );
    for backend in backends() {
        let ring = ring(backend);
        let sealed = ring.seal_json_leaf(EMAIL, name, b"", b"Ann").unwrap();

        assert_eq!(*ring.open_json_leaf(EMAIL, name, b"", &sealed).unwrap().bytes, b"Ann");
        assert_eq!(
            ring.open_json_leaf(EMAIL, tag, b"", &sealed).unwrap_err(),
            OpenError::NotAuthentic
        );
        assert_eq!(ring.open(EMAIL, b"", &sealed).unwrap_err(), OpenError::NotAuthentic);
    }
}

#[test]
fn previous_suites_still_open_and_new_values_use_the_current_one() {
    let old: Vec<_> = backends()
        .map(|backend| Suite::new(backend, RootKey::generate().unwrap()))
        .into();
    let current = Suite::new(Arc::new(Nacl), RootKey::generate().unwrap());
    let ring = KeyRing::new(current.clone(), old.clone());

    for suite in old {
        let sealed = KeyRing::new(suite, []).seal(EMAIL, b"", b"old").unwrap();
        let opened = ring.open(EMAIL, b"", &sealed).unwrap();
        assert_eq!((opened.bytes.as_slice(), opened.current), (&b"old"[..], false));
    }

    let sealed = ring.seal(EMAIL, b"", b"new").unwrap();
    assert!(ring.open(EMAIL, b"", &sealed).unwrap().current);
    assert!(KeyRing::new(current, []).open(EMAIL, b"", &sealed).is_ok());
}

#[test]
fn a_known_prefix_without_its_backend_is_reported() {
    let sealed = ring(Arc::new(Boring)).seal(EMAIL, b"", b"x").unwrap();
    let fips = ring(Arc::new(FipsAlgorithms)).with_retired_prefixes(["kms1:".to_owned()]);
    let open = |text: &str| fips.open(EMAIL, b"", text).unwrap_err();

    assert_eq!(open(&sealed), OpenError::BackendNotConfigured { found: "brng:".into() });
    // However little is left of it.
    assert_eq!(open("nacl:"), OpenError::BackendNotConfigured { found: "nacl:".into() });
    assert_eq!(
        open("kms1:?"),
        OpenError::BackendNotConfigured { found: "kms1:".into() }
    );
    assert_eq!(fips.prefixes(), ["nacl:", "brng:", "fips:", "kms1:"]);
}

#[test]
fn only_a_value_that_nothing_marks_as_ciphertext_counts_as_plaintext() {
    let ring = ring(Arc::new(Nacl));
    let open = |text: &str| ring.open(EMAIL, b"", text).unwrap_err();

    for body in [
        "A".repeat(40),
        format!("{}+/==", "a9".repeat(30)),
        format!("{}-_", "a9".repeat(30)),
    ] {
        assert_eq!(
            open(&format!("kms2:{body}")),
            OpenError::UnknownPrefix { found: "kms2:".into() }
        );
    }

    let plain = [
        "".to_owned(),
        "123-45-6789".to_owned(),
        "rob@example.com".to_owned(),
        "12:30".to_owned(),
        "nacl".to_owned(),
        "note: a sentence with spaces that is a good deal longer than forty characters".to_owned(),
        format!("mailto:{}@example.com", "a".repeat(60)),
        format!("https://localhost/{}", "a".repeat(60)),
        // One character short, and a name that no prefix has.
        format!("kms2:{}", "A".repeat(39)),
        format!("KMS2:{}", "A".repeat(60)),
        format!("k:{}", "A".repeat(60)),
    ];
    for text in plain {
        assert_eq!(open(&text), OpenError::NotCiphertext, "{text}");
    }
}

#[test]
fn a_ring_commits_to_its_keys_only_if_every_suite_does() {
    let suite = |backend| Suite::new(backend, RootKey::generate().unwrap());

    assert!(!ring(Arc::new(Nacl)).commits_to_keys());
    assert!(KeyRing::new(suite(Arc::new(Boring)), [suite(Arc::new(FipsAlgorithms))]).commits_to_keys());
    assert!(!KeyRing::new(suite(Arc::new(Boring)), [suite(Arc::new(Nacl))]).commits_to_keys());
}
