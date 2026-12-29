use base64ct::Encoding;

use super::EMAIL;
use crate::{Binding, KeyError, KeyRing, Nacl, Place, RootKey, SealError, Suite};

const HEX: &str = "46414b452d544553542d4b45592d4e4f542d464f522d50524f44554354494f4e";
const RAW: &str = "FAKE-TEST-KEY-NOT-FOR-PRODUCTION";

#[test]
fn a_key_is_read_in_each_form_that_php_accepts() {
    let base64 = base64ct::Base64Url::encode_string(RAW.as_bytes());
    assert_eq!(base64.len(), 44);

    for text in [HEX, &HEX.to_uppercase(), &base64, RAW] {
        assert_eq!(*RootKey::parse(text).unwrap().expose_hex(), HEX, "{text}");
    }
}

#[test]
fn other_text_is_not_a_key() {
    assert_eq!(RootKey::parse("").unwrap_err(), KeyError::Empty);

    let bad = [
        "too short".to_owned(),
        // Not trimmed.
        format!("{HEX}\n"),
        format!(" {RAW}"),
        HEX[1..].to_owned(),
        // The right length with characters of neither alphabet.
        "z".repeat(64),
        "!".repeat(44),
        // Base64url, but of 33 and 31 bytes.
        "A".repeat(44),
        format!("{}==", "A".repeat(42)),
    ];
    for text in bad {
        assert_eq!(RootKey::parse(&text).unwrap_err(), KeyError::Malformed, "{text:?}");
    }
}

#[test]
fn a_key_file_is_used_as_it_is() {
    // What `echo $KEY > file` writes: PHP uses all 65 bytes, not the key that the digits stand for.
    let file = format!("{HEX}\n").into_bytes();
    let key = RootKey::from_file(file.clone()).unwrap();

    assert_eq!(*key.expose_hex(), base16ct::lower::encode_string(&file));
    assert_ne!(key.id(), RootKey::parse(HEX).unwrap().id());
}

#[test]
fn a_short_key_file_can_only_open_old_values() {
    assert_eq!(RootKey::from_file(vec![]).unwrap_err(), KeyError::Empty);
    assert_eq!(RootKey::from_file(vec![7; 31]).unwrap_err(), KeyError::TooShort(31));
    assert!(RootKey::from_file(vec![7; 32]).is_ok());

    assert_eq!(RootKey::from_previous_file(vec![]).unwrap_err(), KeyError::Empty);
    assert!(RootKey::from_previous_file(vec![7]).is_ok());
}

#[test]
fn a_generated_key_survives_a_round_trip_through_text() {
    let key = RootKey::generate().unwrap();

    assert_eq!(RootKey::parse(&key.expose_hex()).unwrap().id(), key.id());
    assert_ne!(RootKey::generate().unwrap().id(), key.id());
}

#[test]
fn every_name_changes_the_derived_keys() {
    let key = RootKey::parse(HEX).unwrap();
    let places = [
        EMAIL,
        Place {
            table: "admins",
            ..EMAIL
        },
        Place {
            column: "name",
            ..EMAIL
        },
    ];

    let mut derived: Vec<_> = places.iter().map(|&place| *key.field(place).expose()).collect();
    derived.extend(places.iter().map(|&place| *key.index(place, "email_index").expose()));
    derived.push(*key.index(EMAIL, "other_index").expose());

    derived.sort_unstable();
    derived.dedup();
    assert_eq!(derived.len(), 7);
}

#[test]
fn debug_output_shows_no_key() {
    let key = RootKey::parse(HEX).unwrap();
    let ring = KeyRing::new(Suite::new(std::sync::Arc::new(Nacl), key.clone()), []);

    assert_eq!(format!("{key:?}"), "RootKey(..)");
    assert_eq!(format!("{:?}", key.field(EMAIL)), "FieldKey(..)");
    assert_eq!(format!("{:?}", key.index(EMAIL, "email_index")), "IndexKey(..)");

    let ring = format!("{ring:?}");
    assert!(ring.contains(&format!("nacl: {}", key.id())), "{ring}");
    assert!(!HEX.contains(&key.id()) && !ring.contains(RAW) && !ring.contains(&HEX[..16]));
}

#[test]
fn a_binding_needs_a_value_for_each_column() {
    let binding = Binding::Canonical {
        columns: &["id", "clinic"],
        literals: &[],
        context: false,
    };
    let encode = |values: &[&str]| binding.encode(EMAIL, values);

    assert_eq!(encode(&["42"]), Err(SealError::BindingValues { expected: 2, given: 1 }));
    assert_eq!(encode(&["42", ""]), Err(SealError::EmptyBinding { column: "clinic" }));
    assert_eq!(
        Binding::Column("id").encode(EMAIL, &[""]),
        Err(SealError::EmptyBinding { column: "id" })
    );
    // Neighbouring values can't trade characters.
    assert_ne!(encode(&["4", "2x"]).unwrap(), encode(&["42", "x"]).unwrap());
}
