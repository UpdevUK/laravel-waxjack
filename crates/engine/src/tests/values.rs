use crate::{OpenError, Plaintext};

#[test]
fn every_integer_type_is_stored_as_64_bits() {
    fn check<T: Plaintext + std::fmt::Debug>(value: T, stored: i64) {
        assert_eq!(*value.to_bytes().unwrap(), stored.to_le_bytes());
        assert_eq!(T::from_bytes(&stored.to_le_bytes()).unwrap(), value);
    }

    check(i8::MIN, -128);
    check(i16::MIN, -32_768);
    check(i32::MIN, -2_147_483_648);
    check(i64::MIN, i64::MIN);
    check(u8::MAX, 255);
    check(u16::MAX, 65_535);
    check(u32::MAX, 4_294_967_295);
}

#[test]
fn a_stored_value_of_another_type_is_an_error() {
    fn is_refused<T: Plaintext>(bytes: &[u8]) -> bool {
        matches!(T::from_bytes(bytes), Err(OpenError::WrongType { expected }) if expected == T::NAME)
    }

    // Out of the range of the Rust type.
    assert!(is_refused::<u32>(&(-1i64).to_le_bytes()));
    assert!(is_refused::<i32>(&(1i64 << 31).to_le_bytes()));
    // The wrong number of bytes.
    assert!(is_refused::<i64>(b"42"));
    assert!(is_refused::<i64>(&[0; 9]));
    assert!(is_refused::<f64>(&[0; 4]));
    assert!(is_refused::<bool>(b""));
    assert!(is_refused::<bool>(&[1, 1]));
    assert!(is_refused::<bool>(&[3]));
    assert!(is_refused::<String>(&[0xff]));
}

#[test]
fn text_and_bytes_are_stored_as_they_are() {
    for text in ["", "Zoë", "a\0b"] {
        assert_eq!(*text.to_owned().to_bytes().unwrap(), text.as_bytes());
        assert_eq!(String::from_bytes(text.as_bytes()).unwrap(), text);
    }
    assert_eq!(<Vec<u8>>::from_bytes(&[0xff, 0]).unwrap(), [0xff, 0]);
}

#[test]
fn a_wiped_value_is_gone() {
    let (mut text, mut integer) = ("rob@example.com".to_owned(), 42i64);
    text.wipe();
    integer.wipe();

    assert_eq!((text.as_str(), integer), ("", 0));
}
