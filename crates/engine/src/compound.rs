use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE;
use zeroize::Zeroizing;

/// The value of one column of a compound index, after its transformations.
///
/// Floats are missing on purpose. PHP writes them as decimal text whose length depends on the `precision` setting of
/// the server, so two servers can disagree about the index.
#[derive(Clone)]
pub enum Piece {
    /// Text or bytes.
    Text(Zeroizing<Vec<u8>>),
    /// An integer.
    Integer(i64),
    /// A boolean.
    Boolean(bool),
    /// SQL NULL.
    Null,
}

impl fmt::Debug for Piece {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Piece(..)")
    }
}

/// Joins the columns of a compound index into the value to hash, as CipherSweet does.
///
/// The result is a JSON object in the given order, such as `{"name":"0300000000000000QW5u","age":42}`. Text is written
/// with its length and in base64. The names have to be plain ASCII, because PHP would escape anything else.
pub fn compound_input<'a>(columns: impl IntoIterator<Item = (&'a str, Piece)>) -> Zeroizing<Vec<u8>> {
    let mut input = Zeroizing::new(vec![b'{']);
    for (name, piece) in columns {
        if input.len() > 1 {
            input.push(b',');
        }
        input.extend_from_slice(format!("\"{name}\":").as_bytes());
        match piece {
            Piece::Text(text) => {
                input.push(b'"');
                let length = (text.len() as u64).to_le_bytes();
                input.extend_from_slice(base16ct::lower::encode_string(&length).as_bytes());
                input.extend_from_slice(Zeroizing::new(URL_SAFE.encode(&*text)).as_bytes());
                input.push(b'"');
            }
            Piece::Integer(integer) => input.extend_from_slice(integer.to_string().as_bytes()),
            Piece::Boolean(boolean) => input.extend_from_slice(boolean.to_string().as_bytes()),
            Piece::Null => input.extend_from_slice(b"null"),
        }
    }
    input.push(b'}');

    input
}
