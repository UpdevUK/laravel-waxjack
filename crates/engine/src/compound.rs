use std::fmt;
use std::io::Write;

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

/// Joins the columns of a compound index in another way than [`compound_input`], as `addRowTransform` does in PHP.
///
/// It gets the name and the value of each column, and must always give the same result for the same values.
pub type Pack = fn(&[(&str, Piece)]) -> Vec<u8>;

impl Piece {
    /// The bytes that CipherSweet writes for the value, or `None` for NULL.
    pub fn into_bytes(self) -> Option<Zeroizing<Vec<u8>>> {
        match self {
            Self::Text(text) => Some(text),
            Self::Integer(integer) => Some(Zeroizing::new(integer.to_le_bytes().to_vec())),
            Self::Boolean(boolean) => Some(Zeroizing::new(vec![if boolean { 2 } else { 1 }])),
            Self::Null => None,
        }
    }
}

impl fmt::Debug for Piece {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Piece(..)")
    }
}

/// Joins the columns of a compound index into the value to hash, as CipherSweet does.
///
/// The result is a JSON object in the given order, such as `{"name":"0300000000000000QW5u","age":42}`. Text is written
/// with its length and in base64. Each column may appear only once.
///
/// PHP's result depends on what its row holds at that moment. A column that isn't in the row is left out, which isn't
/// the same as [`Piece::Null`]. The text `42` isn't the integer 42, and `true` isn't 1.
pub fn compound_input(columns: &[(&str, Piece)]) -> Zeroizing<Vec<u8>> {
    // A buffer that grows leaves copies of its content behind.
    let mut input = Zeroizing::new(Vec::with_capacity(2 + columns.iter().map(longest).sum::<usize>()));
    input.push(b'{');
    for (name, piece) in columns {
        if input.len() > 1 {
            input.push(b',');
        }
        push_name(&mut input, name);
        input.push(b':');
        match piece {
            Piece::Text(text) => {
                input.push(b'"');
                let length = (text.len() as u64).to_le_bytes();
                input.extend_from_slice(base16ct::lower::encode_string(&length).as_bytes());
                input.extend_from_slice(Zeroizing::new(URL_SAFE.encode(&**text)).as_bytes());
                input.push(b'"');
            }
            Piece::Integer(integer) => push(&mut input, format_args!("{integer}")),
            Piece::Boolean(boolean) => push(&mut input, format_args!("{boolean}")),
            Piece::Null => input.extend_from_slice(b"null"),
        }
    }
    input.push(b'}');

    input
}

/// How many bytes a column takes at most: six for each byte of its name, and the longest integer has 20.
fn longest((name, piece): &(&str, Piece)) -> usize {
    let value = match piece {
        Piece::Text(text) => 2 + 16 + text.len().div_ceil(3) * 4,
        _ => 20,
    };

    name.len() * 6 + 4 + value
}

/// Writes a column name as PHP's `json_encode` does.
fn push_name(input: &mut Vec<u8>, name: &str) {
    input.push(b'"');
    for character in name.chars() {
        match character {
            '"' | '\\' | '/' => input.extend([b'\\', character as u8]),
            '\u{8}' => input.extend(br"\b"),
            '\u{c}' => input.extend(br"\f"),
            '\n' => input.extend(br"\n"),
            '\r' => input.extend(br"\r"),
            '\t' => input.extend(br"\t"),
            ' '..='\u{7f}' => input.push(character as u8),
            _ => {
                for unit in character.encode_utf16(&mut [0; 2]) {
                    push(input, format_args!("\\u{unit:04x}"));
                }
            }
        }
    }
    input.push(b'"');
}

fn push(input: &mut Vec<u8>, text: fmt::Arguments<'_>) {
    input.write_fmt(text).expect("writing to memory doesn't fail");
}
