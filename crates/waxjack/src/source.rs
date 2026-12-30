//! The `source` column of an index row, which tells what the row was made from.
//!
//! It holds 8 characters for the key, 8 for the definition of the index, and the start of each ciphertext that the
//! index covers.

use crate::covered::Origin;

/// How many characters come before the first ciphertext.
pub(crate) const LABEL: usize = 16;

/// How many characters identify a ciphertext. Each backend puts fresh randomness right after its prefix.
pub(crate) const START: usize = 40;

/// Stands for a column that is NULL. No ciphertext starts like this.
pub(crate) const NULL_START: &str = "----------------------------------------";

const _: () = assert!(NULL_START.len() == START);

/// The text of the column for an index with this label and the columns that it covers. Columns that aren't encrypted are
/// left out.
///
/// There is none if a column still holds plaintext. The start of that must not get into another table.
pub(crate) fn describe(label: &str, origins: &[Origin]) -> Option<String> {
    let mut source = label.to_owned();
    for origin in origins {
        match origin {
            Origin::Clear => {}
            Origin::Ciphertext(None) => source.push_str(NULL_START),
            Origin::Ciphertext(Some(text)) => source.push_str(text.get(..START).unwrap_or(text)),
            Origin::Plaintext => return None,
        }
    }

    Some(source)
}
