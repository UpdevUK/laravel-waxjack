//! The `source` column of an index row, which tells what the row was made from.
//!
//! It holds 8 characters for the key, 8 for the definition of the index, and the start of each ciphertext that the
//! index covers.

use std::iter;

/// How many characters come before the first ciphertext.
pub(crate) const LABEL: usize = 16;

/// How many characters identify a ciphertext. Each backend puts fresh randomness right after its prefix.
pub(crate) const START: usize = 40;

/// Stands for a column that is NULL. No ciphertext starts like this.
pub(crate) const NULL_START: &str = "----------------------------------------";

const _: () = assert!(NULL_START.len() == START);

/// The text of the column for an index with this label and the ciphertexts that it covers.
pub(crate) fn describe<'a>(label: &str, ciphertexts: impl IntoIterator<Item = Option<&'a str>>) -> String {
    let starts = ciphertexts
        .into_iter()
        .map(|ciphertext| ciphertext.map_or(NULL_START, |ciphertext| ciphertext.get(..START).unwrap_or(ciphertext)));

    iter::once(label).chain(starts).collect()
}
