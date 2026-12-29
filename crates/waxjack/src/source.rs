//! The `source` column of an index row, which tells what the row was made from.
//!
//! It holds 8 characters for the key, 8 for the definition of the index, and the start of each ciphertext that the
//! index covers.

/// How many characters come before the first ciphertext.
pub(crate) const LABEL: usize = 16;

/// How many characters identify a ciphertext. Each backend puts fresh randomness right after its prefix.
pub(crate) const START: usize = 40;

/// Stands for a column that is NULL. No ciphertext starts like this.
pub(crate) const NULL_START: &str = "----------------------------------------";

const _: () = assert!(NULL_START.len() == START);
