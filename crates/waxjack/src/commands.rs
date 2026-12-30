//! The console commands. The service provider registers them.

mod encrypt;
mod env_file;
mod generate_key;

pub use encrypt::AnyColumn;
#[cfg(test)]
pub(crate) use encrypt::Nothing;
pub(crate) use encrypt::{Table, TableOf};
pub(crate) use generate_key::is_making_a_key;
