//! The derive macro of `laravel-waxjack`. Use it through that crate.

use proc_macro::TokenStream;
use syn::{DeriveInput, parse_macro_input};

mod bind;
mod expand;
mod index;
mod leaves;
mod parse;

/// Makes the encrypted columns of a model work. The documentation is in `laravel-waxjack`.
#[proc_macro_derive(Waxjack, attributes(waxjack, encrypted, blind_index))]
pub fn derive_waxjack(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);

    parse::Model::parse(&input)
        .map(|model| expand::model(&model))
        .unwrap_or_else(|error| expand::mistake(&input, &error))
        .into()
}
