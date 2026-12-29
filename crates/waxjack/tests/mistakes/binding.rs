//! Bindings that would protect nothing, or that PHP couldn't read.

use laravel::model::model;
use laravel_waxjack::{Ciphered, Waxjack};

#[model(hooks)]
#[derive(Waxjack)]
pub struct User {
    pub id: i64,
    pub town: String,
    #[serde(skip)]
    #[encrypted(bind = "ID")]
    pub email: Ciphered<String, UserEmail>,
    #[serde(skip)]
    #[encrypted(bind(id, email))]
    pub phone: Ciphered<String, UserPhone>,
}

macro_rules! columns {
    ($($model:ident { $($option:tt)+ })*) => {$(
        #[model(hooks)]
        #[derive(Waxjack)]
        pub struct $model {
            pub id: i64,
            pub town: String,
            #[serde(skip)]
            $($option)+
            pub email: Ciphered<String, Email>,
        }
    )*};
}

columns! {
    TwoRaw { #[encrypted(bind(id, town), aad = "raw")] }
    RawAndLiteral { #[encrypted(bind = "id", literal = "v2", aad = "raw")] }
    RawName { #[encrypted(bind(id = "old_id"), aad = "raw")] }
    NothingRaw { #[encrypted(aad = "raw")] }
    NoFields { #[encrypted(aad = "fields")] }
    OtherForm { #[encrypted(bind = "id", aad = "canonical")] }
    Twice { #[encrypted(bind = "id", bind = "town")] }
    SameColumn { #[encrypted(bind(id, id))] }
    SameName { #[encrypted(bind(id, town = "id"))] }
    Number { #[encrypted(bind(id = "1", town = "10"))] }
    Empty { #[encrypted(bind())] }
    EmptyName { #[encrypted(bind(id = ""))] }
    Several { #[encrypted(bind = "id, town")] }
}

fn main() {}
