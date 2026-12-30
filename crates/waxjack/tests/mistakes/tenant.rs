//! Columns that can't say which tenant a row belongs to.

use laravel::model::model;
use laravel_waxjack::{Ciphered, Waxjack};

macro_rules! models {
    ($($model:ident { $($option:tt)+ })*) => {$(
        #[model(hooks)]
        #[derive(Waxjack)]
        #[waxjack($($option)+)]
        pub struct $model {
            pub id: i64,
            pub town: String,
            pub weight: f64,
            #[serde(skip)]
            pub email: Ciphered<String, Email>,
        }
    )*};
}

models! {
    Unknown { tenant = "account" }
    Encrypted { tenant = "email" }
    NoName { tenant = "id, town" }
    Empty { tenant = "" }
    Twice { tenant = "id", tenant = "town" }
}

#[model(hooks)]
#[derive(Waxjack)]
#[waxjack(tenant = "weight")]
pub struct Parcel {
    pub id: i64,
    pub weight: f64,
    #[serde(skip)]
    pub address: Ciphered<String, ParcelAddress>,
}

fn main() {}
