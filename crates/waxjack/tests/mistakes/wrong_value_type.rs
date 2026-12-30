use laravel::db::FromRow;
use laravel::model::model;
use laravel_waxjack::{Ciphered, Sealed, Waxjack};

#[model(hooks)]
#[derive(Waxjack)]
pub struct User {
    pub id: i64,
    #[serde(skip)]
    pub age: Ciphered<i64, UserAge>,
}

#[derive(FromRow)]
pub struct Listed {
    pub age: Ciphered<f64, UserAge>,
}

#[derive(FromRow)]
pub struct Sketched {
    pub age: Sealed<String, UserAge>,
}

fn main() {}
