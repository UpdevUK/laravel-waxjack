use laravel::model::model;
use laravel_waxjack::{Ciphered, Waxjack};

#[model]
#[derive(Waxjack)]
pub struct User {
    pub id: i64,
    #[serde(skip)]
    #[encrypted(colum = "mail")]
    pub email: Ciphered<String, UserEmail>,
}

fn main() {}
