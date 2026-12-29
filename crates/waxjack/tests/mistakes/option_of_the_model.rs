use laravel::model::model;
use laravel_waxjack::{Ciphered, Waxjack};

#[model]
#[derive(Waxjack)]
#[waxjack(tabel = "members")]
pub struct User {
    pub id: i64,
    #[serde(skip)]
    pub email: Ciphered<String, UserEmail>,
}

fn main() {}
