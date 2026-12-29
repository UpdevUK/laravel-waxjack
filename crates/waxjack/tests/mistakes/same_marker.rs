use laravel::model::model;
use laravel_waxjack::{Ciphered, Waxjack};

#[model(hooks)]
#[derive(Waxjack)]
pub struct User {
    pub id: i64,
    #[serde(skip)]
    pub email: Ciphered<String, UserEmail>,
    #[serde(skip)]
    pub second: Ciphered<String, UserEmail>,
}

fn main() {}
