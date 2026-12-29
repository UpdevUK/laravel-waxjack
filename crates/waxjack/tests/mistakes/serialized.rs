use laravel::model::model;
use laravel_waxjack::{Ciphered, Sealed, Waxjack};

#[model]
#[derive(Waxjack)]
pub struct User {
    pub id: i64,
    pub email: Ciphered<String, UserEmail>,
    pub phone: Option<Sealed<String, UserPhone>>,
}

fn main() {}
