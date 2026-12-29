use laravel::model::model;
use laravel_waxjack::{Ciphered, Waxjack};

#[model(hooks)]
#[derive(Waxjack)]
pub struct User {
    pub id: i64,
    #[serde(skip)]
    #[blind_index(age_index, digits_only)]
    pub age: Ciphered<i64, UserAge>,
}

fn main() {}
