use laravel::model::model;
use laravel_waxjack::{Ciphered, Waxjack};

#[model(hooks)]
#[derive(Waxjack)]
pub struct User {
    pub id: i64,
    #[serde(skip)]
    #[blind_index(age_index(digits_only))]
    pub age: Ciphered<i64, UserAge>,
    #[serde(skip)]
    #[blind_index(height_index(with = round, first_character))]
    pub height: Ciphered<f64, UserHeight>,
}

fn round(height: &[u8]) -> Vec<u8> {
    height.to_vec()
}

fn main() {}
