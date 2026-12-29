use laravel::model::model;
use laravel_waxjack::{Ciphered, Sealed, Waxjack};

#[model(hooks)]
#[derive(Waxjack)]
#[blind_index(encrypted_float(columns(name, weight)))]
#[blind_index(plain_float(columns(name, height)))]
#[blind_index(step_on_a_number(columns(name, floor(lowercase))))]
pub struct User {
    pub id: i64,
    #[serde(skip)]
    pub name: Ciphered<String, UserName>,
    #[serde(skip)]
    pub weight: Option<Sealed<f64, UserWeight>>,
    pub height: f64,
    pub floor: i64,
}

fn main() {}
