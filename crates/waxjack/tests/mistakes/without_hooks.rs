use laravel::model::{Hooks, model};
use laravel_waxjack::{Ciphered, Waxjack};

#[model]
#[derive(Waxjack)]
pub struct User {
    pub id: i64,
    #[serde(skip)]
    pub email: Ciphered<String, UserEmail>,
}

#[model]
#[derive(Waxjack)]
#[waxjack(own_hooks)]
pub struct Guest {
    pub id: i64,
    #[serde(skip)]
    pub email: Ciphered<String, GuestEmail>,
}

impl Hooks for Guest {}

fn main() {}
