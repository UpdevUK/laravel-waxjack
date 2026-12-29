use laravel::model::model;
use laravel_waxjack::{Ciphered, Waxjack};

#[model(hooks)]
#[derive(Waxjack)]
#[blind_index(town(columns(email, town)))]
pub struct User {
    pub id: i64,
    #[serde(skip)]
    #[blind_index(email)]
    pub email: Ciphered<String, UserEmail>,
    pub town: String,
}

/// `Guest::all()` is a function of the framework.
#[model(hooks)]
#[derive(Waxjack)]
pub struct Guest {
    pub id: i64,
    #[serde(skip)]
    #[blind_index(all)]
    pub email: Ciphered<String, GuestEmail>,
}

fn main() {}
