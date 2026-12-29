use laravel::model::model;
use laravel_waxjack::{Ciphered, Waxjack};

#[model(hooks)]
#[derive(Waxjack)]
#[encrypted(table = "members")]
pub struct User {
    pub id: i64,
    #[encrypted(column = "full_name")]
    pub name: String,
    #[blind_index(town_index)]
    pub town: String,
    #[serde(skip)]
    #[waxjack(column = "mail")]
    pub email: Ciphered<String, UserEmail>,
}

fn main() {}
