use laravel::model::model;
use laravel_waxjack::{Ciphered, Sealed, Waxjack};

#[model(hooks)]
#[derive(Waxjack)]
pub struct User {
    pub id: i64,
    pub email: Ciphered<String, UserEmail>,
    pub phone: Option<Sealed<String, UserPhone>>,
    #[serde(serialize_with = "plain")]
    pub name: Ciphered<String, UserName>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<Ciphered<String, UserNote>>,
}

fn main() {}
