use laravel::model::model;
use laravel_waxjack::{Ciphered, Waxjack};

#[model(hooks)]
#[derive(Waxjack)]
pub struct User {
    pub id: i64,
    #[serde(skip)]
    #[blind_index(contact_index)]
    pub email: Ciphered<String, UserEmail>,
    #[serde(skip)]
    #[blind_index(phone_index, name = "Contact_Index")]
    pub phone: Ciphered<String, UserPhone>,
    #[serde(skip)]
    #[blind_index(type)]
    #[blind_index(r#type)]
    pub kind: Ciphered<String, UserKind>,
}

fn main() {}
