use laravel::model::model;
use laravel_waxjack::{Ciphered, Waxjack};

#[model(hooks)]
#[derive(Waxjack)]
pub struct User {
    pub id: i64,
    #[blind_index(name_index)]
    pub name: String,
    #[serde(skip)]
    #[blind_index(lowercase)]
    pub email: Ciphered<String, UserEmail>,
    #[serde(skip)]
    #[blind_index(phone_index, digits)]
    pub phone: Ciphered<String, UserPhone>,
    #[serde(skip)]
    #[blind_index(ssn_index, bits = 0)]
    pub ssn: Ciphered<String, UserSsn>,
    #[serde(skip)]
    #[blind_index(token_index, fast, cost(opslimit = 5))]
    pub token: Ciphered<String, UserToken>,
    #[serde(skip)]
    #[blind_index(note_index, cost(memory = 5))]
    pub note: Ciphered<String, UserNote>,
}

fn main() {}
