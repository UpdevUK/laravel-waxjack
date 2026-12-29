use laravel::model::model;
use laravel_waxjack::{Ciphered, Sealed, Waxjack};

pub mod columns {
    pub struct UserNote;
}

#[model(hooks)]
#[derive(Waxjack)]
pub struct User {
    pub id: i64,
    #[serde(skip)]
    pub emails: Vec<Ciphered<String, UserEmail>>,
    #[serde(skip)]
    pub phone: Option<Option<Sealed<String, UserPhone>>>,
    #[serde(skip)]
    pub note: Ciphered<String, columns::UserNote>,
}

fn main() {}
