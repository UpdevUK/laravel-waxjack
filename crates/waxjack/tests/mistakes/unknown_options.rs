use laravel::model::model;
use laravel_waxjack::{Ciphered, Waxjack};

#[model(hooks)]
#[derive(Waxjack)]
#[waxjack(tabel = "members")]
pub struct User {
    pub id: i64,
    #[serde(skip)]
    #[encrypted(colum = "mail")]
    pub email: Ciphered<String, UserEmail>,
    #[serde(skip)]
    #[encrypted(column = "tel", column = "phone")]
    pub phone: Ciphered<String, UserPhone>,
    #[serde(skip)]
    #[encrypted(column = "")]
    pub note: Ciphered<String, UserNote>,
}

fn main() {}
