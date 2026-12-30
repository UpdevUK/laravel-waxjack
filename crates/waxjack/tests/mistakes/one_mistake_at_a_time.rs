use laravel::model::model;
use laravel_waxjack::{Ciphered, Waxjack};

#[model(hooks)]
#[derive(Waxjack)]
#[waxjack(tenant = "clinic")]
#[blind_index(name_and_email(columns(name, email)))]
pub struct User {
    pub id: i64,
    #[encrypted(column = "clinic_name")]
    pub clinic: String,
    #[serde(skip)]
    #[blind_index(name_index(fast), short_name(bits = 32))]
    pub name: Ciphered<String, UserName>,
    pub email: Ciphered<String, UserEmail>,
    #[serde(skip)]
    #[encrypted(bind = "clinic")]
    pub phone: Ciphered<String, UserPhone>,
}

fn main() {}
