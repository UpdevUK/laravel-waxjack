use laravel::model::model;
use laravel_waxjack::{Ciphered, EncryptedUnique, Waxjack};

#[model(hooks)]
#[derive(Waxjack)]
pub struct User {
    pub id: i64,
    #[serde(skip)]
    #[blind_index(email_index)]
    pub email: Ciphered<String, UserEmail>,
}

#[laravel::input]
struct Register {
    // The column, and not its index.
    #[validate(EncryptedUnique::new(User::email))]
    email: String,
}

fn main() {}
