#![deny(unused_must_use)]

use laravel::model::model;
use laravel_waxjack::{Ciphered, Waxjack};

#[model(hooks)]
#[derive(Waxjack)]
pub struct User {
    pub id: i64,
    #[serde(skip)]
    #[blind_index(email_index)]
    pub email: Ciphered<String, UserEmail>,
}

/// It looks like it filters by the address, and it doesn't.
async fn everyone() -> laravel::Result<Vec<User>> {
    User::email_index.matches("rob@example.com").await?;
    User::query().get().await
}

fn main() {}
