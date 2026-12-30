//! Values for the wrong row, and columns that nothing can be bound to.

use laravel::model::{create, model, update};
use laravel_waxjack::{Ciphered, Waxjack, secret};

#[model(hooks)]
#[derive(Waxjack)]
pub struct User {
    pub id: i64,
    pub town: String,
    pub weight: f64,
    #[serde(skip)]
    pub name: Ciphered<String, UserName>,
    #[serde(skip)]
    #[encrypted(bind(town, id))]
    pub email: Ciphered<String, UserEmail>,
    #[serde(skip)]
    #[encrypted(bind = "weight")]
    pub phone: Ciphered<String, UserPhone>,
}

async fn wrong_order() -> laravel::Result<()> {
    update!(User::query() { email: secret("rob@example.com").for_row((1_i64, "York")) }).await?;
    Ok(())
}

async fn wrong_number() -> laravel::Result<()> {
    update!(User::query() { email: secret("rob@example.com").for_row("York") }).await?;
    update!(User::query() { email: secret("rob@example.com").for_row(("York", 1_i64, 2_i64)) }).await?;
    Ok(())
}

async fn not_bound() -> laravel::Result<()> {
    create!(User { name: secret("Rob").for_row(1_i64) }).await?;
    Ok(())
}

fn main() {}
