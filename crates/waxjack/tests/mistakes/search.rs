use laravel::db;
use laravel::model::model;
use laravel_waxjack::{Ciphered, Waxjack};

#[model(hooks)]
#[derive(Waxjack)]
#[blind_index(email_and_town(columns(email, town)))]
#[blind_index(email_and_phone(columns(email, phone)))]
#[blind_index(email_and_phone_short(columns(email, phone), bits = 32))]
pub struct User {
    pub id: i64,
    #[serde(skip)]
    #[blind_index(email_index)]
    #[blind_index(email_short(bits = 63))]
    pub email: Ciphered<String, UserEmail>,
    #[serde(skip)]
    pub phone: Option<Ciphered<String, UserPhone>>,
    pub town: String,
}

#[model(hooks)]
#[derive(Waxjack)]
#[waxjack(shared_with_php)]
pub struct Customer {
    pub id: i64,
    #[serde(skip)]
    #[blind_index(email_index)]
    pub email: Ciphered<String, CustomerEmail>,
}

/// These find rows with other values too.
async fn unchecked() -> laravel::Result<()> {
    User::email_short.matches("rob@example.com").await?;
    User::email_and_town.matches(("rob@example.com", "York")).await?;
    User::email_and_phone_short.matches(("rob@example.com", "01632 960001")).await?;
    Customer::email_index.matches("rob@example.com").await?;
    Ok(())
}

async fn unfinished() -> laravel::Result<()> {
    let email = "rob@example.com";
    User::query().filter(User::email_index.matches(email));
    User::query().filter(User::email_index.matches(email).await);
    Ok(())
}

async fn negated() -> laravel::Result<()> {
    let is_rob = User::email_index.matches("rob@example.com").await?;
    let in_york = User::town.eq("York");

    let _ = !is_rob.clone();
    let _ = !(is_rob.clone() | is_rob.clone());
    let _ = !(is_rob.clone() & in_york.clone());
    let _ = !(in_york | is_rob.clone());
    let _: db::Condition = is_rob.into();
    Ok(())
}

async fn other_values() -> laravel::Result<()> {
    User::email_index.matches(42).await?;
    User::email_index.matches(None::<&str>).await?;
    User::email_index.matches(("rob@example.com", "01632 960001")).await?;
    User::email_and_phone.matches("rob@example.com").await?;
    User::email_and_phone.matches(("rob@example.com",)).await?;
    User::email_and_phone.matches((None::<&str>, "01632 960001")).await?;
    Ok(())
}

fn main() {}
