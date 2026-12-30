use laravel::model::{create, model};
use laravel_waxjack::{Ciphered, Waxjack};

#[model(hooks)]
#[derive(Waxjack)]
pub struct User {
    pub id: i64,
    #[serde(skip)]
    pub phone: Option<Ciphered<String, UserPhone>>,
}

fn main() {
    let _ = create!(User { phone: "01632 960001" });
}
