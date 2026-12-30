use laravel::model::model;
use laravel_waxjack::{Ciphered, Sealed, Waxjack};

type Mail = Ciphered<String, UserEmail>;
type Note = Option<Sealed<String, UserEmail>>;

#[model(hooks)]
#[derive(Waxjack)]
pub struct User {
    pub id: i64,
    #[serde(skip)]
    pub email: Ciphered<String, UserEmail>,
    #[serde(skip)]
    pub second: Mail,
    #[serde(skip)]
    pub note: Note,
}

fn main() {}
