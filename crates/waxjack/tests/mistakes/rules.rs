use laravel::model::model;
use laravel::validation::Rule;
use laravel_waxjack::{BlindIndex, Ciphered, EncryptedUnique, Waxjack};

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

// The function doesn't say that a rule can read a `V`.
fn is_free<M: Waxjack, V, K>(index: BlindIndex<M, V, K>) -> Rule {
    Rule::custom(EncryptedUnique::new(index))
}

fn main() {}
