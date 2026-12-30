use laravel::model::{Hooks, model};
use laravel_waxjack::{Ciphered, Waxjack};

/// It has hooks, and doesn't say so.
#[model(hooks)]
#[derive(Waxjack)]
pub struct Guest {
    pub id: i64,
    #[serde(skip)]
    pub email: Ciphered<String, GuestEmail>,
}

impl Hooks for Guest {}

/// The mistake is the only error, and not that there are two implementations.
#[model(hooks)]
#[derive(Waxjack)]
#[waxjack(own_hooks, tables = "visitors")]
pub struct Visitor {
    pub id: i64,
    #[serde(skip)]
    pub email: Ciphered<String, VisitorEmail>,
}

impl Hooks for Visitor {}

fn main() {}
