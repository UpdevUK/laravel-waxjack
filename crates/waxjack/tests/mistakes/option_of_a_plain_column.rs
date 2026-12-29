use laravel::model::model;
use laravel_waxjack::Waxjack;

#[model]
#[derive(Waxjack)]
pub struct User {
    pub id: i64,
    #[encrypted(column = "mail")]
    pub email: String,
}

fn main() {}
