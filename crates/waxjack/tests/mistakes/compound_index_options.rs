use laravel::model::model;
use laravel_waxjack::{Ciphered, Waxjack};

#[model(hooks)]
#[derive(Waxjack)]
#[blind_index(no_columns(fast))]
#[blind_index(columns(name, town))]
#[blind_index(unknown_column(columns(name, city)))]
#[blind_index(repeated_column(columns(name, town, name)))]
#[blind_index(only_plain_columns(columns(town)))]
#[blind_index(Name_And_Town(columns(name, town)))]
#[blind_index(name_and_town(columns(name, town)))]
pub struct User {
    pub id: i64,
    #[serde(skip)]
    pub name: Ciphered<String, UserName>,
    pub town: String,
}

#[model(hooks)]
#[derive(Waxjack)]
#[blind_index(step_of_no_column(lowercase, columns(name, town)))]
pub struct Guest {
    pub id: i64,
    #[serde(skip)]
    #[blind_index(on_a_column(columns(name, town)))]
    pub name: Ciphered<String, GuestName>,
    #[blind_index(plain_column)]
    pub town: String,
}

#[model(hooks)]
#[derive(Waxjack)]
#[blind_index(unknown_step(columns(name(lower), town)))]
#[blind_index(two_functions(columns(name, town), pack = one, pack = other))]
pub struct Visitor {
    pub id: i64,
    #[serde(skip)]
    pub name: Ciphered<String, VisitorName>,
    pub town: String,
}

fn main() {}
