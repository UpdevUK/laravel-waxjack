//! JSON options on another column, and what a JSON column can't have.

use laravel::db::Json;
use laravel::model::model;
use laravel_waxjack::{Ciphered, Waxjack};
use serde_json::Value;

#[model(hooks)]
#[derive(Waxjack)]
pub struct KeysOfText {
    pub id: i64,
    #[serde(skip)]
    #[encrypted(leaves(ssn))]
    pub profile: Ciphered<String, KeysOfTextProfile>,
}

#[model(hooks)]
#[derive(Waxjack)]
pub struct Searched {
    pub id: i64,
    #[serde(skip)]
    #[blind_index(profile_index(fast))]
    #[blind_index(other_index(fast))]
    pub profile: Ciphered<Json<Value>, SearchedProfile>,
}

#[model(hooks)]
#[derive(Waxjack)]
#[blind_index(town_index(columns(town, profile), fast))]
pub struct SearchedTogether {
    pub id: i64,
    pub town: String,
    #[serde(skip)]
    pub profile: Ciphered<Json<Value>, SearchedTogetherProfile>,
}

fn main() {}
