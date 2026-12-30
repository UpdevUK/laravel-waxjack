//! Names inside a binding that PHP would read in another way. The names of the columns count, and not those of the fields.

use laravel::model::model;
use laravel_waxjack::{Ciphered, Waxjack};

#[model(hooks)]
#[derive(Waxjack)]
pub struct User {
    pub id: i64,
    pub town: String,
    #[serde(skip)]
    #[encrypted(bind(id, id))]
    pub same_column: Ciphered<String, UserSameColumn>,
    #[serde(skip)]
    #[encrypted(bind(id, town = "id"))]
    pub same_name: Ciphered<String, UserSameName>,
    #[serde(skip)]
    #[encrypted(bind(id = "1", town = "1.5e3"))]
    pub numbers: Ciphered<String, UserNumbers>,
}

#[model(hooks)]
#[derive(Waxjack)]
pub struct Renamed {
    pub id: i64,
    #[column("9")]
    pub nine: String,
    #[column("10")]
    pub ten: String,
    #[column("nine")]
    pub other: String,
    #[serde(skip)]
    #[encrypted(bind(nine, ten))]
    pub numbers: Ciphered<String, RenamedNumbers>,
    #[serde(skip)]
    #[encrypted(bind(other, id = "nine"))]
    pub twice: Ciphered<String, RenamedTwice>,
    // One name can be a number, and a word isn't one.
    #[serde(skip)]
    #[encrypted(bind = "nine")]
    pub single: Ciphered<String, RenamedSingle>,
    #[serde(skip)]
    #[encrypted(bind(id = "nan", other = "e1"))]
    pub words: Ciphered<String, RenamedWords>,
}

fn main() {}
