use laravel::model::model;
use laravel_waxjack::{Ciphered, Waxjack};

#[model(hooks)]
#[derive(Waxjack)]
pub struct User {
    pub id: i64,
    #[blind_index(name_index)]
    pub name: String,
    #[serde(skip)]
    #[blind_index(lowercase)]
    pub email: Ciphered<String, UserEmail>,
    #[serde(skip)]
    #[blind_index(phone_index, digits)]
    pub phone: Ciphered<String, UserPhone>,
    #[serde(skip)]
    #[blind_index(ssn_index, bits = 0)]
    pub ssn: Ciphered<String, UserSsn>,
    #[serde(skip)]
    #[blind_index(token_index, fast, cost(opslimit = 5))]
    pub token: Ciphered<String, UserToken>,
    #[serde(skip)]
    #[blind_index(note_index, cost(memory = 5))]
    pub note: Ciphered<String, UserNote>,
    #[serde(skip)]
    #[blind_index(name)]
    pub nickname: Ciphered<String, UserNickname>,
    #[serde(skip)]
    #[blind_index(code_index, bits = 513)]
    pub code: Ciphered<String, UserCode>,
    #[serde(skip)]
    #[blind_index(pin_index, cost(opslimit = 5), fast)]
    pub pin: Ciphered<String, UserPin>,
    #[serde(skip)]
    #[blind_index(cv_index, name = "résumé")]
    pub cv: Ciphered<String, UserCv>,
}

fn main() {}
