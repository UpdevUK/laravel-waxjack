//! Two models of one table whose blind indexes don't agree. They are in a test of their own, because every application in
//! this binary has them.
#![allow(clippy::unwrap_used, reason = "a failed unwrap fails the test")]
#![allow(missing_docs, reason = "the models are examples")]

mod support;

use laravel::model::model;
use laravel_waxjack::{Ciphered, Waxjack};

#[model(hooks)]
#[derive(Waxjack)]
pub struct User {
    pub id: i64,
    #[serde(skip)]
    #[blind_index(email_index(lowercase))]
    pub email: Ciphered<String, UserEmail>,
    #[serde(skip)]
    #[blind_index(phone_index)]
    pub phone: Ciphered<String, UserPhone>,
}

/// It would take the index rows of the users for outdated, and the other way round.
#[model(table = "users", morph = "User", hooks)]
#[derive(Waxjack)]
pub struct Admin {
    pub id: i64,
    #[serde(skip)]
    #[blind_index(email_index)]
    pub email: Ciphered<String, AdminEmail>,
    /// The same index as that of the users.
    #[serde(skip)]
    #[blind_index(phone_index)]
    pub phone: Ciphered<String, AdminPhone>,
}

/// Its index rows have another name.
#[model(table = "users", hooks)]
#[derive(Waxjack)]
pub struct Guest {
    pub id: i64,
    #[serde(skip)]
    #[blind_index(phone_index(fast))]
    pub phone: Ciphered<String, GuestPhone>,
}

#[tokio::test]
async fn the_application_does_not_start() {
    let error = support::app(support::sqlite()).boot().await.unwrap_err();
    let message = format!("{error:#}");
    for part in ["`User`", "`Admin`", "`users`", "`email_index`"] {
        assert!(message.contains(part), "{part}: {message}");
    }
    for part in ["phone_index", "Guest"] {
        assert!(!message.contains(part), "{part}: {message}");
    }
}
