//! Two models that can't be told apart in the index table. They are in a test of their own, because every application in
//! this binary has them.
#![allow(clippy::unwrap_used, reason = "a failed unwrap fails the test")]
#![allow(missing_docs, reason = "the models are examples")]

mod support;

mod shop {
    use laravel::model::model;
    use laravel_waxjack::{Ciphered, Waxjack};

    #[model(table = "customers")]
    #[derive(Waxjack)]
    pub struct User {
        pub id: i64,
        #[serde(skip)]
        pub email: Ciphered<String, CustomerEmail>,
    }
}

mod staff {
    use laravel::model::model;
    use laravel_waxjack::{Ciphered, Waxjack};

    #[model(table = "employees")]
    #[derive(Waxjack)]
    pub struct User {
        pub id: i64,
        #[serde(skip)]
        pub email: Ciphered<String, EmployeeEmail>,
    }

    /// Another view of the same table shares its index rows on purpose.
    #[model(table = "employees", morph = "user")]
    #[derive(Waxjack)]
    pub struct Login {
        pub id: i64,
        #[serde(skip)]
        pub email: Ciphered<String, LoginEmail>,
    }

    /// Another index table keeps the rows apart.
    #[model(table = "archive", morph = "user")]
    #[derive(Waxjack)]
    #[waxjack(blind_indexes = "archive_indexes")]
    pub struct Archived {
        pub id: i64,
        #[serde(skip)]
        pub email: Ciphered<String, ArchivedEmail>,
    }
}

#[tokio::test]
async fn the_application_does_not_start() {
    let error = support::app(support::sqlite()).boot().await.unwrap_err();
    let message = format!("{error:#}");
    for part in ["customers", "employees", "`blind_indexes`", "#[model(morph = \"..\")]"] {
        assert!(message.contains(part), "{part}: {message}");
    }
    assert!(!message.contains("archive"), "{message}");
}
