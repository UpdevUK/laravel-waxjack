//! Everything a model may say about its encrypted columns.
#![deny(missing_docs)]
#![allow(clippy::unwrap_used, reason = "a failed unwrap fails the test")]

mod support;

use laravel::db;
use laravel::model::{create, model};
use laravel_waxjack::engine::Place;
use laravel_waxjack::{Sealed, Waxjack, key_ring, secret};

pub mod members {
    //! The names of the encrypted columns are as visible as their model.

    use laravel::model::model;

    /// A member, whose table and columns had other names once.
    #[model(table = "users", hooks)]
    #[derive(laravel_waxjack::Waxjack)]
    #[waxjack(blind_indexes = "member_indexes")]
    #[waxjack(table = "members")]
    pub struct Member {
        /// The key.
        pub id: i64,
        /// Its type is written with its full path, and its column has another name than its field.
        #[column("e_mail")]
        #[serde(skip_serializing)]
        #[encrypted(column = "mail")]
        pub email: laravel_waxjack::Ciphered<std::string::String, MemberEmail>,
        /// Only its column has another name.
        #[column("tel")]
        #[serde(default, skip)]
        pub phone: std::option::Option<laravel_waxjack::Sealed<String, MemberPhone>>,
    }
}

use members::{Member, MemberPhone};

/// A few columns of a member.
#[derive(db::FromRow)]
struct Listed {
    tel: Sealed<String, MemberPhone>,
}

/// A model without an encrypted column is fine too.
#[model(hooks)]
#[derive(Waxjack)]
pub struct Plain {
    /// The key.
    pub id: i64,
}

async fn create_users() -> laravel::Result<()> {
    db::default_connection()?
        .schema()
        .create("users", |table| {
            table.id();
            table.text("e_mail");
            table.text("tel").nullable();
        })
        .await
}

#[tokio::test]
async fn the_keys_depend_on_the_given_names() -> laravel::Result<()> {
    support::app(support::sqlite())
        .scope(async || {
            create_users().await?;
            create!(Member {
                email: "rob@example.com",
                phone: secret("01632 960001")
            })
            .await?;

            for (column, named, value) in [("e_mail", "mail", "rob@example.com"), ("tel", "tel", "01632 960001")] {
                let text: String = db::table("users").value(column).await?.unwrap();
                let place = Place {
                    table: "members",
                    column: named,
                };
                assert_eq!(**key_ring()?.open(place, b"", &text)?.bytes, *value.as_bytes());
            }

            let listed: Listed = db::table("users").select(["tel"]).first().await?.unwrap();
            assert_eq!(listed.tel.open()?, "01632 960001");
            Ok(())
        })
        .await
}

#[tokio::test]
async fn settings_and_errors_use_the_names_in_the_database() -> laravel::Result<()> {
    support::configure(support::sqlite())
        .with_env("WAXJACK_PLAINTEXT_COLUMNS", "users.e_mail,members.tel")
        .create()
        .scope(async || {
            create_users().await?;
            let row = db::values! { e_mail: "rob@example.com", tel: "01632 960001" };
            db::table("users").insert(row).await?;

            let member = Member::query().first().await?.unwrap();
            assert_eq!(*member.email, "rob@example.com");
            let error = member.phone.unwrap().open().unwrap_err();
            assert!(format!("{error:#}").contains("can't read `Member.tel`"), "{error:#}");
            Ok(())
        })
        .await
}
