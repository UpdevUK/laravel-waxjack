//! Everything a model may say about its encrypted columns.
#![deny(missing_docs, clippy::pedantic)]
#![allow(clippy::unwrap_used, reason = "a failed unwrap fails the test")]

mod support;

use laravel::db;
use laravel::model::{create, model};
use laravel_waxjack::engine::{IndexHash, IndexSpec, Place, SlowCost, Transform};
use laravel_waxjack::{Ciphered, Sealed, Waxjack, key_ring, secret};

pub mod members {
    //! The names of the encrypted columns are as visible as their model.

    use laravel::model::model;

    /// A step that changes nothing.
    #[must_use]
    pub fn same(value: &[u8]) -> Vec<u8> {
        value.to_vec()
    }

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

/// A model with every step and option of an index.
#[model(hooks)]
#[derive(Waxjack)]
pub struct Indexed {
    /// The key.
    pub id: i64,
    /// A column with several indexes. The first ones have one step each.
    #[serde(skip)]
    #[blind_index(a(lowercase))]
    #[blind_index(b(alpha))]
    #[blind_index(c(alphanumeric))]
    #[blind_index(d(digits_only))]
    #[blind_index(e(first_character))]
    #[blind_index(f(last_four_digits))]
    #[blind_index(g(with = members::same))]
    #[blind_index(h(digits_only, first_character, bits = 512, fast))]
    #[blind_index(i(cost(opslimit = 5)))]
    #[blind_index(j(cost(memlimit = 67_108_864)))]
    #[blind_index(k(cost(iterations = 60_000)))]
    #[blind_index(l(name = "another name", bits = 1))]
    #[blind_index(r#type(fast))]
    pub text: Ciphered<String, IndexedText>,
}

/// Clippy must not take what two indexes have in common for a mistake.
#[model(hooks)]
#[derive(Waxjack)]
#[blind_index(name_and_town(columns(name(lowercase), town), bits = 64, fast))]
#[blind_index(name_and_street(columns(name(lowercase), street), bits = 64, fast))]
pub struct Resident {
    /// The key.
    pub id: i64,
    /// An encrypted column under two indexes.
    #[serde(skip)]
    pub name: Ciphered<String, ResidentName>,
    /// The first of the other columns.
    pub town: String,
    /// The second one.
    pub street: String,
}

/// The attributes name fields without `r#`.
#[model(hooks)]
#[derive(Waxjack)]
#[blind_index(type_and_use(columns(type, use), fast))]
pub struct Parcel {
    /// The key.
    pub id: i64,
    /// A column that isn't encrypted.
    pub r#type: String,
    /// An encrypted one.
    #[serde(skip)]
    pub r#use: Ciphered<String, ParcelUse>,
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

#[test]
fn an_index_has_the_steps_and_options_of_its_attribute() {
    let slow = IndexHash::Slow(SlowCost::DEFAULT);
    let cost = |change: fn(&mut SlowCost)| {
        let mut cost = SlowCost::DEFAULT;
        change(&mut cost);
        IndexHash::Slow(cost)
    };
    let expected: [(&str, &[Transform], u16, IndexHash); 13] = [
        ("a", &[Transform::Lowercase], 256, slow),
        ("b", &[Transform::AlphaCharactersOnly], 256, slow),
        ("c", &[Transform::AlphaNumericCharactersOnly], 256, slow),
        ("d", &[Transform::DigitsOnly], 256, slow),
        ("e", &[Transform::FirstCharacter], 256, slow),
        ("f", &[Transform::LastFourDigits], 256, slow),
        ("g", &[Transform::Custom(members::same)], 256, slow),
        (
            "h",
            &[Transform::DigitsOnly, Transform::FirstCharacter],
            512,
            IndexHash::Fast,
        ),
        ("i", &[], 256, cost(|cost| cost.opslimit = 5)),
        ("j", &[], 256, cost(|cost| cost.memlimit = 67_108_864)),
        ("k", &[], 256, cost(|cost| cost.iterations = 60_000)),
        ("another name", &[], 1, slow),
        ("type", &[], 256, IndexHash::Fast),
    ];

    assert_eq!(Indexed::INDEXES.len(), expected.len());
    for (index, (name, steps, bits, hash)) in Indexed::INDEXES.iter().zip(expected) {
        assert_eq!(index.spec, IndexSpec { name, bits, hash });
        assert_eq!(format!("{:?}", index.columns[0].steps), format!("{steps:?}"), "{name}");
        let functions: &[&str] = if name == "g" { &["members::same"] } else { &[] };
        assert_eq!(index.functions, functions);
    }
}
