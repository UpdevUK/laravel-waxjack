//! The validation rules for encrypted columns.
#![allow(clippy::unwrap_used, reason = "a failed unwrap fails the test")]
#![allow(missing_docs, reason = "the models are examples")]

mod support;

use std::cell::RefCell;

use laravel::config::database::ConnectionConfig;
use laravel::container::Registrar;
use laravel::db::{self, Driver, col, values};
use laravel::foundation::ServiceProvider;
use laravel::http::Request;
use laravel::model::{create, model};
use laravel::str::Uuid;
use laravel::testing::MakesHttpRequests;
use laravel::time::civil::Date;
use laravel::validation::{DatabaseRules, Rule, Rules, Valid, ValidationError};
use laravel::{Application, Enum, lang};
use laravel_waxjack::engine::{IndexHash, IndexSpec, OpenError, Place};
use laravel_waxjack::{
    Ciphered, EncryptedExists, EncryptedUnique, IndexedEnum, KeyType, Sealed, Waxjack, blind_indexes, key_ring, secret,
    sync,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

support::on_each_database! { with crate::app;
    unique_refuses_a_value_that_a_row_has
    exists_refuses_a_value_that_no_row_has
    fields_in_lists_and_objects_need_nothing_else
    unique_can_leave_out_a_row
    an_update_leaves_out_its_own_row
    a_filter_limits_the_rows
    a_short_index_gives_right_answers
    an_index_over_several_columns_takes_a_list_or_an_object
    input_of_another_type_is_invalid
    a_row_that_cannot_be_read_is_no_match
    the_words_are_those_of_the_framework
    a_transformed_field_is_checked_as_it_will_be_stored
    a_unique_index_can_enforce_it
}

#[model(hooks)]
#[derive(Waxjack)]
#[blind_index(name_and_town(columns(name(lowercase), town, age), fast))]
pub struct User {
    pub id: i64,
    pub team_id: i64,
    #[serde(skip)]
    #[blind_index(email_index(lowercase, fast))]
    pub email: Ciphered<String, UserEmail>,
    #[serde(skip)]
    #[blind_index(name_short(bits = 8, fast))]
    #[blind_index(name_index(fast))]
    pub name: Option<Sealed<String, UserName>>,
    #[serde(skip)]
    #[blind_index(age_index(fast))]
    pub age: Option<Ciphered<i64, UserAge>>,
    #[serde(skip)]
    #[blind_index(weight_index(fast))]
    pub weight: Option<Ciphered<f64, UserWeight>>,
    #[serde(skip)]
    #[blind_index(active_index(fast))]
    pub active: Option<Ciphered<bool, UserActive>>,
    #[serde(skip)]
    #[blind_index(code_index(fast))]
    pub code: Option<Ciphered<Vec<u8>, UserCode>>,
    pub town: Option<String>,
}

/// An index with every other type that one can cover.
#[model(hooks)]
#[derive(Waxjack)]
#[blind_index(visit_index(columns(guest, day, kind, place), fast))]
pub struct Visit {
    pub id: i64,
    #[serde(skip)]
    pub guest: Ciphered<String, VisitGuest>,
    pub day: Date,
    pub kind: Kind,
    pub place: Uuid,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize, Enum)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    CheckUp,
    Vaccination,
}

impl IndexedEnum for Kind {}

#[laravel::input]
#[validate(anyone)]
struct Register {
    #[validate(
        bail,
        required,
        email,
        EncryptedUnique::new(User::email_index),
        label = "email address"
    )]
    email: String,
    #[validate(EncryptedUnique::new(User::name_index).message("Somebody is called :attribute already."))]
    name: Option<String>,
}

#[laravel::input]
#[validate(anyone)]
struct Invite {
    #[validate(max_items(3), each(email, EncryptedExists::new(User::email_index)))]
    emails: Vec<String>,
    #[validate]
    contacts: Vec<Contact>,
    #[validate]
    host: Option<Contact>,
}

#[laravel::input]
struct Contact {
    #[validate(required, EncryptedExists::new(User::email_index))]
    email: String,
}

#[laravel::input]
#[validate(anyone, rules = Self::rules)]
struct UpdateUser {
    #[validate(bail, required, email)]
    email: String,
}

impl UpdateUser {
    async fn rules(&self, request: &Request, rules: Rules) -> laravel::Result<Rules> {
        let user: User = request.model("user").await?;

        // A rule goes into a tuple as it is, as the framework's own do.
        Ok(rules.field(
            "email",
            (
                Rule::max_length(100),
                EncryptedUnique::new(User::email_index).ignore_model(&user),
            ),
        ))
    }
}

#[laravel::input]
#[validate(anyone)]
struct Transformed {
    #[transform(lowercase)]
    #[validate(EncryptedUnique::new(User::name_index))]
    name: String,
}

/// Has the Spanish texts.
struct Translations;

impl ServiceProvider for Translations {
    fn register(&self, app: &mut Registrar) {
        app.translations(laravel::embed!("tests/lang"));
    }
}

thread_local! {
    /// The application of the test that runs on this thread, to send requests to.
    static APP: RefCell<Option<Application>> = const { RefCell::new(None) };
}

fn app(connection: ConnectionConfig) -> Application {
    let app = support::configure(connection)
        .with_env("WAXJACK_REQUIRE_TRANSACTION", "false")
        .with_providers(|providers| {
            providers.add(Translations);
        })
        .with_routing(|routing, _| {
            routing.api(|route| {
                route.post("/register", |Valid(_): Valid<Register>| async { "saved" });
                route.post("/invite", |Valid(_): Valid<Invite>| async { "sent" });
                route.put("/users/{user}", |Valid(_): Valid<UpdateUser>| async { "saved" });
                route.post("/transformed", |Valid(_): Valid<Transformed>| async { "saved" });
            });
        })
        .create();
    APP.set(Some(app.clone()));

    app
}

fn client() -> Application {
    APP.with_borrow(Clone::clone).unwrap()
}

async fn create_tables() -> laravel::Result<()> {
    let connection = db::default_connection()?;
    connection
        .schema()
        .create("users", |table| {
            table.id();
            table.big_integer("team_id");
            table.text("email");
            for column in ["name", "age", "weight", "active", "code"] {
                table.text(column).nullable();
            }
            table.string("town").nullable();
        })
        .await?;
    connection
        .schema()
        .create("visits", |table| {
            table.id();
            table.text("guest");
            table.date("day");
            table.string("kind");
            table.uuid("place");
        })
        .await?;
    connection
        .schema()
        .create("blind_indexes", |table| blind_indexes(table, KeyType::Integer))
        .await
}

async fn create_user(email: &str) -> laravel::Result<User> {
    create!(User {
        email: email,
        team_id: 1
    })
    .await
}

/// The messages for one field, or an empty text if its value is valid.
async fn check(rule: impl Into<Rule>, value: Value) -> laravel::Result<String> {
    let input = json!({ "email": value });
    let rules = Rules::new()
        .field("email", [rule.into()])
        .label("email", "email address");

    match rules.validate(input.as_object().unwrap()).await {
        Ok(()) => Ok(String::new()),
        Err(ValidationError::Invalid(errors)) => {
            let errors = serde_json::to_value(&errors)?;
            let message = errors["email"][0].as_str();
            Ok(message.unwrap_or_else(|| panic!("{errors}")).to_owned())
        }
        Err(ValidationError::Failed(error)) => Err(error),
    }
}

const TAKEN: &str = "The email address has already been taken.";
const UNKNOWN: &str = "The selected email address is invalid.";

async fn unique_refuses_a_value_that_a_row_has() -> laravel::Result<()> {
    create_tables().await?;
    let register = async |input: Value| client().post("/api/register").json(input).await;

    register(json!({ "email": "rob@example.com" })).await.assert_ok();
    create!(User {
        email: "Rob@example.com",
        name: secret("Rob"),
        team_id: 1
    })
    .await?;

    register(json!({ "email": "ROB@example.com" }))
        .await
        .assert_status(422)
        .assert_invalid_messages(&[("email", TAKEN)])
        .assert_nothing_reported();
    register(json!({ "email": "ann@example.com", "name": "Rob" }))
        .await
        .assert_status(422)
        .assert_invalid_messages(&[("name", "Somebody is called name already.")])
        .assert_valid(&["email"]);
    // This one tells apart what differs in case.
    register(json!({ "email": "ann@example.com", "name": "rob" }))
        .await
        .assert_ok();
    // The other rules say what is wrong with these.
    register(json!({ "email": "" }))
        .await
        .assert_invalid_messages(&[("email", "required")]);
    register(json!({ "email": "ann@example.com", "name": null }))
        .await
        .assert_ok();
    Ok(())
}

async fn exists_refuses_a_value_that_no_row_has() -> laravel::Result<()> {
    create_tables().await?;
    let user = create!(User {
        email: "rob@example.com",
        name: secret("Rob"),
        age: secret(42),
        weight: secret(80.5),
        active: secret(true),
        code: secret(b"abc".as_slice()),
        team_id: 1,
    })
    .await?;

    let email = || EncryptedExists::new(User::email_index);
    assert_eq!(check(email(), json!("ROB@example.com")).await?, "");
    assert_eq!(check(email(), json!("ann@example.com")).await?, UNKNOWN);
    for (right, wrong) in [("42", "43"), (" 42", "-42")] {
        assert_eq!(
            check(EncryptedExists::new(User::age_index), json!(wrong)).await?,
            UNKNOWN
        );
        assert_eq!(
            check(EncryptedExists::new(User::age_index), json!(right.trim())).await?,
            ""
        );
    }
    assert_eq!(check(EncryptedExists::new(User::age_index), json!(42)).await?, "");
    assert_eq!(check(EncryptedExists::new(User::weight_index), json!(80.5)).await?, "");
    assert_eq!(
        check(EncryptedExists::new(User::weight_index), json!("80.50")).await?,
        ""
    );
    assert_eq!(
        check(EncryptedExists::new(User::weight_index), json!(80)).await?,
        UNKNOWN
    );
    assert_eq!(check(EncryptedExists::new(User::active_index), json!(true)).await?, "");
    assert_eq!(
        check(EncryptedExists::new(User::active_index), json!(false)).await?,
        UNKNOWN
    );
    assert_eq!(check(EncryptedExists::new(User::code_index), json!("abc")).await?, "");
    assert_eq!(
        check(EncryptedExists::new(User::code_index), json!("abd")).await?,
        UNKNOWN
    );

    // The index row alone doesn't make a value exist.
    db::table("users").filter(col("id").eq(user.id)).delete().await?;
    assert_eq!(check(email(), json!("rob@example.com")).await?, UNKNOWN);
    Ok(())
}

async fn fields_in_lists_and_objects_need_nothing_else() -> laravel::Result<()> {
    create_tables().await?;
    create_user("rob@example.com").await?;
    let (known, unknown) = ("rob@example.com", "ann@example.com");

    client()
        .post("/api/invite")
        .json(json!({ "emails": [known], "contacts": [{ "email": known }], "host": { "email": known } }))
        .await
        .assert_ok();
    client()
        .post("/api/invite")
        .json(json!({
            "emails": [known, unknown],
            "contacts": [{ "email": unknown }, { "email": known }],
            "host": { "email": unknown },
        }))
        .await
        .assert_status(422)
        .assert_invalid_messages(&[
            ("emails.1", "The selected emails.1 is invalid."),
            ("contacts.0.email", "The selected contacts.0.email is invalid."),
            ("host.email", "is invalid."),
        ])
        .assert_valid(&["emails.0", "contacts.1.email"]);
    Ok(())
}

async fn unique_can_leave_out_a_row() -> laravel::Result<()> {
    create_tables().await?;
    let rob = create_user("rob@example.com").await?;
    let ann = create_user("ann@example.com").await?;
    let rule = || EncryptedUnique::new(User::email_index);
    let value = || json!("rob@example.com");

    assert_eq!(check(rule(), value()).await?, TAKEN);
    assert_eq!(check(rule().ignore(rob.id), value()).await?, "");
    assert_eq!(check(rule().ignore_model(&rob), value()).await?, "");
    assert_eq!(check(rule().ignore(ann.id), value()).await?, TAKEN);
    assert_eq!(check(rule().ignore(rob.id).ignore(None), value()).await?, TAKEN);
    assert_eq!(check(rule().filter(User::id.ne(rob.id)), value()).await?, "");

    // PHP takes this one for no key at all.
    db::table("users")
        .filter(col("id").eq(rob.id))
        .update(values! { id: 0 })
        .await?;
    sync(User::query()).await?;
    assert_eq!(check(rule(), value()).await?, TAKEN);
    assert_eq!(check(rule().ignore(0), value()).await?, "");
    // Another row with the value still counts.
    create_user("rob@example.com").await?;
    assert_eq!(check(rule().ignore(0), value()).await?, TAKEN);
    Ok(())
}

async fn an_update_leaves_out_its_own_row() -> laravel::Result<()> {
    create_tables().await?;
    let rob = create_user("rob@example.com").await?.id;
    create_user("ann@example.com").await?;
    let update = async |email: &str| {
        let uri = format!("/api/users/{rob}");
        client().put(uri).json(json!({ "email": email })).await
    };

    update("rob@example.com").await.assert_ok();
    update("lee@example.com").await.assert_ok();
    update("ann@example.com")
        .await
        .assert_status(422)
        .assert_invalid_messages(&[("email", "The email has already been taken.")]);
    Ok(())
}

async fn a_filter_limits_the_rows() -> laravel::Result<()> {
    create_tables().await?;
    create!(User {
        email: "rob@example.com",
        age: secret(42),
        team_id: 7
    })
    .await?;
    let unique = || EncryptedUnique::new(User::email_index);
    let exists = || EncryptedExists::new(User::email_index);
    let value = || json!("rob@example.com");

    assert_eq!(check(unique().filter(User::team_id.eq(7)), value()).await?, TAKEN);
    assert_eq!(check(unique().filter(User::team_id.eq(8)), value()).await?, "");
    assert_eq!(check(exists().filter(User::team_id.eq(7)), value()).await?, "");
    assert_eq!(check(exists().filter(User::team_id.eq(8)), value()).await?, UNKNOWN);

    // A row has to meet all of them.
    let two = exists().filter(User::team_id.eq(7)).filter(User::id.lt(0));
    assert_eq!(check(two, value()).await?, UNKNOWN);
    let none = exists().filter(None::<db::Condition>);
    assert_eq!(check(none, value()).await?, "");
    // One can be about another encrypted column.
    for (age, message) in [(42, ""), (43, UNKNOWN)] {
        let rule = exists().filter(User::age_index.matches(age).await?);
        assert_eq!(check(rule, value()).await?, message);
    }
    Ok(())
}

/// Names that share the hash of "Rob" in the short index.
fn lookalikes(count: usize) -> laravel::Result<Vec<String>> {
    let ring = key_ring()?;
    let place = Place {
        table: "users",
        column: "name",
    };
    let spec = IndexSpec {
        name: "name_short",
        bits: 8,
        hash: IndexHash::Fast,
    };
    let wanted = ring.index(place, spec, b"Rob")?;
    let names = (0..).map(|number| format!("Rob {number}"));

    names
        .filter_map(|name| match ring.index(place, spec, name.as_bytes()) {
            Ok(value) => (value == wanted).then_some(Ok(name)),
            Err(error) => Some(Err(error.into())),
        })
        .take(count)
        .collect()
}

async fn create_named(name: &str) -> laravel::Result<i64> {
    let user = create!(User {
        email: "other@example.com",
        name: secret(name),
        team_id: 1
    });

    Ok(user.await?.id)
}

async fn a_short_index_gives_right_answers() -> laravel::Result<()> {
    create_tables().await?;
    let unique = || EncryptedUnique::new(User::name_short);
    let exists = || EncryptedExists::new(User::name_short);
    for name in lookalikes(3)? {
        create_named(&name).await?;
    }

    assert_eq!(check(unique(), json!("Rob")).await?, "");
    assert_eq!(check(exists(), json!("Rob")).await?, UNKNOWN);
    create_named("Rob").await?;
    assert_eq!(check(unique(), json!("Rob")).await?, TAKEN);
    assert_eq!(check(exists(), json!("Rob")).await?, "");
    Ok(())
}

async fn an_index_over_several_columns_takes_a_list_or_an_object() -> laravel::Result<()> {
    create_tables().await?;
    create!(User {
        email: "rob@example.com",
        name: secret("Rob"),
        town: "York",
        age: secret(42),
        team_id: 1
    })
    .await?;
    create!(User {
        email: "ann@example.com",
        name: secret("Ann"),
        team_id: 1
    })
    .await?;
    let exists = async |value: Value| check(EncryptedExists::new(User::name_and_town), value).await;

    for known in [
        json!(["ROB", "York", 42]),
        json!(["rob", "York", "42"]),
        json!({ "name": "rob", "town": "York", "age": 42 }),
        json!({ "age": 42, "ignored": true, "town": "York", "name": "rob" }),
        json!(["Ann", null, null]),
        json!({ "name": "Ann" }),
    ] {
        assert_eq!(exists(known.clone()).await?, "", "{known}");
        let unique = check(EncryptedUnique::new(User::name_and_town), known.clone()).await?;
        assert_eq!(unique, TAKEN, "{known}");
    }
    for unknown in [
        json!(["Rob", "york", 42]),
        json!(["Rob", null, 42]),
        json!(["Ann", "", null]),
        json!({ "name": "Rob", "town": "York" }),
        json!({}),
    ] {
        assert_eq!(exists(unknown.clone()).await?, UNKNOWN, "{unknown}");
    }
    for invalid in [
        json!([]),
        json!(["Rob", "York"]),
        json!(["Rob", "York", 42, 1]),
        json!("Rob"),
    ] {
        let message = "The email address field is invalid.";
        assert_eq!(exists(invalid.clone()).await?, message, "{invalid}");
    }

    let place = Uuid::from_u128(42);
    create!(Visit {
        guest: "Rob",
        day: "2026-12-29".parse::<Date>()?,
        kind: Kind::Vaccination,
        place: place
    })
    .await?;
    let exists = async |value: Value| check(EncryptedExists::new(Visit::visit_index), value).await;
    let day = "2026-12-29";
    assert_eq!(exists(json!(["Rob", day, "vaccination", place])).await?, "");
    assert_eq!(exists(json!(["Rob", day, "check_up", place])).await?, UNKNOWN);
    assert_eq!(
        exists(json!(["Rob", "2026-12-30", "vaccination", place])).await?,
        UNKNOWN
    );
    // Every column of this one needs a value.
    for invalid in [
        json!(["Rob", day, "surgery", place]),
        json!(["Rob", day, null, place]),
        json!({ "guest": "Rob", "day": day, "kind": "vaccination" }),
    ] {
        let message = check(EncryptedUnique::new(Visit::visit_index), invalid.clone()).await?;
        assert!(!["", TAKEN].contains(&message.as_str()), "{invalid}: {message}");
    }
    Ok(())
}

async fn input_of_another_type_is_invalid() -> laravel::Result<()> {
    create_tables().await?;
    create_user("rob@example.com").await?;

    for (value, message) in [
        (json!(42), "The email address field must be a string."),
        (json!(true), "The email address field must be a string."),
        (json!(["rob@example.com"]), "The email address field must be a string."),
        (
            json!({ "email": "rob@example.com" }),
            "The email address field must be a string.",
        ),
    ] {
        for rule in [
            Rule::custom(EncryptedExists::new(User::email_index)),
            Rule::custom(EncryptedUnique::new(User::email_index)),
            Rule::custom(EncryptedExists::new(User::code_index)),
        ] {
            assert_eq!(check(rule, value.clone()).await?, message, "{value}");
        }
    }
    let age = async |value| check(EncryptedExists::new(User::age_index), value).await;
    let not_an_integer = "The email address field must be an integer.";
    assert_eq!(age(json!("many")).await?, not_an_integer);
    assert_eq!(age(json!(1.5)).await?, not_an_integer);
    // PHP's integers end here too.
    assert_ne!(age(json!(9_223_372_036_854_775_808_u64)).await?, "");
    assert_eq!(
        check(EncryptedExists::new(User::active_index), json!("maybe")).await?,
        "The email address field must be true or false."
    );

    client()
        .post("/api/register")
        .json(json!({ "email": { "not": "text" }, "name": 5 }))
        .await
        .assert_status(422)
        .assert_invalid(&["email", "name"])
        .assert_nothing_reported();
    Ok(())
}

/// Makes a value unreadable. Its start stays, so the index row still belongs to it.
async fn damage(id: i64, column: &'static str) -> laravel::Result<()> {
    let row = db::table("users").filter(col("id").eq(id));
    let text: String = row.clone().value(column).await?.unwrap();
    let (start, end) = text.split_at(text.len() - 4);
    let end = if end == "AAAA" { "BBBB" } else { "AAAA" };
    row.update(db::Values::new().set(column, format!("{start}{end}")))
        .await?;

    Ok(())
}

async fn a_row_that_cannot_be_read_is_no_match() -> laravel::Result<()> {
    create_tables().await?;
    let broken = create!(User {
        email: "rob@example.com",
        name: secret("Rob"),
        team_id: 1
    });
    let broken = broken.await?.id;
    let register = async |email: &str| client().post("/api/register").json(json!({ "email": email })).await;
    let invite = async |email: &str| {
        let input = json!({ "emails": [email], "contacts": [] });
        client().post("/api/invite").json(input).await
    };

    // The rules only read the column that they are about.
    damage(broken, "name").await?;
    register("rob@example.com")
        .await
        .assert_invalid(&["email"])
        .assert_nothing_reported();
    invite("rob@example.com").await.assert_ok().assert_nothing_reported();

    damage(broken, "email").await?;
    invite("rob@example.com")
        .await
        .assert_status(422)
        .assert_invalid(&["emails.0"])
        .assert_reported::<OpenError>();
    register("rob@example.com")
        .await
        .assert_status(500)
        .assert_reported::<OpenError>();
    let error = check(EncryptedUnique::new(User::email_index), json!("rob@example.com"))
        .await
        .unwrap_err();
    let error = format!("{error:#}");
    let start = format!("`User` {broken} might have the value that `BlindIndex(email_index)` was asked for");
    assert!(error.starts_with(&start), "{error}");
    assert!(error.contains("`User.email`"), "{error}");
    assert!(!error.contains("rob@"), "{error}");
    // Other values have nothing to do with that row.
    register("ann@example.com").await.assert_ok().assert_nothing_reported();

    // With a row that has the value, there is nothing to guess.
    create_user("rob@example.com").await?;
    register("rob@example.com")
        .await
        .assert_status(422)
        .assert_nothing_reported();
    invite("rob@example.com").await.assert_ok().assert_nothing_reported();
    Ok(())
}

async fn the_words_are_those_of_the_framework() -> laravel::Result<()> {
    create_tables().await?;
    create!(User {
        email: "York",
        town: "York",
        team_id: 1
    })
    .await?;

    for (language, taken) in [
        ("en", TAKEN),
        ("es", "El campo correo electrónico ya ha sido registrado."),
    ] {
        lang::set_locale(language);
        let ours = check(EncryptedUnique::new(User::email_index), json!("York")).await?;
        assert_eq!(ours, taken);
        assert_eq!(ours, check(Rule::unique(User::town), json!("York")).await?);

        let ours = check(EncryptedExists::new(User::email_index), json!("Leeds")).await?;
        assert_eq!(ours, check(Rule::exists(User::town), json!("Leeds")).await?);

        // The framework has the same words for input with the wrong shape.
        let shape = check(EncryptedExists::new(User::name_and_town), json!([])).await?;
        let expected = lang::get!(
            "The :attribute field is invalid.",
            attribute = lang::get!("email address")
        );
        assert_eq!(shape, expected);
    }
    Ok(())
}

async fn a_transformed_field_is_checked_as_it_will_be_stored() -> laravel::Result<()> {
    create_tables().await?;
    create_named("rob").await?;
    let send = async |name: &str| client().post("/api/transformed").json(json!({ "name": name })).await;

    send("rob").await.assert_status(422);
    send("ROB").await.assert_status(422);
    Ok(())
}

async fn a_unique_index_can_enforce_it() -> laravel::Result<()> {
    if !matches!(db::default_connection()?.driver(), Driver::Sqlite | Driver::Postgres) {
        return Ok(());
    }
    create_tables().await?;
    db::query!(
        "CREATE UNIQUE INDEX users_email_unique ON blind_indexes (value)
         WHERE indexable_type = 'user' AND name = 'email_index'"
    )
    .statement()
    .await?;

    let mut rob = create_user("rob@example.com").await?;
    let save = db::transaction(async |_| create_user("Rob@example.com").await);
    assert!(save.await.is_err());
    let ann = create!(User {
        email: "ann@example.com",
        // Other indexes can have equal values.
        name: secret("rob@example.com"),
        team_id: 1
    })
    .await?;
    assert_eq!(User::query().count().await?, 2);

    // A value that isn't used any more is free.
    laravel::model::update!(rob {
        email: "new@example.com"
    })
    .await?;
    create_user("rob@example.com").await?;
    ann.delete().await?;
    create_user("ann@example.com").await?;
    Ok(())
}
