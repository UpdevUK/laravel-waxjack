//! The validation rules for encrypted columns.
#![allow(clippy::unwrap_used, reason = "a failed unwrap fails the test")]
#![allow(missing_docs, reason = "the models are examples")]

mod support;

use std::cell::RefCell;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, ThreadId};

use laravel::config::database::ConnectionConfig;
use laravel::container::Registrar;
use laravel::db::{self, Driver, col, values};
use laravel::foundation::ServiceProvider;
use laravel::http::{Query, Request};
use laravel::model::{create, model};
use laravel::str::{Ulid, Uuid};
use laravel::testing::MakesHttpRequests;
use laravel::time::civil::Date;
use laravel::validation::{DatabaseRules, Rule, Rules, Valid, ValidationError};
use laravel::{Application, Enum, lang};
use laravel_waxjack::engine::{IndexHash, IndexSpec, OpenError, Place};
use laravel_waxjack::{
    BlindIndex, Ciphered, EncryptedExists, EncryptedUnique, IndexedEnum, KeyType, Sealed, Waxjack, blind_indexes,
    key_ring, secret, sync,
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
    a_list_can_be_an_object_with_positions
    an_object_must_have_the_columns_or_the_named_keys
    bail_saves_the_queries_for_refused_input
    a_default_of_a_query_parameter_is_not_checked
    input_of_another_type_is_invalid
    a_row_that_cannot_be_read_is_no_match
    another_error_in_a_row_fails_the_request
    a_model_with_a_connection_is_checked_there
    the_words_are_those_of_the_framework
    a_transformed_field_is_checked_as_it_will_be_stored
    a_unique_index_can_enforce_it
    a_handled_error_leaves_no_duplicate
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

/// An index with other types that one can cover.
#[model(hooks)]
#[derive(Waxjack)]
#[blind_index(visit_index(columns(guest, day, kind, place, ward, desk, code, bed), fast))]
pub struct Visit {
    pub id: i64,
    #[serde(skip)]
    #[encrypted(column = "visitor")]
    pub guest: Ciphered<String, VisitGuest>,
    pub day: Date,
    pub kind: Kind,
    pub place: Uuid,
    #[column("ward_number")]
    pub ward: i16,
    pub desk: i32,
    pub code: Ulid,
    pub bed: Option<u32>,
}

/// A table in another database.
#[model(hooks, connection = "archive")]
#[derive(Waxjack)]
pub struct Record {
    pub id: i64,
    #[serde(skip)]
    #[blind_index(name_index(fast))]
    pub name: Ciphered<String, RecordName>,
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
    #[validate(bail, max_items(3), each(bail, email, EncryptedExists::new(User::email_index)))]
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

#[laravel::query]
struct Filter {
    #[default = "everybody".to_owned()]
    #[validate(EncryptedExists::new(User::email_index))]
    email: String,
}

/// A request that has other names than the columns.
#[laravel::input]
#[serde(rename_all = "camelCase")]
struct Person {
    first_name: String,
    home_town: Option<String>,
    age: Option<i64>,
}

#[laravel::input]
#[validate(anyone)]
struct Admit {
    #[validate(EncryptedUnique::new(User::name_and_town).keys(["firstName", "homeTown", "age"]))]
    person: Person,
}

#[laravel::input]
#[validate(anyone)]
struct AdmitUnnamed {
    #[validate(EncryptedUnique::new(User::name_and_town))]
    person: Person,
}

#[laravel::input]
#[validate(anyone)]
struct AdmitList {
    #[validate(EncryptedUnique::new(User::name_and_town))]
    person: Vec<String>,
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

/// What the application of a test reported.
static REPORTS: Mutex<Vec<(ThreadId, String)>> = Mutex::new(Vec::new());

/// What this test reported since the last time.
fn reports() -> Vec<String> {
    let this = thread::current().id();
    let mut reports = REPORTS.lock().unwrap();

    reports
        .extract_if(.., |(thread, _)| *thread == this)
        .map(|(_, error)| error)
        .collect()
}

fn app(connection: ConnectionConfig) -> Application {
    let app = support::configure(connection)
        .with_env("WAXJACK_REQUIRE_TRANSACTION", "false")
        .with_providers(|providers| {
            providers.add(Translations);
        })
        .with_errors(|errors, _| {
            errors.report_all(|error| {
                let report = (thread::current().id(), format!("{error:#}"));
                REPORTS.lock().unwrap().push(report);
            });
        })
        .with_routing(|routing, _| {
            routing.api(|route| {
                route.post("/register", |Valid(_): Valid<Register>| async { "saved" });
                route.post("/invite", |Valid(_): Valid<Invite>| async { "sent" });
                route.put("/users/{user}", |Valid(_): Valid<UpdateUser>| async { "saved" });
                route.post("/transformed", |Valid(_): Valid<Transformed>| async { "saved" });
                route.get("/users", |Query(filter): Query<Filter>| async { filter.email });
                route.post("/admit", |Valid(_): Valid<Admit>| async { "saved" });
                route.post("/admit-unnamed", |Valid(_): Valid<AdmitUnnamed>| async { "saved" });
                route.post("/admit-list", |Valid(_): Valid<AdmitList>| async { "saved" });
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
            table.small_integer("ward_number");
            table.integer("desk");
            table.ulid("code");
            table.big_integer("bed").nullable();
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
const UNREAD: &str = "The email address field is invalid.";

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
    assert_eq!(
        check(EncryptedExists::new(User::code_index), json!("ABC")).await?,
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
    assert_eq!(check(rule().ignore(rob.id).clone(), value()).await?, "");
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

    // The conditions stay with a row that is left out, and with a copy of the rule.
    let in_team = rule().filter(User::team_id.eq(1)).filter(User::id.ge(0)).ignore(0);
    assert_eq!(check(in_team.clone(), value()).await?, TAKEN);
    let elsewhere = in_team.clone().filter(User::team_id.eq(2)).filter(User::id.ge(0));
    assert_eq!(check(elsewhere, value()).await?, "");
    assert_eq!(check(in_team.clone().ignore(None).clone(), value()).await?, TAKEN);
    assert_eq!(format!("{in_team:?}"), "EncryptedUnique(BlindIndex(email_index))");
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
    let two = exists().filter(User::id.lt(0)).filter(User::team_id.eq(7));
    assert_eq!(check(two, value()).await?, UNKNOWN);
    let two = exists().filter(User::team_id.eq(7)).filter(User::id.lt(0));
    assert_eq!(check(two.clone(), value()).await?, UNKNOWN);
    assert_eq!(format!("{two:?}"), "EncryptedExists(BlindIndex(email_index))");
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

/// A function for any index, as an application might have for its forms.
fn is_free<M: Waxjack, V, K>(index: BlindIndex<M, V, K>) -> Rule
where
    EncryptedUnique<M, V, K>: Into<Rule>,
{
    EncryptedUnique::new(index).into()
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
    assert_eq!(check(is_free(User::name_short), json!("Rob")).await?, TAKEN);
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
        json!({ "name": "Ann", "town": null, "age": null }),
    ] {
        assert_eq!(exists(known.clone()).await?, "", "{known}");
        let unique = check(EncryptedUnique::new(User::name_and_town), known.clone()).await?;
        assert_eq!(unique, TAKEN, "{known}");
    }
    for unknown in [
        json!(["Rob", "york", 42]),
        json!(["Rob", null, 42]),
        json!(["Ann", "", null]),
        json!({ "name": "Rob", "town": "York", "age": null }),
        // A list can start with NULL.
        json!([null, "York", 42]),
    ] {
        assert_eq!(exists(unknown.clone()).await?, UNKNOWN, "{unknown}");
    }
    for invalid in [
        json!([]),
        json!(["Rob", "York"]),
        json!(["Rob", "York", 42, 1]),
        json!("Rob"),
        // A part with another type isn't NULL.
        json!(["Rob", 5, 42]),
        json!(["Rob", "York", "many"]),
        json!(["Rob", { "town": "York" }, 42]),
        json!([["Rob"], "York", 42]),
        json!({ "name": "Rob", "town": "York", "age": [42] }),
        json!({}),
    ] {
        assert_eq!(exists(invalid.clone()).await?, UNREAD, "{invalid}");
        let unique = check(EncryptedUnique::new(User::name_and_town), invalid.clone()).await?;
        assert_eq!(unique, UNREAD, "{invalid}");
    }

    let place = create_visit().await?.place;
    let exists = async |value: Value| check(EncryptedExists::new(Visit::visit_index), value).await;
    let visit = |changes: &[(&str, Value)]| {
        let mut visit = json!({
            "guest": "Rob", "day": VISITED, "kind": "vaccination", "place": place, "ward_number": 3, "desk": 70_000,
            "code": CODE, "bed": null,
        });
        for (column, value) in changes {
            visit[*column] = value.clone();
        }
        visit
    };
    assert_eq!(exists(visit(&[])).await?, "");
    assert_eq!(exists(visit(&[("ward_number", json!("3"))])).await?, "");
    for (column, other) in [
        ("day", json!("2026-12-30")),
        ("kind", json!("check_up")),
        ("place", json!(Uuid::from_u128(43))),
        ("ward_number", json!(4)),
        ("desk", json!(3)),
        ("code", json!("01ARZ3NDEKTSV4RRFFQ69G5FAW")),
        ("bed", json!(3)),
    ] {
        assert_eq!(exists(visit(&[(column, other)])).await?, UNKNOWN, "{column}");
    }
    // Every column but one needs a value of its type.
    let mut lacking = visit(&[]);
    lacking.as_object_mut().unwrap().remove("place");
    // This is what the column is called in the program.
    let mut renamed = visit(&[("ward", json!(3))]);
    renamed.as_object_mut().unwrap().remove("ward_number");
    for invalid in [
        lacking,
        renamed,
        visit(&[("kind", json!("surgery"))]),
        visit(&[("kind", json!(null))]),
        visit(&[("ward_number", json!(70_000))]),
        visit(&[("code", json!("no code"))]),
    ] {
        let message = check(EncryptedUnique::new(Visit::visit_index), invalid.clone()).await?;
        assert_eq!(message, UNREAD, "{invalid}");
    }
    // Naming the keys doesn't make a required column nullable.
    let keys = ["guest", "day", "kind", "place", "ward", "desk", "code", "bed"];
    let named = || EncryptedUnique::new(Visit::visit_index).keys(keys);
    let mut lacking = visit(&[("ward", json!(3))]);
    lacking.as_object_mut().unwrap().remove("bed");
    assert_eq!(check(named(), lacking.clone()).await?, TAKEN);
    lacking.as_object_mut().unwrap().remove("place");
    assert_eq!(check(named(), lacking).await?, UNREAD);
    Ok(())
}

const VISITED: &str = "2026-12-29";
const CODE: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";

async fn create_visit() -> laravel::Result<Visit> {
    create!(Visit {
        guest: "Rob",
        day: VISITED.parse::<Date>()?,
        kind: Kind::Vaccination,
        place: Uuid::from_u128(42),
        ward: 3_i16,
        desk: 70_000,
        code: CODE.parse::<Ulid>()?,
    })
    .await
}

async fn create_person() -> laravel::Result<User> {
    create!(User {
        email: "rob@example.com",
        name: secret("Rob"),
        town: "York",
        age: secret(42),
        team_id: 1
    })
    .await
}

async fn a_list_can_be_an_object_with_positions() -> laravel::Result<()> {
    create_tables().await?;
    create_person().await?;
    let unique = async |value: Value| check(EncryptedUnique::new(User::name_and_town), value).await;
    let exists = async |value: Value| check(EncryptedExists::new(User::name_and_town), value).await;

    // The framework puts them in order, and closes the gaps.
    for known in [
        json!({ "0": "Rob", "1": "York", "2": 42 }),
        json!({ "2": "42", "0": "Rob", "1": "York" }),
        json!({ "10": 42, "3": "Rob", "9": "York" }),
    ] {
        assert_eq!(unique(known.clone()).await?, TAKEN, "{known}");
        assert_eq!(exists(known.clone()).await?, "", "{known}");
    }
    for invalid in [
        json!({ "0": "Rob", "1": "York" }),
        json!({ "00": "Rob", "1": "York", "2": 42 }),
        json!({ "0": "Rob", "1": "York", "+2": 42 }),
        json!({ "0": "Rob", "1": "York", "age": 42 }),
    ] {
        assert_eq!(unique(invalid.clone()).await?, UNREAD, "{invalid}");
        assert_eq!(exists(invalid.clone()).await?, UNREAD, "{invalid}");
    }

    let form = [("person[0]", "Rob"), ("person[1]", "York"), ("person[2]", "42")];
    client()
        .post("/api/admit-list")
        .form(form)
        .await
        .assert_status(422)
        .assert_invalid_messages(&[("person", "The person has already been taken.")]);
    client()
        .post("/api/admit-list")
        .form([("person[0]", "Rob"), ("person[1]", "Leeds"), ("person[2]", "42")])
        .await
        .assert_ok();
    Ok(())
}

async fn an_object_must_have_the_columns_or_the_named_keys() -> laravel::Result<()> {
    create_tables().await?;
    create_person().await?;
    create!(User {
        email: "ann@example.com",
        name: secret("Ann"),
        team_id: 1
    })
    .await?;
    let person = json!({ "person": { "firstName": "Rob", "homeTown": "York", "age": 42 } });

    // With the names of the columns, none of these would be found, so the value would pass as free.
    client()
        .post("/api/admit-unnamed")
        .json(person.clone())
        .await
        .assert_status(422)
        .assert_invalid_messages(&[("person", "The person field is invalid.")]);
    client()
        .post("/api/admit")
        .json(person)
        .await
        .assert_status(422)
        .assert_invalid_messages(&[("person", "The person has already been taken.")]);
    client()
        .post("/api/admit")
        .json(json!({ "person": { "firstName": "Rob", "homeTown": "Leeds", "age": 42 } }))
        .await
        .assert_ok();

    // Whoever names the keys knows that one can be missing.
    let unique = || EncryptedUnique::new(User::name_and_town);
    let exists = || EncryptedExists::new(User::name_and_town);
    let ann = json!({ "name": "Ann" });
    assert_eq!(check(unique(), ann.clone()).await?, UNREAD);
    assert_eq!(check(exists(), ann.clone()).await?, UNREAD);
    assert_eq!(check(unique().keys(["name", "town", "age"]), ann.clone()).await?, TAKEN);
    assert_eq!(check(exists().keys(["name", "town", "age"]), ann).await?, "");
    let nobody = check(exists().keys(["name", "town", "age"]), json!({})).await?;
    assert_eq!(nobody, UNKNOWN);

    let error = check(unique().keys(["name", "town"]), json!(["Ann", null, null])).await;
    let error = format!("{:#}", error.unwrap_err());
    assert!(
        error.starts_with("`keys` of a rule for `BlindIndex(name_and_town)`"),
        "{error}"
    );
    Ok(())
}

async fn bail_saves_the_queries_for_refused_input() -> laravel::Result<()> {
    create_tables().await?;
    create_user("rob@example.com").await?;
    let count = Arc::new(AtomicUsize::new(0));
    let heard = Arc::clone(&count);
    db::listen(move |_| {
        heard.fetch_add(1, Ordering::SeqCst);
    });
    let queries = async |uri: &str, input: Value| {
        client().post(uri).json(input).await.assert_status(422);
        count.swap(0, Ordering::SeqCst)
    };

    assert_eq!(queries("/api/register", json!({ "email": "rob@example.com" })).await, 1);
    assert_eq!(queries("/api/register", json!({ "email": "rob" })).await, 0);
    let too_many = json!({ "emails": vec!["rob@example.com"; 4], "contacts": [] });
    assert_eq!(queries("/api/invite", too_many).await, 0);
    let one_wrong = json!({ "emails": ["rob", "ann@example.com"], "contacts": [] });
    assert_eq!(queries("/api/invite", one_wrong).await, 1);
    Ok(())
}

async fn a_default_of_a_query_parameter_is_not_checked() -> laravel::Result<()> {
    create_tables().await?;

    create_user("rob@example.com").await?;
    for (query, email) in [
        ("", "everybody"),
        ("?email=", "everybody"),
        ("?email=ann@example.com", "everybody"),
        ("?email=rob@example.com", "rob@example.com"),
    ] {
        let response = client().get(format!("/api/users{query}")).await;
        response.assert_ok().assert_see_text(email).assert_nothing_reported();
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
    // A rule's own message is about the value, not about its type.
    let own = || EncryptedExists::new(User::age_index).message("No :attribute like that.");
    assert_eq!(check(own(), json!(5)).await?, "No email address like that.");
    assert_eq!(check(own(), json!("many")).await?, not_an_integer);
    let own = EncryptedUnique::new(User::name_and_town).message("Taken.");
    assert_eq!(check(own, json!(["Rob"])).await?, UNREAD);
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

    // Each of them is reported, not only the first.
    damage(create_user("rob@example.com").await?.id, "email").await?;
    reports();
    invite("rob@example.com").await.assert_status(422);
    let reports = reports();
    assert_eq!(reports.len(), 2, "{reports:?}");

    // With a row that has the value, there is nothing to guess.
    create_user("rob@example.com").await?;
    register("rob@example.com")
        .await
        .assert_status(422)
        .assert_nothing_reported();
    invite("rob@example.com").await.assert_ok().assert_nothing_reported();
    Ok(())
}

async fn another_error_in_a_row_fails_the_request() -> laravel::Result<()> {
    create_tables().await?;
    let visit = create_visit().await?;
    let input = || json!(["Rob", VISITED, "vaccination", visit.place, 3, 70_000, CODE, null]);
    let exists = || EncryptedExists::new(Visit::visit_index);
    assert_eq!(check(exists(), input()).await?, "");

    // This is no question of keys. The program doesn't know what is in the table.
    db::table("visits").update(values! { kind: "surgery" }).await?;
    let error = check(exists(), input()).await.unwrap_err();
    assert!(format!("{error:#}").contains("surgery"), "{error:#}");
    let error = check(EncryptedUnique::new(Visit::visit_index), input()).await;
    let error = format!("{:#}", error.unwrap_err());
    assert!(!error.contains("might have the value"), "{error}");
    Ok(())
}

async fn a_model_with_a_connection_is_checked_there() -> laravel::Result<()> {
    db::manager().add_connection("archive", support::sqlite());
    let archive = db::connection("archive")?;
    archive
        .schema()
        .create("records", |table| {
            table.id();
            table.text("name");
        })
        .await?;
    archive
        .schema()
        .create("blind_indexes", |table| blind_indexes(table, KeyType::Integer))
        .await?;
    create!(Record { name: "Rob" }).await?;

    assert_eq!(
        check(EncryptedUnique::new(Record::name_index), json!("Rob")).await?,
        TAKEN
    );
    assert_eq!(check(EncryptedExists::new(Record::name_index), json!("Rob")).await?, "");
    assert_eq!(
        check(EncryptedExists::new(Record::name_index), json!("Ann")).await?,
        UNKNOWN
    );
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

/// Creates the tables with an index that refuses equal addresses, if the database has such indexes.
async fn create_unique_tables() -> laravel::Result<bool> {
    if !matches!(db::default_connection()?.driver(), Driver::Sqlite | Driver::Postgres) {
        return Ok(false);
    }
    create_tables().await?;
    db::query!(
        "CREATE UNIQUE INDEX users_email_unique ON blind_indexes (value)
         WHERE indexable_type = 'user' AND name = 'email_index'"
    )
    .statement()
    .await?;

    Ok(true)
}

async fn a_unique_index_can_enforce_it() -> laravel::Result<()> {
    if !create_unique_tables().await? {
        return Ok(());
    }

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

/// The row is written before its index row, so an application that goes on after the error must not commit it.
async fn a_handled_error_leaves_no_duplicate() -> laravel::Result<()> {
    if !create_unique_tables().await? {
        return Ok(());
    }
    create_user("rob@example.com").await?;
    let mut ann = create_user("ann@example.com").await?;
    let find = async |email| User::email_index.first(User::query(), email).await;

    // SQLite commits what is left of the transaction. PostgreSQL refuses to.
    let _ = db::transaction(async |_| {
        let error = create_user("rob@example.com").await.unwrap_err();
        assert!(db::is_unique_violation(&error), "{error:#}");
        Ok(())
    })
    .await;
    assert_eq!(User::query().count().await?, 2);

    // As the documentation has it, with a transaction for the one write. It works inside another one too.
    db::transaction(async |_| {
        let created = db::transaction(async |_| create_user("rob@example.com").await).await;
        assert!(db::is_unique_violation(&created.unwrap_err()));
        let updated = db::transaction(async |_| {
            laravel::model::update!(ann {
                email: "rob@example.com"
            })
            .await
        });
        assert!(db::is_unique_violation(&updated.await.unwrap_err()));
        Ok(())
    })
    .await?;
    assert_eq!(User::query().count().await?, 2);
    assert_eq!(find("ann@example.com").await?.unwrap().id, ann.id);
    assert_ne!(find("rob@example.com").await?.unwrap().id, ann.id);
    Ok(())
}
