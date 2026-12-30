//! Searches with blind indexes.
#![allow(clippy::unwrap_used, reason = "a failed unwrap fails the test")]
#![allow(missing_docs, reason = "the models are examples")]

mod support;

use std::sync::{Arc, Mutex};

use laravel::config::database::ConnectionConfig;
use laravel::db::{self, AssertSqlSafe, Builder, Driver, Row, col, values};
use laravel::model::{HasMany, create, model, update};
use laravel::str::{Ulid, Uuid};
use laravel::time::civil::Date;
use laravel::{Application, Enum};
use laravel_waxjack::engine::{
    Boring, COMPOUND_INDEXES, IndexHash, IndexSpec, KeyRing, Piece, Place, RootKey, Suite, compound_input,
};
use laravel_waxjack::{
    BlindCondition, Ciphered, IndexedEnum, KeyType, Sealed, Waxjack, blind_indexes, key_ring, secret, sync,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

support::on_each_database! { with crate::app;
    a_search_finds_the_rows_with_a_value
    conditions_combine
    a_condition_works_in_every_query
    an_index_over_several_columns_takes_a_value_for_each
    an_index_over_dates_and_enums_takes_them_as_they_are
    a_short_index_is_checked_row_by_row
    a_limit_counts_the_rows_that_match
    a_page_counts_only_the_rows_that_match
    a_join_can_repeat_a_row
    a_search_can_find_more_rows_than_a_query_can_name
    rows_from_php_and_from_a_previous_key_are_found
    an_outdated_index_row_finds_nothing
    an_index_row_from_php_can_be_outdated
    a_row_that_cannot_be_read_is_reported_and_left_out
    an_unreadable_value_in_a_relation_is_an_error
    a_row_that_does_not_fit_the_model_is_an_error
    a_changed_index_table_does_not_fool_first
    a_row_that_changes_during_a_search_is_left_out
    first_looks_again_when_its_row_changes
    a_row_that_keeps_changing_is_never_returned_with_another_value
    a_table_shared_with_php_has_no_source
    text_keys_work_too
    a_query_on_another_connection_searches_there
    a_model_with_a_connection_searches_there
    a_search_reads_only_the_rows_with_its_hash
}

#[model(hooks)]
#[derive(Waxjack)]
#[blind_index(full_name(columns(first(lowercase), last(lowercase))))]
#[blind_index(name_and_town(columns(last(lowercase), town, floor), fast))]
pub struct User {
    pub id: i64,
    #[serde(skip)]
    #[blind_index(email_index(lowercase))]
    #[column("mail")]
    pub email: Ciphered<String, UserEmail>,
    #[serde(skip)]
    #[blind_index(first_short(bits = 8, fast))]
    pub first: Ciphered<String, UserFirst>,
    #[serde(skip)]
    #[blind_index(last_index(bits = 64, fast))]
    pub last: Option<Sealed<String, UserLast>>,
    #[serde(skip)]
    #[blind_index(age_index(fast))]
    pub age: Option<Ciphered<i64, UserAge>>,
    #[serde(skip)]
    #[blind_index(weight_index(fast))]
    pub weight: Option<Ciphered<f64, UserWeight>>,
    #[serde(skip)]
    #[blind_index(active_index(fast))]
    pub active: Option<Ciphered<bool, UserActive>>,
    pub town: Option<String>,
    pub floor: i32,
    #[has_many]
    pub notes: HasMany<Note>,
}

#[model(hooks)]
#[derive(Waxjack)]
pub struct Note {
    pub id: i64,
    pub user_id: i64,
    #[serde(skip)]
    #[blind_index(text_index(fast))]
    pub text: Ciphered<String, NoteText>,
}

/// An index over columns that only a compound index can have.
#[model(hooks)]
#[derive(Waxjack)]
#[blind_index(guest_day_and_kind(columns(guest, day, kind, second_kind), fast))]
#[blind_index(guest_and_keys(columns(guest, next_day, room, token), fast))]
pub struct Visit {
    pub id: i64,
    #[serde(skip)]
    pub guest: Ciphered<String, VisitGuest>,
    pub day: Date,
    pub kind: Kind,
    pub second_kind: Option<Kind>,
    pub next_day: Option<Date>,
    pub room: Option<Uuid>,
    pub token: Option<Ulid>,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize, Enum)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    CheckUp,
    Vaccination,
}

impl IndexedEnum for Kind {}

/// A table that PHP writes to as well.
#[model(hooks)]
#[derive(Waxjack)]
#[waxjack(shared_with_php, blind_indexes = "php_indexes")]
pub struct Customer {
    pub id: i64,
    #[serde(skip)]
    #[blind_index(email_index(fast))]
    pub email: Ciphered<String, CustomerEmail>,
}

#[model(hooks)]
#[derive(Waxjack)]
#[waxjack(blind_indexes = "device_indexes")]
pub struct Device {
    pub id: Ulid,
    #[serde(skip)]
    #[blind_index(serial_index(fast))]
    #[blind_index(serial_short(bits = 8, fast))]
    pub serial: Ciphered<String, DeviceSerial>,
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

/// The errors that the application under test reported. Each test has an application, and a thread, of its own.
#[derive(Clone, Default)]
struct Reports(Arc<Mutex<Vec<String>>>);

tokio::task_local! {
    static REPORTS: Reports;
}

fn app(connection: ConnectionConfig) -> Application {
    support::configure(connection)
        .with_env("WAXJACK_REQUIRE_TRANSACTION", "false")
        .with_errors(|errors, _| {
            errors.report_all(|error| {
                let _ = REPORTS.try_with(|reports| reports.0.lock().unwrap().push(format!("{error:#}")));
            });
        })
        .create()
}

const NONE: [i64; 0] = [];

async fn create_tables() -> laravel::Result<()> {
    create_tables_on("app").await
}

async fn create_tables_on(connection: &str) -> laravel::Result<()> {
    let connection = db::connection(connection)?;
    connection
        .schema()
        .create("users", |table| {
            table.id();
            for column in ["mail", "first"] {
                table.text(column);
            }
            for column in ["last", "age", "weight", "active"] {
                table.text(column).nullable();
            }
            table.string("town").nullable();
            table.integer("floor");
        })
        .await?;
    connection
        .schema()
        .create("notes", |table| {
            table.id();
            table.big_integer("user_id");
            table.text("text");
        })
        .await?;
    connection
        .schema()
        .create("blind_indexes", |table| blind_indexes(table, KeyType::Integer))
        .await
}

async fn create_user(email: &str, first: &str) -> laravel::Result<User> {
    create!(User {
        email: email,
        first: first,
        floor: 0
    })
    .await
}

async fn ids(query: Builder<User>) -> laravel::Result<Vec<i64>> {
    query.order_by(User::id).pluck(User::id).await
}

async fn matching(condition: BlindCondition) -> laravel::Result<Vec<i64>> {
    ids(User::query().filter(condition)).await
}

async fn a_search_finds_the_rows_with_a_value() -> laravel::Result<()> {
    create_tables().await?;
    let rob = create!(User {
        email: "Rob@Example.com",
        first: "Rob",
        last: secret("Lane"),
        age: secret(42),
        weight: secret(80.5),
        active: secret(true),
        floor: 1,
    })
    .await?
    .id;
    let ann = create!(User {
        email: "ann@example.com",
        first: "Ann",
        age: secret(-1),
        active: secret(false),
        floor: 1,
    })
    .await?
    .id;

    assert_eq!(
        matching(User::email_index.matches("rob@example.COM").await?).await?,
        [rob]
    );
    assert_eq!(
        matching(User::email_index.matches("rob@example.org").await?).await?,
        NONE
    );
    assert_eq!(
        matching(User::last_index.matches("Lane".to_owned()).await?).await?,
        [rob]
    );
    // This one has no step that ignores the case.
    assert_eq!(matching(User::last_index.matches("lane").await?).await?, NONE);
    assert_eq!(matching(User::last_index.matches("").await?).await?, NONE);
    assert_eq!(matching(User::age_index.matches(42).await?).await?, [rob]);
    assert_eq!(matching(User::age_index.matches(&-1).await?).await?, [ann]);
    assert_eq!(matching(User::weight_index.matches(80.5).await?).await?, [rob]);
    assert_eq!(matching(User::active_index.matches(true).await?).await?, [rob]);
    assert_eq!(matching(User::active_index.matches(false).await?).await?, [ann]);

    let found = User::email_index.get(User::query(), "rob@example.com").await?;
    assert_eq!(found.iter().map(|user| user.id).collect::<Vec<_>>(), [rob]);
    let found = User::last_index.first(User::query(), "Lane").await?.unwrap();
    assert_eq!((found.id, found.last.unwrap().open()?.as_str()), (rob, "Lane"));
    assert!(User::last_index.first(User::query(), "Lone").await?.is_none());
    Ok(())
}

async fn conditions_combine() -> laravel::Result<()> {
    create_tables().await?;
    let mut users = Vec::new();
    for (email, age, floor) in [
        ("a@example.com", 1, 1),
        ("b@example.com", 2, 2),
        ("c@example.com", 1, 3),
    ] {
        let user = create!(User {
            email: email,
            first: "X",
            age: secret(age),
            floor: floor
        });
        users.push(user.await?.id);
    }
    let [a, b, c] = users[..] else {
        panic!("there are three")
    };
    let email = |email| User::email_index.matches(email);
    let age = |age| User::age_index.matches(age);

    assert_eq!(matching(email("a@example.com").await? | age(2).await?).await?, [a, b]);
    assert_eq!(matching(email("a@example.com").await? & age(1).await?).await?, [a]);
    assert_eq!(matching(email("a@example.com").await? & age(2).await?).await?, NONE);
    // With conditions on columns that aren't encrypted, in both orders.
    assert_eq!(matching(age(1).await? & User::floor.gt(1)).await?, [c]);
    assert_eq!(matching(User::floor.gt(1) & age(1).await?).await?, [c]);
    assert_eq!(
        matching(email("a@example.com").await? | User::floor.eq(2)).await?,
        [a, b]
    );
    assert_eq!(
        matching(User::floor.eq(2) | email("a@example.com").await?).await?,
        [a, b]
    );
    let nested = (email("a@example.com").await? | email("b@example.com").await?) & age(1).await?;
    assert_eq!(matching(nested).await?, [a]);

    // An optional search is an `Option` around the condition, not around its error.
    let wanted = Some("c@example.com");
    let condition = match wanted {
        Some(address) => Some(email(address).await?),
        None => None,
    };
    assert_eq!(ids(User::query().filter(condition)).await?, [c]);
    Ok(())
}

async fn a_condition_works_in_every_query() -> laravel::Result<()> {
    create_tables().await?;
    let (rob, ann) = (
        create_user("rob@example.com", "Rob").await?,
        create_user("ann@example.com", "Ann").await?,
    );
    for (user, text) in [(&rob, "first"), (&rob, "second"), (&ann, "first")] {
        create!(Note {
            user_id: user.id,
            text: text
        })
        .await?;
    }
    let by_email = User::email_index.matches("rob@example.com").await?;

    assert_eq!(User::query().filter(by_email.clone()).count().await?, 1);
    assert!(User::query().filter(by_email.clone()).exists().await?);
    let notes = rob
        .notes()
        .filter(Note::text_index.matches("first").await?)
        .get()
        .await?;
    assert_eq!(notes.iter().map(|note| note.user_id).collect::<Vec<_>>(), [rob.id]);
    let with_note = User::query().has_where(User::notes, Note::text_index.matches("second").await?);
    assert_eq!(ids(with_note).await?, [rob.id]);
    let found = Note::text_index.get(rob.notes(), "second").await?;
    assert_eq!(found.iter().map(|note| &**note.text).collect::<Vec<_>>(), ["second"]);

    let updated = update!(User::query().filter(by_email.clone()) { town: "York" }).await?;
    assert_eq!(updated, 1);
    assert_eq!(User::find(ann.id).await?.unwrap().town, None);
    assert_eq!(User::find(rob.id).await?.unwrap().town.as_deref(), Some("York"));
    assert_eq!(User::query().filter(by_email).delete().await?, 1);
    assert_eq!(ids(User::query()).await?, [ann.id]);
    Ok(())
}

async fn an_index_over_several_columns_takes_a_value_for_each() -> laravel::Result<()> {
    create_tables().await?;
    let rob = create!(User {
        email: "rob@example.com",
        first: "Rob",
        last: secret("Lane"),
        town: "York",
        floor: -2
    })
    .await?
    .id;
    let ann = create!(User {
        email: "ann@example.com",
        first: "Ann",
        floor: 3
    })
    .await?
    .id;

    assert_eq!(matching(User::full_name.matches(("ROB", "lane")).await?).await?, [rob]);
    assert_eq!(
        matching(User::full_name.matches(("Rob", Some("Lane"))).await?).await?,
        [rob]
    );
    assert_eq!(matching(User::full_name.matches(("Rob", "Lone")).await?).await?, NONE);
    // NULL is a value here.
    assert_eq!(
        matching(User::full_name.matches(("ann", None::<&str>)).await?).await?,
        [ann]
    );
    assert_eq!(
        matching(User::full_name.matches(("rob", None::<&str>)).await?).await?,
        NONE
    );

    // The towns aren't encrypted, so the rows are compared.
    let find = async |last: Option<&str>, town: Option<&str>, floor: i32| {
        let users = User::name_and_town.get(User::query(), (last, town, floor)).await?;
        Ok::<_, laravel::Error>(users.into_iter().map(|user| user.id).collect::<Vec<_>>())
    };
    assert_eq!(find(Some("lane"), Some("York"), -2).await?, [rob]);
    assert_eq!(find(Some("lane"), Some("york"), -2).await?, NONE);
    assert_eq!(find(Some("lane"), Some("York"), 2).await?, NONE);
    assert_eq!(find(None, None, 3).await?, [ann]);

    // A query update misses the index, which still says York. `might_match` doesn't notice, and `get` does.
    update!(User::query().filter(User::id.eq(rob)) { town: "Leeds" }).await?;
    let condition = User::name_and_town.might_match(("Lane", "York", -2)).await?;
    assert_eq!(matching(condition).await?, [rob]);
    assert_eq!(find(Some("Lane"), Some("York"), -2).await?, NONE);
    Ok(())
}

async fn an_index_over_dates_and_enums_takes_them_as_they_are() -> laravel::Result<()> {
    create_tables().await?;
    db::default_connection()?
        .schema()
        .create("visits", |table| {
            table.id();
            table.text("guest");
            table.date("day");
            table.string("kind");
            table.string("second_kind").nullable();
            table.date("next_day").nullable();
            table.uuid("room").nullable();
            table.ulid("token").nullable();
        })
        .await?;
    let day: Date = "1980-05-01".parse()?;
    let one = create!(Visit {
        guest: "Ann",
        day: day,
        kind: Kind::CheckUp,
        second_kind: Kind::Vaccination
    })
    .await?
    .id;
    let other = create!(Visit {
        guest: "Ann",
        day: day,
        kind: Kind::CheckUp
    })
    .await?
    .id;

    let index = Visit::guest_day_and_kind;
    let find = async |second| index.get(Visit::query(), ("Ann", day, Kind::CheckUp, second)).await;
    assert_eq!(find(Some(Kind::Vaccination)).await?[0].id, one);
    assert_eq!(find(None).await?[0].id, other);
    let found = index
        .first(Visit::query(), ("Ann", &day, Kind::CheckUp, Kind::Vaccination))
        .await?;
    assert_eq!(found.unwrap().id, one);
    let next_day = index
        .first(Visit::query(), ("Ann", day.tomorrow()?, Kind::CheckUp, None::<Kind>))
        .await?;
    assert!(next_day.is_none());

    // In columns that can be NULL, by value and as a reference.
    let (room, token): (Uuid, Ulid) = (Uuid::from_u128(7), "01ARZ3NDEKTSV4RRFFQ69G5FAV".parse()?);
    let full = create!(Visit {
        guest: "Zoe",
        day: day,
        kind: Kind::CheckUp,
        next_day: day,
        room: room,
        token: token
    })
    .await?
    .id;
    let index = Visit::guest_and_keys;
    let found = [
        index.first(Visit::query(), ("Zoe", day, room, token)).await?,
        index.first(Visit::query(), ("Zoe", &day, &room, &token)).await?,
        index
            .first(Visit::query(), ("Zoe", Some(day), &Some(room), Some(&token)))
            .await?,
    ];
    assert_eq!(found.map(|visit| visit.unwrap().id), [full; 3]);
    let nothing = (None::<Date>, None::<Uuid>, None::<Ulid>);
    let without = index.get(Visit::query(), ("Ann", nothing.0, nothing.1, nothing.2));
    assert_eq!(without.await?.len(), 2);
    let other_room = Uuid::from_u128(8);
    let found = index.first(Visit::query(), ("Zoe", day, other_room, token));
    assert!(found.await?.is_none());
    Ok(())
}

/// First names that have the same 8 bits as `Rob`.
fn lookalikes(count: usize) -> laravel::Result<Vec<String>> {
    let ring = key_ring()?;
    let place = Place {
        table: "users",
        column: "first",
    };
    let spec = IndexSpec {
        name: "first_short",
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

async fn a_short_index_is_checked_row_by_row() -> laravel::Result<()> {
    create_tables().await?;
    let names = lookalikes(3)?;
    let mut others = Vec::new();
    for name in &names {
        others.push(create_user("other@example.com", name).await?.id);
    }
    let get = async || {
        let users = User::first_short.get(User::query().order_by(User::id), "Rob").await?;
        Ok::<_, laravel::Error>(users.into_iter().map(|user| user.id).collect::<Vec<_>>())
    };

    assert_eq!(get().await?, NONE);
    let first = create_user("one@example.com", "Rob").await?.id;
    let second = create_user("two@example.com", "Rob").await?.id;
    // More rows that don't match than rows that do, and then the other way round.
    assert_eq!(get().await?, [first, second]);
    let mut more = vec![first, second];
    for _ in 0..2 {
        more.push(create_user("more@example.com", "Rob").await?.id);
    }
    assert_eq!(get().await?, more);

    let condition = User::first_short.might_match("Rob").await?;
    assert_eq!(matching(condition).await?, [others, more].concat());
    Ok(())
}

async fn a_limit_counts_the_rows_that_match() -> laravel::Result<()> {
    create_tables().await?;
    let names = lookalikes(4)?;
    let mut matches = Vec::new();
    for name in &names {
        create_user("other@example.com", name).await?;
        matches.push(create_user("rob@example.com", "Rob").await?.id);
    }
    let get = async |query: Builder<User>| {
        let users = User::first_short.get(query, "Rob").await?;
        Ok::<_, laravel::Error>(users.into_iter().map(|user| user.id).collect::<Vec<_>>())
    };

    assert_eq!(get(User::query().order_by(User::id).limit(2)).await?, matches[..2]);
    assert_eq!(
        get(User::query().order_by(User::id).limit(2).offset(1)).await?,
        matches[1..3]
    );
    let last = User::query().order_by(User::id.desc());
    assert_eq!(get(last.clone().limit(1)).await?, matches[3..]);
    let first = User::first_short.first(last.clone(), "Rob").await?.unwrap();
    assert_eq!(first.id, matches[3]);
    let filtered = last.filter(User::id.lt(matches[3])).with(User::notes);
    let first = User::first_short.first(filtered, "Rob").await?.unwrap();
    assert_eq!(first.id, matches[2]);
    assert!(first.notes.is_empty());
    // `first` takes one row, whatever the limit of the query was.
    let first = User::email_index.first(User::query().order_by(User::id).limit(3), "rob@example.com");
    assert_eq!(first.await?.unwrap().id, matches[0]);
    Ok(())
}

/// Changes the end of a stored value. The start stays, so the index row still counts as current.
async fn damage(id: i64, column: &'static str) -> laravel::Result<()> {
    let row = db::table("users").filter(col("id").eq(id));
    let text: String = row.clone().value(column).await?.unwrap();
    let (start, end) = text.split_at(text.len() - 4);
    let end = if end == "AAAA" { "BBBB" } else { "AAAA" };
    row.update(laravel::db::Values::new().set(column, format!("{start}{end}")))
        .await?;
    Ok(())
}

fn ids_of(users: &[User]) -> Vec<i64> {
    users.iter().map(|user| user.id).collect()
}

async fn a_page_counts_only_the_rows_that_match() -> laravel::Result<()> {
    create_tables().await?;
    let names = lookalikes(3)?;
    let mut matches = Vec::new();
    for number in 0..5 {
        if let Some(name) = names.get(number) {
            create_user("other@example.com", name).await?;
        }
        matches.push(create_user("rob@example.com", "Rob").await?.id);
    }
    // The first of them can't be read, so every page starts one row later.
    for column in ["mail", "first"] {
        damage(matches[0], column).await?;
    }

    for (page, wanted) in [(1, &matches[1..3]), (2, &matches[3..5]), (3, &matches[5..])] {
        let query = || User::query().order_by(User::id).for_page(page, 2);
        let long = User::email_index.get(query(), "rob@example.com").await?;
        assert_eq!(ids_of(&long), wanted, "page {page}");
        let short = User::first_short.get(query(), "Rob").await?;
        assert_eq!(ids_of(&short), wanted, "page {page}");
    }
    // An offset alone, and one with a lock behind it.
    let query = || User::query().order_by(User::id.desc()).offset(2);
    let rest = [matches[2], matches[1]];
    let long = User::email_index.get(query(), "rob@example.com").await?;
    assert_eq!(ids_of(&long), rest);
    let short = User::first_short.get(query().lock_for_update(), "Rob").await?;
    assert_eq!(ids_of(&short), rest);
    let third = User::email_index.first(query(), "rob@example.com").await?;
    assert_eq!(third.unwrap().id, matches[2]);
    // One in a subquery belongs to that, and not to the search.
    let second = db::table("letters").order_by(col("id")).limit(1).offset(1);
    db::default_connection()?
        .schema()
        .create("letters", |table| {
            table.id();
        })
        .await?;
    let query = || User::query().order_by(User::id).filter(!db::exists(second.clone()));
    let found = User::email_index.get(query(), "rob@example.com").await?;
    assert_eq!(ids_of(&found), matches[1..]);
    let found = User::first_short.get(query().limit(2), "Rob").await?;
    assert_eq!(ids_of(&found), matches[1..3]);
    Ok(())
}

async fn a_join_can_repeat_a_row() -> laravel::Result<()> {
    REPORTS.scope(Reports::default(), repeated_rows()).await
}

async fn repeated_rows() -> laravel::Result<()> {
    create_tables().await?;
    // It has a column with the same name as the encrypted one.
    db::default_connection()?
        .schema()
        .create("letters", |table| {
            table.id();
            table.big_integer("user_id");
            table.text("mail");
        })
        .await?;
    let mut users = Vec::new();
    for _ in 0..3 {
        let user = create_user("rob@example.com", "Rob").await?.id;
        for mail in ["one", "two", "three"] {
            db::table("letters")
                .insert(values! { user_id: user, mail: mail })
                .await?;
        }
        users.push(user);
    }
    let [broken, one, two] = users[..] else {
        panic!("there are three")
    };
    let letters = || {
        let query = User::query().join("letters", col("letters.user_id").eq(User::id));
        query.order_by(User::id).order_by(col("letters.id"))
    };

    let condition = User::email_index.matches("rob@example.com").await?;
    assert_eq!(letters().filter(condition).count().await?, 9);
    damage(broken, "mail").await?;
    damage(broken, "first").await?;
    assert_eq!(reports(), NO_REPORTS);
    let all = [one, one, one, two, two, two];
    let found = User::email_index.get(letters(), "rob@example.com").await?;
    assert_eq!(ids_of(&found), all);
    assert_eq!(reports().len(), 1);
    let found = User::first_short.get(letters(), "Rob").await?;
    assert_eq!(ids_of(&found), all);
    assert_eq!(reports().len(), 1);
    for (page, wanted) in all.chunks(2).enumerate() {
        let query = letters().for_page(page as u64 + 1, 2);
        let found = User::first_short.get(query, "Rob").await?;
        assert_eq!(ids_of(&found), wanted, "page {page}");
    }
    Ok(())
}

/// SQLite takes 32,766 placeholders in a query.
async fn a_search_can_find_more_rows_than_a_query_can_name() -> laravel::Result<()> {
    const ROWS: i64 = 36_000;
    let is_match = |id: &i64| id % 12 != 0;
    create_tables().await?;
    let other = lookalikes(1)?.remove(0);
    let ring = key_ring()?;
    let seal = |column, text: &str| ring.seal(Place { table: "users", column }, b"", text.as_bytes());
    let (mail, first, other) = (
        seal("mail", "rob@example.com")?,
        seal("first", "Rob")?,
        seal("first", &other)?,
    );
    create_user("rob@example.com", "Rob").await?;
    let made = support::index_rows().await?;
    let hash = &made.iter().find(|row| row.name == "first_short").unwrap().value;

    // The first row is there already.
    for start in (1..ROWS).step_by(500) {
        let ids = start.max(2)..start + 500;
        let users = ids.clone().map(|id| {
            let first = if is_match(&id) { &first } else { &other };
            values! { id: id, mail: mail.clone(), first: first.clone(), floor: 0 }
        });
        db::table("users").insert(users.collect::<Vec<_>>()).await?;
        // Without a source, as PHP writes them.
        let index = ids.map(|id| {
            values! { indexable_type: "user", indexable_id: id, name: "first_short", value: hash.clone() }
        });
        db::table("blind_indexes").insert(index.collect::<Vec<_>>()).await?;
    }
    analyze().await?;

    let query = || User::query().order_by(User::id);
    let found = ids_of(&User::first_short.get(query(), "Rob").await?);
    assert_eq!(found.len(), 33_000);
    assert!(found.into_iter().eq((1..=ROWS).filter(is_match)));
    let last = User::first_short.first(query().offset(32_999), "Rob").await?;
    assert_eq!(last.unwrap().id, ROWS - 1);
    Ok(())
}

/// Tells the database how many rows there are. It would do that by itself, but later.
async fn analyze() -> laravel::Result<()> {
    let connection = db::default_connection()?;
    let tables = match connection.driver() {
        Driver::Sqlite | Driver::Postgres => &["analyze users", "analyze blind_indexes"],
        _ => &["analyze table users", "analyze table blind_indexes"],
    };
    for sql in tables {
        connection.query(*sql).statement().await?;
    }
    Ok(())
}

async fn rows_from_php_and_from_a_previous_key_are_found() -> laravel::Result<()> {
    create_tables().await?;
    let place = Place {
        table: "users",
        column: "mail",
    };
    let slow = IndexSpec {
        name: "email_index",
        bits: 256,
        hash: IndexHash::Slow(laravel_waxjack::engine::SlowCost::DEFAULT),
    };
    let current = key_ring()?;
    let previous = KeyRing::new(Suite::new(Arc::new(Boring), RootKey::parse(support::PREVIOUS_KEY)?), []);
    // PHP writes no `source`.
    for (id, ring) in [(1, &*current), (2, &previous)] {
        let first = ring.seal(
            Place {
                column: "first",
                ..place
            },
            b"",
            b"Rob",
        )?;
        let user = values! { id: id, mail: ring.seal(place, b"", b"Rob@example.com")?, first: first, floor: 0 };
        db::table("users").insert(user).await?;
        let value = ring.index(place, slow, b"rob@example.com")?;
        let index = values! { indexable_type: "user", indexable_id: id, name: "email_index", value: value };
        db::table("blind_indexes").insert(index).await?;
    }

    assert_eq!(
        matching(User::email_index.matches("rob@example.com").await?).await?,
        [1, 2]
    );
    assert_eq!(User::email_index.get(User::query(), "rob@example.com").await?.len(), 2);

    // PHP's index over several columns has a row for a NULL too, but only as long as the column is NULL.
    let place = Place {
        column: COMPOUND_INDEXES,
        ..place
    };
    let slow = IndexSpec {
        name: "full_name",
        ..slow
    };
    let input = compound_input(&[
        ("first", Piece::Text(Zeroizing::new(b"rob".to_vec()))),
        ("last", Piece::Null),
    ]);
    let value = current.index(place, slow, &input)?;
    let index = values! { indexable_type: "user", indexable_id: 1, name: "full_name", value: value };
    db::table("blind_indexes").insert(index).await?;
    let search = async || matching(User::full_name.matches(("Rob", None::<&str>)).await?).await;
    assert_eq!(search().await?, [1]);
    update!(User::query().filter(User::id.eq(1)) { last: secret("Lane") }).await?;
    assert_eq!(search().await?, NONE);
    Ok(())
}

async fn an_outdated_index_row_finds_nothing() -> laravel::Result<()> {
    create_tables().await?;
    let changed = create_user("rob@example.com", "Rob").await?.id;
    let replaced = create_user("rob@example.com", "Rob").await?.id;
    let cleared = create!(User {
        email: "ann@example.com",
        first: "Ann",
        last: secret("Lee"),
        floor: 0
    })
    .await?
    .id;

    // Queries don't touch the index.
    update!(User::query().filter(User::id.eq(changed)) { email: "robert@example.com" }).await?;
    User::query().filter(User::id.eq(replaced)).delete().await?;
    let row = values! {
        id: replaced, floor: 0,
        mail: key_ring()?.seal(Place { table: "users", column: "mail" }, b"", b"zoe@example.com")?,
        first: key_ring()?.seal(Place { table: "users", column: "first" }, b"", b"Zoe")?,
    };
    db::table("users").insert(row).await?;
    db::table("users")
        .filter(col("id").eq(cleared))
        .update(values! { last: None::<String> })
        .await?;
    assert_eq!(
        support::index_rows()
            .await?
            .iter()
            .filter(|row| row.name == "email_index")
            .count(),
        3
    );

    assert_eq!(
        matching(User::email_index.matches("rob@example.com").await?).await?,
        NONE
    );
    assert!(
        User::email_index
            .first(User::query(), "rob@example.com")
            .await?
            .is_none()
    );
    assert_eq!(matching(User::last_index.matches("Lee").await?).await?, NONE);
    assert_eq!(matching(User::full_name.matches(("Ann", "Lee")).await?).await?, NONE);
    Ok(())
}

/// PHP doesn't say what it made an index row from. Until `sync`, only the value itself can tell that it has changed.
async fn an_index_row_from_php_can_be_outdated() -> laravel::Result<()> {
    create_tables().await?;
    let id = create_user("rob@example.com", "Rob").await?.id;
    db::table("blind_indexes")
        .update(values! { source: None::<String> })
        .await?;
    update!(User::query().filter(User::id.eq(id)) { email: "ann@example.com" }).await?;
    let search = async |email: &'static str| {
        let matches = matching(User::email_index.matches(email).await?).await?;
        let found = User::email_index.get(User::query(), email).await?;
        Ok::<_, laravel::Error>((matches, ids_of(&found)))
    };

    assert_eq!(search("rob@example.com").await?, (vec![id], vec![]));
    assert_eq!(search("ann@example.com").await?, (vec![], vec![]));
    sync(User::query()).await?;
    assert_eq!(search("rob@example.com").await?, (vec![], vec![]));
    assert_eq!(search("ann@example.com").await?, (vec![id], vec![id]));
    Ok(())
}

/// What was reported since the last time.
fn reports() -> Vec<String> {
    REPORTS.with(|reports| std::mem::take(&mut *reports.0.lock().unwrap()))
}

const NO_REPORTS: [String; 0] = [];

async fn a_row_that_cannot_be_read_is_reported_and_left_out() -> laravel::Result<()> {
    REPORTS.scope(Reports::default(), unreadable_rows()).await
}

async fn unreadable_rows() -> laravel::Result<()> {
    create_tables().await?;
    let broken = create_user("rob@example.com", "Rob").await?.id;
    let other_broken = create_user("rob@example.com", "Rob").await?.id;
    let lookalike = create_user("rob@example.com", &lookalikes(1)?[0]).await?.id;
    let good = create_user("rob@example.com", "Rob").await?.id;

    // The column of one index, and then another column of the same row.
    damage(broken, "mail").await?;
    assert!(User::query().get().await.is_err());
    let users = User::email_index
        .get(User::query().order_by(User::id), "rob@example.com")
        .await?;
    assert_eq!(ids_of(&users), [other_broken, lookalike, good]);
    let reported = reports();
    assert_eq!(reported.len(), 1, "{reported:?}");
    assert!(
        reported[0].contains(&format!("`User` {broken} can match")),
        "{reported:?}"
    );
    assert!(reported[0].contains("User.mail"), "{reported:?}");

    // The limit would end at the first of them.
    damage(other_broken, "mail").await?;
    let first = User::first_short
        .first(User::query().order_by(User::id), "Rob")
        .await?
        .unwrap();
    assert_eq!(first.id, good);
    assert_eq!(reports().len(), 2);

    // It's unreadable too, but its first name shows that it isn't a match.
    damage(lookalike, "mail").await?;
    let first = User::first_short
        .first(User::query().order_by(User::id), "Rob")
        .await?
        .unwrap();
    assert_eq!(first.id, good);
    assert_eq!(reports().len(), 2);

    // A `Sealed` column doesn't fail before it's read.
    let mut user = create_user("lee@example.com", "Lee").await?;
    update!(user { last: secret("Lee") }).await?;
    assert!(User::last_index.first(User::query(), "Lee").await?.is_some());
    damage(user.id, "last").await?;
    assert!(User::last_index.first(User::query(), "Lee").await?.is_none());
    let reported = reports();
    assert_eq!(reported.len(), 1, "{reported:?}");
    assert!(reported[0].contains("User.last"), "{reported:?}");

    // Any other error is an error.
    let broken_query = User::query().filter(col("no_such_column").eq(1));
    assert!(
        User::email_index
            .get(broken_query.clone(), "rob@example.com")
            .await
            .is_err()
    );
    assert!(User::first_short.get(broken_query, "Rob").await.is_err());
    Ok(())
}

/// An empty result would say that there is no such user.
async fn an_unreadable_value_in_a_relation_is_an_error() -> laravel::Result<()> {
    create_tables().await?;
    let user = create_user("rob@example.com", "Rob").await?;
    create_user("rob@example.com", "Rob").await?;
    create!(Note {
        user_id: user.id,
        text: "Hello"
    })
    .await?;
    let query = || User::query().with(User::notes);
    let searches = async || {
        [
            User::email_index.get(query(), "rob@example.com").await,
            User::first_short.get(query(), "Rob").await,
            User::email_index
                .first(query().order_by(User::id), "rob@example.com")
                .await
                .map(Vec::from_iter),
        ]
    };
    let found = searches().await.map(|users| users.unwrap().len());
    assert_eq!(found, [2, 2, 1]);

    let text: String = db::table("notes").value("text").await?.unwrap();
    db::table("notes")
        .update(values! { text: text.replacen("nacl:", "nacl:AAAA", 1) })
        .await?;
    for users in searches().await {
        let message = format!("{:#}", users.unwrap_err());
        assert!(message.contains("can't read `Note.text`"), "{message}");
    }

    // Without the relation, the users are fine.
    let users = User::email_index.get(User::query(), "rob@example.com").await?;
    assert_eq!(users.len(), 2);
    Ok(())
}

/// This isn't damage. Every query for the row fails, and the model is what has to change.
async fn a_row_that_does_not_fit_the_model_is_an_error() -> laravel::Result<()> {
    REPORTS.scope(Reports::default(), required_column_with_null()).await
}

async fn required_column_with_null() -> laravel::Result<()> {
    create_tables().await?;
    db::default_connection()?
        .schema()
        .alter("users", |table| {
            table.text("first").nullable().change();
        })
        .await?;
    let id = create_user("rob@example.com", "Rob").await?.id;
    update!(User::query().filter(User::id.eq(id)) { last: secret("Lane") }).await?;
    sync(User::query()).await?;
    db::table("users").update(values! { first: None::<String> }).await?;

    assert!(User::query().get().await.is_err());
    assert!(User::email_index.get(User::query(), "rob@example.com").await.is_err());
    let offset = User::query().order_by(User::id).offset(1);
    assert!(User::email_index.get(offset, "rob@example.com").await.is_err());
    assert_eq!(reports(), NO_REPORTS);
    Ok(())
}

async fn a_changed_index_table_does_not_fool_first() -> laravel::Result<()> {
    create_tables().await?;
    let admin = create_user("admin@example.com", "Admin").await?.id;
    let guest = create_user("guest@example.com", "Guest").await?.id;

    // The hash of one row on the other, which `matches` can't see.
    let rows = support::index_rows().await?;
    let value = |id| {
        let row = rows
            .iter()
            .find(|row| row.indexable_id == id && row.name == "email_index");
        row.unwrap().value.clone()
    };
    db::table("blind_indexes")
        .filter(col("indexable_id").eq(admin))
        .filter(col("name").eq("email_index"))
        .update(values! { value: value(guest) })
        .await?;

    assert_eq!(
        matching(User::email_index.matches("guest@example.com").await?).await?,
        [admin, guest]
    );
    let query = User::query().order_by(User::id);
    assert_eq!(
        User::email_index.first(query, "guest@example.com").await?.unwrap().id,
        guest
    );
    Ok(())
}

async fn create_customers() -> laravel::Result<()> {
    let connection = db::default_connection()?;
    connection
        .schema()
        .create("customers", |table| {
            table.id();
            table.text("email");
        })
        .await?;
    // As PHP's migration makes it.
    connection
        .schema()
        .create("php_indexes", |table| {
            table.string("indexable_type");
            table.big_integer("indexable_id");
            table.string("name");
            table.string("value");
            table.index(["name", "value"]);
            table.unique(["indexable_type", "indexable_id", "name"]);
        })
        .await
}

async fn a_row_that_changes_during_a_search_is_left_out() -> laravel::Result<()> {
    create_customers().await?;

    // The change waits for more and more queries, so that it comes between any two of the search.
    for wait in 0..8 {
        // The index row of the first one is outdated, so the search has to compare the values.
        let changed = create!(Customer {
            email: "rob@example.com"
        })
        .await?
        .id;
        update!(Customer::query().filter(Customer::id.eq(changed)) { email: "ann@example.com" }).await?;
        let rob = create!(Customer {
            email: "rob@example.com"
        })
        .await?
        .id;

        let change = async {
            for _ in 0..wait {
                db::table("customers").count().await?;
            }
            update!(Customer::query().filter(Customer::id.eq(rob)) { email: "zoe@example.com" }).await
        };
        let (found, change) = tokio::join!(Customer::email_index.get(Customer::query(), "rob@example.com"), change);
        change?;
        for customer in found? {
            assert_eq!(customer.email.as_str(), "rob@example.com", "after {wait} queries");
        }
        db::table("customers").delete().await?;
        db::table("php_indexes").delete().await?;
    }
    Ok(())
}

/// Another row matches the whole time, and has to be found.
async fn first_looks_again_when_its_row_changes() -> laravel::Result<()> {
    create_customers().await?;

    // The index row stays when a query changes the row, and not when it's deleted.
    for (wait, is_deleted) in (0..8).flat_map(|wait| [(wait, false), (wait, true)]) {
        let first = create!(Customer {
            email: "rob@example.com"
        })
        .await?
        .id;
        let second = create!(Customer {
            email: "rob@example.com"
        })
        .await?
        .id;

        let change = async {
            for _ in 0..wait {
                db::table("customers").count().await?;
            }
            if is_deleted {
                return Customer::find(first).await?.unwrap().delete().await;
            }
            update!(Customer::query().filter(Customer::id.eq(first)) { email: "zoe@example.com" }).await?;
            Ok(())
        };
        let query = Customer::query().order_by(Customer::id);
        let (found, change) = tokio::join!(Customer::email_index.first(query, "rob@example.com"), change);
        change?;
        let found = found?.unwrap_or_else(|| panic!("nothing found after {wait} queries"));
        assert!([first, second].contains(&found.id));
        assert_eq!(found.email.as_str(), "rob@example.com", "after {wait} queries");
        db::table("customers").delete().await?;
        db::table("php_indexes").delete().await?;
    }
    Ok(())
}

async fn a_row_that_keeps_changing_is_never_returned_with_another_value() -> laravel::Result<()> {
    create_customers().await?;
    let id = create!(Customer {
        email: "rob@example.com"
    })
    .await?
    .id;
    let changes = async {
        loop {
            for email in ["zoe@example.com", "rob@example.com"] {
                update!(Customer::query().filter(Customer::id.eq(id)) { email: email }).await?;
            }
        }
        #[allow(unreachable_code, reason = "it gives the block its type")]
        Ok::<(), laravel::Error>(())
    };
    let searches = async {
        for _ in 0..200 {
            for customer in Customer::email_index.get(Customer::query(), "rob@example.com").await? {
                assert_eq!(customer.email.as_str(), "rob@example.com");
            }
        }
        Ok(())
    };

    tokio::select! {
        result = changes => result,
        result = searches => result,
    }
}

async fn a_table_shared_with_php_has_no_source() -> laravel::Result<()> {
    create_customers().await?;
    let mut rob = create!(Customer {
        email: "rob@example.com"
    })
    .await?;
    let ann = create!(Customer {
        email: "ann@example.com"
    })
    .await?;

    let find = async |email: &str| Customer::email_index.first(Customer::query(), email).await;
    assert_eq!(find("rob@example.com").await?.unwrap().id, rob.id);
    update!(rob {
        email: "robert@example.com"
    })
    .await?;
    assert!(find("rob@example.com").await?.is_none());
    assert_eq!(find("robert@example.com").await?.unwrap().id, rob.id);

    // The index row stays behind. Without a source, only the value can tell.
    update!(Customer::query().filter(Customer::id.eq(ann.id)) { email: "zoe@example.com" }).await?;
    let condition = Customer::email_index.might_match("ann@example.com").await?;
    assert_eq!(Customer::query().filter(condition).count().await?, 1);
    assert!(find("ann@example.com").await?.is_none());
    Ok(())
}

async fn text_keys_work_too() -> laravel::Result<()> {
    let connection = db::default_connection()?;
    connection
        .schema()
        .create("devices", |table| {
            table.ulid("id").primary();
            table.text("serial");
        })
        .await?;
    connection
        .schema()
        .create("device_indexes", |table| blind_indexes(table, KeyType::Ulid))
        .await?;
    let one = create!(Device { serial: "A-1" }).await?.id;
    create!(Device { serial: "A-2" }).await?;

    let condition = Device::serial_index.matches("A-1").await?;
    assert_eq!(Device::query().filter(condition).pluck(Device::id).await?, [one]);
    assert_eq!(
        Device::serial_index.first(Device::query(), "A-1").await?.unwrap().id,
        one
    );
    assert_eq!(
        Device::serial_short.first(Device::query(), "A-1").await?.unwrap().id,
        one
    );
    Ok(())
}

async fn a_query_on_another_connection_searches_there() -> laravel::Result<()> {
    create_tables().await?;
    db::manager().add_connection("archive", support::sqlite());
    create_tables_on("archive").await?;
    create_user("rob@example.com", "Rob").await?;
    let archived = db::using_connection("archive", async {
        create_user("ann@example.com", "Ann").await?;
        create_user("rob@example.com", "Rob").await
    })
    .await?;

    let archive = || User::query().connection("archive");
    let search = async {
        let condition = User::email_index.matches("rob@example.com").await?;
        assert_eq!(ids(archive().filter(condition)).await?, [archived.id]);
        let found = User::first_short.first(archive(), "Rob").await?.unwrap();
        assert_eq!(found.id, archived.id);
        let found = User::email_index.first(archive(), "rob@example.com").await?.unwrap();
        assert_eq!(found.id, archived.id);
        Ok::<_, laravel::Error>(())
    };
    // Its SQL depends on the kind of database that the connection has.
    db::using_connection("archive", search).await
}

async fn a_model_with_a_connection_searches_there() -> laravel::Result<()> {
    db::manager().add_connection("archive", support::sqlite());
    let archive = db::connection("archive")?;
    archive
        .schema()
        .create("records", |table| {
            table.id();
            table.text("name");
        })
        .await?;
    create_tables_on("archive").await?;
    let rob = create!(Record { name: "Rob" }).await?.id;
    let ann = create!(Record { name: "Rob" }).await?.id;
    update!(Record::query().filter(Record::id.eq(ann)) { name: "Ann" }).await?;

    let condition = Record::name_index.matches("Rob").await?;
    // The SQL is for SQLite, whatever the default connection is.
    let query = Record::query().filter(condition);
    assert!(!query.to_sql()?.text().contains("hex("), "{}", query.to_sql()?.text());
    assert_eq!(query.pluck(Record::id).await?, [rob]);
    let found = Record::name_index.first(Record::query(), "Rob").await?.unwrap();
    assert_eq!(found.id, rob);

    // If a condition for MySQL gets to SQLite after all, it doesn't find outdated rows there.
    let changed = db::using_connection("archive", async {
        let id = create_user("rob@example.com", "Rob").await?.id;
        update!(User::query().filter(User::id.eq(id)) { email: "ann@example.com" }).await?;
        Ok::<_, laravel::Error>(id)
    })
    .await?;
    let condition = User::email_index.matches("rob@example.com").await?;
    let found = ids(User::query().connection("archive").filter(condition)).await?;
    assert_eq!(found, NONE, "{changed} has changed");
    Ok(())
}

async fn a_search_reads_only_the_rows_with_its_hash() -> laravel::Result<()> {
    create_tables().await?;
    let connection = db::default_connection()?;
    // On a small table, reading all of it is the better plan.
    for start in (0..5000).step_by(500) {
        let ids = start + 1..=start + 500;
        let users = ids.clone().map(|id| {
            values! { id: id, mail: format!("nacl:{id:0>60}"), first: "nacl:", town: format!("Town {id}"), floor: 0 }
        });
        db::table("users").insert(users.collect::<Vec<_>>()).await?;
        let index = ids.map(|id| {
            values! { indexable_type: "user", indexable_id: id, name: "email_index", value: format!("{id:0>64}") }
        });
        db::table("blind_indexes").insert(index.collect::<Vec<_>>()).await?;
    }
    analyze().await?;

    let condition = User::email_index.matches("rob@example.com").await?;
    let sql = User::query().filter(condition).to_sql()?;
    let explain = match connection.driver() {
        Driver::Sqlite => "explain query plan",
        _ => "explain",
    };
    let mut query = connection.query(AssertSqlSafe(format!("{explain} {}", sql.text())));
    for value in sql.bindings() {
        query = query.bind(value.clone());
    }
    let plan = query.select().await?;

    // Each kind of database describes its plan in its own way.
    let text = |row: &Row, column: &str| row.try_get::<Option<String>>(column).map(Option::unwrap_or_default);
    let mut steps = Vec::new();
    for row in &plan {
        steps.push(match connection.driver() {
            Driver::Sqlite => text(row, "detail")?,
            Driver::Postgres => text(row, "QUERY PLAN")?,
            _ => format!("{} {} {}", text(row, "type")?, text(row, "table")?, text(row, "key")?),
        });
    }
    let steps = steps.join("\n");
    assert!(steps.contains("blind_indexes_name_value_index"), "{steps}");
    for whole_table in ["SCAN users", "Seq Scan on users", "ALL users", "index users"] {
        assert!(!steps.contains(whole_table), "{steps}");
    }
    Ok(())
}

#[tokio::test]
async fn a_search_without_a_key_is_an_error() -> laravel::Result<()> {
    support::configure(support::sqlite())
        .with_env("WAXJACK_KEY", "")
        .create()
        .scope(async || {
            assert!(User::email_index.matches("rob@example.com").await.is_err());
            assert!(User::first_short.might_match("Rob").await.is_err());
            assert!(User::email_index.get(User::query(), "rob@example.com").await.is_err());
            assert!(User::first_short.first(User::query(), "Rob").await.is_err());
            Ok(())
        })
        .await
}

/// A handler can run on any thread, and keep the value that it looks for.
#[test]
fn a_search_can_move_to_another_thread() {
    fn is_static<T: Send + 'static>(_: T) {}

    let email = String::from("rob@example.com");
    is_static(User::email_index.matches(&email));
    is_static(User::email_index.might_match(email.as_str()));
    is_static(User::email_index.get(User::query(), &email));
    is_static(User::full_name.first(User::query(), (&email, Some(&*email))));
}

#[test]
fn an_index_does_not_print_its_search() {
    assert_eq!(format!("{:?}", User::email_index), "BlindIndex(email_index)");
}

#[tokio::test]
async fn a_condition_does_not_print_its_hashes() -> laravel::Result<()> {
    let print = async || {
        let condition = User::email_index.matches("rob@example.com").await?;
        assert_eq!(format!("{condition:?}"), "BlindCondition(..)");
        Ok(())
    };
    app(support::sqlite()).scope(print).await
}
