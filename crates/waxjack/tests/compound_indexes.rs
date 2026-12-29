//! Blind indexes over several columns.
#![allow(clippy::unwrap_used, reason = "a failed unwrap fails the test")]
#![allow(missing_docs, reason = "the models are examples")]

mod support;

use laravel::db::{self, Driver, col, values};
use laravel::model::{create, model, update};
use laravel::str::{Ulid, Uuid};
use laravel_waxjack::engine::{COMPOUND_INDEXES, IndexHash, IndexSpec, Piece, Place, compound_input};
use laravel_waxjack::{Ciphered, KeyType, Sealed, Waxjack, blind_indexes, key_ring, secret};
use support::index_rows;
use tokio::sync::Notify;

support::on_each_database! {
    a_compound_index_joins_its_columns
    its_source_has_a_place_for_each_encrypted_column
    an_index_can_join_its_columns_in_another_way
    copies_of_a_row_that_change_different_columns_leave_the_right_index
    transactions_that_change_different_columns_leave_the_right_index
    an_update_writes_only_the_indexes_of_its_columns
    an_unrelated_update_opens_and_hashes_nothing
}

#[model(hooks)]
#[derive(Waxjack)]
#[blind_index(
    every_type,
    columns(first, last, born, height, active, town, floor, is_member, team, code),
    fast
)]
#[blind_index(
    first_and_last,
    columns(last(lowercase, first_character), first(with = without_spaces)),
    bits = 32,
    name = "last_and_first"
)]
#[blind_index(first_and_town, columns(first, town(lowercase)), pack = with_a_line, fast)]
#[waxjack(table = "members")]
pub struct Person {
    pub id: i64,
    #[serde(skip)]
    #[encrypted(column = "first")]
    pub first: Ciphered<String, PersonFirst>,
    #[serde(skip)]
    #[encrypted(column = "surname")]
    pub last: Option<Sealed<String, PersonLast>>,
    #[serde(skip)]
    pub born: Option<Ciphered<i32, PersonBorn>>,
    #[serde(skip)]
    pub height: Option<Sealed<u8, PersonHeight>>,
    #[serde(skip)]
    pub active: Ciphered<bool, PersonActive>,
    pub town: String,
    pub floor: Option<i16>,
    pub is_member: bool,
    pub team: Uuid,
    pub code: Option<Ulid>,
    pub note: Option<String>,
}

fn without_spaces(value: &[u8]) -> Vec<u8> {
    value.iter().copied().filter(|byte| *byte != b' ').collect()
}

/// The columns the other way round, and a line of its own in front.
fn with_a_line(columns: &[(&str, Piece)]) -> Vec<u8> {
    let mut columns = columns.to_vec();
    columns.reverse();

    [b"line\n".as_slice(), &compound_input(&columns)].concat()
}

const TEAM: &str = "0190163d-8694-739b-aea5-966c26f8ad91";
const CODE: &str = "01j0b3v1mmeedtx9cp4vwfhbcg";

async fn create_tables() -> laravel::Result<()> {
    let connection = db::default_connection()?;
    connection
        .schema()
        .create("people", |table| {
            table.id();
            for column in ["first", "last", "born", "height", "active"] {
                table.text(column).nullable();
            }
            table.string("town");
            table.small_integer("floor").nullable();
            table.boolean("is_member");
            table.uuid("team");
            table.ulid("code").nullable();
            table.string("note").nullable();
        })
        .await?;
    connection
        .schema()
        .create("blind_indexes", |table| blind_indexes(table, KeyType::Integer))
        .await
}

async fn create_person() -> laravel::Result<Person> {
    create!(Person {
        first: "Ann Marie",
        last: secret("Lee"),
        born: secret(1980),
        height: None,
        active: true,
        town: "York",
        floor: -2,
        is_member: false,
        team: TEAM.parse::<Uuid>()?,
        code: CODE.parse::<Ulid>()?,
    })
    .await
}

fn value(name: &str, bits: u16, is_fast: bool, input: &str) -> laravel::Result<String> {
    let place = Place {
        table: "members",
        column: COMPOUND_INDEXES,
    };
    let hash = if is_fast {
        IndexHash::Fast
    } else {
        IndexHash::Slow(laravel_waxjack::engine::SlowCost::DEFAULT)
    };

    Ok(key_ring()?.index(place, IndexSpec { name, bits, hash }, input.as_bytes())?)
}

async fn value_of(id: i64, name: &str) -> laravel::Result<String> {
    let rows = index_rows().await?;
    let row = rows.into_iter().find(|row| row.indexable_id == id && row.name == name);

    Ok(row.unwrap().value)
}

/// `last_and_first` for a first and a last name, after the steps.
fn last_and_first(last: &str, first: &str) -> laravel::Result<String> {
    value(
        "last_and_first",
        32,
        false,
        &format!(r#"{{"surname":{last},"first":{first}}}"#),
    )
}

async fn a_compound_index_joins_its_columns() -> laravel::Result<()> {
    create_tables().await?;
    let person = create_person().await?;

    // Text has its length in front and is in base64. The names are those that the keys depend on.
    let input = concat!(
        r#"{"first":"0900000000000000QW5uIE1hcmll","surname":"0300000000000000TGVl","born":1980,"height":null,"#,
        r#""active":true,"town":"0400000000000000WW9yaw==","floor":-2,"is_member":false,"#,
        r#""team":"2400000000000000MDE5MDE2M2QtODY5NC03MzliLWFlYTUtOTY2YzI2ZjhhZDkx","#,
        r#""code":"1a00000000000000MDFqMGIzdjFtbWVlZHR4OWNwNHZ3ZmhiY2c="}"#,
    );
    assert_eq!(
        value_of(person.id, "every_type").await?,
        value("every_type", 256, true, input)?
    );

    let expected = last_and_first(r#""0100000000000000bA==""#, r#""0800000000000000QW5uTWFyaWU=""#)?;
    assert_eq!(expected.len(), 8);
    assert_eq!(value_of(person.id, "last_and_first").await?, expected);

    // A NULL is one of the values. A person without a last name can be found too.
    let mut person = person;
    update!(person { last: None, code: None }).await?;
    let expected = last_and_first("null", r#""0800000000000000QW5uTWFyaWU=""#)?;
    assert_eq!(value_of(person.id, "last_and_first").await?, expected);
    let input = input
        .replace(r#""0300000000000000TGVl""#, "null")
        .replace(r#""1a00000000000000MDFqMGIzdjFtbWVlZHR4OWNwNHZ3ZmhiY2c=""#, "null");
    assert_eq!(
        value_of(person.id, "every_type").await?,
        value("every_type", 256, true, &input)?
    );
    Ok(())
}

async fn its_source_has_a_place_for_each_encrypted_column() -> laravel::Result<()> {
    create_tables().await?;
    let person = create_person().await?;
    let stored: Option<(String, String, String, Option<String>, String)> = db::table("people")
        .select(["first", "last", "born", "height", "active"])
        .first()
        .await?;
    let (first, last, born, height, active) = stored.unwrap();
    assert_eq!(height, None);
    let source = async |name: &str| {
        let row = index_rows().await?.into_iter().find(|row| row.name == name);
        Ok::<_, laravel::Error>(row.unwrap().source.unwrap())
    };

    let all = source("every_type").await?;
    let starts = [&first, &last, &born].map(|text| &text[..40]).concat();
    assert_eq!(all[16..], format!("{starts}{}{}", "-".repeat(40), &active[..40]));
    // Two indexes over the same columns have different labels.
    let reversed = source("last_and_first").await?;
    assert_eq!(reversed[16..], format!("{}{}", &last[..40], &first[..40]));
    assert_eq!(reversed[..8], all[..8]);
    assert_ne!(reversed[..16], all[..16]);

    let mut person = person;
    update!(person { last: None }).await?;
    assert_eq!(
        source("last_and_first").await?[16..],
        format!("{}{}", "-".repeat(40), &first[..40])
    );
    Ok(())
}

async fn an_index_can_join_its_columns_in_another_way() -> laravel::Result<()> {
    create_tables().await?;
    let person = create_person().await?;

    let input = concat!(
        "line\n",
        r#"{"town":"0400000000000000eW9yaw==","first":"0900000000000000QW5uIE1hcmll"}"#
    );
    assert_eq!(
        value_of(person.id, "first_and_town").await?,
        value("first_and_town", 256, true, input)?
    );

    // A label has the names of these functions, so that another one marks the index rows as outdated.
    let functions: Vec<_> = Person::INDEXES.iter().map(|index| index.functions).collect();
    assert_eq!(functions, [&[][..], &["without_spaces"], &["with_a_line"]]);
    Ok(())
}

async fn copies_of_a_row_that_change_different_columns_leave_the_right_index() -> laravel::Result<()> {
    create_tables().await?;
    let expected = last_and_first(r#""0100000000000000cw==""#, r#""0300000000000000Wm9l""#)?;

    for is_first_name_first in [true, false] {
        let mut one = create_person().await?;
        let mut two = Person::find(one.id).await?.unwrap();

        let first = async { update!(one { first: "Zoe" }).await };
        let last = async { update!(two { last: secret("Smith") }).await };
        if is_first_name_first {
            first.await?;
            last.await?;
        } else {
            last.await?;
            first.await?;
        }
        assert_eq!(value_of(one.id, "last_and_first").await?, expected);
    }
    Ok(())
}

async fn transactions_that_change_different_columns_leave_the_right_index() -> laravel::Result<()> {
    create_tables().await?;
    if db::default_connection()?.driver() == Driver::Sqlite {
        // It has one writer at a time, and the test has one connection.
        return Ok(());
    }
    let id = create_person().await?.id;
    let (has_read, has_saved) = (Notify::new(), Notify::new());

    // The second transaction has seen the row as it was before the first one changed it.
    let first = async {
        has_read.notified().await;
        db::transaction(async |_| {
            let mut person = Person::find_or_fail(id).await?;
            update!(person { first: "Zoe" }).await
        })
        .await?;
        has_saved.notify_one();
        Ok::<_, laravel::Error>(())
    };
    let second = db::transaction(async |_| {
        let mut person = Person::find_or_fail(id).await?;
        has_read.notify_one();
        has_saved.notified().await;
        update!(person { last: secret("Smith") }).await
    });
    let (first, second) = tokio::join!(first, second);
    first?;
    second?;

    let expected = last_and_first(r#""0100000000000000cw==""#, r#""0300000000000000Wm9l""#)?;
    assert_eq!(value_of(id, "last_and_first").await?, expected);
    Ok(())
}

async fn an_update_writes_only_the_indexes_of_its_columns() -> laravel::Result<()> {
    create_tables().await?;
    let mut person = create_person().await?;
    db::table("blind_indexes").update(values! { value: "old" }).await?;

    update!(person { town: "Leeds" }).await?;

    // Its columns were read again for `every_type`, but none of them changed.
    let old: Vec<_> = index_rows()
        .await?
        .into_iter()
        .filter(|row| row.value == "old")
        .collect();
    assert_eq!(old.len(), 1);
    assert_eq!(old[0].name, "last_and_first");
    Ok(())
}

async fn an_unrelated_update_opens_and_hashes_nothing() -> laravel::Result<()> {
    create_tables().await?;
    let person = create_person().await?;
    // Reading it again would fail.
    db::table("people")
        .filter(col("id").eq(person.id))
        .update(values! { last: "damaged" })
        .await?;
    let before = index_rows().await?;

    let mut person = person;
    update!(person { note: "Hello" }).await?;
    assert_eq!(index_rows().await?, before);

    let error = update!(person { first: "Zoe" }).await.unwrap_err();
    assert!(format!("{error:?}").contains("Person.last"), "{error:?}");
    Ok(())
}
