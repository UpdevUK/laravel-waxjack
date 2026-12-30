//! JSON documents in encrypted columns.
#![allow(clippy::unwrap_used, reason = "a failed unwrap fails the test")]
#![allow(missing_docs, reason = "the models are examples")]

mod support;

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use laravel::Application;
use laravel::config::database::ConnectionConfig;
use laravel::db::{self, Json, col, values};
use laravel::model::{Fill, create, model, row, update};
use laravel_waxjack::engine::{Boring, JsonKey, JsonPath, KeyRing, OpenError, Place, RootKey, Suite};
use laravel_waxjack::{Ciphered, KeyType, Sealed, Waxjack, blind_indexes, key_ring, secret, sync};
use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, json};

support::on_each_database! {
    documents_from_php_are_read
    the_listed_keys_are_encrypted
    each_position_of_a_list_can_be_encrypted
    a_key_that_is_not_listed_is_refused
    a_value_of_another_type_is_refused
    null_and_missing_keys_stay_so
    a_strict_column_needs_its_keys
    a_nullable_column_keeps_null
    a_whole_document_is_one_ciphertext
    a_document_that_json_can_not_hold_is_refused
    a_document_that_does_not_fit_is_named
    an_empty_object_from_php_is_read
    a_list_that_php_wrote_as_an_object_is_read
    every_way_to_write_encrypts_the_keys
    a_document_moves_with_its_row
    a_document_of_a_previous_key_is_replaced_when_it_is_set
    damaged_keys_are_named
    other_columns_keep_their_indexes
    a_list_from_php_is_read_at_each_position
    a_quoted_position_can_stand_for_a_list
    a_type_that_can_not_read_the_document_again_is_refused
    a_strict_column_needs_its_positions
    a_sealed_document_fails_only_when_it_is_opened
    an_equal_document_keeps_its_ciphertext
    every_float_is_read_as_it_was_saved
    an_error_has_no_value_from_the_document
    keys_can_have_any_name
    every_way_to_fill_a_document_works
}

mod plaintext {
    use super::*;

    support::on_each_database! { with crate::plaintext_app;
        plaintext_is_read_key_by_key
    }
}

fn plaintext_app(connection: ConnectionConfig) -> Application {
    support::configure(connection)
        .with_env(
            "WAXJACK_PLAINTEXT_COLUMNS",
            "people.profile,people.bound_profile,people.contact,people.open_settings,forms.sealed",
        )
        .create()
}

#[model(hooks)]
#[derive(Waxjack)]
#[waxjack(table = "people")]
pub struct Person {
    pub id: i64,
    #[serde(skip)]
    #[encrypted(
        leaves(
            ssn, contact.phone, ["home.phone"], "first-name", age = int, weight = float, smoker = bool,
            visits[0].note, visits[1].note = text, codes[2] = int,
        ),
        clear(contact.city, theme, visits[0].day, visits[1].day, codes[0], codes[1]),
    )]
    pub profile: Option<Ciphered<Json<Value>, PersonProfile>>,
    #[serde(skip)]
    #[encrypted(
        bind = "id",
        leaves(
            ssn, contact.phone, ["home.phone"], "first-name", age = int, weight = float, smoker = bool,
            visits[0].note, visits[1].note, codes[2] = int
        ),
        clear(contact.city, theme, visits[0].day, visits[1].day, codes[0], codes[1])
    )]
    pub bound_profile: Option<Sealed<Json<Value>, PersonBoundProfile>>,
    #[serde(skip)]
    #[encrypted(leaves(phone, address.street), clear(city, address.country), strict)]
    pub contact: Option<Ciphered<Json<Contact>, PersonContact>>,
    #[serde(skip)]
    #[encrypted(leaves(answers[*].text, answers[*].score = int, answers[1].text, notes[*][*], numbered["0"]), clear(answers[*].at))]
    pub answers: Option<Ciphered<Json<Value>, PersonAnswers>>,
    #[serde(skip)]
    pub settings: Option<Ciphered<Json<Settings>, PersonSettings>>,
    #[serde(skip)]
    #[encrypted(leaves(zoom = float), clear(theme, limits))]
    pub open_settings: Option<Ciphered<Json<Settings>, PersonOpenSettings>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Contact {
    pub phone: Option<String>,
    pub city: String,
    pub address: Address,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Address {
    pub street: String,
    pub country: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Settings {
    pub theme: String,
    pub zoom: f64,
    #[serde(default)]
    pub limits: BTreeMap<String, u64>,
}

/// Documents that depend on their Rust type.
#[model(hooks)]
#[derive(Waxjack)]
#[waxjack(table = "people")]
pub struct Form {
    pub id: i64,
    #[serde(skip)]
    #[encrypted(leaves(name, tags["0"]))]
    pub tagged: Option<Ciphered<Json<Tagged>, FormTagged>>,
    #[serde(skip)]
    #[encrypted(leaves(stars = float))]
    pub rating: Option<Ciphered<Json<Rating>, FormRating>>,
    #[serde(skip)]
    #[encrypted(leaves(first[0], nested[0].name, answers[*].text), strict)]
    pub complete: Option<Ciphered<Json<Value>, FormComplete>>,
    #[serde(skip)]
    #[encrypted(leaves(ssn), clear(theme))]
    pub sealed: Option<Sealed<Json<Value>, FormSealed>>,
    #[serde(skip)]
    #[encrypted(leaves(ssn), clear(limits))]
    pub limited: Option<Ciphered<Json<Limited>, FormLimited>>,
    #[serde(skip)]
    #[encrypted(leaves(r#type, contact."home-phone", "größe" = int), clear(contact["a.b"]))]
    pub named: Option<Ciphered<Json<Value>, FormNamed>>,
    #[serde(skip)]
    pub caller: Option<Ciphered<Json<Caller>, FormCaller>>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Caller {
    pub phone: Option<Phone>,
    /// JSON has no keys like these.
    pub calls: BTreeMap<(u8, u8), u8>,
}

/// It puts its value into its errors, in the style of Serde's own.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Phone(String);

impl<'de> Deserialize<'de> for Phone {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let phone = String::deserialize(deserializer)?;
        match phone.len() {
            5 => Ok(Self(phone)),
            6 => Err(D::Error::custom(format!(
                "invalid length 6, expected 5 digits, found {phone}"
            ))),
            7 => Err(D::Error::custom(format!(
                "invalid value: a phone, expected struct {phone} or less"
            ))),
            8 => Err(D::Error::custom(format!("missing field `area` in {phone}"))),
            _ => Err(D::Error::custom(phone)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Tagged {
    pub name: String,
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Rating {
    pub stars: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Limited {
    pub ssn: String,
    pub limits: HashMap<String, f64>,
}

/// It has a document that can't be NULL, next to a searchable column.
#[model(hooks)]
#[derive(Waxjack)]
pub struct Member {
    pub id: i64,
    #[serde(skip)]
    #[blind_index(email_index(fast))]
    pub email: Ciphered<String, MemberEmail>,
    #[serde(skip)]
    pub settings: Ciphered<Json<Settings>, MemberSettings>,
}

/// What `EncryptedRow` of `paragonie/ciphersweet` 4.12 makes of [`php_document`].
const FROM_PHP: &str = r#"{"ssn":"nacl:iR26T2n83uItwSkxrDBUSBuPLYRYnVbejlw_P9a312oEd6eHYMiQLCKVAN5GZGChQAPFdBA=","contact":{"phone":"nacl:7QIJreJ-XvPabLpIugo95eVMeWVRJh_TGUgl8h18gshrmFg745SzlYxRtKFGaOJEAJD0rg==","city":"York"},"home.phone":"nacl:kSFEd1TFswIN2L7rVFhkCjRkZj_zsHFmFrxT4FswoL4_7c-sCYXqQcULPFLbEypRahzExg==","first-name":"nacl:HOWQtJRQSZAaZX4KwtIwcu_XFRDE03QP1ZYmtG3O14M9wcuV3hCxhpFZz-OEnLZybl-_ew==","age":"nacl:abkg3jw68g5pwAg-pauhI59MtHs6RmNDcecI7jeIRnDWpxJtdeDDvhTs3jDas60a","weight":"nacl:gRTFlaw5rskRUaCgTfm4hdIcc4y2qLKQMW6zS-7tPqXNlBC1zjKRYyepiG2V2uef","smoker":"nacl:qVvCH8Xsop-30538CGnMXnV1xFBH8ZyZ0PDUt5adm6rAp9AahkoTWfg=","theme":"dark","visits":[{"note":"nacl:43sJk6wR3xx9R4prA4AZtarOv1rYxQkjt_-xetDJ5LlqV9ePXjYPzA0wRG7q","day":"2026-01-02"},{"note":"nacl:QWlr5kVaGm1ZpMcH0_TyDEO4WSIR8kkhjiADy5pDTDiv9sXAdxIvoq-_l7gDVA==","day":"2026-01-03"}],"codes":[1,2,"nacl:Zog-nnzrZenNolyZZmiWxcw7v8hGyCEKxAOFDLDWT43PMwivtODwxWxTaFnxrA53"]}"#;

/// The same, bound to the row with the key 42.
const FROM_PHP_FOR_ROW_42: &str = r#"{"ssn":"nacl:Oq1Wm251DYC7xbyI1uDdQKFJYHON6vYsS2TR57RThl8T6aXJx0wQtVNcXNuaZ6PC5HuOKJo=","contact":{"phone":"nacl:ZsVzUv1NwwGvXrr3_ZNHDoA96qeA3qBDLOUV5nQHUv1dxhQelicElqIO-mL9aih2lBNNRw==","city":"York"},"home.phone":"nacl:C_K3Tnl7Ng-_SLciUraSu1x9AQQRuK4LFaR3zEfjd-Dxa_lG_hENO6m2pF_3eCUjuVfS-A==","first-name":"nacl:StWhWvJeYrWaw6bk2OYwz-tt_bpzDuaJFXoY1vIG1qAz2XLC8zHyCh1rPJL1aACPNwXlOQ==","age":"nacl:cST0S_ja67teZIG9JgmAd5YCK389FAz6s6r45wdbd_uclx_FzvMfM5fq9ZJNO1Kd","weight":"nacl:DqBgJZxytpcB3g8VT80yfVJ-YcVViNe9kGJAofQns3YrLK4wR9PaZs71hDrbAEER","smoker":"nacl:JOQrTvhWx-wPvlehlDkO0NzO0HxM7rCqwaoYEl1AXOFEmqA17W-0n10=","theme":"dark","visits":[{"note":"nacl:h5eualdZ5a0lziFsvtFxF24qVPJ-x9QQahJFa8qtUMsM7uDzENlG2op5MfhJ","day":"2026-01-02"},{"note":"nacl:51WVST1sSqQyoUh8iw3jyXKmVkmXt3h6MD_pAR-pxnHdGo20t9-oJ00KtCj1YA==","day":"2026-01-03"}],"codes":[1,2,"nacl:Z8KOfR1jbf2Kz3jv7Br1xHcMa4L39CJBL0Ic0v-s8rRxdLDFgQHwk89iMFYM0WiJ"]}"#;

fn php_document() -> Value {
    json!({
        "ssn": "AB 12 34 56 C",
        "contact": { "phone": "01632 960001", "city": "York" },
        "home.phone": "01632 960002",
        "first-name": "Zo\u{eb} \u{1f600} \"/",
        "age": 42,
        "weight": 71.3,
        "smoker": false,
        "theme": "dark",
        "visits": [{ "note": "first", "day": "2026-01-02" }, { "note": "second", "day": "2026-01-03" }],
        "codes": [1, 2, 271_828],
    })
}

/// Each document is in another kind of column. MySQL and SQLite have fewer of them.
async fn create_tables() -> laravel::Result<()> {
    let connection = db::default_connection()?;
    connection
        .schema()
        .create("people", |table| {
            table.id();
            table.json("profile").nullable();
            table.jsonb("bound_profile").nullable();
            table.text("contact").nullable();
            table.jsonb("answers").nullable();
            table.text("settings").nullable();
            table.json("open_settings").nullable();
        })
        .await?;
    connection
        .schema()
        .create("forms", |table| {
            table.id();
            table.text("tagged").nullable();
            table.text("rating").nullable();
            table.text("complete").nullable();
            table.text("sealed").nullable();
            table.jsonb("limited").nullable();
            table.json("named").nullable();
            table.text("caller").nullable();
        })
        .await?;
    connection
        .schema()
        .create("members", |table| {
            table.id();
            table.text("email");
            table.text("settings");
        })
        .await?;
    connection
        .schema()
        .create("blind_indexes", |table| blind_indexes(table, KeyType::Integer))
        .await
}

/// What the database holds, read as JSON.
async fn stored(id: i64, column: &'static str) -> laravel::Result<Value> {
    let document: Json<Value> = db::table("people")
        .filter(col("id").eq(id))
        .value(col(column))
        .await?
        .unwrap();

    Ok(document.0)
}

/// Changes a stored document behind the back of the model.
async fn store(id: i64, column: &'static str, document: &Value) -> laravel::Result<()> {
    db::table("people")
        .filter(col("id").eq(id))
        .update(db::Values::new().set(column, document.to_string()))
        .await?;

    Ok(())
}

fn is_ciphertext(value: &Value) -> bool {
    value.as_str().is_some_and(|text| text.starts_with("nacl:"))
}

/// What a log would have.
fn printed(error: &laravel::Error) -> String {
    format!("{error:#} {error:?}")
}

async fn documents_from_php_are_read() -> laravel::Result<()> {
    create_tables().await?;
    db::table("people")
        .insert(values! { id: 42, profile: FROM_PHP, bound_profile: FROM_PHP_FOR_ROW_42 })
        .await?;
    let person = Person::find(42).await?.unwrap();
    assert_eq!(person.profile.as_ref().unwrap().0, php_document());
    assert_eq!(person.bound_profile.as_ref().unwrap().open()?.0, php_document());

    db::table("people")
        .insert(values! { id: 43, profile: FROM_PHP, bound_profile: FROM_PHP_FOR_ROW_42 })
        .await?;
    let person = Person::find(43).await?.unwrap();
    assert_eq!(person.profile.as_ref().unwrap().0, php_document());
    let error = person.bound_profile.as_ref().unwrap().open().unwrap_err();
    assert!(
        error
            .chain()
            .any(|cause| cause.downcast_ref() == Some(&OpenError::NotAuthentic))
    );
    assert!(
        error.to_string().contains("with the `id` that it was saved with"),
        "{error}"
    );
    Ok(())
}

async fn the_listed_keys_are_encrypted() -> laravel::Result<()> {
    create_tables().await?;
    let document = php_document();
    let person = create!(Person {
        id: 1,
        profile: secret(&document),
        bound_profile: secret(document.clone())
    })
    .await?;
    assert_eq!(person.profile.as_ref().unwrap().0, document);

    for column in ["profile", "bound_profile"] {
        let stored = stored(1, column).await?;
        for path in [
            "/ssn",
            "/contact/phone",
            "/home.phone",
            "/first-name",
            "/age",
            "/weight",
            "/smoker",
            "/visits/0/note",
            "/visits/1/note",
            "/codes/2",
        ] {
            assert!(is_ciphertext(stored.pointer(path).unwrap()), "{path}: {stored}");
        }
        for path in [
            "/contact/city",
            "/theme",
            "/visits/0/day",
            "/visits/1/day",
            "/codes/0",
            "/codes/1",
        ] {
            assert_eq!(stored.pointer(path), document.pointer(path));
        }
    }
    let person = Person::find(1).await?.unwrap();
    assert_eq!(person.profile.as_ref().unwrap().0, document);
    assert_eq!(person.bound_profile.as_ref().unwrap().open()?.0, document);

    // A key has a ciphertext of its own, so another one doesn't open in its place.
    let mut swapped = stored(1, "profile").await?;
    swapped["ssn"] = swapped["home.phone"].clone();
    store(1, "profile", &swapped).await?;
    let error = Person::find(1).await.unwrap_err();
    assert!(printed(&error).contains("its key `ssn`"), "{error:?}");
    Ok(())
}

async fn each_position_of_a_list_can_be_encrypted() -> laravel::Result<()> {
    create_tables().await?;
    let document = json!({
        "answers": [{ "text": "a", "score": 1, "at": "x" }, { "text": "b" }, { "text": "c", "score": -3, "at": null }],
        "notes": [["d", "e"], [], ["f"]],
    });
    create!(Person {
        id: 1,
        answers: secret(&document)
    })
    .await?;
    let mut stored = stored(1, "answers").await?;
    for path in [
        "/answers/0/text",
        "/answers/0/score",
        "/answers/1/text",
        "/answers/2/score",
        "/notes/0/1",
        "/notes/2/0",
    ] {
        assert!(is_ciphertext(stored.pointer(path).unwrap()), "{path}: {stored}");
    }
    assert_eq!(stored["answers"][0]["at"], "x");
    assert_eq!(Person::find(1).await?.unwrap().answers.unwrap().0, document);

    // `[1]` is listed by its number and has no `score`, so `[*]` doesn't cover that one.
    let error = secret_answers(json!({ "answers": [{ "text": "a" }, { "text": "b", "score": 2 }] })).await;
    assert!(printed(&error).contains("`answers[1].score`"), "{error:?}");

    // The position is a part of the key. PHP lists each of them, and has the same.
    let list = stored["answers"].as_array_mut().unwrap();
    list.swap(0, 2);
    store(1, "answers", &stored).await?;
    let error = Person::find(1).await.unwrap_err();
    assert!(printed(&error).contains("its key `answers[0].text`"), "{error:?}");
    Ok(())
}

async fn secret_answers(document: Value) -> laravel::Error {
    create!(Person {
        answers: secret(document)
    })
    .await
    .unwrap_err()
}

async fn a_key_that_is_not_listed_is_refused() -> laravel::Result<()> {
    create_tables().await?;
    for (document, key) in [
        (json!({ "ssn": "a", "passport": "b" }), "`passport`"),
        (json!({ "contact": { "phone": "a", "fax": null } }), "`contact.fax`"),
        (json!({ "visits": [{}, {}, { "note": "a" }] }), "`visits[2]`"),
        (json!({ "visits": { "last": 1 } }), "`visits.last`"),
        (json!({ "home": { "phone": "a" } }), "`home`"),
        (json!({ "a b": 1 }), "`[\"a b\"]`"),
        (json!({ "": 1 }), "`[\"\"]`"),
        (json!([1]), "`[0]`"),
    ] {
        let error = create!(Person {
            id: 1,
            profile: secret(&document)
        })
        .await
        .unwrap_err();
        let error = printed(&error);
        assert!(error.contains("Person.profile"), "{error}");
        assert!(error.contains(&format!("has the key {key}")), "{key}: {error}");
        assert_eq!(db::table("people").count().await?, 0);

        db::table("people")
            .insert(db::Values::new().set("id", 2).set("profile", document.to_string()))
            .await?;
        let error = printed(&Person::find(2).await.unwrap_err());
        assert!(error.contains(&format!("has the key {key}")), "{key}: {error}");
        db::table("people").delete().await?;
    }

    for (document, message) in [
        (json!({ "contact": "York" }), "`contact` holds a single value"),
        (json!(5), "the document holds a single value"),
    ] {
        let error = printed(
            &create!(Person {
                profile: secret(document)
            })
            .await
            .unwrap_err(),
        );
        assert!(error.contains(message), "{error}");
        assert!(!error.contains("York"), "{error}");
    }
    Ok(())
}

async fn a_value_of_another_type_is_refused() -> laravel::Result<()> {
    create_tables().await?;
    for (document, key, kind, found) in [
        (json!({ "ssn": 271_828 }), "ssn", "text", "that is `= int`"),
        (
            json!({ "ssn": { "271828": 1 } }),
            "ssn",
            "text",
            "list the keys inside it",
        ),
        (json!({ "ssn": [271_828] }), "ssn", "text", "list its positions"),
        (json!({ "age": "271828" }), "age", "int", "that is `= text`"),
        (json!({ "age": 271_828.5 }), "age", "int", "that is `= float`"),
        (json!({ "age": true }), "age", "int", "that is `= bool`"),
        (
            json!({ "codes": [1, 2, u64::MAX] }),
            "codes[2]",
            "int",
            "too large for `int`",
        ),
        (json!({ "weight": "271828" }), "weight", "float", "that is `= text`"),
        // A float has no room for it.
        (
            json!({ "weight": 9_007_199_254_740_993_i64 }),
            "weight",
            "float",
            "that is `= int`",
        ),
        (
            json!({ "weight": u64::MAX - 1 }),
            "weight",
            "float",
            "too large for `float`",
        ),
        (json!({ "smoker": 271_828 }), "smoker", "bool", "that is `= int`"),
    ] {
        let error = printed(
            &create!(Person {
                profile: secret(document)
            })
            .await
            .unwrap_err(),
        );
        assert!(
            error.contains(&format!("`{key}` can't be encrypted as `{kind}`")),
            "{error}"
        );
        assert!(error.contains(found), "{error}");
        assert!(!error.contains("271828"), "{error}");
    }
    assert_eq!(db::table("people").count().await?, 0);

    // A browser leaves `.0` out.
    let person = create!(Person {
        profile: secret(json!({ "weight": 71, "age": i64::MIN }))
    })
    .await?;
    assert_eq!(person.profile.unwrap().0, json!({ "weight": 71.0, "age": i64::MIN }));
    Ok(())
}

async fn null_and_missing_keys_stay_so() -> laravel::Result<()> {
    create_tables().await?;
    for (position, document) in (1..).zip([
        json!({}),
        json!({ "ssn": null, "age": null, "contact": null }),
        json!({ "contact": { "phone": null }, "visits": [null, { "note": null }], "codes": [] }),
        json!({ "ssn": "", "theme": null }),
        Value::Null,
    ]) {
        let person = create!(Person {
            id: position,
            profile: secret(&document)
        })
        .await?;
        assert_eq!(person.profile.unwrap().0, document);
        let stored = stored(position, "profile").await?;
        if document.get("ssn").is_some_and(Value::is_string) {
            assert!(is_ciphertext(&stored["ssn"]));
        } else {
            assert_eq!(stored, document);
        }
        assert_eq!(Person::find(position).await?.unwrap().profile.unwrap().0, document);
    }
    Ok(())
}

async fn a_strict_column_needs_its_keys() -> laravel::Result<()> {
    create_tables().await?;
    let contact = Contact {
        phone: None,
        city: "York".into(),
        address: Address {
            street: "1 Low Street".into(),
            country: "GB".into(),
        },
    };
    create!(Person {
        id: 1,
        contact: secret(&contact)
    })
    .await?;
    let person = Person::find(1).await?.unwrap();
    assert_eq!(person.contact.unwrap().0, contact);
    let whole = stored(1, "contact").await?;
    assert!(whole["phone"].is_null() && is_ciphertext(&whole["address"]["street"]));

    for (path, missing) in [
        ("phone", "phone"),
        ("address", "address.street"),
        // It isn't encrypted, so it's the type that asks for it.
        ("city", "city"),
    ] {
        let mut document = whole.clone();
        document.as_object_mut().unwrap().remove(path);
        store(1, "contact", &document).await?;
        let error = printed(&Person::find(1).await.unwrap_err());
        let is_named = error.contains(&format!("has no `{missing}`")) != (path == "city");
        assert!(is_named && error.contains(&format!("`{missing}`")), "{error}");
    }
    for document in [json!({}), json!({ "phone": null, "address": {} }), Value::Null] {
        store(1, "contact", &document).await?;
        let error = printed(&Person::find(1).await.unwrap_err());
        assert!(error.contains("the column is `strict`"), "{error}");
    }
    Ok(())
}

async fn a_nullable_column_keeps_null() -> laravel::Result<()> {
    create_tables().await?;
    create!(Person {
        id: 1,
        profile: secret(None::<Value>),
        settings: None
    })
    .await?;
    let mut person = Person::find(1).await?.unwrap();
    assert!(person.profile.is_none() && person.settings.is_none());
    let nulls = db::table("people")
        .filter(col("profile").is_null())
        .filter(col("settings").is_null());
    assert_eq!(nulls.count().await?, 1);

    update!(person {
        profile: secret(json!({ "ssn": "a" }))
    })
    .await?;
    assert_eq!(
        Person::find(1).await?.unwrap().profile.unwrap().0,
        json!({ "ssn": "a" })
    );
    update!(person { profile: None }).await?;
    assert!(Person::find(1).await?.unwrap().profile.is_none());
    Ok(())
}

fn settings() -> Settings {
    Settings {
        theme: "dark".into(),
        zoom: 1.25,
        limits: BTreeMap::from([("day".into(), u64::MAX)]),
    }
}

async fn a_whole_document_is_one_ciphertext() -> laravel::Result<()> {
    create_tables().await?;
    // A column that can't be NULL takes the value itself, or a `Json` of it.
    let member = create!(Member {
        id: 1,
        email: "rob@example.com",
        settings: Json(settings())
    })
    .await?;
    assert_eq!(member.settings.0, settings());
    let text: String = db::table("members").value(col("settings")).await?.unwrap();
    let place = Place {
        table: "members",
        column: "settings",
    };
    let opened = key_ring()?.open(place, b"", &text).unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&opened.bytes)?,
        serde_json::to_value(settings())?
    );

    let mut member = Member::find(1).await?.unwrap();
    assert_eq!(member.settings.theme, "dark");
    update!(member {
        settings: Json(Settings::default())
    })
    .await?;
    assert_eq!(Member::find(1).await?.unwrap().settings.0, Settings::default());

    let person = create!(Person {
        settings: secret(settings())
    })
    .await?;
    assert_eq!(person.settings.unwrap().0, settings());
    Ok(())
}

async fn a_document_that_json_can_not_hold_is_refused() -> laravel::Result<()> {
    create_tables().await?;
    let mut settings = settings();
    settings.zoom = f64::NAN;
    let whole = create!(Person {
        settings: secret(&settings)
    })
    .await
    .unwrap_err();
    let leaves = create!(Person {
        open_settings: secret(&settings)
    })
    .await
    .unwrap_err();
    for (error, column) in [(whole, "settings"), (leaves, "open_settings")] {
        let error = printed(&error);
        assert!(error.contains(&format!("can't save `Person.{column}`")), "{error}");
        assert!(error.contains("a value isn't f64"), "{error}");
    }

    // Serde writes any depth, but doesn't read more than 128 levels.
    let deep = |levels: usize| (1..levels).fold(json!(1), |value, _| json!([value]));
    let error = create!(Person {
        profile: secret(json!({ "theme": deep(200) }))
    })
    .await
    .unwrap_err();
    let error = printed(&error);
    assert!(
        error.contains("can't save `Person.profile`") && error.contains("it has more than 127 levels"),
        "{error}"
    );
    assert_eq!(db::table("people").count().await?, 0);
    // That's what text columns can hold. The `json` type of MySQL takes 100 levels, and that of MariaDB 31.
    let document = json!({ "theme": deep(127) });
    let form = create!(Form {
        sealed: secret(&document)
    })
    .await?;
    assert_eq!(form.sealed.unwrap().open()?.0, document);
    create!(Person {
        profile: secret(json!({ "theme": deep(31) }))
    })
    .await?;
    Ok(())
}

async fn a_document_that_does_not_fit_is_named() -> laravel::Result<()> {
    create_tables().await?;
    let place = Place {
        table: "people",
        column: "settings",
    };
    for (id, bytes, reason) in [
        (1, &br#"{"theme":"271828"}"#[..], "the field `zoom` is missing"),
        (2, br#"{"theme":"a","zoom":"271828"}"#, "a value isn't f64"),
        (3, br#"{"theme":"271828"#, "it can't be read as this type"),
    ] {
        let text = key_ring()?.seal(place, b"", bytes).unwrap();
        db::table("people").insert(values! { id: id, settings: text }).await?;
        let error = Person::find(id).await.unwrap_err();
        let is_wrong_type = |cause: &(dyn std::error::Error + 'static)| {
            matches!(cause.downcast_ref(), Some(OpenError::WrongType { .. }))
        };
        assert!(error.chain().any(is_wrong_type), "{error:?}");
        let error = printed(&error);
        assert!(error.contains("Person.settings") && error.contains(reason), "{error}");
        assert!(!error.contains("271828"), "{error}");
    }
    Ok(())
}

/// PHP doesn't tell an empty object from an empty list.
async fn an_empty_object_from_php_is_read() -> laravel::Result<()> {
    create_tables().await?;
    db::table("people")
        .insert(values! { id: 1, profile: r#"{"contact":[],"visits":[[]],"codes":[]}"# })
        .await?;
    db::table("people").insert(values! { id: 2, profile: "[]" }).await?;
    let person = Person::find(1).await?.unwrap();
    assert_eq!(
        person.profile.unwrap().0,
        json!({ "contact": {}, "visits": [{}], "codes": [] })
    );
    assert_eq!(Person::find(2).await?.unwrap().profile.unwrap().0, json!({}));
    Ok(())
}

/// PHP's arrays have no difference between the position 2 and the key "2", and a list with a gap becomes an object.
async fn a_list_that_php_wrote_as_an_object_is_read() -> laravel::Result<()> {
    create_tables().await?;
    create!(Person {
        id: 1,
        profile: secret(json!({ "codes": [1, 2, 3], "visits": [{ "note": "a" }] }))
    })
    .await?;
    let mut document = stored(1, "profile").await?;
    document["codes"] = json!({ "2": document["codes"][2] });
    document["visits"] = json!({ "0": document["visits"][0] });
    store(1, "profile", &document).await?;
    let person = Person::find(1).await?.unwrap();
    let read = json!({ "codes": { "2": 3 }, "visits": { "0": { "note": "a" } } });
    assert_eq!(person.profile.unwrap().0, read);

    // And an object with the keys from "0" on becomes a list.
    create!(Person {
        id: 2,
        answers: secret(json!({ "numbered": { "0": "a" } }))
    })
    .await?;
    let mut document = stored(2, "answers").await?;
    document["numbered"] = json!([document["numbered"]["0"]]);
    store(2, "answers", &document).await?;
    assert_eq!(
        Person::find(2).await?.unwrap().answers.unwrap().0,
        json!({ "numbered": ["a"] })
    );
    Ok(())
}

async fn every_way_to_write_encrypts_the_keys() -> laravel::Result<()> {
    create_tables().await?;
    let document = json!({ "ssn": "AB 12", "theme": "dark" });
    Person::insert([
        row!(Person {
            id: 1,
            profile: secret(&document),
            bound_profile: secret(&document).for_row(1)
        }),
        row!(Person {
            id: 2,
            profile: secret(&document),
            bound_profile: secret(&document).for_row(2)
        }),
    ])
    .await?;
    let change = json!({ "ssn": "CD 34", "theme": "light" });
    let second = Person::query().filter(Person::id.eq(2));
    update!(second {
        profile: secret(&change),
        bound_profile: secret(&change).for_row(2)
    })
    .await?;
    for (id, document) in [(1, &document), (2, &change)] {
        for column in ["profile", "bound_profile"] {
            let stored = stored(id, column).await?;
            assert!(is_ciphertext(&stored["ssn"]), "{stored}");
            assert_eq!(stored["theme"], document["theme"]);
        }
        let person = Person::find(id).await?.unwrap();
        assert_eq!(person.profile.unwrap().0, *document);
        assert_eq!(person.bound_profile.unwrap().open()?.0, *document);
    }
    Ok(())
}

async fn a_document_moves_with_its_row() -> laravel::Result<()> {
    create_tables().await?;
    let document = json!({ "ssn": "AB 12", "theme": "dark" });
    let mut person = create!(Person {
        id: 1,
        bound_profile: secret(&document)
    })
    .await?;
    db::transaction(async |_| update!(person { id: 2 }).await).await?;
    let person = Person::find(2).await?.unwrap();
    assert_eq!(person.bound_profile.unwrap().open()?.0, document);
    Ok(())
}

async fn a_document_of_a_previous_key_is_replaced_when_it_is_set() -> laravel::Result<()> {
    create_tables().await?;
    let previous = KeyRing::new(Suite::new(Arc::new(Boring), RootKey::parse(support::PREVIOUS_KEY)?), []);
    let place = Place {
        table: "people",
        column: "profile",
    };
    let mut document = json!({ "ssn": "AB 12", "age": 42, "theme": "dark" });
    create!(Person {
        id: 1,
        profile: secret(&document)
    })
    .await?;
    // One of its two values is still the old one.
    let mut old = stored(1, "profile").await?;
    let path = [JsonKey::Name("ssn")];
    let ssn = previous.seal_json_leaf(place, JsonPath(&path), b"", b"AB 12").unwrap();
    old["ssn"] = ssn.as_str().into();
    store(1, "profile", &old).await?;

    let mut person = Person::find(1).await?.unwrap();
    assert_eq!(person.profile.as_ref().unwrap().0, document);
    update!(person {
        profile: secret(&document)
    })
    .await?;
    let new = stored(1, "profile").await?;
    assert!(is_ciphertext(&new["ssn"]), "{new}");

    // An equal document stays as it is, and another one doesn't.
    update!(person {
        profile: secret(&document)
    })
    .await?;
    assert_eq!(stored(1, "profile").await?, new);
    document["theme"] = "light".into();
    update!(person {
        profile: secret(&document)
    })
    .await?;
    assert_eq!(stored(1, "profile").await?["theme"], "light");
    Ok(())
}

async fn damaged_keys_are_named() -> laravel::Result<()> {
    create_tables().await?;
    let document = json!({ "ssn": "AB 12", "age": 42 });
    create!(Person {
        id: 1,
        profile: secret(&document),
        bound_profile: secret(&document)
    })
    .await?;
    // A value of another key belongs to the same row, so that isn't the only place to look.
    let mut moved = stored(1, "bound_profile").await?;
    moved["ssn"] = moved["age"].clone();
    store(1, "bound_profile", &moved).await?;
    let person = Person::find(1).await?.unwrap();
    let error = printed(&person.bound_profile.unwrap().open().unwrap_err());
    assert!(
        error.contains("its key `ssn` opens only at its own place in the document and with the `id`"),
        "{error}"
    );
    // The row isn't to blame if the value of a bound column is damaged.
    let mut damaged = stored(1, "bound_profile").await?;
    damaged["ssn"] = "nacl:AAAA".into();
    store(1, "bound_profile", &damaged).await?;
    let error = Person::find(1)
        .await?
        .unwrap()
        .bound_profile
        .unwrap()
        .open()
        .unwrap_err();
    assert!(printed(&error).contains("its key `ssn`"), "{error:?}");
    assert!(
        error
            .chain()
            .any(|cause| cause.downcast_ref() == Some(&OpenError::Damaged))
    );

    let whole = stored(1, "profile").await?;
    for (value, expected) in [
        (json!("AB 12"), OpenError::NotCiphertext),
        (json!(271_828), OpenError::NotCiphertext),
        (json!("nacl:AAAA"), OpenError::Damaged),
        (whole["age"].clone(), OpenError::NotAuthentic),
    ] {
        let mut document = whole.clone();
        document["ssn"] = value;
        store(1, "profile", &document).await?;
        let error = Person::find(1).await.unwrap_err();
        assert!(
            error.chain().any(|cause| cause.downcast_ref() == Some(&expected)),
            "{error:?}"
        );
        let error = printed(&error);
        assert!(
            error.contains("Person.profile") && error.contains("its key `ssn`"),
            "{error}"
        );
        assert!(!error.contains("AB 12") && !error.contains("271828"), "{error}");
    }
    Ok(())
}

async fn other_columns_keep_their_indexes() -> laravel::Result<()> {
    create_tables().await?;
    let mut member = create!(Member {
        id: 1,
        email: "rob@example.com",
        settings: Json(settings())
    })
    .await?;
    let rows = support::index_rows().await?;
    update!(member {
        settings: Json(Settings::default())
    })
    .await?;
    assert_eq!(support::index_rows().await?, rows);
    sync(&member).await?;
    assert_eq!(support::index_rows().await?, rows);
    let found = Member::query()
        .filter(Member::email_index.matches("rob@example.com").await?)
        .first()
        .await?;
    assert_eq!(found.unwrap().settings.0, Settings::default());
    Ok(())
}

/// While a table is on its way to encryption, a document can have both.
async fn plaintext_is_read_key_by_key() -> laravel::Result<()> {
    create_tables().await?;
    let document = json!({ "ssn": "AB 12", "age": 42, "weight": 71.5, "smoker": true, "theme": "dark" });
    create!(Person {
        id: 1,
        profile: secret(&document),
        bound_profile: secret(&document)
    })
    .await?;
    for column in ["profile", "bound_profile"] {
        let mut mixed = stored(1, column).await?;
        mixed["ssn"] = document["ssn"].clone();
        mixed["smoker"] = document["smoker"].clone();
        store(1, column, &mixed).await?;
    }
    db::table("people")
        .insert(
            db::Values::new()
                .set("id", 2)
                .set("profile", document.to_string())
                .set("bound_profile", document.to_string()),
        )
        .await?;
    for id in [1, 2] {
        let mut person = Person::find(id).await?.unwrap();
        assert_eq!(person.profile.as_ref().unwrap().0, document);
        assert_eq!(person.bound_profile.as_ref().unwrap().open()?.0, document);

        // Setting the same document encrypts all of it.
        db::transaction(async |_| {
            update!(person {
                profile: secret(&document),
                bound_profile: secret(&document)
            })
            .await
        })
        .await?;
        for column in ["profile", "bound_profile"] {
            let stored = stored(id, column).await?;
            for key in ["ssn", "age", "weight", "smoker"] {
                assert!(is_ciphertext(&stored[key]), "{column}: {stored}");
            }
        }
        let person = Person::find(id).await?.unwrap();
        assert_eq!(person.bound_profile.unwrap().open()?.0, document);
    }

    // PHP writes an empty object like an empty list. A browser leaves out `.0`.
    store(1, "profile", &json!({ "ssn": "AB 12", "contact": [] })).await?;
    store(1, "open_settings", &json!({ "theme": "dark", "zoom": 2, "limits": {} })).await?;
    let mut person = Person::find(1).await?.unwrap();
    let profile = person.profile.as_ref().unwrap().0.clone();
    assert_eq!(profile, json!({ "ssn": "AB 12", "contact": {} }));
    let settings = person.open_settings.as_ref().unwrap().0.clone();
    assert!(settings.zoom > 1.9);
    update!(person {
        profile: secret(profile),
        open_settings: secret(settings)
    })
    .await?;
    assert!(is_ciphertext(&stored(1, "profile").await?["ssn"]));
    assert!(is_ciphertext(&stored(1, "open_settings").await?["zoom"]));

    // What can't be encrypted doesn't keep the rest of the row from being read.
    db::table("forms")
        .insert(values! { id: 1, sealed: r#"{"ssn":5}"# })
        .await?;
    let form = Form::find(1).await?.unwrap();
    let error = printed(&form.sealed.unwrap().open().unwrap_err());
    assert!(error.contains("`ssn` can't be encrypted as `text`"), "{error}");

    // A value of another type is no plaintext of this column.
    let mut wrong = document.clone();
    wrong["age"] = "42".into();
    store(1, "profile", &wrong).await?;
    let error = printed(&Person::find(1).await.unwrap_err());
    assert!(error.contains("`age`"), "{error}");
    // And one of another row is no plaintext either.
    let other = stored(1, "bound_profile").await?;
    let mut mixed = document.clone();
    mixed["ssn"] = other["ssn"].clone();
    store(2, "bound_profile", &mixed).await?;
    let error = match Person::find(2).await {
        Ok(person) => person.unwrap().bound_profile.unwrap().open().unwrap_err(),
        Err(error) => error,
    };
    assert!(
        error
            .chain()
            .any(|cause| cause.downcast_ref() == Some(&OpenError::NotAuthentic)),
        "{error:?}"
    );
    Ok(())
}

/// What `EncryptedRow` makes of lists. Its map names each position.
const LISTS_FROM_PHP: &str = r#"{"answers":[{"text":"nacl:scp_6xL9mvmdDKHpZATcAhW98c11nLqv-qlI2HV1g4HXB2ulrjR5xhoy4Q==","score":"nacl:Gmu2046rRub3_M8Pz5YDJyd4nKDJY4-Edw_uof-Tfe9Zc3A9Taec3rTn-fpfbjmb","at":"x"},{"text":"nacl:aszvOiMVTK8F56Fndq_BkIo_GHx_ODuSulSPKgL8Qx7jmUOxvG0GbTE="},{"text":"nacl:WZCn0xswR-CR7VvJU0aKMYH0FYWM0alcTPuhpaM8kPEX1bkKSxA4hqw=","score":"nacl:EuvchP4Wv2HU-kwiLhnhsVExwgyr89VAHj0B3Pnjt3cNn0smEPMVl2qSXLsKLETX"}],"notes":[["nacl:81DhNYwP6pxPeY614adCMIRnrR5rh5q5d4qXdvZieLg_vMBo9TaotvU=","nacl:m3-XBRljidG4qw4Bi6b5knINn-H0SZL0jJitwanz1QB5Q3meEnQZVqo="],[],["nacl:nC2sOpX-fNoZfCzkI2MYvd6lCW-LjByTj5yglU5zBm3TmjJvrW-ERHU="]]}"#;

/// The same for a float that JSON doesn't have.
const INFINITY_FROM_PHP: &str =
    r#"{"zoom":"nacl:RYpOjtf6aqt9menuwkPcFTTu189iS8339nA_uF5I6Q6gL2D1NUeCs2gBDxeYHRv5","theme":"dark","limits":[]}"#;

/// Documents of [`Tagged`], whose map has the position as a text.
const TAGGED_FROM_PHP: [&str; 2] = [
    r#"{"name":"nacl:9Z7QWCo5C9Swy3dBlT0UXTX17nxtItbiVJKVhL7I2xs67AF9T-V-BZE=","tags":[]}"#,
    r#"{"name":"nacl:hqOVN9MytxQTzPZPAb4CXYSKASbzP6FYB6lu4O02WCq7Xeu0AiDdthw=","tags":["nacl:VzyHMj9LcCryYSj4EDkvr7tkDZcdVMeq-s9JYL2_NJh0LSW3KdEdzzM="]}"#,
];

async fn a_list_from_php_is_read_at_each_position() -> laravel::Result<()> {
    create_tables().await?;
    db::table("people")
        .insert(values! { id: 1, answers: LISTS_FROM_PHP })
        .await?;
    assert_eq!(
        Person::find(1).await?.unwrap().answers.unwrap().0,
        json!({
            "answers": [
                { "text": " a\n", "score": 9_007_199_254_740_993_i64, "at": "x" },
                { "text": "b" },
                { "text": "c", "score": -3 },
            ],
            "notes": [["d", "e"], [], ["f"]],
        })
    );

    store(1, "answers", &json!({ "answers": [[], []] })).await?;
    assert_eq!(
        Person::find(1).await?.unwrap().answers.unwrap().0,
        json!({ "answers": [{}, {}] })
    );

    db::table("people")
        .insert(values! { id: 2, open_settings: INFINITY_FROM_PHP })
        .await?;
    let error = printed(&Person::find(2).await.unwrap_err());
    assert!(error.contains("its key `zoom`"), "{error}");
    Ok(())
}

async fn a_quoted_position_can_stand_for_a_list() -> laravel::Result<()> {
    create_tables().await?;
    for (id, (document, tags)) in (1..).zip(TAGGED_FROM_PHP.into_iter().zip([vec![], vec!["b".to_owned()]])) {
        db::table("forms").insert(values! { id: id, tagged: document }).await?;
        let mut form = Form::find(id).await?.unwrap();
        let tagged = Tagged { name: "a".into(), tags };
        assert_eq!(form.tagged.as_ref().unwrap().0, tagged);

        let new = Tagged {
            name: "c".into(),
            ..tagged
        };
        update!(form { tagged: secret(&new) }).await?;
        assert_eq!(Form::find(id).await?.unwrap().tagged.unwrap().0, new);
    }

    // Without a type, it stays what it is.
    db::table("people")
        .insert(values! { id: 1, answers: r#"{"numbered":[]}"# })
        .await?;
    assert_eq!(
        Person::find(1).await?.unwrap().answers.unwrap().0,
        json!({ "numbered": [] })
    );
    Ok(())
}

async fn a_type_that_can_not_read_the_document_again_is_refused() -> laravel::Result<()> {
    create_tables().await?;
    // `= float` gives back `5.0`, and an integer doesn't take that.
    let error = create!(Form {
        rating: secret(Rating { stars: 5 })
    })
    .await
    .unwrap_err();
    let error = printed(&error);
    assert!(
        error.contains("Form.rating") && error.contains("its type couldn't read it again"),
        "{error}"
    );
    assert_eq!(db::table("forms").count().await?, 0);
    Ok(())
}

async fn a_strict_column_needs_its_positions() -> laravel::Result<()> {
    create_tables().await?;
    for document in [
        json!({ "first": ["a"], "nested": [{ "name": "b" }], "answers": [] }),
        json!({ "first": ["a"], "nested": [{ "name": null }], "answers": [{ "text": "c" }, { "text": "d" }] }),
    ] {
        let form = create!(Form {
            complete: secret(&document)
        })
        .await?;
        assert_eq!(form.complete.unwrap().0, document);
    }

    for (document, missing) in [
        (
            json!({ "first": [], "nested": [{ "name": "b" }], "answers": [] }),
            "first[0]",
        ),
        (json!({ "first": ["a"], "nested": [], "answers": [] }), "nested[0].name"),
        (
            json!({ "first": ["a"], "nested": [{}], "answers": [] }),
            "nested[0].name",
        ),
        (
            json!({ "first": ["a"], "nested": [{ "name": "b" }] }),
            "answers[*].text",
        ),
        (
            json!({ "first": ["a"], "nested": [{ "name": "b" }], "answers": [{ "text": "c" }, {}] }),
            "answers[*].text",
        ),
    ] {
        let error = create!(Form {
            complete: secret(&document)
        })
        .await
        .unwrap_err();
        let error = printed(&error);
        assert!(
            error.contains(&format!("the document has no `{missing}`")),
            "{document}: {error}"
        );
    }
    Ok(())
}

async fn a_sealed_document_fails_only_when_it_is_opened() -> laravel::Result<()> {
    create_tables().await?;
    for (id, document) in (1..).zip([
        r#"{"ssn":null,"new_key":1}"#,
        r#"{"ssn":"271828"}"#,
        r#"{"ssn":"#,
        "5",
        "",
    ]) {
        db::table("forms").insert(values! { id: id, sealed: document }).await?;
    }

    let forms = Form::query().order_by(Form::id).get().await?;
    assert_eq!(forms.len(), 5);
    for mut form in forms {
        let error = printed(&form.sealed.as_ref().unwrap().open().unwrap_err());
        assert!(error.contains("Form.sealed") && !error.contains("271828"), "{error}");

        // Setting it is the way out.
        update!(form {
            sealed: secret(json!({ "ssn": "a" }))
        })
        .await?;
        let form = Form::find(form.id).await?.unwrap();
        assert_eq!(form.sealed.unwrap().open()?.0, json!({ "ssn": "a" }));
    }
    Ok(())
}

async fn an_equal_document_keeps_its_ciphertext() -> laravel::Result<()> {
    create_tables().await?;
    let limits = |last: f64| {
        let limits = (0..20).map(|number| (format!("limit {number}"), f64::from(number)));
        Limited {
            ssn: "AB 12".into(),
            limits: limits.chain([("last".to_owned(), last)]).collect(),
        }
    };
    let ciphertext = async || -> laravel::Result<Value> {
        let document: Json<Value> = db::table("forms").value(col("limited")).await?.unwrap();
        Ok(document["ssn"].clone())
    };
    create!(Form {
        id: 1,
        limited: secret(limits(0.5))
    })
    .await?;
    let first = ciphertext().await?;

    // Each `HashMap` has an order of its own, and some databases have another one.
    let mut form = Form::find(1).await?.unwrap();
    update!(form {
        limited: secret(limits(0.5))
    })
    .await?;
    assert_eq!(ciphertext().await?, first);
    // A clear key has changed.
    update!(form {
        limited: secret(limits(1.5))
    })
    .await?;
    assert_ne!(ciphertext().await?, first);
    assert_eq!(Form::find(1).await?.unwrap().limited.unwrap().0, limits(1.5));

    let document = json!({ "ssn": "a", "theme": "dark", "age": 1 });
    create!(Person {
        id: 1,
        profile: secret(&document)
    })
    .await?;
    let first = stored(1, "profile").await?;
    let mut person = Person::find(1).await?.unwrap();
    update!(person {
        profile: secret(json!({ "age": 1, "theme": "dark", "ssn": "a" }))
    })
    .await?;
    assert_eq!(stored(1, "profile").await?, first);
    // PHP and JSON tell these apart.
    update!(person {
        profile: secret(json!({ "ssn": "a", "theme": "dark", "age": null }))
    })
    .await?;
    assert_ne!(stored(1, "profile").await?["ssn"], first["ssn"]);
    Ok(())
}

async fn every_float_is_read_as_it_was_saved() -> laravel::Result<()> {
    create_tables().await?;
    for zoom in [123_456_789.123_456_79, 0.1, 5e-324, f64::MAX, -1.0 / 3.0] {
        let settings = Settings {
            zoom,
            ..Settings::default()
        };
        let person = create!(Person {
            settings: secret(&settings),
            open_settings: secret(&settings),
        })
        .await?;
        let person = Person::find(person.id).await?.unwrap();
        assert_eq!(person.settings.unwrap().0, settings);
        assert_eq!(person.open_settings.unwrap().0, settings);

        // In a text column, because MySQL's `json` type rounds the first of them.
        let form = create!(Form {
            sealed: secret(json!({ "theme": zoom }))
        })
        .await?;
        let form = Form::find(form.id).await?.unwrap();
        assert_eq!(form.sealed.unwrap().open()?.0, json!({ "theme": zoom }));
    }
    Ok(())
}

async fn an_error_has_no_value_from_the_document() -> laravel::Result<()> {
    create_tables().await?;
    for phone in ["271828", "2718281", "27182818", "271828182"] {
        let caller = Caller {
            phone: Some(Phone(phone.to_owned())),
            ..Caller::default()
        };
        let error = create!(Form {
            caller: secret(&caller)
        })
        .await
        .unwrap_err();
        let error = printed(&error);
        assert!(error.contains("its type couldn't read it again"), "{error}");
        assert!(!error.contains("271828"), "{error}");
    }

    let caller = Caller {
        phone: None,
        calls: BTreeMap::from([((27, 18), 28)]),
    };
    let error = printed(
        &create!(Form {
            caller: secret(&caller)
        })
        .await
        .unwrap_err(),
    );
    assert!(
        error.contains("it can't be written as JSON: key must be a string"),
        "{error}"
    );
    assert_eq!(db::table("forms").count().await?, 0);
    Ok(())
}

async fn keys_can_have_any_name() -> laravel::Result<()> {
    create_tables().await?;
    let document = json!({ "type": " a\n", "contact": { "home-phone": "b", "a.b": "c" }, "größe": 180 });
    create!(Form {
        id: 1,
        named: secret(&document)
    })
    .await?;
    let stored: Json<Value> = db::table("forms").value(col("named")).await?.unwrap();
    for path in ["/type", "/contact/home-phone", "/größe"] {
        assert!(is_ciphertext(stored.pointer(path).unwrap()), "{path}: {}", stored.0);
    }
    assert_eq!(stored["contact"]["a.b"], "c");
    assert_eq!(Form::find(1).await?.unwrap().named.unwrap().0, document);
    Ok(())
}

#[derive(Fill)]
#[fills(Member)]
struct NewMember {
    id: i64,
    email: String,
    settings: Json<Settings>,
}

async fn every_way_to_fill_a_document_works() -> laravel::Result<()> {
    create_tables().await?;
    let document = json!({ "ssn": "a" });
    for (id, document) in [(1, Some(document.clone())), (2, None)] {
        let in_json = document.clone().map(Json);
        let person = create!(Person {
            id: id,
            profile: secret(&document),
            bound_profile: secret(&in_json),
        })
        .await?;
        assert_eq!(person.profile.map(|profile| profile.0.clone()), document);
        let bound = person.bound_profile.map(|profile| profile.open()).transpose()?;
        assert_eq!(bound, in_json);
    }

    let settings = Json(settings());
    let new = NewMember {
        id: 1,
        email: "rob@example.com".into(),
        settings: settings.clone(),
    };
    let filled = create!(Member { ..&new }).await?;
    let given = create!(Member {
        id: 2,
        email: "ann@example.com",
        settings: &settings
    })
    .await?;
    for member in [filled, given] {
        assert_eq!(*member.settings, settings);
    }
    Ok(())
}
