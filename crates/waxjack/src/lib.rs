//! Searchable encrypted columns for Laravel for Rust models, a Rust alternative to CipherSweet.
//!
//! The database holds ciphertexts, your code works with plain values, and a keyed hash beside each value finds rows by
//! exact match:
//!
//! ```
//! use laravel::db;
//! use laravel::model::{create, model};
//! use laravel_waxjack::{Ciphered, Waxjack};
//!
//! #[model(hooks)]
//! #[derive(Waxjack)]
//! pub struct Customer {
//!     pub id: i64,
//!     pub name: String,
//!     #[serde(skip)]
//!     #[blind_index(email_index(lowercase))]
//!     pub email: Ciphered<String, CustomerEmail>,
//! }
//!
//! # async fn example() -> laravel::Result<()> {
//! db::transaction(async |_| create!(Customer { name: "Ann Lee", email: "ann@example.com" }).await).await?;
//!
//! let customer = Customer::email_index.first(Customer::query(), "Ann@example.com").await?;
//! # Ok(())
//! # }
//! ```
//!
//! **This is a beta.** The API can change, and there has been no outside review of the cryptography.
//!
//! # Install
//!
//! ```sh
//! cargo add laravel-waxjack
//! laravel waxjack:generate-key
//! ```
//!
//! Between the two, register [`WaxjackServiceProvider`]. The key goes into `.env` as `WAXJACK_KEY`. Without it, nothing
//! that it encrypted can be read again. [`blind_indexes`] makes the table for searches.
//!
//! The application chooses its database with a feature of `laravel-rust`. The features of this crate only pass that on.
//!
//! # Where things are
//!
//! This is the reference. The [guide](https://github.com/UpdevUK/laravel-waxjack/blob/main/docs/guide.md) shows how
//! to do each thing, and there is a page for those who [come from
//! PHP](https://github.com/UpdevUK/laravel-waxjack/blob/main/docs/from-php.md).
//!
//! | To | see |
//! |---|---|
//! | register the package | [`WaxjackServiceProvider`] |
//! | make or replace a key, and change a setting | [`WaxjackConfig`] |
//! | create the table for blind indexes | [`blind_indexes`] |
//! | encrypt columns of a model, and tables that have rows | [`derive@Waxjack`] |
//! | read values | [`Ciphered`], [`Sealed`] |
//! | write values that can be NULL | [`secret()`] |
//! | search | [`BlindIndex`] |
//! | validate | [`EncryptedUnique`], [`EncryptedExists`] |
//! | write blind indexes after a query | [`sync()`] |
//! | have the database refuse plaintext | [`is_ciphertext`] |
//! | take keys from elsewhere | [`KeyProvider`] |
//! | give each tenant its own key | [`for_tenant`] |

mod bound;
mod column;
mod commands;
mod config;
mod covered;
mod fill;
mod index;
mod json;
mod keys;
mod lookup;
mod model;
mod plaintext;
mod provider;
mod reader;
mod rules;
mod schema;
mod search;
mod slow;
mod source;
mod stored;
mod sync;
mod tenant;
mod transaction;
mod upkeep;
mod value;

// The test helpers are shared with the integration tests, which know this crate by its name.
#[cfg(all(test, feature = "database-sqlite"))]
extern crate self as laravel_waxjack;

#[cfg(all(test, feature = "database-sqlite"))]
#[path = "../tests/support/mod.rs"]
mod support;

/// Keys, ciphers and blind index hashes, for key providers and backends of the application's own.
pub use laravel_waxjack_engine as engine;

/// Makes the encrypted columns of a model work. Put it under `#[model(hooks)]`.
///
/// ```
/// use laravel::model::model;
/// use laravel_waxjack::{Ciphered, Waxjack};
///
/// #[model(hooks)]
/// #[derive(Waxjack)]
/// pub struct User {
///     pub id: i64,
///     pub name: String,
///     #[serde(skip)]
///     #[blind_index(email_index(lowercase))]
///     pub email: Ciphered<String, UserEmail>,
///     #[serde(skip)]
///     pub phone: Option<Ciphered<String, UserPhone>>,
/// }
/// ```
///
/// It declares a type for each encrypted column, here `UserEmail` and `UserPhone`. You choose the names. Write
/// [`Ciphered`] or [`Sealed`] out in the model, not another name for them, so that the derive sees it.
///
/// Every encrypted column needs `#[serde(skip)]`, because its value must not get into a page by accident. In the
/// database it's a text column. A nullable one is set with [`secret`](secret()).
///
/// Whatever is written through the model is encrypted: `create!`, `update!`, `insert`, `upsert`, factories and fill
/// structs. The untyped query builder and `update_values` write what they are given. [`is_ciphertext`] lets the database
/// refuse plaintext.
///
/// It also implements the model's `Hooks`, so a `create!` that forgets a column fails when it runs and not when it's
/// compiled.
///
/// # Blind indexes
///
/// `#[blind_index(email_index)]` makes a column searchable. Each index has a name and stores a keyed hash of the value in
/// the [index table](blind_indexes). A NULL has no hash. The model gets a constant with the name of the index, and
/// [`BlindIndex`] says how to search with it:
///
/// ```
/// # use laravel::model::model;
/// # use laravel_waxjack::{Ciphered, Waxjack};
/// # #[model(hooks)]
/// # #[derive(Waxjack)]
/// # pub struct User { pub id: i64, #[serde(skip)] #[blind_index(email_index)] pub email: Ciphered<String, UserEmail> }
/// # async fn search() -> laravel::Result<()> {
/// let user = User::email_index.first(User::query(), "rob@example.com").await?;
/// # Ok(())
/// # }
/// ```
///
/// To check the input of a request against the column, there are the validation rules [`EncryptedUnique`] and
/// [`EncryptedExists`].
///
/// Everything else about an index goes into parentheses after its name, as in
/// `#[blind_index(email_index(lowercase, bits = 128))]`. Before hashing, a value can go through steps, so that a search
/// finds other spellings too. They run in the given order:
///
/// | Step | Keeps |
/// | --- | --- |
/// | `lowercase` | the value with the letters A to Z in lower case |
/// | `alpha`, `alphanumeric`, `digits_only` | only these characters of ASCII |
/// | `first_character` | the first byte |
/// | `last_four_digits` | the last four digits, with zeros in front if there are fewer |
/// | `with = path::to::function` | what a `fn(&[u8]) -> Vec<u8>` returns |
///
/// The function gets the bytes of a text as they are. An integer or a float comes as 8 bytes, the lowest first, and a
/// boolean as one byte, 1 for `false` and 2 for `true`:
///
/// ```
/// fn decade(age: &[u8]) -> Vec<u8> {
///     let age = i64::from_le_bytes(age.try_into().expect("an integer has 8 bytes"));
///
///     (age / 10).to_le_bytes().to_vec()
/// }
/// # assert_eq!(decade(&42_i64.to_le_bytes()), 4_i64.to_le_bytes());
/// ```
///
/// More options:
///
/// - `bits = 32`: the size of the hash from 1 to 512, 256 if you leave it out. Take a multiple of 8, because the bits
///   after the last whole byte can always be zero. Rows with equal values always have equal hashes. With few bits other
///   values share them too, which tells less to someone who reads the database, and a search has to
///   [check what it finds](BlindIndex#when-matches-doesnt-compile).
/// - `fast`: a quick hash, for values that can't be guessed, such as long random tokens. The slow one makes it take long
///   to try out many values with a stolen key. It doesn't protect a column with few possible values, such as the last
///   four digits of a number.
/// - `cost(opslimit = 6, memlimit = 67_108_864)`: a slower hash than the default of 4 passes over 32 MiB. For the `fips`
///   backend it's `cost(iterations = 100_000)`, and the default is 50,000 rounds. A lower number has no effect.
/// - `name = "email_index"`: the name in the index table. The hash depends on it, so set it when you rename the index.
///
/// If you change the steps or options of an index, the index rows from before have to be computed again, for example
/// with [`sync()`]. Until then a search can miss rows, or find some by the old steps. An index row says what the index
/// looked like when it was made. What a function in `with` or `pack` does isn't a part of that, unless the function gets
/// another name.
///
/// The index rows follow `create!`, `update!` and `delete` of a model. Other writes leave the index as it is: `insert`,
/// `upsert`, `update_values`, an update or a delete with a query, and everything that is saved `quietly`,
/// `without_events` or while events are faked, as seeders and tests often do. The database itself also deletes rows,
/// through a foreign key with `cascade_on_delete`. [`sync()`] brings the index up to date, and says what to do about rows
/// that are gone.
///
/// Two models can have the same table. A save or a delete through one of them only changes its own index rows. They are
/// those of the other one too if both have the same morph name and declare the same indexes, as in
/// `#[model(table = "users", morph = "user", hooks)]`. The morph name is also what polymorphic relations store, so change
/// it there too if a model gets another one. Then run `waxjack:encrypt` with `--prune-morph`. It makes the index rows
/// under the new name and deletes the old ones, and until then a search can miss rows.
///
/// A create, an update of an indexed value and a delete must be inside a transaction:
///
/// ```no_run
/// # use laravel::model::{create, model};
/// # use laravel_waxjack::{Ciphered, Waxjack};
/// # #[model(hooks)]
/// # #[derive(Waxjack)]
/// # pub struct User { pub id: i64, #[serde(skip)] #[blind_index(email_index)] pub email: Ciphered<String, UserEmail> }
/// use laravel::db;
///
/// # async fn register() -> laravel::Result<()> {
/// let user = db::transaction(async |_| create!(User { email: "rob@example.com" }).await).await?;
/// # Ok(())
/// # }
/// ```
///
/// Outside one it fails, and nothing is saved or deleted. Otherwise a browser that disconnects could leave a row that no
/// search finds, or the hashes of a deleted one. See [`WaxjackConfig::require_transaction`].
///
/// # Blind indexes over several columns
///
/// On the model, `columns(..)` makes one index of several columns. A search for all the values together finds less than
/// a search for each of them would, and tells less about the rows. The columns can have steps of their own, and one of
/// them must be encrypted:
///
/// ```
/// # use laravel::model::model;
/// # use laravel_waxjack::{Ciphered, Waxjack};
/// #[model(hooks)]
/// #[derive(Waxjack)]
/// #[blind_index(name_and_town(columns(last_name(lowercase), town), bits = 64))]
/// pub struct Patient {
///     pub id: i64,
///     #[serde(skip)]
///     pub last_name: Option<Ciphered<String, PatientLastName>>,
///     pub town: String,
/// }
/// ```
///
/// Every row has such an index, because NULL is one of the values. It can cover text, bytes, integers, booleans, dates,
/// UUIDs, ULIDs and [enums](IndexedEnum). An update of any of its columns needs a transaction, also of one that isn't
/// encrypted. If you change the name or the type of a column that isn't encrypted, run [`sync()`] for all rows, because
/// the index depends on both.
///
/// The columns are joined as in PHP. For another way there is `pack = path::to::function`, a [`Pack`](engine::Pack)
/// function that takes them all. An index row that PHP wrote is found if PHP's model had the same values of the same
/// types. That isn't always so for columns that aren't encrypted, and then the row needs a [`sync()`] first:
///
/// - A boolean that PHP has read from MySQL or SQLite is 0 or 1 there. Here it's `false` or `true`.
/// - A date that has a cast in PHP gets a time when it's set, as in `1980-05-01 00:00:00`. Here it never has one.
/// - A column that PHP's `create` wasn't given is missing from the index. Here it has its default or NULL.
///
/// Floats, decimals and times can't be covered. PHP takes them as whatever text the server makes of them. PHP fails when
/// a step gets a NULL, and here NULL skips the steps.
///
/// # Binding values to their row
///
/// Encryption alone doesn't stop somebody who can write to the database from copying a ciphertext from one row to
/// another, where it opens as if it belonged there. A value that is bound to other columns, such as the key, opens only
/// together with the values that these columns had when it was encrypted:
///
/// ```
/// # use laravel::model::model;
/// # use laravel_waxjack::{Ciphered, Waxjack};
/// use laravel::str::Ulid;
///
/// #[model(hooks)]
/// #[derive(Waxjack)]
/// pub struct Patient {
///     pub id: Ulid,
///     pub clinic: String,
///     #[serde(skip)]
///     #[encrypted(bind = "id")]
///     pub name: Ciphered<String, PatientName>,
///     #[serde(skip)]
///     #[encrypted(bind(clinic, id))]
///     pub note: Option<Ciphered<String, PatientNote>>,
/// }
/// ```
///
/// `create!` and `update!` do the rest. If an update changes the clinic, it also encrypts the note again.
///
/// The model in memory can be out of date. So an update that changes the clinic or sets the note reads the row first and
/// locks it, which takes a transaction. A new name doesn't, because it depends on nothing but the key:
///
/// ```
/// # use laravel::db;
/// # use laravel::model::{model, update};
/// # use laravel_waxjack::{Ciphered, Waxjack, secret};
/// # #[model(hooks)]
/// # #[derive(Waxjack)]
/// # pub struct Patient {
/// #     pub id: i64,
/// #     pub clinic: String,
/// #     #[serde(skip)] #[encrypted(bind(clinic, id))] pub note: Option<Ciphered<String, PatientNote>>,
/// # }
/// # async fn change(mut patient: Patient) -> laravel::Result<()> {
/// db::transaction(async |_| update!(patient { note: secret("calm") }).await).await?;
/// # Ok(())
/// # }
/// ```
///
/// - The other columns can hold text, integers, booleans, dates, UUIDs, ULIDs and [enums](IndexedEnum), and they can't be
///   encrypted. A value can't be bound to a column that is NULL or empty.
/// - The database has to give back exactly what such a column was set to. A `char` column doesn't, because it adds or
///   removes spaces. UUIDs and ULIDs are bound in lower case, as Laravel makes them. If PHP has stored some in upper case,
///   use a `String` for the column.
/// - `create!` encrypts before the row exists. A key that the database counts up isn't known then, so use a `Ulid` or
///   `Uuid`, or give the row its key.
/// - A query for a few columns has to select the ones that a value is bound to as well.
/// - `insert`, `upsert` and updates with a query don't know the row, so they need [`Secret::for_row`].
/// - **An update with a query that changes one of the other columns leaves the encrypted value behind, and then it can't
///   be read any more.** The same goes for `increment` on such a column if the model is out of date. Load the models, and
///   set the column with `update!`. If it has happened, `waxjack:encrypt` [can repair it](#values-that-dont-open).
/// - If you change or remove a binding, the values from before can't be read any more. The same goes for adding one, but
///   then `laravel waxjack:encrypt Patient --from-unbound` [can repair them](#values-that-dont-open).
///
/// The binding is one of CipherSweet's, so PHP can read the values if its row is configured in the same way:
///
/// | Here, on the column `email` | In PHP |
/// | --- | --- |
/// | `bind = "id"` | `setAadSourceField('email', new AAD(['id'], ['table=patients;field=email']))` |
/// | `bind(clinic, id)` | the same with `['clinic', 'id']` |
/// | `aad = "context"` | the same with `[]`: the names of the table and the column, but not the row |
/// | `bind = "id", aad = "fields"` | `setAadSourceField('email', new AAD(['id']))` |
/// | `bind = "id", aad = "raw"` | `setAadSourceField('email', 'id')` |
/// | `literal = "v2", aad = "raw"` | `setAadSourceField('email', AAD::literal('v2'))` |
///
/// PHP also has settings for a whole row, and then **every** encrypted column needs the attribute here. With
/// `setAutoBindContext(true)` that is `aad = "context"`, with `setPrimaryKeyColumnName('id')` it's
/// `bind = "id", aad = "fields"`, and with both it's `bind = "id"`.
///
/// `bind` takes the names of fields, and `literal = "v2"` adds a fixed text to any form but `raw`. The names of the
/// columns are a part of the binding, except with `raw`. When you rename one, set the old name with
/// `bind(id = "old_id")`. For a boolean, the binding has 1 or 0, as PHP reads it from MySQL and SQLite. PHP can't bind
/// anything to a `false` that it has just set.
///
/// # JSON documents
///
/// A column can hold anything that Serde can write and read, inside a [`Json`](struct@laravel::db::Json). The whole document
/// becomes one ciphertext in a text column. That is the best choice if nothing outside the application reads the
/// document, because the database doesn't even tell which keys it has.
///
/// With `leaves(..)`, only these keys are encrypted, each by itself, and the rest stays readable. This is what PHP's
/// `EncryptedJsonField` stores, and the column can be a `json`, `jsonb` or text column:
///
/// ```
/// use laravel::db::Json;
/// # use laravel::model::{create, model};
/// # use laravel_waxjack::{Ciphered, Waxjack, secret};
/// use serde::{Deserialize, Serialize};
///
/// #[derive(Clone, PartialEq, Serialize, Deserialize)]
/// pub struct Profile {
///     pub ssn: String,
///     pub age: Option<i64>,
///     pub contact: Contact,
///     pub notes: Vec<String>,
/// }
///
/// #[derive(Clone, PartialEq, Serialize, Deserialize)]
/// pub struct Contact {
///     pub phone: String,
///     pub city: String,
/// }
///
/// #[model(hooks)]
/// #[derive(Waxjack)]
/// pub struct Patient {
///     pub id: i64,
///     #[serde(skip)]
///     #[encrypted(leaves(ssn, age = int, contact.phone, notes[*]), clear(contact.city))]
///     pub profile: Ciphered<Json<Profile>, PatientProfile>,
///     #[serde(skip)]
///     pub history: Option<Ciphered<Json<Vec<String>>, PatientHistory>>,
/// }
///
/// # async fn register(profile: Profile) -> laravel::Result<()> {
/// let patient = create!(Patient { profile: Json(profile), history: secret(vec!["Asthma".to_owned()]) }).await?;
/// assert_eq!(patient.profile.contact.city, "York");
/// # Ok(())
/// # }
/// ```
///
/// - `leaves` lists the keys to encrypt. One of them holds a text, unless it has `= int`, `= float` or `= bool`. `null`
///   stays `null`, and a value of another type is refused. Only `= float` takes an integer too, and gives back a float.
/// - `clear` lists the keys to store as they are, each with everything inside it. A document with a key that is in
///   neither list is refused, when it's written and when it's read, because otherwise a new field of the struct would be
///   stored in the clear and nobody would notice. PHP stores such a key in the clear.
/// - `tags[0].name` is a position in a list, and `tags[*].name` stands for all of them, except those that are listed by
///   their number. A value can't be read at another position, so change a list with `update!` and not with SQL. In PHP,
///   list every position that can occur and turn its strict mode off, as in `addJsonField('profile', $map, '', false)`.
/// - A key that isn't a Rust name goes into quotes, as in `"first-name"`. If it has a dot or brackets, it goes into
///   brackets too, as in `["home.phone"]`.
/// - A listed key can be missing. With `strict` the document needs all of `leaves`, as in PHP, where it's the default. An
///   element that `[*]` stands for can be missing either way.
/// - A JSON column has no blind index. Keep a value to search for in a column of its own.
/// - Fill the column with `Json(value)` or `secret(value)`. If a struct fills the model, its field is a `Json` too.
/// - Change an encrypted key with `update!` and the whole document. The arrow notation of the framework, as in
///   `update_values(values! { "profile->ssn": ssn })`, stores what it's given without encryption, so it's only for keys
///   in `clear`.
/// - If a new key goes into `leaves`, the documents that are there can't be read until they are written again. Until then,
///   put the column into `WAXJACK_PLAINTEXT_COLUMNS`. Don't move a key from `leaves` to `clear`: it would be read as
///   its ciphertext. Copy the documents to a new column instead, also to go from `leaves` to a whole document or back.
///
/// Serde ignores a field that the struct doesn't have, so `update!` with a whole document loses it. Put
/// `#[serde(deny_unknown_fields)]` on the struct to have such a document refused, or keep the rest of it in a
/// `#[serde(flatten)]` map. Updates of other columns and `waxjack:encrypt` leave the document as it is.
///
/// The database can still see how many elements a list has, which keys are `null`, and about how long a text is.
///
/// A text column holds documents of up to 127 levels. The `json` type of MySQL refuses more than 100 levels, and that of
/// MariaDB more than 31. MySQL's can also round a number of 17 digits in a `clear` key. In every column, a number there
/// that fits neither 64 bits nor a float is rounded when the document is written, as in PHP. Keep such a number as text.
///
/// A document that is set to an equal one stays as it is in the database. The order of its keys doesn't count.
///
/// A document can only be decrypted as a whole. It isn't overwritten in memory when it's dropped, because only its own
/// type could do that. One that couldn't be read again isn't saved, such as one with `f64::NAN`. But an `Option<f64>`
/// reads that as `None`, as in the framework's JSON columns.
///
/// ## Documents that PHP writes too
///
/// PHP doesn't tell a map from a list. It turns an empty map into `[]`, and one with the keys 0, 1 and so on into a list.
/// An empty list is read as a map if `leaves` or `clear` names a key in it, such as `contact.phone`. A map with other
/// keys has to take both:
///
/// ```
/// use std::collections::BTreeMap;
///
/// use serde::{Deserialize, Deserializer, Serialize};
///
/// #[derive(Clone, PartialEq, Serialize, Deserialize)]
/// pub struct Plan {
///     #[serde(deserialize_with = "map_or_list")]
///     pub limits: BTreeMap<String, u64>,
/// }
///
/// fn map_or_list<'de, D: Deserializer<'de>>(deserializer: D) -> Result<BTreeMap<String, u64>, D::Error> {
///     #[derive(Deserialize)]
///     #[serde(untagged)]
///     enum Found {
///         Map(BTreeMap<String, u64>),
///         List(Vec<u64>),
///     }
///
///     Ok(match Found::deserialize(deserializer)? {
///         Found::Map(map) => map,
///         Found::List(list) => (0..).map(|key: u64| key.to_string()).zip(list).collect(),
///     })
/// }
///
/// let plan: Plan = serde_json::from_str(r#"{ "limits": [] }"#)?;
/// assert!(plan.limits.is_empty());
/// let plan: Plan = serde_json::from_str(r#"{ "limits": [5, 7] }"#)?;
/// assert_eq!(plan.limits["1"], 7);
/// # Ok::<_, serde_json::Error>(())
/// ```
///
/// If PHP declares the column with `addNullableJsonField` and without the strict mode, it stores a NULL as `[]`. If your
/// struct can't read that, set those rows to NULL: `update patients set profile = null where profile = '[]'`, with
/// `profile::text = '[]'` on PostgreSQL.
///
/// PHP can't read a document with `null` where the map of the column has keys below. So leave an `Option` out if it holds
/// listed keys, with `#[serde(skip_serializing_if = "Option::is_none")]`. For no document at all, make the column
/// nullable and set it to `None`.
///
/// # Tables that have rows already
///
/// `laravel waxjack:encrypt User` makes the rows of a model what the model says. Without a name it does all models.
/// It encrypts plaintext, moves what a previous key has encrypted to the current one, and adds what is missing in the
/// blind indexes. The rest stays as it is. So run it whenever a column gets encrypted, also if other columns of the table
/// are encrypted already, when a column gets a blind index, and when you have [replaced the key](WaxjackConfig).
///
/// A column that gets encrypted has to become a text column first. In a migration, that is
/// `table.text("age").nullable().change()`, without `nullable` if the column can't be NULL. Drop an index or a unique
/// index of the column before that. It's no use for ciphertexts, and MySQL refuses it. A column of bytes is an exception:
/// encrypt its values with code of your own, because their text doesn't tell which bytes they stand for.
///
/// The application can go on while the command runs. `WAXJACK_PLAINTEXT_COLUMNS=users.email` lets it read the rows
/// that aren't encrypted yet. A search finds a row as soon as the command has done it. A row is written together with its
/// index rows, and only if nobody has changed it meanwhile. No events are dispatched, and `updated_at` stays the same.
/// You can stop the command at any time and run it again. Only [values that don't
/// open](#values-that-dont-open) are different: the application can't read them until the command has done them.
///
/// If a value can't be read, or isn't one of the column's type, the command leaves the whole row unchanged. It names the
/// row, goes on, and fails at the end. If no key opens any of the encrypted values that it looks at first, it stops
/// before it changes anything.
///
/// | Option | What it does |
/// |---|---|
/// | `--desc` | Starts with the highest key |
/// | `--rebuild-indexes` | Writes all index rows again. Use it after you have changed a function that an index uses, because nothing in the database shows that |
/// | `--prune` | Deletes the index rows of indexes that no model has any more, and of rows that are gone |
/// | `--prune-index=email_index` | Deletes the rows of one such index. With `shared_with_php` it's the only way, because the other indexes can be PHP's |
/// | `--prune-morph=user` | Deletes the index rows that the model had under another morph name. The command makes new ones under the present name first. If it leaves a row unchanged, the old ones stay |
/// | `--tenant=north` | Does the rows of one [tenant](for_tenant). It's needed if each tenant has keys of its own |
/// | `--whole-table` | Takes models without `#[waxjack(tenant = "..")]` too, and gives all their rows the keys of this tenant. It's for tenants with a database of their own |
///
/// `--prune` knows only the models of this application. If another one has index rows in the same table under the same
/// morph names, its indexes count as unused. Delete yours with `--prune-index` then.
///
/// `laravel waxjack:check User` tells what the command would do, and changes nothing. It succeeds only if nothing is
/// left to do. Run it before you add a check constraint with [`is_ciphertext`], and without a name before you remove a
/// previous key. By then, no instance may write with that key any more. Don't change the keys of rows while it runs,
/// because it could miss one that moves. It takes `--tenant` and `--whole-table` too.
///
/// - On MySQL and MariaDB, a `text` column holds a value of up to 49,000 bytes, because the ciphertext is longer. Use
///   `table.medium_text(..)` for more.
/// - On PostgreSQL, run `analyze blind_indexes` after the first run, and once in between if it takes long. Without
///   statistics, searches and `waxjack:check` can be very slow in a table that has just been filled.
/// - In PHP the command takes the new key, and you set it afterwards. Here you set it first and keep the old one in
///   `WAXJACK_PREVIOUS_KEYS`, so that the application can read every row at any time.
///
/// ## Values that don't open
///
/// Some changes keep the right key from opening a value. Then the application can't read the value, a query fails if one
/// of its rows has such a value, and a search doesn't find it. So plan such a change for a time when nobody uses the
/// table. A renamed table needs none, if the model keeps the old name with `#[waxjack(table = "users")]`.
///
/// If you know which change it was, tell the command. It tries this only for values that don't open as they should,
/// encrypts them as the model says now, and brings their indexes up to date. It still leaves the others alone.
///
/// | What has happened | Option |
/// |---|---|
/// | The table was called `users`, and the model hasn't kept that name with `#[waxjack(table = "users")]` | `--from-table=users` |
/// | A column was encrypted without the binding that it has now | `--from-unbound` |
/// | A query has set the clinic from `north` to `south`, and other columns are bound to it | `--from-binding=clinic=north` |
/// | A plain text such as `user:` with 40 or more letters or digits looks like a ciphertext | `--plaintext-prefix=user:` |
///
/// The options can be combined, and `--from-binding` and `--plaintext-prefix` can be there several times. `--from-table`
/// and `--from-binding` are about one model, so name it. If there are two of the same name, add the module:
/// `billing::Account`.
///
/// A binding keeps a value from being used in another row. With `--from-unbound` and `--from-binding` the command takes
/// your word for it that the values are in the right rows, so use them only right after such a change, and not to
/// silence an error that you can't explain.
///
/// # Options of the model
///
/// - `#[waxjack(table = "members")]`: the table's name when its values were encrypted. Keys depend on it, so set
///   this when you rename the table, or [encrypt the values again](#values-that-dont-open).
/// - `#[waxjack(blind_indexes = "patient_indexes")]`: the table with the blind indexes, if it isn't
///   `blind_indexes`. Models with another type of key need another table.
/// - `#[waxjack(shared_with_php)]`: PHP writes to the same tables. The index table then has no `source` column, so
///   the database can't tell when an index row is out of date, and `matches` isn't available. See below.
/// - `#[waxjack(tenant = "clinic")]`: the field that names the [tenant](for_tenant) whose keys the row has. Rows of
///   other tenants can't be created or updated then, and no row can go from one tenant to another.
/// - `#[waxjack(own_hooks)]`: the model implements `Hooks` itself, and calls [`before_create`],
///   [`before_update`] and [`before_delete`] there.
///
/// ## Sharing tables with a PHP application
///
/// - PHP encrypts the NULL of a boolean that it declares with `addBooleanField`. No Rust model can read that, and PHP
///   can't read the NULL that Rust stores. Declare the column with `addOptionalBooleanField` in PHP, which reads both.
///   Then run `waxjack:encrypt`, which replaces the encrypted ones.
/// - PHP has one key and can't read what another one has encrypted. So to replace the key, stop the PHP application first.
///   Then [replace the key here](WaxjackConfig), run `waxjack:encrypt` and `waxjack:check` until both succeed,
///   give PHP the new key, and start it again.
///
/// # Options of an encrypted column
///
/// - `#[encrypted(column = "mail")]`: the column's name when its values were encrypted. Set it when you rename the
///   column.
/// - `bind`, `aad` and `literal`: what its values are bound to. See above.
/// - `leaves`, `clear` and `strict`: which keys of a JSON document are encrypted. See above.
pub use laravel_waxjack_macros::Waxjack;

pub use bound::{BoundSpec, RowValue};
pub use column::ColumnSpec;
pub use config::{BackendName, KeyFileFormat, ProviderName, UnknownName, WaxjackConfig};
pub use covered::IndexedEnum;
pub use fill::{IntoPlain, Secret, SecretForRow, secret};
pub use keys::{KeyProvider, TenantKeyProvider, key_ring};
pub use model::Waxjack;
pub use plaintext::Plaintext;
pub use provider::WaxjackServiceProvider;
pub use rules::{EncryptedExists, EncryptedUnique};
pub use schema::{KeyType, add_source, blind_indexes, is_ciphertext, is_ciphertext_of};
pub use search::{BlindCondition, BlindIndex, Checked, Exact, IndexKind, SearchValue};
pub use sync::{IntoSync, sync};
pub use tenant::{active_tenant, for_tenant};
pub use upkeep::{before_create, before_delete, before_update};
pub use value::{Ciphered, Sealed};

/// What the derive's code uses.
#[doc(hidden)]
pub mod __private {
    pub use inventory;

    pub use crate::bound::{BoundColumn, Patch, canonical, check, is_null, is_tied, source, source_of, take};
    pub use crate::column::{Field, Source};
    pub use crate::commands::AnyColumn;
    pub use crate::covered::{Covered, Part, alone, is_changed, part};
    pub use crate::index::{Index, IndexColumn, on_text, typed};
    pub use crate::json::{JsonMap, Kind, Listed, Step, has_index, has_keys};
    pub use crate::model::{NotEncrypted, Probe, Registration};
    pub use crate::stored::{Stored, seal_again, settle};
    pub use crate::tenant::{TenantColumn, of_new as tenant_of_new};
}
