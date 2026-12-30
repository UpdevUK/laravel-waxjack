# Guide

This shows how to do each thing. The [reference](https://docs.rs/laravel-waxjack) has every option and its limits. The [README](../README.md) has the installation.

The commands start with `laravel`. Without that program, run them as `cargo run -- waxjack:check`, or on a server with the name of your application in its place.

- [What it protects](#what-it-protects)
- [Choose the columns](#choose-the-columns)
- [Save](#save)
- [Search](#search)
- [Validate](#validate)
- [Log users in](#log-users-in)
- [Tie a value to its row](#tie-a-value-to-its-row)
- [Encrypt JSON documents](#encrypt-json-documents)
- [Encrypt a table that has rows](#encrypt-a-table-that-has-rows)
- [Replace the key](#replace-the-key)
- [Rename or change something](#rename-or-change-something)
- [Take keys from elsewhere](#take-keys-from-elsewhere)
- [Give each tenant its own key](#give-each-tenant-its-own-key)
- [Test](#test)
- [Known limits](#known-limits)

## What it protects

Somebody who gets the database, a backup or a replica, but not the key, can't read the encrypted columns. The application has the key, so this doesn't protect against somebody who controls the application.

The database still tells some things:

- which rows have equal values, if the column has a blind index
- about how long a value is, and whether it's NULL
- everything in the columns that aren't encrypted

A column with few possible values, such as a yes or no, tells a lot through its index. Give it none, or put it into an [index over several columns](#search).

## Choose the columns

The examples need these imports:

```rust
use laravel::db;
use laravel::model::{create, model, update};
use laravel::prelude::*;
use laravel::str::Ulid;
use laravel_waxjack::{Ciphered, EncryptedUnique, Sealed, Waxjack, secret};
use serde::{Deserialize, Serialize};
```

Mark each column in the model. It needs `#[model(hooks)]`, not a plain `#[model]`:

```rust
#[model(hooks)]
#[derive(Waxjack)]
#[blind_index(name_and_town(columns(name(lowercase), town)))]
pub struct Patient {
    pub id: i64,
    pub town: String,
    #[serde(skip)]
    pub name: Ciphered<String, PatientName>,
    #[serde(skip)]
    #[blind_index(email_index(lowercase))]
    pub email: Ciphered<String, PatientEmail>,
    #[serde(skip)]
    #[blind_index(ssn_last_four(last_four_digits, bits = 16))]
    pub ssn: Option<Ciphered<String, PatientSsn>>,
    #[serde(skip)]
    pub weight: Option<Ciphered<f64, PatientWeight>>,
}
```

- The first parameter of `Ciphered` is the type of the value: `String`, `Vec<u8>`, `f64`, `bool`, an integer up to `i64`, or `db::Json<..>`. In the database, the column is a text column all the same.
- The second one is a name of your choice for the column. The derive declares it.
- An `Option` is a nullable column. A NULL isn't encrypted.
- `#[serde(skip)]` is required. It keeps the value out of a page or a response unless you put it there.

`Ciphered` is decrypted when the row is read, and then used like the plain value: `patient.name.len()`. It can't be printed, so that it doesn't get into a log by accident. Write `patient.name.as_str()` where a text is needed. `Sealed` has the same place in a model, but it's only decrypted when you call `open()`. Use it for large or seldom used values, and where one unreadable value shouldn't keep the row from being read.

### Blind indexes

A blind index is a keyed hash of the value, in a table of its own. It makes the column searchable. In the parentheses are the steps that a value goes through first, and the options:

| | |
|---|---|
| `lowercase`, `digits_only`, `alpha`, `alphanumeric`, `first_character`, `last_four_digits` | A search finds every value that is the same after these steps. `lowercase` changes only the letters A to Z |
| `with = path::to::function` | A step of your own |
| `bits = 32` | A shorter hash. Different values share it, so the database tells less, and a search has to look at more rows. Take a multiple of 8. The default is 256 |
| `fast` | A quick hash, for long random values that nobody can guess. The default is slow on purpose: it takes tens of milliseconds and 32 MiB for each value |

Models whose keys have another type need an index table of their own. Name it with `#[waxjack(blind_indexes = "document_indexes")]`, and make it with `KeyType::Ulid`, `KeyType::Uuid` or `KeyType::String`.

## Save

`create!` and `update!` take plain values. A nullable column takes `secret(..)` or `None`:

```rust
pub async fn admit(input: Valid<Admit>) -> laravel::Result<Json<PatientPage>> {
    let patient = db::transaction(async |_| {
        create!(Patient {
            name: &input.name,
            town: &input.town,
            email: &input.email,
            ssn: secret(&input.ssn),
            weight: None,
        })
        .await
    })
    .await?;

    Ok(Json(PatientPage {
        id: patient.id,
        name: patient.name.to_string(),
    }))
}
```

In a struct that fills the model, put `#[fill(skip)]` on a nullable encrypted field, and set it in `create!`. For an update, that takes a `Sometimes`, or a field that the request leaves out becomes NULL. The documentation of `secret` has an example of each.

**A column that a blind index covers has to be saved in a transaction**, or nothing is saved and the error says so. That includes `town`, which isn't encrypted. A model with a blind index has to be deleted in one too. When a browser disconnects, the framework drops the request. Between the two writes, that would leave a row that no search finds, or the hashes of somebody who was deleted. Other columns need none, unless a value is [bound to them](#tie-a-value-to-its-row):

```rust
pub async fn weigh(mut patient: Patient, weight: f64) -> laravel::Result<()> {
    update!(patient { weight: secret(weight) }).await
}
```

Some writes don't tell the package which rows they change: `insert`, `upsert`, an update or a delete with a query, and everything that is saved `quietly`, by a seeder with `without_events` or while events are faked. Nor does the database, when a foreign key with `cascade_on_delete` deletes rows. `insert` and `upsert` still encrypt. But a search doesn't find such a row until `sync` has brought its blind indexes up to date:

```rust
pub async fn move_town(old: &str, new: &str) -> laravel::Result<()> {
    db::transaction(async |_| {
        let patients = Patient::query().filter(Patient::town.eq(old)).get().await?;
        Patient::query()
            .filter(Patient::town.eq(old))
            .update()
            .town(new)
            .await?;
        laravel_waxjack::sync(&patients).await
    })
    .await
}
```

To delete rows with a query, or the parent of rows that a foreign key deletes, do the same: read the models, delete them, and pass the list to `sync`. `laravel waxjack:encrypt --prune` deletes the index rows that are left when a row is gone.

If two models have the same table, a save or a delete through one leaves the blind indexes of the other as they are. After a save, the other finds the row neither by the old value nor by the new one, and its `EncryptedUnique` takes the new one for free. After a delete, its hashes stay. So give both the same `morph` name and the same `#[blind_index(..)]` lines, and they share their index rows.

Polymorphic relations store the `morph` name too. If a model of an application with data gets another one, change it in their type columns in a migration. If you have made a unique index on `blind_indexes` for `EncryptedUnique`, its condition has the old name too, so make it anew in the same migration. Right after the deployment, run `laravel waxjack:encrypt Member --prune-morph=member`. It writes the index rows under the new name and deletes those under the old one. Until then, searches and `EncryptedUnique` miss the rows that are only indexed under the old name.

If the two can't have one name, for example because a `#[morph]` enum lists both, call `sync` with the other model after each save, in the same transaction. Before a delete, read the other model too, and pass it to `sync` afterwards.

> **`update_values` and the untyped query builder store what they get, without encryption.** A check constraint makes the database refuse that. See [below](#encrypt-a-table-that-has-rows).

## Search

The derive declares a constant for each blind index:

```rust
// One patient, or every patient with these last four digits.
let patient = Patient::email_index.first(Patient::query(), email).await?;
let patients = Patient::ssn_last_four.get(Patient::query(), "6789").await?;

// The query can have conditions, an order and a page of its own.
let in_town = Patient::query().filter(Patient::town.eq(town)).order_by(Patient::id);
let patients_in_town = Patient::ssn_last_four.get(in_town.limit(20), "6789").await?;
```

`first` and `get` decrypt what they find and compare it, so they are right for every index. They compare the values after the steps of the index. With `last_four_digits`, two numbers with the same end are equal. So don't use such an index for a login.

An index over several columns takes a value for each of them. This finds less than a search for each column would, and tells less about the rows:

```rust
let namesake = Patient::name_and_town.first(Patient::query(), (name, town)).await?;
```

`matches` gives a condition to combine with others, for `count`, a relation, an update or a delete. `|` between two of them is PHP's `orWhereBlind`:

```rust
let has_email = Patient::email_index.matches(email).await?;
let count = Patient::query().filter(has_email).count().await?;
```

It relies on the hash alone, so it only compiles for an index with at least 64 bits over encrypted columns.

A search finds whole values. There is no search for a part of a text, no range and no order by an encrypted column.

## Validate

`EncryptedUnique` and `EncryptedExists` do for encrypted columns what `unique` and `exists` do for others:

```rust
#[laravel::input]
#[validate(anyone)]
pub struct Admit {
    #[validate(required)]
    name: String,
    #[validate(required)]
    town: String,
    #[validate(bail, required, email, EncryptedUnique::new(Patient::email_index))]
    email: String,
    ssn: Option<String>,
}
```

Start with `bail`, or a slow hash is computed for input that another rule has refused already. `filter(..)` limits the rule to some rows. For an update, add the rule in a `rules` function, where `ignore_model(&patient)` can leave out the row. The documentation of `EncryptedUnique` has an example.

Two requests can both find a value free at the same moment, as with the framework's rule. On PostgreSQL and SQLite, a unique index over a part of `blind_indexes` closes that gap. The documentation of `EncryptedUnique` has the SQL, the conditions, and how to handle the error.

## Log users in

If the email address of your users is encrypted, `model::Users` can't find them, because it compares the column. Write a provider that searches with the blind index, and logins, password resets, verified addresses and two-factor codes work as usual:

```rust
use laravel::auth::{TwoFactorUpdate, UserProvider};
use laravel::db::{self, values};
use laravel::hash::PasswordHash;
use laravel::model::update;

pub struct Users;

impl UserProvider for Users {
    type User = User;

    async fn find(&self, id: &i64) -> laravel::Result<Option<User>> {
        User::find(*id).await
    }

    async fn find_for_login(&self, email: &str) -> laravel::Result<Option<User>> {
        User::email_index.first(User::query(), email).await
    }

    async fn update_password(&self, user: &User, password: &PasswordHash) -> laravel::Result<()> {
        let mut user = user.clone();
        update!(user {
            password: password.clone()
        })
        .await
    }

    async fn update_remember_token(&self, user: &User, token: &str) -> laravel::Result<()> {
        User::query()
            .filter(User::id.eq(user.id))
            .filter(!User::remember_token.is_distinct_from(user.remember_token.clone()))
            .update_values(values! { remember_token: token })
            .await?;
        Ok(())
    }

    async fn mark_email_as_verified(&self, user: &User) -> laravel::Result<()> {
        let mut user = user.clone();
        update!(user {
            email_verified_at: Some(laravel::now())
        })
        .await
    }

    async fn update_two_factor(&self, user: &User, update: TwoFactorUpdate<'_>) -> laravel::Result<Option<User>> {
        db::transaction(async |_| {
            // Another request can have used the same code or changed the password meanwhile.
            let current = User::query().lock_for_update().find(user.id).await?;
            let Some(mut current) = current
                .filter(|current| current.password == user.password && current.two_factor == user.two_factor)
            else {
                return Ok(None);
            };

            match update {
                TwoFactorUpdate::Store(credentials) => {
                    update!(current {
                        two_factor: credentials
                    })
                    .await?;
                }
                TwoFactorUpdate::Disable(token) => {
                    update!(current {
                        two_factor: None,
                        remember_token: token.clone()
                    })
                    .await?;
                }
            }
            Ok(Some(current))
        })
        .await
    }
}
```

If the model has no `email_verified_at` or no `two_factor`, leave out that method. If it has, don't forget it: without the method the code compiles, but opening a verification link or entering a code fails.

In `src/app.rs`, the provider takes the place of `model::Users`:

```rust
.with_services(|app| {
    app.singleton(async |_| Ok(Users));
})
.with_auth(|auth, _| {
    auth.session::<Users>();
})
```

`first_or_create` can't look a row up by an encrypted column either. Search first, and create the row if there is none.

The framework's default seeder has `without_events`, so its user can't log in. Call `laravel_waxjack::sync(&user).await?` after its `create!`. If there are users already, see [how to encrypt a table that has rows](#encrypt-a-table-that-has-rows).

## Tie a value to its row

Encryption alone doesn't stop somebody who can write to the database from copying a ciphertext into another row. With `bind`, a value opens only together with the values that the other columns had:

```rust
#[model(hooks)]
#[derive(Waxjack)]
#[waxjack(blind_indexes = "document_indexes")]
pub struct Document {
    pub id: Ulid,
    pub patient_id: i64,
    #[serde(skip)]
    #[encrypted(bind(patient_id, id))]
    pub text: Sealed<String, DocumentText>,
    #[serde(skip)]
    #[encrypted(bind = "id", leaves(doctor), clear(visit))]
    pub details: Ciphered<db::Json<Details>, DocumentDetails>,
}
```

`create!` and `update!` do the rest, also if an update changes `patient_id`. Four things to know before you use it:

- A key that the database counts up isn't known when the value is encrypted. Use a `Ulid` or `Uuid`.
- An update needs a transaction if it sets a value that is bound to more than the key, such as `text`, or changes a column that a value is bound to.
- **An update with a query that changes a bound column makes the value unreadable.** Load the models and use `update!`. If a query has changed `patient_id` from 7 to 8, `laravel waxjack:encrypt Document --from-binding=patient_id=7` repairs it.
- `insert` and `upsert` need `secret(value).for_row(..)`.

## Encrypt JSON documents

`Ciphered<db::Json<T>, ..>` encrypts a whole document into a text column. That is the best choice for a new application. `T` needs `Clone` and `PartialEq` besides Serde's traits, and `db::Json(details)` fills the column.

With `leaves(..)`, as in the model above, only these keys are encrypted, and the ones in `clear(..)` stay readable. A document with a key in neither list is refused, so a new field can't be stored in the clear by accident. Serde ignores fields that a struct doesn't have, and saving would lose them. `#[serde(deny_unknown_fields)]` refuses such a document instead.

A JSON column has no blind index. Keep a value to search for in a column of its own.

## Encrypt a table that has rows

Before you start, every instance needs the package and the same `WAXJACK_KEY`, as in the [README](../README.md#quick-start). Without a key the application starts, but it can't read the columns below, not even the rows that aren't encrypted yet.

1. In a migration, make the column a text column: `table.text("email").change()`, with `.nullable()` before `change` if it can be NULL. Drop the indexes of the column first. Create `blind_indexes` if you don't have it yet.
2. Change the type of the field in the model, and add its index. Then change the code that uses it: [saves and deletes](#save) go into a transaction, values that can be NULL into `secret(..)`, filters become [searches](#search), and `unique` becomes [`EncryptedUnique`](#validate). The compiler finds all of that except a missing transaction, which fails when it runs.

   Set `WAXJACK_PLAINTEXT_COLUMNS=patients.email`, so that the application can read the rows that aren't done yet. Commas separate several columns. Deploy it to all instances at once, workers too. An older release would show the ciphertexts, and once a row is encrypted you can't go back to one.
3. When no older instance runs any more, encrypt the rows:

   ```sh
   laravel waxjack:encrypt Patient
   laravel waxjack:check Patient
   ```

   The application can go on meanwhile, but searches and `EncryptedUnique` don't see a row before it's done. So close the sign-up form if addresses have to be unique. If users log in with the address, they can't until their row is done, and they get no reset link either. Let `find_for_login` look at the column too until step 4:

   ```rust
   pub async fn find_user(email: &str) -> laravel::Result<Option<User>> {
       if let Some(user) = User::email_index.first(User::query(), email).await? {
           return Ok(Some(user));
       }

       User::query().filter(db::col("email").eq(email)).first().await
   }
   ```

   In the column, it finds an address only in the spelling that is stored.
4. When `check` succeeds, remove `WAXJACK_PLAINTEXT_COLUMNS`, and let the database refuse plaintext from now on:

   ```rust
   use laravel::db::Transaction;
   use laravel_waxjack::is_ciphertext;

   pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
       tx.schema()
           .alter("patients", |table| {
               table.check("patients_email_check", is_ciphertext("email"));
           })
           .await
   }
   ```

   A JSON column with `leaves(..)` can't have this constraint, because it holds a document. For a cipher of your own, use `is_ciphertext_of` with its prefix.
5. If you dropped a unique index in step 1, look for values that were saved twice meanwhile. `check` doesn't:

   ```sql
   SELECT value, COUNT(*) FROM blind_indexes
       WHERE indexable_type = 'patient' AND name = 'email_index'
       GROUP BY value HAVING COUNT(*) > 1;
   ```

   On PostgreSQL and SQLite, a unique index on `blind_indexes` takes the place of the old one. The documentation of [`EncryptedUnique`](https://docs.rs/laravel-waxjack/latest/laravel_waxjack/struct.EncryptedUnique.html) has it, with its conditions.

**The plaintext is still in old backups, in the logs of the database, and in unused parts of its files.** No query shows the last ones, but somebody with the file can read them. `VACUUM` on SQLite, `VACUUM FULL patients` on PostgreSQL and `OPTIMIZE TABLE patients` on MySQL and MariaDB write the table anew. Nobody can use the table on PostgreSQL while that runs, so plan it.

You can stop `waxjack:encrypt` at any time and start it again. Run it for every change to what the model says: another encrypted column, a new index, another step. `--rebuild-indexes` is for a function in `with` that works differently now, because the command can't notice that.

## Replace the key

On a single server:

```sh
laravel waxjack:generate-key --rotate
```

The old key moves to `WAXJACK_PREVIOUS_KEYS`. Restart the application, and then move the rows to the new key:

```sh
laravel waxjack:encrypt
laravel waxjack:check
```

The application can read and find everything at any time. Only if two models have the same table and don't share their index rows, one of them misses rows until the command has done it too. When `check` succeeds, remove the old key, and keep it with the backups that need it.

If several instances run at the same time, all of them have to know the new key before one of them writes with it:

1. `laravel waxjack:generate-key --show` prints a key. Add it to `WAXJACK_PREVIOUS_KEYS` everywhere, and restart.
2. Swap the two: the new key goes into `WAXJACK_KEY`, and the old one into `WAXJACK_PREVIOUS_KEYS`. Restart.
3. Run `waxjack:encrypt` and `waxjack:check`, and remove the old key.

### Change the backend

`WAXJACK_BACKEND` needs a new key too. A key in `WAXJACK_PREVIOUS_KEYS` that isn't for the current backend has the name of its own in front. On a single server, run `generate-key --rotate` before you change `WAXJACK_BACKEND`, because it writes the name of the one that is set. Then restart once. With several instances, the first two steps are:

1. `WAXJACK_PREVIOUS_KEYS=boring:<new key>`
2. `WAXJACK_BACKEND=boring`, `WAXJACK_KEY=<new key>` and `WAXJACK_PREVIOUS_KEYS=nacl:<old key>`

## Rename or change something

Keys depend on the names of the table, the column and the index, and blind indexes are stored under the name of the model. So keep the old name when you rename one, or values don't open and searches find nothing:

| Renamed | Keep the old name with |
|---|---|
| The table | `#[waxjack(table = "users")]` |
| A column | `#[encrypted(column = "mail")]` |
| An index | `#[blind_index(email_index(name = "mail_index"))]` |
| A column that values are bound to | `#[encrypted(bind(person_id = "patient_id", id))]` |
| The model | `#[model(hooks, morph = "user")]` |

If a value doesn't open any more, `waxjack:encrypt` can often repair it, for example after the table was renamed (`--from-table`, with the name of the model) or a binding was added (`--from-unbound`). The reference lists all the options under "Values that don't open".

Two changes have no such option. Add a column, copy the values with code of your own, and then remove the old one:

- **Another type for a value.** A number would be read as another number or as a strange text, and `waxjack:check` doesn't notice. Only the size of an integer can change.
- A binding that changes or goes away.

## Take keys from elsewhere

`WAXJACK_PROVIDER=file` reads the key from the file in `WAXJACK_FILE_PATH`. Set `WAXJACK_FILE_FORMAT=text` if it has a key from `generate-key --show`. Earlier files go into `WAXJACK_PREVIOUS_FILE_PATHS`.

For a vault or a key management service, write a provider. The application asks it once, while it starts. `KeyRing`, `Suite`, `RootKey` and the ciphers are in `laravel_waxjack::engine`:

```rust
impl KeyProvider for Vault {
    async fn load(&self) -> laravel::Result<KeyRing> {
        let key = RootKey::parse(&self.read("waxjack").await?)?;

        Ok(KeyRing::new(Suite::new(Arc::new(Nacl), key), []))
    }
}
```

Pass it to `config.section_mut::<WaxjackConfig>().use_provider(Vault)` in `with_config`. In the same way, `use_backend` takes a cipher of your own. The application tests it when it starts, and doesn't start if it breaks a rule that the package relies on.

`WAXJACK_BACKEND` chooses between three built-in ciphers: `nacl`, the default, `boring` and `fips`. `fips` uses algorithms that FIPS 140 allows. This package isn't a certified module, so ask whoever set the rule whether that is enough.

## Give each tenant its own key

A `TenantKeyProvider` has a key for each tenant, and `for_tenant` runs one piece of work with it. The key of one tenant tells nothing about the data of another:

```rust
impl TenantKeyProvider for Vault {
    async fn load(&self, tenant: &str) -> laravel::Result<KeyRing> {
        let key = RootKey::parse(&self.read(tenant).await?)?;

        Ok(KeyRing::new(Suite::new(Arc::new(Boring), key), []))
    }
}

#[model(hooks)]
#[derive(Waxjack)]
#[waxjack(tenant = "clinic")]
pub struct Note {
    pub id: i64,
    pub clinic: String,
    #[serde(skip)]
    pub text: Ciphered<String, NoteText>,
}

pub async fn read(clinic: &str) -> laravel::Result<Vec<String>> {
    let notes = for_tenant(clinic, async {
        Note::query().filter(Note::clinic.eq(clinic)).get().await
    })
    .await?;

    Ok(notes.into_iter().map(|note| note.text.to_string()).collect())
}
```

- `use_tenant_provider(Vault)` in `with_config` turns it on. `nacl` keys are refused, so use `Boring` or `FipsAlgorithms`.
- From then on, all encrypted columns of the application work only inside `for_tenant`, also those of models without `tenant`, such as your users.
- `tenant = "clinic"` says whose a row is. `create!` and `update!` then refuse a row of another tenant. `insert`, `upsert` and updates with a query aren't checked. It isn't a filter for queries either. Add one, as above.
- Jobs, listeners that run after a transaction, and streams need a scope of their own.
- The commands take `--tenant=north`.

The reference of `for_tenant` has a middleware and a job. The one of `TenantKeyProvider` says how to move from one key to many, and how all tenants can log in on the same page.

## Test

Give the tests a key. In `src/testing.rs`, `.with_env("WAXJACK_PROVIDER", "random")` makes a new one for each application. A provider of your own comes after this variable, so replace it there in `with_config`: with `config.section_mut::<WaxjackConfig>().provider = ProviderName::Random`, or with `use_tenant_provider` and fixed test keys if each tenant has its own.

- Factories and `create!` work without a transaction in tests. The requests that a test sends need one, so a handler that forgets it fails in its test. **Commands, jobs and scheduled tasks aren't checked in tests**, but they need a transaction in production too.
- Seed encrypted rows with `seed`. `seed_once` runs before the keys are loaded.
- After `event::fake()`, blind indexes aren't written. Call `sync` for the rows that a search has to find.
- If each search takes a second, add the settings for `argon2` and `blake2` from the [README](../README.md#quick-start).

To test that a column is encrypted, look at what the database has, and not at the model:

```rust
let stored: String = db::table("patients").value("email").await?.unwrap();
assert!(stored.starts_with("nacl:"));
```

## Known limits

- There has been no outside review of the cryptography.
- **Queries that find a row which can't be decrypted fail**, unless the column is `Sealed`. `first` and `get` of a blind index leave such a row out and report it.
- `update_values`, the untyped query builder and `values!` with JSON arrows, as in `"profile->ssn"`, don't encrypt.
- On MySQL and MariaDB, a `text` column holds up to 49,000 bytes of plaintext. Use `medium_text` for more.
- On MySQL and MariaDB, a key that is text needs the same collation in the model's table and in the index table.
- If a model isn't on the default connection, name its connection in `#[model(connection = "..")]`. Searches write their SQL for that database.
- `|` between two conditions from `matches` reads the whole table on PostgreSQL and MySQL.
- MariaDB 11.6 and newer refuse an update of a row that has changed since the transaction read it. `db::transaction_with_attempts` tries again.
- On PostgreSQL, run `analyze blind_indexes` after the first encryption of a large table, or searches can be very slow.
- The framework has no soft deletes yet. A row with a `deleted_at` is a row like any other, so searches, logins and rules find it unless you add a filter.
- The package turns on `serde_json`'s `float_roundtrip` for the whole application. Without it, a number in a document could be read as its neighbour.
- Values are overwritten in memory when they are dropped, but JSON documents and your own copies aren't.
