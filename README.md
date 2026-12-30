# Waxjack

A Rust alternative to CipherSweet: encrypted columns for [Laravel for Rust](https://crates.io/crates/laravel-rust) models that you can still search. The database holds ciphertexts, your code works with plain values, and a keyed hash beside each value finds rows by exact match.

The framework has encrypted columns of its own, `Encrypted<T>`, but no query finds a row by their value. If you don't need to search a column, they are enough.

Waxjack does for Laravel for Rust what [spatie/laravel-ciphersweet](https://github.com/spatie/laravel-ciphersweet) does for Laravel. It reads and writes the formats of [paragonie/ciphersweet](https://github.com/paragonie/ciphersweet), so an application can move from PHP to Rust and keep its data, or share its tables with a PHP application.

> **This is a beta.** The API can change, and there has been no outside review of the cryptography. It uses CipherSweet's constructions on top of established Rust crates, and the tests compare its output with that of the PHP library.

## Quick start

Add the package, and register it in `src/app.rs`:

```sh
cargo add laravel-waxjack
```

```rust
.with_providers(|providers| {
    providers.add(laravel_waxjack::WaxjackServiceProvider);
})
```

Blind indexes are slow on purpose. Without these lines in the `Cargo.toml` of your workspace, each search takes about a second in a development build:

```toml
[profile.dev.package]
argon2.opt-level = 3
blake2.opt-level = 3
```

Make a key. It goes into `.env` as `WAXJACK_KEY`. **Without it, nothing that it encrypted can be read again**, so keep a copy somewhere safe:

```sh
laravel waxjack:generate-key
```

Without the `laravel` program, run `cargo run -- waxjack:generate-key`. That works for every command here. If the command is unknown, the service provider isn't registered.

If PHP has already encrypted your tables, don't make a new key. Set `WAXJACK_KEY` to the one that PHP uses, as in [Move an application](https://github.com/UpdevUK/laravel-waxjack/blob/main/docs/from-php.md#move-an-application).

Encrypted columns are text columns, and `blind_indexes` holds the hashes for searches:

```rust
use laravel::db::Transaction;
use laravel_waxjack::{KeyType, blind_indexes};

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("customers", |table| {
            table.id();
            table.string("name");
            table.text("email");
            table.text("phone").nullable();
        })
        .await?;
    tx.schema()
        .create("blind_indexes", |table| blind_indexes(table, KeyType::Integer))
        .await
}
```

The type of a field says that its column is encrypted. You choose the names `CustomerEmail` and `CustomerPhone`, and the derive declares them. The model needs `#[model(hooks)]`. With a plain `#[model]`, the compiler reports conflicting implementations of `Hooks`:

```rust
use laravel::db;
use laravel::model::{create, model};
use laravel_waxjack::{Ciphered, Waxjack, secret};

#[model(hooks)]
#[derive(Waxjack)]
pub struct Customer {
    pub id: i64,
    pub name: String,
    #[serde(skip)]
    #[blind_index(email_index(lowercase))]
    pub email: Ciphered<String, CustomerEmail>,
    #[serde(skip)]
    pub phone: Option<Ciphered<String, CustomerPhone>>,
}
```

Then save, find and delete rows. An indexed value is saved in a transaction, and its row is deleted in one, so that neither is left without the other. A column that can be NULL takes `secret(..)` or `None`:

```rust
pub async fn register() -> laravel::Result<Customer> {
    db::transaction(async |_| {
        create!(Customer {
            name: "Ann Lee",
            email: "ann@example.com",
            phone: secret("01632 960001"),
        })
        .await
    })
    .await
}

pub async fn find(email: &str) -> laravel::Result<Option<Customer>> {
    Customer::email_index.first(Customer::query(), email).await
}

pub async fn remove(customer: Customer) -> laravel::Result<()> {
    db::transaction(async |_| customer.delete().await).await
}
```

`customer.email.as_str()` is the plain address. `{}` doesn't compile and `{:?}` prints `Ciphered(..)`, so that values don't end up in a log.

## Documentation

- [The guide](https://github.com/UpdevUK/laravel-waxjack/blob/main/docs/guide.md): models, searches, validation, logins, existing tables, new keys, tenants and tests.
- [Coming from PHP](https://github.com/UpdevUK/laravel-waxjack/blob/main/docs/from-php.md): what the PHP features are called here, how to move an application or share its tables, and every difference.
- [The reference](https://docs.rs/laravel-waxjack), with all options and their limits.

## Requirements

- Rust 1.99 and `laravel-rust` 0.7, with the feature for your database, such as `database-sqlite`
- SQLite, PostgreSQL, MySQL or MariaDB. The tests run on PostgreSQL 18, MySQL 8.4 and MariaDB 11.7.

## Crates

| Crate | Purpose |
|---|---|
| `laravel-waxjack` | The package that applications add |
| `laravel-waxjack-macros` | Its derive macro |
| `laravel-waxjack-engine` | Encryption and blind indexes, without the framework |

## Name

A wax jack is the stand that held the wax for sealing letters.

CipherSweet is a library by Paragon Initiative Enterprises, and Spatie makes the Laravel package for it. Waxjack isn't affiliated with either of them, or with Laravel.

## Changes and security

What changed is in the [changelog](https://github.com/UpdevUK/laravel-waxjack/blob/main/CHANGELOG.md). How to report a vulnerability is in the [security policy](https://github.com/UpdevUK/laravel-waxjack/blob/main/SECURITY.md).

## License

MIT. See [LICENSE.md](https://github.com/UpdevUK/laravel-waxjack/blob/main/LICENSE.md).
