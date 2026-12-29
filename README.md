# Waxjack

A Rust alternative to CipherSweet: searchable encrypted columns for [Laravel for Rust](https://crates.io/crates/laravel-rust) models. Chosen columns are ciphertext in the database and plain values in your code, and you can still find rows by exact match.

It does for Laravel for Rust what [spatie/laravel-ciphersweet](https://github.com/spatie/laravel-ciphersweet) does for Laravel. It uses the data formats of [paragonie/ciphersweet](https://github.com/paragonie/ciphersweet), so data can move between the two.

**In development.** There is no release yet, and no outside cryptographic review has taken place.

## Crates

| Crate | Purpose |
|---|---|
| `laravel-waxjack` | The package that applications add |
| `laravel-waxjack-macros` | Its derive macro |
| `laravel-waxjack-engine` | Encryption and blind indexes, without the framework |

## Name

A wax jack is the stand that held the wax for sealing letters.

CipherSweet is a library by Paragon Initiative Enterprises, and Spatie makes the Laravel package for it. Waxjack isn't affiliated with either of them.
