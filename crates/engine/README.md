# laravel-waxjack-engine

Encrypts values and computes blind indexes in the formats of [CipherSweet](https://github.com/paragonie/ciphersweet), without a framework. The tests compare the output with that of the PHP library.

This crate is a part of [Waxjack](https://github.com/UpdevUK/laravel-waxjack), searchable encrypted columns for Laravel for Rust. In an application, use [`laravel-waxjack`](https://crates.io/crates/laravel-waxjack), which builds on it.

It is a beta: the API can change, and there has been no outside review of the cryptography.
