# Changelog

The three crates are released together with the same version. Before 1.0, a minor version can change the API. What is stored in the database stays readable, or the entry says how to convert it.

## 0.1.0

The first release.

- Encrypted columns for text, bytes, numbers, booleans and JSON documents, in the formats of CipherSweet.
- Blind indexes over one or more columns, to find rows by exact match.
- `waxjack:encrypt`, `waxjack:check` and `waxjack:generate-key`, to encrypt tables that have rows and to replace a key.
- Validation rules for unique and existing values.
- Values that are tied to their row, and a key for each tenant.
- SQLite, PostgreSQL, MySQL and MariaDB.
