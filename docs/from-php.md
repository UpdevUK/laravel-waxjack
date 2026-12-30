# Coming from PHP

This page is for applications that use [spatie/laravel-ciphersweet](https://github.com/spatie/laravel-ciphersweet). It compares with version 1.10.0 of that package and version 4.12.0 of `paragonie/ciphersweet`. The [guide](guide.md) shows how to do each thing here.

- [What things are called](#what-things-are-called)
- [Move an application](#move-an-application)
- [Share tables with a PHP application](#share-tables-with-a-php-application)
- [What works differently](#what-works-differently)
- [What isn't included](#what-isnt-included)
- [What isn't copied](#what-isnt-copied)

## What things are called

A model says the same things as `configureCipherSweet` in PHP, but beside each field:

```php
class User extends Model implements CipherSweetEncrypted
{
    use UsesCipherSweet;

    public static function configureCipherSweet(EncryptedRow $encryptedRow): void
    {
        $encryptedRow
            ->addTextField('email')
            ->addBlindIndex('email', new BlindIndex('email_index'))
            ->addOptionalTextField('phone')
            ->addBlindIndex('phone', new BlindIndex('phone_index', [new DigitsOnly()], 32, true))
            ->addOptionalIntegerField('age');
    }
}
```

```rust
#[model(hooks, morph = "App\\Models\\User")]
#[derive(Waxjack)]
pub struct User {
    pub id: i64,
    #[serde(skip)]
    #[blind_index(email_index)]
    pub email: Ciphered<String, UserEmail>,
    #[serde(skip)]
    #[blind_index(phone_index(digits_only, bits = 32, fast))]
    pub phone: Option<Ciphered<String, UserPhone>>,
    #[serde(skip)]
    pub age: Option<Ciphered<i64, UserAge>>,
}
```

### Models

| In PHP | Here |
|---|---|
| `addTextField`, `addField` | `Ciphered<String, ..>`, or `Ciphered<Vec<u8>, ..>` for bytes |
| A text field with an `array` or enum cast | `Ciphered<Json<T>, ..>` without `leaves`, or `Ciphered<String, ..>` that you convert yourself |
| `addIntegerField`, `addFloatField`, `addBooleanField` | `Ciphered<i64, ..>` or another integer, `Ciphered<f64, ..>`, `Ciphered<bool, ..>` |
| `addOptional…Field` | `Option<Ciphered<..>>` |
| `addJsonField` with a `JsonFieldMap` | `Ciphered<Json<T>, ..>` with `leaves(..)` and `clear(..)` |
| `addBlindIndex` | `#[blind_index(name(..))]` |
| `Lowercase`, `DigitsOnly`, `AlphaCharactersOnly`, `AlphaNumericCharactersOnly`, `FirstCharacter`, `LastFourDigits` | `lowercase`, `digits_only`, `alpha`, `alphanumeric`, `first_character`, `last_four_digits` |
| A `TransformationInterface` of your own | `with = path::to::function` |
| `$filterBits`, `$fastHash` | `bits = 32` and `fast` |
| `$hashConfig` | `cost(opslimit = 5, memlimit = 67_108_864, iterations = 60_000)` |
| `CompoundIndex` | `#[blind_index(name(columns(first, second)))]` on the model |
| A `RowTransformationInterface` | `pack = path::to::function` |
| `AAD`, `setAadSourceField`, `setAutoBindContext`, `setPrimaryKeyColumnName` | `bind`, `aad` and `literal`. The reference has a table |

### Everything else

| In PHP | Here |
|---|---|
| `User::whereBlind('email', 'email_index', $email)->first()` | `User::email_index.first(User::query(), email)` |
| `whereBlind` and `orWhereBlind` in a larger query | `User::email_index.matches(email)`, and `\|` between two |
| `CipherSweetDecryption::suspend`, `decryptNow`, `isEncryptedInMemory` | A `Sealed` field, with `open()` |
| `EncryptedUniqueRule`, `Rule::encryptedUnique` | `EncryptedUnique::new(User::email_index)` |
| `EncryptedExistsRule`, `Rule::encryptedExists` | `EncryptedExists::new(User::email_index)` |
| `updateBlindIndexes` | `sync(&user)` |
| `ciphersweet:generate-key` | `waxjack:generate-key`, with other options |
| `ciphersweet:encrypt` | `waxjack:encrypt`, with other options. `waxjack:check` is new |
| `CIPHERSWEET_KEY` | `WAXJACK_KEY` |
| `CIPHERSWEET_BACKEND` | `WAXJACK_BACKEND` |
| `CIPHERSWEET_PROVIDER` | `WAXJACK_PROVIDER` |
| `CIPHERSWEET_FILE_PATH` | `WAXJACK_FILE_PATH` |
| `CIPHERSWEET_PERMIT_EMPTY` | Not needed. A query for some columns gives another type than the model, so it can't be saved by accident |
| A `custom` backend or provider | `use_backend` and `use_provider` in `with_config` |
| A `MultiTenantProvider` | `use_tenant_provider` and `for_tenant` |

## Move an application

The formats are the same, so the rows that PHP has written can be read and found as they are.

1. Copy the settings to the new application under their [new names](#everything-else): `CIPHERSWEET_KEY` becomes `WAXJACK_KEY`, and `CIPHERSWEET_BACKEND` becomes `WAXJACK_BACKEND`. The old names have no effect here. If PHP reads the key from a file, also set `WAXJACK_FILE_FORMAT=exact`, because PHP takes every byte of the file as part of the key. If the key is 32 characters of text with a `$`, put it in single quotes in `.env`.
2. Declare the models with the same names for tables, columns and indexes, because the keys depend on them. The table name is what `getTable()` returns. If the PHP connection has a `prefix`, the keys depend on the name without it: `#[model(hooks, table = "app_users")]` with `#[waxjack(table = "users", blind_indexes = "app_blind_indexes")]`.
3. Give each model the morph name that is in `blind_indexes.indexable_type`: `morph = "App\\Models\\User"`, or the name from your morph map.
4. Put `#[waxjack(shared_with_php)]` on the models for now, and run `laravel waxjack:check`. It changes nothing. It names the rows that it can't read, and tells how many index rows are missing or different. `matches` doesn't compile until step 6.
5. Switch PHP off, and add a column to the index table. It says what an index row was made from, so that `matches` can leave out rows by a value that they no longer have:

   ```rust
   pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
       tx.schema().alter("blind_indexes", add_source).await
   }
   ```

6. Remove `shared_with_php`. Searches need the column from then on.
7. Fill the column, and correct what step 4 has found:

   ```sh
   laravel waxjack:encrypt
   laravel waxjack:check
   ```

What to look at in your data:

- **Soft deleted rows:** there are no soft deletes here, so these are rows like any other. PHP has removed their blind indexes, and `waxjack:encrypt` writes them again. **Then a deleted user can log in**, and their address counts as taken. Before step 7, add a filter to every query, to `find_for_login` and to the rules, as in `User::query().filter(User::deleted_at.is_null())` and `EncryptedUnique::new(User::email_index).filter(User::deleted_at.is_null())`. Or delete these rows for good.
- **Booleans from `addBooleanField`:** PHP encrypts their NULL, and no Rust type can read that. `waxjack:encrypt` replaces it with a real NULL if the field is an `Option`.
- **Documents from `addNullableJsonField`:** PHP can turn a NULL into `[]`. The reference has the query that sets them to NULL again.
- **Compound indexes over columns that aren't encrypted:** PHP hashes booleans as `0` and `1`, dates with a time, numbers from a form as text, and leaves out a column that `create` wasn't given. A search doesn't find these rows until `waxjack:encrypt` has run. On SQLite, PHP also stores the time in the column, and a `Date` can't read that. When PHP is off, cut it off first: `update users set born = date(born)`.
- **Keys in capital letters:** Rust writes a `Ulid` or `Uuid` in lower case. If PHP has stored some in capitals, `find` doesn't find them.

## Share tables with a PHP application

Both can write to the same tables. Do steps 1 to 4 [above](#move-an-application): the key, the names, the morph name and the check. Keep the option on each model, and leave the `blind_indexes` table as PHP made it:

```text
#[waxjack(shared_with_php)]
```

- `matches` isn't available then, because the table doesn't say if an index row is out of date. `first` and `get` are, and they check what they find. For a condition there is `might_match`. It goes by the hash alone, so compare the values yourself.
- In PHP, declare booleans that can be NULL with `addOptionalBooleanField`. It reads the NULL of both. Then run `waxjack:encrypt` here, because Rust can't read the NULLs that PHP has encrypted before.
- `waxjack:encrypt` writes blind indexes for [soft deleted rows](#move-an-application) here too, so they need a filter.
- In an index over several columns, PHP hashes a boolean that isn't encrypted as 0 or 1 each time it saves a row that it has read. A search here misses the row then. Encrypt that column too, or leave it out of the index.
- PHP has one key. To replace it, stop PHP, replace the key here, run `waxjack:encrypt` and `waxjack:check`, and start PHP with the new key.
- With a value that is bound to its row, PHP needs the key before it saves the row. The package encrypts before `HasUlids` makes the key, so set it yourself: `'id' => strtolower((string) Str::ulid())`.
- `insert`, `upsert` and updates with a query don't write index rows here. PHP doesn't find such a row either until `sync` has run.

## What works differently

**Saving**

- An indexed value has to be saved and deleted in a transaction. `WAXJACK_REQUIRE_TRANSACTION=false` turns this off.
- A nullable column takes `secret(value)`.
- An update encrypts the columns that have changed. PHP encrypts all of them each time.
- Writes without events are encrypted too. PHP stores plaintext then. Only their blind indexes need `sync`.
- NULL has no index row. In PHP, a search for an empty text also finds the rows with NULL.
- Changing a column that others are bound to encrypts these again. This needs a transaction, whatever the setting says.
- The index rows follow when the key of a model changes.

**Searching**

- `first` and `get` compare the decrypted values. PHP goes by the hash, so with a short index it returns rows with other values.
- Numbers and several columns can be searched. `whereBlind` can't do that.
- A row that can't be decrypted is reported and left out by `first` and `get`. In PHP the query fails.
- `matches` is only there for indexes of at least 64 bits over encrypted columns, and it has no `!`.
- A compound index can't cover floats, decimals and times.

**Validating**

- The rules compare the decrypted values as well.
- `ignore(0)` leaves out the row with key 0. For another column than the key, use `filter`.
- `EncryptedExists` can have filters.

**JSON**

- A key that is in neither list is refused. PHP stores it without encryption.
- `strict` is off unless you turn it on.
- `notes[*]` stands for every position of a list.

**Keys and commands**

- `waxjack:encrypt` doesn't take a key. The new key is set first, and the old one stays in `WAXJACK_PREVIOUS_KEYS`, so the application can go on.
- `waxjack:generate-key` doesn't replace a key without `--rotate` or `--force`.
- An unknown backend or provider stops the application. PHP takes `nacl` for an unknown backend, and random keys for an unknown provider.
- A `WAXJACK_FILE_PATH` without `WAXJACK_PROVIDER=file` stops the application. PHP ignores it.
- `WAXJACK_PROVIDER=random` makes one key when the application starts. PHP makes a new one each time it needs a key, so it can't read what it has just written.
- `--desc` takes the place of the sort direction, and `--from-table` that of the table name.

**Tenants**

- A tenant is active in one scope, and not in the whole process.
- `nacl` keys are refused there. PHP takes them, although its library says that this backend isn't meant for it.

**Models**

- Encrypted fields aren't in a serialized model. PHP has them in `toArray()`.
- There is no `getCipherSweetEncryptedRow`. For work without a model, use `laravel_waxjack::engine`.
- Index names are ASCII, and a hash has at most 512 bits.
- There are no soft deletes and no table prefix, because the framework has none.

## What isn't included

Spatie's package offers none of these itself. They can only be reached through the library below it:

- `EncryptedFile`, for files
- `EncryptedMultiRows`, for one configuration over several tables
- typed indexes, `setTypedIndexes`, which store a type beside the hash
- the planner, which suggests sizes for indexes
- keys for other purposes that are derived from the main key, and keys from a password

If you need one of them, please open an issue.

## What isn't copied

These are mistakes or surprises of the PHP package. If your application relies on one, change it before you move.

- Saving without events stores plaintext.
- A model that was read with only some of its encrypted columns can be saved. PHP then writes NULL over the optional ones that are missing, and encrypts the others twice.
- `ciphersweet:encrypt` encrypts a column twice if a row has one that is encrypted and one that isn't.
- `ciphersweet:encrypt` doesn't add a new blind index to rows that are encrypted already.
- The row and its blind indexes are written one after the other, so a crash in between leaves a row that no search finds.
- `ciphersweet:generate-key` replaces the key without a question outside of production.
