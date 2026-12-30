//! The settings, where the keys come from, and which mistakes stop the application.
#![allow(clippy::unwrap_used, reason = "a failed unwrap fails the test")]
#![allow(missing_docs, reason = "the model is an example")]

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use laravel::Application;
use laravel::config::database::ConnectionConfig;
use laravel::container::Container;
use laravel::db;
use laravel::foundation::{ApplicationBuilder, ServiceProvider};
use laravel::model::{create, model};
use laravel::testing::MakesConsoleRequests;
use laravel_waxjack::engine::{
    Backend, Boring, FieldKey, FipsAlgorithms, IndexError, IndexKey, KeyRing, Nacl, OpenError, Place, RootKey,
    SealError, SlowCost, Suite,
};
use laravel_waxjack::{
    BackendName, Ciphered, KeyFileFormat, KeyProvider, KeyType, ProviderName, TenantKeyProvider, Waxjack,
    WaxjackConfig, WaxjackServiceProvider, blind_indexes, key_ring,
};
use zeroize::Zeroizing;

const KEY: &str = "4e1c44f87b4cdf21808762970b356891db180a9dd9850e7baf2a79ff3ab8a2fc";
const OLD_KEY: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const OLDER_KEY: &str = "2222222222222222222222222222222222222222222222222222222222222222";
/// 32 characters of text.
const COLON_KEY: &str = "FAKE-KEY:NOT-FOR-PRODUCTION-0001";
const EMAIL: Place<'_> = Place {
    table: "users",
    column: "email",
};

fn configure<const N: usize>(variables: [(&str, &str); N]) -> ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs(variables)
        .with_providers(|providers| {
            providers.add(WaxjackServiceProvider);
        })
}

/// Starts an application and returns its keys.
async fn keys(application: ApplicationBuilder) -> laravel::Result<Arc<KeyRing>> {
    let app = application.create();
    app.boot().await?;

    app.scope(async || key_ring()).await
}

/// The message with which an application refuses to start, and everything it reported.
async fn refusal(application: ApplicationBuilder) -> String {
    let reported = Arc::new(Mutex::new(Vec::new()));
    let app = match with_reports(application, &reported).try_create() {
        Ok(app) => app,
        Err(error) => return error.to_string(),
    };
    let error = app.boot().await.expect_err("the application starts").to_string();
    let reported = reported.lock().unwrap().join("\n");

    format!("{error}\n{reported}")
}

fn with_reports(application: ApplicationBuilder, reported: &Arc<Mutex<Vec<String>>>) -> ApplicationBuilder {
    let reported = Arc::clone(reported);

    application.with_errors(move |errors, _| {
        errors.report_all(move |error| reported.lock().unwrap().push(error.to_string()));
    })
}

fn key_id(text: &str) -> String {
    RootKey::parse(text).unwrap().id()
}

fn key_file(name: &str, content: &[u8]) -> String {
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    std::fs::write(&path, content).unwrap();

    path.to_str().unwrap().to_owned()
}

#[test]
fn the_settings_have_defaults() {
    let app = configure([]).create();
    let config = app.config().section::<WaxjackConfig>();

    assert_eq!(config.key, None);
    assert_eq!(config.backend, BackendName::Nacl);
    assert_eq!(config.provider, ProviderName::String);
    assert_eq!((&config.file_path, config.file_format), (&None, None));
    assert!(config.require_transaction);
    assert!(config.previous_keys.is_empty() && config.previous_file_paths.is_empty());
    assert!(config.plaintext_columns.is_empty() && config.retired_prefixes.is_empty());
}

#[test]
fn the_settings_come_from_the_environment() {
    let app = configure([
        ("WAXJACK_KEY", KEY),
        ("WAXJACK_PREVIOUS_KEYS", "one, fips:two"),
        ("WAXJACK_BACKEND", "boring"),
        ("WAXJACK_PROVIDER", "file"),
        ("WAXJACK_FILE_PATH", "/run/secrets/key"),
        ("WAXJACK_PREVIOUS_FILE_PATHS", "/run/secrets/old,/run/secrets/older"),
        ("WAXJACK_FILE_FORMAT", "exact"),
        ("WAXJACK_REQUIRE_TRANSACTION", "false"),
        ("WAXJACK_PLAINTEXT_COLUMNS", "users.email, users.phone"),
        ("WAXJACK_RETIRED_PREFIXES", "kms1:"),
    ])
    .create();
    let config = app.config().section::<WaxjackConfig>();

    assert_eq!(config.key.as_deref(), Some(KEY));
    assert_eq!(config.previous_keys, ["one", "fips:two"]);
    assert_eq!(config.backend, BackendName::Boring);
    assert_eq!(config.provider, ProviderName::File);
    assert_eq!(config.file_path, Some("/run/secrets/key".into()));
    assert_eq!(config.previous_file_paths, ["/run/secrets/old", "/run/secrets/older"]);
    assert_eq!(config.file_format, Some(KeyFileFormat::Exact));
    assert!(!config.require_transaction);
    assert_eq!(config.plaintext_columns, ["users.email", "users.phone"]);
    assert_eq!(config.retired_prefixes, ["kms1:"]);
}

/// `docs/from-php.md` says so. Someone who copies them has to see that the key is missing, and not get values with
/// another one.
#[test]
fn the_names_of_the_php_package_have_no_effect() {
    let app = configure([
        ("CIPHERSWEET_KEY", KEY),
        ("CIPHERSWEET_BACKEND", "boring"),
        ("CIPHERSWEET_PROVIDER", "random"),
        ("CIPHERSWEET_FILE_PATH", "/run/secrets/key"),
    ])
    .create();
    let config = app.config().section::<WaxjackConfig>();

    assert_eq!((&config.key, &config.file_path), (&None, &None));
    assert_eq!(config.backend, BackendName::Nacl);
    assert_eq!(config.provider, ProviderName::String);
}

#[tokio::test]
async fn unknown_names_stop_the_application() {
    let cases = [
        ("WAXJACK_BACKEND", "`nacl`, `boring`, `fips`, `custom`"),
        ("WAXJACK_PROVIDER", "`string`, `file`, `random`, `custom`"),
        ("WAXJACK_FILE_FORMAT", "`text`, `exact`"),
    ];
    for (variable, names) in cases {
        let message = refusal(configure([("WAXJACK_KEY", KEY), (variable, "modern")])).await;

        assert!(message.contains(variable) && message.contains(names), "{message}");
    }
}

#[tokio::test]
async fn each_backend_can_be_chosen() -> laravel::Result<()> {
    for (name, prefix) in [("nacl", "nacl:"), ("boring", "brng:"), ("fips", "fips:")] {
        let ring = keys(configure([("WAXJACK_KEY", KEY), ("WAXJACK_BACKEND", name)])).await?;

        assert_eq!(ring.current().backend().prefix(), prefix);
        assert_eq!(ring.current().key().id(), key_id(KEY));
    }
    Ok(())
}

#[tokio::test]
async fn without_a_usable_key_the_application_starts_and_reports_it() {
    let cases = [
        (configure([]), "`WAXJACK_KEY` isn't set"),
        (configure([("WAXJACK_KEY", "")]), "`WAXJACK_KEY` isn't set"),
        // A new key couldn't read what the old one or PHP has encrypted.
        (
            configure([("CIPHERSWEET_KEY", KEY)]),
            "don't make a new key: set `WAXJACK_KEY` to the one that encrypted them, which PHP has in `CIPHERSWEET_KEY`",
        ),
        (configure([("WAXJACK_KEY", "too-short")]), "`WAXJACK_KEY` can't be used"),
    ];
    for (application, expected) in cases {
        let reported = Arc::new(Mutex::new(Vec::new()));
        let error = keys(with_reports(application, &reported))
            .await
            .unwrap_err()
            .to_string();

        assert!(error.contains(expected) && !error.contains("too-short"), "{error}");
        assert_eq!(*reported.lock().unwrap(), [error]);
    }
}

#[tokio::test]
async fn previous_keys_open_what_they_sealed() -> laravel::Result<()> {
    let previous = format!("{OLD_KEY},fips:{OLDER_KEY}");
    let old = keys(configure([("WAXJACK_KEY", OLD_KEY), ("WAXJACK_BACKEND", "boring")])).await?;
    let older = keys(configure([("WAXJACK_KEY", OLDER_KEY), ("WAXJACK_BACKEND", "fips")])).await?;
    let ring = keys(configure([
        ("WAXJACK_KEY", KEY),
        ("WAXJACK_BACKEND", "boring"),
        ("WAXJACK_PREVIOUS_KEYS", &previous),
    ]))
    .await?;

    for (sealed_by, is_current) in [(&ring, true), (&old, false), (&older, false)] {
        let stored = sealed_by.seal(EMAIL, b"", b"rob@example.com")?;
        let opened = ring.open(EMAIL, b"", &stored)?;
        assert_eq!(
            (&opened.bytes[..], opened.current),
            (&b"rob@example.com"[..], is_current)
        );
    }
    Ok(())
}

#[tokio::test]
async fn a_wrong_previous_key_stops_the_application() {
    let cases = [
        (format!("{OLD_KEY},secret"), "key 2 in `WAXJACK_PREVIOUS_KEYS`"),
        (format!("modern:{OLD_KEY}"), "one of `nacl`, `boring`, `fips`, `custom`"),
        ("fips:secret".to_owned(), "key 1 in `WAXJACK_PREVIOUS_KEYS`"),
        (format!("custom:{OLD_KEY}"), "`WaxjackConfig::use_backend`"),
    ];
    for (previous, expected) in cases {
        let message = refusal(configure([("WAXJACK_PREVIOUS_KEYS", &previous)])).await;

        assert!(message.contains(expected), "{message}");
        assert!(!message.contains("secret") && !message.contains(OLD_KEY), "{message}");
    }
}

#[tokio::test]
async fn a_key_file_is_read_as_its_format_says() -> laravel::Result<()> {
    let from_bytes = |bytes: &[u8]| RootKey::from_file(bytes.to_vec()).unwrap().id();
    let cases: [(&str, &[u8], Option<&str>, String); 5] = [
        ("exactly-32", &[7; 32], None, from_bytes(&[7; 32])),
        // `echo` writes a newline, which PHP takes for a part of the key.
        (
            "php",
            b"0123456789abcdef0123456789abcdef\n",
            Some("exact"),
            from_bytes(b"0123456789abcdef0123456789abcdef\n"),
        ),
        ("text", KEY.as_bytes(), Some("text"), key_id(KEY)),
        (
            "text-line",
            format!("{KEY}\n").leak().as_bytes(),
            Some("text"),
            key_id(KEY),
        ),
        (
            "text-windows",
            format!("{KEY}\r\n").leak().as_bytes(),
            Some("text"),
            key_id(KEY),
        ),
    ];
    for (name, content, format, expected) in cases {
        let ring = keys(configure([
            ("WAXJACK_PROVIDER", "file"),
            ("WAXJACK_FILE_PATH", &key_file(name, content)),
            ("WAXJACK_FILE_FORMAT", format.unwrap_or("null")),
        ]))
        .await?;

        assert_eq!(ring.current().key().id(), expected, "{name}");
    }
    Ok(())
}

#[tokio::test]
async fn a_key_file_that_gives_no_key_stops_the_application() {
    let file = |name: &str, content: &[u8], format: &'static str| {
        let path = key_file(name, content);
        configure([
            ("WAXJACK_PROVIDER", "file"),
            ("WAXJACK_FILE_PATH", &path),
            ("WAXJACK_FILE_FORMAT", format),
        ])
    };
    let cases = [
        (configure([("WAXJACK_PROVIDER", "file")]), "`WAXJACK_FILE_PATH`"),
        (
            configure([("WAXJACK_PROVIDER", "file"), ("WAXJACK_FILE_PATH", "/nowhere/key")]),
            "`/nowhere/key` in `WAXJACK_FILE_PATH` can't be read",
        ),
        (file("empty", b"", "null"), "the key is empty"),
        (file("empty-exact", b"", "exact"), "the key is empty"),
        (file("only-a-newline", b"\n", "text"), "the key is empty"),
        (
            file("short", b"0123456789", "exact"),
            "has 10 bytes, and a current key needs at least 32. To go on reading what it encrypted, make a new key and \
             put this file in `WAXJACK_PREVIOUS_FILE_PATHS`",
        ),
        (file("without-format", KEY.as_bytes(), "null"), "`WAXJACK_FILE_FORMAT`"),
        (file("not-text", &[0xff; 64], "text"), "the key isn't 64 hex digits"),
        // It would have 32 bytes if the last one were replaced, which takes three.
        (
            file("almost-text", b"0123456789abcdef0123456789abc\xff", "text"),
            "the key isn't 64 hex digits",
        ),
        (
            file("leading-blank", format!(" {KEY}").as_bytes(), "text"),
            "the key isn't 64 hex digits",
        ),
        (
            file("two-newlines", format!("{KEY}\n\n").as_bytes(), "text"),
            "the key isn't 64 hex digits",
        ),
        (
            configure([("WAXJACK_KEY", KEY), ("WAXJACK_FILE_PATH", "/run/secrets/key")]),
            "`WAXJACK_FILE_PATH` is set, but the key comes from `WAXJACK_KEY`",
        ),
    ];
    for (application, expected) in cases {
        let message = refusal(application).await;

        assert!(message.contains(expected), "{message}");
    }
}

#[tokio::test]
async fn previous_key_files_may_be_short() -> laravel::Result<()> {
    let files = format!("{},fips:{}", key_file("weak", b"weak"), key_file("old", &[7; 32]));
    let ring = keys(configure([
        ("WAXJACK_KEY", KEY),
        ("WAXJACK_PREVIOUS_FILE_PATHS", &files),
        ("WAXJACK_FILE_FORMAT", "exact"),
    ]))
    .await?;

    let weak = Suite::new(Arc::new(Nacl), RootKey::from_previous_file(b"weak".to_vec())?);
    let old = Suite::new(Arc::new(FipsAlgorithms), RootKey::from_file(vec![7; 32])?);
    for suite in [weak, old] {
        let stored = KeyRing::new(suite, []).seal(EMAIL, b"", b"rob@example.com")?;
        assert_eq!(*ring.open(EMAIL, b"", &stored)?.bytes, b"rob@example.com");
    }
    Ok(())
}

#[tokio::test]
async fn previous_key_files_can_hold_text() -> laravel::Result<()> {
    let ring = keys(configure([
        ("WAXJACK_KEY", KEY),
        (
            "WAXJACK_PREVIOUS_FILE_PATHS",
            &key_file("old-text", format!("{OLD_KEY}\n").as_bytes()),
        ),
        ("WAXJACK_FILE_FORMAT", "text"),
    ]))
    .await?;

    let old = Suite::new(Arc::new(Nacl), RootKey::parse(OLD_KEY)?);
    let stored = KeyRing::new(old, []).seal(EMAIL, b"", b"rob@example.com")?;
    assert_eq!(*ring.open(EMAIL, b"", &stored)?.bytes, b"rob@example.com");
    Ok(())
}

#[tokio::test]
async fn a_relative_key_file_starts_at_the_base_path() -> laravel::Result<()> {
    key_file("relative-key", &[7; 32]);
    let application = |path| {
        configure([
            ("APP_BASE_PATH", env!("CARGO_TARGET_TMPDIR")),
            ("WAXJACK_PROVIDER", "file"),
            ("WAXJACK_FILE_PATH", path),
        ])
    };

    let ring = keys(application("relative-key")).await?;
    assert_eq!(ring.current().key().id(), RootKey::from_file(vec![7; 32])?.id());

    let message = refusal(application("missing-key")).await;
    assert!(
        message.contains(concat!(env!("CARGO_TARGET_TMPDIR"), "/missing-key")),
        "{message}"
    );
    Ok(())
}

#[tokio::test]
async fn a_key_in_the_place_of_a_path_is_not_shown() {
    let previous = |value: String| {
        let variables = [("WAXJACK_KEY", KEY), ("WAXJACK_PREVIOUS_FILE_PATHS", &value)];
        (configure(variables), "`WAXJACK_PREVIOUS_FILE_PATHS`")
    };
    let current = configure([("WAXJACK_PROVIDER", "file"), ("WAXJACK_FILE_PATH", OLD_KEY)]);

    for (application, variable) in [
        (current, "`WAXJACK_FILE_PATH`"),
        previous(OLD_KEY.to_owned()),
        previous(format!("fips:{OLD_KEY}")),
        previous(format!("modern:{OLD_KEY}")),
        previous(COLON_KEY.to_owned()),
        previous(format!("fips:{COLON_KEY}")),
        previous(format!("modern:{COLON_KEY}")),
    ] {
        let message = refusal(application).await;
        assert!(
            message.contains(variable) && message.contains("looks like a key"),
            "{message}"
        );
        assert!(
            !message.contains(OLD_KEY) && !message.contains("NOT-FOR-PRODUCTION"),
            "{message}"
        );
    }

    let (application, _) = previous("FIPS:/run/secrets/old".to_owned());
    let message = refusal(application).await;
    assert!(
        message.contains("use one of `nacl`, `boring`, `fips`, `custom`"),
        "{message}"
    );
}

#[tokio::test]
async fn a_random_key_lasts_as_long_as_the_application() -> laravel::Result<()> {
    let app = configure([("WAXJACK_PROVIDER", "random")]).create();
    app.boot().await?;
    let [first, second] = [
        app.scope(async || key_ring()).await?,
        app.scope(async || key_ring()).await?,
    ];
    assert_eq!(first.current().key().id(), second.current().key().id());

    let other = keys(configure([("WAXJACK_PROVIDER", "random")])).await?;
    assert_ne!(first.current().key().id(), other.current().key().id());

    keys(configure([("WAXJACK_PROVIDER", "random"), ("APP_ENV", "local")])).await?;
    Ok(())
}

#[tokio::test]
async fn a_random_key_is_refused_in_production() {
    let message = refusal(configure([("WAXJACK_PROVIDER", "random"), ("APP_ENV", "production")])).await;

    assert!(message.contains("can't be used in production"), "{message}");
}

struct Vault {
    answer: Result<&'static str, &'static str>,
}

impl KeyProvider for Vault {
    async fn load(&self) -> laravel::Result<KeyRing> {
        tokio::time::sleep(Duration::from_millis(5)).await;
        let key = RootKey::parse(self.answer.map_err(laravel::Error::msg)?)?;

        Ok(KeyRing::new(Suite::new(Arc::new(Boring), key), []))
    }
}

fn with_vault(application: ApplicationBuilder, answer: Result<&'static str, &'static str>) -> ApplicationBuilder {
    application.with_config(move |config, _| {
        config.section_mut::<WaxjackConfig>().use_provider(Vault { answer });
    })
}

#[tokio::test]
async fn an_application_can_bring_its_own_key_provider() -> laravel::Result<()> {
    let ring = keys(with_vault(configure([("WAXJACK_RETIRED_PREFIXES", "kms1:")]), Ok(KEY))).await?;

    assert_eq!(ring.current().key().id(), key_id(KEY));
    assert_eq!(ring.current().backend().prefix(), "brng:");
    assert!(ring.prefixes().contains(&"kms1:"));
    Ok(())
}

#[tokio::test]
async fn a_key_provider_that_fails_stops_the_application() {
    let message = refusal(with_vault(configure([]), Err("the vault is sealed"))).await;
    assert!(message.contains("the vault is sealed"), "{message}");

    // A key that `WAXJACK_KEY` could correct later, but a vault can't.
    let message = refusal(with_vault(configure([]), Ok("too-short"))).await;
    assert!(message.contains("the key isn't 64 hex digits"), "{message}");

    let message = refusal(configure([("WAXJACK_PROVIDER", "custom")])).await;
    assert!(message.contains("`WaxjackConfig::use_provider`"), "{message}");
}

/// Gives a ring whose previous key has a backend that breaks a rule.
struct CarelessVault;

impl KeyProvider for CarelessVault {
    async fn load(&self) -> laravel::Result<KeyRing> {
        let suite = |backend: Arc<dyn Backend>| Ok::<_, laravel::Error>(Suite::new(backend, RootKey::parse(KEY)?));

        Ok(KeyRing::new(
            suite(Arc::new(Nacl))?,
            [suite(Arc::new(Own::careless()))?],
        ))
    }
}

#[tokio::test]
async fn the_backends_of_a_key_provider_are_checked() {
    let message = refusal(configure([]).with_config(|config, _| {
        config.section_mut::<WaxjackConfig>().use_provider(CarelessVault);
    }))
    .await;

    assert!(message.contains("the custom backend can't be used"), "{message}");
}

/// The `nacl` cipher under another prefix. It can forget to look at the row that a value belongs to.
struct Own {
    prefix: &'static str,
    checks_the_row: bool,
}

impl Own {
    fn correct() -> Self {
        Self {
            prefix: "own1:",
            checks_the_row: true,
        }
    }

    fn careless() -> Self {
        Self {
            checks_the_row: false,
            ..Self::correct()
        }
    }

    fn bound_to<'a>(&self, aad: &'a [u8]) -> &'a [u8] {
        if self.checks_the_row { aad } else { b"" }
    }
}

impl Backend for Own {
    fn prefix(&self) -> &'static str {
        self.prefix
    }

    fn seal(&self, key: &FieldKey, aad: &[u8], plaintext: &[u8]) -> Result<String, SealError> {
        Nacl.seal(key, self.bound_to(aad), plaintext)
    }

    fn open(&self, key: &FieldKey, aad: &[u8], body: &str) -> Result<Zeroizing<Vec<u8>>, OpenError> {
        Nacl.open(key, self.bound_to(aad), body)
    }

    fn index_fast(&self, key: &IndexKey, input: &[u8], bits: u16) -> Result<Zeroizing<Vec<u8>>, IndexError> {
        Nacl.index_fast(key, input, bits)
    }

    fn index_slow(
        &self,
        key: &IndexKey,
        input: &[u8],
        bits: u16,
        cost: SlowCost,
    ) -> Result<Zeroizing<Vec<u8>>, IndexError> {
        Nacl.index_slow(key, input, bits, cost)
    }
}

fn with_backend(backend: Own, then: fn(&mut WaxjackConfig)) -> ApplicationBuilder {
    configure([("WAXJACK_KEY", KEY)]).with_config(move |config, _| {
        then(config.section_mut::<WaxjackConfig>().use_backend(backend));
    })
}

/// Keeps the custom backend for old values only.
fn move_on(config: &mut WaxjackConfig) {
    config.backend = BackendName::Nacl;
    config.previous_keys = vec![format!("custom:{KEY}")];
}

#[tokio::test]
async fn an_application_can_bring_its_own_backend() -> laravel::Result<()> {
    let ring = keys(with_backend(Own::correct(), |_| {})).await?;
    let stored = ring.seal(EMAIL, b"", b"rob@example.com")?;
    assert!(stored.starts_with("own1:"));

    let opened = keys(with_backend(Own::correct(), move_on))
        .await?
        .open(EMAIL, b"", &stored)?;
    assert_eq!((&opened.bytes[..], opened.current), (&b"rob@example.com"[..], false));

    // The last one counts.
    let replaced = with_backend(Own::careless(), |config| {
        config.use_backend(Own::correct());
    });
    keys(replaced).await?;
    Ok(())
}

#[model(hooks)]
#[derive(Waxjack)]
pub struct User {
    pub id: i64,
    #[serde(skip)]
    #[blind_index(email_index)]
    pub email: Ciphered<String, UserEmail>,
}

/// From the first save to the commands, a model works with it as with any other backend.
#[tokio::test]
async fn a_model_works_with_a_backend_of_the_application() -> laravel::Result<()> {
    let mut connection = ConnectionConfig::new("sqlite::memory:");
    connection.max_connections = 1;
    let app = with_backend(Own::correct(), |_| {})
        .with_config(|config, _| {
            config.database.default = "app".into();
            config.database.add_connection("app", connection);
        })
        .create();

    app.scope(async || {
        let connection = db::default_connection()?;
        connection
            .schema()
            .create("users", |table| {
                table.id();
                table.text("email");
            })
            .await?;
        connection
            .schema()
            .create("blind_indexes", |table| blind_indexes(table, KeyType::Integer))
            .await?;
        create!(User {
            email: "rob@example.com"
        })
        .await?;
        db::table("users")
            .insert(db::values! { email: "ann@example.com" })
            .await?;

        app.command("waxjack:check User").await.assert_exit_code(1);
        app.command("waxjack:encrypt User").await.assert_exit_code(0);
        app.command("waxjack:check User").await.assert_exit_code(0);

        let stored = db::table("users").pluck::<String>("email").await?;
        assert!(stored.iter().all(|value| value.starts_with("own1:")), "{stored:?}");
        for email in ["rob@example.com", "ann@example.com"] {
            let user = User::email_index.first(User::query(), email).await?;
            assert_eq!(*user.unwrap().email, email);
        }
        Ok(())
    })
    .await
}

#[tokio::test]
async fn a_custom_backend_that_breaks_a_rule_stops_the_application() {
    for application in [
        with_backend(Own::careless(), |_| {}),
        with_backend(Own::careless(), move_on),
    ] {
        let message = refusal(application).await;
        assert!(
            message.contains("another binding must give `OpenError::NotAuthentic`"),
            "{message}"
        );
    }

    let taken = Own {
        prefix: "nacl:",
        ..Own::correct()
    };
    let message = refusal(with_backend(taken, |_| {})).await;
    assert!(message.contains("belong to the built-in backends"), "{message}");

    let message = refusal(configure([("WAXJACK_KEY", KEY), ("WAXJACK_BACKEND", "custom")])).await;
    assert!(message.contains("`WaxjackConfig::use_backend`"), "{message}");
}

#[tokio::test]
async fn malformed_lists_stop_the_application() {
    let (prefixes, columns) = ("WAXJACK_RETIRED_PREFIXES", "WAXJACK_PLAINTEXT_COLUMNS");
    for (variable, value, expected) in [
        (prefixes, "kms1:,KMS", "`KMS`"),
        (columns, "users.email,phone", "`phone`"),
        (columns, "users.", "`users.`"),
        (columns, ".email", "`.email`"),
        (columns, "users..email", "`users..email`"),
        (columns, "users.email;users.phone", "`users.email;users.phone`"),
        (columns, "users.email users.phone", "`users.email users.phone`"),
        (columns, "users.*", "`users.*`"),
    ] {
        // A missing key doesn't hide them, and they matter with a provider of the application's own too.
        let applications = [
            configure([(variable, value)]),
            with_vault(configure([(variable, value)]), Ok(KEY)),
            configure([(variable, value)]).with_config(|config, _| {
                config.section_mut::<WaxjackConfig>().use_tenant_provider(NoTenants);
            }),
        ];
        for application in applications {
            let message = refusal(application).await;
            assert!(message.contains(variable) && message.contains(expected), "{message}");
        }
    }
}

#[tokio::test]
async fn a_plaintext_column_can_name_its_schema() -> laravel::Result<()> {
    let columns = ("WAXJACK_PLAINTEXT_COLUMNS", "shop.users.email");

    keys(configure([("WAXJACK_KEY", KEY), columns])).await.map(drop)
}

#[tokio::test]
async fn nothing_that_can_be_printed_shows_a_key() -> laravel::Result<()> {
    let app = configure([("WAXJACK_KEY", KEY), ("WAXJACK_PREVIOUS_KEYS", OLD_KEY)]).create();
    app.boot().await?;
    let ring = app.scope(async || key_ring()).await?;

    let printed = format!("{:?} {ring:?}", app.config().section::<WaxjackConfig>());
    assert!(printed.contains("[hidden]"));
    assert!(
        !printed.contains(&KEY[..8]) && !printed.contains(&OLD_KEY[..8]),
        "{printed}"
    );
    Ok(())
}

struct NoTenants;

impl TenantKeyProvider for NoTenants {
    async fn load(&self, tenant: &str) -> laravel::Result<KeyRing> {
        Err(laravel::Error::msg(format!("there is no tenant `{tenant}`")))
    }
}

struct Early;

impl ServiceProvider for Early {
    async fn boot(&self, _: &Container) -> laravel::Result<()> {
        key_ring().map(drop)
    }
}

#[tokio::test]
async fn keys_need_the_service_provider() {
    let application = || Application::configure().for_testing(env!("CARGO_MANIFEST_DIR"));
    let error = keys(application()).await.unwrap_err().to_string();
    assert!(error.contains("add `WaxjackServiceProvider`"), "{error}");

    let message = refusal(application().with_providers(|providers| {
        providers.add(Early);
        providers.add(WaxjackServiceProvider);
    }))
    .await;
    assert!(
        message.contains("must come after `WaxjackServiceProvider`"),
        "{message}"
    );
}
