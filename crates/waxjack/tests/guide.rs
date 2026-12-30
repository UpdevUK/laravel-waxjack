//! The application in the documentation: every Rust block in `README.md` and `docs` is copied from here or from
//! `guide_keys.rs`.
#![allow(clippy::unwrap_used, reason = "a failed unwrap fails the test")]
#![allow(missing_docs, missing_debug_implementations, reason = "the types are examples")]

mod support;

use laravel::Application;
use laravel::auth::{MustVerifyEmail, RememberToken, TwoFactorCredentials, TwoFactorUpdate, UserProvider};
use laravel::db::{self, Transaction, col, values};
use laravel::foundation::ApplicationBuilder;
use laravel::str::Ulid;
use laravel::testing::MakesHttpRequests;
use laravel_waxjack::{KeyType, blind_indexes};
use serde_json::json;

use crate::clinic::{Document, Patient};
use crate::logins::{User, Users};
use crate::support::KEY;
use crate::support::commands::{run, set_app};

/// `README.md`
mod quick_start {
    pub mod migration {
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
    }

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
}

/// `docs/guide.md`
mod clinic {
    use laravel::db;
    use laravel::model::{create, model, update};
    use laravel::prelude::*;
    use laravel::str::Ulid;
    use laravel_waxjack::{Ciphered, EncryptedUnique, Sealed, Waxjack, secret};
    use serde::{Deserialize, Serialize};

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

    #[derive(Serialize)]
    pub struct PatientPage {
        id: i64,
        name: String,
    }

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

    pub async fn search(email: &str, name: &str, town: &str) -> laravel::Result<()> {
        // One patient, or every patient with these last four digits.
        let patient = Patient::email_index.first(Patient::query(), email).await?;
        let patients = Patient::ssn_last_four.get(Patient::query(), "6789").await?;

        // The query can have conditions, an order and a page of its own.
        let in_town = Patient::query().filter(Patient::town.eq(town)).order_by(Patient::id);
        let patients_in_town = Patient::ssn_last_four.get(in_town.limit(20), "6789").await?;

        // A search for two columns at once.
        let namesake = Patient::name_and_town.first(Patient::query(), (name, town)).await?;

        // A condition, to combine with others.
        let has_email = Patient::email_index.matches(email).await?;
        let count = Patient::query().filter(has_email).count().await?;
        assert_eq!((patients.len(), patients_in_town.len(), count), (2, 1, 1));
        assert_eq!(patient.unwrap().id, namesake.unwrap().id);
        Ok(())
    }

    pub async fn ann() -> laravel::Result<Patient> {
        create!(Patient {
            name: "Ann Lee",
            town: "York",
            email: "ann@example.com",
            ssn: None,
            weight: None,
        })
        .await
    }

    pub async fn weigh(mut patient: Patient, weight: f64) -> laravel::Result<()> {
        update!(patient { weight: secret(weight) }).await
    }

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

    #[derive(Clone, PartialEq, Serialize, Deserialize)]
    pub struct Details {
        pub doctor: String,
        pub visit: String,
    }

    pub async fn change_email(mut patient: Patient, email: &str) -> laravel::Result<()> {
        db::transaction(async |_| update!(patient { email: email }).await).await
    }

    pub async fn write(patient: &Patient, text: &str) -> laravel::Result<Ulid> {
        let document = db::transaction(async |_| {
            create!(Document {
                patient_id: patient.id,
                text: text,
                details: db::Json(Details {
                    doctor: "Dr Moss".into(),
                    visit: "2026-12-30".into(),
                }),
            })
            .await
        })
        .await?;

        // `text` is `Sealed`, so it's decrypted here and not when the row is read.
        assert_eq!(document.text.open()?, text);
        Ok(document.id)
    }

    /// Imports and changes with a query don't touch the blind indexes.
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
}

/// `docs/guide.md`, "Log users in"
mod logins {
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

    mod model {
        use laravel::auth::{Authenticatable, MustVerifyEmail, RememberToken, TwoFactorCredentials};
        use laravel::crypt::Encrypted;
        use laravel::hash::PasswordHash;
        use laravel::model::model;
        use laravel::time::Timestamp;
        use laravel_waxjack::{Ciphered, Waxjack};

        #[model(hooks)]
        #[derive(Waxjack, Authenticatable, MustVerifyEmail)]
        pub struct User {
            pub id: i64,
            #[serde(skip)]
            #[blind_index(email_index(lowercase))]
            pub email: Ciphered<String, UserEmail>,
            pub email_verified_at: Option<Timestamp>,
            #[serde(skip)]
            pub password: PasswordHash,
            #[serde(skip)]
            pub remember_token: Option<RememberToken>,
            #[serde(skip)]
            pub two_factor: Option<Encrypted<TwoFactorCredentials>>,
        }
    }

    use laravel::auth::{Auth, EmailVerification, TwoFactor, TwoFactorCredentials};
    use laravel::hash::Password;
    use laravel::model::create;
    use laravel::prelude::*;

    pub use self::model::User;

    pub async fn create_user(email: &str, password: &str) -> laravel::Result<User> {
        create!(User {
            email: email,
            password: &Password::from(password.to_owned()),
        })
        .await
    }

    pub async fn protect(user: &mut User, credentials: &TwoFactorCredentials) -> laravel::Result<()> {
        update!(user {
            two_factor: credentials
        })
        .await
    }

    /// While the rows of `users` are being encrypted.
    pub async fn find_user(email: &str) -> laravel::Result<Option<User>> {
        if let Some(user) = User::email_index.first(User::query(), email).await? {
            return Ok(Some(user));
        }

        User::query().filter(db::col("email").eq(email)).first().await
    }

    #[laravel::input]
    #[validate(anyone)]
    pub struct Login {
        #[validate(required, email)]
        email: String,
        #[validate(required)]
        password: Password,
    }

    pub async fn log_in(auth: Auth<User>, form: Valid<Login>) -> laravel::Result<&'static str> {
        auth.attempt(&form.email, &form.password).await?;

        Ok("Welcome")
    }

    #[laravel::input]
    #[validate(anyone)]
    pub struct Challenge {
        #[validate(required)]
        code: Password,
    }

    #[laravel::auth::page(two_factor_challenge)]
    pub async fn show_challenge() -> &'static str {
        "Enter a code"
    }

    pub async fn challenge(two_factor: TwoFactor<User>, form: Valid<Challenge>) -> laravel::Result<&'static str> {
        two_factor.challenge(&form.code).await?;

        Ok("Welcome")
    }

    pub async fn verification_link(
        user: Authenticated<User>,
        verification: EmailVerification<User>,
    ) -> laravel::Result<String> {
        verification.url(&user)
    }

    #[laravel::auth::page(verify_email)]
    pub async fn verify(verification: EmailVerification<User>) -> laravel::Result<&'static str> {
        verification.verify().await?;

        Ok("Verified")
    }
}

/// `docs/from-php.md`
mod moved {
    pub mod migration {
        use laravel::db::Transaction;
        use laravel_waxjack::add_source;

        pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
            tx.schema().alter("blind_indexes", add_source).await
        }
    }

    use laravel::model::model;
    use laravel_waxjack::{Ciphered, Waxjack};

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
}

fn app() -> Application {
    configure().create()
}

/// Step 2 of "Encrypt a table that has rows".
fn app_during_the_move() -> Application {
    configure()
        .with_env("WAXJACK_PLAINTEXT_COLUMNS", "users.email")
        .create()
}

fn configure() -> ApplicationBuilder {
    use clinic::admit;
    use logins::{challenge, log_in, show_challenge, verification_link, verify};

    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_env("WAXJACK_KEY", KEY)
        .with_config(|config, _| {
            config.database.default = "app".into();
            config.database.add_connection("app", support::sqlite());
        })
        .with_providers(|providers| {
            providers.add(laravel_waxjack::WaxjackServiceProvider);
        })
        .with_services(|app| {
            app.singleton(async |_| Ok(Users));
        })
        .with_auth(|auth, _| {
            auth.session::<Users>();
        })
        .with_auth(|auth, _| {
            // Pages are looked for in the crate of the application, and this is a crate of its own.
            auth.discover(env!("CARGO_CRATE_NAME"));
        })
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.post("/patients", admit);
                route.post("/login", log_in);
                route.get("/two-factor-challenge", show_challenge);
                route.post("/two-factor-challenge", challenge);
                route.get("/verification-link", verification_link);
                route.get("/verify-email/{id}/{hash}", verify);
            });
        })
}

async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("patients", |table| {
            table.id();
            table.string("town");
            table.text("name");
            table.text("email");
            table.text("ssn").nullable();
            table.text("weight").nullable();
        })
        .await?;
    tx.schema()
        .create("users", |table| {
            table.id();
            table.text("email");
            table.string("password");
            table.string("remember_token").nullable();
            table.text("two_factor").nullable();
            table.timestamp("email_verified_at").nullable();
        })
        .await?;
    tx.schema()
        .create("documents", |table| {
            table.ulid("id").primary();
            table.foreign_id("patient_id");
            table.text("text");
            table.json("details");
        })
        .await?;
    tx.schema()
        .create("document_indexes", |table| blind_indexes(table, KeyType::Ulid))
        .await?;
    tx.schema()
        .create("blind_indexes", |table| blind_indexes(table, KeyType::Integer))
        .await
}

/// A check constraint, for after the first `waxjack:check` that succeeds.
mod lock {
    use laravel::db::Transaction;
    use laravel_waxjack::is_ciphertext;

    pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
        tx.schema()
            .alter("patients", |table| {
                table.check("patients_email_check", is_ciphertext("email"));
            })
            .await
    }
}

/// The Rust blocks of a document. One in a list is indented, and so is its code.
fn blocks(document: &str) -> Vec<Vec<&str>> {
    let mut blocks = Vec::new();
    let mut lines = document.lines();
    while let Some(line) = lines.next() {
        let Some(indent) = line.strip_suffix("```rust") else {
            continue;
        };
        let code = lines.by_ref().map(|line| line.strip_prefix(indent).unwrap_or(line));
        blocks.push(code.take_while(|line| *line != "```").collect());
    }

    blocks
}

#[test]
fn the_code_in_the_documentation_is_copied_from_here() {
    let source = concat!(include_str!("guide.rs"), include_str!("guide_keys.rs"));
    let mut others = Vec::new();
    for (name, document) in [
        ("README.md", include_str!("../../../README.md")),
        ("guide.md", include_str!("../../../docs/guide.md")),
        ("from-php.md", include_str!("../../../docs/from-php.md")),
    ] {
        let blocks = blocks(document);
        assert_eq!(blocks.len(), document.matches("```rust").count(), "{name}");
        assert!(!blocks.is_empty(), "{name}");
        for block in blocks {
            let is_there = ["", "    ", "        ", "            "].iter().any(|indent| {
                let lines = block.iter().map(|line| match *line {
                    "" => "\n".to_owned(),
                    line => format!("{indent}{line}\n"),
                });
                source.contains(&lines.collect::<String>())
            });
            if !is_there {
                others.push(format!("{name}:\n{}", block.join("\n")));
            }
        }
    }

    assert!(
        others.is_empty(),
        "code that isn't in this file:\n{}",
        others.join("\n\n")
    );
}

#[laravel::test(app = app)]
async fn the_quick_start_works() -> laravel::Result<()> {
    db::transaction(async |tx| quick_start::migration::migrate(tx).await).await?;
    let customer = quick_start::register().await?;

    let found = quick_start::find("ANN@example.com").await?.unwrap();
    assert_eq!((found.id, &**found.email), (customer.id, "ann@example.com"));
    assert_eq!(found.phone.as_deref().map(String::as_str), Some("01632 960001"));
    assert_eq!(found.email.as_str(), "ann@example.com");
    assert_eq!(format!("{:?}", found.email), "Ciphered(..)");
    let stored: String = db::table("customers").value("email").await?.unwrap();
    assert!(stored.starts_with("nacl:"));

    quick_start::remove(found).await?;
    assert_eq!(db::table("customers").count().await?, 0);
    assert_eq!(db::table("blind_indexes").count().await?, 0);
    Ok(())
}

#[laravel::test(app = app)]
async fn a_patient_can_be_admitted_and_found(app: Application) -> laravel::Result<()> {
    db::transaction(async |tx| migrate(tx).await).await?;
    let input = json!({ "name": "Ann Lee", "town": "York", "email": "ann@example.com", "ssn": "123-45-6789" });

    let response = app.post("/patients").json(&input).await;

    response.assert_ok();
    assert_eq!(response.json()["name"], "Ann Lee");
    let stored: String = db::table("patients").value("email").await?.unwrap();
    assert!(stored.starts_with("nacl:"));

    let mut again = input.clone();
    again["email"] = "ANN@example.com".into();
    app.post("/patients").json(&again).await.assert_unprocessable();
    again["email"] = "bob@example.com".into();
    again["town"] = "Leeds".into();
    again["name"] = "Bob Lee".into();
    app.post("/patients").json(&again).await.assert_ok();
    clinic::search("ann@example.com", "ann lee", "York").await
}

#[laravel::test(app = app)]
async fn a_patient_can_be_changed() -> laravel::Result<()> {
    db::transaction(async |tx| migrate(tx).await).await?;
    let patient = clinic::ann().await?;

    clinic::weigh(patient.clone(), 71.3).await?;
    clinic::change_email(patient.clone(), "lee@example.com").await?;
    clinic::move_town("York", "Leeds").await?;

    let found = Patient::email_index
        .first(Patient::query(), "lee@example.com")
        .await?
        .unwrap();
    assert_eq!(found.weight.as_deref(), Some(&71.3));
    let found = Patient::name_and_town
        .first(Patient::query(), ("ann lee", "Leeds"))
        .await?;
    assert_eq!(found.unwrap().id, patient.id);
    Ok(())
}

#[laravel::test(app = app)]
async fn a_user_can_log_in_with_an_encrypted_address(app: Application) -> laravel::Result<()> {
    db::transaction(async |tx| migrate(tx).await).await?;
    logins::create_user("ann@example.com", "correct horse").await?;

    let mut form = json!({ "email": "Ann@example.com", "password": "correct horse" });
    app.post("/login").json(&form).await.assert_ok();
    form["password"] = "wrong".into();
    app.post("/login").json(&form).await.assert_unprocessable();
    form["email"] = "bob@example.com".into();
    app.post("/login").json(&form).await.assert_unprocessable();
    Ok(())
}

#[laravel::test(app = app)]
async fn a_user_can_log_in_with_a_second_factor(app: Application) -> laravel::Result<()> {
    db::transaction(async |tx| migrate(tx).await).await?;
    let mut user = logins::create_user("ann@example.com", "correct horse").await?;
    let credentials = TwoFactorCredentials::generate()?;
    logins::protect(&mut user, &credentials).await?;

    let form = json!({ "email": "ann@example.com", "password": "correct horse" });
    let code = json!({ "code": credentials.current_code() });
    let login = app.post("/login").json(&form).await;
    assert_eq!(login.json()["two_factor"], true);
    let challenge = app.post("/two-factor-challenge").with_cookies_from(&login);
    challenge.json(&code).await.assert_ok().assert_authenticated_as(&user);

    // A code works once.
    let login = app.post("/login").json(&form).await;
    let challenge = app.post("/two-factor-challenge").with_cookies_from(&login);
    challenge.json(&code).await.assert_unprocessable();

    // The first request has stored that the code was used, so a change to the older state is refused.
    let token = RememberToken::from("another token");
    let disabled = Users.update_two_factor(&user, TwoFactorUpdate::Disable(&token)).await?;
    assert!(disabled.is_none());
    let user = User::find_or_fail(user.id).await?;
    let disabled = Users.update_two_factor(&user, TwoFactorUpdate::Disable(&token)).await?;
    assert!(disabled.unwrap().two_factor.is_none());
    app.post("/login").json(&form).await.assert_ok().assert_see("Welcome");
    Ok(())
}

#[laravel::test(app = app)]
async fn an_encrypted_address_can_be_verified(app: Application) -> laravel::Result<()> {
    db::transaction(async |tx| migrate(tx).await).await?;
    let user = logins::create_user("ann@example.com", "correct horse").await?;
    assert!(!user.has_verified_email());

    let link = app.get("/verification-link").acting_as(&user).await.assert_ok().text();
    app.get(&link).acting_as(&user).await.assert_ok();

    assert!(User::find_or_fail(user.id).await?.has_verified_email());
    Ok(())
}

#[laravel::test(app = app_during_the_move)]
async fn a_user_is_found_before_the_row_is_encrypted(app: Application) -> laravel::Result<()> {
    set_app(&app);
    db::transaction(async |tx| migrate(tx).await).await?;
    db::table("users")
        .insert(values! { email: "ann@example.com", password: "a hash" })
        .await?;
    assert!(Users.find_for_login("ann@example.com").await?.is_none());
    assert!(logins::find_user("ann@example.com").await?.is_some());

    run("encrypt logins::model::User", 0).await;

    assert!(Users.find_for_login("ann@example.com").await?.is_some());
    assert!(logins::find_user("ann@example.com").await?.is_some());
    assert!(logins::find_user("bob@example.com").await?.is_none());
    Ok(())
}

#[laravel::test(app = app)]
async fn a_document_opens_in_its_row_only() -> laravel::Result<()> {
    db::transaction(async |tx| migrate(tx).await).await?;
    let ann = clinic::ann().await?;
    let id = clinic::write(&ann, "Broken arm").await?;
    let other = clinic::write(&ann, "Flu").await?;

    let stored: String = db::table("documents").value("details").await?.unwrap();
    assert!(!stored.contains("Moss") && stored.contains("2026-12-30"), "{stored}");
    let document = Document::find(id).await?.unwrap();
    assert_eq!(document.text.open()?, "Broken arm");
    assert_eq!(document.details.doctor, "Dr Moss");

    let text: String = db::table("documents").order_by("id").value("text").await?.unwrap();
    let ids: Vec<String> = db::table("documents").order_by("id").pluck("id").await?;
    db::table("documents")
        .filter(col("id").eq(ids[1].clone()))
        .update(values! { text: text })
        .await?;
    assert!([id, other].into_iter().any(|id| id.to_string() == ids[1]));
    let copied = Document::find(ids[1].parse::<Ulid>()?).await?.unwrap();
    assert!(copied.text.open().is_err());
    Ok(())
}

#[laravel::test(app = app)]
async fn a_table_with_rows_can_be_encrypted(app: Application) -> laravel::Result<()> {
    set_app(&app);
    db::transaction(async |tx| migrate(tx).await).await?;
    let row = |email: &str| values! { town: "York", name: "Ann Lee", email: email.to_owned() };
    db::table("patients").insert(row("ann@example.com")).await?;
    assert!(Patient::query().first().await.is_err());

    run("encrypt Patient", 0).await;
    run("check Patient", 0).await;
    db::transaction(async |tx| lock::migrate(tx).await).await?;

    let stored: String = db::table("patients").value("email").await?.unwrap();
    assert!(stored.starts_with("nacl:"));
    let found = Patient::email_index.first(Patient::query(), "ANN@example.com").await?;
    assert_eq!(&**found.unwrap().name, "Ann Lee");
    assert!(db::table("patients").insert(row("bob@example.com")).await.is_err());
    Ok(())
}

#[laravel::test(app = app)]
async fn the_index_table_of_php_gets_its_column() -> laravel::Result<()> {
    let schema = db::default_connection()?;
    schema
        .schema()
        .create("blind_indexes", |table| {
            table.string("indexable_type");
            table.big_integer("indexable_id");
            table.string("name");
            table.string("value");
            table.unique(["indexable_type", "indexable_id", "name"]);
        })
        .await?;
    db::transaction(async |tx| moved::migration::migrate(tx).await).await?;

    assert!(schema.schema().has_column("blind_indexes", "source").await?);
    Ok(())
}
