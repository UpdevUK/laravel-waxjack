//! Which code runs with the keys of a tenant when the framework starts it: listeners, jobs, streams and middleware.
#![allow(clippy::unwrap_used, reason = "a failed unwrap fails the test")]
#![allow(missing_docs, reason = "the models are examples")]

mod support;

use std::sync::{Arc, Mutex};

use laravel::Application;
use laravel::auth::{Auth, Authenticatable, Authenticate, Authenticated, RememberToken};
use laravel::db;
use laravel::event::Event;
use laravel::hash::PasswordHash;
use laravel::http::{Next, Request, Response, Streamed, middleware};
use laravel::model::{self, Created, create, model};
use laravel::queue::{Queueable, job};
use laravel::session::Session;
use laravel::testing::{MakesHttpRequests, RunsJobs};
use laravel_waxjack::engine::{Boring, KeyRing, RootKey, Suite};
use laravel_waxjack::{
    Ciphered, KeyType, TenantKeyProvider, Waxjack, WaxjackConfig, active_tenant, blind_indexes, for_tenant,
};

#[model(hooks)]
#[derive(Waxjack, Authenticatable)]
#[waxjack(tenant = "clinic")]
pub struct User {
    pub id: i64,
    pub clinic: String,
    #[serde(skip)]
    #[auth(username)]
    #[blind_index(email_index)]
    pub email: Ciphered<String, UserEmail>,
    #[serde(skip)]
    pub password: PasswordHash,
    #[serde(skip)]
    pub remember_token: Option<RememberToken>,
}

/// Has a key for every tenant, and the same index keys for all of them.
struct Clinics;

impl Clinics {
    fn ring(tenant: &str) -> laravel::Result<KeyRing> {
        let first = tenant.bytes().next().unwrap_or_default();
        let key = RootKey::parse(&format!("{first:02x}").repeat(32))?;

        Ok(KeyRing::new(Suite::new(Arc::new(Boring), key), []))
    }
}

impl TenantKeyProvider for Clinics {
    async fn load(&self, tenant: &str) -> laravel::Result<KeyRing> {
        Ok(Self::ring(tenant)?.with_index_keys_of(&Self::ring("indexes")?))
    }
}

/// The tenants that were active when a listener ran.
static SEEN: Mutex<Vec<(&str, Option<String>)>> = Mutex::new(Vec::new());

fn see(who: &'static str) {
    let tenant = active_tenant().map(|tenant| tenant.to_string());
    SEEN.lock().unwrap().push((who, tenant));
}

async fn at_dispatch(_: Event<Created<User>>) -> laravel::Result<()> {
    see("at dispatch");
    Ok(())
}

async fn after_commit(event: Event<Created<User>>) -> laravel::Result<()> {
    see("listener");
    let user = for_tenant(&event.model.clinic, User::find_or_fail(event.model.id)).await?;
    assert_eq!(*user.email, "ann@example.com");
    Ok(())
}

/// What the documentation advises.
#[derive(Queueable, Debug)]
pub struct Remind {
    clinic: String,
    user: i64,
}

#[job]
impl Remind {
    async fn handle(self) -> laravel::Result<()> {
        for_tenant(self.clinic, async {
            let user = User::find_or_fail(self.user).await?;
            assert_eq!(*user.email, "ann@example.com");
            Ok(())
        })
        .await
    }
}

/// What it advises against.
#[derive(Queueable, Debug)]
pub struct RemindUser {
    user: User,
}

#[job]
impl RemindUser {
    async fn handle(self) -> laravel::Result<()> {
        let clinic = self.user.clinic.clone();

        for_tenant(clinic, async { Ok(()) }).await
    }
}

#[middleware]
async fn use_keys_of_clinic(session: Session, request: Request, next: Next) -> laravel::Result<Response> {
    match session.get::<String>("clinic") {
        Some(clinic) => for_tenant(clinic, async { Ok(next.run(request).await) }).await,
        None => Ok(next.run(request).await),
    }
}

async fn log_in(auth: Auth<User>, session: Session) -> laravel::Result<&'static str> {
    let email = "ann@example.com";
    let clinic: Option<String> = for_tenant("indexes", async {
        let is_it = User::email_index.matches(email).await?;
        db::table("users").filter(is_it).value("clinic").await
    })
    .await?;
    let clinic = clinic.unwrap();

    for_tenant(&clinic, async {
        let user = User::email_index
            .first(User::query().filter(User::clinic.eq(&clinic)), email)
            .await?;
        auth.login(&user.unwrap()).await
    })
    .await?;
    session.put("clinic", clinic);

    Ok("Welcome")
}

async fn home(user: Authenticated<User>) -> String {
    user.email.to_string()
}

fn app() -> Application {
    support::configure(support::sqlite())
        .with_config(|config, _| {
            config.section_mut::<WaxjackConfig>().use_tenant_provider(Clinics);
        })
        .with_auth(|auth, _| {
            auth.session::<model::Users<User>>();
        })
        .with_events(|events, _| {
            events.listen(after_commit).listen_at_dispatch(at_dispatch);
        })
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.get("/login", log_in);
                route.get("/users", || async {
                    Streamed::channel(async |sender| {
                        for_tenant("north", async {
                            for user in User::all().await? {
                                sender.send(user.email.to_string()).await?;
                            }
                            Ok(())
                        })
                        .await
                    })
                });
                route.middleware((use_keys_of_clinic, Authenticate)).group(|route| {
                    route.get("/home", home);
                });
            });
        })
        .create()
}

async fn add() -> laravel::Result<User> {
    let connection = db::default_connection()?;
    connection
        .schema()
        .create("users", |table| {
            table.id();
            table.string("clinic");
            table.text("email");
            table.string("password");
            table.remember_token();
        })
        .await?;
    connection
        .schema()
        .create("blind_indexes", |table| blind_indexes(table, KeyType::Integer))
        .await?;

    for_tenant("north", async {
        db::transaction(async |_| {
            db::after_commit(async || {
                see("after commit");
                Ok(())
            })
            .await?;
            create!(User {
                clinic: "north",
                email: "ann@example.com",
                password: "secret-password"
            })
            .await
        })
        .await
    })
    .await
}

#[tokio::test]
async fn code_that_runs_later_needs_a_scope_of_its_own() -> laravel::Result<()> {
    let app = app();
    let user = app.scope(add).await?;

    // The other tests can have added the same ones.
    let mut seen = SEEN.lock().unwrap().clone();
    seen.sort();
    seen.dedup();
    assert_eq!(
        seen,
        [
            ("after commit", None),
            ("at dispatch", Some("north".to_owned())),
            ("listener", None)
        ]
    );

    let job = Remind {
        clinic: "north".to_owned(),
        user: user.id,
    };
    app.job(job).await.assert_succeeded();
    // A worker reads the model before it calls `handle`.
    let result = app.job(RemindUser { user }).await;
    assert!(format!("{result:?}").contains("none is active here"), "{result:?}");
    Ok(())
}

#[tokio::test]
async fn a_user_with_an_encrypted_email_can_log_in() -> laravel::Result<()> {
    let app = app();
    app.scope(add).await?;

    let login = app.get("/login").await;
    login.assert_ok();
    let home = app.get("/home").with_cookies_from(&login).await;
    home.assert_ok();
    assert_eq!(home.text(), "ann@example.com");
    app.get("/home").await.assert_unauthorized();
    Ok(())
}

#[tokio::test]
async fn a_stream_can_open_a_scope() -> laravel::Result<()> {
    let app = app();
    app.scope(add).await?;

    let users = app.get("/users").await;
    users.assert_ok();
    assert_eq!(users.text(), "ann@example.com");
    Ok(())
}
