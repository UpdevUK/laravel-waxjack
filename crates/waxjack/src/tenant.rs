//! Keys for each tenant.

use std::fmt;
use std::marker::PhantomData;
use std::sync::Arc;

use laravel::db::{self, Builder, Condition, Connection, FromRow, Row, Value, col};
use laravel::model::{Changes, Column, Draft};
use thiserror::Error;

use crate::bound::Binds;
use crate::column::{Source, SourceValue};
use crate::engine::KeyRing;
use crate::{Waxjack, keys, stored};

tokio::task_local! {
    /// The tenant of the code that runs now. It follows the task and not the process, so two requests can't get each
    /// other's keys.
    static ACTIVE: Active;
}

struct Active {
    tenant: Arc<str>,
    ring: Arc<KeyRing>,
}

/// Runs work with the keys of one tenant.
///
/// This is for an application whose tenants have keys of their own, from a
/// [`TenantKeyProvider`](crate::TenantKeyProvider). Everything in `work` that encrypts, decrypts or searches uses the keys
/// of this tenant. Outside such a scope it fails, and nothing is read or saved.
///
/// ```
/// # use laravel::model::{create, model};
/// # use laravel_waxjack::{Ciphered, Waxjack};
/// use laravel_waxjack::for_tenant;
///
/// # #[model(hooks)]
/// # #[derive(Waxjack)]
/// # pub struct Patient { pub id: i64, pub clinic: String, #[serde(skip)] pub name: Ciphered<String, PatientName> }
/// # async fn add() -> laravel::Result<()> {
/// let patient = for_tenant("north", create!(Patient { clinic: "north", name: "Ann" })).await?;
/// # Ok(())
/// # }
/// ```
///
/// A middleware can do it for a whole request. Take the tenant from something that the browser can't choose. If the user
/// model has encrypted columns, that can't be the user, because loading one takes the keys already. So put the tenant into
/// the session when somebody logs in, and read it from there. How to find out whose user that is, if all tenants log in on
/// the same page, is [here](crate::TenantKeyProvider#searching-all-tenants-at-once).
///
/// ```
/// use laravel::http::{Next, Request, Response, middleware};
/// use laravel::session::Session;
/// use laravel_waxjack::for_tenant;
///
/// #[middleware]
/// pub async fn use_keys_of_clinic(session: Session, request: Request, next: Next) -> laravel::Result<Response> {
///     match session.get::<String>("clinic") {
///         Some(clinic) => for_tenant(clinic, async { Ok(next.run(request).await) }).await,
///         None => Ok(next.run(request).await),
///     }
/// }
/// ```
///
/// It has to come before everything that asks for the user, as in
/// `route.middleware((use_keys_of_clinic, Authenticate))`.
///
/// # What needs a scope of its own
///
/// The scope belongs to the task that runs it. Another scope inside it takes its place until that one ends, and two of
/// them can run at the same time, also in one `join!`. What runs elsewhere or later is outside:
///
/// - What `task::spawn` starts.
/// - The listeners of an event, and what `db::after_commit` gets, if there is a transaction. They run after it, in a task
///   of their own. An error there comes too late to undo what was saved. Only a listener that runs at dispatch is inside.
/// - Queued jobs and queued listeners. A worker loads the models that they hold before it calls `handle`, and can't
///   decrypt them. So give them the key and the tenant, and load the model inside the scope, as below. The `sync` queue
///   hides such a mistake, because it runs the job inside the scope that dispatches it. `app.job(..)` finds it in a test.
/// - A stream in a response. `Streamed::channel(async |sender| for_tenant(clinic, async { .. }).await)` can open a scope,
///   but a `cursor` that a handler returns can't.
/// - The lazy and deferred props of an Inertia page. A middleware that comes before Inertia's covers them.
///
/// ```
/// # use laravel::model::model;
/// # use laravel_waxjack::{Ciphered, Waxjack, for_tenant};
/// use laravel::queue::{Queueable, job};
///
/// # #[model(hooks)]
/// # #[derive(Waxjack)]
/// # pub struct Patient { pub id: i64, pub clinic: String, #[serde(skip)] pub name: Ciphered<String, PatientName> }
/// #[derive(Queueable)]
/// pub struct Remind {
///     clinic: String,
///     patient: i64,
/// }
///
/// #[job]
/// impl Remind {
///     async fn handle(self) -> laravel::Result<()> {
///         for_tenant(self.clinic, async {
///             let patient = Patient::find_or_fail(self.patient).await?;
///             // ...
///             Ok(())
///         })
///         .await
///     }
/// }
/// ```
///
/// A function with `#[laravel::once]` keeps its first result for the whole request or command, whatever scope it's called
/// in. So it needs the tenant as an argument if the result depends on it.
///
/// # Rows of several tenants in one table
///
/// Let the model name the column that says whose a row is:
///
/// ```
/// use laravel::model::model;
/// use laravel_waxjack::{Ciphered, Waxjack};
///
/// #[model(hooks)]
/// #[derive(Waxjack)]
/// #[waxjack(tenant = "clinic")]
/// pub struct Patient {
///     pub id: i64,
///     pub clinic: String,
///     #[serde(skip)]
///     #[blind_index(name_index(lowercase))]
///     pub name: Ciphered<String, PatientName>,
/// }
/// ```
///
/// - A row can only be created and updated inside the scope of its own tenant. Otherwise nothing is saved, because that
///   tenant couldn't read the row. The text of the column has to be the one that `for_tenant` gets, also in its case. A
///   `bool` counts as `1` or `0`.
/// - A row can't go to another tenant. Create it anew in that one's scope, with the plain values, and delete the old one.
///   A delete needs no keys.
/// - `insert`, `upsert` and updates with a query aren't checked. A query that changes the column leaves values behind that
///   nobody can read, unless you change it back.
/// - This is no filter for queries, so filter by the column. A query that finds a row of another tenant fails, because the
///   row can't be decrypted. If the two tenants have a key in common, such as a previous one, it doesn't even fail.
///
/// For a list of all tenants, read the encrypted columns as [`Sealed`](crate::Sealed), which decrypts nothing until it's
/// asked to:
///
/// ```
/// # use laravel::db::{self, FromRow};
/// # use laravel::model::model;
/// # use laravel_waxjack::{Ciphered, Sealed, Waxjack, for_tenant};
/// # #[model(hooks)]
/// # #[derive(Waxjack)]
/// # #[waxjack(tenant = "clinic")]
/// # pub struct Patient { pub id: i64, pub clinic: String, #[serde(skip)] pub name: Ciphered<String, PatientName> }
/// #[derive(FromRow)]
/// struct Listed {
///     clinic: String,
///     name: Sealed<String, PatientName>,
/// }
///
/// # async fn list() -> laravel::Result<()> {
/// // Any tenant will do here.
/// let listed: Vec<Listed> = for_tenant("north", db::table("patients").get()).await?;
/// for Listed { clinic, name } in listed {
///     let name = for_tenant(clinic, async { name.open() }).await?;
///     // ...
/// }
/// # Ok(())
/// # }
/// ```
///
/// # A database for each tenant
///
/// If each tenant has a connection of its own, open both at once, and leave the attribute out:
///
/// ```
/// # use laravel::model::{create, model};
/// # use laravel_waxjack::{Ciphered, Waxjack, for_tenant};
/// # #[model(hooks)]
/// # #[derive(Waxjack)]
/// # pub struct Patient { pub id: i64, #[serde(skip)] pub name: Ciphered<String, PatientName> }
/// use laravel::db;
///
/// # async fn add() -> laravel::Result<()> {
/// db::using_connection("north", for_tenant("north", create!(Patient { name: "Ann" }))).await?;
/// # Ok(())
/// # }
/// ```
///
/// # The commands
///
/// `waxjack:encrypt` and `waxjack:check` take one tenant at a time, and leave the rows of the others alone:
///
/// ```sh
/// for clinic in north south; do
///     laravel waxjack:encrypt Patient --tenant="$clinic" || exit
/// done
/// ```
///
/// Get the list from the table itself, because nothing tells you about the rows of a tenant that isn't in it. Only rows
/// without a tenant are reported. If all rows of a database belong to the tenant, the command is
/// `DB_CONNECTION=north laravel waxjack:encrypt --tenant=north --whole-table`. A model whose rows belong to several
/// tenants needs the attribute instead.
///
/// # For users of the PHP package
///
/// Spatie's package has one key for the whole application, unless its `custom` provider returns a `MultiTenantProvider` of
/// the library below it. What that has encrypted with `boring` or `fips` can be read here with the same keys.
///
/// | In PHP | Here |
/// | --- | --- |
/// | `MultiTenantAwareProviderInterface::getTenant` | [`TenantKeyProvider::load`](crate::TenantKeyProvider::load) |
/// | `setActiveTenant`, for the whole process | `for_tenant`, for one piece of work |
/// | `getTenantFromRow`, which makes a decrypted row change the active tenant | a scope for each row, as above |
/// | `injectTenantMetadata`, which can put the tenant into the row | a `creating` hook with [`active_tenant`], or set the column in each `create!` |
/// | `StaticBlindIndexKeyProviderInterface` | [`KeyRing::with_index_keys_of`] |
///
/// PHP uses the tenant's key with every backend. Only `isMultiTenantSupported()` tells that `nacl` isn't meant for it. Here
/// such a key is refused.
///
/// # Errors
///
/// If the keys can't be loaded, or if one of them is for the `nacl` backend. Then `work` doesn't start.
pub async fn for_tenant<T>(
    tenant: impl fmt::Display,
    work: impl IntoFuture<Output = laravel::Result<T>>,
) -> laravel::Result<T> {
    let tenant: Arc<str> = tenant.to_string().into();
    let ring = keys::load_for_tenant(&tenant).await?;

    ACTIVE.scope(Active { tenant, ring }, async { work.await }).await
}

/// The tenant whose keys are active here, as [`for_tenant`] got it. It's `None` outside such a scope.
///
/// A `creating` hook can use it to say whose a new row is, so that no `create!` has to:
///
/// ```
/// use laravel::model::{Changes, Draft, Hooks, model};
/// use laravel_waxjack::{Ciphered, Waxjack, active_tenant, before_create, before_delete, before_update};
///
/// #[model(hooks)]
/// #[derive(Waxjack)]
/// #[waxjack(tenant = "clinic", own_hooks)]
/// pub struct Patient {
///     pub id: i64,
///     pub clinic: String,
///     #[serde(skip)]
///     pub name: Ciphered<String, PatientName>,
/// }
///
/// impl Hooks for Patient {
///     async fn creating(draft: &mut Draft<Self>) -> laravel::Result<()> {
///         if draft.get(Self::clinic).is_none()
///             && let Some(clinic) = active_tenant()
///         {
///             draft.set(Self::clinic, clinic.to_string());
///         }
///         before_create(draft)
///     }
///
///     async fn updating(&mut self, changes: &Changes<Self>) -> laravel::Result<()> {
///         before_update(self, changes).await
///     }
///
///     async fn deleting(&self) -> laravel::Result<()> {
///         before_delete(self)
///     }
/// }
/// ```
pub fn active_tenant() -> Option<Arc<str>> {
    active().ok()
}

/// The keys of the active tenant.
pub(crate) fn ring() -> laravel::Result<Arc<KeyRing>> {
    Ok(ACTIVE
        .try_with(|active| Arc::clone(&active.ring))
        .map_err(|_| NoTenant)?)
}

fn active() -> Result<Arc<str>, NoTenant> {
    ACTIVE
        .try_with(|active| Arc::clone(&active.tenant))
        .map_err(|_| NoTenant)
}

/// Says in an error whose keys didn't fit. It's empty if the keys don't depend on the tenant.
pub(crate) fn whose_keys() -> String {
    active().map_or_else(
        |_| String::new(),
        |tenant| format!(" with the keys of tenant `{tenant}`"),
    )
}

#[derive(Debug, Error)]
#[error(
    "the keys depend on the tenant, and none is active here. Run this inside `laravel_waxjack::for_tenant`. What runs \
     later or in another task needs a scope of its own: a job, a listener or callback after a transaction, a stream. If a \
     job holds a model, that is loaded before the job can open a scope, so give it the key of the model and the tenant"
)]
struct NoTenant;

/// The column that says which tenant a row belongs to.
#[doc(hidden)]
#[derive(Debug)]
pub struct TenantColumn<M: 'static> {
    pub source: Source,
    /// The value in a new row. It's `None` if nothing sets it.
    pub of_new: fn(&Draft<M>) -> laravel::Result<Option<SourceValue>>,
    pub of: fn(&M) -> laravel::Result<SourceValue>,
    /// The value before an update.
    pub of_old: fn(&Changes<M>) -> laravel::Result<SourceValue>,
}

/// See [`TenantColumn::of_new`].
#[doc(hidden)]
pub fn of_new<M, C: Binds + 'static>(draft: &Draft<M>, column: Column<M, C>) -> laravel::Result<Option<SourceValue>> {
    draft.get(column).map(C::source).transpose()
}

/// The name of the model's tenant column.
pub(crate) fn column<M: Waxjack>() -> Option<&'static str> {
    M::TENANT.map(|tenant| tenant.source.column)
}

/// The model's tenant column and what the rows of the active tenant can have there.
pub(crate) fn own_values<M: Waxjack>() -> laravel::Result<Option<(&'static str, Vec<Value<'static>>)>> {
    let Some(TenantColumn { source, .. }) = M::TENANT else {
        return Ok(None);
    };
    let tenant = active()?;
    let values = (source.values)(&tenant);
    if values.is_empty() {
        let column = source.column;
        return Err(laravel::Error::msg(format!(
            "no row can have `{tenant}` in the column `{column}`"
        )));
    }

    Ok(Some((source.column, values)))
}

/// Leaves only the active tenant's rows in a query for the model's table, if a column says whose they are.
pub(crate) fn own_rows<M: Waxjack>(rows: Builder) -> laravel::Result<Builder> {
    Ok(match own_values::<M>()? {
        Some((column, values)) => rows.filter(col(column).is_in(values)),
        None => rows,
    })
}

/// The condition that a row can belong to no tenant, if the model has a column that should say to which.
pub(crate) fn of_nobody<M: Waxjack>() -> Option<Condition> {
    M::TENANT.map(|TenantColumn { source, .. }| {
        let column = col(source.column);
        // An empty text names no tenant. A column of another type can't have it, and a query mustn't ask it.
        db::any([column.clone().is_null(), column.is_in((source.values)(""))])
    })
}

/// Fails if a new row doesn't belong to the active tenant.
pub(crate) fn check_new<M: Waxjack>(draft: &Draft<M>) -> laravel::Result<()> {
    let Some(column) = M::TENANT else {
        return Ok(());
    };
    let problem = match (column.of_new)(draft)? {
        Some(value) => return check::<M>(value, Problem::Other, When::Before),
        None if stored::sets_untyped(draft, column.source.column) => Problem::Untyped,
        None => Problem::Missing,
    };

    Err(WrongTenant::of::<M>(problem, When::Before).into())
}

/// Fails if the row that a create has made doesn't belong to the active tenant.
pub(crate) fn check_created<M: Waxjack>(model: &M) -> laravel::Result<()> {
    M::TENANT.map_or(Ok(()), |column| {
        check::<M>((column.of)(model)?, Problem::Other, When::Created)
    })
}

/// Fails if an update is about a row of another tenant, or gives the row to one.
pub(crate) fn check_update<M: Waxjack>(model: &M, changes: &Changes<M>, when: When) -> laravel::Result<()> {
    M::TENANT.map_or(Ok(()), |column| {
        check::<M>((column.of_old)(changes)?, Problem::Other, when)?;
        check::<M>((column.of)(model)?, Problem::Moved, when)
    })
}

/// Fails if the row that an update is about to write belongs to another tenant, and locks it.
///
/// The model needn't know. It can be out of date, or somebody has assigned the field, which isn't saved. Then its values
/// would have the keys of a tenant that the row doesn't belong to.
pub(crate) async fn check_stored<M: Waxjack>(changes: &Changes<M>, connection: &Connection) -> laravel::Result<()> {
    let Some(column) = column::<M>() else {
        return Ok(());
    };
    let key = M::META.key;
    // Without a row, the update won't find it either.
    let checked: Option<Checked<M>> = connection
        .table(M::META.table)
        .select([column])
        .filter(col(key.name()).eq(changes.old(key).clone()))
        .lock_for_no_key_update()
        .first()
        .await?;

    checked.map_or(Ok(()), |checked| checked.0)
}

/// The result of [`check_row`] for an update.
struct Checked<M>(laravel::Result<()>, PhantomData<M>);

impl<M: Waxjack> FromRow for Checked<M> {
    fn from_row(row: &Row) -> laravel::Result<Self> {
        Ok(Self(check_row_when::<M>(row, When::Before), PhantomData))
    }
}

/// Fails if a stored row doesn't belong to the active tenant.
pub(crate) fn check_row<M: Waxjack>(row: &Row) -> laravel::Result<()> {
    check_row_when::<M>(row, When::Reading)
}

fn check_row_when<M: Waxjack>(row: &Row, when: When) -> laravel::Result<()> {
    M::TENANT.map_or(Ok(()), |column| {
        let value = (column.source.read)(row, column.source.column)?;
        check::<M>(value, Problem::Other, when)
    })
}

fn check<M: Waxjack>(row: SourceValue, problem: fn(Tenant, Arc<str>) -> Problem, when: When) -> laravel::Result<()> {
    let active = active()?;
    if row.as_deref() == Some(&*active) {
        return Ok(());
    }

    Err(WrongTenant::of::<M>(problem(Tenant(row), active), when).into())
}

/// When a check happens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum When {
    /// Before the row is saved.
    Before,
    /// After a create, which is taken back. That can only be if the model has hooks of its own, and they don't call those
    /// of this package.
    Created,
    /// The same for an update, which only a rollback can take back.
    Updated,
    /// While the row is read.
    Reading,
}

/// A row doesn't fit the keys that are in use.
#[derive(Debug, Error)]
#[error(
    "`{model}.{column}` says which tenant a row belongs to, {problem}{}",
    match .when {
        When::Before => ". Nothing was saved",
        When::Created => {
            ". The `creating` hook of the model has to call `before_create(draft)` as its last step"
        }
        When::Updated => {
            ". The row was saved, and unless this is rolled back, its tenant can't read it. The `updating` hook of the \
             model has to call `before_update(self, changes).await` as its last step"
        }
        When::Reading => "",
    }
)]
struct WrongTenant {
    model: &'static str,
    column: &'static str,
    problem: Problem,
    when: When,
}

impl WrongTenant {
    fn of<M: Waxjack>(problem: Problem, when: When) -> Self {
        Self {
            model: M::META.name,
            column: column::<M>().unwrap_or_default(),
            problem,
            when,
        }
    }
}

#[derive(Debug, Error)]
enum Problem {
    #[error("and this one belongs to {0}, but the keys of tenant `{1}` are active")]
    Other(Tenant, Arc<str>),
    #[error(
        "and this update gives the row to {0}, but its values have the keys of tenant `{1}`. Create it anew for the other \
         tenant, and delete this one"
    )]
    Moved(Tenant, Arc<str>),
    #[error("so a new row needs a value for it")]
    Missing,
    #[error(
        "but its value comes from a condition without a type, such as `col(\"..\").eq(..)`, so it can't be read here. Write \
         the condition with the column of the model"
    )]
    Untyped,
}

/// The tenant of a row.
#[derive(Debug)]
struct Tenant(SourceValue);

impl fmt::Display for Tenant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            Some(tenant) => write!(f, "tenant `{tenant}`"),
            None => f.write_str("none, because the column is NULL"),
        }
    }
}
