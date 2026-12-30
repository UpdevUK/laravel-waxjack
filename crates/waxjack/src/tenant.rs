//! Keys for each tenant.

use std::fmt;
use std::sync::Arc;

use laravel::db::{Builder, Row, Value, col};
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
/// This is for an application whose tenants have keys of their own, from a [`TenantKeyProvider`](crate::TenantKeyProvider).
/// Everything in `work` that encrypts, decrypts or searches uses the keys of this tenant. Outside such a scope it fails,
/// and nothing is read or saved.
///
/// ```
/// # use laravel::model::{create, model};
/// # use laravel_waxjack::{Ciphered, Waxjack};
/// use laravel::db;
/// use laravel_waxjack::for_tenant;
///
/// # #[model(hooks)]
/// # #[derive(Waxjack)]
/// # pub struct Patient { pub id: i64, #[serde(skip)] pub name: Ciphered<String, PatientName> }
/// # async fn add() -> laravel::Result<()> {
/// let patient = for_tenant("north", create!(Patient { name: "Ann" })).await?;
/// # Ok(())
/// # }
/// ```
///
/// The scope belongs to the future. Another scope inside it takes its place until that one ends. Two of them can run at
/// the same time, also in one `join!`.
///
/// # Errors
///
/// If the keys can't be loaded, or if they are for the `nacl` backend. Then `work` doesn't start.
pub async fn for_tenant<T>(
    tenant: impl fmt::Display,
    work: impl IntoFuture<Output = laravel::Result<T>>,
) -> laravel::Result<T> {
    let tenant: Arc<str> = tenant.to_string().into();
    let ring = keys::load_for_tenant(&tenant).await?;

    ACTIVE.scope(Active { tenant, ring }, async { work.await }).await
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
    "the keys depend on the tenant, and none is active here. Run this inside `laravel_waxjack::for_tenant`. A job, a \
     task that this one has started, and a stream that is read after the response has been returned need a scope of their \
     own"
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

/// The model's tenant column and the value that it has in the rows of the active tenant.
pub(crate) fn own_value<M: Waxjack>() -> laravel::Result<Option<(&'static str, Value<'static>)>> {
    let Some(TenantColumn { source, .. }) = M::TENANT else {
        return Ok(None);
    };
    let tenant = active()?;
    let value = (source.value)(&tenant)
        .ok_or_else(|| laravel::Error::msg(format!("no row can have `{tenant}` in the column `{}`", source.column)))?;

    Ok(Some((source.column, value)))
}

/// Leaves only the active tenant's rows in a query for the model's table, if a column says whose they are.
pub(crate) fn own_rows<M: Waxjack>(rows: Builder) -> laravel::Result<Builder> {
    Ok(match own_value::<M>()? {
        Some((column, value)) => rows.filter(col(column).eq(value)),
        None => rows,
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
        check::<M>((column.of)(model)?, Problem::Other, When::After)
    })
}

/// Fails if an update is about a row of another tenant, or gives the row to one.
pub(crate) fn check_update<M: Waxjack>(model: &M, changes: &Changes<M>, when: When) -> laravel::Result<()> {
    M::TENANT.map_or(Ok(()), |column| {
        check::<M>((column.of_old)(changes)?, Problem::Other, when)?;
        check::<M>((column.of)(model)?, Problem::Moved, when)
    })
}

/// Fails if a stored row doesn't belong to the active tenant.
pub(crate) fn check_row<M: Waxjack>(row: &Row) -> laravel::Result<()> {
    M::TENANT.map_or(Ok(()), |column| {
        let value = (column.source.read)(row, column.source.column)?;
        check::<M>(value, Problem::Other, When::Reading)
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
    /// After it. That can only be if the model has hooks of its own, and they don't call those of this package.
    After,
    /// While the row is read.
    Reading,
}

/// A row doesn't fit the keys that are in use.
#[derive(Debug, Error)]
#[error(
    "`{model}.{column}` says which tenant a row belongs to, {problem}{}",
    match .when {
        When::Before => ". Nothing was saved",
        When::After => {
            ". The row was saved, and unless this is rolled back, its tenant can't read it. The hooks of the model have to \
             call `before_create(draft)` and `before_update(self, changes).await` as their last step"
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
        "but its value comes from an untyped condition such as `col(\"..\").eq(..)`, so it can't be read here. Write the \
         condition with the column of the model"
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
