//! Keys for each tenant.

use std::fmt;
use std::sync::Arc;

use crate::engine::KeyRing;
use crate::keys;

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
pub(crate) fn ring() -> Option<Arc<KeyRing>> {
    ACTIVE.try_with(|active| Arc::clone(&active.ring)).ok()
}

/// The active tenant.
pub(crate) fn active() -> Option<Arc<str>> {
    ACTIVE.try_with(|active| Arc::clone(&active.tenant)).ok()
}

/// Says in an error whose keys didn't fit. It's empty if the keys don't depend on the tenant.
pub(crate) fn whose_keys() -> String {
    active().map_or_else(String::new, |tenant| format!(" with the keys of tenant `{tenant}`"))
}
