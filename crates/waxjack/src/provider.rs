use laravel::config::{Config, Env};
use laravel::container::Container;
use laravel::foundation::ServiceProvider;

use crate::WaxjackConfig;
use crate::keys::Keys;
use crate::model::check_models;
use crate::plaintext::Warned;

/// Adds this package to an application.
///
/// ```
/// use laravel::Application;
/// use laravel_waxjack::WaxjackServiceProvider;
///
/// Application::configure().with_providers(|providers| {
///     providers.add(WaxjackServiceProvider);
/// });
/// ```
#[derive(Debug, Clone, Copy)]
pub struct WaxjackServiceProvider;

impl ServiceProvider for WaxjackServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config
            .discover(env!("CARGO_CRATE_NAME"), env)
            .set(Keys::default())
            .set(Warned::default());
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        let config = app.config();
        check_models(&config.database.default)?;

        config
            .section::<Keys>()
            .load(config.section::<WaxjackConfig>(), &config.app)
            .await
    }
}
