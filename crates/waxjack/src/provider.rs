use laravel::config::{Config, Env};
use laravel::container::{Container, Registrar};
use laravel::foundation::ServiceProvider;

use crate::WaxjackConfig;
use crate::keys::Keys;
use crate::model::{self, check_models, check_without_tenants};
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
///
/// Add it before a provider that listens to [`Created`](laravel::model::Created) at dispatch and changes the new model.
/// Otherwise the index gets the values from before that change. The application's own listeners always come later.
#[derive(Debug, Clone, Copy)]
pub struct WaxjackServiceProvider;

impl ServiceProvider for WaxjackServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config
            .discover(env!("CARGO_CRATE_NAME"), env)
            .set(Keys::default())
            .set(Warned::default());
    }

    fn register(&self, app: &mut Registrar) {
        app.discover(env!("CARGO_CRATE_NAME"));
        model::listen(app.events());
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        let config = app.config();
        check_models(&config.database.default)?;
        let settings = config.section::<WaxjackConfig>();
        if !settings.has_tenants() {
            check_without_tenants()?;
        }

        config.section::<Keys>().load(settings, &config.app).await
    }
}
