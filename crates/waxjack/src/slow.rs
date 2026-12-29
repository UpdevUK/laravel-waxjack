//! Runs slow hashes where they don't hold up other requests.

use std::sync::{Arc, LazyLock};
use std::thread;

use tokio::sync::Semaphore;

/// One place per core. Each hash takes 32 MiB and keeps a core busy, so more at a time would only use more memory.
static PLACES: LazyLock<Arc<Semaphore>> = LazyLock::new(|| {
    let cores = thread::available_parallelism().map_or(1, usize::from);

    Arc::new(Semaphore::new(cores))
});

pub(crate) async fn run<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> laravel::Result<T> {
    run_in(&PLACES, work).await
}

async fn run_in<T: Send + 'static>(
    places: &Arc<Semaphore>,
    work: impl FnOnce() -> T + Send + 'static,
) -> laravel::Result<T> {
    let place = Arc::clone(places).acquire_owned().await?;

    // The work goes on when the caller is dropped, so it's the work that gives up the place.
    Ok(laravel::task::spawn_blocking(move || {
        let _place = place;
        work()
    })
    .await?)
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;
    use std::time::Duration;

    use super::*;

    #[tokio::test]
    async fn a_dropped_caller_does_not_free_its_place() -> laravel::Result<()> {
        let app = laravel::Application::configure().create();
        app.scope(async || {
            let places = Arc::new(Semaphore::new(1));
            let (finish, finished) = mpsc::channel::<()>();
            let work = run_in(&places, move || finished.recv());
            assert!(tokio::time::timeout(Duration::from_millis(20), work).await.is_err());

            assert_eq!(places.available_permits(), 0);
            finish.send(())?;
            assert_eq!(run_in(&places, || 42).await?, 42);
            assert_eq!(places.available_permits(), 1);
            Ok(())
        })
        .await
    }

    #[tokio::test]
    async fn a_panic_frees_its_place() -> laravel::Result<()> {
        let app = laravel::Application::configure().create();
        app.scope(async || {
            let places = Arc::new(Semaphore::new(1));
            assert!(
                run_in(&places, || panic!("a function of the application"))
                    .await
                    .is_err()
            );

            assert_eq!(places.available_permits(), 1);
            Ok(())
        })
        .await
    }
}
