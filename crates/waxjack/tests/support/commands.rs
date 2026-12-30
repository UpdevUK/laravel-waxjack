//! Runs the commands of the package in the application of a test.

use std::cell::RefCell;

use laravel::Application;
use laravel::console::Signal;
use laravel::testing::MakesConsoleRequests;

thread_local! {
    /// The application of the test that runs on this thread.
    static APP: RefCell<Option<Application>> = const { RefCell::new(None) };
}

/// Names the application that [`run`] uses.
pub fn set_app(app: &Application) {
    APP.set(Some(app.clone()));
}

/// Runs a command and returns what it says.
pub async fn run(command: &str, exit_code: u8) -> String {
    run_until(command, exit_code, None).await
}

/// The same for a command that gets a signal.
pub async fn run_until(command: &str, exit_code: u8, signal: Option<Signal>) -> String {
    let app = APP.with_borrow(Clone::clone).expect("the test has an application");
    let mut command = app.command(&format!("waxjack:{command}"));
    if let Some(signal) = signal {
        command = command.sends_signal(signal);
    }
    let result = command.await;
    let text = format!("{}{}", result.output(), result.error_output());
    println!("{text}");
    result.assert_exit_code(exit_code);

    text
}
