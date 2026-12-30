//! The command that makes a key and writes it into `.env`.
#![allow(clippy::unwrap_used, reason = "a failed unwrap fails the test")]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::{env, fs};

use laravel::Application;
use laravel::testing::MakesConsoleRequests;
use laravel_waxjack::engine::{Place, RootKey};
use laravel_waxjack::{WaxjackServiceProvider, key_ring};

const NAME: &str = "waxjack:generate-key";
const OLD_KEY: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const OLDER_KEY: &str = "FAKE-TEST-KEY-NOT-FOR-PRODUCTION";
/// Another provider than the one that reads `WAXJACK_KEY`. It isn't allowed in production.
const RANDOM: &[(&str, &str)] = &[("APP_ENV", "local"), ("WAXJACK_PROVIDER", "random")];
const OLDER_KEY_AS_HEX: &str = "46414b452d544553542d4b45592d4e4f542d464f522d50524f44554354494f4e";

/// Runs the command. It works on the `.env` of the working directory, so [`Directory::run`] starts this program again in
/// another one.
#[tokio::test]
async fn in_a_process_of_its_own() {
    let Ok(options) = env::var("TEST_OPTIONS") else {
        return;
    };
    let app = Application::configure()
        .with_providers(|providers| {
            providers.add(WaxjackServiceProvider);
        })
        .with_errors(|errors, _| {
            errors.report_all(|error| println!("reported: {error}"));
        })
        .create();
    let result = app.command(&format!("{NAME} {options}")).await;
    println!("{}{}", result.output(), result.error_output());
    result.assert_exit_code(env::var("TEST_EXIT_CODE").unwrap().parse().unwrap());
}

/// A directory for one test.
struct Directory(PathBuf);

impl Directory {
    fn new(test: &str) -> Self {
        let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join("generate_key").join(test);
        // From the last run.
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();

        Self(path)
    }

    fn with(test: &str, text: &str) -> Self {
        let directory = Self::new(test);
        directory.write(".env", text);

        directory
    }

    fn write(&self, name: &str, text: &str) {
        fs::write(self.0.join(name), text).unwrap();
    }

    fn text(&self) -> String {
        fs::read_to_string(self.0.join(".env")).unwrap()
    }

    fn files(&self) -> Vec<String> {
        let files = fs::read_dir(&self.0).unwrap();
        let mut names: Vec<_> = files
            .map(|file| file.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();

        names
    }

    /// The value of a variable, from a line without quotes.
    fn value(&self, name: &str) -> String {
        let text = self.text();
        let values: Vec<_> = text
            .lines()
            .filter_map(|line| line.strip_prefix(name)?.strip_prefix('='))
            .collect();
        assert_eq!(values.len(), 1, "{text}");

        values[0].to_owned()
    }

    /// Runs the command and returns what it prints.
    fn run(&self, options: &str, exit_code: u8) -> String {
        self.run_with(options, exit_code, &[])
    }

    fn run_with(&self, options: &str, exit_code: u8, variables: &[(&str, &str)]) -> String {
        let mut command = Command::new(env::current_exe().unwrap());
        for (name, _) in env::vars_os() {
            if name.to_str().is_some_and(|name| name.starts_with("WAXJACK_")) {
                command.env_remove(name);
            }
        }
        let output = command
            // The second one is how the package sees that the process runs its command.
            .args(["--exact", "--nocapture", "in_a_process_of_its_own", NAME])
            .env("TEST_OPTIONS", options)
            .env("TEST_EXIT_CODE", exit_code.to_string())
            .envs(variables.iter().copied())
            .current_dir(&self.0)
            .output()
            .unwrap();
        let text = String::from_utf8(output.stdout).unwrap();
        let errors = String::from_utf8(output.stderr).unwrap();
        assert!(output.status.success(), "{text}\n{errors}");
        assert!(text.contains("1 passed"), "{text}\n{errors}");

        text
    }

    /// Checks that the command refuses to run, and that nothing has changed.
    fn refuses(&self, options: &str, expected: &str) {
        self.refuses_with(options, expected, &[]);
    }

    fn refuses_with(&self, options: &str, expected: &str, variables: &[(&str, &str)]) {
        let (text, files) = (self.text(), self.files());
        let output = self.run_with(options, 1, variables);

        assert!(output.contains(expected), "{output}");
        assert!(!output.contains(OLD_KEY) && !output.contains(OLDER_KEY), "{output}");
        assert_eq!((self.text(), self.files()), (text, files));
    }
}

fn is_hex(key: &str) -> bool {
    key.len() == 64 && key.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

#[test]
fn a_first_key_goes_into_the_file() {
    let directory = Directory::with("first", "APP_NAME=Shop\nWAXJACK_KEY=\nDB_CONNECTION=sqlite\n");

    let output = directory.run("", 0);
    let key = directory.value("WAXJACK_KEY");
    assert!(is_hex(&key), "{key}");
    assert_eq!(
        directory.text(),
        format!("APP_NAME=Shop\nWAXJACK_KEY={key}\nDB_CONNECTION=sqlite\n")
    );
    assert!(output.contains("Waxjack key set."), "{output}");
    // The key isn't there for whoever looks at the screen. That there was none is no error here.
    assert!(!output.contains(&key) && !output.contains("reported"), "{output}");
    assert_eq!(directory.files(), [".env"]);

    let directory = Directory::with("first_base64", "APP_NAME=Shop");
    directory.run("--base64", 0);
    let key = directory.value("WAXJACK_KEY");
    assert_eq!(key.len(), 44);
    assert!(RootKey::parse(&key).is_ok());
}

#[test]
fn without_a_file_the_example_is_copied() {
    let directory = Directory::new("example");
    directory.write(".env.example", "APP_NAME=Shop\nWAXJACK_KEY=\n");
    directory.run("", 0);
    let key = directory.value("WAXJACK_KEY");
    assert_eq!(directory.text(), format!("APP_NAME=Shop\nWAXJACK_KEY={key}\n"));
    assert_eq!(directory.files(), [".env", ".env.example"]);

    let directory = Directory::new("nothing");
    directory.run("", 0);
    let key = directory.value("WAXJACK_KEY");
    assert_eq!(directory.text(), format!("WAXJACK_KEY={key}\n"));
}

#[test]
fn a_key_that_is_set_stays() {
    let directory = Directory::with("set", &format!("WAXJACK_KEY=\"{OLD_KEY}\" # ours\n"));
    directory.refuses("", "a key is already set");
    directory.refuses("--base64", "a key is already set");

    directory.run("--force", 0);
    let key = directory.value("WAXJACK_KEY");
    let key = key.strip_suffix(" # ours").unwrap();
    assert!(is_hex(key) && key != OLD_KEY, "{key}");
    assert!(!directory.text().contains("WAXJACK_PREVIOUS_KEYS"));
}

#[tokio::test]
async fn a_rotated_key_still_reads_its_values() -> laravel::Result<()> {
    const COLUMN: Place<'_> = Place {
        table: "users",
        column: "email",
    };
    let directory = Directory::with(
        "rotate",
        &format!(
            "WAXJACK_BACKEND=boring\nWAXJACK_KEY={OLD_KEY}\n\
             WAXJACK_PREVIOUS_KEYS='{OLDER_KEY}, fips:{OLDER_KEY}'\nAPP_NAME=Shop\n"
        ),
    );
    let app = |directory: &Directory| {
        let text = directory.text().replace('\'', "");
        let variables = text.lines().map(|line| line.split_once('=').unwrap());
        let variables: Vec<_> = variables
            .map(|(name, value)| (name.to_owned(), value.to_owned()))
            .collect();
        Application::configure()
            .for_testing(env!("CARGO_MANIFEST_DIR"))
            .with_envs(variables)
            .with_providers(|providers| {
                providers.add(WaxjackServiceProvider);
            })
            .create()
    };
    let before = app(&directory);
    before.boot().await?;
    let sealed = before.scope(async || key_ring()?.seal(COLUMN, b"", b"rob@example.com").map_err(Into::into));
    let sealed: laravel::Result<String> = sealed.await;
    let sealed = sealed?;

    let output = directory.run("--rotate", 0);
    assert!(output.contains("Restart the application"), "{output}");
    let first = directory.value("WAXJACK_KEY");
    assert!(is_hex(&first) && first != OLD_KEY);
    // Each has its backend, and a key of text becomes one without special characters.
    let older = format!("boring:{OLDER_KEY_AS_HEX},fips:{OLDER_KEY_AS_HEX}");
    assert_eq!(
        directory.value("WAXJACK_PREVIOUS_KEYS"),
        format!("boring:{OLD_KEY},{older}")
    );

    directory.run("--rotate --base64", 0);
    assert_eq!(directory.value("WAXJACK_KEY").len(), 44);
    assert_eq!(
        directory.value("WAXJACK_PREVIOUS_KEYS"),
        format!("boring:{first},boring:{OLD_KEY},{older}")
    );
    let after = app(&directory);
    after.boot().await?;
    let opened: laravel::Result<_> = after
        .scope(async || key_ring()?.open(COLUMN, b"", &sealed).map_err(Into::into))
        .await;
    let opened = opened?;
    assert_eq!(*opened.bytes, b"rob@example.com");
    assert!(!opened.current);
    Ok(())
}

#[test]
fn show_changes_nothing() {
    let directory = Directory::with("show", &format!("WAXJACK_KEY={OLD_KEY}\n"));
    let before = directory.text();

    for (options, length) in [("--show", 64), ("--show --base64", 44)] {
        let output = directory.run(options, 0);
        let keys = || {
            output
                .lines()
                .filter(|line| line.len() == length && RootKey::parse(line).is_ok())
        };
        assert_eq!(keys().count(), 1, "{output}");
        assert_ne!(keys().next(), Some(OLD_KEY));
    }
    for options in ["--show --rotate", "--show --force", "--rotate --force"] {
        let output = directory.run(options, 2);
        assert!(output.contains("can't be used with"), "{output}");
    }
    // It works wherever the key comes from.
    directory.run_with("--show", 0, RANDOM);
    assert_eq!(directory.text(), before);
    assert_eq!(directory.files(), [".env"]);
}

#[test]
fn a_change_that_would_do_nothing_is_refused() {
    let set = format!("WAXJACK_KEY={OLD_KEY}\n");
    let directory = Directory::with("elsewhere", &set);
    // The environment of a server comes before the file.
    for options in ["", "--force", "--rotate"] {
        directory.refuses_with(
            options,
            "another value for `WAXJACK_KEY`",
            &[("WAXJACK_KEY", OLDER_KEY)],
        );
        directory.refuses_with(options, "`WAXJACK_PROVIDER` is `random`", RANDOM);
    }
    directory.refuses_with(
        "--rotate",
        "another value for `WAXJACK_PREVIOUS_KEYS`",
        &[("WAXJACK_PREVIOUS_KEYS", OLDER_KEY)],
    );

    let directory = Directory::with("elsewhere_empty", "WAXJACK_KEY=\n");
    directory.refuses_with("", "another value for `WAXJACK_KEY`", &[("WAXJACK_KEY", OLDER_KEY)]);
}

#[test]
fn a_file_that_leaves_doubt_is_refused() {
    let directory = Directory::with("twice", &format!("WAXJACK_KEY={OLD_KEY}\nWAXJACK_KEY=\n"));
    directory.refuses("--rotate", "`.env` sets `WAXJACK_KEY` more than once");

    let directory = Directory::with("nothing_to_rotate", "WAXJACK_KEY=\n");
    directory.refuses("--rotate", "there is no key to rotate");

    let directory = Directory::with("malformed", "WAXJACK_KEY=too-short\n");
    for options in ["", "--rotate"] {
        directory.refuses(
            options,
            "the key that is set can't be used: the key isn't 64 hex digits",
        );
    }
    directory.run("--force", 0);
    assert!(is_hex(&directory.value("WAXJACK_KEY")));

    let copy = format!("WAXJACK_KEY={OLD_KEY}\nCOPY=${{WAXJACK_KEY}}\n");
    let directory = Directory::with("copy", &copy);
    directory.refuses("--rotate", "without a change to another variable");
}

#[test]
fn a_file_that_another_run_is_writing_is_left_alone() {
    let directory = Directory::with("busy", "WAXJACK_KEY=\n");
    directory.write(".env.waxjack-new", "of another run");

    directory.refuses("", "Another run is changing `.env`");
    let other = fs::read_to_string(directory.0.join(".env.waxjack-new")).unwrap();
    assert_eq!(other, "of another run");
}

#[cfg(unix)]
#[test]
fn the_file_keeps_its_permissions_and_a_link_stays_a_link() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
    let directory = Directory::new("link");
    fs::create_dir(directory.0.join("shared")).unwrap();
    directory.write("shared/settings", "WAXJACK_KEY=\n");
    let shared = directory.0.join("shared/settings");
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o640)).unwrap();
    symlink("shared/settings", directory.0.join(".env")).unwrap();

    directory.run("", 0);
    assert!(is_hex(&directory.value("WAXJACK_KEY")));
    assert_eq!(mode(&shared), 0o640);
    assert!(fs::symlink_metadata(directory.0.join(".env")).unwrap().is_symlink());
    assert_eq!(fs::read_dir(directory.0.join("shared")).unwrap().count(), 1);

    // Nothing can be written next to this one.
    let folder = directory.0.join("shared");
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o500)).unwrap();
    directory.refuses("--force", "can't be written, and stays as it was");
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o700)).unwrap();
}
