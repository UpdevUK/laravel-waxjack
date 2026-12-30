//! The commands that encrypt the rows that exist already, and that check them.

mod pass;
mod preflight;
mod row;
mod table;

use std::fmt;

use laravel::console::{Console, command};
use thiserror::Error;

use self::pass::{End, Options, Report};
use crate::engine::RootKey;
use crate::key_ring;
use crate::model::Registration;

pub use self::row::AnyColumn;
#[cfg(test)]
pub(crate) use self::table::Nothing;
pub(crate) use self::table::{Table, TableOf};

/// The exit code for arguments that make no sense. Clap uses it too.
const MISUSE: u8 = 2;

/// The exit code of a run that somebody has stopped.
const STOPPED: u8 = 130;

/// Encrypt existing rows with the current key, and bring their blind indexes up to date.
///
/// It encrypts what isn't encrypted yet, moves what a previous key has encrypted to the current one, and adds what is
/// missing in the blind indexes. The rest stays as it is, so it can run again at any time, also while the application is
/// in use.
#[command("waxjack:encrypt")]
async fn encrypt(
    /// The names of the models, such as `User`, or of their tables. Without one, all models are encrypted.
    models: Vec<String>,
    /// Start with the highest key.
    #[arg(long)]
    desc: bool,
    /// Write all index rows again, also those that seem to be right. Needed after a change to a function that an index
    /// uses.
    #[arg(long)]
    rebuild_indexes: bool,
    console: &mut Console,
) -> laravel::Result<u8> {
    let models = match select(&models) {
        Ok(models) => models,
        Err(misuse) => return Ok(misuse.report(console)),
    };
    // Every model, before the first one is changed.
    if !is_ready(&models, console).await? {
        console.error("Nothing was changed.");
        return Ok(1);
    }

    let options = Options {
        writes: true,
        desc,
        rebuild_indexes,
    };
    let is_clean = match run(&models, options, console).await? {
        Outcome::Stopped => return Ok(STOPPED),
        Outcome::Clean => true,
        Outcome::Unreadable => false,
    };

    if is_clean {
        console.success("Everything is encrypted with the current key.");
        Ok(0)
    } else {
        console.error("Some rows were left unchanged. Correct them, and run the command again.");
        Ok(1)
    }
}

/// Check that existing rows are encrypted with the current key and that their blind indexes are up to date.
///
/// It changes nothing. It succeeds only if `waxjack:encrypt` has nothing left to do, so run it before you remove a
/// previous key.
#[command("waxjack:check")]
async fn check(
    /// The names of the models, such as `User`, or of their tables. Without one, all models are checked.
    models: Vec<String>,
    console: &mut Console,
) -> laravel::Result<u8> {
    let models = match select(&models) {
        Ok(models) => models,
        Err(misuse) => return Ok(misuse.report(console)),
    };
    if !is_ready(&models, console).await? {
        return Ok(1);
    }

    let outcome = run(&models, Options::default(), console).await?;
    Ok(match outcome {
        Outcome::Clean => {
            let key = key_ring()?.current().key().id();
            console.success(format!("Everything is encrypted with the current key (`{key}`)."));
            0
        }
        Outcome::Unreadable => {
            console.error("Not everything is as it should be. Run `waxjack:encrypt`.");
            1
        }
        Outcome::Stopped => STOPPED,
    })
}

type Model = &'static Registration;

/// Arguments that can't be followed.
#[derive(Debug, Error)]
enum Misuse {
    #[error(
        "this command takes no key, because the arguments of a command can be seen by others and end up in the history of \
         the shell. Set the new key with `waxjack:generate-key --rotate`, which keeps the old one readable. If this \
         key is in use, replace it"
    )]
    Key,
    #[error("there is no model with encrypted columns that is called `{0}`, and none has such a table. There is {1}")]
    Unknown(String, Names),
    #[error("more than one model with encrypted columns fits `{0}`. There is {1}")]
    Ambiguous(String, Names),
    #[error("no model of the application has encrypted columns")]
    NoModels,
}

impl Misuse {
    fn report(&self, console: &mut Console) -> u8 {
        console.error(self.to_string());
        MISUSE
    }
}

/// The models that there are.
#[derive(Debug)]
struct Names(Vec<Model>);

impl fmt::Display for Names {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names = self.0.iter();
        let names: Vec<_> = names
            .map(|model| format!("`{}` (table `{}`)", model.model, model.table))
            .collect();

        f.write_str(&names.join(", "))
    }
}

/// Finds the models that the arguments name.
fn select(names: &[String]) -> Result<Vec<Model>, Misuse> {
    let mut all: Vec<Model> = inventory::iter::<Registration>.into_iter().collect();
    all.sort_by_key(|model| (model.model, model.table));
    if names.iter().any(|name| RootKey::parse(name).is_ok()) {
        return Err(Misuse::Key);
    }
    if all.is_empty() {
        return Err(Misuse::NoModels);
    }
    if names.is_empty() {
        return Ok(all);
    }

    let mut selected: Vec<Model> = Vec::new();
    for name in names {
        let find = |is_it: fn(Model) -> &'static str| -> Vec<Model> {
            all.iter().copied().filter(|model| is_it(model) == name).collect()
        };
        let mut found = find(|model| model.model);
        if found.is_empty() {
            found = find(|model| model.table);
        }
        match found[..] {
            [model] => {
                if !selected.iter().any(|other| std::ptr::eq(*other, model)) {
                    selected.push(model);
                }
            }
            [] => return Err(Misuse::Unknown(name.clone(), Names(all))),
            _ => return Err(Misuse::Ambiguous(name.clone(), Names(all))),
        }
    }

    Ok(selected)
}

/// Whether nothing stands in the way of a run. If something does, it says what.
async fn is_ready(models: &[Model], console: &mut Console) -> laravel::Result<bool> {
    let mut is_ready = true;
    for model in models {
        let mut obstacles = model.operations.obstacles().await?;
        // Without the columns there is nothing to try the key on.
        if obstacles.is_empty() && model.operations.has_wrong_key().await? {
            obstacles.push(
                "no configured key opens any of the encrypted values that were tried, so the key is probably wrong. If \
                 it was replaced, add the old one to `WAXJACK_PREVIOUS_KEYS`"
                    .to_owned(),
            );
        }
        for obstacle in obstacles {
            console.error(format!("`{}`: {obstacle}.", model.model));
            is_ready = false;
        }
    }

    Ok(is_ready)
}

/// How a run has ended.
enum Outcome {
    /// Nothing is left to do.
    Clean,
    Unreadable,
    Stopped,
}

async fn run(models: &[Model], options: Options, console: &mut Console) -> laravel::Result<Outcome> {
    let shutdown = console.trap_shutdown()?;
    let mut outcome = Outcome::Clean;
    for model in models {
        let rows = model.operations.count().await?;
        let title = if options.writes { "Encrypting" } else { "Checking" };
        let mut progress = console.progress(rows, format!("{title} `{}`", model.model))?;
        let mut goes_on = || {
            progress.advance(1);
            !shutdown.is_requested()
        };
        let report = model.operations.run(options, &mut goes_on).await?;
        progress.finish(format!("`{}`: {}", model.model, Summary(&report, options)))?;

        for problem in &report.problems {
            console.warn(format!("`{}` {problem}", model.model));
        }
        let hidden = report.unreadable - report.problems.len() as u64;
        if hidden > 0 {
            console.warn(format!("`{}`: {}", model.model, count(hidden, "more row")));
        }
        match report.end {
            End::Stopped => {
                console.info("Stopped. Run the command again to do the rest.");
                return Ok(Outcome::Stopped);
            }
            End::Refused => console.error(format!(
                "`{}`: too many rows in a row couldn't be written, so the rest wasn't tried",
                model.model
            )),
            End::Done => {}
        }
        if !report.is_clean() || (!options.writes && !report.is_current()) {
            outcome = Outcome::Unreadable;
        }
    }

    Ok(outcome)
}

/// What a run has found, in one line.
struct Summary<'a>(&'a Report, Options);

impl fmt::Display for Summary<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self(report, options) = self;
        let [plaintext, previous, indexes, problems, nothing] = if options.writes {
            [
                "encrypted",
                "moved to the current key",
                "written",
                "left unchanged",
                "nothing to do",
            ]
        } else {
            [
                "not encrypted",
                "not under the current key",
                "missing or out of date",
                "unreadable",
                "nothing wrong",
            ]
        };

        f.write_str(&count(report.rows, "row"))?;
        let mut is_empty = true;
        for (number, noun, what) in [
            (report.plaintext, "value", plaintext),
            (report.previous, "value", previous),
            (report.indexes, "index row", indexes),
            (report.unreadable, "row", problems),
        ] {
            if number > 0 {
                write!(f, ", {} {what}", count(number, noun))?;
                is_empty = false;
            }
        }
        if is_empty {
            write!(f, ", {nothing}")?;
        }

        Ok(())
    }
}

fn count(number: u64, noun: &str) -> String {
    format!("{number} {noun}{}", if number == 1 { "" } else { "s" })
}
