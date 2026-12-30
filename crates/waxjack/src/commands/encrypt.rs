//! The commands that encrypt the rows that exist already, and that check them.

mod pass;
mod preflight;
mod prune;
mod repairs;
mod row;
mod table;

use std::fmt;

use laravel::config::app::Environment;
use laravel::console::{Console, Shutdown, command};
use thiserror::Error;

use self::pass::{End, Options, Report};
use self::prune::Pruned;
use self::repairs::{Mistake, Repairs};
use crate::column::Source;
use crate::engine::{KeyRing, RootKey};
use crate::model::Registration;
use crate::{ProviderName, WaxjackConfig, active_tenant, for_tenant, key_ring};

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
    /// Delete the rows of indexes that no model has any more, and of rows that are gone.
    #[arg(long)]
    prune: bool,
    /// Delete the rows of this index, for a model that shares its index table with a PHP application.
    #[arg(long, value_name = "INDEX")]
    prune_index: Vec<String>,
    /// Delete the index rows that the model had under this name, before `morph` or the name of the model changed. They
    /// are kept if a row is left unchanged.
    #[arg(long, value_name = "NAME")]
    prune_morph: Option<String>,
    /// The name that the table had when values were encrypted. They are encrypted again for the present one.
    #[arg(long, value_name = "TABLE")]
    from_table: Option<String>,
    /// Values were encrypted before their column was bound to anything. They are bound to the rows that they are in.
    #[arg(long)]
    from_unbound: bool,
    /// A value that a column had when others were bound to it, such as `clinic=north`. They are bound to its present
    /// value. Can be given several times.
    #[arg(long, value_name = "COLUMN=VALUE")]
    from_binding: Vec<String>,
    /// Plaintext can start with this, such as `user:`, although it looks like the prefix of a ciphertext.
    #[arg(long, value_name = "PREFIX")]
    plaintext_prefix: Vec<String>,
    /// The tenant whose rows are encrypted, if each tenant has keys of its own.
    #[arg(long, value_name = "TENANT")]
    tenant: Option<String>,
    /// Also take a table whose model has no column that says which tenant a row belongs to. All of its rows get the keys
    /// of this tenant, so this is for tenants with a database of their own.
    #[arg(long, requires = "tenant")]
    whole_table: bool,
    console: &mut Console,
) -> laravel::Result<u8> {
    let scope = match Scope::new(&models, tenant, whole_table) {
        Ok(scope) => scope,
        Err(misuse) => return Ok(misuse.report(console)),
    };
    let prunes = Prunes {
        unused: prune,
        indexes: prune_index,
        morph: prune_morph,
    };
    if let Err(misuse) = prunes.check(&scope.models) {
        return Ok(misuse.report(console));
    }
    let repairs = match Repairs::new(from_table, from_unbound, &from_binding, plaintext_prefix) {
        Ok(repairs) => repairs,
        Err(mistake) => return Ok(Misuse::from(mistake).report(console)),
    };
    let options = Options {
        writes: true,
        desc,
        rebuild_indexes,
        repairs: &repairs,
    };

    scope.with_keys(encrypt_rows(&scope, options, prunes, console)).await
}

async fn encrypt_rows(
    scope: &Scope,
    options: Options<'_>,
    mut prunes: Prunes,
    console: &mut Console,
) -> laravel::Result<u8> {
    let Scope { models, .. } = scope;
    if let Err(misuse) = check_repairs(options.repairs, models, &*key_ring()?) {
        return Ok(misuse.report(console));
    }
    if is_key_lost() {
        console.error(
            "With `WAXJACK_PROVIDER=random` the key is lost when this command ends, and nothing could read the values \
             any more. Nothing was changed.",
        );
        return Ok(1);
    }
    // Every model, before the first one is changed.
    if !is_ready(models, options.repairs, console).await? {
        console.error("Nothing was changed.");
        return Ok(1);
    }

    let shutdown = console.trap_shutdown()?;
    let is_clean = match run(models, options, &shutdown, console).await? {
        Outcome::Stopped => return Ok(STOPPED),
        Outcome::Clean => true,
        Outcome::Unreadable => false,
    };
    if !is_clean && let Some(morph) = prunes.morph.take() {
        console.warn(format!(
            "The index rows of `{morph}` were kept, because the rows that were left unchanged can have no other ones"
        ));
    }
    prunes.run(models, &shutdown, console).await?;
    if shutdown.is_requested() {
        console.info("Stopped. Run the command again to do the rest.");
        return Ok(STOPPED);
    }

    if is_clean {
        console.success(format!("{} with the current key.", scope.encrypted()));
        Ok(0)
    } else {
        console.error(
            "Some rows were left unchanged. Correct them, or see `waxjack:encrypt --help` if they were encrypted under \
             other circumstances. Then run the command again.",
        );
        Ok(1)
    }
}

/// Check that existing rows are encrypted with the current key and that their blind indexes are up to date.
///
/// It changes nothing. It succeeds only if `waxjack:encrypt` has nothing left to do. Run it for all models before you
/// remove a previous key.
#[command("waxjack:check")]
async fn check(
    /// The names of the models, such as `User`, or of their tables. Without one, all models are checked.
    models: Vec<String>,
    /// The tenant whose rows are checked, if each tenant has keys of its own.
    #[arg(long, value_name = "TENANT")]
    tenant: Option<String>,
    /// Also take a table whose model has no column that says which tenant a row belongs to. All of its rows get the keys
    /// of this tenant, so this is for tenants with a database of their own.
    #[arg(long, requires = "tenant")]
    whole_table: bool,
    console: &mut Console,
) -> laravel::Result<u8> {
    match Scope::new(&models, tenant, whole_table) {
        Ok(scope) => scope.with_keys(check_rows(&scope, console)).await,
        Err(misuse) => Ok(misuse.report(console)),
    }
}

async fn check_rows(scope: &Scope, console: &mut Console) -> laravel::Result<u8> {
    let Scope { models, .. } = scope;
    let repairs = Repairs::default();
    if !is_ready(models, &repairs, console).await? {
        return Ok(1);
    }

    let options = Options {
        writes: false,
        desc: false,
        rebuild_indexes: false,
        repairs: &repairs,
    };
    let shutdown = console.trap_shutdown()?;
    let outcome = run(models, options, &shutdown, console).await?;
    for model in models {
        notice_signals().await;
        if shutdown.is_requested() {
            return Ok(STOPPED);
        }
        let unused = unused(model).await?;
        if !unused.is_empty() {
            console.info(format!(
                "`{}` has index rows that no model of this application uses: {unused}. `waxjack:encrypt` deletes them \
                 with `--prune`{}.",
                model.model,
                if model.is_shared_with_php {
                    " and `--prune-index`"
                } else {
                    ""
                }
            ));
        }
    }

    Ok(match outcome {
        Outcome::Clean => {
            let key = key_ring()?.current().key().id();
            console.success(format!("{} with the current key (`{key}`).", scope.encrypted()));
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

/// Whether nobody can read what this process encrypts. A test can run the command inside the application's own process.
fn is_key_lost() -> bool {
    let config = laravel::config();

    config.section::<WaxjackConfig>().provider == ProviderName::Random && config.app.env != Environment::Testing
}

/// What a command is about.
struct Scope {
    models: Vec<Model>,
    /// Whether these are all models that there are.
    is_all: bool,
    /// The tenant whose rows they are, if the keys depend on it.
    tenant: Option<String>,
}

impl Scope {
    /// Fails unless it's clear which rows the arguments mean and which keys these have.
    fn new(names: &[String], tenant: Option<String>, has_whole_tables: bool) -> Result<Self, Misuse> {
        let models = select(names)?;
        match (&tenant, laravel::config().section::<WaxjackConfig>().has_tenants()) {
            (Some(tenant), true) => models
                .iter()
                .try_for_each(|model| check_tenant(tenant, model, has_whole_tables))?,
            (Some(_), false) => return Err(Misuse::SameForAllTenants),
            (None, true) => return Err(Misuse::NoTenant),
            (None, false) => {}
        }

        Ok(Self {
            models,
            is_all: names.is_empty(),
            tenant,
        })
    }

    /// Does the work of the command with the keys that the rows have.
    async fn with_keys<T>(&self, work: impl Future<Output = laravel::Result<T>>) -> laravel::Result<T> {
        match &self.tenant {
            Some(tenant) => for_tenant(tenant, work).await,
            None => work.await,
        }
    }

    /// What can be said after a run without a problem.
    fn encrypted(&self) -> String {
        let names: Vec<_> = self.models.iter().map(|model| format!("`{}`", model.model)).collect();
        let what = match &names[..] {
            _ if self.is_all => "everything is encrypted".to_owned(),
            [name] => format!("{name} is encrypted"),
            names => format!("{} are encrypted", names.join(" and ")),
        };

        match &self.tenant {
            Some(tenant) => format!("Tenant `{tenant}`: {what}"),
            None if self.is_all => what.replacen('e', "E", 1),
            None => what,
        }
    }
}

/// Fails if nothing says which rows of a model belong to the tenant, or if none can.
fn check_tenant(tenant: &str, model: Model, has_whole_tables: bool) -> Result<(), Misuse> {
    let Some(column) = model.tenant else {
        let default_connection = &laravel::config().database.default;
        return match model.knows_tenant_of_rows(default_connection) {
            Some((other, Source { column, .. })) => Err(Misuse::NoTenantColumn {
                model: model.model,
                table: model.table,
                other,
                column,
            }),
            None if has_whole_tables => Ok(()),
            None => Err(Misuse::WhoseRows(model.model)),
        };
    };
    let written = (column.of_text)(tenant);
    if written.as_deref() == Some(tenant) {
        return Ok(());
    }

    Err(Misuse::NotATenant {
        tenant: tenant.to_owned(),
        model: model.model,
        column: column.column,
        written: written.map_or_else(String::new, |written| format!(". There it would be `{written}`")),
    })
}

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
    #[error(
        "`{0}`, or another model with the same name in the index table, has a blind index `{1}`, so its rows are in use"
    )]
    IndexInUse(&'static str, String),
    #[error("`{1}` is the morph name of `{0}`, so its index rows are in use")]
    MorphInUse(&'static str, String),
    #[error("`--from-table`, `--from-binding` and `--prune-morph` are about one model, so name it")]
    ManyModels,
    #[error("each tenant has keys of its own, so say whose rows this is about, with `--tenant`")]
    NoTenant,
    #[error("the keys don't depend on the tenant, so leave out `--tenant`")]
    SameForAllTenants,
    #[error(
        "nothing says which rows of `{0}` belong to this tenant. If a column does, name it on the model with \
         `#[waxjack(tenant = \"..\")]`. If all rows do, add `--whole-table`. Otherwise name the models that this is about"
    )]
    WhoseRows(&'static str),
    #[error(
        "`{other}` says that the column `{column}` of `{table}` names the tenant of a row, and `{model}` has the same table. \
         So put `#[waxjack(tenant = \"{column}\")]` on `{model}` too, or rows of other tenants would get the keys of \
         this one"
    )]
    NoTenantColumn {
        model: &'static str,
        table: &'static str,
        other: &'static str,
        column: &'static str,
    },
    #[error(
        "no row of `{model}` can belong to `{tenant}`, because its column `{column}` can't have this value{written}"
    )]
    NotATenant {
        tenant: String,
        model: &'static str,
        column: &'static str,
        written: String,
    },
    #[error(transparent)]
    Repair(#[from] Mistake),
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
        let names: Vec<_> = self
            .0
            .iter()
            .map(|model| {
                let has_name = |other: &&Model| other.model == model.model && other.table == model.table;
                let is_alone = self.0.iter().filter(has_name).count() == 1;
                let name = if is_alone { model.model } else { model.operations.path() };
                format!("`{name}` (table `{}`)", model.table)
            })
            .collect();

        f.write_str(&names.join(", "))
    }
}

/// Finds the models that the arguments name.
fn select(names: &[String]) -> Result<Vec<Model>, Misuse> {
    let mut all: Vec<Model> = inventory::iter::<Registration>.into_iter().collect();
    all.sort_by_key(|model| (model.model, model.table));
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
        if found.is_empty() {
            // Two modules can have a model of the same name.
            let is_it = |model: &Model| format!("::{}", model.operations.path()).ends_with(&format!("::{name}"));
            found = all.iter().copied().filter(is_it).collect();
        }
        match found[..] {
            [model] => {
                if !selected.iter().any(|other| std::ptr::eq(*other, model)) {
                    selected.push(model);
                }
            }
            // Every text of 32 characters is a key.
            [] if is_key(name) => return Err(Misuse::Key),
            [] => return Err(Misuse::Unknown(name.clone(), Names(all))),
            _ => return Err(Misuse::Ambiguous(name.clone(), Names(all))),
        }
    }

    Ok(selected)
}

/// Whether an argument is a key, as `WAXJACK_KEY` or `WAXJACK_PREVIOUS_KEYS` has it.
fn is_key(argument: &str) -> bool {
    let without_backend = argument.split_once(':').map(|(_, key)| key);

    [Some(argument), without_backend]
        .into_iter()
        .flatten()
        .any(|key| RootKey::parse(key).is_ok())
}

/// Refuses repairs that can't have an effect on the models.
fn check_repairs(repairs: &Repairs, models: &[Model], ring: &KeyRing) -> Result<(), Misuse> {
    if repairs.needs_one_model() && models.len() != 1 {
        return Err(Misuse::ManyModels);
    }
    let fields: Vec<_> = models.iter().flat_map(|model| model.operations.fields()).collect();

    Ok(repairs.check(models[0].model, &fields, &ring.prefixes())?)
}

/// What to do if no key fits.
fn wrong_key() -> String {
    let config = laravel::config();
    let (whose, add_old_one) = match active_tenant() {
        Some(tenant) => (
            format!(" of tenant `{tenant}`"),
            "let the `TenantKeyProvider` return the old one as a previous key of this tenant. If the rows belong to \
             another tenant, because a query has given them to this one or because the whole table does, they need the \
             keys of that one",
        ),
        None if config.section::<WaxjackConfig>().provider == ProviderName::Custom => (
            String::new(),
            "let the `KeyProvider` return the old one as a previous key",
        ),
        None => (String::new(), "add the old one to `WAXJACK_PREVIOUS_KEYS`"),
    };

    format!(
        "no configured key{whose} opens any of the encrypted values that were tried, so the key is probably wrong. If it \
         was replaced, {add_old_one}. If the table had another name, if its values weren't bound to their rows, or if a \
         query has changed a column that they are bound to, see `waxjack:encrypt --help`"
    )
}

/// Whether nothing stands in the way of a run. If something does, it says what.
async fn is_ready(models: &[Model], repairs: &Repairs, console: &mut Console) -> laravel::Result<bool> {
    let mut is_ready = true;
    for model in models {
        let mut obstacles = model.operations.obstacles().await?;
        // Without the columns there is nothing to try the key on.
        if obstacles.is_empty() && model.operations.has_wrong_key(repairs).await? {
            obstacles.push(if repairs.has_contexts() {
                "no configured key opens any of the encrypted values, also not in the way that the options say. Look \
                     for a mistake in them, and in the keys"
                    .to_owned()
            } else {
                wrong_key()
            });
        }
        for obstacle in obstacles {
            console.error(format!("`{}`: {obstacle}.", model.model));
            is_ready = false;
        }
    }

    Ok(is_ready)
}

/// Lets the console take note of Ctrl+C. It can do so only while the command waits, and a fast database never makes it wait.
async fn notice_signals() {
    tokio::task::yield_now().await;
}

/// How a run has ended.
enum Outcome {
    /// Nothing is left to do.
    Clean,
    Unreadable,
    Stopped,
}

async fn run(
    models: &[Model],
    options: Options<'_>,
    shutdown: &Shutdown,
    console: &mut Console,
) -> laravel::Result<Outcome> {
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
        if report.nulls > 0 && model.is_shared_with_php {
            console.warn(format!(
                "`{}`: PHP can read a NULL that isn't encrypted only if it declares the boolean column with \
                 `addOptionalBooleanField`",
                model.model
            ));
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
        let rows = model.operations.without_tenant().await?;
        if rows > 0 {
            console.warn(format!(
                "`{}`: left out {} of no tenant, because the column for it is NULL or empty there",
                model.model,
                count(rows, "row")
            ));
            outcome = Outcome::Unreadable;
        }
    }
    for other in Registration::left_out_by(models, &laravel::config().database.default) {
        console.warn(format!(
            "`{}` has blind indexes of its own for the table `{}`, and they weren't {}. Run the command for it too, or its \
             searches can miss rows.",
            other.model,
            other.table,
            if options.writes { "updated" } else { "checked" }
        ));
    }

    Ok(outcome)
}

/// What a run has found, in one line.
struct Summary<'a>(&'a Report, Options<'a>);

impl fmt::Display for Summary<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self(report, options) = self;
        let [plaintext, previous, nulls, indexes, leftovers, problems, nothing] = if options.writes {
            [
                "encrypted",
                "moved to the current key",
                "replaced",
                "written",
                "deleted",
                "left unchanged",
                "nothing to do",
            ]
        } else {
            [
                "not encrypted",
                "not under the current key",
                "to replace",
                "missing or out of date",
                "to delete",
                "unreadable",
                "nothing wrong",
            ]
        };

        f.write_str(&count(report.rows, "row"))?;
        let mut is_empty = true;
        for (number, noun, what) in [
            (report.plaintext, "value", plaintext),
            (report.previous, "value", previous),
            (report.misplaced, "value", "repaired"),
            (report.nulls, "encrypted NULL", nulls),
            (report.indexes, "index row", indexes),
            (report.leftovers, "index row", leftovers),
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

/// The index rows of a model that nothing uses.
async fn unused(model: Model) -> laravel::Result<Pruned> {
    let Some(names) = model.index_names() else {
        return Ok(Pruned::default());
    };
    let mut unused = model.operations.unused(&names).await?;
    if model.meets_another_table() {
        // The index rows of the other table have no row in this one.
        unused.orphans = 0;
    }

    Ok(unused)
}

/// Which index rows to delete.
struct Prunes {
    /// Whether to delete all that nothing uses.
    unused: bool,
    indexes: Vec<String>,
    /// A morph name that the model had.
    morph: Option<String>,
}

impl Prunes {
    fn check(&self, models: &[Model]) -> Result<(), Misuse> {
        for model in models {
            let used = model.index_names().unwrap_or_default();
            // MySQL doesn't tell `email` from `Email`.
            let is_used = |name: &&String| used.iter().any(|used| used.eq_ignore_ascii_case(name));
            if let Some(name) = self.indexes.iter().find(is_used) {
                return Err(Misuse::IndexInUse(model.model, name.clone()));
            }
        }
        if let Some(morph) = &self.morph {
            let [model] = models else {
                return Err(Misuse::ManyModels);
            };
            if let Some((_, user)) = model.users_of_index_table().find(|(used, _)| used == morph) {
                return Err(Misuse::MorphInUse(user.model, morph.clone()));
            }
        }

        Ok(())
    }

    async fn run(&self, models: &[Model], shutdown: &Shutdown, console: &mut Console) -> laravel::Result<()> {
        let goes_on = || !shutdown.is_requested();
        if let (Some(morph), [model]) = (&self.morph, models) {
            let used: Vec<_> = model.users_of_index_table().map(|(morph, _)| morph).collect();
            let deleted = model.operations.prune_morph(morph, &used, &goes_on).await?;
            console.info(format!(
                "`{}`: deleted {} of `{morph}`.",
                model.model,
                count(deleted, "index row")
            ));
        }
        if !self.unused && self.indexes.is_empty() {
            return Ok(());
        }
        let mut unknown = self.indexes.clone();
        let mut others = Vec::new();
        for model in models {
            notice_signals().await;
            if !goes_on() {
                return Ok(());
            }
            let mut found = unused(model).await?;
            unknown.retain(|name| !found.indexes.iter().any(|(found, _)| found == name));
            others.extend(found.indexes.iter().map(|(name, _)| format!("`{name}`")));
            let is_named = |name: &String| self.indexes.contains(name);
            if !self.unused {
                found.orphans = 0;
            }
            if model.is_shared_with_php || !self.unused {
                found.indexes.retain(|(name, _)| is_named(name));
            }

            let pruned = model.operations.prune(&found, &goes_on).await?;
            if !pruned.is_empty() {
                console.info(format!("`{}`: deleted index rows: {pruned}.", model.model));
            }
            if model.is_shared_with_php && self.unused {
                let kept = unused(model).await?;
                if !kept.is_empty() {
                    console.warn(format!(
                        "`{}` shares its index table with a PHP application, which can have indexes of its own. These \
                         index rows were kept: {kept}. `--prune-index` deletes those of one index.",
                        model.model
                    ));
                }
            }
        }
        others.sort();
        others.dedup();
        for name in unknown {
            console.warn(format!(
                "There are no index rows of `{name}`. {}",
                if others.is_empty() {
                    "Every index in the table is in use.".to_owned()
                } else {
                    format!("The indexes that no model has are {}.", others.join(", "))
                }
            ));
        }

        Ok(())
    }
}
