//! Goes through the rows of a table, and encrypts what isn't encrypted with the current key.

use std::collections::{HashMap, HashSet};
use std::thread;
use std::time::Duration;

use laravel::db::{Builder, Connection, DatabaseError, FromRow, Row, Values, col};
use laravel::model::ModelKey;
use laravel::task;
use thiserror::Error;

use super::repairs::Repairs;
use super::row::{Line, Plan, RowKey};
use crate::Waxjack;
use crate::column::ColumnName;
use crate::index::{Entry, Input};
use crate::reader::Form;
use crate::tenant;
use crate::upkeep::{self, Leftovers};

/// How many rows are read at once.
const PAGE: u64 = 100;

/// How often a row is planned again because somebody else has changed it.
const TRIES: u32 = 5;

/// How long to wait before the second try if MariaDB refuses a write at once. The wait gets longer each time.
const PAUSE: Duration = Duration::from_millis(100);

/// How often a transaction starts again after a deadlock.
const ATTEMPTS: u32 = 5;

/// After this many rows in a row that the database refuses, there is no point in going on.
const REFUSED: usize = 20;

/// How many unreadable rows are shown.
const SHOWN: usize = 20;

#[derive(Debug, Clone, Copy)]
pub(crate) struct Options<'a> {
    /// Whether to write. If not, this only counts what there is to do.
    pub(super) writes: bool,
    /// Whether to start with the highest key.
    pub(super) desc: bool,
    pub(super) rebuild_indexes: bool,
    pub(super) repairs: &'a Repairs,
}

/// What a pass has found or done.
#[derive(Debug, Default)]
pub(crate) struct Report {
    pub(super) rows: u64,
    /// Values that weren't encrypted.
    pub(super) plaintext: u64,
    /// Values under a previous key.
    pub(super) previous: u64,
    /// Values that opened only in another context.
    pub(super) misplaced: u64,
    /// NULLs that PHP has encrypted.
    pub(super) nulls: u64,
    /// Index rows that were missing or out of date.
    pub(super) indexes: u64,
    /// Index rows of a value that is NULL.
    pub(super) leftovers: u64,
    /// The first rows that are left as they were, with their keys.
    pub(super) problems: Vec<String>,
    pub(super) unreadable: u64,
    pub(super) end: End,
}

/// Why a pass has ended.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) enum End {
    #[default]
    Done,
    /// Somebody has asked for it.
    Stopped,
    /// The database refuses every row.
    Refused,
}

impl Report {
    pub(super) fn is_clean(&self) -> bool {
        self.unreadable == 0 && self.end == End::Done
    }

    /// Adds what was done for a row, or what is wrong with it. A row can be gone.
    fn add<M: Waxjack>(&mut self, key: &RowKey<M::Key>, work: Result<Option<Work<M>>, Vec<laravel::Error>>) {
        match work {
            Ok(None) => return,
            Ok(Some(work)) => {
                for found in &work.plan.found {
                    match found.form {
                        _ if found.is_null_of_php() => self.nulls += 1,
                        Some(Form::Plaintext) => self.plaintext += 1,
                        Some(Form::Previous) => self.previous += 1,
                        Some(Form::Misplaced) => self.misplaced += 1,
                        Some(Form::Current) | None => {}
                    }
                }
                self.indexes += work.outdated;
                self.leftovers += work.leftovers;
            }
            Err(problems) => self.add_problems(key, &problems),
        }
        self.rows += 1;
    }

    /// Whether there was nothing to do.
    pub(super) const fn is_current(&self) -> bool {
        self.plaintext + self.previous + self.misplaced + self.nulls + self.indexes + self.leftovers == 0
    }

    fn add_problems(&mut self, key: &impl ToString, problems: &[laravel::Error]) {
        self.unreadable += 1;
        if self.problems.len() < SHOWN {
            let problems: Vec<_> = problems.iter().map(describe).collect();
            self.problems
                .push(format!("{}: {}", key.to_string(), problems.join("; ")));
        }
    }
}

/// An error with its causes. Some errors say themselves what caused them.
fn describe(error: &laravel::Error) -> String {
    let mut text = String::new();
    for cause in error.chain().map(ToString::to_string) {
        if text.is_empty() {
            text = cause;
        } else if !text.contains(&cause) {
            text = format!("{text}: {cause}");
        }
    }

    text
}

/// What the row of an index table says.
struct IndexRow {
    value: String,
    source: Option<String>,
}

/// The index rows of a page, by the key of their row and by their name.
type IndexRows<K> = HashMap<(RowKey<K>, String), IndexRow>;

/// What there is to do for a row.
struct Work<M: 'static> {
    plan: Plan<M>,
    /// What the index rows should be that are missing or out of date. A check only counts them.
    entries: Vec<Entry>,
    outdated: u64,
    /// How many index rows there are for a NULL.
    leftovers: u64,
}

impl<M: Waxjack> Work<M> {
    fn is_done(&self) -> bool {
        self.plan.is_current() && self.outdated == 0 && self.leftovers == 0
    }
}

/// A row, with what there is to do for it.
struct Judged<M: Waxjack> {
    key: RowKey<M::Key>,
    work: Result<Work<M>, Vec<laravel::Error>>,
}

impl<M: Waxjack> Judged<M> {
    fn is_done(&self) -> bool {
        self.work.as_ref().is_ok_and(Work::is_done)
    }

    /// Whether another reading of the row has come to the same result.
    fn agrees_with(&self, other: &Self) -> bool {
        match (&self.work, &other.work) {
            (Ok(work), Ok(other)) => {
                work.plan.is_for_same_row(&other.plan)
                    && work.outdated == other.outdated
                    && work.leftovers == other.leftovers
            }
            (Err(_), Err(_)) => true,
            _ => false,
        }
    }
}

/// What has become of a row.
enum Written<M: 'static> {
    Done,
    /// Somebody has deleted it.
    Gone,
    /// Somebody has changed it since it was read.
    Changed(Plan<M>),
    Unreadable(Vec<laravel::Error>),
}

/// Goes through all rows by their key, so that a row that is added or deleted meanwhile doesn't make it skip others.
///
/// `goes_on` is asked after each row.
pub(super) async fn run<M: Waxjack>(
    connection: &Connection,
    options: Options<'_>,
    goes_on: &mut (dyn FnMut() -> bool + Send),
) -> laravel::Result<Report> {
    let mut report = Report::default();
    let mut refused = 0;
    let mut last: Option<RowKey<M::Key>> = None;
    loop {
        let key = col(M::META.key.name());
        let mut rows = rows::<M>(connection)?.limit(PAGE);
        if let Some(last) = last.take() {
            let key = key.clone();
            rows = rows.filter(if options.desc { key.lt(last) } else { key.gt(last) });
        }
        rows = rows.order_by(if options.desc { key.desc() } else { key.asc() });

        let page = judge_all::<M>(connection, options, rows).await?;
        let Some(end) = page.last() else {
            return Ok(report);
        };
        last = Some(end.key.clone());
        let page = if options.writes {
            page
        } else {
            judge_again::<M>(connection, options, page).await?
        };
        for judged in page {
            if judged.is_done() {
                report.rows += 1;
                refused = 0;
            } else if options.writes {
                let Judged { key, work } = judged;
                let work = match work {
                    Ok(work) => {
                        let written = write::<M>(connection, &key, options, work).await;
                        refused = if written.is_ok() { 0 } else { refused + 1 };
                        written
                    }
                    Err(problems) => Err(problems),
                };
                report.add(&key, work);
            } else {
                report.add(&judged.key, judged.work.map(Some));
            }

            if refused == REFUSED {
                report.end = End::Refused;
                return Ok(report);
            }
            super::notice_signals().await;
            if !goes_on() {
                report.end = End::Stopped;
                return Ok(report);
            }
        }
    }
}

/// Reads the rows of a page again that seem to need something, until two readings agree. Somebody can have saved them
/// between the two queries for the page.
async fn judge_again<M: Waxjack>(
    connection: &Connection,
    options: Options<'_>,
    mut page: Vec<Judged<M>>,
) -> laravel::Result<Vec<Judged<M>>> {
    let mut agreed = HashSet::new();
    for _ in 0..TRIES {
        let open = page
            .iter()
            .filter(|judged| !judged.is_done() && !agreed.contains(&judged.key));
        let open: HashSet<_> = open.map(|judged| judged.key.clone()).collect();
        if open.is_empty() {
            break;
        }

        let rows = rows::<M>(connection)?.filter(col(M::META.key.name()).is_in(open.clone()));
        let judged = judge_all::<M>(connection, options, rows).await?;
        let mut again: HashMap<_, _> = judged.into_iter().map(|judged| (judged.key.clone(), judged)).collect();
        page = page
            .into_iter()
            .filter_map(|judged| {
                if !open.contains(&judged.key) {
                    return Some(judged);
                }
                // Without another reading, the row is gone.
                let again = again.remove(&judged.key)?;
                if again.agrees_with(&judged) {
                    agreed.insert(again.key.clone());
                }

                Some(again)
            })
            .collect();
    }

    Ok(page)
}

/// The rows of the model's table, whatever its scopes say. If they belong to tenants, these are the active one's.
fn rows<M: Waxjack>(connection: &Connection) -> laravel::Result<Builder> {
    let rows = connection
        .table(M::META.table)
        // A read replica may not have all rows yet.
        .use_write_connection()
        .select(Line::<M>::columns());

    tenant::own_rows::<M>(rows)
}

async fn judge_all<M: Waxjack>(
    connection: &Connection,
    options: Options<'_>,
    rows: Builder,
) -> laravel::Result<Vec<Judged<M>>> {
    let rows = rows.into_query().select().await?;
    let lines = rows.iter().map(|row| Line::<M>::read(row, options.repairs));
    let lines: Vec<_> = lines.collect::<laravel::Result<_>>()?;
    let keys = lines.iter().filter(|line| line.plan.is_ok());
    let index_rows = index_rows::<M>(connection, keys.map(|line| line.key.clone()).collect()).await?;
    let cores = thread::available_parallelism().map_or(1, usize::from);

    // Slow hashes take most of the time, so the rows share the cores.
    task::map(lines, cores, async |Line { key, plan }| {
        let work = match plan {
            Ok(plan) => {
                let row = |name: &str| Known::Row(index_rows.get(&(key.clone(), name.to_owned())));
                judge(plan, options, row).await.map_err(|error| vec![error])
            }
            Err(problems) => Err(problems),
        };

        laravel::Result::Ok(Judged { key, work })
    })
    .await
}

async fn index_rows<M: Waxjack>(
    connection: &Connection,
    keys: Vec<RowKey<M::Key>>,
) -> laravel::Result<IndexRows<M::Key>> {
    if M::INDEXES.is_empty() || keys.is_empty() {
        return Ok(HashMap::new());
    }

    /// The key is that of the model's table, because a database can take two texts for the same key.
    struct Found<K>(RowKey<K>, String, IndexRow);

    impl<K: ModelKey> FromRow for Found<K> {
        fn from_row(row: &Row) -> laravel::Result<Self> {
            let source = if row.len() > 3 { row.try_get(3)? } else { None };

            Ok(Self(
                RowKey::read(row, 0)?,
                row.try_get(1)?,
                IndexRow {
                    value: row.try_get(2)?,
                    source,
                },
            ))
        }
    }

    let key = || col(format!("the_model.{}", M::META.key.name()));
    let index = |column: &str| col(format!("the_index.{column}"));
    let names = M::INDEXES.iter().map(|index| index.spec.name);
    let mut columns = vec![key(), index("name"), index("value")];
    if !M::SHARED_WITH_PHP {
        columns.push(index("source"));
    }
    let rows: Vec<Found<M::Key>> = connection
        .table(format!("{} as the_index", M::INDEX_TABLE))
        .use_write_connection()
        .join(
            format!("{} as the_model", M::META.table),
            key().eq(index("indexable_id")),
        )
        .filter(index("indexable_type").eq(M::META.morph))
        .filter(index("name").is_in(names))
        .filter(key().is_in(keys.clone()))
        // The join says the same, but without statistics PostgreSQL would read the whole index table for it.
        .filter(index("indexable_id").is_in(keys))
        .select(columns)
        .get()
        .await?;

    Ok(rows
        .into_iter()
        .map(|Found(key, name, row)| ((key, name), row))
        .collect())
}

/// What is known about an index row.
#[derive(Clone, Copy)]
enum Known<'a> {
    Row(Option<&'a IndexRow>),
    Nothing,
}

async fn judge<'a, M: Waxjack>(
    plan: Plan<M>,
    options: Options<'_>,
    row: impl Fn(&str) -> Known<'a>,
) -> laravel::Result<Work<M>> {
    let (mut entries, mut outdated, mut leftovers) = (Vec::new(), 0, 0);
    for input in &plan.inputs {
        let known = row(input.index.spec.name);
        if is_left_by_php(input, known).await? {
            continue;
        }
        let entry = match known {
            Known::Row(row) => match is_current(input, row) {
                Some(true) if row.is_none() || !options.rebuild_indexes => continue,
                Some(false) if !options.writes => None,
                Some(_) => Some(input.hash().await?),
                None => {
                    let entry = input.hash().await?;
                    let is_same = row.map(|row| &row.value) == entry.value.as_ref();
                    if is_same && !options.rebuild_indexes {
                        continue;
                    }
                    Some(entry)
                }
            },
            Known::Nothing => Some(input.hash().await?),
        };
        entries.extend(entry);
        match (&input.value, known) {
            (Some(_), _) => outdated += 1,
            (None, Known::Row(Some(_))) => leftovers += 1,
            // It's deleted if there is one.
            (None, _) => {}
        }
    }

    Ok(Work {
        plan,
        entries,
        outdated,
        leftovers,
    })
}

/// Whether an index row is the one that PHP stores for a NULL. PHP finds the row by it, and would write it again.
async fn is_left_by_php<M: Waxjack>(input: &Input<M>, known: Known<'_>) -> laravel::Result<bool> {
    match known {
        Known::Row(Some(row)) if M::SHARED_WITH_PHP && input.value.is_none() => {
            Ok(input.hash_of_null_in_php().await?.as_ref() == Some(&row.value))
        }
        _ => Ok(false),
    }
}

/// Whether an index row belongs to what the model's row holds now. It's `None` if only the hash can tell.
fn is_current<M: Waxjack>(input: &Input<M>, row: Option<&IndexRow>) -> Option<bool> {
    let (Some(_), Some(row)) = (&input.value, row) else {
        // NULL has no index row.
        return Some(input.value.is_none() && row.is_none());
    };
    if M::SHARED_WITH_PHP {
        return None;
    }
    if row.source != input.source {
        return Some(false);
    }
    let has_plain_columns = input.index.columns.iter().any(|column| !column.is_encrypted());

    (!has_plain_columns).then_some(true)
}

/// Writes a row and its index rows in one transaction, and returns what was done, unless the row is gone. If somebody
/// else has changed the row, it's planned again from the new values, so that no change gets lost.
async fn write<M: Waxjack>(
    connection: &Connection,
    key: &RowKey<M::Key>,
    options: Options<'_>,
    mut work: Work<M>,
) -> Result<Option<Work<M>>, Vec<laravel::Error>> {
    for pause in 1..=TRIES {
        let written = connection.transaction_with_attempts(ATTEMPTS, async |_| {
            // The hashes are done already, so the row isn't locked for long.
            write_locked::<M>(connection, key, options.repairs, &work).await
        });
        let written = match written.await {
            Err(error) if is_refused_at_once(&error) && pause < TRIES => {
                tokio::time::sleep(PAUSE * pause).await;
                continue;
            }
            written => written.map_err(|error| vec![error])?,
        };
        match written {
            Written::Done => return Ok(Some(work)),
            Written::Gone => return Ok(None),
            Written::Unreadable(problems) => return Err(problems),
            Written::Changed(plan) => {
                // The index rows can be other ones too.
                let judged = judge(plan, options, |_| Known::Nothing).await;
                work = judged.map_err(|error| vec![error])?;
            }
        }
    }

    Err(vec![KeepsChanging.into()])
}

/// Whether MariaDB has refused to write a row that somebody else has changed. From 11.6 on it doesn't wait for the other
/// transaction to end, so all attempts are over in no time.
fn is_refused_at_once(error: &laravel::Error) -> bool {
    let error = error
        .downcast_ref::<DatabaseError>()
        .and_then(DatabaseError::as_server_error);

    error.is_some_and(|error| error.mysql_errno == Some(1020))
}

async fn write_locked<M: Waxjack>(
    connection: &Connection,
    key: &RowKey<M::Key>,
    repairs: &Repairs,
    work: &Work<M>,
) -> laravel::Result<Written<M>> {
    // Both reads lock the row. After a query without a lock, MariaDB would refuse to write index rows that somebody else is
    // changing.
    let read = async || {
        let row = rows::<M>(connection)?.filter(col(M::META.key.name()).eq(key.clone()));
        let row = row.lock_for_no_key_update().into_query().select_one().await?;
        row.map(|row| Line::<M>::read(&row, repairs)).transpose()
    };
    let now: Option<Line<M>> = read().await?;
    match now.map(|line| line.plan) {
        None => return Ok(Written::Gone),
        Some(Err(problems)) => return Ok(Written::Unreadable(problems)),
        Some(Ok(plan)) if !plan.is_for_same_row(&work.plan) => return Ok(Written::Changed(plan)),
        Some(Ok(_)) => {}
    }

    let mut entries = work.entries.clone();
    if !work.plan.is_current() {
        let changes = work.plan.changes();
        let values = changes.fold(Values::new(), |values, (column, value)| values.set(column, value));
        connection
            .table(M::META.table)
            .filter(col(M::META.key.name()).eq(key.clone()))
            .update(values)
            .await
            .map_err(|error| match null_of_php(&work.plan) {
                Some(column) => error.context(NullOfPhp(column)),
                None => error,
            })?;
        // A column can be too short, and MySQL cuts the text without an error if it isn't strict. Nobody could read the
        // value any more, and the plain one would be gone.
        let stored: Option<Line<M>> = read().await?;
        let stored = stored.and_then(|line| line.plan.ok()).filter(Plan::is_current);
        let stored = stored.ok_or(NotKept)?;
        // A trigger can have changed a plain column that an index covers.
        if !stored.has_same_inputs(&work.plan) {
            entries = upkeep::hash(stored.inputs).await?;
        }
    }
    upkeep::store::<M>(connection, key, entries, Leftovers::Possible).await?;

    Ok(Written::Done)
}

/// The first column that gets a NULL in place of one that PHP has encrypted.
fn null_of_php<M: Waxjack>(plan: &Plan<M>) -> Option<ColumnName> {
    let mut columns = M::COLUMNS.iter().zip(&plan.found);

    columns
        .find(|(_, found)| found.is_null_of_php())
        .map(|(column, _)| (column.field)().name())
}

#[derive(Debug, Error)]
#[error(
    "PHP has encrypted a NULL in {0}, and it has to become a NULL of the database. If the column doesn't allow that, make \
     it `nullable` in a migration first"
)]
struct NullOfPhp(ColumnName);

#[derive(Debug, Error)]
#[error("somebody else kept changing the row. Run the command again")]
struct KeepsChanging;

#[derive(Debug, Error)]
#[error(
    "the database didn't keep the encrypted values as they were written, so the row was left as it was. A column can be \
     too short: make it `text`"
)]
struct NotKept;
