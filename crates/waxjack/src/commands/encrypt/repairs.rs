//! What values can have been encrypted with before the application or its data changed.

use std::borrow::Cow;
use std::iter;

use laravel::db::Row;
use thiserror::Error;

use crate::column::{Field, SourceValue};
use crate::engine::{self, Binding, Place};
use crate::reader::Context;

/// Other ways to read a value that doesn't open as it should.
#[derive(Debug, Default)]
pub(crate) struct Repairs {
    /// The name that the table had.
    table: Option<String>,
    /// Whether values can have been encrypted before their column was bound to others.
    is_unbound: bool,
    /// What the columns that others are bound to can have had, by their names.
    sources: Vec<(String, String)>,
    /// Prefixes that belong to plaintext.
    pub(super) plaintext_prefixes: Vec<String>,
}

/// A repair that can't be done.
#[derive(Debug, Error)]
pub(super) enum Mistake {
    #[error(
        "the encrypted values of `{0}` belong to the table name `{1}` already, so `--from-table` must name another one"
    )]
    SameTable(&'static str, String),
    #[error("no encrypted column is bound to anything, so `--from-unbound` has nothing to do")]
    NothingBound,
    #[error("`--from-binding` needs a column and the value that it had, as in `--from-binding=clinic=north`")]
    NoValue,
    #[error("`{model}` has no encrypted column that is bound to `{column}`. {others}")]
    NoSource {
        model: &'static str,
        column: String,
        others: String,
    },
    #[error("a prefix ends with a colon, so write `--plaintext-prefix={0}:`")]
    NoColon(String),
    #[error(
        "`{0}` can't be the prefix of a ciphertext, so a text that starts with it is encrypted without \
         `--plaintext-prefix` too. A prefix has 2 to 16 lower-case letters or digits, and a colon"
    )]
    NoPrefix(String),
    #[error("a value that starts with `{0}` is a ciphertext, so it's never taken for plaintext")]
    PrefixOfCiphertext(String),
}

impl Repairs {
    /// `sources` has columns and their old values, such as `clinic=north`.
    pub(super) fn new(
        table: Option<String>,
        is_unbound: bool,
        sources: &[String],
        plaintext_prefixes: Vec<String>,
    ) -> Result<Self, Mistake> {
        let sources = sources.iter().map(|source| {
            source
                .split_once('=')
                .filter(|(column, value)| !column.is_empty() && !value.is_empty())
                .map(|(column, value)| (column.to_owned(), value.to_owned()))
                .ok_or(Mistake::NoValue)
        });

        Ok(Self {
            table,
            is_unbound,
            sources: sources.collect::<Result<_, _>>()?,
            plaintext_prefixes,
        })
    }

    /// Whether there are other ways to decrypt a value.
    pub(super) const fn has_contexts(&self) -> bool {
        self.table.is_some() || self.is_unbound || !self.sources.is_empty()
    }

    /// Whether these are about one model.
    pub(super) const fn needs_one_model(&self) -> bool {
        self.table.is_some() || !self.sources.is_empty()
    }

    /// Looks for repairs that can't have an effect, because then there is a mistake in them. `known_prefixes` are those
    /// of ciphertexts.
    pub(super) fn check(&self, model: &'static str, fields: &[Field], known_prefixes: &[&str]) -> Result<(), Mistake> {
        if let Some(table) = &self.table
            && fields.iter().all(|field| field.place.table == table)
        {
            return Err(Mistake::SameTable(model, table.clone()));
        }
        if self.is_unbound && fields.iter().all(|field| field.binding == Binding::None) {
            return Err(Mistake::NothingBound);
        }

        let mut bound: Vec<_> = fields.iter().flat_map(|field| field.sources).collect();
        bound.sort_unstable_by_key(|source| source.column);
        bound.dedup_by_key(|source| source.column);
        if let Some((column, _)) = self
            .sources
            .iter()
            .find(|(column, _)| !bound.iter().any(|source| source.column == column))
        {
            let names: Vec<_> = bound.iter().map(|source| format!("`{}`", source.column)).collect();
            return Err(Mistake::NoSource {
                model,
                column: column.clone(),
                others: if names.is_empty() {
                    "None is bound to anything".to_owned()
                } else {
                    format!("They are bound to {}", names.join(" and "))
                },
            });
        }

        for prefix in &self.plaintext_prefixes {
            let with_colon = format!("{}:", prefix.trim_end_matches(':'));
            if known_prefixes.contains(&with_colon.as_str()) {
                return Err(Mistake::PrefixOfCiphertext(with_colon));
            }
            if !engine::is_prefix(prefix) {
                return Err(if engine::is_prefix(&with_colon) {
                    Mistake::NoColon(prefix.clone())
                } else {
                    Mistake::NoPrefix(prefix.clone())
                });
            }
        }

        Ok(())
    }

    /// What a value in a row should be encrypted with. After it, everything that it can have been encrypted with. `index`
    /// is the position of the encrypted column.
    pub(super) fn contexts<'a>(&'a self, field: &Field, row: &Row, index: usize) -> laravel::Result<Vec<Context<'a>>> {
        let sources = field.sources_of(row, index)?;
        let old_place = self.table.as_ref().map(|table| Place { table, ..field.place });

        let mut contexts = Vec::new();
        for place in iter::once(field.place).chain(old_place) {
            for sources in self.sources(field, &sources) {
                let aad = field.aad_of_values(place, &sources)?.into();
                contexts.push(Context { place, aad });
            }
            if self.is_unbound && field.binding != Binding::None {
                contexts.push(Context {
                    place,
                    aad: Cow::Borrowed(&[]),
                });
            }
        }

        Ok(contexts)
    }

    /// Every combination of the values that the columns of a binding have and had. The first one has the present values.
    ///
    /// An old value counts as it was typed, because the column can have had another type, and as the model would write it.
    fn sources(&self, field: &Field, present: &[SourceValue]) -> Vec<Vec<SourceValue>> {
        let mut combinations = vec![present.to_vec()];
        for (position, source) in field.sources.iter().enumerate() {
            let old = self.sources.iter().filter(|(column, _)| column == source.column);
            let old = old.flat_map(|(_, value)| {
                let written = (source.of_text)(value).filter(|written| written != value);
                iter::once(value.clone()).chain(written)
            });
            let old: Vec<_> = old.collect();
            for combination in combinations.clone() {
                for value in &old {
                    let mut other = combination.clone();
                    other[position] = Some(value.clone());
                    combinations.push(other);
                }
            }
        }

        combinations
    }
}
