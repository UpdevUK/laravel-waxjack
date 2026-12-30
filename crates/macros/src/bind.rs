//! What a model says about the columns that an encrypted one is bound to.

use syn::ext::IdentExt;
use syn::meta::ParseNestedMeta;
use syn::parse::Parser;
use syn::{Error, Ident, LitStr, Result};

use crate::parse::{set, set_text};

/// The longest tuple that `for_row` takes.
const MAX_COLUMNS: usize = 16;

/// `#[encrypted(bind = "id")]`, `#[encrypted(bind(clinic, id = "old_id"), aad = "fields", literal = "..")]`
#[derive(Default)]
pub(crate) struct Binding {
    pub(crate) columns: Vec<BoundTo>,
    pub(crate) literal: Option<LitStr>,
    pub(crate) form: Form,
}

/// A column that the value is bound to.
pub(crate) struct BoundTo {
    pub(crate) column: Ident,
    /// Its name inside the binding, if it isn't the name of the column.
    pub(crate) name: Option<LitStr>,
}

/// How the binding is written.
#[derive(Default, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Form {
    /// The value isn't bound to anything.
    #[default]
    None,
    /// The table, the column, and what the attribute names.
    Context,
    /// What the attribute names.
    Fields,
    /// One value and nothing else.
    Raw,
}

/// The options as they are written.
#[derive(Default)]
pub(crate) struct Options {
    columns: Option<Vec<BoundTo>>,
    literal: Option<LitStr>,
    form: Option<LitStr>,
}

impl Options {
    /// Reads an option if it's about the binding.
    pub(crate) fn read(&mut self, meta: &ParseNestedMeta<'_>) -> Option<Result<()>> {
        if meta.path.is_ident("bind") {
            Some(self.read_columns(meta))
        } else if meta.path.is_ident("aad") {
            Some(set(&mut self.form, meta))
        } else if meta.path.is_ident("literal") {
            Some(set_text(&mut self.literal, meta))
        } else {
            None
        }
    }

    fn read_columns(&mut self, meta: &ParseNestedMeta<'_>) -> Result<()> {
        if self.columns.is_some() {
            return Err(meta.error("this option is given twice; name all columns in one, as in `bind(clinic, id)`"));
        }
        let mut columns = Vec::new();
        if meta.input.peek(syn::token::Paren) {
            let ahead = meta.input.fork();
            let content;
            syn::parenthesized!(content in ahead);
            if content.is_empty() {
                return Err(meta.error("name the columns, as in `bind(clinic, id)`"));
            }
            meta.parse_nested_meta(|column| {
                if columns.len() == MAX_COLUMNS {
                    return Err(column.error(format!("a value can be bound to {MAX_COLUMNS} columns at most")));
                }
                let mut name = None;
                if column.input.peek(syn::Token![=]) {
                    set_text(&mut name, &column)?;
                }
                columns.push(BoundTo {
                    column: column.path.require_ident()?.clone(),
                    name,
                });

                Ok(())
            })?;
        } else {
            let mut column = None;
            set_field(
                &mut column,
                meta,
                "expected the name of a field; for several, write `bind(clinic, id)`",
            )?;
            columns.extend(column.map(|column| BoundTo { column, name: None }));
        }
        self.columns = Some(columns);

        Ok(())
    }

    /// Checks what can be checked without the rest of the model.
    pub(crate) fn finish(self) -> Result<Binding> {
        let columns = self.columns.unwrap_or_default();
        let form = match &self.form {
            None if columns.is_empty() && self.literal.is_none() => Form::None,
            None => Form::Context,
            Some(form) => match form.value().as_str() {
                "context" => Form::Context,
                "fields" => Form::Fields,
                "raw" => Form::Raw,
                _ => return Err(Error::new(form.span(), "expected `context`, `fields` or `raw`")),
            },
        };
        let binding = Binding {
            columns,
            literal: self.literal,
            form,
        };
        if let Some(form) = self.form {
            binding.check(&form)?;
        }

        Ok(binding)
    }
}

impl Binding {
    /// Whether the form fits what is bound.
    fn check(&self, form: &LitStr) -> Result<()> {
        let parts = self.columns.len() + usize::from(self.literal.is_some());
        if self.form == Form::Fields && parts == 0 {
            let message = "name what the value is bound to, with `bind = \"..\"` or `literal = \"..\"`";
            return Err(Error::new(form.span(), message));
        }
        if self.form == Form::Raw {
            if parts != 1 {
                let message = "`raw` is the value of one column or one literal, because nothing would separate two";
                return Err(Error::new(form.span(), message));
            }
            if let Some(name) = self.columns.first().and_then(|column| column.name.as_ref()) {
                let message = "a `raw` binding holds the value alone, so this name would have no effect";
                return Err(Error::new(name.span(), message));
            }
        }

        Ok(())
    }
}

/// Reads an option that names a field, as in `tenant = "clinic"`.
pub(crate) fn set_field(option: &mut Option<Ident>, meta: &ParseNestedMeta<'_>, message: &str) -> Result<()> {
    let mut text = option.as_ref().map(|field| LitStr::new("", field.span()));
    set_text(&mut text, meta)?;
    let text = text.expect("it was just set");
    let mut field = Ident::parse_any
        .parse_str(&text.value())
        .map_err(|_| Error::new(text.span(), message))?;
    field.set_span(text.span());
    *option = Some(field);

    Ok(())
}

/// Whether two names are the same, whether or not one is written as `r#type`.
pub(crate) fn is_same(one: &Ident, other: &Ident) -> bool {
    one.unraw() == other.unraw()
}
