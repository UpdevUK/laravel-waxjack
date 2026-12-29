//! What a model says about the columns that an encrypted one is bound to.

use syn::ext::IdentExt;
use syn::meta::ParseNestedMeta;
use syn::parse::Parser;
use syn::spanned::Spanned;
use syn::{Error, Ident, LitStr, Result};

use crate::parse::{set, set_text};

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
            meta.parse_nested_meta(|column| {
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
            let mut text = None;
            set_text(&mut text, meta)?;
            let text: LitStr = text.expect("it was just set");
            let Ok(mut column) = Ident::parse_any.parse_str(&text.value()) else {
                let message = "expected the name of a field; for several, write `bind(clinic, id)`";
                return Err(Error::new(text.span(), message));
            };
            column.set_span(text.span());
            columns.push(BoundTo { column, name: None });
        }
        if columns.is_empty() {
            return Err(meta.error("name the columns, as in `bind(clinic, id)`"));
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
        binding.check_names()?;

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

    fn check_names(&self) -> Result<()> {
        let mut names: Vec<String> = Vec::new();
        for column in &self.columns {
            let name = column
                .name
                .as_ref()
                .map_or_else(|| column.column.unraw().to_string(), LitStr::value);
            let span = column.name.as_ref().map_or_else(|| column.column.span(), Spanned::span);
            // PHP's `sort` compares numbers by their value, so its order would be another one.
            if self.columns.len() > 1 && name.trim().parse::<f64>().is_ok() {
                return Err(Error::new(
                    span,
                    "a name inside a binding of several columns can't be a number",
                ));
            }
            if names.contains(&name) {
                return Err(Error::new(span, "the binding has this name already"));
            }
            names.push(name);
        }

        Ok(())
    }
}

impl BoundTo {
    pub(crate) fn is(&self, field: &Ident) -> bool {
        self.column.unraw() == field.unraw()
    }
}
