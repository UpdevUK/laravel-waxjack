//! What a model says about its encrypted columns.

use proc_macro2::{TokenStream, TokenTree};
use quote::ToTokens;
use syn::meta::ParseNestedMeta;
use syn::punctuated::Punctuated;
use syn::{
    Attribute, Data, DeriveInput, Error, Field, Fields, GenericArgument, Ident, LitStr, Meta, PathArguments, Result,
    Token, Type, Visibility,
};

pub(crate) struct Model<'a> {
    pub(crate) ident: &'a Ident,
    pub(crate) vis: &'a Visibility,
    pub(crate) options: ModelOptions,
    pub(crate) columns: Vec<Column<'a>>,
    /// The fields that aren't encrypted, as far as the macro can see.
    pub(crate) others: Vec<&'a Field>,
}

#[derive(Default)]
pub(crate) struct ModelOptions {
    pub(crate) table: Option<LitStr>,
    pub(crate) blind_indexes: Option<LitStr>,
}

/// An encrypted column: `Ciphered<T, Marker>` or `Sealed<T, Marker>`, alone or in an `Option`.
pub(crate) struct Column<'a> {
    pub(crate) ident: &'a Ident,
    /// The type of the value.
    pub(crate) value: &'a Type,
    pub(crate) marker: Ident,
    pub(crate) options: ColumnOptions,
}

#[derive(Default)]
pub(crate) struct ColumnOptions {
    pub(crate) column: Option<LitStr>,
}

impl<'a> Model<'a> {
    pub(crate) fn parse(input: &'a DeriveInput) -> Result<Self> {
        let Data::Struct(data) = &input.data else {
            return Err(Error::new_spanned(
                &input.ident,
                "`Waxjack` can only be derived for a model",
            ));
        };
        let Fields::Named(fields) = &data.fields else {
            return Err(Error::new_spanned(
                &input.ident,
                "`Waxjack` requires a model with named fields",
            ));
        };

        let mut errors = Errors::default();
        let mut model = Self {
            ident: &input.ident,
            vis: &input.vis,
            options: ModelOptions::parse(&input.attrs).unwrap_or_else(|error| {
                errors.push(error);
                ModelOptions::default()
            }),
            columns: Vec::new(),
            others: Vec::new(),
        };
        for field in &fields.named {
            match Column::parse(field) {
                Ok(Some(column)) => model.columns.push(column),
                Ok(None) => model.others.push(field),
                Err(error) => errors.push(error),
            }
        }
        for (position, column) in model.columns.iter().enumerate() {
            if model.columns[..position]
                .iter()
                .any(|other| other.marker == column.marker)
            {
                let message = "another column has this name already; each encrypted column needs its own";
                errors.push(Error::new_spanned(&column.marker, message));
            }
        }

        errors.finish(model)
    }
}

impl ModelOptions {
    fn parse(attributes: &[Attribute]) -> Result<Self> {
        let mut options = Self::default();
        refuse(
            attributes,
            "encrypted",
            "this belongs on a column; a model takes `#[waxjack(..)]`",
        )?;
        each_option(attributes, "waxjack", |meta| {
            if meta.path.is_ident("table") {
                set(&mut options.table, &meta)
            } else if meta.path.is_ident("blind_indexes") {
                set(&mut options.blind_indexes, &meta)
            } else {
                Err(meta.error("expected `table = \"..\"` or `blind_indexes = \"..\"`"))
            }
        })?;

        Ok(options)
    }
}

impl<'a> Column<'a> {
    fn parse(field: &'a Field) -> Result<Option<Self>> {
        let ident = field.ident.as_ref().expect("the fields have names");
        refuse(
            &field.attrs,
            "waxjack",
            "this belongs on the model; a column takes `#[encrypted(..)]`",
        )?;
        let inner = arguments_of(&field.ty, &["Option"]).and_then(|arguments| arguments.first().copied());
        let Some(arguments) = arguments_of(inner.unwrap_or(&field.ty), &["Ciphered", "Sealed"]) else {
            if names_encrypted_type(field.ty.to_token_stream()) {
                let message = "an encrypted column is a `Ciphered<..>`, a `Sealed<..>` or an `Option` of one of them";
                return Err(Error::new_spanned(&field.ty, message));
            }
            refuse(
                &field.attrs,
                "encrypted",
                "only a `Ciphered` or `Sealed` column takes this attribute",
            )?;

            return Ok(None);
        };

        let [value, Type::Path(marker)] = arguments[..] else {
            let message = "name the type of the value and the column, as in `Ciphered<String, UserEmail>`";
            return Err(Error::new_spanned(&field.ty, message));
        };
        let Some(marker) = marker.path.get_ident() else {
            let message = "this derive declares the column's type, so it needs a plain name such as `UserEmail`";
            return Err(Error::new_spanned(marker, message));
        };
        if !is_skipped(field) {
            let message = format!(
                "`{ident}` is encrypted, so it must not be sent to a page by accident: add `#[serde(skip)]`, and send \
                 the plain value yourself where it's needed"
            );
            return Err(Error::new(ident.span(), message));
        }

        Ok(Some(Self {
            ident,
            value,
            marker: marker.clone(),
            options: ColumnOptions::parse(&field.attrs)?,
        }))
    }
}

impl ColumnOptions {
    fn parse(attributes: &[Attribute]) -> Result<Self> {
        let mut options = Self::default();
        each_option(attributes, "encrypted", |meta| {
            if meta.path.is_ident("column") {
                set(&mut options.column, &meta)
            } else {
                Err(meta.error("expected `column = \"..\"`"))
            }
        })?;

        Ok(options)
    }
}

/// Collects errors, so that the compiler shows all of them at once.
#[derive(Default)]
struct Errors(Option<Error>);

impl Errors {
    fn push(&mut self, error: Error) {
        match &mut self.0 {
            Some(first) => first.combine(error),
            None => self.0 = Some(error),
        }
    }

    fn finish<T>(self, value: T) -> Result<T> {
        self.0.map_or(Ok(value), Err)
    }
}

/// Fails if there is an attribute with this name. Otherwise it would have no effect, and nobody would know.
fn refuse(attributes: &[Attribute], name: &str, message: &str) -> Result<()> {
    attributes
        .iter()
        .find(|attribute| attribute.path().is_ident(name))
        .map_or(Ok(()), |attribute| Err(Error::new_spanned(attribute, message)))
}

/// Whether `Ciphered` or `Sealed` is anywhere in a type.
fn names_encrypted_type(ty: TokenStream) -> bool {
    ty.into_iter().any(|token| match token {
        TokenTree::Ident(ident) => ident == "Ciphered" || ident == "Sealed",
        TokenTree::Group(group) => names_encrypted_type(group.stream()),
        _ => false,
    })
}

/// Calls a function for each option in the attributes with this name.
fn each_option(
    attributes: &[Attribute],
    name: &str,
    mut option: impl FnMut(ParseNestedMeta<'_>) -> Result<()>,
) -> Result<()> {
    attributes
        .iter()
        .filter(|attribute| attribute.path().is_ident(name))
        .try_for_each(|attribute| attribute.parse_nested_meta(&mut option))
}

fn set(option: &mut Option<LitStr>, meta: &ParseNestedMeta<'_>) -> Result<()> {
    if option.is_some() {
        return Err(meta.error("this option is given twice"));
    }
    let value: LitStr = meta.value()?.parse()?;
    if value.value().is_empty() {
        return Err(Error::new(value.span(), "this can't be empty"));
    }
    *option = Some(value);

    Ok(())
}

/// The type arguments of a type, if its last name is one of `names`.
fn arguments_of<'a>(ty: &'a Type, names: &[&str]) -> Option<Vec<&'a Type>> {
    let Type::Path(path) = ty else {
        return None;
    };
    let last = path.path.segments.last()?;
    if !names.iter().any(|name| last.ident == name) {
        return None;
    }

    Some(match &last.arguments {
        PathArguments::AngleBracketed(list) => list
            .args
            .iter()
            .filter_map(|argument| match argument {
                GenericArgument::Type(ty) => Some(ty),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    })
}

fn is_skipped(field: &Field) -> bool {
    field
        .attrs
        .iter()
        .filter(|attribute| attribute.path().is_ident("serde"))
        .filter_map(|attribute| {
            attribute
                .parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
                .ok()
        })
        .flatten()
        .any(|meta| meta.path().is_ident("skip") || meta.path().is_ident("skip_serializing"))
}
