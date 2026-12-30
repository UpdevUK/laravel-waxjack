//! What a model says about its encrypted columns.

use proc_macro2::{TokenStream, TokenTree};
use quote::ToTokens;
use syn::meta::ParseNestedMeta;
use syn::parse::Parse;
use syn::punctuated::Punctuated;
use syn::{
    Attribute, Data, DeriveInput, Error, Field, Fields, GenericArgument, Ident, LitStr, Meta, PathArguments, Result,
    Token, Type, Visibility,
};

use crate::bind::{self, Binding, is_same, set_field};
use crate::index::Index;
use crate::leaves::{self, Keys};

pub(crate) struct Model<'a> {
    pub(crate) ident: &'a Ident,
    pub(crate) vis: &'a Visibility,
    pub(crate) options: ModelOptions,
    pub(crate) columns: Vec<Column<'a>>,
    /// The fields that aren't encrypted, as far as the macro can see.
    pub(crate) others: Vec<&'a Field>,
    /// The fields with a mistake. It's reported already, so nothing that names one of them is another mistake.
    mistaken: Vec<&'a Ident>,
    pub(crate) compound_indexes: Vec<Index>,
}

#[derive(Default)]
pub(crate) struct ModelOptions {
    pub(crate) table: Option<LitStr>,
    pub(crate) blind_indexes: Option<LitStr>,
    pub(crate) own_hooks: bool,
    /// Whether PHP writes to the index table too.
    pub(crate) shared_with_php: bool,
    /// The field that says which tenant a row belongs to.
    pub(crate) tenant: Option<Ident>,
}

/// An encrypted column: `Ciphered<T, Marker>` or `Sealed<T, Marker>`, alone or in an `Option`.
pub(crate) struct Column<'a> {
    pub(crate) ident: &'a Ident,
    pub(crate) ty: &'a Type,
    pub(crate) is_nullable: bool,
    /// The type of the value.
    pub(crate) value: &'a Type,
    pub(crate) marker: Ident,
    pub(crate) options: ColumnOptions,
    pub(crate) indexes: Vec<Index>,
}

#[derive(Default)]
pub(crate) struct ColumnOptions {
    pub(crate) column: Option<LitStr>,
    pub(crate) binding: Binding,
    /// The encrypted keys of a JSON column, if not all of it is encrypted.
    pub(crate) keys: Option<Keys>,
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
            mistaken: Vec::new(),
            compound_indexes: Vec::new(),
        };
        for index in Index::of_model(&input.attrs) {
            match index {
                Ok(index) => model.compound_indexes.push(index),
                Err(error) => errors.push(error),
            }
        }
        for field in &fields.named {
            match Column::parse(field) {
                Ok(Some(column)) => model.columns.push(column),
                Ok(None) => model.others.push(field),
                Err(error) => {
                    errors.push(error);
                    model.mistaken.extend(&field.ident);
                }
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
        model.name_fields_of_indexes();
        model.check_index_names(&mut errors);
        model.check_compound_indexes(&mut errors);
        model.check_bindings(&mut errors);
        model.check_tenant(&mut errors);

        errors.finish(model)
    }
}

impl Model<'_> {
    /// Gives the columns of the compound indexes the names of their fields, so that `type` finds `r#type`.
    fn name_fields_of_indexes(&mut self) {
        let columns = self.columns.iter().map(|column| column.ident);
        let others = self.others.iter().filter_map(|field| field.ident.as_ref());
        let fields: Vec<_> = columns.chain(others).chain(self.mistaken.iter().copied()).collect();
        for part in self.compound_indexes.iter_mut().flat_map(Index::parts_mut) {
            if let Some(field) = fields.iter().find(|field| is_same(&part.column, field)) {
                let span = part.column.span();
                part.column = (*field).clone();
                part.column.set_span(span);
            }
        }
    }

    fn check_index_names(&self, errors: &mut Errors) {
        let mut names: Vec<String> = Vec::new();
        let indexes = self.columns.iter().flat_map(|column| &column.indexes);
        for index in indexes.chain(&self.compound_indexes) {
            let name = index.stored_name();
            let fields = self.columns.iter().map(|column| column.ident);
            if fields
                .chain(self.others.iter().filter_map(|field| field.ident.as_ref()))
                .any(|field| *field == index.name)
            {
                let message = format!(
                    "`{0}::{1}` is a column already, so call the index `{1}_index`, or `{1}_index(name = \"{name}\")` \
                     if the index table has to hold this name",
                    self.ident, index.name
                );
                errors.push(Error::new(index.name.span(), message));
            }
            // MySQL also takes `resume` and `résumé` for the same name.
            if name.len() > 255 || !name.bytes().all(|byte| byte == b' ' || byte.is_ascii_graphic()) {
                let message = "the name of an index has at most 255 characters, and all of them are ASCII";
                errors.push(Error::new(index.name.span(), message));
            }
            if names.iter().any(|other| other.eq_ignore_ascii_case(&name)) {
                let message = "another index of this model has this name already, and MySQL compares them without case";
                errors.push(Error::new(index.name.span(), message));
            }
            names.push(name);
        }
    }

    fn check_compound_indexes(&self, errors: &mut Errors) {
        for index in &self.compound_indexes {
            let parts = index.parts();
            let is_mistaken = |name: &Ident| self.mistaken.contains(&name);
            for (position, part) in parts.iter().enumerate() {
                let is_known = is_mistaken(&part.column)
                    || self.column(&part.column).is_some()
                    || self
                        .others
                        .iter()
                        .any(|field| field.ident.as_ref() == Some(&part.column));
                if !is_known {
                    errors.push(Error::new(part.column.span(), "the model has no such column"));
                } else if parts[..position].iter().any(|other| other.column == part.column) {
                    errors.push(Error::new(part.column.span(), "the index covers this column already"));
                }
            }
            if parts.is_empty() {
                let message = "name the columns that it covers, as in `columns(name(lowercase), town)`, or put the \
                               attribute on a column";
                errors.push(Error::new(index.name.span(), message));
            } else if !parts
                .iter()
                .any(|part| is_mistaken(&part.column) || self.column(&part.column).is_some())
            {
                let message = "none of its columns is encrypted, so an ordinary database index does the same";
                errors.push(Error::new(index.name.span(), message));
            }
        }
    }

    /// Checks the columns that others are bound to, and gives them the names of their fields.
    fn check_bindings(&mut self, errors: &mut Errors) {
        for position in 0..self.columns.len() {
            for bound in 0..self.columns[position].options.binding.columns.len() {
                let message = "a value can't be bound to an encrypted column, because its row holds no plain value to \
                               check";
                match self.plain_field(&self.columns[position].options.binding.columns[bound].column, message) {
                    Ok(field) => self.columns[position].options.binding.columns[bound].column = field,
                    Err(error) => errors.push(error),
                }
            }
        }
    }

    /// Checks the column that names the tenant, and gives it the name of its field.
    fn check_tenant(&mut self, errors: &mut Errors) {
        let Some(tenant) = &self.options.tenant else {
            return;
        };
        let message = "this column can't be encrypted, because it says whose keys the row has";
        match self.plain_field(tenant, message) {
            Ok(field) => self.options.tenant = Some(field),
            Err(error) => errors.push(error),
        }
    }

    /// The field that an attribute names, with the place of that name. `if_encrypted` says why it can't be an encrypted
    /// one.
    fn plain_field(&self, name: &Ident, if_encrypted: &str) -> Result<Ident> {
        if self.columns.iter().any(|column| is_same(name, column.ident)) {
            return Err(Error::new(name.span(), if_encrypted));
        }
        let others = self.others.iter().filter_map(|field| field.ident.as_ref());
        let mut fields = others.chain(self.mistaken.iter().copied());
        let field = fields.find(|field| is_same(name, field));
        let mut field = field
            .cloned()
            .ok_or_else(|| Error::new(name.span(), "the model has no such column"))?;
        field.set_span(name.span());

        Ok(field)
    }

    /// The type of a field that the model has.
    pub(crate) fn type_of(&self, field: &Ident) -> &Type {
        self.column(field).map_or_else(
            || {
                let field = self.others.iter().find(|other| other.ident.as_ref() == Some(field));
                &field.expect("the fields of indexes are checked").ty
            },
            |column| column.ty,
        )
    }

    /// The encrypted column of a field.
    pub(crate) fn column(&self, field: &Ident) -> Option<&Column<'_>> {
        self.columns.iter().find(|column| column.ident == field)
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
                set_text(&mut options.table, &meta)
            } else if meta.path.is_ident("blind_indexes") {
                set_text(&mut options.blind_indexes, &meta)
            } else if meta.path.is_ident("own_hooks") {
                options.own_hooks = true;
                Ok(())
            } else if meta.path.is_ident("shared_with_php") {
                options.shared_with_php = true;
                Ok(())
            } else if meta.path.is_ident("tenant") {
                set_field(&mut options.tenant, &meta, "expected the name of a field")
            } else {
                Err(meta.error(
                    "expected `table = \"..\"`, `blind_indexes = \"..\"`, `tenant = \"..\"`, `own_hooks` or \
                     `shared_with_php`",
                ))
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
            for name in ["encrypted", "blind_index"] {
                let message = "only a `Ciphered` or `Sealed` column takes this attribute";
                refuse(&field.attrs, name, message)?;
            }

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
            ty: &field.ty,
            is_nullable: inner.is_some(),
            value,
            marker: marker.clone(),
            options: ColumnOptions::parse(&field.attrs)?,
            indexes: Index::of_column(&field.attrs)?,
        }))
    }
}

impl ColumnOptions {
    fn parse(attributes: &[Attribute]) -> Result<Self> {
        let mut column = None;
        let mut binding = bind::Options::default();
        let mut keys = leaves::Options::default();
        each_option(attributes, "encrypted", |meta| {
            if meta.path.is_ident("column") {
                return set_text(&mut column, &meta);
            }
            let message = "expected `column = \"..\"`, `bind = \"..\"`, `bind(..)`, `aad = \"..\"`, `literal = \"..\"`, \
                           `leaves(..)`, `clear(..)` or `strict`";

            binding
                .read(&meta)
                .or_else(|| keys.read(&meta))
                .unwrap_or_else(|| Err(meta.error(message)))
        })?;

        Ok(Self {
            column,
            binding: binding.finish()?,
            keys: keys.finish()?,
        })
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

/// Whether the model says that it implements `Hooks` itself, even if the derive can't read the rest.
pub(crate) fn has_own_hooks(attributes: &[Attribute]) -> bool {
    attributes
        .iter()
        .filter(|attribute| attribute.path().is_ident("waxjack"))
        .any(|attribute| {
            let tokens = attribute.meta.to_token_stream().into_iter();
            tokens
                .flat_map(|token| match token {
                    TokenTree::Group(group) => group.stream(),
                    token => token.into(),
                })
                .any(|token| matches!(token, TokenTree::Ident(ident) if ident == "own_hooks"))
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

/// Reads the value of an option.
pub(crate) fn set<T: Parse>(option: &mut Option<T>, meta: &ParseNestedMeta<'_>) -> Result<()> {
    if option.is_some() {
        return Err(meta.error("this option is given twice"));
    }
    *option = Some(meta.value()?.parse()?);

    Ok(())
}

pub(crate) fn set_text(option: &mut Option<LitStr>, meta: &ParseNestedMeta<'_>) -> Result<()> {
    set(option, meta)?;
    match option {
        Some(text) if text.value().is_empty() => Err(Error::new(text.span(), "this can't be empty")),
        _ => Ok(()),
    }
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
