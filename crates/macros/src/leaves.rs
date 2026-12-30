//! What a model says about the keys of an encrypted JSON column.

use proc_macro2::{Span, TokenStream};
use quote::quote;
use syn::ext::IdentExt;
use syn::meta::ParseNestedMeta;
use syn::parse::{Parse, ParseStream};
use syn::punctuated::Punctuated;
use syn::{Error, Ident, LitInt, LitStr, Result, Token, bracketed, parenthesized, token};

/// `#[encrypted(leaves(ssn, contact.phone, tags[0].n = int), clear(theme, tags[*].label), strict)]`
#[derive(Default)]
pub(crate) struct Options {
    leaves: Option<Vec<Key>>,
    clear: Option<Vec<Key>>,
    /// The places of the two options that need `leaves`.
    clear_span: Option<Span>,
    strict_span: Option<Span>,
}

/// The keys of a column that doesn't encrypt the whole document.
pub(crate) struct Keys {
    pub(crate) listed: Vec<Key>,
    pub(crate) is_strict: bool,
}

/// A key, with the way to it.
pub(crate) struct Key {
    steps: Vec<Step>,
    kind: Option<Ident>,
    is_leaf: bool,
    span: Span,
}

#[derive(PartialEq, Eq)]
enum Step {
    Key(String),
    Position(u64),
    Each,
}

const KINDS: [&str; 4] = ["text", "int", "float", "bool"];

impl Options {
    /// Reads an option if it's about the keys.
    pub(crate) fn read(&mut self, meta: &ParseNestedMeta<'_>) -> Option<Result<()>> {
        let span = meta.path.get_ident().map(Ident::span);
        if meta.path.is_ident("leaves") {
            Some(read_keys(&mut self.leaves, meta, true))
        } else if meta.path.is_ident("clear") {
            self.clear_span = span;
            Some(read_keys(&mut self.clear, meta, false))
        } else if meta.path.is_ident("strict") {
            self.strict_span = span;
            Some(Ok(()))
        } else {
            None
        }
    }

    pub(crate) fn finish(self) -> Result<Option<Keys>> {
        let Some(leaves) = self.leaves else {
            let message = "this needs `leaves(..)`; without it, the whole document is encrypted";

            return match self.clear_span.or(self.strict_span) {
                Some(span) => Err(Error::new(span, message)),
                None => Ok(None),
            };
        };
        let listed: Vec<_> = leaves.into_iter().chain(self.clear.unwrap_or_default()).collect();
        for (position, key) in listed.iter().enumerate() {
            if let Some(other) = listed[..position].iter().find(|other| other.overlaps(key)) {
                let message = if other.steps.len() == key.steps.len() {
                    "this key is listed already"
                } else {
                    "one of the listed keys is inside another, so it isn't clear what happens to it; list the keys next \
                     to it one by one"
                };
                return Err(Error::new(key.span, message));
            }
        }

        Ok(Some(Keys {
            listed,
            is_strict: self.strict_span.is_some(),
        }))
    }
}

fn read_keys(option: &mut Option<Vec<Key>>, meta: &ParseNestedMeta<'_>, are_leaves: bool) -> Result<()> {
    if option.is_some() {
        return Err(meta.error("this option is given twice"));
    }
    let example = if are_leaves {
        "name the keys in parentheses, as in `leaves(ssn, contact.phone)`"
    } else {
        "name the keys in parentheses, as in `clear(theme, contact.city)`"
    };
    if !meta.input.peek(token::Paren) {
        return Err(meta.error(example));
    }
    let content;
    parenthesized!(content in meta.input);
    if content.is_empty() {
        return Err(meta.error(example));
    }
    let keys = Punctuated::<Key, Token![,]>::parse_terminated(&content)?;
    let keys = keys.into_iter().map(|key| match &key.kind {
        Some(kind) if !are_leaves => Err(Error::new(kind.span(), "a key that isn't encrypted has no type")),
        _ => Ok(Key {
            is_leaf: are_leaves,
            ..key
        }),
    });
    *option = Some(keys.collect::<Result<_>>()?);

    Ok(())
}

impl Parse for Key {
    fn parse(input: ParseStream<'_>) -> Result<Self> {
        let span = input.span();
        let mut steps = Vec::new();
        while !input.is_empty() && !input.peek(Token![,]) && !input.peek(Token![=]) {
            if input.peek(token::Bracket) {
                let content;
                bracketed!(content in input);
                steps.push(in_brackets(&content)?);
                continue;
            }
            if !steps.is_empty() {
                if !input.peek(Token![.]) {
                    return Err(input.error(
                        "expected `.`, `[`, `=` or `,`; a key that isn't a Rust name goes into quotes, as in \
                         `\"first-name\"`, and a type is written as in `age = int`",
                    ));
                }
                input.parse::<Token![.]>()?;
            }
            if input.peek(LitStr) {
                let key: LitStr = input.parse()?;
                if key.value().contains(['.', '[', ']']) || key.value().contains("->") {
                    let message = "write a path without quotes, as in `contact.phone`; for one key with this name, write \
                                   it in brackets, as in `[\"home.phone\"]`";
                    return Err(Error::new(key.span(), message));
                }
                steps.push(Step::Key(key.value()));
            } else if input.peek(Ident::peek_any) {
                steps.push(Step::Key(Ident::parse_any(input)?.unraw().to_string()));
            } else {
                return Err(input.error("expected a key, as in `contact.phone` or `tags[0].name`"));
            }
        }
        if steps.is_empty() {
            return Err(input.error("expected a key, as in `contact.phone` or `tags[0].name`"));
        }
        let kind = if input.peek(Token![=]) {
            input.parse::<Token![=]>()?;
            let kind = Ident::parse_any(input).map_err(|error| Error::new(error.span(), expected_kind()))?;
            if !KINDS.iter().any(|known| kind == known) {
                return Err(Error::new(kind.span(), expected_kind()));
            }

            Some(kind)
        } else {
            None
        };

        Ok(Self {
            steps,
            kind,
            is_leaf: false,
            span,
        })
    }
}

fn expected_kind() -> &'static str {
    "expected `text`, `int`, `float` or `bool`"
}

/// `[0]`, `[*]` or `["any text"]`
fn in_brackets(input: ParseStream<'_>) -> Result<Step> {
    let step = if input.peek(Token![*]) {
        input.parse::<Token![*]>()?;
        Step::Each
    } else if input.peek(LitStr) {
        Step::Key(input.parse::<LitStr>()?.value())
    } else if input.peek(LitInt) {
        let position: LitInt = input.parse()?;
        let message = "a position is a number from 0, as in `tags[0]`";

        Step::Position(
            position
                .base10_parse()
                .map_err(|_| Error::new(position.span(), message))?,
        )
    } else {
        return Err(input
            .error("expected a position such as `[0]`, `[*]` for all of them, or a key such as `[\"home.phone\"]`"));
    };
    if !input.is_empty() {
        return Err(input.error("expected `]`"));
    }

    Ok(step)
}

impl Key {
    /// Whether one of the two is the other, or inside it.
    fn overlaps(&self, other: &Self) -> bool {
        self.steps.iter().zip(&other.steps).all(|(one, other)| one.is(other))
    }
}

impl Step {
    /// The crate takes `5` and `"5"` for the same key, as PHP does.
    fn is(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Key(key), Self::Position(position)) | (Self::Position(position), Self::Key(key)) => {
                *key == position.to_string()
            }
            _ => self == other,
        }
    }
}

impl Keys {
    pub(crate) fn expand(&self) -> TokenStream {
        let private = quote!(::laravel_waxjack::__private);
        let listed = self.listed.iter().map(|key| {
            let steps = key.steps.iter().map(|step| match step {
                Step::Key(key) => quote!(#private::Step::Key(#key)),
                Step::Position(position) => quote!(#private::Step::Position(#position)),
                Step::Each => quote!(#private::Step::Each),
            });
            let kind = if key.is_leaf {
                let kind = match key.kind.as_ref().map(ToString::to_string).as_deref() {
                    Some("int") => quote!(Int),
                    Some("float") => quote!(Float),
                    Some("bool") => quote!(Bool),
                    _ => quote!(Text),
                };
                quote!(::std::option::Option::Some(#private::Kind::#kind))
            } else {
                quote!(::std::option::Option::None)
            };

            quote!(#private::Listed { path: &[#(#steps),*], kind: #kind })
        });
        let is_strict = self.is_strict;

        quote!(::std::option::Option::Some(#private::JsonMap { listed: &[#(#listed),*], is_strict: #is_strict }))
    }

    /// Where the first key is, for errors about the type of the column.
    pub(crate) fn span(&self) -> Span {
        self.listed[0].span
    }
}
