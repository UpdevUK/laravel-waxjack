//! What a model says about its blind indexes.

use proc_macro2::{Delimiter, Span, TokenStream, TokenTree};
use quote::ToTokens;
use syn::ext::IdentExt;
use syn::meta::ParseNestedMeta;
use syn::spanned::Spanned;
use syn::token::Paren;
use syn::{Attribute, Error, Ident, LitInt, LitStr, Path, Result, Token};

use crate::parse::{set, set_text};

/// `#[blind_index(email_index(lowercase, bits = 128, fast))]`
///
/// The options are inside the name, because Clippy takes an option that two attributes of a model have in common for a
/// mistake.
pub(crate) struct Index {
    pub(crate) name: Ident,
    pub(crate) stored_name: Option<LitStr>,
    pub(crate) covers: Covers,
    pub(crate) bits: Option<LitInt>,
    pub(crate) hash: Option<Hash>,
}

/// What an index is made from.
pub(crate) enum Covers {
    /// The column that has the attribute, after these steps.
    Column(Vec<Step>),
    /// The columns that the attribute of the model names.
    Columns(Vec<Part>, Option<Path>),
}

/// A column of a compound index: `name(lowercase)`
pub(crate) struct Part {
    pub(crate) column: Ident,
    pub(crate) steps: Vec<Step>,
}

/// What happens to a value before it's hashed.
pub(crate) enum Step {
    /// A step that works on text: the variant of `Transform`.
    Text(Ident),
    With(Path),
}

pub(crate) enum Hash {
    Fast,
    Slow(Cost),
}

#[derive(Default)]
pub(crate) struct Cost {
    pub(crate) opslimit: Option<LitInt>,
    pub(crate) memlimit: Option<LitInt>,
    pub(crate) iterations: Option<LitInt>,
}

const TEXT_STEPS: [(&str, &str); 6] = [
    ("lowercase", "Lowercase"),
    ("alpha", "AlphaCharactersOnly"),
    ("alphanumeric", "AlphaNumericCharactersOnly"),
    ("digits_only", "DigitsOnly"),
    ("first_character", "FirstCharacter"),
    ("last_four_digits", "LastFourDigits"),
];

const STEPS: &str = "expected `lowercase`, `alpha`, `alphanumeric`, `digits_only`, `first_character`, \
                     `last_four_digits` or `with = function`";

const OPTIONS: &str = "expected `lowercase`, `alpha`, `alphanumeric`, `digits_only`, `first_character`, \
                       `last_four_digits`, `with = function`, `bits = 256`, `fast`, `cost(..)` or `name = \"..\"`";

const COMPOUND_OPTIONS: &str =
    "expected `columns(..)`, `pack = function`, `bits = 256`, `fast`, `cost(..)` or `name = \"..\"`";

impl Index {
    /// The indexes over the column that has these attributes.
    pub(crate) fn of_column(attributes: &[Attribute]) -> Result<Vec<Self>> {
        Self::attributes(attributes)
            .map(|attribute| Self::parse(attribute, Covers::Column(Vec::new())))
            .collect()
    }

    /// The compound indexes of the model that has these attributes.
    pub(crate) fn of_model(attributes: &[Attribute]) -> impl Iterator<Item = Result<Self>> {
        Self::attributes(attributes).map(|attribute| Self::parse(attribute, Covers::Columns(Vec::new(), None)))
    }

    fn attributes(attributes: &[Attribute]) -> impl Iterator<Item = &Attribute> {
        attributes
            .iter()
            .filter(|attribute| attribute.path().is_ident("blind_index"))
    }

    fn parse(attribute: &Attribute, covers: Covers) -> Result<Self> {
        let mut covers = Some(covers);
        let mut index = None;
        attribute.parse_nested_meta(|meta| {
            let Some(covers) = covers.take() else {
                return Err(meta.error(
                    "the options of an index go into parentheses after its name, as in `email_index(lowercase)`, and \
                     another index needs an attribute of its own",
                ));
            };
            let named = index.insert(Self::named(&meta, covers)?);
            if meta.input.peek(Paren) {
                meta.parse_nested_meta(|meta| named.option(&meta))?;
            }

            Ok(())
        })?;

        index.ok_or_else(|| nameless(attribute.span()))
    }

    fn named(meta: &ParseNestedMeta<'_>, covers: Covers) -> Result<Self> {
        let name = meta.path.get_ident().ok_or_else(|| nameless(meta.path.span()))?;
        let is_option = ["with", "bits", "fast", "cost", "name", "columns", "pack"]
            .into_iter()
            .chain(TEXT_STEPS.map(|(word, _)| word))
            .any(|word| name == word);
        if is_option && (meta.input.peek(Paren) || meta.input.peek(Token![=])) {
            return Err(nameless(name.span()));
        }
        if is_option {
            let message = format!(
                "name the index first; `{name}` is an option, so write `#[blind_index({name}_index(name = \"{name}\"))]` \
                 if the index table has to hold this name"
            );
            return Err(Error::new(name.span(), message));
        }

        Ok(Self {
            name: name.clone(),
            stored_name: None,
            covers,
            bits: None,
            hash: None,
        })
    }

    fn option(&mut self, meta: &ParseNestedMeta<'_>) -> Result<()> {
        if meta.path.is_ident("name") {
            set_text(&mut self.stored_name, meta)
        } else if meta.path.is_ident("bits") {
            set(&mut self.bits, meta)?;
            match &self.bits {
                Some(bits) if !matches!(bits.base10_parse(), Ok(1_u16..=512)) => {
                    Err(Error::new(bits.span(), "an index has 1 to 512 bits"))
                }
                _ => Ok(()),
            }
        } else if self.hash.is_some() && (meta.path.is_ident("fast") || meta.path.is_ident("cost")) {
            Err(meta.error("an index has one hash: `fast`, or the slow one with an optional `cost(..)`"))
        } else if meta.path.is_ident("fast") {
            self.hash = Some(Hash::Fast);
            Ok(())
        } else if meta.path.is_ident("cost") {
            self.hash = Some(Hash::Slow(Cost::parse(meta)?));
            Ok(())
        } else {
            self.covers.option(meta)
        }
    }

    /// The columns of a compound index.
    pub(crate) fn parts(&self) -> &[Part] {
        match &self.covers {
            Covers::Column(_) => &[],
            Covers::Columns(parts, _) => parts,
        }
    }

    pub(crate) fn parts_mut(&mut self) -> &mut [Part] {
        match &mut self.covers {
            Covers::Column(_) => &mut [],
            Covers::Columns(parts, _) => parts,
        }
    }

    /// Whether the database can tell the rows with a value from all others, going by the size of the hash.
    pub(crate) fn is_long(&self) -> bool {
        self.bits
            .as_ref()
            .is_none_or(|bits| bits.base10_parse::<u16>().is_ok_and(|bits| bits >= 64))
    }

    /// The name in the index table, which the index's key depends on.
    pub(crate) fn stored_name(&self) -> String {
        self.stored_name
            .as_ref()
            .map_or_else(|| self.name.unraw().to_string(), LitStr::value)
    }

    /// The paths of the functions in its steps, and of the one that joins its columns.
    pub(crate) fn functions(&self) -> Vec<String> {
        let (steps, pack): (Vec<_>, _) = match &self.covers {
            Covers::Column(steps) => (steps.iter().collect(), None),
            Covers::Columns(parts, pack) => (parts.iter().flat_map(|part| &part.steps).collect(), pack.as_ref()),
        };

        steps
            .into_iter()
            .filter_map(|step| match step {
                Step::Text(_) => None,
                Step::With(function) => Some(function),
            })
            .chain(pack)
            .map(path_text)
            .collect()
    }
}

impl Covers {
    fn option(&mut self, meta: &ParseNestedMeta<'_>) -> Result<()> {
        match self {
            Self::Column(_) if meta.path.is_ident("columns") || meta.path.is_ident("pack") => {
                Err(meta.error("an index over several columns belongs on the model"))
            }
            Self::Column(steps) => match Step::parse(meta)? {
                Some(step) => {
                    steps.push(step);
                    Ok(())
                }
                None => Err(meta.error(OPTIONS)),
            },
            Self::Columns(parts, _) if meta.path.is_ident("columns") => meta.parse_nested_meta(|meta| {
                parts.push(Part::parse(&meta)?);
                Ok(())
            }),
            Self::Columns(_, pack) if meta.path.is_ident("pack") => set(pack, meta),
            Self::Columns(..) if Step::parse(meta)?.is_some() => {
                Err(meta.error("a step belongs to one of the columns, as in `columns(name(lowercase), town)`"))
            }
            Self::Columns(..) => Err(meta.error(COMPOUND_OPTIONS)),
        }
    }
}

impl Part {
    fn parse(meta: &ParseNestedMeta<'_>) -> Result<Self> {
        let column = meta.path.require_ident()?.clone();
        let mut steps = Vec::new();
        if meta.input.peek(Paren) {
            meta.parse_nested_meta(|meta| {
                steps.push(Step::parse(&meta)?.ok_or_else(|| meta.error(STEPS))?);
                Ok(())
            })?;
        }

        Ok(Self { column, steps })
    }
}

impl Step {
    /// Reads a step, if that's what the option is.
    fn parse(meta: &ParseNestedMeta<'_>) -> Result<Option<Self>> {
        if meta.path.is_ident("with") {
            return Ok(Some(Self::With(meta.value()?.parse()?)));
        }

        Ok(TEXT_STEPS
            .iter()
            .find(|(word, _)| meta.path.is_ident(word))
            .map(|(_, variant)| Self::Text(Ident::new(variant, meta.path.span()))))
    }
}

impl Cost {
    fn parse(meta: &ParseNestedMeta<'_>) -> Result<Self> {
        let mut cost = Self::default();
        meta.parse_nested_meta(|meta| {
            let option = if meta.path.is_ident("opslimit") {
                &mut cost.opslimit
            } else if meta.path.is_ident("memlimit") {
                &mut cost.memlimit
            } else if meta.path.is_ident("iterations") {
                &mut cost.iterations
            } else {
                return Err(meta.error("expected `opslimit = 4`, `memlimit = 33554432` or `iterations = 50000`"));
            };
            set(option, &meta)?;
            match option {
                Some(number) => number.base10_parse::<u32>().map(drop),
                None => Ok(()),
            }
        })?;

        Ok(cost)
    }
}

/// A path as text, with the generic arguments that it names. The labels of index rows depend on it, and the compiler can
/// print the same path with other blanks later.
fn path_text(path: &Path) -> String {
    fn push(text: &mut String, tokens: TokenStream) {
        for token in tokens {
            match token {
                TokenTree::Ident(name) => *text += &name.unraw().to_string(),
                TokenTree::Punct(sign) => text.push(sign.as_char()),
                TokenTree::Literal(literal) => *text += &literal.to_string(),
                TokenTree::Group(group) => {
                    let (open, close) = match group.delimiter() {
                        Delimiter::Parenthesis => ("(", ")"),
                        Delimiter::Brace => ("{", "}"),
                        Delimiter::Bracket => ("[", "]"),
                        Delimiter::None => ("", ""),
                    };
                    *text += open;
                    push(text, group.stream());
                    *text += close;
                }
            }
        }
    }

    let mut text = String::new();
    push(&mut text, path.to_token_stream());
    text
}

fn nameless(span: Span) -> Error {
    Error::new(
        span,
        "name the index first, as in `#[blind_index(email_index(lowercase))]`",
    )
}
