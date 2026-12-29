//! What a model says about its blind indexes.

use proc_macro2::Span;
use syn::ext::IdentExt;
use syn::meta::ParseNestedMeta;
use syn::spanned::Spanned;
use syn::{Attribute, Error, Ident, LitInt, LitStr, Path, Result};

use crate::parse::{set, set_text};

/// `#[blind_index(email_index, lowercase, bits = 128, fast)]`
pub(crate) struct Index {
    pub(crate) name: Ident,
    pub(crate) stored_name: Option<LitStr>,
    pub(crate) steps: Vec<Step>,
    pub(crate) bits: Option<LitInt>,
    pub(crate) hash: Option<Hash>,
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

const OPTIONS: &str = "expected `lowercase`, `alpha`, `alphanumeric`, `digits_only`, `first_character`, \
                       `last_four_digits`, `with = function`, `bits = 256`, `fast`, `cost(..)` or `name = \"..\"`";

impl Index {
    pub(crate) fn parse_all(attributes: &[Attribute]) -> Result<Vec<Self>> {
        attributes
            .iter()
            .filter(|attribute| attribute.path().is_ident("blind_index"))
            .map(Self::parse)
            .collect()
    }

    fn parse(attribute: &Attribute) -> Result<Self> {
        let mut index = None;
        attribute.parse_nested_meta(|meta| match &mut index {
            None => {
                index = Some(Self::named(&meta)?);
                Ok(())
            }
            Some(index) => index.option(&meta),
        })?;

        index.ok_or_else(|| nameless(attribute.span()))
    }

    fn named(meta: &ParseNestedMeta<'_>) -> Result<Self> {
        let name = meta.path.get_ident().ok_or_else(|| nameless(meta.path.span()))?;
        let is_option = ["with", "bits", "fast", "cost", "name"]
            .into_iter()
            .chain(TEXT_STEPS.map(|(word, _)| word))
            .any(|word| name == word);
        if is_option {
            let message = format!(
                "name the index first; `{name}` is an option, so write `#[blind_index({name}_index, name = \"{name}\")]` \
                 if the index table has to hold this name"
            );
            return Err(Error::new(name.span(), message));
        }

        Ok(Self {
            name: name.clone(),
            stored_name: None,
            steps: Vec::new(),
            bits: None,
            hash: None,
        })
    }

    fn option(&mut self, meta: &ParseNestedMeta<'_>) -> Result<()> {
        if let Some((_, variant)) = TEXT_STEPS.iter().find(|(word, _)| meta.path.is_ident(word)) {
            self.steps.push(Step::Text(Ident::new(variant, meta.path.span())));
            Ok(())
        } else if meta.path.is_ident("with") {
            self.steps.push(Step::With(meta.value()?.parse()?));
            Ok(())
        } else if meta.path.is_ident("name") {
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
            Err(meta.error(OPTIONS))
        }
    }

    /// The name in the index table, which the index's key depends on.
    pub(crate) fn stored_name(&self) -> String {
        self.stored_name
            .as_ref()
            .map_or_else(|| self.name.unraw().to_string(), LitStr::value)
    }

    /// The paths of the functions in its steps.
    pub(crate) fn functions(&self) -> impl Iterator<Item = String> {
        self.steps.iter().filter_map(|step| match step {
            Step::Text(_) => None,
            Step::With(function) => Some(path_text(function)),
        })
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

/// A path as text. The labels of index rows depend on it, and the compiler can print the same path in another way later.
fn path_text(path: &Path) -> String {
    let names: Vec<_> = path
        .segments
        .iter()
        .map(|segment| segment.ident.unraw().to_string())
        .collect();

    names.join("::")
}

fn nameless(span: Span) -> Error {
    Error::new(
        span,
        "name the index first, as in `#[blind_index(email_index, lowercase)]`",
    )
}
