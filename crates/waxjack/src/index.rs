use zeroize::Zeroizing;

use crate::engine::{IndexHash, IndexSpec, Place, Transform};
use crate::stored::Stored;
use crate::{key_ring, slow, source};

/// A blind index of a model, as the derive declares it.
#[doc(hidden)]
#[derive(Debug)]
pub struct Index<M: 'static> {
    /// The names that its key depends on.
    pub place: Place<'static>,
    pub spec: IndexSpec<'static>,
    /// The columns it covers. An index has at least one.
    pub columns: &'static [IndexColumn<M>],
    /// The paths of the application's functions that it uses.
    pub functions: &'static [&'static str],
}

/// A column under a blind index.
#[doc(hidden)]
#[derive(Debug)]
pub struct IndexColumn<M> {
    /// The column's name in the database.
    pub column: &'static str,
    /// The name that the index depends on. It stays the same when the column gets another one.
    pub name: &'static str,
    /// Reads the column of a model.
    pub value: fn(&M) -> &dyn Stored,
    /// What happens to a value before it's hashed.
    pub steps: &'static [Transform],
}

/// What the index table holds for one index of a row.
pub(crate) struct Entry {
    pub(crate) name: &'static str,
    /// `None` if there is nothing to find, because the column is NULL.
    pub(crate) value: Option<String>,
    pub(crate) source: String,
}

impl<M: 'static> Index<M> {
    pub(crate) fn covers(&self, column: &str) -> bool {
        self.columns.iter().any(|covered| covered.column == column)
    }

    pub(crate) async fn entry(&self, model: &M) -> laravel::Result<Entry> {
        let value = match self.input(model)? {
            Some(input) => Some(self.hash(input).await?),
            None => None,
        };

        Ok(Entry {
            name: self.spec.name,
            value,
            source: self.source(model)?,
        })
    }

    fn input(&self, model: &M) -> laravel::Result<Option<Zeroizing<Vec<u8>>>> {
        let [column] = self.columns else {
            unreachable!("the derive declares no other index");
        };
        let value = (column.value)(model).plaintext()?;

        Ok(value.map(|value| Transform::apply_all(column.steps, &value)))
    }

    async fn hash(&self, input: Zeroizing<Vec<u8>>) -> laravel::Result<String> {
        let ring = key_ring()?;
        let Self { place, spec, .. } = *self;
        let hash = move || ring.index(place, spec, &input);

        Ok(match spec.hash {
            IndexHash::Fast => hash(),
            IndexHash::Slow(_) => slow::run(hash).await?,
        }?)
    }

    fn source(&self, model: &M) -> laravel::Result<String> {
        let columns: Vec<_> = self.columns.iter().map(|column| (column.name, column.steps)).collect();
        let label = key_ring()?.index_label(self.place, self.spec, &columns, self.functions);
        let ciphertexts = self.columns.iter().map(|column| (column.value)(model).ciphertext());

        Ok(source::describe(&label, ciphertexts))
    }
}

/// Stops the compiler if a step that works on text is used for another type.
#[doc(hidden)]
pub const fn on_text<T: Text>() {}

/// A type whose bytes are text.
#[doc(hidden)]
#[diagnostic::on_unimplemented(
    message = "this step works on text, and the column holds an `{Self}`",
    label = "for other types, use `with = function` or no step at all"
)]
pub trait Text {}

impl Text for String {}
impl Text for Vec<u8> {}
