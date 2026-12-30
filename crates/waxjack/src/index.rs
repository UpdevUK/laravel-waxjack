use std::any::Any;

use laravel::db::Row;
use laravel::model::Changes;
use zeroize::Zeroizing;

use crate::covered::Covered;
use crate::engine::{COMPOUND_INDEXES, IndexHash, IndexSpec, Pack, Piece, Place, Transform, compound_input};
use crate::{key_ring, slow, source};

/// A plain value, which is overwritten when it's dropped.
pub(crate) type Bytes = Zeroizing<Vec<u8>>;

/// A blind index of a model, as the derive declares it.
#[doc(hidden)]
#[derive(Debug)]
pub struct Index<M: 'static> {
    /// The names that its key depends on.
    pub place: Place<'static>,
    pub spec: IndexSpec<'static>,
    /// The columns it covers. An index has at least one, and only a compound index has more.
    pub columns: &'static [IndexColumn<M>],
    /// The paths of the application's functions that it uses.
    pub functions: &'static [&'static str],
    /// Joins the columns of a compound index, if it isn't done as usual.
    pub pack: Option<Pack>,
}

/// A column under a blind index.
#[doc(hidden)]
#[derive(Debug)]
pub struct IndexColumn<M: 'static> {
    /// The column's name in the database.
    pub column: &'static str,
    /// The name that the index depends on. It stays the same when the column gets another one.
    pub name: &'static str,
    /// Reads the column of a model.
    pub of: fn(&M) -> laravel::Result<Covered>,
    /// Reads the column of a row.
    pub read: fn(&Row) -> laravel::Result<Covered>,
    /// Whether an update changes the column.
    pub is_changed: fn(&M, &Changes<M>) -> bool,
    /// Reads an encrypted column by itself. There is no such function for one that isn't encrypted.
    pub of_value: Option<fn(&dyn Any) -> laravel::Result<Covered>>,
    /// What happens to a value before it's hashed.
    pub steps: &'static [Transform],
}

impl<M: 'static> IndexColumn<M> {
    pub(crate) const fn is_encrypted(&self) -> bool {
        self.of_value.is_some()
    }
}

/// The value of an encrypted column whose type isn't known where it is kept.
#[doc(hidden)]
pub fn typed<C: 'static>(value: &dyn Any) -> laravel::Result<&C> {
    value
        .downcast_ref()
        .ok_or_else(|| laravel::Error::msg("the value belongs to another column"))
}

/// What an index row is made from.
pub(crate) struct Input<M: 'static> {
    pub(crate) index: &'static Index<M>,
    /// See [`Index::value`].
    pub(crate) value: Option<Bytes>,
    /// `None` if the database holds plaintext, which doesn't tell one value from the next.
    pub(crate) source: Option<String>,
    /// See [`Plaintext::NULL_IN_INDEX_OF_PHP`](crate::Plaintext).
    null_of_php: Option<&'static [u8]>,
}

/// What the index table holds for one index of a row.
#[derive(Clone)]
pub(crate) struct Entry {
    pub(crate) name: &'static str,
    pub(crate) value: Option<String>,
    pub(crate) source: Option<String>,
}

impl<M: 'static> Index<M> {
    pub(crate) fn covers(&self, column: &str) -> bool {
        self.columns.iter().any(|covered| covered.column == column)
    }

    /// What the hashes depend on besides the key, for comparing two indexes.
    pub(crate) fn definition(&self) -> String {
        let steps: Vec<_> = self.columns.iter().map(|column| (column.name, column.steps)).collect();

        format!("{:?} {:?} {steps:?} {:?}", self.place, self.spec, self.functions)
    }

    pub(crate) fn is_compound(&self) -> bool {
        self.place.column == COMPOUND_INDEXES
    }

    /// What is hashed for a model or a row.
    pub(crate) fn value_of(
        &self,
        value_of: impl Fn(&IndexColumn<M>) -> laravel::Result<Covered>,
    ) -> laravel::Result<Option<Bytes>> {
        let pieces = self.columns.iter().map(|column| Ok(value_of(column)?.value));

        Ok(self.value(pieces.collect::<laravel::Result<_>>()?))
    }

    /// Takes the values of the columns from a model or a row.
    pub(crate) fn input(
        &'static self,
        value_of: impl Fn(&IndexColumn<M>) -> laravel::Result<Covered>,
    ) -> laravel::Result<Input<M>> {
        let mut pieces = Vec::with_capacity(self.columns.len());
        let mut origins = Vec::with_capacity(self.columns.len());
        let mut null_of_php = None;
        for column in self.columns {
            let covered = value_of(column)?;
            pieces.push(covered.value);
            origins.push(covered.origin);
            null_of_php = covered.null_of_php;
        }

        let steps: Vec<_> = self.columns.iter().map(|column| (column.name, column.steps)).collect();
        let label = key_ring()?.index_label(self.place, self.spec, &steps, self.functions);

        Ok(Input {
            index: self,
            value: self.value(pieces),
            source: source::describe(&label, &origins),
            null_of_php,
        })
    }

    /// What is hashed for the values of its columns. It's `None` if there is nothing to find, because the column is NULL.
    pub(crate) fn value(&self, pieces: Vec<Piece>) -> Option<Bytes> {
        let pieces = self.columns.iter().zip(pieces);
        let mut pieces: Vec<_> = pieces
            .map(|(column, piece)| (column.name, after(column.steps, piece)))
            .collect();
        if self.is_compound() {
            return Some(match self.pack {
                Some(pack) => Zeroizing::new(pack(&pieces)),
                None => compound_input(&pieces),
            });
        }

        pieces.pop().and_then(|(_, piece)| piece.into_bytes())
    }
}

/// A step turns every value into bytes. NULL stays NULL.
fn after(steps: &[Transform], value: Piece) -> Piece {
    if steps.is_empty() {
        return value;
    }

    value
        .into_bytes()
        .map_or(Piece::Null, |value| Piece::Text(Transform::apply_all(steps, &value)))
}

impl<M: 'static> Input<M> {
    pub(crate) async fn hash(&self) -> laravel::Result<Entry> {
        let value = match self.value.clone() {
            Some(value) => Some(self.hash_of(value).await?),
            None => None,
        };

        Ok(Entry {
            name: self.index.spec.name,
            value,
            source: self.source.clone(),
        })
    }

    /// The hash that PHP stores for a NULL. This package stores none.
    pub(crate) async fn hash_of_null_in_php(&self) -> laravel::Result<Option<String>> {
        let ([column], Some(null)) = (self.index.columns, self.null_of_php) else {
            return Ok(None);
        };
        // There, a NULL goes through the steps.
        let null = after(column.steps, Piece::Text(Zeroizing::new(null.to_vec())));

        match null.into_bytes() {
            Some(null) => self.hash_of(null).await.map(Some),
            None => Ok(None),
        }
    }

    async fn hash_of(&self, value: Bytes) -> laravel::Result<String> {
        let Index { place, spec, .. } = *self.index;
        let ring = key_ring()?;
        let hash = move || ring.index(place, spec, &value);

        Ok(match spec.hash {
            IndexHash::Fast => hash(),
            IndexHash::Slow(_) => slow::run(hash).await?,
        }?)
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
impl<T: Text> Text for Option<T> {}
