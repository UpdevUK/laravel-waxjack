use crate::{Place, SealError};

/// What ties a ciphertext to its row, so that it doesn't open after it is copied to another one.
///
/// The names are those inside the binding. They don't have to be the names of the columns, and changing one makes
/// existing values unreadable.
///
/// CipherSweet sorts names and literals with PHP's `sort`, which compares numeric strings as numbers. This type sorts
/// them as text, so a binding with several of them must not use numeric ones if PHP has to read the values.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Binding {
    /// The value isn't bound to its row. CipherSweet's default.
    #[default]
    None,
    /// The value of one column and nothing else. In PHP: `setAadSourceField` with a string.
    Column(&'static str),
    /// A fixed text and nothing else. In PHP: `AAD::literal`.
    Literal(&'static str),
    /// Any number of columns and literals. In PHP: `setPrimaryKeyColumnName`, `setAutoBindContext` or an `AAD` object.
    Canonical {
        /// The columns whose values are part of the binding.
        columns: &'static [&'static str],
        /// Fixed texts that are part of the binding.
        literals: &'static [&'static str],
        /// Whether the table and column are part of it. In PHP: `setAutoBindContext(true)`.
        context: bool,
    },
}

impl Binding {
    /// The columns whose values [`Self::encode`] needs, in that order.
    pub const fn columns(&self) -> &[&'static str] {
        match self {
            Self::None | Self::Literal(_) => &[],
            Self::Column(column) => std::slice::from_ref(column),
            Self::Canonical { columns, .. } => columns,
        }
    }

    /// The bytes to authenticate together with a value. `values` belong to [`Self::columns`].
    ///
    /// # Errors
    ///
    /// If the number of values is wrong or one of them is empty.
    pub fn encode(&self, place: Place<'_>, values: &[impl AsRef<str>]) -> Result<Vec<u8>, SealError> {
        let columns = self.columns();
        if values.len() != columns.len() {
            return Err(SealError::BindingValues {
                expected: columns.len(),
                given: values.len(),
            });
        }
        let fields: Vec<_> = columns.iter().copied().zip(values.iter().map(AsRef::as_ref)).collect();
        if let Some(&(column, _)) = fields.iter().find(|(_, value)| value.is_empty()) {
            return Err(SealError::EmptyBinding { column });
        }

        Ok(match self {
            Self::None => Vec::new(),
            Self::Column(_) => fields[0].1.into(),
            Self::Literal(literal) => (*literal).into(),
            Self::Canonical { literals, context, .. } => {
                let place = format!("table={};field={}", place.table, place.column);
                let mut literals = literals.to_vec();
                if *context {
                    literals.push(&place);
                }

                canonical(fields, literals)
            }
        })
    }
}

/// CipherSweet's canonical form: how many parts there are, then each field and literal with its length.
fn canonical(mut fields: Vec<(&str, &str)>, mut literals: Vec<&str>) -> Vec<u8> {
    fields.sort_unstable();
    fields.dedup();
    literals.sort_unstable();
    literals.dedup();

    let mut encoded = Vec::new();
    for count in [fields.len() + literals.len(), fields.len(), literals.len()] {
        encoded.extend((count as u64).to_le_bytes());
    }
    for part in fields
        .into_iter()
        .flat_map(|(name, value)| [name, value])
        .chain(literals)
    {
        encoded.extend((part.len() as u64).to_le_bytes());
        encoded.extend_from_slice(part.as_bytes());
    }

    encoded
}
