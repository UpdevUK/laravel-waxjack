/// One step of a [`JsonPath`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum JsonKey {
    /// A key of an object.
    Name(&'static str),
    /// A position in an array.
    Position(u64),
}

/// Where a value is inside a JSON document, such as `tags[0].n`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct JsonPath<'a>(pub &'a [JsonKey]);

impl JsonPath<'_> {
    /// The path as CipherSweet writes it into the key of a leaf, such as `$74616773.#0000000000000000.$6e`.
    pub(crate) fn flat(self) -> String {
        let steps: Vec<_> = self
            .0
            .iter()
            .map(|step| match step {
                JsonKey::Name(name) => format!("${}", base16ct::lower::encode_string(name.as_bytes())),
                JsonKey::Position(position) => {
                    format!("#{}", base16ct::lower::encode_string(&position.to_be_bytes()))
                }
            })
            .collect();

        steps.join(".")
    }
}
