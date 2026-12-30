//! Compares the engine with `testdata/php.json`, which `interop/php/vectors.php` writes with the PHP library.

use std::collections::BTreeMap;
use std::sync::Arc;

use serde::Deserialize;

use super::from_hex;
use crate::backend::with_fixed_randomness;
use crate::{
    Backend, Binding, Boring, COMPOUND_INDEXES, FieldKey, FipsAlgorithms, IndexHash, IndexSpec, JsonKey, JsonPath,
    KeyRing, Nacl, OpenError, Piece, Place, Plaintext, RootKey, SlowCost, Suite, Transform, compound_input,
};

#[derive(Deserialize)]
struct Vectors {
    library: String,
    root_key: String,
    keys: Keys,
    transformations: Vec<Transformation>,
    backends: BTreeMap<String, BackendVectors>,
}

#[derive(Deserialize)]
struct Root {
    text: String,
    key: String,
    id: String,
}

#[derive(Deserialize)]
struct Keys {
    roots: Vec<Root>,
    fields: Vec<Key>,
    indexes: Vec<Key>,
    json_leaves: Vec<Key>,
}

#[derive(Deserialize)]
struct Key {
    table: String,
    column: String,
    index: Option<String>,
    path: Option<serde_json::Value>,
    key: String,
}

impl Key {
    fn place(&self) -> Place<'_> {
        Place {
            table: &self.table,
            column: &self.column,
        }
    }
}

#[derive(Deserialize)]
struct BackendVectors {
    ciphertexts: Vec<Ciphertext>,
    bindings: BTreeMap<String, Bound>,
    typed: Vec<Typed>,
    indexes: Vec<Index>,
    compound_indexes: Vec<CompoundIndex>,
    tenants: Vec<Tenant>,
}

/// A value that is encrypted with the key of a tenant. The key of its index is the one of all other vectors.
#[derive(Deserialize)]
struct Tenant {
    key: String,
    aad: String,
    ciphertext: String,
    index: String,
}

#[derive(Deserialize)]
struct Transformation {
    transformation: String,
    input: String,
    output: String,
}

#[derive(Deserialize)]
struct Typed {
    r#type: String,
    value: String,
    ciphertext: String,
}

#[derive(Deserialize)]
struct Index {
    value: String,
    bits: u16,
    fast: bool,
    config: IndexConfig,
    index: String,
}

#[derive(Deserialize)]
#[serde(default)]
struct IndexConfig {
    opslimit: u32,
    memlimit: u32,
    iterations: u32,
}

impl Default for IndexConfig {
    fn default() -> Self {
        let SlowCost {
            opslimit,
            memlimit,
            iterations,
        } = SlowCost::default();

        Self {
            opslimit,
            memlimit,
            iterations,
        }
    }
}

#[derive(Deserialize)]
struct CompoundIndex {
    name: String,
    columns: Vec<(String, serde_json::Value)>,
    input: String,
    index: String,
}

#[derive(Deserialize)]
struct Ciphertext {
    plaintext: String,
    aad: String,
    ciphertext: String,
}

#[derive(Deserialize)]
struct Bound {
    aad: String,
    ciphertext: String,
}

type SealWith = fn(&FieldKey, &[u8], &[u8], &[u8]) -> String;

const SSN: Place<'static> = Place {
    table: "contacts",
    column: "ssn",
};

fn vectors() -> Vectors {
    let vectors: Vectors = serde_json::from_str(include_str!("../../testdata/php.json")).unwrap();
    assert_eq!(vectors.library, "paragonie/ciphersweet v4.12.0");

    vectors
}

/// Each backend with its vectors, its number of random bytes, and the function that takes them.
fn each_backend(vectors: &Vectors) -> [(Arc<dyn Backend>, &BackendVectors, usize, SealWith); 3] {
    [
        (
            Arc::new(Nacl),
            &vectors.backends["nacl"],
            24,
            with_fixed_randomness::nacl,
        ),
        (
            Arc::new(Boring),
            &vectors.backends["boring"],
            24,
            with_fixed_randomness::boring,
        ),
        (
            Arc::new(FipsAlgorithms),
            &vectors.backends["fips"],
            32 + 16,
            with_fixed_randomness::fips,
        ),
    ]
}

/// Seals again with the randomness that PHP drew, which every ciphertext starts with.
fn seal_like_php(
    seal_with: SealWith,
    random: usize,
    key: &FieldKey,
    aad: &[u8],
    plaintext: &[u8],
    php: &str,
) -> String {
    let (prefix, body) = php.split_at(5);
    let bytes = crate::backend::decode(body).unwrap();

    format!("{prefix}{}", seal_with(key, aad, plaintext, &bytes[..random]))
}

#[test]
fn every_text_that_php_takes_for_a_key_gives_the_same_key() {
    let roots = vectors().keys.roots;
    assert_eq!(roots.len(), 8);

    for Root { text, key, id } in roots {
        let root = RootKey::parse(&text).unwrap();

        // A file holds the bytes themselves.
        assert_eq!(
            root.id(),
            RootKey::from_previous_file(from_hex(&key)).unwrap().id(),
            "{text}"
        );
        assert_eq!(root.id(), id, "{text}");
    }
}

#[test]
fn derived_keys_equal_phps() {
    let vectors = vectors();
    let root = RootKey::parse(&vectors.root_key).unwrap();
    let paths = [
        JsonPath(&[JsonKey::Name("name")]),
        JsonPath(&[JsonKey::Name("tags"), JsonKey::Position(0), JsonKey::Name("n")]),
        JsonPath(&[JsonKey::Name("tags"), JsonKey::Position(258)]),
    ];

    assert_eq!(vectors.keys.fields.len(), 3);
    for field in &vectors.keys.fields {
        assert_eq!(root.field(field.place()).expose()[..], from_hex(&field.key));
    }

    assert_eq!(vectors.keys.indexes.len(), 2);
    for index in &vectors.keys.indexes {
        let name = index.index.as_deref().unwrap();
        assert!(["ssn", COMPOUND_INDEXES].contains(&index.column.as_str()));
        assert_eq!(root.index(index.place(), name).expose()[..], from_hex(&index.key));
    }

    assert_eq!(vectors.keys.json_leaves.len(), paths.len());
    for (leaf, path) in vectors.keys.json_leaves.iter().zip(paths) {
        let steps = path.0.iter().map(|step| match step {
            JsonKey::Name(name) => serde_json::json!(name),
            JsonKey::Position(position) => serde_json::json!(position),
        });
        assert_eq!(
            leaf.path,
            Some(steps.collect()),
            "the paths are in the order of the file"
        );
        assert_eq!(
            root.field(leaf.place()).json_leaf(path).expose()[..],
            from_hex(&leaf.key)
        );
    }
}

#[test]
fn ciphertexts_equal_phps_byte_for_byte() {
    let vectors = vectors();
    for (backend, php, random, seal_with) in each_backend(&vectors) {
        let root = RootKey::parse(&vectors.root_key).unwrap();
        let ring = KeyRing::new(Suite::new(backend, root.clone()), []);

        assert_eq!(php.ciphertexts.len(), 45);
        for Ciphertext {
            plaintext,
            aad,
            ciphertext,
        } in &php.ciphertexts
        {
            let (plaintext, aad) = (from_hex(plaintext), from_hex(aad));

            assert_eq!(*ring.open(SSN, &aad, ciphertext).unwrap().bytes, plaintext);
            assert_eq!(
                &seal_like_php(seal_with, random, &root.field(SSN), &aad, &plaintext, ciphertext),
                ciphertext
            );
        }
    }
}

#[test]
fn every_form_of_row_binding_equals_phps() {
    const BOTH: Binding = Binding::Canonical {
        columns: &["id", "clinic"],
        literals: &["v2"],
        context: false,
    };
    const BOTH_IN_CONTEXT: Binding = Binding::Canonical {
        columns: &["id", "clinic"],
        literals: &["v2"],
        context: true,
    };
    const REPEATED: Binding = Binding::Canonical {
        columns: &["id", "id"],
        literals: &["v2", "table=users;field=email", "v2"],
        context: true,
    };
    let forms: [(&str, Binding, &[&str]); 9] = [
        ("none", Binding::None, &[]),
        ("source_field", Binding::Column("id"), &["42"]),
        ("literal", Binding::Literal("v2"), &[]),
        (
            "primary_key",
            Binding::Canonical {
                columns: &["id"],
                literals: &[],
                context: false,
            },
            &["42"],
        ),
        (
            "auto_bind",
            Binding::Canonical {
                columns: &[],
                literals: &[],
                context: true,
            },
            &[],
        ),
        (
            "auto_bind_and_primary_key",
            Binding::Canonical {
                columns: &["id"],
                literals: &[],
                context: true,
            },
            &["42"],
        ),
        ("two_columns_and_literal", BOTH, &["42", "Zürich"]),
        ("auto_bind_two_columns_and_literal", BOTH_IN_CONTEXT, &["42", "Zürich"]),
        ("repeated_names_and_literals", REPEATED, &["42", "42"]),
    ];
    let place = Place {
        table: "users",
        column: "email",
    };
    let vectors = vectors();

    for (backend, php, random, seal_with) in each_backend(&vectors) {
        let root = RootKey::parse(&vectors.root_key).unwrap();
        let ring = KeyRing::new(Suite::new(backend, root.clone()), []);

        assert_eq!(php.bindings.len(), forms.len());
        for (name, binding, values) in &forms {
            let Bound {
                aad: php_aad,
                ciphertext,
            } = &php.bindings[*name];
            let aad = binding.encode(place, values).unwrap();

            assert_eq!(aad, from_hex(php_aad), "{name}");
            assert_eq!(
                *ring.open(place, &aad, ciphertext).unwrap().bytes,
                b"rob@example.com",
                "{name}"
            );
            assert_eq!(
                &seal_like_php(
                    seal_with,
                    random,
                    &root.field(place),
                    &aad,
                    b"rob@example.com",
                    ciphertext
                ),
                ciphertext,
                "{name}"
            );
        }
    }
}

#[test]
fn typed_values_have_phps_bytes() {
    /// Writes and reads a value the way PHP does.
    fn check<T: Plaintext + std::fmt::Debug>(value: T, php: &[u8]) {
        assert_eq!(value.to_bytes().unwrap().as_slice(), php, "{value:?}");
        assert_eq!(T::from_bytes(php).unwrap(), value);
    }

    let vectors = vectors();
    for (backend, php, ..) in each_backend(&vectors) {
        let ring = KeyRing::new(Suite::new(backend, RootKey::parse(&vectors.root_key).unwrap()), []);

        assert_eq!(php.typed.len(), 14);
        for Typed {
            r#type,
            value,
            ciphertext,
        } in &php.typed
        {
            let bytes = ring.open(SSN, b"", ciphertext).unwrap().bytes;
            match (r#type.as_str(), value.as_str()) {
                ("integer", value) => check::<i64>(value.parse().unwrap(), &bytes),
                ("float", bits) => check(f64::from_be_bytes(from_hex(bits).try_into().unwrap()), &bytes),
                ("boolean", "null") => {
                    assert_eq!(
                        bool::from_bytes(&bytes),
                        Err(OpenError::WrongType { expected: "boolean" })
                    );
                }
                ("boolean", value) => check::<bool>(value.parse().unwrap(), &bytes),
                other => panic!("{other:?}"),
            }
        }
    }
}

#[test]
fn transformations_equal_phps() {
    let transformations = vectors().transformations;
    assert_eq!(transformations.len(), 42);

    for Transformation {
        transformation,
        input,
        output,
    } in transformations
    {
        let transform = match transformation.as_str() {
            "AlphaCharactersOnly" => Transform::AlphaCharactersOnly,
            "AlphaNumericCharactersOnly" => Transform::AlphaNumericCharactersOnly,
            "DigitsOnly" => Transform::DigitsOnly,
            "FirstCharacter" => Transform::FirstCharacter,
            "LastFourDigits" => Transform::LastFourDigits,
            "Lowercase" => Transform::Lowercase,
            other => panic!("{other}"),
        };

        assert_eq!(
            *transform.apply(&from_hex(&input)),
            from_hex(&output),
            "{transformation} of {input}"
        );
    }
}

#[test]
fn blind_indexes_equal_phps() {
    let vectors = vectors();
    for (backend, php, ..) in each_backend(&vectors) {
        let ring = KeyRing::new(Suite::new(backend, RootKey::parse(&vectors.root_key).unwrap()), []);

        assert_eq!(php.indexes.len(), 82);
        for Index {
            value,
            bits,
            fast,
            config,
            index,
        } in &php.indexes
        {
            let IndexConfig {
                opslimit,
                memlimit,
                iterations,
            } = *config;
            let hash = if *fast {
                IndexHash::Fast
            } else {
                IndexHash::Slow(SlowCost {
                    opslimit,
                    memlimit,
                    iterations,
                })
            };
            let spec = IndexSpec {
                name: "ssn_index",
                bits: *bits,
                hash,
            };

            assert_eq!(
                &ring.index(SSN, spec, &from_hex(value)).unwrap(),
                index,
                "{ring:?} {spec:?} of {value}"
            );
        }
    }
}

#[test]
fn compound_indexes_equal_phps() {
    let vectors = vectors();
    for (backend, php, ..) in each_backend(&vectors) {
        let ring = KeyRing::new(Suite::new(backend, RootKey::parse(&vectors.root_key).unwrap()), []);

        assert_eq!(php.compound_indexes.len(), 8);
        for CompoundIndex {
            name,
            columns,
            input: php_input,
            index,
        } in &php.compound_indexes
        {
            let pieces: Vec<_> = columns
                .iter()
                .map(|(column, value)| {
                    let piece = match value {
                        serde_json::Value::String(text) => Piece::Text(text.clone().into_bytes().into()),
                        serde_json::Value::Number(number) => Piece::Integer(number.as_i64().unwrap()),
                        serde_json::Value::Bool(boolean) => Piece::Boolean(*boolean),
                        serde_json::Value::Null => Piece::Null,
                        other => panic!("{other}"),
                    };

                    (column.as_str(), piece)
                })
                .collect();
            let input = compound_input(&pieces);
            assert_eq!(std::str::from_utf8(&input).unwrap(), php_input);

            let place = Place {
                table: "contacts",
                column: COMPOUND_INDEXES,
            };
            let spec = IndexSpec {
                name,
                bits: 64,
                hash: IndexHash::Fast,
            };
            assert_eq!(&ring.index(place, spec, &input).unwrap(), index);
        }
    }
}

/// The library's `StaticBlindIndexKeyProviderInterface` is [`KeyRing::with_index_keys_of`] here.
#[test]
fn tenants_can_share_index_keys_as_in_php() {
    let vectors = vectors();
    for (backend, php, ..) in each_backend(&vectors) {
        let ring = |key: &str| KeyRing::new(Suite::new(backend.clone(), RootKey::parse(key).unwrap()), []);
        let shared = ring(&vectors.root_key);
        let spec = IndexSpec {
            name: "ssn_index",
            bits: 128,
            hash: IndexHash::Fast,
        };

        assert_eq!(
            php.tenants.len(),
            if ring(&vectors.root_key).commits_to_keys() {
                2
            } else {
                0
            }
        );
        for tenant in &php.tenants {
            let own = ring(&tenant.key);
            let aad = from_hex(&tenant.aad);
            let ring = own.clone().with_index_keys_of(&shared);

            assert_eq!(
                *ring.open(SSN, &aad, &tenant.ciphertext).unwrap().bytes,
                *b"123-45-6789"
            );
            assert!(shared.open(SSN, &aad, &tenant.ciphertext).is_err());
            assert_eq!(ring.index(SSN, spec, b"123-45-6789").unwrap(), tenant.index);
            assert_ne!(own.index(SSN, spec, b"123-45-6789").unwrap(), tenant.index);
        }
    }
}
