//! Lists of keys that say nothing, or two things at once.

use laravel::db::Json;
use laravel::model::model;
use laravel_waxjack::{Ciphered, Waxjack};
use serde_json::Value;

macro_rules! columns {
    ($($model:ident { $($option:tt)+ })*) => {$(
        #[model(hooks)]
        #[derive(Waxjack)]
        pub struct $model {
            pub id: i64,
            #[serde(skip)]
            #[encrypted($($option)+)]
            pub profile: Ciphered<Json<Value>, Profile>,
        }
    )*};
}

columns! {
    ClearAlone { clear(theme) }
    StrictAlone { strict }
    NoList { leaves = "ssn" }
    NoKeys { leaves() }
    TwoLists { leaves(ssn), leaves(age) }
    NoClearKeys { leaves(ssn), clear() }
    TwoClearLists { leaves(ssn), clear(theme), clear(age) }
    ListedTwice { leaves(ssn, age = int), clear(ssn) }
    SamePosition { leaves(codes[5], codes["5"]) }
    EachTwice { leaves(tags[*], tags[*] = int) }
    Inside { leaves(contact.phone), clear(contact) }
    PathAsText { leaves("contact.phone") }
    ArrowPath { leaves("contact->phone") }
    PositionAsText { leaves("tags[0]") }
    NoRustName { leaves(first-name) }
    TypeAsInRust { leaves(age: int) }
    NoComma { leaves(ssn age) }
    UnknownType { leaves(age = integer) }
    NoType { leaves(age = "int") }
    TypeOfClear { clear(theme = text), leaves(ssn) }
    NoPosition { leaves(tags[first]) }
    NegativePosition { leaves(tags[-1]) }
    TwoPositions { leaves(tags[0, 1]) }
    NoStep { leaves(tags.0) }
    NoKey { leaves(= int) }
    OtherOption { leaves(ssn), hidden(theme) }
}

fn main() {}
