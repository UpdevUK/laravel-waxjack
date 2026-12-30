//! Mistakes that must not compile. The `.stderr` file beside each one holds what the compiler says about it.
//!
//! After a change to a message, run the test with `TRYBUILD=overwrite` and read the difference.

#[test]
fn mistakes_do_not_compile() {
    trybuild::TestCases::new().compile_fail("tests/mistakes/*.rs");
}
