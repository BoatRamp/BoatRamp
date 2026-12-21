//! PLAN-first-party-ergonomic-sdk P5: examples are written on the SDK, which carries the host WIT —
//! the only examples with a hand-kept `wit/` are the raw ABI fixtures, kept on purpose and labelled
//! as such (so a copied WIT tree never reappears in an example or template unannounced).

use std::path::Path;

#[test]
fn only_labelled_abi_fixtures_carry_a_wit_tree() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut fixtures = 0;
    for dir in [
        "examples/handlers",
        "examples/compose",
        "crates/boatramp/templates",
    ] {
        for entry in std::fs::read_dir(root.join(dir)).unwrap() {
            let ex = entry.unwrap().path();
            if !ex.join("wit").is_dir() {
                continue;
            }
            // The Python template has no SDK: its WIT tree is the template's, by design.
            if ex.ends_with("templates/python") {
                continue;
            }
            let manifest = std::fs::read_to_string(ex.join("Cargo.toml")).unwrap_or_default();
            assert!(
                manifest.starts_with("# ABI FIXTURE (kept on purpose)"),
                "{} has a hand-kept wit/ but is not labelled an ABI fixture: write it on the SDK, or \
                 label it (`# ABI FIXTURE (kept on purpose): …` at the top of its Cargo.toml)",
                ex.display()
            );
            fixtures += 1;
        }
    }
    assert!(fixtures > 0);
}
