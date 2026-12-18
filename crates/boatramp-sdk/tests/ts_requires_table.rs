//! The TypeScript SDK derives `requires` through the SAME table as this crate (ratified D3, plan
//! §3.3): `packages/sdk/requires-table.json` is the shared contract — the TypeScript table is
//! asserted equal to it by the `@boatramp/sdk` vitest suite, and here it is asserted equal to
//! [`boatramp_sdk::requires::TABLE`], row for row and in order. A row added on either side without
//! the other fails one of the two.

use boatramp_sdk::requires::{Source, TABLE};
use serde_json::{Value, json};

fn shared_table() -> Vec<Value> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../packages/sdk/requires-table.json"
    );
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read {path}: {e}"));
    serde_json::from_str(&text).expect("requires-table.json is a JSON array")
}

fn row(source: Source, token: &str) -> Value {
    let source = match source {
        Source::Import(i) => json!({ "import": i }),
        Source::Function {
            interface,
            function,
        } => json!({ "function": { "interface": interface, "function": function } }),
        Source::Export(e) => json!({ "export": e }),
        Source::Marker => json!("marker"),
        other => panic!("a Source variant the shared table cannot spell yet: {other:?}"),
    };
    json!({ "source": source, "token": token })
}

#[test]
fn the_typescript_table_is_the_rust_table() {
    let rust: Vec<Value> = TABLE.iter().map(|e| row(e.source, e.token)).collect();
    assert_eq!(
        shared_table(),
        rust,
        "packages/sdk/requires-table.json (the TypeScript SDK's table) differs from \
         boatramp_sdk::requires::TABLE — update both together"
    );
}
