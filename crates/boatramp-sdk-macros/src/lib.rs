//! Procedural macros for [`boatramp-sdk`](https://docs.rs/boatramp-sdk).
//!
//! Do not depend on this crate directly; use the re-exports from `boatramp-sdk`.
//!
//! P0 ships one macro, [`manifest!`], the low-level emitter the P1 handler macros build on.

use proc_macro::TokenStream;
use quote::quote;
use syn::{LitStr, parse_macro_input};

/// The custom-section name the host scans for function manifests
/// (`boatramp-server` `scan_manifest_sections`). Kept in sync with
/// `boatramp_sdk::manifest::SECTION` by a test in `boatramp-sdk`.
const SECTION: &str = "boatramp:function-manifest";

/// Embed one `boatramp:function-manifest` NDJSON line in the guest's core module.
///
/// The argument is a string literal holding a single JSON **object**. It is validated at compile
/// time (malformed JSON or a non-object is a compile error), re-serialized compactly, terminated
/// with `\n`, and emitted as a `#[link_section]` static. The linker concatenates every such static
/// into one custom section; the host reads it line by line and takes the union of all lines
/// (`component_requires` / `component_declares_streaming_route` / `component_declares_subgraph`).
///
/// ```ignore
/// boatramp_sdk::manifest!(r#"{"triggers":[{"on":"http","route":"GET /"}]}"#);
/// ```
///
/// Only the wasm32 target gets a link section; on a native target the macro expands to nothing
/// (there is no component to stamp), so the same source builds for host-side unit tests.
#[proc_macro]
pub fn manifest(input: TokenStream) -> TokenStream {
    let lit = parse_macro_input!(input as LitStr);
    let value: serde_json::Value = match serde_json::from_str(&lit.value()) {
        Ok(v) => v,
        Err(e) => {
            return syn::Error::new(lit.span(), format!("manifest!: invalid JSON: {e}"))
                .to_compile_error()
                .into();
        }
    };
    if !value.is_object() {
        return syn::Error::new(
            lit.span(),
            "manifest!: a manifest line must be a JSON object",
        )
        .to_compile_error()
        .into();
    }
    // Compact (no embedded newline can survive `to_string` of a Value), plus the NDJSON terminator.
    let mut line = value.to_string();
    line.push('\n');
    let bytes = line.as_bytes();
    let len = bytes.len();
    let byte_tokens = bytes.iter().map(|b| quote!(#b));
    quote! {
        #[cfg(target_arch = "wasm32")]
        const _: () = {
            #[unsafe(link_section = #SECTION)]
            #[used]
            static __BOATRAMP_FUNCTION_MANIFEST_LINE: [u8; #len] = [#(#byte_tokens),*];
        };
    }
    .into()
}
