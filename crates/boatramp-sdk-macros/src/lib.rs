//! Procedural macros for [`boatramp-sdk`](https://docs.rs/boatramp-sdk).
//!
//! Do not depend on this crate directly; use the re-exports from `boatramp-sdk`.
//!
//! - [`macro@handler`] / [`macro@http`] — declare HTTP handlers (they register themselves);
//! - [`macro@consumer`] — declare a messaging consumer (it registers itself);
//! - [`macro@session`] / [`macro@tcp_connection`] — declare the component's session / TCP handler;
//! - [`derive@Table`] / [`derive@FromRow`] — the typed query layer;
//! - [`manifest!`] — embed one raw `boatramp:function-manifest` line.

use proc_macro::TokenStream;
use proc_macro2::{Span, TokenStream as TokenStream2};
use quote::{format_ident, quote};
use syn::parse::{Parse, ParseStream};
use syn::punctuated::Punctuated;
use syn::{
    Data, DeriveInput, Fields, FnArg, Ident, ItemFn, LitStr, Token, Type, parse_macro_input,
};

/// The custom-section name the host scans for function manifests
/// (`boatramp-server` `scan_manifest_sections`). Kept in sync with
/// `boatramp_sdk::manifest::SECTION` by a test in `boatramp-sdk`.
const SECTION: &str = "boatramp:function-manifest";

/// The per-handler registration marker prefix (`boatramp_sdk::requires::HANDLER_MARKER_PREFIX`,
/// kept in sync by a test in `boatramp-sdk`).
const HANDLER_MARKER: &str = "\0BRHANDLER:";

/// A placeholder spliced with `module_path!()` when the manifest line is emitted.
const MODULE: &str = "@@BOATRAMP_MODULE_PATH@@";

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

// ---- #[handler] / #[http] -----------------------------------------------------------------------

#[derive(Default)]
struct HandlerArgs {
    route: Option<(String, Span)>,
    methods: Vec<String>,
    caller_required: bool,
    authorize: Option<(String, Span)>,
    stream: bool,
    subgraph: bool,
    /// Declared triggers (manifest JSON objects), each granted at deploy.
    triggers: Vec<serde_json::Value>,
}

enum Arg {
    Route(LitStr),
    Methods(Vec<LitStr>),
    Caller(Ident),
    Authorize(LitStr),
    Stream,
    Subgraph,
    Triggers(Vec<serde_json::Value>),
}

/// A webhook's verifying-secret ref: `boatramp:<name>` (the project secret store) or a host env
/// var (`env:<VAR>` / bare `<VAR>`) — the grammar the host resolves (`boatramp-types`
/// `declared_trigger::webhook_secret_ref_error`).
fn webhook_secret_ref_ok(r: &str) -> bool {
    let env_ok = |v: &str| {
        let mut cs = v.chars();
        cs.next()
            .is_some_and(|c| c == '_' || c.is_ascii_alphabetic())
            && cs.all(|c| c == '_' || c.is_ascii_alphanumeric())
    };
    match r.split_once(':') {
        Some(("boatramp", name)) => {
            !name.is_empty()
                && name.len() <= 128
                && name != "."
                && name != ".."
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        }
        Some(("env", var)) => env_ok(var),
        Some(_) => false,
        None => env_ok(r),
    }
}

/// One `triggers = [...]` entry: `cron("<schedule>")`, `queue("<topic>")`,
/// `queue("<topic>", group = "<group>")`, `blob("<prefix>")`,
/// `webhook("boatramp:<name>"[, tolerance_secs = N])` — the
/// manifest's declared-trigger object (`{"on": "<kind>", …}`).
fn parse_trigger(input: ParseStream<'_>) -> syn::Result<serde_json::Value> {
    let kind: Ident = input.parse()?;
    let content;
    syn::parenthesized!(content in input);
    let target: LitStr = content.parse()?;
    let value = target.value();
    let mut group = String::new();
    let mut tolerance: Option<u64> = None;
    if content.peek(Token![,]) {
        content.parse::<Token![,]>()?;
        if !content.is_empty() {
            let key: Ident = content.parse()?;
            content.parse::<Token![=]>()?;
            if key == "group" && kind == "queue" {
                let g: LitStr = content.parse()?;
                group = g.value();
            } else if key == "tolerance_secs" && kind == "webhook" {
                let t: syn::LitInt = content.parse()?;
                let secs: u64 = t.base10_parse()?;
                if secs == 0 {
                    return Err(syn::Error::new(
                        t.span(),
                        "a replay window is at least 1 second",
                    ));
                }
                tolerance = Some(secs);
            } else {
                return Err(syn::Error::new(
                    key.span(),
                    "only `queue(\"<topic>\", group = \"<group>\")` and \
                     `webhook(\"<secret>\", tolerance_secs = <n>)` take a second argument",
                ));
            }
            if content.peek(Token![,]) {
                content.parse::<Token![,]>()?;
            }
        }
    }
    if !content.is_empty() {
        return Err(content.error("unexpected trigger argument"));
    }
    let span = target.span();
    let obj = match kind.to_string().as_str() {
        "cron" => {
            if value.split_whitespace().count() != 5 {
                return Err(syn::Error::new(
                    span,
                    "a cron schedule has 5 fields (`min hour day-of-month month day-of-week`, UTC)",
                ));
            }
            serde_json::json!({"on": "cron", "schedule": value})
        }
        "queue" => {
            if value.strip_prefix("bus:").unwrap_or(&value).is_empty() {
                return Err(syn::Error::new(span, "a queue trigger names a topic"));
            }
            let mut o = serde_json::json!({"on": "queue", "channel": value});
            if !group.is_empty() {
                o["group"] = group.into();
            }
            o
        }
        "blob" => serde_json::json!({"on": "blob", "source": value}),
        "webhook" => {
            if !webhook_secret_ref_ok(&value) {
                return Err(syn::Error::new(
                    span,
                    "`webhook(\"boatramp:<name>\")` names the verifying secret in the project \
                     secret store ([A-Za-z0-9._-]); a host env var (`webhook(\"<VAR>\")`) is \
                     admitted only on a single-tenant node",
                ));
            }
            let mut o = serde_json::json!({"on": "webhook", "secret_env": value});
            if let Some(t) = tolerance {
                // The replay window the handler REQUIRES: the deploy must set
                // `--webhook-timestamp-tolerance-secs` to at most this.
                o["timestamp_tolerance_secs"] = t.into();
            }
            o
        }
        other => {
            return Err(syn::Error::new(
                kind.span(),
                format!("unknown trigger `{other}` (expected cron, queue, blob, webhook)"),
            ));
        }
    };
    Ok(obj)
}

impl Parse for Arg {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let key: Ident = input.parse()?;
        match key.to_string().as_str() {
            "stream" => Ok(Self::Stream),
            "subgraph" => Ok(Self::Subgraph),
            "triggers" => {
                input.parse::<Token![=]>()?;
                let content;
                syn::bracketed!(content in input);
                let list = Punctuated::<serde_json::Value, Token![,]>::parse_terminated_with(
                    &content,
                    parse_trigger,
                )?;
                Ok(Self::Triggers(list.into_iter().collect()))
            }
            "route" => {
                input.parse::<Token![=]>()?;
                Ok(Self::Route(input.parse()?))
            }
            "authorize" => {
                input.parse::<Token![=]>()?;
                Ok(Self::Authorize(input.parse()?))
            }
            "caller" => {
                input.parse::<Token![=]>()?;
                let v: Ident = input.parse()?;
                match v.to_string().as_str() {
                    "required" | "optional" => Ok(Self::Caller(v)),
                    _ => Err(syn::Error::new(
                        v.span(),
                        "`caller` is `required` or `optional`",
                    )),
                }
            }
            "methods" => {
                input.parse::<Token![=]>()?;
                let content;
                syn::bracketed!(content in input);
                let list: Punctuated<LitStr, Token![,]> = content
                    .parse_terminated(syn::parse::ParseBuffer::parse::<LitStr>, Token![,])?;
                Ok(Self::Methods(list.into_iter().collect()))
            }
            other => Err(syn::Error::new(
                key.span(),
                format!(
                    "unknown #[handler] argument `{other}` (expected route, methods, caller, \
                     authorize, stream, subgraph, triggers)"
                ),
            )),
        }
    }
}

fn method_ok(m: &str) -> bool {
    m == "*" || (!m.is_empty() && m.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
}

/// A malformed `trigger` / `trigger(<kind>)` criterion (the host-fired-trigger criteria the dispatch
/// prologue decides): the kind must be one the host fires.
fn trigger_criterion_error(s: &str) -> Option<String> {
    let s = s.trim();
    let arg = match s.split_once('(') {
        None if s == "trigger" => return None,
        None => return None,
        Some((name, rest)) if name.trim() == "trigger" => rest.strip_suffix(')')?.trim(),
        Some(_) => return None,
    };
    (!matches!(arg, "cron" | "queue" | "blob" | "webhook")).then(|| {
        format!("`trigger({arg})`: the kind is cron, queue, blob or webhook (or `trigger` for any)")
    })
}

/// `Some(None)` for `trigger`, `Some(Some(kind))` for `trigger(<kind>)` (the kind itself is checked
/// by [`trigger_criterion_error`]), `None` for any other criterion.
fn trigger_criterion_kind(s: &str) -> Option<Option<&str>> {
    let s = s.trim();
    if s == "trigger" {
        return Some(None);
    }
    match s.split_once('(') {
        Some((name, rest)) if name.trim() == "trigger" => {
            Some(Some(rest.strip_suffix(')').unwrap_or(rest).trim()))
        }
        _ => None,
    }
}

/// Why a handler's `authorize` cannot front its declared `triggers`, if it cannot. It must admit
/// only host-fired requests (`trigger` / `trigger(<kind>)`): any other criterion would leave the
/// `POST /` callable by ordinary requests too. And a `trigger(<kind>)` must cover every declared
/// kind, or the host's deliveries of the others would be refused.
fn declared_triggers_authorize_error(
    authorize: &str,
    triggers: &[serde_json::Value],
) -> Option<String> {
    if triggers.is_empty() {
        return None;
    }
    let kind = match trigger_criterion_kind(authorize) {
        None => {
            return Some(format!(
                "a handler that declares `triggers` must use `authorize = \"trigger\"` or \
                 `\"trigger(<kind>)\"`, not `{authorize}`: any other criterion would leave the \
                 trigger route callable by ordinary requests too"
            ));
        }
        Some(None) => return None,
        Some(Some(kind)) => kind,
    };
    let mut uncovered: Vec<&str> = Vec::new();
    for t in triggers {
        let on = t
            .get("on")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("?");
        if on != kind && !uncovered.contains(&on) {
            uncovered.push(on);
        }
    }
    (!uncovered.is_empty()).then(|| {
        format!(
            "`authorize = \"trigger({kind})\"` admits only {kind} deliveries, but the handler also \
             declares {} trigger(s), which the host would deliver and the handler refuse: use \
             `authorize = \"trigger\"` (any declared trigger), or move them to a handler of their own",
            uncovered.join(", ")
        )
    })
}

/// The SDK's criterion grammar (`boatramp_sdk::Criterion::parse`): `name` or `name(arg, …)`.
fn criterion_ok(s: &str) -> bool {
    let s = s.trim();
    let ident_ok = |n: &str| {
        !n.is_empty()
            && n.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
    };
    match s.split_once('(') {
        None => ident_ok(s),
        Some((name, rest)) => {
            let Some(inner) = rest.strip_suffix(')') else {
                return false;
            };
            ident_ok(name.trim())
                && !inner.contains(['(', ')'])
                && inner.split(',').map(str::trim).all(|a| {
                    a.chars()
                        .all(|c| c.is_ascii_alphanumeric() || "_-.:".contains(c))
                })
        }
    }
}

fn parse_handler_args(attr: TokenStream) -> syn::Result<HandlerArgs> {
    let parser = Punctuated::<Arg, Token![,]>::parse_terminated;
    let list = syn::parse::Parser::parse(parser, attr)?;
    let mut out = HandlerArgs::default();
    let mut seen = std::collections::BTreeSet::new();
    for arg in list {
        let key = match &arg {
            Arg::Route(_) => "route",
            Arg::Methods(_) => "methods",
            Arg::Caller(_) => "caller",
            Arg::Authorize(_) => "authorize",
            Arg::Stream => "stream",
            Arg::Subgraph => "subgraph",
            Arg::Triggers(_) => "triggers",
        };
        if !seen.insert(key) {
            return Err(syn::Error::new(
                Span::call_site(),
                format!("`{key}` is given more than once"),
            ));
        }
        match arg {
            Arg::Stream => out.stream = true,
            Arg::Subgraph => out.subgraph = true,
            Arg::Triggers(t) => out.triggers = t,
            Arg::Route(l) => {
                let v = l.value();
                let (method, path) = match v.split_once(char::is_whitespace) {
                    Some((m, p)) => (Some(m.trim().to_string()), p.trim().to_string()),
                    None => (None, v.trim().to_string()),
                };
                if !path.starts_with('/') {
                    return Err(syn::Error::new(
                        l.span(),
                        "a route is `\"/path\"` or `\"METHOD /path\"` (the path starts with `/`)",
                    ));
                }
                if let Some(m) = method {
                    if !method_ok(&m) {
                        return Err(syn::Error::new(l.span(), format!("bad method `{m}`")));
                    }
                    out.methods.push(m);
                }
                out.route = Some((path, l.span()));
            }
            Arg::Methods(ms) => {
                for m in ms {
                    let v = m.value();
                    if !method_ok(&v) {
                        return Err(syn::Error::new(m.span(), format!("bad method `{v}`")));
                    }
                    out.methods.push(v);
                }
            }
            Arg::Caller(v) => out.caller_required = v == "required",
            Arg::Authorize(l) => {
                if !criterion_ok(&l.value()) {
                    return Err(syn::Error::new(
                        l.span(),
                        "an `authorize` criterion is `name` or `name(arg, …)` (e.g. `role(staff)`)",
                    ));
                }
                if let Some(why) = trigger_criterion_error(&l.value()) {
                    return Err(syn::Error::new(l.span(), why));
                }
                out.authorize = Some((l.value(), l.span()));
            }
        }
    }
    out.methods.dedup();
    Ok(out)
}

fn is_response_stream(ty: &Type) -> bool {
    match ty {
        Type::Reference(r) => {
            r.mutability.is_some()
                && matches!(&*r.elem, Type::Path(p) if p.path.segments.last().is_some_and(|s| s.ident == "ResponseStream"))
        }
        _ => false,
    }
}

/// Split a JSON text on the module placeholder and splice `module_path!()` back in.
fn concat_with_module(json: &str) -> TokenStream2 {
    let parts: Vec<&str> = json.split(MODULE).collect();
    let mut toks = Vec::new();
    for (i, p) in parts.iter().enumerate() {
        if i > 0 {
            toks.push(quote!(::core::module_path!()));
        }
        toks.push(quote!(#p));
    }
    quote!(::core::concat!(#(#toks),*))
}

fn expand_handler(args: HandlerArgs, func: ItemFn, catch_all: bool) -> syn::Result<TokenStream2> {
    let sig = &func.sig;
    if sig.asyncness.is_some() {
        return Err(syn::Error::new_spanned(
            sig.asyncness,
            "handlers are synchronous (`fn`, not `async fn`)",
        ));
    }
    if !sig.generics.params.is_empty() {
        return Err(syn::Error::new_spanned(
            &sig.generics,
            "a handler cannot be generic",
        ));
    }
    let ident = &sig.ident;
    let nargs = sig.inputs.len();
    if sig.inputs.iter().any(|a| matches!(a, FnArg::Receiver(_))) {
        return Err(syn::Error::new_spanned(
            &sig.inputs,
            "a handler is a free function",
        ));
    }
    let stream = args.stream;
    if stream {
        let ok = nargs == 3
            && matches!(sig.inputs.last(), Some(FnArg::Typed(t)) if is_response_stream(&t.ty));
        if !ok {
            return Err(syn::Error::new_spanned(
                &sig.inputs,
                "a `stream` handler is `fn(ctx: Ctx, req: Request, out: &mut ResponseStream) -> Result<()>`",
            ));
        }
    } else if !(1..=2).contains(&nargs) {
        return Err(syn::Error::new_spanned(
            &sig.inputs,
            "a handler is `fn(ctx: Ctx)` or `fn(ctx: Ctx, req: Request)` (the context comes first)",
        ));
    }
    if catch_all && (args.route.is_some() || !args.methods.is_empty()) {
        return Err(syn::Error::new(
            Span::call_site(),
            "#[http] receives every request; use #[handler(route = …)] for routing",
        ));
    }
    let (path, route_span) = match (&args.route, catch_all) {
        (Some((p, s)), _) => (p.clone(), *s),
        (None, true) => (String::new(), Span::call_site()),
        (None, false) => {
            return Err(syn::Error::new(
                Span::call_site(),
                "#[handler] needs `route = \"/path\"` or `route = \"METHOD /path\"`",
            ));
        }
    };
    if !catch_all {
        validate_pattern(&path).map_err(|e| syn::Error::new(route_span, e))?;
    }
    // Declared triggers reach the component as the host's `POST /` (cron fires, queue messages,
    // blob changes, verified webhooks): they belong on the handler that receives that request.
    if !args.triggers.is_empty() && !catch_all {
        let posts = args.methods.is_empty()
            || args
                .methods
                .iter()
                .any(|m| m == "*" || m.eq_ignore_ascii_case("POST"));
        if path != "/" || !posts {
            return Err(syn::Error::new(
                route_span,
                "the host delivers a declared trigger as `POST /`: put `triggers = [...]` on a \
                 `#[handler(route = \"POST /\", …)]` (or `#[http]`)",
            ));
        }
    }
    // Every route declares who may call it: a route is never public by omission (consistent with
    // the Connect `serve_*!` macros). `"public"` is the explicit open route.
    let Some((authorize, _)) = args.authorize.clone() else {
        let which = if catch_all { "#[http]" } else { "#[handler]" };
        return Err(syn::Error::new(
            Span::call_site(),
            format!(
                "{which} needs `authorize = \"<criterion>\"` — e.g. `authorize = \"role(staff)\"`, \
                 `authorize = \"authenticated\"`, or `authorize = \"public\"` for an open route \
                 (a route is never public by omission)"
            ),
        ));
    };
    // A handler that receives declared triggers admits only host-fired requests, of every kind it
    // declares.
    if let Some(why) = declared_triggers_authorize_error(&authorize, &args.triggers) {
        let span = args
            .authorize
            .as_ref()
            .map_or_else(Span::call_site, |(_, s)| *s);
        return Err(syn::Error::new(span, why));
    }

    let site = ident.span().unwrap();
    let file = site.file();
    let line = u32::try_from(site.line()).unwrap_or(0);
    let fn_name = ident.to_string();
    let qualified = format!("{MODULE}::{fn_name}");

    // The manifest line: the host reads `triggers` / `streaming`; `handler` is the SDK's own
    // record (what `boatramp function build` checks and `boatramp function routes` prints).
    let mut obj = serde_json::Map::new();
    obj.insert("name".into(), qualified.clone().into());
    let mut triggers: Vec<serde_json::Value> = Vec::new();
    if !catch_all {
        if args.methods.is_empty() {
            triggers.push(serde_json::json!({"on": "http", "route": path}));
        } else {
            triggers.extend(
                args.methods
                    .iter()
                    .map(|m| serde_json::json!({"on": "http", "route": format!("{m} {path}")})),
            );
        }
    }
    // The declared triggers (a function deploy registers each only when its config grants it).
    triggers.extend(args.triggers.iter().cloned());
    if !triggers.is_empty() {
        obj.insert("triggers".into(), triggers.into());
    }
    if stream {
        obj.insert("streaming".into(), true.into());
    }
    // A GraphQL federation subgraph: the host auto-registers it on deploy (it introspects
    // `{ _service { sdl } }` and composes the supergraph).
    if args.subgraph {
        obj.insert("subgraph".into(), true.into());
    }
    obj.insert("authorize".into(), authorize.clone().into());
    let mut info = serde_json::Map::new();
    info.insert("fn".into(), qualified.into());
    info.insert("file".into(), file.clone().into());
    info.insert("line".into(), line.into());
    if catch_all {
        info.insert("http".into(), true.into());
    } else {
        info.insert("route".into(), path.clone().into());
        info.insert("methods".into(), args.methods.clone().into());
    }
    info.insert(
        "caller".into(),
        if args.caller_required {
            "required"
        } else {
            "optional"
        }
        .into(),
    );
    obj.insert("handler".into(), serde_json::Value::Object(info));
    let mut line_json = serde_json::Value::Object(obj).to_string();
    line_json.push('\n');
    let manifest_concat = concat_with_module(&line_json);

    let marker_concat = concat_with_module(&format!("{HANDLER_MARKER}{MODULE}::{fn_name}\0"));
    let name_concat = concat_with_module(&format!("{MODULE}::{fn_name}"));

    let entry_ident = format_ident!("__boatramp_handler_entry_{}", ident);
    let marker_ident = format_ident!("__BOATRAMP_HANDLER_MARKER_{}", ident);
    let methods = &args.methods;
    let caller = if args.caller_required {
        quote!(::boatramp_sdk::CallerRule::Required)
    } else {
        quote!(::boatramp_sdk::CallerRule::Optional)
    };

    let (entry_fn, entry_variant) = if stream {
        (
            quote! {
                #[doc(hidden)]
                #[allow(non_snake_case)]
                fn #entry_ident(
                    ctx: ::boatramp_sdk::Ctx,
                    req: ::boatramp_sdk::Request,
                    out: &mut ::boatramp_sdk::ResponseStream,
                ) -> ::boatramp_sdk::Result<()> {
                    ::boatramp_sdk::__private::mark_handler(#marker_ident);
                    ::boatramp_sdk::__private::mark_streaming();
                    ::core::result::Result::map_err(#ident(ctx, req, out), ::core::convert::Into::into)
                }
            },
            quote!(::boatramp_sdk::__private::Entry::Stream(#entry_ident)),
        )
    } else {
        let call = if nargs == 1 {
            quote!(#ident(ctx))
        } else {
            quote!(#ident(ctx, req))
        };
        let unused = if nargs == 1 {
            quote!(let _ = req;)
        } else {
            quote!()
        };
        (
            quote! {
                #[doc(hidden)]
                #[allow(non_snake_case)]
                fn #entry_ident(
                    ctx: ::boatramp_sdk::Ctx,
                    req: ::boatramp_sdk::Request,
                ) -> ::boatramp_sdk::Response {
                    ::boatramp_sdk::__private::mark_handler(#marker_ident);
                    #unused
                    ::boatramp_sdk::__private::respond(#call)
                }
            },
            quote!(::boatramp_sdk::__private::Entry::Plain(#entry_ident)),
        )
    };

    let entry_world = entry_world("http", ident);
    Ok(quote! {
        #func

        #[doc(hidden)]
        #[allow(non_upper_case_globals)]
        static #marker_ident: &str = #marker_concat;

        #entry_fn

        #entry_world

        ::boatramp_sdk::__private::inventory::submit! {
            ::boatramp_sdk::__private::handler_def(
                #path,
                &[#(#methods),*],
                #name_concat,
                #caller,
                #authorize,
                #entry_variant,
                #catch_all,
                #file,
                #line,
            )
        }

        #[cfg(target_arch = "wasm32")]
        const _: () = {
            const __LINE: &str = #manifest_concat;
            #[unsafe(link_section = #SECTION)]
            #[used]
            static __BOATRAMP_HANDLER_MANIFEST: [u8; __LINE.len()] =
                ::boatramp_sdk::__private::bytes::<{ __LINE.len() }>(__LINE);
        };
    })
}

/// A stable, unique-per-declaration suffix for an entry-world custom section: FNV-1a over the
/// declaration's file, line, column and function name. `wasm-ld` CONCATENATES same-named custom
/// sections, so every declaration embeds its entry world under its own name.
fn unique_suffix(file: &str, line: usize, column: usize, name: &str) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in format!("{file}:{line}:{column}:{name}").bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{h:016x}")
}

/// Embed the `boatramp:sdk/<kind>-entry` world (encoded by `boatramp-sdk`'s build script) as a
/// `component-type` custom section of the guest crate: the component then EXPOSES that entry point
/// — and a component that declares no handler of the kind does not (SPIKES.md (h)). Every
/// declaration of a kind embeds the same world (under its own section name); `wit-component`
/// merges them into one export.
fn entry_world(kind: &str, ident: &Ident) -> TokenStream2 {
    let site = ident.span().unwrap();
    let section = format!(
        "component-type:boatramp-sdk:{kind}-entry:{}",
        unique_suffix(&site.file(), site.line(), site.column(), &ident.to_string())
    );
    let konst = match kind {
        "consumer" => format_ident!("ENTRY_CONSUMER"),
        "session" => format_ident!("ENTRY_SESSION"),
        "tcp" => format_ident!("ENTRY_TCP"),
        _ => format_ident!("ENTRY_HTTP"),
    };
    quote! {
        #[cfg(target_arch = "wasm32")]
        const _: () = {
            #[unsafe(link_section = #section)]
            #[used]
            static __BOATRAMP_ENTRY_WORLD: [u8; ::boatramp_sdk::__private::#konst.len()] =
                ::boatramp_sdk::__private::array::<{ ::boatramp_sdk::__private::#konst.len() }>(
                    ::boatramp_sdk::__private::#konst,
                );
        };
    }
}

/// The route grammar (`boatramp_sdk::Pattern::compile`): a `:` names a segment, `**` at most once.
fn validate_pattern(p: &str) -> Result<(), String> {
    let b = p.as_bytes();
    let mut splat = false;
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'*' if b.get(i + 1) == Some(&b'*') => {
                if splat {
                    return Err("at most one `**` per route".into());
                }
                splat = true;
                i += 2;
            }
            b':' => {
                let start = i + 1;
                let mut j = start;
                while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'_') {
                    j += 1;
                }
                if j == start {
                    return Err("`:` must be followed by a name".into());
                }
                if &p[start..j] == "splat" {
                    return Err("`:splat` is reserved; use `**`".into());
                }
                i = j;
            }
            _ => i += 1,
        }
    }
    Ok(())
}

/// Declare an HTTP handler. It registers itself — there is no list to maintain.
///
/// ```ignore
/// #[boatramp_sdk::handler(route = "POST /orders", caller = required, authorize = "role(staff)")]
/// fn create_order(ctx: Ctx, req: Request) -> Result<Response> { … }
///
/// #[boatramp_sdk::handler(route = "GET /orders/:id/events", authorize = "authenticated", stream)]
/// fn watch(ctx: Ctx, req: Request, out: &mut ResponseStream) -> Result<()> { … }
/// ```
///
/// Arguments:
/// - `route = "/path"` or `"METHOD /path"` — boatramp's route globs (`:name`, `*`, `**`);
/// - `methods = ["GET", "POST"]` — instead of / in addition to a method in `route`;
/// - `caller = required` — `401` before the handler runs without a host-verified caller;
/// - `authorize = "<criterion>"` — REQUIRED: evaluated by the component's policy before the
///   handler runs; `"public"` for an open route (a route is never public by omission — a missing
///   `authorize` is a compile error);
/// - `stream` — the handler writes a [`ResponseStream`]; the route is declared streaming in the
///   manifest (configure the host route with `streaming = true`);
/// - `subgraph` — the component is a GraphQL federation subgraph (the manifest's `subgraph`
///   marker: the host introspects `{ _service { sdl } }` and registers it on deploy). Serve the
///   route with `boatramp_sdk::subgraph::Subgraph`;
/// - `triggers = [cron(…), queue(…), blob(…), webhook(…)]` — the triggers the handler receives
///   (registered at deploy only when granted). Only on `POST /` (or `#[http]`), and only with
///   `authorize = "trigger"` / `"trigger(<kind>)"`: any other criterion would leave the trigger
///   route callable by ordinary requests too, so it is a compile error.
///
/// The handler returns anything implementing `IntoResponse` (e.g. `Result<Response>`); an error
/// becomes its HTTP status or a sanitized `500`. Each handler also emits its manifest line (the
/// route, `streaming`, `authorize`) and a registration marker `boatramp function build` checks.
#[proc_macro_attribute]
pub fn handler(attr: TokenStream, item: TokenStream) -> TokenStream {
    let args = match parse_handler_args(attr) {
        Ok(a) => a,
        Err(e) => return e.to_compile_error().into(),
    };
    let func = parse_macro_input!(item as ItemFn);
    expand_handler(args, func, false)
        .unwrap_or_else(syn::Error::into_compile_error)
        .into()
}

/// Declare the single HTTP handler of a one-function component: it receives every request (no
/// routing, no `404`/`405`).
///
/// ```ignore
/// #[boatramp_sdk::http(authorize = "public")]
/// fn handle(ctx: Ctx, req: Request) -> Result<Response> { … }
/// ```
///
/// Requires `authorize = "…"` and accepts `caller = required` and `subgraph` like
/// [`macro@handler`].
#[proc_macro_attribute]
pub fn http(attr: TokenStream, item: TokenStream) -> TokenStream {
    let args = match parse_handler_args(attr) {
        Ok(a) => a,
        Err(e) => return e.to_compile_error().into(),
    };
    if args.stream {
        return syn::Error::new(
            Span::call_site(),
            "#[http] is a plain handler; use #[handler(route = …, stream)] to stream",
        )
        .to_compile_error()
        .into();
    }
    let func = parse_macro_input!(item as ItemFn);
    expand_handler(args, func, true)
        .unwrap_or_else(syn::Error::into_compile_error)
        .into()
}

// ---- #[consumer] --------------------------------------------------------------------------------

fn parse_consumer_args(attr: TokenStream) -> syn::Result<Option<(String, Span)>> {
    let parser = Punctuated::<syn::MetaNameValue, Token![,]>::parse_terminated;
    let list = syn::parse::Parser::parse(parser, attr)?;
    let mut topic = None;
    for nv in list {
        if !nv.path.is_ident("topic") {
            return Err(syn::Error::new_spanned(
                &nv.path,
                "unknown #[consumer] argument (expected `topic = \"…\"`)",
            ));
        }
        if topic.is_some() {
            return Err(syn::Error::new_spanned(
                &nv.path,
                "`topic` is given more than once",
            ));
        }
        let syn::Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Str(l),
            ..
        }) = &nv.value
        else {
            return Err(syn::Error::new_spanned(
                &nv.value,
                "`topic` is a string literal",
            ));
        };
        let v = l.value();
        if v.trim().is_empty() {
            return Err(syn::Error::new(l.span(), "an empty `topic`"));
        }
        validate_pattern(&v).map_err(|e| syn::Error::new(l.span(), e))?;
        topic = Some((v, l.span()));
    }
    Ok(topic)
}

fn expand_consumer(topic: Option<(String, Span)>, func: ItemFn) -> syn::Result<TokenStream2> {
    let sig = &func.sig;
    if sig.asyncness.is_some() {
        return Err(syn::Error::new_spanned(
            sig.asyncness,
            "consumers are synchronous (`fn`, not `async fn`)",
        ));
    }
    if !sig.generics.params.is_empty() {
        return Err(syn::Error::new_spanned(
            &sig.generics,
            "a consumer cannot be generic",
        ));
    }
    if sig.inputs.len() != 1 || sig.inputs.iter().any(|a| matches!(a, FnArg::Receiver(_))) {
        return Err(syn::Error::new_spanned(
            &sig.inputs,
            "a consumer is `fn(msg: boatramp_sdk::messaging::Delivered) -> Result<()>`",
        ));
    }
    let ident = &sig.ident;
    let site = ident.span().unwrap();
    let file = site.file();
    let line = u32::try_from(site.line()).unwrap_or(0);
    let fn_name = ident.to_string();
    let qualified = format!("{MODULE}::{fn_name}");

    let mut obj = serde_json::Map::new();
    obj.insert("name".into(), qualified.clone().into());
    if let Some((t, _)) = &topic {
        obj.insert(
            "triggers".into(),
            serde_json::json!([{"on": "queue", "channel": t}]),
        );
    }
    let mut info = serde_json::Map::new();
    info.insert("fn".into(), qualified.into());
    info.insert("file".into(), file.clone().into());
    info.insert("line".into(), line.into());
    info.insert(
        "consumer".into(),
        // `""` (not a valid pattern) marks the topic-less consumer; a `topic = "*"` stays `*`.
        topic.as_ref().map_or("", |(t, _)| t.as_str()).into(),
    );
    obj.insert("handler".into(), serde_json::Value::Object(info));
    let mut line_json = serde_json::Value::Object(obj).to_string();
    line_json.push('\n');
    let manifest_concat = concat_with_module(&line_json);
    let marker_concat = concat_with_module(&format!("{HANDLER_MARKER}{MODULE}::{fn_name}\0"));
    let name_concat = concat_with_module(&format!("{MODULE}::{fn_name}"));
    let entry_ident = format_ident!("__boatramp_consumer_entry_{}", ident);
    let marker_ident = format_ident!("__BOATRAMP_CONSUMER_MARKER_{}", ident);
    let topic_tok = match &topic {
        Some((t, _)) => quote!(::core::option::Option::Some(#t)),
        None => quote!(::core::option::Option::None),
    };
    let entry_world = entry_world("consumer", ident);

    Ok(quote! {
        #func

        #[doc(hidden)]
        #[allow(non_upper_case_globals)]
        static #marker_ident: &str = #marker_concat;

        #[doc(hidden)]
        #[allow(non_snake_case)]
        fn #entry_ident(
            msg: ::boatramp_sdk::messaging::Delivered,
        ) -> ::boatramp_sdk::Result<()> {
            ::boatramp_sdk::__private::mark_handler(#marker_ident);
            ::core::result::Result::map_err(#ident(msg), ::core::convert::Into::into)
        }

        #entry_world

        ::boatramp_sdk::__private::inventory::submit! {
            ::boatramp_sdk::__private::consumer_def(
                #topic_tok,
                #name_concat,
                #entry_ident,
                #file,
                #line,
            )
        }

        #[cfg(target_arch = "wasm32")]
        const _: () = {
            const __LINE: &str = #manifest_concat;
            #[unsafe(link_section = #SECTION)]
            #[used]
            static __BOATRAMP_CONSUMER_MANIFEST: [u8; __LINE.len()] =
                ::boatramp_sdk::__private::bytes::<{ __LINE.len() }>(__LINE);
        };
    })
}

/// Declare a messaging consumer: the host calls it once per delivered message — `Ok` acks, `Err`
/// (or a panic) redelivers the message and eventually dead-letters it. It registers itself, and a
/// component that declares one exposes the `boatramp:handlers/messaging-handler` entry point.
///
/// ```ignore
/// #[boatramp_sdk::consumer(topic = "orders/*")]
/// fn on_order(msg: Delivered) -> Result<()> { … }
///
/// #[boatramp_sdk::consumer]           // every delivery no topic pattern claims
/// fn fallback(msg: Delivered) -> Result<()> { … }
/// ```
///
/// `topic` is a pattern over the (guest-relative) topic with the route globs (`:name` and `*` one
/// segment, `**` the rest); the most specific matching pattern wins, a consumer without `topic`
/// receives what no pattern claims, and a delivery nothing matches is an error (redelivered, never
/// silently acked). Which topics reach the component at all is the deploy's `consumers` config.
#[proc_macro_attribute]
pub fn consumer(attr: TokenStream, item: TokenStream) -> TokenStream {
    let topic = match parse_consumer_args(attr) {
        Ok(t) => t,
        Err(e) => return e.to_compile_error().into(),
    };
    let func = parse_macro_input!(item as ItemFn);
    expand_consumer(topic, func)
        .unwrap_or_else(syn::Error::into_compile_error)
        .into()
}

// ---- #[session] / #[tcp_connection] -----------------------------------------------------------

/// One single-instance entry kind (a component has at most one handler of the kind).
struct Singleton {
    /// The entry-world kind (`session`, `tcp`).
    kind: &'static str,
    /// The attribute's name, for messages.
    attr: &'static str,
    /// The `HandlerInfo` flag the manifest line carries.
    flag: &'static str,
    /// The argument type, as written in the signature message.
    arg: &'static str,
    /// The SDK type path the entry takes.
    ty: TokenStream2,
    /// The `__private` constructor.
    ctor: TokenStream2,
}

fn expand_singleton(k: &Singleton, attr: TokenStream, func: ItemFn) -> syn::Result<TokenStream2> {
    if !attr.is_empty() {
        return Err(syn::Error::new(
            Span::call_site(),
            format!("#[{}] takes no arguments", k.attr),
        ));
    }
    let sig = &func.sig;
    if sig.asyncness.is_some() {
        return Err(syn::Error::new_spanned(
            sig.asyncness,
            format!(
                "#[{}] handlers are synchronous (`fn`, not `async fn`)",
                k.attr
            ),
        ));
    }
    if !sig.generics.params.is_empty() {
        return Err(syn::Error::new_spanned(
            &sig.generics,
            format!("a #[{}] handler cannot be generic", k.attr),
        ));
    }
    if sig.inputs.len() != 1 || sig.inputs.iter().any(|a| matches!(a, FnArg::Receiver(_))) {
        return Err(syn::Error::new_spanned(
            &sig.inputs,
            format!(
                "a #[{}] handler is `fn(x: {}) -> Result<()>`",
                k.attr, k.arg
            ),
        ));
    }
    let ident = &sig.ident;
    let site = ident.span().unwrap();
    let file = site.file();
    let line = u32::try_from(site.line()).unwrap_or(0);
    let fn_name = ident.to_string();
    let qualified = format!("{MODULE}::{fn_name}");
    let mut info = serde_json::Map::new();
    info.insert("fn".into(), qualified.clone().into());
    info.insert("file".into(), file.clone().into());
    info.insert("line".into(), line.into());
    info.insert(k.flag.into(), true.into());
    let mut obj = serde_json::Map::new();
    obj.insert("name".into(), qualified.into());
    obj.insert("handler".into(), serde_json::Value::Object(info));
    let mut line_json = serde_json::Value::Object(obj).to_string();
    line_json.push('\n');
    let manifest_concat = concat_with_module(&line_json);
    let marker_concat = concat_with_module(&format!("{HANDLER_MARKER}{MODULE}::{fn_name}\0"));
    let name_concat = concat_with_module(&format!("{MODULE}::{fn_name}"));
    let entry_ident = format_ident!("__boatramp_{}_entry_{}", k.kind, ident);
    let marker_ident = format_ident!(
        "__BOATRAMP_{}_MARKER_{}",
        k.kind.to_ascii_uppercase(),
        ident
    );
    let entry_world = entry_world(k.kind, ident);
    let ty = &k.ty;
    let ctor = &k.ctor;
    Ok(quote! {
        #func

        #[doc(hidden)]
        #[allow(non_upper_case_globals)]
        static #marker_ident: &str = #marker_concat;

        #[doc(hidden)]
        #[allow(non_snake_case)]
        fn #entry_ident(x: #ty) -> ::boatramp_sdk::Result<()> {
            ::boatramp_sdk::__private::mark_handler(#marker_ident);
            ::core::result::Result::map_err(#ident(x), ::core::convert::Into::into)
        }

        #entry_world

        ::boatramp_sdk::__private::inventory::submit! {
            #ctor(#name_concat, #entry_ident)
        }

        #[cfg(target_arch = "wasm32")]
        const _: () = {
            const __LINE: &str = #manifest_concat;
            #[unsafe(link_section = #SECTION)]
            #[used]
            static __BOATRAMP_ENTRY_MANIFEST: [u8; __LINE.len()] =
                ::boatramp_sdk::__private::bytes::<{ __LINE.len() }>(__LINE);
        };
    })
}

/// Declare the component's session handler: the host re-enters it with each batch of inbound
/// frames of a duplex session (`fn(input: SessionInput) -> Result<()>`; `Ok` commits the
/// re-entry's sends + checkpoint, `Err` redelivers the batch). It registers itself; a component has
/// at most one, and declaring it exposes the `boatramp:handlers/session-handler` entry point.
///
/// ```ignore
/// #[boatramp_sdk::session]
/// fn echo(input: SessionInput) -> Result<()> { … }
/// ```
#[proc_macro_attribute]
pub fn session(attr: TokenStream, item: TokenStream) -> TokenStream {
    let func = parse_macro_input!(item as ItemFn);
    let k = Singleton {
        kind: "session",
        attr: "session",
        flag: "session",
        arg: "SessionInput",
        ty: quote!(::boatramp_sdk::session::SessionInput),
        ctor: quote!(::boatramp_sdk::__private::session_def),
    };
    expand_singleton(&k, attr, func)
        .unwrap_or_else(syn::Error::into_compile_error)
        .into()
}

/// Declare the component's TCP connection handler: the host calls it once per connection accepted
/// on an operator-declared listener (`fn(conn: TcpConnection) -> Result<()>`). It registers itself;
/// a component has at most one, and declaring it exposes the
/// `boatramp:handlers/tcp-connection-handler` entry point.
///
/// ```ignore
/// #[boatramp_sdk::tcp_connection]
/// fn echo(mut conn: TcpConnection) -> Result<()> { … }
/// ```
#[proc_macro_attribute]
pub fn tcp_connection(attr: TokenStream, item: TokenStream) -> TokenStream {
    let func = parse_macro_input!(item as ItemFn);
    let k = Singleton {
        kind: "tcp",
        attr: "tcp_connection",
        flag: "tcp",
        arg: "TcpConnection",
        ty: quote!(::boatramp_sdk::tcp::TcpConnection),
        ctor: quote!(::boatramp_sdk::__private::tcp_def),
    };
    expand_singleton(&k, attr, func)
        .unwrap_or_else(syn::Error::into_compile_error)
        .into()
}

// ---- #[derive(Table)] / #[derive(FromRow)] ------------------------------------------------------

#[derive(Default)]
struct ColumnAttr {
    name: Option<String>,
    generated: bool,
}

fn column_attr(field: &syn::Field) -> syn::Result<ColumnAttr> {
    let mut out = ColumnAttr::default();
    for attr in &field.attrs {
        if !attr.path().is_ident("column") {
            continue;
        }
        attr.parse_nested_meta(|meta| {
            if meta.path.is_ident("name") {
                out.name = Some(meta.value()?.parse::<LitStr>()?.value());
                Ok(())
            } else if meta.path.is_ident("generated") {
                out.generated = true;
                Ok(())
            } else {
                Err(meta.error("expected `name = \"…\"` or `generated`"))
            }
        })?;
    }
    Ok(out)
}

fn ident_name(i: &Ident) -> String {
    let s = i.to_string();
    s.strip_prefix("r#").map_or(s.clone(), str::to_string)
}

fn snake_case(s: &str) -> String {
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if c.is_ascii_uppercase() {
            if i > 0 {
                out.push('_');
            }
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

/// Derive `boatramp_sdk::orm::Table`: typed `Col<T>` constants (`Order::STATUS`), the table name
/// (`#[table(name = "orders")]`, default the snake-cased type name), its columns, and the cells an
/// `insert(&row)` writes. Field options: `#[column(name = "db_name")]`, `#[column(generated)]`
/// (not written on insert — an auto-increment id, a defaulted timestamp).
#[proc_macro_derive(Table, attributes(table, column))]
pub fn derive_table(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    derive_table_impl(input)
        .unwrap_or_else(syn::Error::into_compile_error)
        .into()
}

fn named_fields(input: &DeriveInput, what: &str) -> syn::Result<Vec<syn::Field>> {
    match &input.data {
        Data::Struct(s) => match &s.fields {
            Fields::Named(n) => Ok(n.named.iter().cloned().collect()),
            _ => Err(syn::Error::new_spanned(
                &input.ident,
                format!("#[derive({what})] needs a struct with named fields"),
            )),
        },
        _ => Err(syn::Error::new_spanned(
            &input.ident,
            format!("#[derive({what})] needs a struct"),
        )),
    }
}

fn derive_table_impl(input: DeriveInput) -> syn::Result<TokenStream2> {
    let fields = named_fields(&input, "Table")?;
    let mut table = snake_case(&input.ident.to_string());
    for attr in &input.attrs {
        if attr.path().is_ident("table") {
            attr.parse_nested_meta(|meta| {
                if meta.path.is_ident("name") {
                    table = meta.value()?.parse::<LitStr>()?.value();
                    Ok(())
                } else {
                    Err(meta.error("expected `name = \"…\"`"))
                }
            })?;
        }
    }
    let ty = &input.ident;
    let (impl_g, ty_g, where_g) = input.generics.split_for_impl();
    let mut consts = Vec::new();
    let mut columns = Vec::new();
    let mut cells = Vec::new();
    for f in &fields {
        let ident = f.ident.as_ref().expect("named");
        let attr = column_attr(f)?;
        let column = attr.name.unwrap_or_else(|| ident_name(ident));
        let const_ident = format_ident!("{}", ident_name(ident).to_ascii_uppercase());
        let fty = &f.ty;
        let doc = format!("The `{column}` column.");
        consts.push(quote! {
            #[doc = #doc]
            pub const #const_ident: ::boatramp_sdk::orm::Col<#fty> =
                ::boatramp_sdk::orm::Col::new(#column);
        });
        columns.push(column.clone());
        if !attr.generated {
            cells.push(quote! {
                (::std::string::String::from(#column),
                 ::boatramp_sdk::value::ToValue::to_value(&self.#ident))
            });
        }
    }
    Ok(quote! {
        impl #impl_g #ty #ty_g #where_g {
            #(#consts)*
        }
        impl #impl_g ::boatramp_sdk::orm::Table for #ty #ty_g #where_g {
            const NAME: &'static str = #table;
            const COLUMNS: &'static [&'static str] = &[#(#columns),*];
            fn insert_cells(&self) -> ::std::vec::Vec<(::std::string::String, ::boatramp_sdk::value::Value)> {
                ::std::vec![#(#cells),*]
            }
        }
    })
}

/// Derive `boatramp_sdk::FromRow`: decode a row **by column name** into the struct's fields
/// (`#[column(name = "db_name")]` to rename). Each field type implements `FromValue` (integers,
/// floats, `bool`, `String`, `Vec<u8>`, `Option<T>`, `serde_json::Value`, jiff time types).
#[proc_macro_derive(FromRow, attributes(column))]
pub fn derive_from_row(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    derive_from_row_impl(input)
        .unwrap_or_else(syn::Error::into_compile_error)
        .into()
}

fn derive_from_row_impl(input: DeriveInput) -> syn::Result<TokenStream2> {
    let fields = named_fields(&input, "FromRow")?;
    let ty = &input.ident;
    let (impl_g, ty_g, where_g) = input.generics.split_for_impl();
    let mut inits = Vec::new();
    for f in &fields {
        let ident = f.ident.as_ref().expect("named");
        let column = column_attr(f)?.name.unwrap_or_else(|| ident_name(ident));
        inits.push(quote!(#ident: row.get(#column)?));
    }
    Ok(quote! {
        impl #impl_g ::boatramp_sdk::FromRow for #ty #ty_g #where_g {
            fn from_row(row: &::boatramp_sdk::Row<'_>)
                -> ::core::result::Result<Self, ::boatramp_sdk::value::DecodeError>
            {
                ::core::result::Result::Ok(Self { #(#inits),* })
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn criteria_and_patterns_validate() {
        assert!(criterion_ok("role(staff)"));
        assert!(criterion_ok("authenticated"));
        assert!(criterion_ok("scope(orders:write, x)"));
        assert!(!criterion_ok("role(staff"));
        assert!(!criterion_ok("a b"));
        assert!(validate_pattern("/orders/:id/**").is_ok());
        assert!(validate_pattern("/**/**").is_err());
        assert!(validate_pattern("/:").is_err());
        assert!(validate_pattern("/:splat").is_err());
    }

    #[test]
    fn module_paths_are_spliced() {
        let t = concat_with_module(&format!("a{MODULE}b{MODULE}c")).to_string();
        assert_eq!(t.matches("module_path").count(), 2, "{t}");
    }

    #[test]
    fn snake_cases_type_names() {
        assert_eq!(snake_case("WorkOrder"), "work_order");
        assert_eq!(snake_case("Order"), "order");
    }
}
