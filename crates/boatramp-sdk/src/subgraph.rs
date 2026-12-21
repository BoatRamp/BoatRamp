//! `subgraph` — serve a GraphQL federation **subgraph** from a handler.
//!
//! boatramp's federation gateway composes the project's subgraphs into one supergraph and sends each
//! subgraph the part of a query it owns: root fields, and `_entities(representations: …)` fetches
//! that resolve entities by their `@key`. A component declared with `#[handler(…, subgraph)]`
//! carries the manifest's `subgraph` marker, so the host introspects its `{ _service { sdl } }` on
//! deploy and registers it — no hand-published SDL.
//!
//! [`Subgraph`] is that server: give it the subgraph's SDL and the resolvers, and it executes the
//! gateway's queries — root fields, `_service`, `_entities`, nested selections (aliases,
//! fragments, `@skip` / `@include`, variables), GraphQL null propagation — over plain JSON values.
//! A resolver returns the field's JSON; nested fields are read from it (or computed by a
//! [`field`](Subgraph::field) resolver). Only what the query selects AND the schema declares is
//! returned: a composite field must have a selection, a leaf field returns a leaf value, and a
//! resolver's extra keys never reach the client.
//!
//! ```ignore
//! use boatramp_sdk::{Ctx, Request, Response, subgraph::Subgraph};
//! use serde_json::json;
//!
//! const SDL: &str = r#"
//!   type Query { users: [User] }
//!   type User @key(fields: "id") { id: ID! name: String email: String }
//! "#;
//!
//! #[boatramp_sdk::handler(route = "POST /", authorize = "public", subgraph)]
//! fn graphql(ctx: Ctx, req: Request) -> Response {
//!     Subgraph::new(SDL)
//!         .query("users", |_ctx, _args| Ok(json!([{ "id": "1", "name": "Alice", "email": "a@x" }])))
//!         .entity("User", |_ctx, repr| Ok(json!({ "id": repr["id"], "name": "Alice" })))
//!         .authorize("User.email", "role(staff)")
//!         .serve(&ctx, &req)
//! }
//! ```
//!
//! **Authorization.** [`authorize`](Subgraph::authorize) attaches a criterion to a `Type.field`
//! (also `Query._entities`), or to a whole `Type` — checked for every object of that type, and
//! before its entity resolver runs. It is decided by the component's [`Policy`](crate::Policy)
//! against the caller the HOST verified (declare `verify_caller` on the subgraph's function/route —
//! the gateway forwards the caller's bearer on every fetch). A denied field or object resolves to
//! `null` with an error at its path (`UNAUTHENTICATED` without a caller, else `FORBIDDEN`), and its
//! resolver never runs. A rule naming a type or field the SDL does not declare makes every request
//! fail (a misconfiguration fails closed, it is never silently ignored). On an interface's
//! implementation, the interface's rules apply too.
//!
//! **Limits.** A query nests at most 64 levels, expands to at most 10 000 fields (fragments
//! counted), may not contain a fragment cycle, and an `_entities` fetch carries at most 1 000
//! representations. The request must be `Content-Type: application/json`.
//!
//! **Errors.** A resolver's [`Error::Http`](crate::Error) keeps its message; any other error is
//! `internal error` (logged, never sent).

use std::collections::{BTreeMap, BTreeSet};

use async_graphql_parser::Positioned;
use async_graphql_parser::types::{
    BaseType, Directive, DocumentOperations, ExecutableDocument, Field, OperationType, Selection,
    SelectionSet, Type, TypeKind, TypeSystemDefinition,
};
use async_graphql_value::{ConstValue, Name};
use serde_json::{Map, Value, json};

use crate::ctx::Ctx;
use crate::error::{Error, Result};
use crate::web::{Request, Response};

/// A field's arguments, as JSON (variables substituted).
pub type Args = Map<String, Value>;

type RootFn = Box<dyn Fn(&Ctx, &Args) -> Result<Value>>;
type EntityFn = Box<dyn Fn(&Ctx, &Value) -> Result<Value>>;
type FieldFn = Box<dyn Fn(&Ctx, &Value, &Args) -> Result<Value>>;

/// How deeply a query may nest (selections and fragments).
const MAX_DEPTH: usize = 64;
/// How many fields a query may expand to (fragments counted at every use).
const MAX_FIELDS: usize = 10_000;
/// How many representations one `_entities` fetch may carry.
const MAX_REPRESENTATIONS: usize = 1_000;
/// The value of the host's provenance marker on its deploy-time `{ _service { sdl } }` fetch.
const HOST_INTROSPECTION_TRIGGER: &str = "subgraph-introspection";

/// How deeply the query TEXT may nest brackets (checked before parsing).
const MAX_TEXT_NESTING: usize = 256;

/// A federation subgraph: its SDL and resolvers. Build it, then [`serve`](Self::serve) a request.
pub struct Subgraph {
    sdl: String,
    schema: std::result::Result<Schema, String>,
    roots: BTreeMap<(&'static str, String), RootFn>,
    entities: BTreeMap<String, EntityFn>,
    fields: BTreeMap<(String, String), FieldFn>,
    /// `(type, Some(field))` field rules, `(type, None)` type rules.
    authorize: BTreeMap<(String, Option<String>), String>,
    /// Every field needs a host-verified caller (`_service` also answers the host's own
    /// introspection, see [`Subgraph::serve`]).
    require_caller: bool,
}

/// The open-entity warning was logged (once per process: the documented pattern builds a
/// `Subgraph` per request).
static WARNED_OPEN_ENTITIES: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

impl std::fmt::Debug for Subgraph {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Subgraph")
            .field("roots", &self.roots.keys().collect::<Vec<_>>())
            .field("entities", &self.entities.keys().collect::<Vec<_>>())
            .field("authorize", &self.authorize)
            .finish_non_exhaustive()
    }
}

/// What a named type is.
#[derive(Debug)]
enum Def {
    Object {
        fields: BTreeMap<String, Type>,
        implements: BTreeSet<String>,
    },
    Interface {
        fields: BTreeMap<String, Type>,
        implements: BTreeSet<String>,
    },
    Union {
        members: BTreeSet<String>,
    },
    /// A custom scalar: any JSON value is its serialization.
    Scalar,
    Enum,
    Input,
}

/// The parsed SDL.
#[derive(Debug, Default)]
struct Schema {
    types: BTreeMap<String, Def>,
    query: String,
    mutation: String,
}

const BUILTIN_SCALARS: [&str; 5] = ["Int", "Float", "String", "Boolean", "ID"];

impl Schema {
    fn fields(&self, type_name: &str) -> Option<&BTreeMap<String, Type>> {
        match self.types.get(type_name) {
            Some(Def::Object { fields, .. } | Def::Interface { fields, .. }) => Some(fields),
            _ => None,
        }
    }

    /// Whether `concrete` may stand for the abstract `declared` (an interface or union).
    fn is_possible(&self, declared: &str, concrete: &str) -> bool {
        match self.types.get(declared) {
            Some(Def::Union { members }) => members.contains(concrete),
            Some(Def::Interface { .. }) => {
                matches!(self.types.get(concrete), Some(Def::Object { .. }))
                    && self.interfaces(concrete).contains(&declared)
            }
            _ => false,
        }
    }

    /// The interfaces `type_name` implements (whose rules apply to it too).
    /// Every interface `type_name` implements, transitively (an interface may implement another).
    fn interfaces(&self, type_name: &str) -> Vec<&str> {
        let mut out: Vec<&str> = Vec::new();
        let mut todo = vec![type_name];
        while let Some(t) = todo.pop() {
            let direct = match self.types.get(t) {
                Some(Def::Object { implements, .. } | Def::Interface { implements, .. }) => {
                    implements
                }
                _ => continue,
            };
            for i in direct {
                if i != type_name && !out.contains(&i.as_str()) {
                    out.push(i.as_str());
                    todo.push(i.as_str());
                }
            }
        }
        out
    }
}

fn parse_schema(sdl: &str) -> std::result::Result<Schema, String> {
    let doc = async_graphql_parser::parse_schema(sdl).map_err(|e| e.to_string())?;
    let mut s = Schema {
        query: "Query".into(),
        mutation: "Mutation".into(),
        ..Schema::default()
    };
    for def in doc.definitions {
        match def {
            TypeSystemDefinition::Schema(schema) => {
                if let Some(q) = &schema.node.query {
                    s.query = q.node.to_string();
                }
                if let Some(m) = &schema.node.mutation {
                    s.mutation = m.node.to_string();
                }
            }
            TypeSystemDefinition::Type(ty) => {
                let name = ty.node.name.node.to_string();
                let field_map =
                    |fields: &[Positioned<async_graphql_parser::types::FieldDefinition>]| {
                        fields
                            .iter()
                            .map(|f| (f.node.name.node.to_string(), f.node.ty.node.clone()))
                            .collect::<BTreeMap<_, _>>()
                    };
                // `type` and `extend type` merge.
                match &ty.node.kind {
                    TypeKind::Object(o) => {
                        let entry = s.types.entry(name).or_insert_with(|| Def::Object {
                            fields: BTreeMap::new(),
                            implements: BTreeSet::new(),
                        });
                        if let Def::Object { fields, implements } = entry {
                            fields.extend(field_map(&o.fields));
                            implements.extend(o.implements.iter().map(|i| i.node.to_string()));
                        }
                    }
                    TypeKind::Interface(i) => {
                        let entry = s.types.entry(name).or_insert_with(|| Def::Interface {
                            fields: BTreeMap::new(),
                            implements: BTreeSet::new(),
                        });
                        if let Def::Interface { fields, implements } = entry {
                            fields.extend(field_map(&i.fields));
                            implements.extend(i.implements.iter().map(|x| x.node.to_string()));
                        }
                    }
                    TypeKind::Union(u) => {
                        let entry = s.types.entry(name).or_insert_with(|| Def::Union {
                            members: BTreeSet::new(),
                        });
                        if let Def::Union { members } = entry {
                            members.extend(u.members.iter().map(|m| m.node.to_string()));
                        }
                    }
                    TypeKind::Scalar => {
                        s.types.entry(name).or_insert(Def::Scalar);
                    }
                    TypeKind::Enum(_) => {
                        s.types.entry(name).or_insert(Def::Enum);
                    }
                    TypeKind::InputObject(_) => {
                        s.types.entry(name).or_insert(Def::Input);
                    }
                }
            }
            TypeSystemDefinition::Directive(_) => {}
        }
    }
    Ok(s)
}

impl Subgraph {
    /// A subgraph with this SDL (as published: the host composes it, `_service { sdl }` returns
    /// it verbatim). An SDL that does not parse makes every request a GraphQL error.
    #[must_use]
    pub fn new(sdl: impl Into<String>) -> Self {
        let sdl = sdl.into();
        let schema = parse_schema(&sdl);
        Self {
            sdl,
            schema,
            roots: BTreeMap::new(),
            entities: BTreeMap::new(),
            fields: BTreeMap::new(),
            authorize: BTreeMap::new(),
            require_caller: false,
        }
    }

    /// Require a host-verified caller for every field — root fields, `_entities`, `_service` and
    /// every nested field. A request without one gets `null` + `UNAUTHENTICATED` everywhere. Use it
    /// when the subgraph has no anonymous data: its route is also reachable without the gateway.
    /// Auto-registration keeps working: the host's own deploy-time `{ _service { sdl } }` fetch
    /// carries a host-only provenance marker that [`serve`](Self::serve) recognises.
    #[must_use]
    pub fn require_caller(mut self) -> Self {
        self.require_caller = true;
        self
    }

    /// Resolve the root `Query.<field>`.
    #[must_use]
    pub fn query(
        mut self,
        field: &str,
        f: impl Fn(&Ctx, &Args) -> Result<Value> + 'static,
    ) -> Self {
        self.roots.insert(("query", field.to_string()), Box::new(f));
        self
    }

    /// Resolve the root `Mutation.<field>`.
    #[must_use]
    pub fn mutation(
        mut self,
        field: &str,
        f: impl Fn(&Ctx, &Args) -> Result<Value> + 'static,
    ) -> Self {
        self.roots
            .insert(("mutation", field.to_string()), Box::new(f));
        self
    }

    /// Resolve an entity of `type_name` from its representation (`{ "__typename", <key fields> }`)
    /// — what `_entities` calls, once per representation, in order.
    #[must_use]
    pub fn entity(
        mut self,
        type_name: &str,
        f: impl Fn(&Ctx, &Value) -> Result<Value> + 'static,
    ) -> Self {
        self.entities.insert(type_name.to_string(), Box::new(f));
        self
    }

    /// Compute `Type.field` from its parent object's JSON and the field's arguments (instead of
    /// reading it from the parent).
    #[must_use]
    pub fn field(
        mut self,
        type_name: &str,
        field: &str,
        f: impl Fn(&Ctx, &Value, &Args) -> Result<Value> + 'static,
    ) -> Self {
        self.fields
            .insert((type_name.to_string(), field.to_string()), Box::new(f));
        self
    }

    /// Require `criterion` (e.g. `"role(staff)"`, `"authenticated"`) for `target`: a field
    /// (`"User.email"`, `"Query.users"`, `"Query._entities"`) or a whole type (`"User"`), decided by
    /// the component's policy against the host-verified caller. A malformed criterion denies; a
    /// target the SDL does not declare fails every request.
    #[must_use]
    pub fn authorize(mut self, target: &str, criterion: &str) -> Self {
        let key = match target.split_once('.') {
            Some((t, f)) => (t.to_string(), Some(f.to_string())),
            None => (target.to_string(), None),
        };
        self.authorize.insert(key, criterion.to_string());
        self
    }

    /// Log (once) the entity types anyone can resolve: an `entity` resolver with no rule on its
    /// type (or an interface of it), on `Query._entities` or `Query`, and no `require_caller`.
    /// The route is reachable without the gateway, so such an entity is public data.
    fn warn_open_entities(&self, schema: &Schema) {
        let open = self.open_entities(schema);
        if !open.is_empty()
            && !WARNED_OPEN_ENTITIES.swap(true, std::sync::atomic::Ordering::Relaxed)
        {
            crate::log::warn(&format!(
                "subgraph: anyone who can reach this route can resolve {} through `_entities` (no \
                 `authorize` on the type, `Query._entities` or `Query`, and no `require_caller`)",
                open.join(", ")
            ));
        }
    }

    /// The entity types anyone can resolve through `_entities` (no rule on the type or an
    /// interface of it, on `Query._entities` or `Query`, and no `require_caller`).
    fn open_entities(&self, schema: &Schema) -> Vec<&str> {
        if self.require_caller {
            return Vec::new();
        }
        let ruled = |t: &str, f: Option<&str>| {
            self.authorize
                .contains_key(&(t.to_string(), f.map(str::to_string)))
        };
        if ruled(&schema.query, None) || ruled(&schema.query, Some("_entities")) {
            return Vec::new();
        }
        self.entities
            .keys()
            .map(String::as_str)
            .filter(|t| !ruled(t, None) && !schema.interfaces(t).iter().any(|i| ruled(i, None)))
            .collect()
    }

    /// The rules the schema cannot honour (each is a configuration error).
    fn misconfigured(&self, schema: &Schema) -> Vec<String> {
        let mut bad = Vec::new();
        for (t, f) in self.authorize.keys() {
            let known = match f.as_deref() {
                None => matches!(
                    schema.types.get(t),
                    Some(Def::Object { .. } | Def::Interface { .. })
                ),
                Some("_entities" | "_service") => *t == schema.query,
                Some(f) => schema.fields(t).is_some_and(|fs| fs.contains_key(f)),
            };
            if !known {
                bad.push(match f {
                    Some(f) => format!("authorize(\"{t}.{f}\"): the SDL declares no such field"),
                    None => format!("authorize(\"{t}\"): the SDL declares no such object type"),
                });
            }
        }
        bad
    }

    /// Execute the gateway's GraphQL request (`POST`, `Content-Type: application/json`,
    /// `{query, variables?, operationName?}`) and answer `{data, errors?}`.
    ///
    /// `_service { sdl }` is authorized like any `Query` field (`require_caller`, the `Query` type
    /// rule, a `Query._service` rule) — except for the HOST's deploy-time introspection: a request
    /// the host delivered carrying its `x-boatramp-trigger: subgraph-introspection` marker (a
    /// host-authority header no client or guest can set) may read `_service`, and only `_service`.
    #[must_use]
    pub fn serve(&self, ctx: &Ctx, req: &Request) -> Response {
        let json_body = req
            .header("content-type")
            .and_then(|ct| ct.split(';').next())
            .is_some_and(|ct| ct.trim().eq_ignore_ascii_case("application/json"));
        if !json_body {
            return Response::json(&json!({ "errors": [{ "message": "a GraphQL request is `Content-Type: application/json`" }] }))
                .with_status(415);
        }
        let body: Value = match serde_json::from_slice(req.body()) {
            Ok(v) => v,
            Err(e) => return bad_request(&format!("the body is not JSON: {e}")),
        };
        let Some(query) = body.get("query").and_then(Value::as_str) else {
            return bad_request("a GraphQL request has a `query` string");
        };
        let variables = body
            .get("variables")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        let op = body.get("operationName").and_then(Value::as_str);
        let introspection = crate::caller::host_trigger(req) == Some(HOST_INTROSPECTION_TRIGGER);
        Response::json(&self.run(ctx, query, &variables, op, introspection))
    }

    /// Execute `query` and return the GraphQL response object (`{data, errors?}`).
    #[must_use]
    pub fn execute(
        &self,
        ctx: &Ctx,
        query: &str,
        variables: &Map<String, Value>,
        operation_name: Option<&str>,
    ) -> Value {
        self.run(ctx, query, variables, operation_name, false)
    }

    /// [`execute`](Self::execute), with whether this is the host's own SDL introspection.
    fn run(
        &self,
        ctx: &Ctx,
        query: &str,
        variables: &Map<String, Value>,
        operation_name: Option<&str>,
        host_introspection: bool,
    ) -> Value {
        let only = |m: &str| json!({ "errors": [{ "message": m }] });
        let schema = match &self.schema {
            Ok(s) => s,
            Err(e) => {
                crate::log::error(&format!("subgraph SDL does not parse: {e}"));
                return only("the subgraph's schema does not parse");
            }
        };
        let bad = self.misconfigured(schema);
        if !bad.is_empty() {
            crate::log::error(&format!("subgraph misconfigured: {}", bad.join("; ")));
            return only("the subgraph is misconfigured");
        }
        self.warn_open_entities(schema);
        if text_nesting(query) > MAX_TEXT_NESTING {
            return only("the query is nested too deeply");
        }
        let doc = match async_graphql_parser::parse_query(query) {
            Ok(d) => d,
            Err(e) => return only(&e.to_string()),
        };
        if let Some(name) = fragment_cycle(&doc) {
            return only(&format!("fragment `{name}` spreads itself"));
        }
        let op = match (&doc.operations, operation_name) {
            (DocumentOperations::Single(op), _) => &op.node,
            (DocumentOperations::Multiple(map), Some(name)) => match map.get(&Name::new(name)) {
                Some(op) => &op.node,
                None => return only(&format!("unknown operation `{name}`")),
            },
            (DocumentOperations::Multiple(map), None) if map.len() == 1 => {
                &map.values().next().expect("one operation").node
            }
            (DocumentOperations::Multiple(_), None) => {
                return only("several operations: name one with `operationName`");
            }
        };
        let (root_type, kind) = match op.ty {
            OperationType::Query => (schema.query.as_str(), "query"),
            OperationType::Mutation => (schema.mutation.as_str(), "mutation"),
            OperationType::Subscription => {
                return only("subscriptions are not served by a subgraph");
            }
        };
        let mut x = Exec {
            sg: self,
            schema,
            ctx,
            doc: &doc,
            variables,
            errors: Vec::new(),
            fields_seen: 0,
            too_large: false,
            host_introspection,
        };
        let data = x.root(root_type, kind, &op.selection_set.node);
        if x.too_large {
            return only(&format!(
                "the query expands to more than {MAX_FIELDS} fields"
            ));
        }
        let mut out = Map::new();
        out.insert("data".into(), data.unwrap_or(Value::Null));
        if !x.errors.is_empty() {
            out.insert("errors".into(), Value::Array(x.errors));
        }
        Value::Object(out)
    }
}

fn bad_request(message: &str) -> Response {
    Response::json(&json!({ "errors": [{ "message": message }] })).with_status(400)
}

/// The deepest bracket nesting of `text` outside strings and comments (a parse-free guard against
/// a recursive-descent stack overflow).
fn text_nesting(text: &str) -> usize {
    let (mut depth, mut max) = (0usize, 0usize);
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '#' => {
                for c in chars.by_ref() {
                    if c == '\n' {
                        break;
                    }
                }
            }
            '"' => {
                let mut escaped = false;
                for c in chars.by_ref() {
                    if escaped {
                        escaped = false;
                    } else if c == '\\' {
                        escaped = true;
                    } else if c == '"' {
                        break;
                    }
                }
            }
            '{' | '[' | '(' => {
                depth += 1;
                max = max.max(depth);
            }
            '}' | ']' | ')' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    max
}

/// A fragment that (transitively) spreads itself, if any (invalid GraphQL, and a fan-out bomb).
fn fragment_cycle(doc: &ExecutableDocument) -> Option<String> {
    fn spreads(set: &SelectionSet, out: &mut Vec<String>) {
        for item in &set.items {
            match &item.node {
                Selection::Field(f) => spreads(&f.node.selection_set.node, out),
                Selection::InlineFragment(i) => spreads(&i.node.selection_set.node, out),
                Selection::FragmentSpread(s) => out.push(s.node.fragment_name.node.to_string()),
            }
        }
    }
    let edges: BTreeMap<String, Vec<String>> = doc
        .fragments
        .iter()
        .map(|(name, def)| {
            let mut out = Vec::new();
            spreads(&def.node.selection_set.node, &mut out);
            (name.to_string(), out)
        })
        .collect();
    // 0 = unvisited, 1 = on the stack, 2 = done.
    fn visit(
        n: &str,
        edges: &BTreeMap<String, Vec<String>>,
        state: &mut BTreeMap<String, u8>,
    ) -> bool {
        match state.get(n) {
            Some(1) => return true,
            Some(2) => return false,
            _ => {}
        }
        state.insert(n.to_string(), 1);
        for m in edges.get(n).into_iter().flatten() {
            if visit(m, edges, state) {
                return true;
            }
        }
        state.insert(n.to_string(), 2);
        false
    }
    let mut state = BTreeMap::new();
    edges.keys().find(|n| visit(n, &edges, &mut state)).cloned()
}

/// A non-null field resolved to `null`: the null propagates to the nearest nullable parent.
struct Bubble;

struct Exec<'a> {
    sg: &'a Subgraph,
    schema: &'a Schema,
    ctx: &'a Ctx,
    doc: &'a ExecutableDocument,
    variables: &'a Map<String, Value>,
    errors: Vec<Value>,
    fields_seen: usize,
    too_large: bool,
    /// The host's deploy-time `{ _service { sdl } }` fetch (see [`Subgraph::serve`]).
    host_introspection: bool,
}

/// A response path: field keys and list indexes.
type Path = Vec<Value>;

/// The innermost named type of `ty`.
fn named(ty: &Type) -> &str {
    match &ty.base {
        BaseType::Named(n) => n.as_str(),
        BaseType::List(inner) => named(inner),
    }
}

impl<'a> Exec<'a> {
    /// Why `field`'s selection does not fit its declared type (checked before anything resolves —
    /// GraphQL validation): a composite type needs a selection, a leaf type has none.
    fn shape_error(&self, ty: &Type, field: &Field) -> Option<String> {
        let name = named(ty);
        let selected = !field.selection_set.node.items.is_empty();
        let leaf = BUILTIN_SCALARS.contains(&name)
            || matches!(self.schema.types.get(name), Some(Def::Scalar | Def::Enum));
        let composite = matches!(
            self.schema.types.get(name),
            Some(Def::Object { .. } | Def::Interface { .. } | Def::Union { .. })
        );
        if leaf && selected {
            Some(format!(
                "field \"{}\" of type `{name}` has no subfields",
                field.name.node
            ))
        } else if composite && !selected {
            Some(format!(
                "field \"{}\" of type `{name}` must have a selection of subfields",
                field.name.node
            ))
        } else if !leaf && !composite {
            Some(format!(
                "the subgraph's schema does not declare the output type `{name}`"
            ))
        } else {
            None
        }
    }

    fn error(&mut self, message: &str, path: &Path, code: Option<&str>) {
        let mut e = Map::new();
        e.insert("message".into(), message.into());
        e.insert("path".into(), Value::Array(path.clone()));
        if let Some(c) = code {
            e.insert("extensions".into(), json!({ "code": c }));
        }
        self.errors.push(Value::Object(e));
    }

    fn resolver_error(&mut self, e: Error, path: &Path) {
        match e {
            Error::Http { message, .. } => self.error(&message, path, None),
            other => {
                crate::log::error(&format!("subgraph resolver failed: {other}"));
                self.error("internal error", path, None);
            }
        }
    }

    fn value_of(&self, v: &async_graphql_value::Value) -> Value {
        v.clone()
            .into_const_with(|var| {
                Ok::<_, std::convert::Infallible>(
                    self.variables
                        .get(var.as_str())
                        .cloned()
                        .and_then(|j| ConstValue::from_json(j).ok())
                        .unwrap_or(ConstValue::Null),
                )
            })
            .unwrap_or(ConstValue::Null)
            .into_json()
            .unwrap_or(Value::Null)
    }

    fn args(&self, field: &Field) -> Args {
        field
            .arguments
            .iter()
            .map(|(name, value)| (name.node.to_string(), self.value_of(&value.node)))
            .collect()
    }

    /// Whether `@skip(if:)` / `@include(if:)` drop this selection.
    fn skipped(&self, directives: &[Positioned<Directive>]) -> bool {
        directives.iter().any(|d| {
            let name = d.node.name.node.as_str();
            if name != "skip" && name != "include" {
                return false;
            }
            let cond = d
                .node
                .get_argument("if")
                .is_some_and(|v| self.value_of(&v.node) == Value::Bool(true));
            (name == "skip" && cond) || (name == "include" && !cond)
        })
    }

    /// THE authorization check — every resolution path calls it (and nothing else decides):
    /// `require_caller`, the type rule of `type_name` and of its interfaces, and — for a field —
    /// the field rule on the type and on its interfaces. `Some(code)` denies.
    fn check(&self, type_name: &str, field: Option<&str>) -> Option<&'static str> {
        let code = || {
            Some(if self.ctx.caller().is_none() {
                "UNAUTHENTICATED"
            } else {
                "FORBIDDEN"
            })
        };
        if self.sg.require_caller && self.ctx.caller().is_none() {
            return code();
        }
        let mut owners = vec![type_name];
        owners.extend(self.schema.interfaces(type_name));
        for owner in owners {
            let mut keys = vec![(owner.to_string(), None)];
            if let Some(f) = field {
                keys.push((owner.to_string(), Some(f.to_string())));
            }
            for key in keys {
                if let Some(c) = self.sg.authorize.get(&key)
                    && !self.ctx.can(c)
                {
                    return code();
                }
            }
        }
        None
    }

    /// `_service`'s check: the host's own introspection reads it; anyone else passes the same
    /// rules as every `Query` field.
    fn check_service(&self, root_type: &str) -> Option<&'static str> {
        if self.host_introspection {
            return None;
        }
        self.check(root_type, Some("_service"))
    }

    /// Whether a fragment on `condition` applies to an object of `type_name`: the same type, or an
    /// interface / union `type_name` belongs to.
    fn applies(&self, condition: &str, type_name: &str) -> bool {
        condition == type_name || self.schema.is_possible(condition, type_name)
    }

    /// The flattened fields of `set` for an object of `type_name` (fragments applied), counting
    /// toward the request's field budget.
    fn collect(&mut self, type_name: &str, set: &'a SelectionSet, out: &mut Vec<&'a Field>) {
        self.collect_in(type_name, set, out, 0);
    }

    fn collect_in(
        &mut self,
        type_name: &str,
        set: &'a SelectionSet,
        out: &mut Vec<&'a Field>,
        depth: usize,
    ) {
        if depth > MAX_DEPTH || self.too_large {
            return;
        }
        for item in &set.items {
            if self.skipped(item.node.directives()) {
                continue;
            }
            match &item.node {
                Selection::Field(f) => {
                    self.fields_seen += 1;
                    if self.fields_seen > MAX_FIELDS {
                        self.too_large = true;
                        return;
                    }
                    out.push(&f.node);
                }
                Selection::InlineFragment(frag) => {
                    let applies = frag
                        .node
                        .type_condition
                        .as_ref()
                        .is_none_or(|c| self.applies(c.node.on.node.as_str(), type_name));
                    if applies {
                        self.collect_in(type_name, &frag.node.selection_set.node, out, depth + 1);
                    }
                }
                Selection::FragmentSpread(spread) => {
                    let doc: &'a ExecutableDocument = self.doc;
                    if let Some(def) = doc.fragments.get(&spread.node.fragment_name.node)
                        && self.applies(def.node.type_condition.node.on.node.as_str(), type_name)
                    {
                        self.collect_in(type_name, &def.node.selection_set.node, out, depth + 1);
                    }
                }
            }
        }
    }

    fn root(
        &mut self,
        root_type: &str,
        kind: &'static str,
        set: &'a SelectionSet,
    ) -> Option<Value> {
        let mut fields = Vec::new();
        self.collect(root_type, set, &mut fields);
        let mut data = Map::new();
        for field in fields {
            if self.too_large {
                return None;
            }
            let key = field.response_key().node.to_string();
            let name = field.name.node.as_str();
            let path: Path = vec![key.clone().into()];
            let value = match name {
                "__typename" => Ok(Value::String(root_type.to_string())),
                "_service" | "_entities" if kind == "query" => {
                    let denied = if name == "_service" {
                        self.check_service(root_type)
                    } else {
                        self.check(root_type, Some(name))
                    };
                    if let Some(code) = denied {
                        self.error("not authorized", &path, Some(code));
                        Ok(Value::Null)
                    } else if name == "_service" {
                        let svc = json!({ "sdl": self.sg.sdl });
                        self.service(&svc, &field.selection_set.node, &path)
                    } else {
                        self.entities(field, &path)
                    }
                }
                _ => self.root_field(root_type, kind, field, &path),
            };
            match value {
                Ok(v) => {
                    data.insert(key, v);
                }
                // A non-null root field bubbles to `data: null`.
                Err(Bubble) => return None,
            }
        }
        Some(Value::Object(data))
    }

    /// `_service { sdl }` (the federation spec's `_Service`, not a type of the subgraph's SDL).
    fn service(
        &mut self,
        svc: &Value,
        set: &'a SelectionSet,
        path: &Path,
    ) -> std::result::Result<Value, Bubble> {
        let mut fields = Vec::new();
        self.collect("_Service", set, &mut fields);
        let mut out = Map::new();
        for f in fields {
            let key = f.response_key().node.to_string();
            match f.name.node.as_str() {
                "sdl" => out.insert(key, svc["sdl"].clone()),
                "__typename" => out.insert(key, "_Service".into()),
                other => {
                    let mut p = path.clone();
                    p.push(key.clone().into());
                    self.error(
                        &format!("Cannot query field \"{other}\" on type \"_Service\""),
                        &p,
                        None,
                    );
                    out.insert(key, Value::Null)
                }
            };
        }
        Ok(Value::Object(out))
    }

    fn root_field(
        &mut self,
        root_type: &str,
        kind: &'static str,
        field: &'a Field,
        path: &Path,
    ) -> std::result::Result<Value, Bubble> {
        let name = field.name.node.as_str();
        let Some(ty) = self
            .schema
            .fields(root_type)
            .and_then(|f| f.get(name))
            .cloned()
        else {
            self.error(
                &format!("Cannot query field \"{name}\" on type \"{root_type}\""),
                path,
                None,
            );
            return Ok(Value::Null);
        };
        if let Some(why) = self.shape_error(&ty, field) {
            self.error(&why, path, None);
            return self.complete(Value::Null, &ty, field, path, true);
        }
        if let Some(code) = self.check(root_type, Some(name)) {
            self.error("not authorized", path, Some(code));
            return self.complete(Value::Null, &ty, field, path, true);
        }
        let args = self.args(field);
        let sg: &'a Subgraph = self.sg;
        let resolved = match sg.roots.get(&(kind, name.to_string())) {
            Some(f) => f(self.ctx, &args),
            None => Err(Error::http(
                400,
                format!("no resolver for {root_type}.{name}"),
            )),
        };
        match resolved {
            Ok(v) => self.complete(v, &ty, field, path, false),
            Err(e) => {
                self.resolver_error(e, path);
                self.complete(Value::Null, &ty, field, path, true)
            }
        }
    }

    fn entities(&mut self, field: &'a Field, path: &Path) -> std::result::Result<Value, Bubble> {
        let args = self.args(field);
        let reprs = args
            .get("representations")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        if reprs.len() > MAX_REPRESENTATIONS {
            self.error(
                &format!("at most {MAX_REPRESENTATIONS} representations per `_entities` fetch"),
                path,
                None,
            );
            return Ok(Value::Null);
        }
        let mut out = Vec::with_capacity(reprs.len());
        for (i, repr) in reprs.iter().enumerate() {
            let mut p = path.clone();
            p.push(i.into());
            let Some(type_name) = repr.get("__typename").and_then(Value::as_str) else {
                self.error("a representation has no `__typename`", &p, None);
                out.push(Value::Null);
                continue;
            };
            if !matches!(self.schema.types.get(type_name), Some(Def::Object { .. })) {
                self.error(
                    &format!("`{type_name}` is not an object type of this subgraph"),
                    &p,
                    None,
                );
                out.push(Value::Null);
                continue;
            }
            // The type rule guards the entity resolver itself.
            if let Some(code) = self.check(type_name, None) {
                self.error("not authorized", &p, Some(code));
                out.push(Value::Null);
                continue;
            }
            let sg: &'a Subgraph = self.sg;
            let resolved = match sg.entities.get(type_name) {
                Some(f) => f(self.ctx, repr),
                None => Err(Error::http(
                    400,
                    format!("no entity resolver for {type_name}"),
                )),
            };
            let v = match resolved {
                Ok(Value::Null) => Value::Null,
                Ok(v) => self
                    .object(type_name, &v, &field.selection_set.node, &p)
                    .unwrap_or(Value::Null),
                Err(e) => {
                    self.resolver_error(e, &p);
                    Value::Null
                }
            };
            out.push(v);
        }
        Ok(Value::Array(out))
    }

    /// Complete `value` for `ty` with `field`'s selection. `errored`: a null here is already
    /// reported.
    fn complete(
        &mut self,
        value: Value,
        ty: &Type,
        field: &'a Field,
        path: &Path,
        errored: bool,
    ) -> std::result::Result<Value, Bubble> {
        let fail = |x: &mut Self, msg: &str| {
            x.error(msg, path, None);
            if ty.nullable {
                Ok(Value::Null)
            } else {
                Err(Bubble)
            }
        };
        if value.is_null() {
            if !ty.nullable {
                if !errored {
                    self.error(
                        &format!("non-null field `{}` resolved to null", field.name.node),
                        path,
                        None,
                    );
                }
                return Err(Bubble);
            }
            return Ok(Value::Null);
        }
        match &ty.base {
            BaseType::List(inner) => {
                let Value::Array(items) = value else {
                    return fail(self, "expected a list");
                };
                let mut out = Vec::with_capacity(items.len());
                for (i, item) in items.into_iter().enumerate() {
                    let mut p = path.clone();
                    p.push(i.into());
                    match self.complete(item, inner, field, &p, false) {
                        Ok(v) => out.push(v),
                        Err(Bubble) => {
                            return if ty.nullable {
                                Ok(Value::Null)
                            } else {
                                Err(Bubble)
                            };
                        }
                    }
                }
                Ok(Value::Array(out))
            }
            BaseType::Named(name) => {
                let name = name.as_str();
                let selected = !field.selection_set.node.items.is_empty();
                let def = self.schema.types.get(name);
                let builtin = BUILTIN_SCALARS.contains(&name);
                match def {
                    _ if builtin => {
                        if selected {
                            return fail(
                                self,
                                &format!("field of scalar type `{name}` has no subfields"),
                            );
                        }
                        if value.is_object() || value.is_array() {
                            return fail(self, &format!("expected a `{name}`"));
                        }
                        Ok(value)
                    }
                    Some(Def::Scalar) => {
                        if selected {
                            return fail(
                                self,
                                &format!("field of scalar type `{name}` has no subfields"),
                            );
                        }
                        Ok(value)
                    }
                    Some(Def::Enum) => {
                        if selected || !value.is_string() {
                            return fail(self, &format!("expected a `{name}` value"));
                        }
                        Ok(value)
                    }
                    Some(Def::Object { .. } | Def::Interface { .. } | Def::Union { .. }) => {
                        if !selected {
                            return fail(
                                self,
                                &format!(
                                    "field of type `{name}` must have a selection of subfields"
                                ),
                            );
                        }
                        if !value.is_object() {
                            return fail(self, &format!("expected a `{name}` object"));
                        }
                        // The concrete type: the declared one, or — for an interface / union only —
                        // the value's `__typename` when it names one of its possible types.
                        let concrete = match def {
                            Some(Def::Object { .. }) => name.to_string(),
                            _ => match value.get("__typename").and_then(Value::as_str) {
                                Some(t) if self.schema.is_possible(name, t) => t.to_string(),
                                _ => {
                                    return fail(
                                        self,
                                        &format!(
                                            "a `{name}` value must name one of its possible types in `__typename`"
                                        ),
                                    );
                                }
                            },
                        };
                        match self.object(&concrete, &value, &field.selection_set.node, path) {
                            Ok(v) => Ok(v),
                            Err(Bubble) if ty.nullable => Ok(Value::Null),
                            Err(Bubble) => Err(Bubble),
                        }
                    }
                    Some(Def::Input) | None => fail(
                        self,
                        &format!("the subgraph's schema does not declare the output type `{name}`"),
                    ),
                }
            }
        }
    }

    /// Project the object `value` of the object type `type_name` onto `set`.
    fn object(
        &mut self,
        type_name: &str,
        value: &Value,
        set: &'a SelectionSet,
        path: &Path,
    ) -> std::result::Result<Value, Bubble> {
        if path.len() > MAX_DEPTH * 2 {
            self.error("the query is nested too deeply", path, None);
            return Err(Bubble);
        }
        // The type rule guards every object of the type.
        if let Some(code) = self.check(type_name, None) {
            self.error("not authorized", path, Some(code));
            return Err(Bubble);
        }
        let mut fields = Vec::new();
        self.collect(type_name, set, &mut fields);
        let mut out = Map::new();
        for field in fields {
            if self.too_large {
                return Err(Bubble);
            }
            let key = field.response_key().node.to_string();
            let name = field.name.node.as_str();
            let mut p = path.clone();
            p.push(key.clone().into());
            if name == "__typename" {
                out.insert(key, type_name.to_string().into());
                continue;
            }
            let Some(ty) = self
                .schema
                .fields(type_name)
                .and_then(|f| f.get(name))
                .cloned()
            else {
                self.error(
                    &format!("Cannot query field \"{name}\" on type \"{type_name}\""),
                    &p,
                    None,
                );
                out.insert(key, Value::Null);
                continue;
            };
            let completed = if let Some(why) = self.shape_error(&ty, field) {
                self.error(&why, &p, None);
                self.complete(Value::Null, &ty, field, &p, true)
            } else if let Some(code) = self.check(type_name, Some(name)) {
                self.error("not authorized", &p, Some(code));
                self.complete(Value::Null, &ty, field, &p, true)
            } else {
                let sg: &'a Subgraph = self.sg;
                let resolved = match sg.fields.get(&(type_name.to_string(), name.to_string())) {
                    Some(f) => f(self.ctx, value, &self.args(field)),
                    None => Ok(value.get(name).cloned().unwrap_or(Value::Null)),
                };
                match resolved {
                    Ok(v) => self.complete(v, &ty, field, &p, false),
                    Err(e) => {
                        self.resolver_error(e, &p);
                        self.complete(Value::Null, &ty, field, &p, true)
                    }
                }
            };
            match completed {
                Ok(v) => {
                    out.insert(key, v);
                }
                Err(Bubble) => return Err(Bubble),
            }
        }
        Ok(Value::Object(out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::caller::{Caller, IssuerTrust, Lane};

    const SDL: &str = r#"
        extend schema @link(url: "https://specs.apollo.dev/federation/v2.3", import: ["@key"])
        type Query { users: [User] me: User! node: Node pet: Pet }
        interface Node { id: ID! secret: String }
        type User implements Node @key(fields: "id") { id: ID! name: String email: String secret: String reviews: [Review] }
        type Note implements Node { id: ID! secret: String email: String }
        type Review { body: String! }
        union Pet = User | Note
    "#;

    fn sg() -> Subgraph {
        Subgraph::new(SDL)
            .query("users", |_, _| {
                Ok(json!([
                    { "id": "1", "name": "Alice", "email": "a@x", "passwordHash": "h" },
                    { "id": "2", "name": "Bob" }
                ]))
            })
            .query("me", |_, _| Ok(Value::Null))
            .query("node", |_, _| Ok(json!({ "__typename": "Note", "id": "n", "secret": "s" })))
            .entity("User", |_, repr| Ok(json!({ "id": repr["id"], "name": "Ent" })))
            .field("User", "reviews", |_, parent, _| {
                Ok(json!([{ "body": format!("review for {}", parent["id"].as_str().unwrap_or("")) }]))
            })
            .authorize("User.email", "role(staff)")
            .authorize("Node.secret", "role(staff)")
    }

    fn staff() -> Ctx {
        let mut m = Map::new();
        m.insert("role".into(), "staff".into());
        Ctx::for_test(Some(
            Caller::new(m, Lane::Http).with_issuer_trust(IssuerTrust::Single),
        ))
    }

    fn run(sg: &Subgraph, ctx: &Ctx, q: &str) -> Value {
        sg.execute(ctx, q, &Map::new(), None)
    }

    #[test]
    fn root_fields_entities_and_service() {
        let ctx = Ctx::for_test(None);
        let r = run(&sg(), &ctx, "{ users { id who: name __typename } }");
        assert_eq!(
            r,
            json!({ "data": { "users": [
                { "id": "1", "who": "Alice", "__typename": "User" },
                { "id": "2", "who": "Bob", "__typename": "User" }
            ] } })
        );
        let vars = json!({ "r": [{ "__typename": "User", "id": "7" }] });
        let r = sg().execute(
            &ctx,
            "query($r: [_Any!]!) { _entities(representations: $r) { ... on User { id reviews { body } } } }",
            vars.as_object().unwrap(),
            None,
        );
        assert_eq!(
            r,
            json!({ "data": { "_entities": [{ "id": "7", "reviews": [{ "body": "review for 7" }] }] } })
        );
        let r = run(&sg(), &ctx, "{ _service { sdl } }");
        assert_eq!(r["data"]["_service"]["sdl"], SDL);
    }

    #[test]
    fn field_authorization_uses_the_policy_and_the_host_verified_caller() {
        let anon = run(&sg(), &Ctx::for_test(None), "{ users { id email } }");
        assert_eq!(anon["data"]["users"][0]["email"], Value::Null);
        assert_eq!(anon["errors"][0]["extensions"]["code"], "UNAUTHENTICATED");
        assert_eq!(anon["errors"][0]["path"], json!(["users", 0, "email"]));
        let r = run(&sg(), &staff(), "{ users { id email } }");
        assert_eq!(r["data"]["users"][0]["email"], "a@x");
        assert!(r.get("errors").is_none(), "{r}");
    }

    /// The review's H1: a composite field without a selection never returns the resolver's raw
    /// JSON (no authorize bypass, no undeclared keys); a scalar never returns an object.
    #[test]
    fn composite_fields_need_a_selection_and_undeclared_keys_never_leak() {
        let r = run(&sg(), &Ctx::for_test(None), "{ users }");
        assert_eq!(r["data"]["users"], Value::Null, "{r}");
        assert!(!r.to_string().contains("a@x") && !r.to_string().contains("passwordHash"));
        let leaky = Subgraph::new(SDL).query("users", |_, _| {
            Ok(json!([{ "id": "1", "name": { "secret": 1 } }]))
        });
        let r = run(&leaky, &Ctx::for_test(None), "{ users { id name } }");
        assert_eq!(r["data"]["users"][0]["name"], Value::Null, "{r}");
        let r = run(&sg(), &Ctx::for_test(None), "{ users { id name { x } } }");
        assert!(
            r["errors"][0]["message"]
                .as_str()
                .unwrap()
                .contains("no subfields")
        );
    }

    /// The review's M1: a value's `__typename` picks the concrete type only among an abstract
    /// type's possible types, and an interface's rules apply to its implementations.
    #[test]
    fn typename_cannot_dodge_a_rule() {
        let lying = Subgraph::new(SDL)
            .query("users", |_, _| {
                Ok(json!([{ "__typename": "Note", "id": "1", "email": "a@x" }]))
            })
            .authorize("User.email", "role(staff)");
        let r = run(&lying, &Ctx::for_test(None), "{ users { email } }");
        assert_eq!(r["data"]["users"][0]["email"], Value::Null, "{r}");
        // `Node.secret` guards `Note.secret` too.
        let r = run(
            &sg(),
            &Ctx::for_test(None),
            "{ node { id ... on Note { secret } } }",
        );
        assert_eq!(r["data"]["node"]["secret"], Value::Null, "{r}");
        assert_eq!(r["data"]["node"]["id"], "n");
        // An abstract value naming a type that is not one of its possible types is refused.
        let bad = Subgraph::new(SDL).query("pet", |_, _| {
            Ok(json!({ "__typename": "Review", "body": "x" }))
        });
        assert_eq!(
            run(&bad, &Ctx::for_test(None), "{ pet { __typename } }")["data"]["pet"],
            Value::Null
        );
    }

    /// The review's M2: a rule the schema cannot honour fails every request; `_entities` and type
    /// rules are honoured.
    #[test]
    fn misconfigured_or_type_level_rules_fail_closed() {
        for target in ["User.mail", "Usr", "User"] {
            let g = sg().authorize(target, "role(staff)");
            let r = run(&g, &Ctx::for_test(None), "{ users { id } }");
            if target == "User" {
                // A valid type rule: every User is refused to an anonymous caller.
                assert_eq!(r["data"]["users"], json!([Value::Null, Value::Null]), "{r}");
            } else {
                assert_eq!(
                    r["errors"][0]["message"], "the subgraph is misconfigured",
                    "{target}"
                );
            }
        }
        let g = sg().authorize("Query._entities", "authenticated");
        let vars = json!({ "r": [{ "__typename": "User", "id": "7" }] });
        let r = g.execute(
            &Ctx::for_test(None),
            "query($r: [_Any!]!) { _entities(representations: $r) { ... on User { id } } }",
            vars.as_object().unwrap(),
            None,
        );
        assert_eq!(r["data"]["_entities"], Value::Null, "{r}");
        // A type rule guards the entity resolver.
        let g = sg().authorize("User", "role(staff)");
        let r = g.execute(
            &Ctx::for_test(None),
            "query($r: [_Any!]!) { _entities(representations: $r) { ... on User { id } } }",
            vars.as_object().unwrap(),
            None,
        );
        assert_eq!(r["data"]["_entities"], json!([Value::Null]), "{r}");
    }

    /// The review's M3 / L5: fragment cycles and fan-out bombs end as errors, fast.
    #[test]
    fn query_size_is_bounded() {
        let ctx = Ctx::for_test(None);
        let r = run(
            &sg(),
            &ctx,
            "query { users { ...A } } fragment A on User { id ...A }",
        );
        assert!(
            r["errors"][0]["message"]
                .as_str()
                .unwrap()
                .contains("spreads itself"),
            "{r}"
        );
        let mut q = String::from("query { ...F0 }");
        for i in 0..30 {
            q.push_str(&format!(
                " fragment F{i} on Query {{ ...F{} ...F{} }}",
                i + 1,
                i + 1
            ));
        }
        q.push_str(" fragment F30 on Query { users { id } }");
        let started = std::time::Instant::now();
        let r = run(&sg(), &ctx, &q);
        assert!(
            r["errors"][0]["message"]
                .as_str()
                .unwrap()
                .contains("more than"),
            "{r}"
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        let deep = format!("{}{}", "{ users ".repeat(300), "}".repeat(300));
        assert!(
            run(&sg(), &ctx, &deep)["errors"][0]["message"]
                .as_str()
                .unwrap()
                .contains("too deeply")
        );
        let many: Vec<Value> = (0..1001)
            .map(|i| json!({ "__typename": "User", "id": i.to_string() }))
            .collect();
        let vars = json!({ "r": many });
        let r = sg().execute(
            &ctx,
            "query($r: [_Any!]!) { _entities(representations: $r) { ... on User { id } } }",
            vars.as_object().unwrap(),
            None,
        );
        assert!(
            r["errors"][0]["message"]
                .as_str()
                .unwrap()
                .contains("at most 1000")
        );
    }

    #[test]
    fn non_null_propagates_and_internal_errors_stay_private() {
        let r = run(&sg(), &Ctx::for_test(None), "{ me { id } }");
        assert_eq!(r["data"], Value::Null);
        let failing =
            Subgraph::new(SDL).query("users", |_, _| Err(Error::internal("password=hunter2")));
        let r = run(&failing, &Ctx::for_test(None), "{ users { id } }");
        assert_eq!(r["errors"][0]["message"], "internal error");
        assert!(!r.to_string().contains("hunter2"));
        let r = sg().execute(
            &Ctx::for_test(None),
            "query($s: Boolean!) { users { id name @skip(if: $s) } }",
            json!({ "s": true }).as_object().unwrap(),
            None,
        );
        assert_eq!(r["data"]["users"][0], json!({ "id": "1" }));
    }

    #[test]
    fn serve_requires_json() {
        let ctx = Ctx::for_test(None);
        let req = Request::new("POST", "/").with_body(br#"{"query":"{ users { id } }"}"#.to_vec());
        assert_eq!(
            sg().serve(&ctx, &req.clone().with_header("content-type", "text/plain"))
                .status(),
            415
        );
        let ok = sg().serve(
            &ctx,
            &req.with_header("content-type", "application/json; charset=utf-8"),
        );
        assert_eq!(ok.status(), 200);
    }

    /// Every rule target `misconfigured` accepts × every path that can reach the data it guards:
    /// an anonymous caller gets `null` (+ an error), a staff caller gets the data. (The review's
    /// H1 — a `Query` / `Mutation` type rule that was accepted but never consulted — is rows 5–6.)
    #[test]
    fn every_accepted_rule_target_guards_every_path() {
        const SDL2: &str = r#"
            type Query { users: [User] node: Node secretCount: Int }
            type Mutation { wipe: Boolean }
            interface Node { id: ID! secret: String }
            type User implements Node @key(fields: "id") { id: ID! email: String secret: String }
        "#;
        let base = || {
            Subgraph::new(SDL2)
                .query("users", |_, _| {
                    Ok(json!([{ "id": "1", "email": "e", "secret": "s" }]))
                })
                .query("node", |_, _| {
                    Ok(json!({ "__typename": "User", "id": "1", "email": "e", "secret": "s" }))
                })
                .query("secretCount", |_, _| Ok(json!(42)))
                .mutation("wipe", |_, _| Ok(json!(true)))
                .entity("User", |_, r| {
                    Ok(json!({ "id": r["id"], "email": "e", "secret": "s" }))
                })
        };
        let ents = "query($r: [_Any!]!) { _entities(representations: $r) { ... on User { id email secret } } }";
        // (target, [(query, pointer to the guarded value)])
        let cases: &[(&str, &[(&str, &str)])] = &[
            (
                "User",
                &[
                    ("{ users { id } }", "/data/users/0"),
                    (ents, "/data/_entities/0"),
                    ("{ node { id } }", "/data/node"),
                ],
            ),
            (
                "Node",
                &[
                    ("{ users { id } }", "/data/users/0"),
                    (ents, "/data/_entities/0"),
                    ("{ node { ... on Node { id } } }", "/data/node"),
                ],
            ),
            (
                "User.email",
                &[
                    ("{ users { email } }", "/data/users/0/email"),
                    (ents, "/data/_entities/0/email"),
                    ("{ node { ... on User { email } } }", "/data/node/email"),
                ],
            ),
            (
                "Node.secret",
                &[
                    ("{ users { secret } }", "/data/users/0/secret"),
                    (ents, "/data/_entities/0/secret"),
                    ("{ node { ... on Node { secret } } }", "/data/node/secret"),
                ],
            ),
            (
                "Query",
                &[
                    ("{ secretCount }", "/data/secretCount"),
                    ("{ users { id } }", "/data/users"),
                    (ents, "/data/_entities"),
                    ("{ _service { sdl } }", "/data/_service"),
                ],
            ),
            ("Mutation", &[("mutation { wipe }", "/data/wipe")]),
            (
                "Query.secretCount",
                &[("{ secretCount }", "/data/secretCount")],
            ),
            ("Mutation.wipe", &[("mutation { wipe }", "/data/wipe")]),
            ("Query._entities", &[(ents, "/data/_entities")]),
            (
                "Query._service",
                &[("{ _service { sdl } }", "/data/_service")],
            ),
        ];
        let vars = json!({ "r": [{ "__typename": "User", "id": "1" }] });
        for (target, probes) in cases {
            let sg = base().authorize(target, "role(staff)");
            for (q, ptr) in *probes {
                let anon = sg.execute(&Ctx::for_test(None), q, vars.as_object().unwrap(), None);
                assert_eq!(
                    anon.pointer(ptr),
                    Some(&Value::Null),
                    "{target} anon {q}: {anon}"
                );
                assert!(anon.get("errors").is_some(), "{target} {q}: {anon}");
                let ok = sg.execute(&staff(), q, vars.as_object().unwrap(), None);
                assert!(
                    ok.pointer(ptr).is_some_and(|v| !v.is_null()),
                    "{target} staff {q}: {ok}"
                );
            }
        }
        // `require_caller` guards everything, `_service` included.
        let sg = base().require_caller();
        for (q, ptr) in [
            ("{ secretCount }", "/data/secretCount"),
            ("mutation { wipe }", "/data/wipe"),
            (ents, "/data/_entities"),
            ("{ _service { sdl } }", "/data/_service"),
        ] {
            let anon = sg.execute(&Ctx::for_test(None), q, vars.as_object().unwrap(), None);
            assert_eq!(anon.pointer(ptr), Some(&Value::Null), "{q}: {anon}");
        }
    }

    /// The review's L1: the host's own deploy-time SDL fetch (a host-delivered request carrying
    /// the host-only `x-boatramp-trigger: subgraph-introspection`) reads `_service` under
    /// `require_caller` and `Query` rules — and only `_service`; nothing else gets that pass.
    #[test]
    fn only_the_hosts_introspection_reads_a_guarded_service() {
        let sg = Subgraph::new(SDL)
            .query("users", |_, _| Ok(json!([{ "id": "1", "name": "n" }])))
            .authorize("Query", "role(staff)")
            .require_caller();
        let post = |q: &str| {
            Request::new("POST", "/")
                .with_header("content-type", "application/json")
                .with_body(json!({ "query": q }).to_string().into_bytes())
        };
        let anon = Ctx::for_test(None);
        let body = |r: Response| -> Value { serde_json::from_slice(r.body()).unwrap() };
        let marked = |q: &str, value: &str| {
            post(q)
                .with_header(crate::caller::TRIGGER_HEADER, value)
                .delivered_by_host()
        };
        // The host's introspection: served.
        let r = body(sg.serve(
            &anon,
            &marked("{ _service { sdl } }", "subgraph-introspection"),
        ));
        assert_eq!(r["data"]["_service"]["sdl"], SDL, "{r}");
        // ...but it opens `_service` only.
        let r = body(sg.serve(
            &anon,
            &marked(
                "{ _service { sdl } users { id } }",
                "subgraph-introspection",
            ),
        ));
        assert_eq!(r["data"]["_service"]["sdl"], SDL, "{r}");
        assert_eq!(r["data"]["users"], Value::Null, "{r}");
        // Not the host's introspection: denied.
        let not_host = post("{ _service { sdl } }")
            .with_header(crate::caller::TRIGGER_HEADER, "subgraph-introspection");
        for (what, req) in [
            ("an app-built request carrying the marker", not_host),
            (
                "a host request without the marker",
                post("{ _service { sdl } }").delivered_by_host(),
            ),
            ("another trigger", marked("{ _service { sdl } }", "cron")),
            (
                "a repeated marker",
                post("{ _service { sdl } }")
                    .with_header(crate::caller::TRIGGER_HEADER, "subgraph-introspection")
                    .with_header(crate::caller::TRIGGER_HEADER, "subgraph-introspection")
                    .delivered_by_host(),
            ),
        ] {
            let r = body(sg.serve(&anon, &req));
            assert_eq!(r["data"]["_service"], Value::Null, "{what}: {r}");
        }
        // `execute` (no request) is never the host's introspection.
        let r = sg.execute(&anon, "{ _service { sdl } }", &Map::new(), None);
        assert_eq!(r["data"]["_service"], Value::Null, "{r}");
    }

    /// The review's L2: a fragment on an interface or union applies to its members.
    #[test]
    fn fragments_on_abstract_types_apply_to_members() {
        let r = run(&sg(), &staff(), "{ users { ... on Node { id secret } } }");
        assert_eq!(r["data"]["users"][0]["id"], "1", "{r}");
        let r = run(
            &sg(),
            &staff(),
            "query { users { ...N } } fragment N on Node { id }",
        );
        assert_eq!(r["data"]["users"][1]["id"], "2", "{r}");
    }

    /// The review's L1: an entity anyone can resolve is reported (once per process); a rule or
    /// `require_caller` silences it.
    #[test]
    fn open_entities_are_reported() {
        let schema = parse_schema(SDL).unwrap();
        assert_eq!(sg().open_entities(&schema), ["User"]);
        for guarded in [
            sg().authorize("User", "authenticated"),
            sg().authorize("Node", "authenticated"),
            sg().authorize("Query._entities", "authenticated"),
            sg().require_caller(),
        ] {
            assert!(guarded.open_entities(&schema).is_empty());
        }
        let _ = run(&sg(), &Ctx::for_test(None), "{ users { id } }");
        assert!(WARNED_OPEN_ENTITIES.load(std::sync::atomic::Ordering::Relaxed));
    }

    /// The independent review's L2: an interface implementing an interface carries that one's
    /// rules to its implementations (and makes them possible types of it).
    #[test]
    fn interface_rules_are_transitive() {
        const SDL3: &str = r#"
            type Query { users: [User] entity: Entity }
            interface Entity { id: ID! }
            interface Node implements Entity { id: ID! }
            type User implements Node { id: ID! }
        "#;
        let g = Subgraph::new(SDL3)
            .query("users", |_, _| Ok(json!([{ "id": "1" }])))
            .query("entity", |_, _| {
                Ok(json!({ "__typename": "User", "id": "2" }))
            })
            .authorize("Entity.id", "role(staff)");
        // `id` is non-null: the denial nulls the whole user.
        let r = run(&g, &Ctx::for_test(None), "{ users { id } }");
        assert_eq!(r["data"]["users"], json!([Value::Null]), "{r}");
        let r = run(&g, &staff(), "{ entity { id } }");
        assert_eq!(r["data"]["entity"]["id"], "2", "{r}");
    }
}
