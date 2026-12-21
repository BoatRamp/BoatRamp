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
//! [`field`](Subgraph::field) resolver).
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
//! #[boatramp_sdk::handler(route = "POST /", subgraph)]
//! fn graphql(ctx: Ctx, req: Request) -> Response {
//!     Subgraph::new(SDL)
//!         .query("users", |_ctx, _args| Ok(json!([{ "id": "1", "name": "Alice", "email": "a@x" }])))
//!         .entity("User", |_ctx, repr| Ok(json!({ "id": repr["id"], "name": "Alice" })))
//!         .authorize("User.email", "role(staff)")
//!         .serve(&ctx, &req)
//! }
//! ```
//!
//! **Field-level authorization.** [`authorize`](Subgraph::authorize) attaches a criterion to a
//! `Type.field`; it is decided by the component's [`Policy`](crate::Policy) against the caller the
//! HOST verified (declare `verify_caller` on the subgraph's function/route — the gateway forwards
//! the caller's bearer on every fetch). A denied field resolves to `null` with an error at its
//! path (`UNAUTHENTICATED` without a caller, else `FORBIDDEN`), and its resolver never runs.
//!
//! **Errors.** A resolver's [`Error::Http`](crate::Error) keeps its message; any other error is
//! `internal error` (logged, never sent).

use std::collections::BTreeMap;

use async_graphql_parser::Positioned;
use async_graphql_parser::types::{
    BaseType, DocumentOperations, ExecutableDocument, Field, OperationType, Selection,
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

/// A federation subgraph: its SDL and resolvers. Build it, then [`serve`](Self::serve) a request.
pub struct Subgraph {
    sdl: String,
    schema: std::result::Result<Schema, String>,
    roots: BTreeMap<(&'static str, String), RootFn>,
    entities: BTreeMap<String, EntityFn>,
    fields: BTreeMap<(String, String), FieldFn>,
    authorize: BTreeMap<(String, String), String>,
}

impl std::fmt::Debug for Subgraph {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Subgraph")
            .field("roots", &self.roots.keys().collect::<Vec<_>>())
            .field("entities", &self.entities.keys().collect::<Vec<_>>())
            .field("authorize", &self.authorize)
            .finish_non_exhaustive()
    }
}

/// The parsed SDL: per object type, its fields' types; the root type names.
#[derive(Debug, Default)]
struct Schema {
    objects: BTreeMap<String, BTreeMap<String, Type>>,
    query: String,
    mutation: String,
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
                let fields = match &ty.node.kind {
                    TypeKind::Object(o) => &o.fields,
                    TypeKind::Interface(i) => &i.fields,
                    _ => continue,
                };
                let entry = s.objects.entry(ty.node.name.node.to_string()).or_default();
                for f in fields {
                    entry.insert(f.node.name.node.to_string(), f.node.ty.node.clone());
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
        }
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

    /// Require `criterion` (e.g. `"role(staff)"`, `"authenticated"`) for `type_field`
    /// (`"User.email"`, `"Query.users"`), decided by the component's policy against the
    /// host-verified caller. A malformed criterion denies.
    #[must_use]
    pub fn authorize(mut self, type_field: &str, criterion: &str) -> Self {
        let (t, f) = type_field.split_once('.').unwrap_or((type_field, ""));
        self.authorize
            .insert((t.to_string(), f.to_string()), criterion.to_string());
        self
    }

    /// Execute the gateway's GraphQL request (`POST` JSON `{query, variables?, operationName?}`)
    /// and answer `{data, errors?}`.
    #[must_use]
    pub fn serve(&self, ctx: &Ctx, req: &Request) -> Response {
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
        Response::json(&self.execute(ctx, query, &variables, op))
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
        let schema = match &self.schema {
            Ok(s) => s,
            Err(e) => {
                crate::log::error(&format!("subgraph SDL does not parse: {e}"));
                return json!({ "errors": [{ "message": "the subgraph's schema does not parse" }] });
            }
        };
        let doc = match async_graphql_parser::parse_query(query) {
            Ok(d) => d,
            Err(e) => return json!({ "errors": [{ "message": e.to_string() }] }),
        };
        let op = match (&doc.operations, operation_name) {
            (DocumentOperations::Single(op), _) => &op.node,
            (DocumentOperations::Multiple(map), Some(name)) => match map.get(&Name::new(name)) {
                Some(op) => &op.node,
                None => {
                    return json!({ "errors": [{ "message": format!("unknown operation `{name}`") }] });
                }
            },
            (DocumentOperations::Multiple(map), None) if map.len() == 1 => {
                &map.values().next().expect("one operation").node
            }
            (DocumentOperations::Multiple(_), None) => {
                return json!({ "errors": [{ "message": "several operations: name one with `operationName`" }] });
            }
        };
        let (root_type, kind) = match op.ty {
            OperationType::Query => (schema.query.as_str(), "query"),
            OperationType::Mutation => (schema.mutation.as_str(), "mutation"),
            OperationType::Subscription => {
                return json!({ "errors": [{ "message": "subscriptions are not served by a subgraph" }] });
            }
        };
        let mut x = Exec {
            sg: self,
            schema,
            ctx,
            doc: &doc,
            variables,
            errors: Vec::new(),
        };
        let data = x.root(root_type, kind, &op.selection_set.node);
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

/// A non-null field resolved to `null`: the null propagates to the nearest nullable parent.
struct Bubble;

/// How deeply a query may nest (selections and fragments): deeper is an error, never a stack
/// overflow.
const MAX_DEPTH: usize = 64;

struct Exec<'a> {
    sg: &'a Subgraph,
    schema: &'a Schema,
    ctx: &'a Ctx,
    doc: &'a ExecutableDocument,
    variables: &'a Map<String, Value>,
    errors: Vec<Value>,
}

/// A response path: field keys and list indexes.
type Path = Vec<Value>;

impl<'a> Exec<'a> {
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

    fn args(&self, field: &Field) -> Args {
        let mut out = Map::new();
        for (name, value) in &field.arguments {
            let v = value
                .node
                .clone()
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
                .unwrap_or(Value::Null);
            out.insert(name.node.to_string(), v);
        }
        out
    }

    /// Whether `@skip(if:)` / `@include(if:)` drop this selection.
    fn skipped(&self, directives: &[Positioned<async_graphql_parser::types::Directive>]) -> bool {
        for d in directives {
            let name = d.node.name.node.as_str();
            if name != "skip" && name != "include" {
                continue;
            }
            let cond = d
                .node
                .get_argument("if")
                .map(|v| {
                    v.node
                        .clone()
                        .into_const_with(|var| {
                            Ok::<_, std::convert::Infallible>(
                                self.variables
                                    .get(var.as_str())
                                    .and_then(|j| ConstValue::from_json(j.clone()).ok())
                                    .unwrap_or(ConstValue::Null),
                            )
                        })
                        .ok()
                        == Some(ConstValue::Boolean(true))
                })
                .unwrap_or(false);
            if (name == "skip" && cond) || (name == "include" && !cond) {
                return true;
            }
        }
        false
    }

    /// Whether the field `type_name.field` is allowed for this caller (`Err`: the error code).
    fn allowed(&self, type_name: &str, field: &str) -> std::result::Result<(), &'static str> {
        match self
            .sg
            .authorize
            .get(&(type_name.to_string(), field.to_string()))
        {
            None => Ok(()),
            Some(c) if self.ctx.can(c) => Ok(()),
            Some(_) if self.ctx.caller().is_none() => Err("UNAUTHENTICATED"),
            Some(_) => Err("FORBIDDEN"),
        }
    }

    /// The flattened fields of `set` for an object of `type_name` (fragments applied).
    fn collect(&self, type_name: &str, set: &'a SelectionSet, out: &mut Vec<&'a Field>) {
        self.collect_in(type_name, set, out, 0);
    }

    /// `collect`, `depth` fragments deep (a fragment cycle — invalid GraphQL — stops at the cap).
    fn collect_in(
        &self,
        type_name: &str,
        set: &'a SelectionSet,
        out: &mut Vec<&'a Field>,
        depth: usize,
    ) {
        if depth > MAX_DEPTH {
            return;
        }
        for item in &set.items {
            if self.skipped(item.node.directives()) {
                continue;
            }
            match &item.node {
                Selection::Field(f) => out.push(&f.node),
                Selection::InlineFragment(frag) => {
                    let applies = frag
                        .node
                        .type_condition
                        .as_ref()
                        .is_none_or(|c| c.node.on.node.as_str() == type_name);
                    if applies {
                        self.collect_in(type_name, &frag.node.selection_set.node, out, depth + 1);
                    }
                }
                Selection::FragmentSpread(spread) => {
                    let doc: &'a ExecutableDocument = self.doc;
                    if let Some(def) = doc.fragments.get(&spread.node.fragment_name.node)
                        && def.node.type_condition.node.on.node.as_str() == type_name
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
            let key = field.response_key().node.to_string();
            let name = field.name.node.as_str();
            let path: Path = vec![key.clone().into()];
            let value = match name {
                "__typename" => Ok(Value::String(root_type.to_string())),
                "_service" if kind == "query" => {
                    let svc = json!({ "sdl": self.sg.sdl });
                    self.object("_Service", &svc, &field.selection_set.node, &path)
                }
                "_entities" if kind == "query" => self.entities(field, &path),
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
            .objects
            .get(root_type)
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
        if let Err(code) = self.allowed(root_type, name) {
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
        let mut out = Vec::with_capacity(reprs.len());
        for (i, repr) in reprs.iter().enumerate() {
            let mut p = path.clone();
            p.push(i.into());
            let Some(type_name) = repr.get("__typename").and_then(Value::as_str) else {
                self.error("a representation has no `__typename`", &p, None);
                out.push(Value::Null);
                continue;
            };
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
                Ok(mut v) => {
                    if let Value::Object(m) = &mut v {
                        m.entry("__typename")
                            .or_insert_with(|| type_name.to_string().into());
                    }
                    self.object(type_name, &v, &field.selection_set.node, &p)
                        .unwrap_or(Value::Null)
                }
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
                    self.error("expected a list", path, None);
                    return if ty.nullable {
                        Ok(Value::Null)
                    } else {
                        Err(Bubble)
                    };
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
                if field.selection_set.node.items.is_empty() {
                    return Ok(value); // a scalar or enum
                }
                // An object: a union/interface value names its concrete type.
                let concrete = value
                    .get("__typename")
                    .and_then(Value::as_str)
                    .unwrap_or(name.as_str())
                    .to_string();
                match self.object(&concrete, &value, &field.selection_set.node, path) {
                    Ok(v) => Ok(v),
                    Err(Bubble) if ty.nullable => Ok(Value::Null),
                    Err(Bubble) => Err(Bubble),
                }
            }
        }
    }

    /// Project the object `value` of `type_name` onto `set`.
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
        let mut fields = Vec::new();
        self.collect(type_name, set, &mut fields);
        let mut out = Map::new();
        for field in fields {
            let key = field.response_key().node.to_string();
            let name = field.name.node.as_str();
            let mut p = path.clone();
            p.push(key.clone().into());
            if name == "__typename" {
                out.insert(key, type_name.to_string().into());
                continue;
            }
            let ty = match self
                .schema
                .objects
                .get(type_name)
                .and_then(|f| f.get(name))
                .cloned()
            {
                Some(t) => t,
                // `_Service.sdl` is the federation spec's, not the subgraph's own SDL.
                None if type_name == "_Service" && name == "sdl" => {
                    Type::new("String!").expect("a type")
                }
                None => {
                    self.error(
                        &format!("Cannot query field \"{name}\" on type \"{type_name}\""),
                        &p,
                        None,
                    );
                    out.insert(key, Value::Null);
                    continue;
                }
            };
            let completed = if let Err(code) = self.allowed(type_name, name) {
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
        type Query { users: [User] me: User! }
        type User @key(fields: "id") { id: ID! name: String email: String reviews: [Review] }
        type Review { body: String! }
    "#;

    fn sg() -> Subgraph {
        Subgraph::new(SDL)
            .query("users", |_, _| {
                Ok(json!([{ "id": "1", "name": "Alice", "email": "a@x" }, { "id": "2", "name": "Bob" }]))
            })
            .query("me", |_, _| Ok(Value::Null))
            .entity("User", |_, repr| Ok(json!({ "id": repr["id"], "name": "Ent" })))
            .field("User", "reviews", |_, parent, _| {
                Ok(json!([{ "body": format!("review for {}", parent["id"].as_str().unwrap_or("")) }]))
            })
            .authorize("User.email", "role(staff)")
    }

    fn staff() -> Ctx {
        let mut m = Map::new();
        m.insert("role".into(), "staff".into());
        Ctx::for_test(Some(
            Caller::new(m, Lane::Http).with_issuer_trust(IssuerTrust::Single),
        ))
    }

    #[test]
    fn root_fields_entities_and_service() {
        let ctx = Ctx::for_test(None);
        let r = sg().execute(
            &ctx,
            "{ users { id who: name __typename } }",
            &Map::new(),
            None,
        );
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
        let r = sg().execute(&ctx, "{ _service { sdl } }", &Map::new(), None);
        assert_eq!(r["data"]["_service"]["sdl"], SDL);
    }

    #[test]
    fn field_authorization_uses_the_policy_and_the_host_verified_caller() {
        let anon = sg().execute(
            &Ctx::for_test(None),
            "{ users { id email } }",
            &Map::new(),
            None,
        );
        assert_eq!(anon["data"]["users"][0]["email"], Value::Null);
        assert_eq!(anon["errors"][0]["extensions"]["code"], "UNAUTHENTICATED");
        assert_eq!(anon["errors"][0]["path"], json!(["users", 0, "email"]));
        let r = sg().execute(&staff(), "{ users { id email } }", &Map::new(), None);
        assert_eq!(r["data"]["users"][0]["email"], "a@x");
        assert!(r.get("errors").is_none(), "{r}");
    }

    #[test]
    fn non_null_propagates_and_internal_errors_stay_private() {
        let r = sg().execute(&Ctx::for_test(None), "{ me { id } }", &Map::new(), None);
        assert_eq!(r["data"], Value::Null);
        let failing =
            Subgraph::new(SDL).query("users", |_, _| Err(Error::internal("password=hunter2")));
        let r = failing.execute(&Ctx::for_test(None), "{ users { id } }", &Map::new(), None);
        assert_eq!(r["errors"][0]["message"], "internal error");
        assert!(!r.to_string().contains("hunter2"));
        let r = sg().execute(
            &Ctx::for_test(None),
            "query($s: Boolean!) { users { id name @skip(if: $s) } }",
            json!({ "s": true }).as_object().unwrap(),
            None,
        );
        assert_eq!(r["data"]["users"][0], json!({ "id": "1" }));
        // A fragment cycle (invalid GraphQL) and absurd nesting end, as errors or nulls.
        let r = sg().execute(
            &Ctx::for_test(None),
            "query { users { ...A } } fragment A on User { id ...A }",
            &Map::new(),
            None,
        );
        assert_eq!(r["data"]["users"][0]["id"], "1");
    }
}
