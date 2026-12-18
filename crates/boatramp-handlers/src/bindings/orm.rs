//! The `orm` host binding: a typed query interface (`boatramp:handlers/orm`) that compiles
//! guest-supplied query ASTs to injection-safe `?N` SQL via [`boatramp_core::orm`] and runs
//! them through the **same** per-invocation [`SqlSession`] as the raw [`sql`](super::sql)
//! binding — so a handler may mix `orm` and `sql` on one database within one transaction.
//!
//! The recursive expression/predicate trees cross the WIT boundary as **flat index arenas**
//! (`exprs` / `preds`), because WIT value types can't be recursive. This module rebuilds the
//! [`boatramp_core::orm`] tree from those arenas, **validating** every index (in range, and a
//! child always at a strictly-lower index → acyclic) so a malformed arena from the guest is
//! rejected rather than trusted. The compiler (in `boatramp-core`) then does the SQL
//! generation + safety; the SQL dialect comes from the resolved [`SqlBackend`].

use boatramp_core::orm as core;
use boatramp_core::sql::SqlValue;
use wasmtime::component::{Resource, ResourceTable};

use super::sql::SqlSession;

mod generated {
    wasmtime::component::bindgen!({
        path: "wit",
        world: "boatramp:handlers/orm-host",
        imports: { default: async },
        with: {
            "boatramp:handlers/orm.database": super::OrmDatabase,
        },
    });
}

use generated::boatramp::handlers::orm as wit;
use generated::boatramp::handlers::sql_types;

/// A handle to one named database opened through the `orm` interface. The transaction lives
/// in the shared [`SqlSession`], keyed by name (read-write), so it is the same transaction a
/// `sql` handle to the same name uses.
pub struct OrmDatabase {
    name: String,
}

/// Per-invocation view: the resource table (holding `orm` `database` handles) plus the shared
/// SQL session (backends + open transactions), which it shares with the `sql` binding.
pub struct OrmHost<'a> {
    table: &'a mut ResourceTable,
    session: &'a mut SqlSession,
}

impl<'a> OrmHost<'a> {
    /// Build a view over `table` and the shared `session`.
    pub fn new(table: &'a mut ResourceTable, session: &'a mut SqlSession) -> Self {
        Self { table, session }
    }
}

impl wit::Host for OrmHost<'_> {
    async fn open(&mut self, name: String) -> Result<Resource<OrmDatabase>, wit::Error> {
        if !self.session.granted(&name) {
            return Err(not_granted(&name));
        }
        self.table
            .push(OrmDatabase { name })
            .map_err(|e| wit::Error::Other(e.to_string()))
    }
}

impl wit::HostDatabase for OrmHost<'_> {
    async fn select(
        &mut self,
        db: Resource<OrmDatabase>,
        q: wit::SelectQuery,
    ) -> Result<wit::QueryResult, wit::Error> {
        let name = self.name_of(&db)?;
        let dialect = self.session.dialect(&name);
        // Force the host-resolved read scope onto the query + every nested read node (union
        // branch), fail-closed. A guest-supplied scope was already dropped in `to_core_select`.
        let read = self.scope_for(crate::tenant::Axis::Read)?;
        let mut core = to_core_select(&q)?;
        if let Some(s) = &read {
            core.force_scope(s).map_err(compile_err)?;
        }
        let (sql, params) = core.compile(dialect).map_err(compile_err)?;
        // v0.4.21: an `all`-scoped SELECT sets the reserved all-marker so a table opting in with `OR
        // guc = marker` opens cross-tenant. The marker is force-reset off the (shared) write
        // transaction by `defend_write_marker` before any write runs, so it never defeats a
        // `WITH CHECK`. No-op for a non-`all` read / no marker.
        self.session
            .set_all_read_marker(&name, false, crate::tenant::Axis::Read)
            .await
            .map_err(backend_err)?;
        let txn = self.session.txn(&name, false).await.map_err(backend_err)?;
        let rows = txn.query(&sql, &params).await.map_err(backend_err)?;
        Ok(wit::QueryResult {
            columns: rows.columns,
            rows: rows
                .rows
                .into_iter()
                .map(|row| sql_types::Row {
                    values: row.into_iter().map(to_wit_value).collect(),
                })
                .collect(),
        })
    }

    async fn insert(
        &mut self,
        db: Resource<OrmDatabase>,
        q: wit::InsertQuery,
    ) -> Result<u64, wit::Error> {
        let name = self.name_of(&db)?;
        // v0.4.21: force any `all`-read marker off the write transaction before this write (see
        // `defend_write_marker`) — never a write under the marker.
        self.session
            .defend_write_marker(&name)
            .await
            .map_err(backend_err)?;
        let dialect = self.session.dialect(&name);
        // Write-scope the stamp; read-scope an INSERT…SELECT source (its rows are a read).
        let write = self.scope_for(crate::tenant::Axis::Write)?;
        let read = self.scope_for(crate::tenant::Axis::Read)?;
        let mut core = to_core_insert(&q)?;
        // Only force when in-site tenancy is active (either axis resolved a scope); otherwise the
        // insert stays plain. `all` on an axis resolves to `None`, correctly clearing that axis.
        if self.session.tenancy().is_some() {
            core.force_scope(write.as_ref(), read.as_ref())
                .map_err(compile_err)?;
        }
        let (sql, params) = core.compile(dialect).map_err(compile_err)?;
        // v0.4.20 RLS backstop for a typed `all` INSERT: an `own`/`target` write already set the
        // tenant GUC per transaction; a posture-vetted `all` write has no resolved principal, so set
        // the GUC to the tenant the row(s) declare (the uniform literal of the table's tenant/key
        // column) — RLS `WITH CHECK` then passes for that tenant and rejects any other. Multi-row-
        // differing / non-literal / undeclared-column ⇒ unset ⇒ the DB denies (fail-closed).
        if self.session.rls_guc(&name).is_some() {
            let val = self
                .session
                .tenancy()
                .filter(|t| t.write_is_all())
                .and_then(|t| {
                    t.tenant_column_for(&core.table)
                        .and_then(|c| core.uniform_scope_value(&c))
                });
            if let Some(val) = val {
                self.session
                    .set_rls_tenant(&name, &val)
                    .await
                    .map_err(backend_err)?;
            }
        }
        let mysql_scoped_upsert = core.is_mysql_scoped_upsert(dialect).map_err(compile_err)?;
        let txn = self.session.txn(&name, false).await.map_err(backend_err)?;
        // LOW-A4: a tenant-scoped MySQL upsert on a table with UPDATE triggers would let this tenant
        // drive ANOTHER tenant's row through its triggers (MySQL fires them on the duplicate-key
        // branch even for the no-op guarded update). Probe in the same transaction, fail-closed.
        if mysql_scoped_upsert {
            core::guard_mysql_scoped_upsert(txn, &core)
                .await
                .map_err(compile_err)?;
        }
        txn.execute(&sql, &params).await.map_err(backend_err)
    }

    async fn update(
        &mut self,
        db: Resource<OrmDatabase>,
        q: wit::UpdateQuery,
    ) -> Result<u64, wit::Error> {
        let name = self.name_of(&db)?;
        // v0.4.21: force any `all`-read marker off the write transaction before this write.
        self.session
            .defend_write_marker(&name)
            .await
            .map_err(backend_err)?;
        let dialect = self.session.dialect(&name);
        let write = self.scope_for(crate::tenant::Axis::Write)?;
        let mut core = to_core_update(&q)?;
        if let Some(s) = &write {
            core.force_scope(s).map_err(compile_err)?;
        }
        let (sql, params) = core.compile(dialect).map_err(compile_err)?;
        // v0.4.20 RLS backstop for a typed `all` UPDATE: set the tenant GUC to the single tenant the
        // WHERE pins `col` to (else unset ⇒ the DB's `USING` matches no row ⇒ the UPDATE is a no-op,
        // so a genuinely cross-tenant `all` UPDATE can't silently touch one tenant — it must pin one).
        if self.session.rls_guc(&name).is_some() {
            let val = self
                .session
                .tenancy()
                .filter(|t| t.write_is_all())
                .and_then(|t| {
                    t.tenant_column_for(&core.table)
                        .and_then(|c| core.pinned_scope_value(&c))
                });
            if let Some(val) = val {
                self.session
                    .set_rls_tenant(&name, &val)
                    .await
                    .map_err(backend_err)?;
            }
        }
        let txn = self.session.txn(&name, false).await.map_err(backend_err)?;
        txn.execute(&sql, &params).await.map_err(backend_err)
    }

    async fn delete(
        &mut self,
        db: Resource<OrmDatabase>,
        q: wit::DeleteQuery,
    ) -> Result<u64, wit::Error> {
        let name = self.name_of(&db)?;
        // v0.4.21: force any `all`-read marker off the write transaction before this write.
        self.session
            .defend_write_marker(&name)
            .await
            .map_err(backend_err)?;
        let dialect = self.session.dialect(&name);
        let write = self.scope_for(crate::tenant::Axis::Write)?;
        let mut core = to_core_delete(&q)?;
        if let Some(s) = &write {
            core.force_scope(s).map_err(compile_err)?;
        }
        let (sql, params) = core.compile(dialect).map_err(compile_err)?;
        let txn = self.session.txn(&name, false).await.map_err(backend_err)?;
        txn.execute(&sql, &params).await.map_err(backend_err)
    }

    async fn delete_returning(
        &mut self,
        db: Resource<OrmDatabase>,
        q: wit::DeleteQuery,
    ) -> Result<wit::QueryResult, wit::Error> {
        let name = self.name_of(&db)?;
        // v0.4.21: force any `all`-read marker off the write transaction before this write.
        self.session
            .defend_write_marker(&name)
            .await
            .map_err(backend_err)?;
        let dialect = self.session.dialect(&name);
        // The unbounded-delete guard + RETURNING render live in the core compiler; here we run it
        // through the query path so the deleted rows come back (consume-and-read). A delete is a
        // write, so it is bounded by the write scope.
        let write = self.scope_for(crate::tenant::Axis::Write)?;
        let mut core = to_core_delete(&q)?;
        if let Some(s) = &write {
            core.force_scope(s).map_err(compile_err)?;
        }
        let (sql, params) = core.compile(dialect).map_err(compile_err)?;
        let txn = self.session.txn(&name, false).await.map_err(backend_err)?;
        let rows = txn.query(&sql, &params).await.map_err(backend_err)?;
        Ok(wit::QueryResult {
            columns: rows.columns,
            rows: rows
                .rows
                .into_iter()
                .map(|row| sql_types::Row {
                    values: row.into_iter().map(to_wit_value).collect(),
                })
                .collect(),
        })
    }

    async fn promote(
        &mut self,
        db: Resource<OrmDatabase>,
        table: String,
    ) -> Result<u64, wit::Error> {
        let name = self.name_of(&db)?;
        // v0.4.21: force any `all`-read marker off the write transaction before this write.
        self.session
            .defend_write_marker(&name)
            .await
            .map_err(backend_err)?;
        let dialect = self.session.dialect(&name);
        // Promotion (D7) needs the resolved principal carrying BOTH a tenant fact and a session
        // fact — the write axis carries both. No in-site tenancy (or an `all`/no-scope axis) ⇒
        // nothing to promote, so refuse; `compile_promote` further requires both facts present AND
        // a `TenantOrSession` target, and emits the `tenant IS NULL` anti-widening guard.
        let scope = self
            .scope_for(crate::tenant::Axis::Write)?
            .ok_or_else(|| compile_err(core::OrmError::TenancyNoPrincipal))?;
        let (sql, params) = core::compile_promote(&scope, &table, dialect).map_err(compile_err)?;
        let txn = self.session.txn(&name, false).await.map_err(backend_err)?;
        txn.execute(&sql, &params).await.map_err(backend_err)
    }

    async fn attach_reference(
        &mut self,
        db: Resource<OrmDatabase>,
        q: wit::AttachReferenceQuery,
    ) -> Result<u64, wit::Error> {
        let name = self.name_of(&db)?;
        // v0.4.21: force any `all`-read marker off the write transaction before this write.
        self.session
            .defend_write_marker(&name)
            .await
            .map_err(backend_err)?;
        let dialect = self.session.dialect(&name);
        // attach_reference is a host-mediated WRITE (5d): the caller's write axis must grant a write.
        // A read-only route (no in-site tenancy, an `all`/no-scope axis, or a `handle`-resolved target
        // whose write axis is `None` — G1) resolves no write scope here and is refused.
        let scope = self
            .scope_for(crate::tenant::Axis::Write)?
            .ok_or_else(|| compile_err(core::OrmError::TenancyNoPrincipal))?;
        // The `ref-value` selector must be a bound literal (a row selector inside the caller's scope,
        // never an arbitrary expression / subquery).
        let ref_value = match build_expr(&q.exprs, &[], q.ref_value, q.exprs.len())? {
            core::Expr::Value(v) => v,
            _ => {
                return Err(wit::Error::Syntax(
                    "attach_reference ref-value must be a literal".into(),
                ));
            }
        };
        let set = q
            .set
            .iter()
            .map(|a| to_core_assignment(&q.exprs, &[], a))
            .collect::<Result<Vec<_>, _>>()?;
        let spec = core::AttachReference {
            child: q.child,
            parent: q.parent,
            ref_column: q.ref_column,
            ref_value,
            set,
        };
        let (sql, params) =
            core::compile_attach_reference(&scope, &spec, dialect).map_err(compile_err)?;
        let txn = self.session.txn(&name, false).await.map_err(backend_err)?;
        txn.execute(&sql, &params).await.map_err(backend_err)
    }

    async fn drop(&mut self, db: Resource<OrmDatabase>) -> wasmtime::Result<()> {
        // Dropping a handle does not end the transaction — the engine finalizes the
        // invocation (commit/rollback). The transaction is shared with the `sql` binding.
        self.table.delete(db)?;
        Ok(())
    }
}

impl OrmHost<'_> {
    fn name_of(&self, db: &Resource<OrmDatabase>) -> Result<String, wit::Error> {
        self.table
            .get(db)
            .map(|h| h.name.clone())
            .map_err(|e| wit::Error::Other(e.to_string()))
    }

    /// The host-forced tenant [`Scope`](core::Scope) for `axis`, or a fail-closed error. `Ok(None)`
    /// means run unscoped — either no in-site tenancy is configured, or the axis grant is
    /// cross-tenant `all` (posture-vetted upstream).
    fn scope_for(&self, axis: crate::tenant::Axis) -> Result<Option<core::Scope>, wit::Error> {
        match self.session.tenancy() {
            Some(ht) => ht.orm_scope(axis).map_err(deny_err),
            None => Ok(None),
        }
    }
}

/// Map a fail-closed tenancy denial to the guest-visible orm error (no tenant values leaked).
fn deny_err(d: crate::tenant::TenantDenied) -> wit::Error {
    wit::Error::Other(d.reason().to_string())
}

// ---- arena → core tree -----------------------------------------------------

fn bad_arena(msg: &'static str) -> wit::Error {
    wit::Error::Syntax(format!("malformed orm query arena: {msg}"))
}

/// Rebuild a core [`Expr`](core::Expr) from the `exprs` arena at `idx`. `upper` is the
/// exclusive index bound this node must stay below — the acyclicity invariant. A top-level
/// expression passes `exprs.len()`; a child tightens it to the parent's index; the correlated
/// filter of a [`related-aggregate`](build_related_aggregate) passes that roll-up's own index,
/// so a roll-up can never (even transitively, through the pred arena) refer back to itself.
/// `preds` is threaded through so a roll-up can rebuild its filter from the pred arena.
fn build_expr(
    exprs: &[wit::ExprNode],
    preds: &[wit::PredNode],
    idx: u32,
    upper: usize,
) -> Result<core::Expr, wit::Error> {
    let i = idx as usize;
    if i >= upper {
        return Err(bad_arena("expr index out of range or forward reference"));
    }
    let node = exprs.get(i).ok_or(bad_arena("expr index out of range"))?;
    // A child recurses with `upper = i`, so it must be strictly lower than this node.
    let child = |c: u32| build_expr(exprs, preds, c, i);
    Ok(match node {
        wit::ExprNode::Column(s) => core::Expr::Column(s.clone()),
        wit::ExprNode::Literal(v) => core::Expr::Value(to_sqlvalue(v.clone())),
        wit::ExprNode::Star => core::Expr::Star,
        wit::ExprNode::Aggregate(a) => {
            core::Expr::Aggregate(to_core_agg(a.agg), Box::new(child(a.arg)?))
        }
        wit::ExprNode::Binary(b) => core::Expr::Binary(
            to_core_binop(b.op),
            Box::new(child(b.left)?),
            Box::new(child(b.right)?),
        ),
        wit::ExprNode::Call(c) => core::Expr::Func(
            to_core_func(c.which),
            c.args.iter().map(|&a| child(a)).collect::<Result<_, _>>()?,
        ),
        wit::ExprNode::JsonExtract(j) => {
            core::Expr::JsonExtract(Box::new(child(j.base)?), j.path.clone())
        }
        wit::ExprNode::Distance(d) => core::Expr::Distance {
            left: Box::new(child(d.left)?),
            right: Box::new(child(d.right)?),
            metric: to_core_metric(d.metric),
        },
        wit::ExprNode::VectorLiteral(s) => core::Expr::VectorLiteral(s.clone()),
        // The filter — and everything it reaches — is bounded by this node's own index `i`.
        wit::ExprNode::RelatedAggregate(r) => build_related_aggregate(exprs, preds, r, i)?,
        wit::ExprNode::CaseExpr(c) => {
            if c.branches.is_empty() {
                return Err(bad_arena("case has no branches"));
            }
            // Each `when` predicate's expressions and each `then`/`otherwise` expr are bounded by
            // this node's index `i` (acyclic — a branch can't reference the CASE itself or later).
            let branches = c
                .branches
                .iter()
                .map(|b| {
                    Ok::<_, wit::Error>((build_pred(preds, exprs, b.when, i)?, child(b.then)?))
                })
                .collect::<Result<Vec<_>, _>>()?;
            let otherwise = match c.otherwise {
                Some(e) => Some(Box::new(child(e)?)),
                None => None,
            };
            core::Expr::Case {
                branches,
                otherwise,
            }
        }
        wit::ExprNode::JsonExtractDyn(p) => {
            core::Expr::JsonExtractDyn(Box::new(child(p.left)?), Box::new(child(p.right)?))
        }
        wit::ExprNode::JsonConcat(p) => {
            core::Expr::JsonConcat(Box::new(child(p.left)?), Box::new(child(p.right)?))
        }
        // The filter is bounded by this node's index `i` (no self/forward reference).
        wit::ExprNode::RelatedScalar(r) => build_related_scalar(exprs, preds, r, i)?,
        // Host-resolved marker; lowered against the applied scope in `force_scope` (fails closed if
        // no own-tenant scope is applied). Guests declare `requires = ["orm-own-pref"]`.
        wit::ExprNode::IsOwn => core::Expr::IsOwn,
    })
}

/// Rebuild a narrow scalar subquery. Gated on `orm-subquery` (same isolation surface + the only
/// subquery forms as [`build_related_aggregate`]).
#[cfg(feature = "orm-subquery")]
fn build_related_scalar(
    exprs: &[wit::ExprNode],
    preds: &[wit::PredNode],
    r: &wit::RelatedScalarNode,
    upper: usize,
) -> Result<core::Expr, wit::Error> {
    Ok(core::Expr::RelatedScalar {
        column: r.column.clone(),
        table: r.table.clone(),
        filter: Box::new(build_pred(preds, exprs, r.filter, upper)?),
    })
}

#[cfg(not(feature = "orm-subquery"))]
fn build_related_scalar(
    _exprs: &[wit::ExprNode],
    _preds: &[wit::PredNode],
    _r: &wit::RelatedScalarNode,
    _upper: usize,
) -> Result<core::Expr, wit::Error> {
    Err(bad_arena(
        "related-scalar requires the host's orm-subquery feature",
    ))
}

/// Rebuild a correlated roll-up. Gated on the host's `orm-subquery` feature: it is the only
/// subquery form and adds an (already guest-declared) nested-`FROM` access path, so an operator
/// can build a host that refuses it entirely.
#[cfg(feature = "orm-subquery")]
fn build_related_aggregate(
    exprs: &[wit::ExprNode],
    preds: &[wit::PredNode],
    r: &wit::RelatedAggregateNode,
    upper: usize,
) -> Result<core::Expr, wit::Error> {
    let arg = match &r.arg {
        None => core::RelArg::Star,
        Some(c) => core::RelArg::Column(c.clone()),
    };
    Ok(core::Expr::RelatedAggregate {
        agg: to_core_agg(r.agg),
        arg,
        table: r.table.clone(),
        // Bound the filter's expr references by this roll-up's index — no back-reference.
        filter: Box::new(build_pred(preds, exprs, r.filter, upper)?),
    })
}

#[cfg(not(feature = "orm-subquery"))]
fn build_related_aggregate(
    _exprs: &[wit::ExprNode],
    _preds: &[wit::PredNode],
    _r: &wit::RelatedAggregateNode,
    _upper: usize,
) -> Result<core::Expr, wit::Error> {
    Err(bad_arena(
        "related-aggregate requires the host's orm-subquery feature",
    ))
}

/// Rebuild a core [`Predicate`](core::Predicate) from the `preds` arena at `idx` (same
/// strictly-lower-child rule for the boolean children). Every expression it references is
/// bounded by `expr_upper` — for a top-level predicate that is `exprs.len()`; for the filter of
/// a correlated roll-up it is that roll-up's index, which is what makes the cross-arena
/// reference (pred → expr) acyclic.
fn build_pred(
    preds: &[wit::PredNode],
    exprs: &[wit::ExprNode],
    idx: u32,
    expr_upper: usize,
) -> Result<core::Predicate, wit::Error> {
    let i = idx as usize;
    let node = preds.get(i).ok_or(bad_arena("pred index out of range"))?;
    let pchild = |c: u32| -> Result<core::Predicate, wit::Error> {
        if c as usize >= i {
            return Err(bad_arena("pred child index must be < its parent"));
        }
        build_pred(preds, exprs, c, expr_upper)
    };
    let pexpr = |e: u32| build_expr(exprs, preds, e, expr_upper);
    Ok(match node {
        wit::PredNode::Conj(cs) => {
            core::Predicate::And(cs.iter().map(|&c| pchild(c)).collect::<Result<_, _>>()?)
        }
        wit::PredNode::Disj(cs) => {
            core::Predicate::Or(cs.iter().map(|&c| pchild(c)).collect::<Result<_, _>>()?)
        }
        wit::PredNode::Negate(c) => core::Predicate::Not(Box::new(pchild(*c)?)),
        wit::PredNode::Compare(c) => core::Predicate::Cmp {
            left: pexpr(c.left)?,
            op: to_core_cmpop(c.op),
            right: pexpr(c.right)?,
        },
        wit::PredNode::Between(b) => core::Predicate::Between {
            expr: pexpr(b.expr)?,
            low: pexpr(b.low)?,
            high: pexpr(b.high)?,
            negated: b.negated,
        },
        wit::PredNode::Within(n) => core::Predicate::In {
            expr: pexpr(n.expr)?,
            values: n
                .values
                .iter()
                .map(|&v| pexpr(v))
                .collect::<Result<_, _>>()?,
            negated: n.negated,
        },
        wit::PredNode::Matches(l) => core::Predicate::Like {
            expr: pexpr(l.expr)?,
            pattern: l.pattern.clone(),
            insensitive: l.insensitive,
            negated: l.negated,
        },
        wit::PredNode::IsNull(n) => core::Predicate::Null {
            expr: pexpr(n.expr)?,
            negated: n.negated,
        },
        // The subquery filter is a pred child (must be < this node's index) whose expressions
        // stay bounded by `expr_upper` — same acyclic rule as any nested predicate.
        wit::PredNode::InSubquery(n) => build_in_subquery(preds, exprs, n, i, expr_upper)?,
    })
}

/// Rebuild a narrow IN-subquery. Gated on `orm-subquery` (same isolation surface as the other
/// subquery forms).
#[cfg(feature = "orm-subquery")]
fn build_in_subquery(
    preds: &[wit::PredNode],
    exprs: &[wit::ExprNode],
    n: &wit::InSubqueryNode,
    pred_i: usize,
    expr_upper: usize,
) -> Result<core::Predicate, wit::Error> {
    if n.filter as usize >= pred_i {
        return Err(bad_arena("in-subquery filter index must be < its parent"));
    }
    Ok(core::Predicate::InSubquery {
        expr: build_expr(exprs, preds, n.expr, expr_upper)?,
        column: n.column.clone(),
        table: n.table.clone(),
        filter: Box::new(build_pred(preds, exprs, n.filter, expr_upper)?),
        negated: n.negated,
    })
}

#[cfg(not(feature = "orm-subquery"))]
fn build_in_subquery(
    _preds: &[wit::PredNode],
    _exprs: &[wit::ExprNode],
    _n: &wit::InSubqueryNode,
    _pred_i: usize,
    _expr_upper: usize,
) -> Result<core::Predicate, wit::Error> {
    Err(bad_arena(
        "in-subquery requires the host's orm-subquery feature",
    ))
}

fn to_sqlvalue(v: wit::Value) -> SqlValue {
    match v {
        wit::Value::Null => SqlValue::Null,
        wit::Value::Boolean(b) => SqlValue::Boolean(b),
        wit::Value::Integer(i) => SqlValue::Integer(i),
        wit::Value::Float(f) => SqlValue::Real(f),
        wit::Value::Text(s) => SqlValue::Text(s),
        wit::Value::Blob(b) => SqlValue::Blob(b),
        wit::Value::Json(s) => SqlValue::Json(s),
    }
}

fn to_core_agg(a: wit::Agg) -> core::Agg {
    match a {
        wit::Agg::Count => core::Agg::Count,
        wit::Agg::Sum => core::Agg::Sum,
        wit::Agg::Avg => core::Agg::Avg,
        wit::Agg::Min => core::Agg::Min,
        wit::Agg::Max => core::Agg::Max,
        // Append-only enum extension (see `agg` in world.wit): `count(DISTINCT col)`.
        wit::Agg::CountDistinct => core::Agg::CountDistinct,
    }
}

fn to_core_binop(o: wit::BinOp) -> core::BinOp {
    match o {
        wit::BinOp::Add => core::BinOp::Add,
        wit::BinOp::Sub => core::BinOp::Sub,
        wit::BinOp::Mul => core::BinOp::Mul,
        wit::BinOp::Div => core::BinOp::Div,
        wit::BinOp::Modulo => core::BinOp::Mod,
    }
}

fn to_core_func(f: wit::ScalarFunc) -> core::Func {
    match f {
        wit::ScalarFunc::LowerCase => core::Func::Lower,
        wit::ScalarFunc::UpperCase => core::Func::Upper,
        wit::ScalarFunc::Length => core::Func::Length,
        wit::ScalarFunc::Trim => core::Func::Trim,
        wit::ScalarFunc::Abs => core::Func::Abs,
        wit::ScalarFunc::Round => core::Func::Round,
        wit::ScalarFunc::Coalesce => core::Func::Coalesce,
        wit::ScalarFunc::Now => core::Func::Now,
    }
}

fn to_core_metric(m: wit::DistanceMetric) -> core::Metric {
    match m {
        wit::DistanceMetric::Cosine => core::Metric::Cosine,
        wit::DistanceMetric::L2 => core::Metric::L2,
    }
}

fn to_core_cmpop(o: wit::CmpOp) -> core::CmpOp {
    match o {
        wit::CmpOp::Eq => core::CmpOp::Eq,
        wit::CmpOp::Ne => core::CmpOp::Ne,
        wit::CmpOp::Lt => core::CmpOp::Lt,
        wit::CmpOp::Le => core::CmpOp::Le,
        wit::CmpOp::Gt => core::CmpOp::Gt,
        wit::CmpOp::Ge => core::CmpOp::Ge,
    }
}

fn to_core_joinkind(k: wit::JoinKind) -> core::JoinKind {
    match k {
        wit::JoinKind::Inner => core::JoinKind::Inner,
        wit::JoinKind::LeftJoin => core::JoinKind::Left,
    }
}

fn to_core_dir(d: wit::Direction) -> core::Direction {
    match d {
        wit::Direction::Asc => core::Direction::Asc,
        wit::Direction::Desc => core::Direction::Desc,
    }
}

fn to_core_item(
    exprs: &[wit::ExprNode],
    preds: &[wit::PredNode],
    it: &wit::SelectItem,
) -> Result<core::SelectItem, wit::Error> {
    Ok(core::SelectItem {
        expr: build_expr(exprs, preds, it.expr, exprs.len())?,
        alias: it.alias.clone(),
    })
}

fn to_core_assignment(
    exprs: &[wit::ExprNode],
    preds: &[wit::PredNode],
    a: &wit::Assignment,
) -> Result<core::Assignment, wit::Error> {
    Ok(core::Assignment {
        column: a.column.clone(),
        value: build_expr(exprs, preds, a.value, exprs.len())?,
    })
}

/// The shared `SelectQuery`/`SelectBody` → `core::Select` field mapping (both WIT records have the
/// same field names; `select-query` merely adds `union`). Used with `?`, so invoke inside a fn
/// returning `Result<_, wit::Error>`. Sets `union: None` — the caller attaches any union branch.
macro_rules! core_select_common {
    ($q:expr) => {{
        let q = $q;
        let exprs = &q.exprs;
        let preds = &q.preds;
        let upper = exprs.len();
        core::Select {
            table: q.table.clone(),
            table_alias: q.table_alias.clone(),
            columns: q
                .columns
                .iter()
                .map(|it| to_core_item(exprs, preds, it))
                .collect::<Result<_, _>>()?,
            joins: q
                .joins
                .iter()
                .map(|j| {
                    Ok::<_, wit::Error>(core::Join {
                        kind: to_core_joinkind(j.kind),
                        table: j.table.clone(),
                        alias: j.alias.clone(),
                        on: build_pred(preds, exprs, j.on, upper)?,
                    })
                })
                .collect::<Result<_, _>>()?,
            filter: q
                .filter
                .map(|f| build_pred(preds, exprs, f, upper))
                .transpose()?,
            // Stage 0: the guest never sets the tenant scope — the host forces it after
            // rebuild (see `OrmHost::scope_for`). Any guest-supplied `q.scope` is ignored.
            scope: None,
            group_by: q
                .group_by
                .iter()
                .map(|&g| build_expr(exprs, preds, g, upper))
                .collect::<Result<_, _>>()?,
            having: q
                .having
                .map(|h| build_pred(preds, exprs, h, upper))
                .transpose()?,
            distinct: q.distinct,
            distinct_on: q
                .distinct_on
                .iter()
                .map(|&e| build_expr(exprs, preds, e, upper))
                .collect::<Result<_, _>>()?,
            order: q
                .order
                .iter()
                .map(|o| {
                    Ok::<_, wit::Error>(core::OrderBy {
                        expr: build_expr(exprs, preds, o.expr, upper)?,
                        dir: to_core_dir(o.dir),
                    })
                })
                .collect::<Result<_, _>>()?,
            limit: q.limit,
            offset: q.offset,
            union: None,
        }
    }};
}

fn to_core_select(q: &wit::SelectQuery) -> Result<core::Select, wit::Error> {
    let mut s = core_select_common!(q);
    if let Some(arm) = &q.union {
        s.union = Some(Box::new(core::Union {
            all: arm.all,
            query: to_core_select_body(&arm.body)?,
        }));
    }
    Ok(s)
}

/// A UNION branch / INSERT…SELECT source (no nested union of its own).
fn to_core_select_body(b: &wit::SelectBody) -> Result<core::Select, wit::Error> {
    Ok(core_select_common!(b))
}

fn to_core_insert(q: &wit::InsertQuery) -> Result<core::Insert, wit::Error> {
    let exprs = &q.exprs;
    // An insert carries no predicate arena, so a correlated roll-up (whose filter would index
    // it) is simply unreachable here — its filter index falls outside this empty slice.
    let preds: &[wit::PredNode] = &[];
    Ok(core::Insert {
        table: q.table.clone(),
        rows: q
            .rows
            .iter()
            .map(|r| {
                Ok::<_, wit::Error>(core::RowValues {
                    cells: r
                        .cells
                        .iter()
                        .map(|a| to_core_assignment(exprs, preds, a))
                        .collect::<Result<_, _>>()?,
                })
            })
            .collect::<Result<_, _>>()?,
        conflict: q
            .conflict
            .as_ref()
            .map(|c| {
                Ok::<_, wit::Error>(core::OnConflict {
                    conflict_columns: c.conflict_columns.clone(),
                    update: c
                        .update
                        .iter()
                        .map(|a| to_core_assignment(exprs, preds, a))
                        .collect::<Result<_, _>>()?,
                })
            })
            .transpose()?,
        // Stage 0: host-forced (see `OrmHost::scope_for`) — the guest scope is ignored.
        scope: None,
        returning: q
            .returning
            .iter()
            .map(|it| to_core_item(exprs, preds, it))
            .collect::<Result<_, _>>()?,
        from_select: q
            .select_source
            .as_ref()
            .map(|s| {
                Ok::<_, wit::Error>((s.columns.clone(), Box::new(to_core_select_body(&s.source)?)))
            })
            .transpose()?,
    })
}

fn to_core_update(q: &wit::UpdateQuery) -> Result<core::Update, wit::Error> {
    let exprs = &q.exprs;
    let preds = &q.preds;
    let upper = exprs.len();
    Ok(core::Update {
        table: q.table.clone(),
        set: q
            .set
            .iter()
            .map(|a| to_core_assignment(exprs, preds, a))
            .collect::<Result<_, _>>()?,
        filter: build_pred(preds, exprs, q.filter, upper)?,
        // Stage 0: host-forced (see `OrmHost::scope_for`) — the guest scope is ignored.
        scope: None,
        returning: q
            .returning
            .iter()
            .map(|it| to_core_item(exprs, preds, it))
            .collect::<Result<_, _>>()?,
    })
}

fn to_core_delete(q: &wit::DeleteQuery) -> Result<core::Delete, wit::Error> {
    let exprs = &q.exprs;
    let preds = &q.preds;
    let upper = exprs.len();
    Ok(core::Delete {
        table: q.table.clone(),
        filter: build_pred(preds, exprs, q.filter, upper)?,
        // Stage 0: host-forced (see `OrmHost::scope_for`) — the guest scope is ignored.
        scope: None,
        returning: q
            .returning
            .iter()
            .map(|it| to_core_item(exprs, preds, it))
            .collect::<Result<_, _>>()?,
    })
}

// ---- core/backend → WIT ----------------------------------------------------

fn to_wit_value(value: SqlValue) -> wit::Value {
    match value {
        SqlValue::Null => wit::Value::Null,
        SqlValue::Boolean(b) => wit::Value::Boolean(b),
        SqlValue::Integer(i) => wit::Value::Integer(i),
        SqlValue::Real(f) => wit::Value::Float(f),
        SqlValue::Text(s) => wit::Value::Text(s),
        SqlValue::Blob(b) => wit::Value::Blob(b),
        SqlValue::Json(s) => wit::Value::Json(s),
    }
}

fn not_granted(name: &str) -> wit::Error {
    wit::Error::Other(format!("sql database {name:?} not granted"))
}

/// A compiler error is a malformed query (bad identifier, unbounded update, …) → syntax.
fn compile_err(e: core::OrmError) -> wit::Error {
    wit::Error::Syntax(e.to_string())
}

fn backend_err(err: boatramp_core::sql::SqlError) -> wit::Error {
    use boatramp_core::sql::SqlError;
    match err {
        SqlError::Syntax(m) => wit::Error::Syntax(m),
        SqlError::Constraint(m) => wit::Error::Constraint(m),
        // No dedicated guest variant yet (a typed `unavailable` is the deferred WS1-1b, needs a
        // coordinated shim rev) — map to `other` with the "not ready" message intact, so a guest
        // that does reach it sees the real cause rather than a generic error. The host gates a
        // managed not-ready DB with a retryable 503 before the guest runs, so this is the rare
        // fallback (e.g. a backend that went unready mid-request).
        SqlError::Other(m) | SqlError::Unavailable(m) => wit::Error::Other(m),
    }
}

/// Add the `orm` interface to `linker`, resolving the per-invocation [`OrmHost`] via `host`.
struct LinkData;
impl wasmtime::component::HasData for LinkData {
    type Data<'a> = OrmHost<'a>;
}

pub fn add_to_linker<T: Send + 'static>(
    linker: &mut wasmtime::component::Linker<T>,
    host: fn(&mut T) -> OrmHost<'_>,
) -> wasmtime::Result<()> {
    wit::add_to_linker::<T, LinkData>(linker, host)
}

/// The golden-lowering harness: the SDK's cross-language fixtures through the host's real arena
/// rebuild + SQL compiler (PLAN-first-party-ergonomic-sdk §3.5). A test-only seam — it reaches the
/// private `to_core_*` rebuild directly, so nothing is made public for it.
#[cfg(test)]
#[path = "orm_golden.rs"]
mod golden;

#[cfg(test)]
mod tests {
    use super::wit::{Host, HostDatabase};
    use super::*;
    use async_trait::async_trait;
    use boatramp_core::sql::{SqlBackend, SqlError, SqlRows, SqlTransaction};
    use std::sync::{Arc, Mutex};

    type Log = Arc<Mutex<Vec<String>>>;
    struct FakeBackend {
        log: Log,
    }
    struct FakeTxn {
        log: Log,
    }

    #[async_trait]
    impl SqlBackend for FakeBackend {
        async fn begin(&self) -> Result<Box<dyn SqlTransaction>, SqlError> {
            self.log.lock().unwrap().push("begin".into());
            Ok(Box::new(FakeTxn {
                log: self.log.clone(),
            }))
        }
        async fn begin_read_only(&self) -> Result<Box<dyn SqlTransaction>, SqlError> {
            self.begin().await
        }
    }

    #[async_trait]
    impl SqlTransaction for FakeTxn {
        async fn query(&mut self, sql: &str, params: &[SqlValue]) -> Result<SqlRows, SqlError> {
            self.log
                .lock()
                .unwrap()
                .push(format!("query|{sql}|{params:?}"));
            Ok(SqlRows {
                columns: vec!["id".into()],
                rows: vec![vec![SqlValue::Text("row1".into())]],
            })
        }
        async fn execute(&mut self, sql: &str, params: &[SqlValue]) -> Result<u64, SqlError> {
            self.log
                .lock()
                .unwrap()
                .push(format!("execute|{sql}|{params:?}"));
            Ok(1)
        }
        async fn commit(self: Box<Self>) -> Result<(), SqlError> {
            self.log.lock().unwrap().push("commit".into());
            Ok(())
        }
        async fn rollback(self: Box<Self>) -> Result<(), SqlError> {
            Ok(())
        }
    }

    /// A MySQL-dialect fake answering the upsert guard's `information_schema` probes for table `kv`
    /// (`k`, `tenant_id`, `v`): `partitioned` ⇒ its only unique key is `(tenant_id, k)` on a
    /// `utf8mb4_bin` tenant column, else `PRIMARY (k)`; `holds_trigger` ⇒ the account has TRIGGER on
    /// the schema; `triggers` = the UPDATE triggers the TRIGGERS view lists.
    #[derive(Clone, Copy)]
    struct MysqlFacts {
        partitioned: bool,
        holds_trigger: bool,
        triggers: i64,
    }
    struct MysqlFakeBackend {
        log: Log,
        facts: MysqlFacts,
    }
    struct MysqlFakeTxn {
        log: Log,
        facts: MysqlFacts,
    }
    #[async_trait]
    impl SqlBackend for MysqlFakeBackend {
        async fn begin(&self) -> Result<Box<dyn SqlTransaction>, SqlError> {
            Ok(Box::new(MysqlFakeTxn {
                log: self.log.clone(),
                facts: self.facts,
            }))
        }
        async fn begin_read_only(&self) -> Result<Box<dyn SqlTransaction>, SqlError> {
            self.begin().await
        }
        fn dialect(&self) -> boatramp_core::sql::Dialect {
            boatramp_core::sql::Dialect::Mysql
        }
    }
    #[async_trait]
    impl SqlTransaction for MysqlFakeTxn {
        async fn query(&mut self, sql: &str, params: &[SqlValue]) -> Result<SqlRows, SqlError> {
            self.log
                .lock()
                .unwrap()
                .push(format!("query|{sql}|{params:?}"));
            let txt = |s: &str| SqlValue::Text(s.into());
            let one = |n: i64| SqlRows {
                columns: vec!["n".into()],
                rows: vec![vec![SqlValue::Integer(n)]],
            };
            let f = self.facts;
            Ok(if sql.contains("information_schema.TABLES") {
                one(1)
            } else if sql.contains("information_schema.COLUMNS") {
                let tenant_coll = if f.partitioned {
                    "utf8mb4_bin"
                } else {
                    "utf8mb4_0900_ai_ci"
                };
                SqlRows {
                    columns: vec!["c".into(), "coll".into(), "dt".into(), "extra".into()],
                    rows: vec![
                        vec![txt("k"), txt("utf8mb4_0900_ai_ci"), txt("varchar"), txt("")],
                        vec![txt("tenant_id"), txt(tenant_coll), txt("varchar"), txt("")],
                        vec![txt("v"), txt("utf8mb4_0900_ai_ci"), txt("varchar"), txt("")],
                    ],
                }
            } else if sql.contains("information_schema.STATISTICS") {
                SqlRows {
                    columns: vec!["i".into(), "c".into(), "s".into()],
                    rows: if f.partitioned {
                        vec![
                            vec![txt("tk"), txt("tenant_id"), SqlValue::Null],
                            vec![txt("tk"), txt("k"), SqlValue::Null],
                        ]
                    } else {
                        vec![vec![txt("PRIMARY"), txt("k"), SqlValue::Null]]
                    },
                }
            } else if sql.contains("CURRENT_USER()") {
                SqlRows {
                    columns: vec!["u".into()],
                    rows: vec![vec![txt("app@%")]],
                }
            } else if sql.contains("ENABLED_ROLES") {
                SqlRows {
                    columns: vec!["n".into(), "h".into()],
                    rows: vec![],
                }
            } else if sql.contains("PRIVILEGES") {
                one(i64::from(f.holds_trigger))
            } else if sql.contains("information_schema.TRIGGERS") {
                one(f.triggers)
            } else {
                return Err(SqlError::other(format!("unexpected probe: {sql}")));
            })
        }
        async fn execute(&mut self, sql: &str, params: &[SqlValue]) -> Result<u64, SqlError> {
            self.log
                .lock()
                .unwrap()
                .push(format!("execute|{sql}|{params:?}"));
            Ok(1)
        }
        async fn commit(self: Box<Self>) -> Result<(), SqlError> {
            Ok(())
        }
        async fn rollback(self: Box<Self>) -> Result<(), SqlError> {
            Ok(())
        }
    }

    /// LOW-A4 / MEDIUM-N1 (binding seam): a TENANT-SCOPED MySQL upsert runs the guard's probes in the
    /// same transaction and is REFUSED (never executed) unless its unique keys are tenant-partitioned
    /// or the account can see triggers and none exist. Crucially, a DML-only account (no TRIGGER
    /// privilege — the TRIGGERS view answers 0 for it even on a triggered table) is refused on a
    /// shared-key table. A plain insert never probes. Mutation: drop the guard call in `insert` ⇒ the
    /// unsafe upserts execute ⇒ RED.
    #[tokio::test]
    async fn mysql_scoped_upsert_is_refused_unless_provably_safe() {
        let run = |facts: MysqlFacts, conflict: bool| async move {
            let log: Log = Arc::new(Mutex::new(Vec::new()));
            let backend: Arc<dyn SqlBackend> = Arc::new(MysqlFakeBackend {
                log: log.clone(),
                facts,
            });
            let mut sess =
                SqlSession::for_backends([(String::new(), backend)].into_iter().collect())
                    .with_tenancy(Some(crate::tenant::HostTenancy::new(
                        "tenant_id",
                        Some(SqlValue::Text("ten_1".into())),
                        boatramp_core::tenancy::AccessMode::Own,
                        boatramp_core::tenancy::AccessMode::Own,
                    )));
            let mut table = ResourceTable::new();
            let res = {
                let mut host = OrmHost::new(&mut table, &mut sess);
                let db = host.open(String::new()).await.unwrap();
                let ins = wit::InsertQuery {
                    exprs: vec![lit(text("k1")), col("excluded.v")],
                    table: "kv".into(),
                    rows: vec![wit::RowValues {
                        cells: vec![wit::Assignment {
                            column: "k".into(),
                            value: 0,
                        }],
                    }],
                    conflict: conflict.then(|| wit::OnConflict {
                        conflict_columns: vec!["k".into()],
                        update: vec![wit::Assignment {
                            column: "v".into(),
                            value: 1,
                        }],
                    }),
                    scope: None,
                    returning: vec![],
                    select_source: None,
                };
                host.insert(db, ins).await
            };
            let log = log.lock().unwrap().clone();
            (res, log)
        };
        let probed = |log: &[String]| log.iter().any(|l| l.contains("information_schema"));
        let executed = |log: &[String]| log.iter().any(|l| l.starts_with("execute|INSERT"));
        let facts = |partitioned, holds_trigger, triggers| MysqlFacts {
            partitioned,
            holds_trigger,
            triggers,
        };

        // Visible UPDATE trigger, shared key ⇒ refused.
        let (res, log) = run(facts(false, true, 1), true).await;
        assert!(
            res.is_err() && probed(&log) && !executed(&log),
            "{res:?} {log:?}"
        );
        // DML-only account: the trigger view answers 0 (blind), shared key ⇒ refused (N1).
        let (res, log) = run(facts(false, false, 0), true).await;
        assert!(
            res.is_err() && !executed(&log),
            "trigger-blind account refused: {res:?} {log:?}"
        );
        // TRIGGER-privileged account, no UPDATE trigger ⇒ runs.
        let (res, log) = run(facts(false, true, 0), true).await;
        assert!(res.is_ok() && executed(&log), "{res:?} {log:?}");
        assert!(
            log.iter().any(|l| l.contains("ON DUPLICATE KEY UPDATE")),
            "{log:?}"
        );
        // DML-only account on a tenant-partitioned table ⇒ structurally safe ⇒ runs.
        let (res, log) = run(facts(true, false, 0), true).await;
        assert!(res.is_ok() && executed(&log), "{res:?} {log:?}");
        // A plain insert never probes.
        let (res, log) = run(facts(false, false, 1), false).await;
        assert!(
            res.is_ok() && !probed(&log),
            "a plain insert never probes: {log:?}"
        );
    }

    fn session(log: &Log) -> SqlSession {
        let backend: Arc<dyn SqlBackend> = Arc::new(FakeBackend { log: log.clone() });
        SqlSession::for_backends([(String::new(), backend)].into_iter().collect())
    }

    /// A session with a host-resolved tenancy (`tenant_id = "ten_1"`), the same grant on both
    /// axes. This is how Stage 0 scopes every ORM op — the guest never supplies the value.
    fn scoped_session(
        log: &Log,
        read: boatramp_core::tenancy::AccessMode,
        write: boatramp_core::tenancy::AccessMode,
    ) -> SqlSession {
        session(log).with_tenancy(Some(crate::tenant::HostTenancy::new(
            "tenant_id",
            Some(SqlValue::Text("ten_1".into())),
            read,
            write,
        )))
    }

    fn text(s: &str) -> wit::Value {
        wit::Value::Text(s.to_string())
    }
    fn col(name: &str) -> wit::ExprNode {
        wit::ExprNode::Column(name.to_string())
    }
    fn lit(v: wit::Value) -> wit::ExprNode {
        wit::ExprNode::Literal(v)
    }
    fn item(idx: u32) -> wit::SelectItem {
        wit::SelectItem {
            expr: idx,
            alias: None,
        }
    }
    fn cmp(left: u32, op: wit::CmpOp, right: u32) -> wit::PredNode {
        wit::PredNode::Compare(wit::CompareNode { left, op, right })
    }
    fn scope(column: &str, v: wit::Value) -> wit::Scope {
        wit::Scope {
            column: column.to_string(),
            value: v,
        }
    }

    fn empty_select(table: &str) -> wit::SelectQuery {
        wit::SelectQuery {
            exprs: vec![],
            preds: vec![],
            table: table.to_string(),
            table_alias: None,
            columns: vec![],
            joins: vec![],
            filter: None,
            scope: None,
            group_by: vec![],
            having: None,
            distinct: false,
            distinct_on: vec![],
            order: vec![],
            limit: None,
            offset: None,
            union: None,
        }
    }

    fn empty_body(table: &str) -> wit::SelectBody {
        wit::SelectBody {
            exprs: vec![],
            preds: vec![],
            table: table.to_string(),
            table_alias: None,
            columns: vec![],
            joins: vec![],
            filter: None,
            scope: None,
            group_by: vec![],
            having: None,
            distinct: false,
            distinct_on: vec![],
            order: vec![],
            limit: None,
            offset: None,
        }
    }

    #[tokio::test]
    async fn read_own_without_a_resolved_source_fails_closed() {
        use boatramp_core::tenancy::AccessMode;
        let log = Arc::new(Mutex::new(Vec::new()));
        // Own read grant, but no resolved tenant value (anonymous request): must refuse, never run.
        let mut sess = session(&log).with_tenancy(Some(crate::tenant::HostTenancy::new(
            "tenant_id",
            None,
            AccessMode::Own,
            AccessMode::None,
        )));
        let mut table = ResourceTable::new();
        let mut host = OrmHost::new(&mut table, &mut sess);
        let db = host.open(String::new()).await.unwrap();
        let err = host
            .select(db, empty_select("work_order"))
            .await
            .unwrap_err();
        assert!(matches!(err, wit::Error::Other(m) if m.contains("no verified tenant source")));
        // Nothing reached the backend.
        assert!(log.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn all_mode_read_runs_unscoped() {
        use boatramp_core::tenancy::AccessMode;
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut sess = scoped_session(&log, AccessMode::All, AccessMode::None);
        let mut table = ResourceTable::new();
        {
            let mut host = OrmHost::new(&mut table, &mut sess);
            let db = host.open(String::new()).await.unwrap();
            host.select(db, empty_select("work_order")).await.unwrap();
        }
        let log = log.lock().unwrap();
        // `all` injects no tenant predicate — the select is unscoped by design.
        assert!(
            log.iter()
                .any(|l| l.starts_with("query|SELECT * FROM work_order|"))
        );
        assert!(!log.iter().any(|l| l.contains("tenant_id")));
    }

    #[tokio::test]
    async fn a_union_branch_and_insert_select_source_are_both_scoped() {
        use boatramp_core::tenancy::AccessMode;
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut sess = scoped_session(&log, AccessMode::Own, AccessMode::Own);
        let mut table = ResourceTable::new();
        {
            let mut host = OrmHost::new(&mut table, &mut sess);
            let db = host.open(String::new()).await.unwrap();
            let rep = db.rep();

            // SELECT * FROM live UNION SELECT * FROM archived — BOTH sides must be scoped.
            let sel = wit::SelectQuery {
                union: Some(wit::UnionArm {
                    all: false,
                    body: empty_body("archived"),
                }),
                ..empty_select("live")
            };
            host.select(db, sel).await.unwrap();

            // INSERT INTO dst (id) SELECT id FROM src — the source read must be scoped.
            let ins = wit::InsertQuery {
                exprs: vec![],
                table: "dst".into(),
                rows: vec![],
                conflict: None,
                scope: None,
                returning: vec![],
                select_source: Some(wit::InsertSelect {
                    columns: vec!["id".into()],
                    source: {
                        let mut b = empty_body("src");
                        b.exprs = vec![col("id")];
                        b.columns = vec![item(0)];
                        b
                    },
                }),
            };
            host.insert(Resource::new_own(rep), ins).await.unwrap();
        }
        let log = log.lock().unwrap();
        // Both union arms carry the tenant predicate — no branch leaks across tenants.
        assert!(log.iter().any(|l| l.starts_with(
            "query|SELECT * FROM live WHERE tenant_id = ?1 UNION SELECT * FROM archived WHERE tenant_id = ?2|"
        )));
        // The INSERT…SELECT source is read-scoped AND the target tenant column is host-forced
        // (appended, bound to the resolved tenant) — the guest can't forge the written tenant.
        assert!(log.iter().any(|l| l.starts_with(
            "execute|INSERT INTO dst (id, tenant_id) SELECT id, ?1 FROM src WHERE tenant_id = ?2|"
        ) && l.contains("ten_1")));
    }

    #[tokio::test]
    async fn select_insert_update_compile_and_reach_the_backend() {
        use boatramp_core::tenancy::AccessMode;
        let log = Arc::new(Mutex::new(Vec::new()));
        // Host-resolved tenancy scopes every op to `tenant_id = "ten_1"`. Each query below also
        // carries a *guest-supplied* scope naming a DIFFERENT tenant ("ATTACKER") — the host must
        // ignore it entirely and inject its own resolved value (the Stage 0 invariant).
        let mut sess = scoped_session(&log, AccessMode::Own, AccessMode::Own);
        let mut table = ResourceTable::new();
        {
            let mut host = OrmHost::new(&mut table, &mut sess);
            let db = host.open(String::new()).await.unwrap();
            let rep = db.rep();

            // SELECT id FROM work_order WHERE tenant_id=? AND project_id=? ORDER BY created_at DESC LIMIT 10
            let sel = wit::SelectQuery {
                exprs: vec![
                    col("id"),          // 0
                    col("project_id"),  // 1
                    lit(text("prj_1")), // 2
                    col("created_at"),  // 3
                ],
                preds: vec![cmp(1, wit::CmpOp::Eq, 2)], // 0
                columns: vec![item(0)],
                filter: Some(0),
                scope: Some(scope("tenant_id", text("ATTACKER"))),
                order: vec![wit::OrderTerm {
                    expr: 3,
                    dir: wit::Direction::Desc,
                }],
                limit: Some(10),
                ..empty_select("work_order")
            };
            let res = host.select(db, sel).await.unwrap();
            assert_eq!(res.columns, vec!["id".to_string()]);
            assert!(matches!(&res.rows[0].values[0], wit::Value::Text(s) if s == "row1"));

            // INSERT INTO work_area (id) VALUES (?) — the host stamps tenant_id itself.
            let ins = wit::InsertQuery {
                exprs: vec![lit(text("wa_1"))],
                table: "work_area".into(),
                rows: vec![wit::RowValues {
                    cells: vec![wit::Assignment {
                        column: "id".into(),
                        value: 0,
                    }],
                }],
                conflict: None,
                scope: Some(scope("tenant_id", text("ATTACKER"))),
                returning: vec![],
                select_source: None,
            };
            assert_eq!(host.insert(Resource::new_own(rep), ins).await.unwrap(), 1);

            // UPDATE supplier_invoice SET payment_gate=? WHERE id=? — the host conjoins the scope.
            let upd = wit::UpdateQuery {
                exprs: vec![lit(text("paid")), col("id"), lit(text("inv_1"))],
                preds: vec![cmp(1, wit::CmpOp::Eq, 2)],
                table: "supplier_invoice".into(),
                set: vec![wit::Assignment {
                    column: "payment_gate".into(),
                    value: 0,
                }],
                filter: 0,
                scope: None,
                returning: vec![],
            };
            host.update(Resource::new_own(rep), upd).await.unwrap();
        }
        let _ = sess.finalize(true).await;

        let log = log.lock().unwrap();
        assert_eq!(log[0], "begin");
        // The guest's "ATTACKER" tenant never reaches the backend — only the host's "ten_1".
        assert!(
            !log.iter().any(|l| l.contains("ATTACKER")),
            "guest-supplied scope must be ignored"
        );
        assert!(log.iter().any(|l| l.starts_with(
            "query|SELECT id FROM work_order WHERE tenant_id = ?1 AND project_id = ?2 ORDER BY created_at DESC LIMIT 10|"
        ) && l.contains("ten_1")));
        assert!(log.iter().any(|l| {
            l.starts_with("execute|INSERT INTO work_area (id, tenant_id) VALUES (?1, ?2)|")
                && l.contains("ten_1")
        }));
        assert!(log.iter().any(|l| l.starts_with(
            "execute|UPDATE supplier_invoice SET payment_gate = ?1 WHERE tenant_id = ?2 AND id = ?3|"
        )));
        assert_eq!(log.last().unwrap(), "commit");
    }

    #[tokio::test]
    async fn nested_predicate_and_aggregate_rebuild_from_the_arena() {
        // SELECT count(*) FROM t WHERE (a = ? OR b = ?) AND NOT c = ?
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut sess = session(&log);
        let mut table = ResourceTable::new();
        let mut host = OrmHost::new(&mut table, &mut sess);
        let db = host.open(String::new()).await.unwrap();

        let sel = wit::SelectQuery {
            exprs: vec![
                wit::ExprNode::Star,            // 0
                col("a"),                       // 1
                lit(wit::Value::Integer(1)),    // 2
                col("b"),                       // 3
                lit(wit::Value::Integer(2)),    // 4
                col("c"),                       // 5
                lit(wit::Value::Boolean(true)), // 6
            ],
            preds: vec![
                cmp(1, wit::CmpOp::Eq, 2),       // 0: a = ?
                cmp(3, wit::CmpOp::Eq, 4),       // 1: b = ?
                wit::PredNode::Disj(vec![0, 1]), // 2: (a=? OR b=?)
                cmp(5, wit::CmpOp::Eq, 6),       // 3: c = ?
                wit::PredNode::Negate(3),        // 4: NOT c=?
                wit::PredNode::Conj(vec![2, 4]), // 5: (..) AND NOT ..
            ],
            columns: vec![item(0)], // count(*) via aggregate below
            filter: Some(5),
            ..empty_select("t")
        };
        // Turn column 0 (Star) into count(*) by wrapping it — rebuild the select with an
        // aggregate select-item instead.
        let sel = wit::SelectQuery {
            exprs: {
                let mut e = sel.exprs;
                e.push(wit::ExprNode::Aggregate(wit::AggNode {
                    agg: wit::Agg::Count,
                    arg: 0,
                })); // 7: count(*)
                e
            },
            columns: vec![item(7)],
            ..sel
        };
        host.select(db, sel).await.unwrap();

        let log = log.lock().unwrap();
        assert!(
            log.iter().any(|l| l.starts_with(
                "query|SELECT count(*) FROM t WHERE (a = ?1 OR b = ?2) AND NOT c = ?3|"
            )),
            "got: {log:?}"
        );
    }

    #[tokio::test]
    async fn group_by_having_and_count_distinct_rebuild_from_the_arena_and_are_host_scoped() {
        // SELECT label, count(DISTINCT sku) AS variants FROM line_item
        //   GROUP BY label HAVING count(*) > ?        [guest-built via the flat expr/pred arena]
        //
        // Proves two things at once:
        //   (1) the `group-by` / `having` / `count-distinct` arena lowers to the core builder intact
        //       (no round-trip existed for group-by/having, and none for the new count-distinct), and
        //   (2) per the `all_mode`/`read_own` precedents, the guest-supplied `scope` is DROPPED and the
        //       HOST `force_scope` is conjoined into the WHERE — i.e. the tenant predicate lands
        //       PRE-aggregation, so no other tenant's rows can enter any group / count / distinct-count.
        use boatramp_core::tenancy::AccessMode;
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut sess = scoped_session(&log, AccessMode::Own, AccessMode::Own);
        let mut table = ResourceTable::new();
        {
            let mut host = OrmHost::new(&mut table, &mut sess);
            let db = host.open(String::new()).await.unwrap();

            let sel = wit::SelectQuery {
                exprs: vec![
                    col("label"),        // 0
                    col("sku"),          // 1
                    wit::ExprNode::Star, // 2
                    wit::ExprNode::Aggregate(wit::AggNode {
                        agg: wit::Agg::CountDistinct,
                        arg: 1,
                    }), // 3: count(DISTINCT sku)
                    wit::ExprNode::Aggregate(wit::AggNode {
                        agg: wit::Agg::Count,
                        arg: 2,
                    }), // 4: count(*)
                    lit(wit::Value::Integer(1)), // 5
                ],
                preds: vec![cmp(4, wit::CmpOp::Gt, 5)], // 0: count(*) > ?
                columns: vec![
                    item(0),
                    wit::SelectItem {
                        expr: 3,
                        alias: Some("variants".into()),
                    },
                ],
                group_by: vec![0],
                having: Some(0),
                // A guest-forged scope that MUST be ignored (Stage 0 drops it; the host forces its own).
                scope: Some(scope("tenant_id", text("ATTACKER"))),
                ..empty_select("line_item")
            };
            host.select(db, sel).await.unwrap();
        }

        let log = log.lock().unwrap();
        assert!(
            log.iter().any(|l| l.starts_with(
                "query|SELECT label, count(DISTINCT sku) AS variants FROM line_item \
                 WHERE tenant_id = ?1 GROUP BY label HAVING count(*) > ?2|"
            )),
            "grouped count-distinct must lower intact and be host-scoped pre-aggregation, got: {log:?}"
        );
        // The guest's forged tenant never reaches the backend; the host's own tenant does.
        assert!(
            !log.iter().any(|l| l.contains("ATTACKER")),
            "guest-supplied scope must be dropped, got: {log:?}"
        );
        assert!(
            log.iter().any(|l| l.contains("ten_1")),
            "host tenant must be bound, got: {log:?}"
        );
    }

    #[tokio::test]
    async fn a_forward_arena_index_is_rejected() {
        // A pred whose child references itself/forward (>= its own index) must be refused.
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut sess = session(&log);
        let mut table = ResourceTable::new();
        let mut host = OrmHost::new(&mut table, &mut sess);
        let db = host.open(String::new()).await.unwrap();
        let sel = wit::SelectQuery {
            preds: vec![wit::PredNode::Negate(0)], // 0 references 0 → cycle
            filter: Some(0),
            ..empty_select("t")
        };
        let err = host.select(db, sel).await.unwrap_err();
        assert!(matches!(err, wit::Error::Syntax(_)));
        assert!(log.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn vector_distance_rebuilds_from_the_arena_then_fails_closed_on_sqlite() {
        // A pgvector nearest-neighbour `ORDER BY` rebuilds from the expr arena (distance node
        // with two children + a bound vector literal), then the default SQLite backend refuses
        // it — vector distance is Postgres-only.
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut sess = session(&log);
        let mut table = ResourceTable::new();
        let mut host = OrmHost::new(&mut table, &mut sess);
        let db = host.open(String::new()).await.unwrap();
        let sel = wit::SelectQuery {
            exprs: vec![
                col("id"),                                         // 0
                col("embedding"),                                  // 1
                wit::ExprNode::VectorLiteral("[0.1, 0.2]".into()), // 2
                wit::ExprNode::Distance(wit::DistanceNode {
                    left: 1,
                    right: 2,
                    metric: wit::DistanceMetric::Cosine,
                }), // 3
            ],
            columns: vec![item(0)],
            order: vec![wit::OrderTerm {
                expr: 3,
                dir: wit::Direction::Asc,
            }],
            limit: Some(5),
            ..empty_select("doc")
        };
        let err = host.select(db, sel).await.unwrap_err();
        assert!(matches!(err, wit::Error::Syntax(_)));
        // Refused at compile time — the backend was never queried.
        assert!(log.lock().unwrap().is_empty());
    }

    /// A correlated roll-up in the select list: `related-aggregate` at expr 2, its filter
    /// `element.order_id = work_order.id` in the pred arena (exprs 0/1). Both filter exprs are
    /// below the roll-up's index, so it rebuilds and reaches the backend as a scalar subquery.
    fn correlated_count_select() -> wit::SelectQuery {
        wit::SelectQuery {
            exprs: vec![
                col("element.order_id"), // 0
                col("work_order.id"),    // 1
                wit::ExprNode::RelatedAggregate(wit::RelatedAggregateNode {
                    agg: wit::Agg::Count,
                    arg: None, // count(*)
                    table: "element".into(),
                    filter: 0, // preds[0]
                }), // 2
            ],
            preds: vec![cmp(0, wit::CmpOp::Eq, 1)],
            columns: vec![item(2)],
            ..empty_select("work_order")
        }
    }

    #[cfg(feature = "orm-subquery")]
    #[tokio::test]
    async fn related_aggregate_rebuilds_from_the_arena_and_reaches_the_backend() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut sess = session(&log);
        let mut table = ResourceTable::new();
        let mut host = OrmHost::new(&mut table, &mut sess);
        let db = host.open(String::new()).await.unwrap();
        host.select(db, correlated_count_select()).await.unwrap();
        let log = log.lock().unwrap();
        assert!(
            log.iter().any(|l| l.starts_with(
                "query|SELECT (SELECT count(*) FROM element WHERE element.order_id = work_order.id) FROM work_order|"
            )),
            "got: {log:?}"
        );
    }

    #[cfg(feature = "orm-subquery")]
    #[tokio::test]
    async fn in_subquery_rebuilds_from_the_arena() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut sess = session(&log);
        let mut table = ResourceTable::new();
        let mut host = OrmHost::new(&mut table, &mut sess);
        let db = host.open(String::new()).await.unwrap();
        // SELECT x FROM access WHERE doc_id IN (SELECT id FROM document WHERE tenant_id = ?1)
        let sel = wit::SelectQuery {
            exprs: vec![
                col("doc_id"),      // 0
                col("tenant_id"),   // 1
                lit(text("ten_1")), // 2
                col("x"),           // 3
            ],
            preds: vec![
                cmp(1, wit::CmpOp::Eq, 2), // 0: the subquery filter
                wit::PredNode::InSubquery(wit::InSubqueryNode {
                    expr: 0,
                    column: "id".into(),
                    table: "document".into(),
                    filter: 0,
                    negated: false,
                }), // 1
            ],
            columns: vec![item(3)],
            filter: Some(1),
            ..empty_select("access")
        };
        host.select(db, sel).await.unwrap();
        assert!(log.lock().unwrap().iter().any(|l| l.starts_with(
            "query|SELECT x FROM access WHERE doc_id IN (SELECT id FROM document WHERE tenant_id = ?1)|"
        )));
    }

    #[cfg(feature = "orm-subquery")]
    #[tokio::test]
    async fn related_aggregate_filter_cannot_reference_the_rollup_itself() {
        // The filter pred compares against expr 2 — the roll-up itself. The expr upper-bound
        // (the roll-up's own index) rejects the self/forward reference, so the cross-arena
        // pred→expr edge can't form a cycle and the host never recurses without end.
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut sess = session(&log);
        let mut table = ResourceTable::new();
        let mut host = OrmHost::new(&mut table, &mut sess);
        let db = host.open(String::new()).await.unwrap();
        let sel = wit::SelectQuery {
            preds: vec![cmp(0, wit::CmpOp::Eq, 2)], // element.order_id = <the roll-up expr 2>
            ..correlated_count_select()
        };
        let err = host.select(db, sel).await.unwrap_err();
        assert!(matches!(err, wit::Error::Syntax(_)));
        assert!(log.lock().unwrap().is_empty());
    }

    #[cfg(not(feature = "orm-subquery"))]
    #[tokio::test]
    async fn related_aggregate_is_refused_without_the_orm_subquery_feature() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut sess = session(&log);
        let mut table = ResourceTable::new();
        let mut host = OrmHost::new(&mut table, &mut sess);
        let db = host.open(String::new()).await.unwrap();
        let err = host
            .select(db, correlated_count_select())
            .await
            .unwrap_err();
        assert!(matches!(err, wit::Error::Syntax(_)));
        assert!(log.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn unbounded_update_is_refused_before_the_backend() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut sess = session(&log);
        let mut table = ResourceTable::new();
        let mut host = OrmHost::new(&mut table, &mut sess);
        let db = host.open(String::new()).await.unwrap();
        let upd = wit::UpdateQuery {
            exprs: vec![lit(wit::Value::Integer(1))],
            preds: vec![wit::PredNode::Conj(vec![])], // empty AND, no scope
            table: "t".into(),
            set: vec![wit::Assignment {
                column: "x".into(),
                value: 0,
            }],
            filter: 0,
            scope: None,
            returning: vec![],
        };
        let err = host.update(db, upd).await.unwrap_err();
        assert!(matches!(err, wit::Error::Syntax(_)));
        // Refused at compile time — the backend was never opened.
        assert!(log.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn delete_compiles_and_reaches_the_backend() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut sess = session(&log);
        let mut table = ResourceTable::new();
        {
            let mut host = OrmHost::new(&mut table, &mut sess);
            let db = host.open(String::new()).await.unwrap();
            // DELETE FROM payment WHERE id = ?1
            let del = wit::DeleteQuery {
                exprs: vec![col("id"), lit(text("pay_1"))],
                preds: vec![cmp(0, wit::CmpOp::Eq, 1)],
                table: "payment".into(),
                filter: 0,
                scope: None,
                returning: vec![],
            };
            assert_eq!(host.delete(db, del).await.unwrap(), 1);
        }
        let _ = sess.finalize(true).await;
        let log = log.lock().unwrap();
        assert!(
            log.iter()
                .any(|l| l.starts_with("execute|DELETE FROM payment WHERE id = ?1|"))
        );
    }

    #[tokio::test]
    async fn delete_returning_runs_via_the_query_path() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut sess = session(&log);
        let mut table = ResourceTable::new();
        {
            let mut host = OrmHost::new(&mut table, &mut sess);
            let db = host.open(String::new()).await.unwrap();
            // DELETE FROM pending_signup WHERE slug = ?1 RETURNING slug (consume-and-read)
            let del = wit::DeleteQuery {
                exprs: vec![col("slug"), lit(text("acme"))],
                preds: vec![cmp(0, wit::CmpOp::Eq, 1)],
                table: "pending_signup".into(),
                filter: 0,
                scope: None,
                returning: vec![item(0)],
            };
            // Runs through the query path so the RETURNING rows come back.
            let res = host.delete_returning(db, del).await.unwrap();
            assert_eq!(res.columns, vec!["id".to_string()]); // fake backend's canned rows
        }
        let _ = sess.finalize(true).await;
        let log = log.lock().unwrap();
        assert!(log.iter().any(|l| {
            l.starts_with("query|DELETE FROM pending_signup WHERE slug = ?1 RETURNING slug|")
        }));
    }

    #[tokio::test]
    async fn case_expression_rebuilds_from_the_arena() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut sess = session(&log);
        let mut table = ResourceTable::new();
        {
            let mut host = OrmHost::new(&mut table, &mut sess);
            let db = host.open(String::new()).await.unwrap();
            // SELECT (CASE WHEN state = ?1 THEN ?2 ELSE ?3 END) FROM t
            let sel = wit::SelectQuery {
                exprs: vec![
                    col("state"),                // 0
                    lit(text("open")),           // 1
                    lit(wit::Value::Integer(1)), // 2
                    lit(wit::Value::Integer(0)), // 3
                    wit::ExprNode::CaseExpr(wit::CaseNode {
                        branches: vec![wit::CaseBranch { when: 0, then: 2 }],
                        otherwise: Some(3),
                    }), // 4
                ],
                preds: vec![cmp(0, wit::CmpOp::Eq, 1)], // pred 0
                columns: vec![item(4)],
                ..empty_select("t")
            };
            let _ = host.select(db, sel).await.unwrap();
        }
        let _ = sess.finalize(true).await;
        assert!(log.lock().unwrap().iter().any(|l| {
            l.starts_with("query|SELECT (CASE WHEN state = ?1 THEN ?2 ELSE ?3 END) FROM t|")
        }));
    }

    #[tokio::test]
    async fn union_rebuilds_from_the_nested_body() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut sess = session(&log);
        let mut table = ResourceTable::new();
        {
            let mut host = OrmHost::new(&mut table, &mut sess);
            let db = host.open(String::new()).await.unwrap();
            // SELECT slug FROM pending_signup WHERE slug=?1 UNION SELECT slug FROM reserved WHERE slug=?2
            let branch = wit::SelectBody {
                exprs: vec![col("slug"), lit(text("acme"))],
                preds: vec![cmp(0, wit::CmpOp::Eq, 1)],
                table: "reserved".into(),
                table_alias: None,
                columns: vec![item(0)],
                joins: vec![],
                filter: Some(0),
                scope: None,
                group_by: vec![],
                having: None,
                distinct: false,
                distinct_on: vec![],
                order: vec![],
                limit: None,
                offset: None,
            };
            let sel = wit::SelectQuery {
                exprs: vec![col("slug"), lit(text("acme"))],
                preds: vec![cmp(0, wit::CmpOp::Eq, 1)],
                columns: vec![item(0)],
                filter: Some(0),
                union: Some(wit::UnionArm {
                    all: false,
                    body: branch,
                }),
                ..empty_select("pending_signup")
            };
            host.select(db, sel).await.unwrap();
        }
        let _ = sess.finalize(true).await;
        assert!(log.lock().unwrap().iter().any(|l| l.starts_with(
            "query|SELECT slug FROM pending_signup WHERE slug = ?1 UNION SELECT slug FROM reserved WHERE slug = ?2|"
        )));
    }

    #[tokio::test]
    async fn insert_from_select_rebuilds_from_the_nested_body() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut sess = session(&log);
        let mut table = ResourceTable::new();
        {
            let mut host = OrmHost::new(&mut table, &mut sess);
            let db = host.open(String::new()).await.unwrap();
            // INSERT INTO ref (a) SELECT x FROM src WHERE id = ?1
            let source = wit::SelectBody {
                exprs: vec![col("x"), col("id"), lit(text("s1"))],
                preds: vec![cmp(1, wit::CmpOp::Eq, 2)],
                table: "src".into(),
                table_alias: None,
                columns: vec![item(0)],
                joins: vec![],
                filter: Some(0),
                scope: None,
                group_by: vec![],
                having: None,
                distinct: false,
                distinct_on: vec![],
                order: vec![],
                limit: None,
                offset: None,
            };
            let ins = wit::InsertQuery {
                exprs: vec![],
                table: "ref".into(),
                rows: vec![],
                conflict: None,
                scope: None,
                returning: vec![],
                select_source: Some(wit::InsertSelect {
                    columns: vec!["a".into()],
                    source,
                }),
            };
            assert_eq!(host.insert(db, ins).await.unwrap(), 1);
        }
        let _ = sess.finalize(true).await;
        assert!(log.lock().unwrap().iter().any(|l| {
            l.starts_with("execute|INSERT INTO ref (a) SELECT x FROM src WHERE id = ?1|")
        }));
    }

    #[tokio::test]
    async fn unbounded_delete_is_refused_before_the_backend() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut sess = session(&log);
        let mut table = ResourceTable::new();
        let mut host = OrmHost::new(&mut table, &mut sess);
        let db = host.open(String::new()).await.unwrap();
        let del = wit::DeleteQuery {
            exprs: vec![],
            preds: vec![wit::PredNode::Conj(vec![])], // empty AND, no scope
            table: "t".into(),
            filter: 0,
            scope: None,
            returning: vec![],
        };
        let err = host.delete(db, del).await.unwrap_err();
        assert!(matches!(err, wit::Error::Syntax(_)));
        assert!(log.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn open_unknown_database_is_not_granted() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut sess = session(&log); // only the default "" is granted
        let mut table = ResourceTable::new();
        let mut host = OrmHost::new(&mut table, &mut sess);
        assert!(host.open("nope".into()).await.is_err());
    }

    /// Append-only drift guard for the shared `sql-types.value` variant (PLAN v2).
    ///
    /// `value` appears in **result** position (`query-result`), so its cases are
    /// **covariant**: adding a case is a structural break for every already-deployed
    /// `sql`/`orm` guest (the guest's linker has the old, narrower type — wasmtime
    /// rejects instantiation with "a matching implementation was not found"). Because
    /// the `boatramp:handlers` package is deliberately unversioned (linking identity is
    /// not a capability advertisement), the only safe evolution *within a major* is
    /// append-only, and even an append is a guest-recompile event gated at deploy by
    /// `requires` — never a silent add.
    ///
    /// This match has **no wildcard arm on purpose**: any change to the variant — a
    /// removed/renamed case (a covariance break that must never ship) or a newly
    /// appended case (which must be a conscious, reviewed, `requires`-gated act) — fails
    /// to compile here first. Update this baseline only alongside a deliberate,
    /// documented capability change (and bump `HOST_HANDLERS_VERSION` + the feature
    /// registry accordingly).
    #[test]
    fn sql_value_variant_is_append_only_baseline() {
        fn assert_frozen(v: wit::Value) {
            match v {
                wit::Value::Null => {}
                wit::Value::Boolean(_) => {}
                wit::Value::Integer(_) => {}
                wit::Value::Float(_) => {}
                wit::Value::Text(_) => {}
                wit::Value::Blob(_) => {}
                // Appended in 0.3.0 — the JSON document capability. A guest that reads a
                // `json` column declares `requires: ["sql-json"]` so a host that predates
                // it fails the deploy loud rather than wrongly binding the column.
                wit::Value::Json(_) => {}
            }
        }
        assert_frozen(wit::Value::Null);
    }

    // ---- 5b: target WRITE binding-level wiring (the WIT insert/update/delete entry points) -----

    /// An orm session whose tenancy is a **target write** principal for tenant `B` on `products`
    /// (public subset `published = true AND deleted_at IS NULL`), with the given SET-allowlist.
    fn target_write_session(log: &Log, write: &[&str]) -> SqlSession {
        use boatramp_core::tenancy::{
            PublicCmp, PublicLiteral, PublicPredicate, PublicSubset, PublicTerm, TableScope,
            TenancySchema,
        };
        use std::collections::BTreeMap;
        let mut schema = TenancySchema {
            default_tenant_key: "tenant_id".into(),
            tables: BTreeMap::from([("products".into(), TableScope::Tenant)]),
            ..Default::default()
        };
        schema.public_subsets.insert(
            "products".into(),
            PublicSubset {
                predicate: PublicPredicate {
                    terms: vec![
                        PublicTerm::Cmp {
                            column: "published".into(),
                            op: PublicCmp::Eq,
                            value: PublicLiteral::Bool(true),
                        },
                        PublicTerm::Null {
                            column: "deleted_at".into(),
                            negated: false,
                        },
                    ],
                },
                world_public: true,
                listable: true,
            },
        );
        session(log).with_tenancy(Some(crate::tenant::HostTenancy::target(
            SqlValue::Text("tenant_B".into()),
            boatramp_core::tenancy::AccessMode::Own,
            &schema,
            "products",
            &write.iter().map(ToString::to_string).collect::<Vec<_>>(),
            true,
        )))
    }

    /// The WIT `insert` entry point, under a target write grant on `title`, force-stamps tenant=B +
    /// the public-visibility columns and reaches the backend confined — the guest set only `title`.
    #[tokio::test]
    async fn target_insert_via_the_binding_confines_to_b_public() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut sess = target_write_session(&log, &["title"]);
        let mut table = ResourceTable::new();
        {
            let mut host = OrmHost::new(&mut table, &mut sess);
            let db = host.open(String::new()).await.unwrap();
            let ins = wit::InsertQuery {
                exprs: vec![lit(text("Hello"))],
                table: "products".into(),
                rows: vec![wit::RowValues {
                    cells: vec![wit::Assignment {
                        column: "title".into(),
                        value: 0,
                    }],
                }],
                conflict: None,
                scope: None,
                returning: vec![],
                select_source: None,
            };
            host.insert(db, ins).await.unwrap();
        }
        let log = log.lock().unwrap();
        let ran = log
            .iter()
            .find(|l| l.starts_with("execute|INSERT"))
            .expect("an insert ran");
        // Every forced column reaches the backend; the guest title too.
        assert!(ran.contains("tenant_id"), "{ran}");
        assert!(ran.contains("published"), "{ran}");
        assert!(ran.contains("deleted_at"), "{ran}");
        assert!(ran.contains("tenant_B") && ran.contains("Hello"), "{ran}");
    }

    /// The binding refuses a target INSERT that sets a non-allowlisted column, and never reaches the
    /// backend.
    #[tokio::test]
    async fn target_insert_via_the_binding_refuses_a_non_allowlisted_column() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut sess = target_write_session(&log, &["title"]);
        let mut table = ResourceTable::new();
        let mut host = OrmHost::new(&mut table, &mut sess);
        let db = host.open(String::new()).await.unwrap();
        let ins = wit::InsertQuery {
            exprs: vec![lit(wit::Value::Integer(9))],
            table: "products".into(),
            rows: vec![wit::RowValues {
                cells: vec![wit::Assignment {
                    column: "price".into(),
                    value: 0,
                }],
            }],
            conflict: None,
            scope: None,
            returning: vec![],
            select_source: None,
        };
        assert!(
            host.insert(db, ins).await.is_err(),
            "non-allowlisted column must be refused"
        );
        assert!(
            !log.lock()
                .unwrap()
                .iter()
                .any(|l| l.starts_with("execute|")),
            "nothing reached the backend"
        );
    }

    /// A read-only target route (empty allowlist) denies the write axis at `scope_for(Write)`.
    #[tokio::test]
    async fn target_insert_via_the_binding_refuses_a_read_only_route() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut sess = target_write_session(&log, &[]);
        let mut table = ResourceTable::new();
        let mut host = OrmHost::new(&mut table, &mut sess);
        let db = host.open(String::new()).await.unwrap();
        let ins = wit::InsertQuery {
            exprs: vec![lit(text("x"))],
            table: "products".into(),
            rows: vec![wit::RowValues {
                cells: vec![wit::Assignment {
                    column: "title".into(),
                    value: 0,
                }],
            }],
            conflict: None,
            scope: None,
            returning: vec![],
            select_source: None,
        };
        assert!(
            host.insert(db, ins).await.is_err(),
            "a read-only target denies writes"
        );
    }

    /// attach_reference via the binding is refused on a READ-ONLY target route (no write axis) — the
    /// binding's `scope_for(Write)` gate (which a `handle`-resolved target also hits, G1). Never
    /// reaches the backend.
    #[tokio::test]
    async fn target_attach_reference_via_the_binding_refuses_a_read_only_route() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut sess = target_write_session(&log, &[]); // read-only target
        let mut table = ResourceTable::new();
        let mut host = OrmHost::new(&mut table, &mut sess);
        let db = host.open(String::new()).await.unwrap();
        let q = wit::AttachReferenceQuery {
            exprs: vec![lit(text("prod_1")), lit(text("nice"))],
            child: "favorites".into(),
            parent: "products".into(),
            ref_column: "id".into(),
            ref_value: 0,
            set: vec![wit::Assignment {
                column: "note".into(),
                value: 1,
            }],
        };
        assert!(
            host.attach_reference(db, q).await.is_err(),
            "attach_reference on a read-only target route is refused"
        );
        assert!(
            !log.lock()
                .unwrap()
                .iter()
                .any(|l| l.starts_with("execute|")),
            "nothing reached the backend"
        );
    }

    /// A target DELETE via the binding is refused (target writes are INSERT/UPDATE only).
    #[tokio::test]
    async fn target_delete_via_the_binding_is_refused() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut sess = target_write_session(&log, &["title"]);
        let mut table = ResourceTable::new();
        let mut host = OrmHost::new(&mut table, &mut sess);
        let db = host.open(String::new()).await.unwrap();
        let del = wit::DeleteQuery {
            exprs: vec![col("id"), lit(text("p1"))],
            preds: vec![cmp(0, wit::CmpOp::Eq, 1)],
            table: "products".into(),
            filter: 0,
            scope: None,
            returning: vec![],
        };
        assert!(
            host.delete(db, del).await.is_err(),
            "a target DELETE is refused"
        );
        assert!(
            !log.lock()
                .unwrap()
                .iter()
                .any(|l| l.starts_with("execute|")),
            "nothing reached the backend"
        );
    }
}
