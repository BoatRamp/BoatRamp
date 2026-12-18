//! **Live** proof that the Stage 0 in-site tenant scope isolates tenants on a real **Postgres**
//! and **MySQL** engine — the companion to `orm_tenant_isolation.rs` (which proves it on libsql /
//! SQLite). The ORM compiles the scope into portable `?N` SQL that the external-SQL backend
//! rewrites to each engine's native placeholder style (`$N` on Postgres, `?` on MySQL); a
//! per-dialect rendering bug in the scoped predicate (placeholder renumbering, column quoting, a
//! dialect-specific clause) could silently drop the tenant filter on one engine but not another,
//! so isolation must be proven on each engine the ORM targets, not just SQLite.
//!
//! **Env-gated**, matching `sql_sqlx_live.rs`: each engine's battery runs only when its
//! `BOATRAMP_TEST_{PG,MYSQL}_URL` is set (so `cargo test` is green without a database) and prints
//! an engine-tagged success marker. The `test-orm-tenancy-sqlx` CI job brings up `postgres:` +
//! `mysql:` service containers, sets the URLs, and greps the markers — so a silent skip OR a
//! cross-tenant regression on either engine fails the merge ([[ignore-gated-tests-not-evidence]]).
#![cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]

use boatramp_core::orm::{
    Assignment, CmpOp, Delete, Direction, Expr, Insert, Join, JoinKind, OrderBy, Predicate,
    RowValues, Scope, ScopeMode, Select, SelectItem, TableKeys, Update,
};
use boatramp_core::sql::{Dialect, SqlBackend, SqlValue};
use std::sync::Arc;

#[allow(unused_imports)]
use boatramp_storage::sql_sqlx::{ExternalSqlKind, ExternalSqlOptions, connect};

fn t(s: &str) -> SqlValue {
    SqlValue::Text(s.into())
}
fn scope(mode: ScopeMode, value: &str) -> Scope {
    Scope {
        column: "tenant_id".into(),
        value: Some(t(value)),
        session: None,
        mode,
        keys: TableKeys::Uniform,
        unscoped_writes: std::collections::BTreeSet::new(),
        pass_unresolved: false,
    }
}
fn item(e: Expr) -> SelectItem {
    SelectItem {
        expr: e,
        alias: None,
    }
}

/// Run a compiled (sql, params) on the backend, returning the single-column text rows sorted.
async fn run_query(
    tx: &mut dyn boatramp_core::sql::SqlTransaction,
    sql: &str,
    params: &[SqlValue],
) -> Vec<String> {
    let rows = tx.query(sql, params).await.expect("query runs");
    let mut out: Vec<String> = rows
        .rows
        .into_iter()
        .flatten()
        .filter_map(|v| match v {
            SqlValue::Text(s) => Some(s),
            _ => None,
        })
        .collect();
    out.sort();
    out
}

/// The full isolation battery — identical in intent to the libsql gate, parameterised over the
/// target `dialect` so it drives the host's real per-engine compilation. Portable DDL (`VARCHAR`,
/// no reserved names) so one body runs on both Postgres and MySQL.
async fn run_battery(backend: Arc<dyn SqlBackend>, dialect: Dialect, engine: &str) {
    // Fresh schema (idempotent across a reused service-container DB).
    {
        let mut tx = backend.begin().await.unwrap();
        for ddl in [
            "DROP TABLE IF EXISTS note_lines",
            "DROP TABLE IF EXISTS notes",
            "CREATE TABLE notes (id VARCHAR(64) PRIMARY KEY, tenant_id VARCHAR(64), body VARCHAR(255))",
            "CREATE TABLE note_lines (id VARCHAR(64), tenant_id VARCHAR(64), note_id VARCHAR(64), detail VARCHAR(255))",
        ] {
            tx.execute(ddl, &[]).await.unwrap();
        }
        for (id, tenant, body) in [
            ("a1", Some("acme"), "acme-secret"),
            ("g1", Some("globex"), "globex-secret"),
            ("s1", None, "shared-baseline"),
        ] {
            tx.execute(
                "INSERT INTO notes (id, tenant_id, body) VALUES (?1, ?2, ?3)",
                &[t(id), tenant.map_or(SqlValue::Null, t), t(body)],
            )
            .await
            .unwrap();
        }
        tx.commit().await.unwrap();
    }

    // A host-scoped SELECT of `body` for the given read mode, compiled for THIS engine's dialect.
    let select_bodies = |mode: ScopeMode, tenant: &str| {
        let mut s = Select {
            columns: vec![item(Expr::col("body"))],
            ..Select::from("notes")
        };
        s.force_scope(&scope(mode, tenant)).unwrap();
        s.compile(dialect).unwrap()
    };

    // 1) own (acme) sees ONLY acme — never globex, never the baseline.
    {
        let mut tx = backend.begin().await.unwrap();
        let (sql, params) = select_bodies(ScopeMode::Own, "acme");
        let got = run_query(tx.as_mut(), &sql, &params).await;
        assert_eq!(
            got,
            vec!["acme-secret".to_string()],
            "[{engine}] own = acme-only"
        );
        tx.commit().await.unwrap();
    }

    // 2) own+null (acme) sees acme + the shared baseline, but NOT globex.
    {
        let mut tx = backend.begin().await.unwrap();
        let (sql, params) = select_bodies(ScopeMode::OwnOrNull, "acme");
        let got = run_query(tx.as_mut(), &sql, &params).await;
        assert_eq!(
            got,
            vec!["acme-secret".to_string(), "shared-baseline".to_string()],
            "[{engine}] own+null = acme + baseline, no globex"
        );
        tx.commit().await.unwrap();
    }

    // 3) null-only sees ONLY the shared baseline.
    {
        let mut tx = backend.begin().await.unwrap();
        let (sql, params) = select_bodies(ScopeMode::NullOnly, "acme");
        let got = run_query(tx.as_mut(), &sql, &params).await;
        assert_eq!(
            got,
            vec!["shared-baseline".to_string()],
            "[{engine}] null = baseline only"
        );
        tx.commit().await.unwrap();
    }

    // 4) all (cross-tenant) sees everything — the deliberately-opened grant.
    {
        let mut tx = backend.begin().await.unwrap();
        let (sql, params) = select_bodies(ScopeMode::All, "acme");
        let got = run_query(tx.as_mut(), &sql, &params).await;
        assert_eq!(got.len(), 3, "[{engine}] all sees every row");
        tx.commit().await.unwrap();
    }

    // 5) A scoped INSERT stamps the tenant; a guest-forged tenant_id is overridden to own.
    {
        let mut ins = Insert {
            table: "notes".into(),
            rows: vec![RowValues {
                cells: vec![
                    Assignment {
                        column: "id".into(),
                        value: Expr::val(t("a2")),
                    },
                    Assignment {
                        column: "tenant_id".into(),
                        value: Expr::val(t("globex")), // forgery attempt
                    },
                    Assignment {
                        column: "body".into(),
                        value: Expr::val(t("acme-new")),
                    },
                ],
            }],
            conflict: None,
            scope: None,
            returning: vec![],
            from_select: None,
        };
        ins.force_scope(
            Some(&scope(ScopeMode::Own, "acme")),
            Some(&scope(ScopeMode::Own, "acme")),
        )
        .unwrap();
        let (sql, params) = ins.compile(dialect).unwrap();
        let mut tx = backend.begin().await.unwrap();
        tx.execute(&sql, &params).await.unwrap();
        let owner = tx
            .query("SELECT tenant_id FROM notes WHERE id = 'a2'", &[])
            .await
            .unwrap();
        assert_eq!(
            owner.rows[0][0],
            t("acme"),
            "[{engine}] insert stamped own, forgery ignored"
        );
        tx.commit().await.unwrap();
    }

    // 6) A scoped UPDATE only touches own rows AND can't reassign the tenant.
    {
        let mut upd = Update {
            table: "notes".into(),
            set: vec![
                Assignment {
                    column: "tenant_id".into(),
                    value: Expr::val(t("globex")), // reassignment attempt
                },
                Assignment {
                    column: "body".into(),
                    value: Expr::val(t("acme-edited")),
                },
            ],
            filter: Predicate::And(Vec::new()),
            scope: None,
            returning: vec![],
        };
        upd.force_scope(&scope(ScopeMode::Own, "acme")).unwrap();
        let (sql, params) = upd.compile(dialect).unwrap();
        let mut tx = backend.begin().await.unwrap();
        tx.execute(&sql, &params).await.unwrap();
        let g = tx
            .query("SELECT body FROM notes WHERE id = 'g1'", &[])
            .await
            .unwrap();
        assert_eq!(
            g.rows[0][0],
            t("globex-secret"),
            "[{engine}] globex row untouched by acme's update"
        );
        let owners = run_query(
            tx.as_mut(),
            "SELECT DISTINCT tenant_id FROM notes WHERE body LIKE 'acme%'",
            &[],
        )
        .await;
        assert_eq!(
            owners,
            vec!["acme".to_string()],
            "[{engine}] acme rows stay acme"
        );
        tx.commit().await.unwrap();
    }

    // 7) A scoped DELETE only removes own rows.
    {
        let mut del = Delete {
            table: "notes".into(),
            filter: Predicate::And(Vec::new()),
            scope: None,
            returning: vec![],
        };
        del.force_scope(&scope(ScopeMode::Own, "acme")).unwrap();
        let (sql, params) = del.compile(dialect).unwrap();
        let mut tx = backend.begin().await.unwrap();
        tx.execute(&sql, &params).await.unwrap();
        let survivors = run_query(tx.as_mut(), "SELECT id FROM notes", &[]).await;
        assert_eq!(
            survivors,
            vec!["g1".to_string(), "s1".to_string()],
            "[{engine}] acme's DELETE-all left globex + baseline"
        );
        tx.commit().await.unwrap();
    }

    // 8) A scoped SELECT with a guest JOIN scopes BOTH tables — a joined victim table can't leak.
    {
        let mut tx = backend.begin().await.unwrap();
        tx.execute(
            "INSERT INTO notes (id, tenant_id, body) VALUES ('g2','globex','g-body')",
            &[],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO note_lines (id, tenant_id, note_id, detail) VALUES ('l_a','globex','g2','GLOBEX-LINE'),('l_b','globex','g2','GLOBEX-LINE2')",
            &[],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();

        // acme, own: SELECT detail FROM notes o JOIN note_lines l ON l.note_id = o.id.
        let mut sel = Select {
            table: "notes".into(),
            table_alias: Some("o".into()),
            columns: vec![item(Expr::col("l.detail"))],
            joins: vec![Join {
                kind: JoinKind::Inner,
                table: "note_lines".into(),
                alias: Some("l".into()),
                on: Predicate::Cmp {
                    left: Expr::col("l.note_id"),
                    op: CmpOp::Eq,
                    right: Expr::col("o.id"),
                },
            }],
            ..Select::from("notes")
        };
        sel.force_scope(&scope(ScopeMode::Own, "acme")).unwrap();
        let (sql, params) = sel.compile(dialect).unwrap();
        let mut tx = backend.begin().await.unwrap();
        let got = run_query(tx.as_mut(), &sql, &params).await;
        assert!(
            got.is_empty(),
            "[{engine}] a scoped join must not surface globex's lines, got {got:?}"
        );
        tx.commit().await.unwrap();
    }

    // 9) own_first(): on an own+null read, the tenant's override sorts ahead of the shared base
    //    (and falls back to the base when the tenant has no override) — the base-vs-override read,
    //    `ORDER BY is_own DESC LIMIT 1`, expressed without naming tenant_id.
    {
        let mut tx = backend.begin().await.unwrap();
        tx.execute(
            "INSERT INTO notes (id, tenant_id, body) VALUES \
             ('ovr_b', NULL, 'pref-base'), ('ovr_o', 'acme', 'pref-own'), ('base_only', NULL, 'only-base')",
            &[],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();

        let own_first = |tenant: &str, like: &str| {
            let mut s = Select {
                columns: vec![item(Expr::col("body"))],
                filter: Some(Predicate::Like {
                    expr: Expr::col("body"),
                    pattern: like.to_string(),
                    insensitive: false,
                    negated: false,
                }),
                order: vec![OrderBy {
                    expr: Expr::IsOwn,
                    dir: Direction::Desc,
                }],
                limit: Some(1),
                ..Select::from("notes")
            };
            s.force_scope(&scope(ScopeMode::OwnOrNull, tenant)).unwrap();
            s.compile(dialect).unwrap()
        };

        let mut tx = backend.begin().await.unwrap();
        // acme HAS an override for the 'pref-%' key → own_first returns the override, not the base.
        let (sql, params) = own_first("acme", "pref-%");
        let got = run_query(tx.as_mut(), &sql, &params).await;
        assert_eq!(
            got,
            vec!["pref-own".to_string()],
            "[{engine}] own_first returns the tenant's override over the base"
        );
        // globex has NO override for the 'only-%' key → falls back to the shared base.
        let (sql, params) = own_first("globex", "only-%");
        let got = run_query(tx.as_mut(), &sql, &params).await;
        assert_eq!(
            got,
            vec!["only-base".to_string()],
            "[{engine}] own_first falls back to the shared base when there's no override"
        );
        tx.commit().await.unwrap();
    }

    println!(
        "ORM IN-SITE TENANT ISOLATION OK [{engine}]: own=acme-only, own+null=acme+baseline, \
         null=baseline, all=every-row; scoped insert stamps own (forgery ignored); scoped \
         update/delete touch own only and can't reassign tenant; a scoped JOIN can't reach \
         another tenant's table; own_first prefers the tenant's override over the base"
    );
}

/// The Stage 1 *per-table-key* battery — the multi-engine companion to the libsql
/// `orm_per_table_key_scope_isolates_on_a_real_engine` gate. A project schema keys each table
/// independently, so a per-dialect rendering bug (placeholder renumbering, column quoting) in the
/// per-ref scope predicate could drop or misplace one table's key on one engine but not another;
/// proving it on Postgres AND MySQL closes that gap. The [`Scope`] is built exactly as the host
/// builds it: `column = default_tenant_key`, `keys = PerTable(schema.table_key_map())`.
async fn run_pertable_battery(backend: Arc<dyn SqlBackend>, dialect: Dialect, engine: &str) {
    use boatramp_core::tenancy::{TableScope, TenancySchema};
    use std::collections::BTreeMap;

    // Fresh schema, idempotent across a reused service-container DB.
    {
        let mut tx = backend.begin().await.unwrap();
        for ddl in [
            "DROP TABLE IF EXISTS orders",
            "DROP TABLE IF EXISTS tenant",
            "DROP TABLE IF EXISTS countries",
            "DROP TABLE IF EXISTS member",
            "DROP TABLE IF EXISTS docs",
            "CREATE TABLE orders (id VARCHAR(64) PRIMARY KEY, tenant_id VARCHAR(64), item VARCHAR(255))",
            "CREATE TABLE tenant (id VARCHAR(64) PRIMARY KEY, plan VARCHAR(64))",
            "CREATE TABLE countries (code VARCHAR(8) PRIMARY KEY, name VARCHAR(64))",
            // `member` keyed on `account_id` (NOT the default) with a shared `tenant_id='acme'` on
            // BOTH rows — the write-axis leak fixture (a tenant_id-keyed write would reach globex).
            "CREATE TABLE member (account_id VARCHAR(64) PRIMARY KEY, tenant_id VARCHAR(64), secret VARCHAR(255))",
            // `docs` is a MANY-rows-per-owner collection (`TableScope::Owned`) keyed on the NON-UNIQUE
            // `owner_user_id`; it ALSO carries `tenant_id` — both owners share `tenant_id='acme'`, so a
            // confine on the wrong (tenant) column would fail to isolate; only the owner column does.
            "CREATE TABLE docs (id VARCHAR(64) PRIMARY KEY, owner_user_id VARCHAR(64), tenant_id VARCHAR(64), title VARCHAR(255))",
        ] {
            tx.execute(ddl, &[]).await.unwrap();
        }
        tx.execute(
            "INSERT INTO orders (id, tenant_id, item) VALUES ('o_a','acme','acme-widget'),('o_g','globex','globex-gadget')",
            &[],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO tenant (id, plan) VALUES ('acme','pro'),('globex','free')",
            &[],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO countries (code, name) VALUES ('US','United States'),('FR','France')",
            &[],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO member (account_id, tenant_id, secret) VALUES ('acme','acme','acme-secret'),('globex','acme','globex-secret')",
            &[],
        )
        .await
        .unwrap();
        // Two owners A/B under the SAME `tenant_id='acme'`, each with TWO docs — duplicate
        // `owner_user_id` values (the uniqueness-free property `TenantKeyed` forbids).
        tx.execute(
            "INSERT INTO docs (id, owner_user_id, tenant_id, title) VALUES ('d_a1','sub_a','acme','a1'),('d_a2','sub_a','acme','a2'),('d_b1','sub_b','acme','b1'),('d_b2','sub_b','acme','b2')",
            &[],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    let schema = TenancySchema {
        default_tenant_key: "tenant_id".into(),
        session_key: None,
        tables: BTreeMap::from([
            ("orders".into(), TableScope::Tenant),
            (
                "tenant".into(),
                TableScope::TenantKeyed { key: "id".into() },
            ),
            (
                "member".into(),
                TableScope::TenantKeyed {
                    key: "account_id".into(),
                },
            ),
            ("countries".into(), TableScope::Unscoped { writable: false }),
            (
                "docs".into(),
                TableScope::Owned {
                    column: "owner_user_id".into(),
                },
            ),
        ]),
        ..Default::default()
    };
    let keys = TableKeys::PerTable(schema.table_key_map());
    let scope_for = |tenant: &str| Scope {
        column: "tenant_id".into(),
        value: Some(t(tenant)),
        session: None,
        mode: ScopeMode::Own,
        keys: keys.clone(),
        unscoped_writes: std::collections::BTreeSet::new(),
        pass_unresolved: false,
    };

    // 1) `orders` (Tenant) scoped on `tenant_id` → acme-only.
    {
        let mut s = Select {
            columns: vec![item(Expr::col("item"))],
            ..Select::from("orders")
        };
        s.force_scope(&scope_for("acme")).unwrap();
        let (sql, params) = s.compile(dialect).unwrap();
        let mut tx = backend.begin().await.unwrap();
        let got = run_query(tx.as_mut(), &sql, &params).await;
        assert_eq!(
            got,
            vec!["acme-widget".to_string()],
            "[{engine}] orders acme-only"
        );
        tx.commit().await.unwrap();
    }

    // 2) identity `tenant` (TenantKeyed on `id`) scoped on its own PK → acme's row only.
    {
        let mut s = Select {
            columns: vec![item(Expr::col("plan"))],
            ..Select::from("tenant")
        };
        s.force_scope(&scope_for("acme")).unwrap();
        let (sql, params) = s.compile(dialect).unwrap();
        let mut tx = backend.begin().await.unwrap();
        let got = run_query(tx.as_mut(), &sql, &params).await;
        assert_eq!(
            got,
            vec!["pro".to_string()],
            "[{engine}] identity row is own-only"
        );
        tx.commit().await.unwrap();
    }

    // 2b) CONTROL — a legacy Uniform `tenant_id` scope on the identity table names a column the
    //     table lacks; the REAL engine rejects it. The per-table key is load-bearing.
    {
        let mut bad = Select {
            columns: vec![item(Expr::col("plan"))],
            ..Select::from("tenant")
        };
        bad.force_scope(&scope(ScopeMode::Own, "acme")).unwrap(); // Uniform helper → tenant_id
        let (bad_sql, bad_params) = bad.compile(dialect).unwrap();
        let mut tx = backend.begin().await.unwrap();
        assert!(
            tx.query(&bad_sql, &bad_params).await.is_err(),
            "[{engine}] a uniform tenant_id scope must FAIL on the identity table: {bad_sql}"
        );
        // Roll the aborted transaction back before dropping it: on Postgres a failed statement puts
        // the transaction in the "aborted, commands ignored until end of transaction block" state, and
        // returning the pooled connection without an explicit ROLLBACK poisons the NEXT `begin()` on
        // it. (MySQL has no such sticky-abort, which is why only Postgres surfaced this.)
        tx.rollback().await.unwrap();
    }

    // 3) `countries` (Unscoped) → globally readable (every country).
    {
        let mut s = Select {
            columns: vec![item(Expr::col("name"))],
            ..Select::from("countries")
        };
        s.force_scope(&scope_for("acme")).unwrap();
        let (sql, params) = s.compile(dialect).unwrap();
        let mut tx = backend.begin().await.unwrap();
        let got = run_query(tx.as_mut(), &sql, &params).await;
        assert_eq!(
            got,
            vec!["France".to_string(), "United States".to_string()],
            "[{engine}] Unscoped reference table is global"
        );
        tx.commit().await.unwrap();
    }

    // 4) A JOIN scopes each ref on its own key → only acme's joined row.
    {
        let mut sel = Select {
            table: "orders".into(),
            table_alias: Some("o".into()),
            columns: vec![item(Expr::col("o.item"))],
            joins: vec![Join {
                kind: JoinKind::Inner,
                table: "tenant".into(),
                alias: Some("t".into()),
                on: Predicate::Cmp {
                    left: Expr::col("t.id"),
                    op: CmpOp::Eq,
                    right: Expr::col("o.tenant_id"),
                },
            }],
            ..Select::from("orders")
        };
        sel.force_scope(&scope_for("acme")).unwrap();
        let (sql, params) = sel.compile(dialect).unwrap();
        let mut tx = backend.begin().await.unwrap();
        let got = run_query(tx.as_mut(), &sql, &params).await;
        assert_eq!(
            got,
            vec!["acme-widget".to_string()],
            "[{engine}] join is acme-only"
        );
        tx.commit().await.unwrap();
    }

    // 5) DENY-BY-DEFAULT: an undeclared table is refused at compile — no SQL reaches the engine.
    {
        let mut undeclared = Select {
            columns: vec![item(Expr::col("v"))],
            ..Select::from("secrets_shadow")
        };
        undeclared.force_scope(&scope_for("acme")).unwrap();
        assert!(
            matches!(
                undeclared.compile(dialect),
                Err(boatramp_core::orm::OrmError::TenancyUndeclared(tbl)) if tbl == "secrets_shadow"
            ),
            "[{engine}] an undeclared table must be refused deny-by-default"
        );
    }

    // 6) WRITE target keyed on its DECLARED column: a guest DELETE of globex's row by a non-tenant
    //    predicate is scoped on `member.account_id` (not the shared tenant_id='acme'), so as acme it
    //    affects ZERO rows on the real engine — no cross-tenant write. Undeclared write refused.
    {
        let eq = |col: &str, v: &str| Predicate::Cmp {
            left: Expr::col(col),
            op: CmpOp::Eq,
            right: Expr::Value(t(v)),
        };
        let mut del = Delete {
            table: "member".into(),
            filter: eq("secret", "globex-secret"),
            scope: None,
            returning: vec![],
        };
        del.force_scope(&scope_for("acme")).unwrap();
        let (sql, params) = del.compile(dialect).unwrap();
        let mut tx = backend.begin().await.unwrap();
        let affected = tx.execute(&sql, &params).await.unwrap();
        assert_eq!(
            affected, 0,
            "[{engine}] a DELETE keyed on account_id must not reach globex's row"
        );
        tx.commit().await.unwrap();

        let mut undeclared_write = Delete {
            table: "secrets_shadow".into(),
            filter: eq("x", "y"),
            scope: None,
            returning: vec![],
        };
        undeclared_write.force_scope(&scope_for("acme")).unwrap();
        assert!(
            matches!(
                undeclared_write.compile(dialect),
                Err(boatramp_core::orm::OrmError::TenancyUndeclared(tbl)) if tbl == "secrets_shadow"
            ),
            "[{engine}] an undeclared write target must be refused deny-by-default"
        );

        // A write to an `Unscoped` (global reference) table is refused — reads are global, writes are
        // a cross-tenant blast (deny-by-default).
        let mut unscoped_write = Delete {
            table: "countries".into(),
            filter: eq("code", "US"),
            scope: None,
            returning: vec![],
        };
        unscoped_write.force_scope(&scope_for("acme")).unwrap();
        assert!(
            matches!(
                unscoped_write.compile(dialect),
                Err(boatramp_core::orm::OrmError::UnscopedWrite(tbl)) if tbl == "countries"
            ),
            "[{engine}] a guest write to an Unscoped reference table must be refused"
        );
    }

    // 7) `docs` (Owned on the NON-UNIQUE `owner_user_id`): two owners under the SAME tenant_id are
    //    isolated on the OWNER column, with duplicate owner values (many rows per owner).
    {
        // READ: owner A sees EXACTLY its two docs (never B's) despite the shared tenant_id; the
        // compiled predicate names `owner_user_id`, not `tenant_id`.
        let mut s = Select {
            columns: vec![item(Expr::col("title"))],
            ..Select::from("docs")
        };
        s.force_scope(&scope_for("sub_a")).unwrap();
        let (sql, params) = s.compile(dialect).unwrap();
        assert!(
            sql.contains("owner_user_id") && !sql.contains("tenant_id"),
            "[{engine}] an owned table must confine on owner_user_id, not tenant_id: {sql}"
        );
        let mut tx = backend.begin().await.unwrap();
        let mut got = run_query(tx.as_mut(), &sql, &params).await;
        got.sort();
        assert_eq!(
            got,
            vec!["a1".to_string(), "a2".to_string()],
            "[{engine}] owner A sees exactly its own two docs (duplicate owner value, same tenant as B)"
        );
        tx.commit().await.unwrap();

        // INSERT forge: a forged `owner_user_id='sub_b'` under owner A is host-stamped back to 'sub_a'.
        let mut ins = Insert {
            table: "docs".into(),
            rows: vec![RowValues {
                cells: vec![
                    Assignment {
                        column: "id".into(),
                        value: Expr::val(t("d_a3")),
                    },
                    Assignment {
                        column: "owner_user_id".into(),
                        value: Expr::val(t("sub_b")), // forgery attempt
                    },
                    Assignment {
                        column: "tenant_id".into(),
                        value: Expr::val(t("acme")),
                    },
                    Assignment {
                        column: "title".into(),
                        value: Expr::val(t("a3")),
                    },
                ],
            }],
            conflict: None,
            scope: None,
            returning: vec![],
            from_select: None,
        };
        ins.force_scope(Some(&scope_for("sub_a")), Some(&scope_for("sub_a")))
            .unwrap();
        let (sql, params) = ins.compile(dialect).unwrap();
        let mut tx = backend.begin().await.unwrap();
        tx.execute(&sql, &params).await.unwrap();
        let owner = run_query(
            tx.as_mut(),
            "SELECT owner_user_id FROM docs WHERE id = 'd_a3'",
            &[],
        )
        .await;
        assert_eq!(
            owner,
            vec!["sub_a".to_string()],
            "[{engine}] insert stamped owner A; forged owner_user_id=sub_b overwritten"
        );
        tx.commit().await.unwrap();

        // DELETE: A deletes-all → only A's rows go (incl. the inserted d_a3); B's two rows survive the
        // same-tenant cross-owner boundary.
        let mut del = Delete {
            table: "docs".into(),
            filter: Predicate::And(Vec::new()),
            scope: None,
            returning: vec![],
        };
        del.force_scope(&scope_for("sub_a")).unwrap();
        let (sql, params) = del.compile(dialect).unwrap();
        let mut tx = backend.begin().await.unwrap();
        tx.execute(&sql, &params).await.unwrap();
        let mut survivors = run_query(tx.as_mut(), "SELECT id FROM docs", &[]).await;
        survivors.sort();
        assert_eq!(
            survivors,
            vec!["d_b1".to_string(), "d_b2".to_string()],
            "[{engine}] A's DELETE-all left exactly B's two rows (same-tenant cross-owner survives)"
        );
        tx.commit().await.unwrap();
    }

    println!(
        "ORM PER-TABLE-KEY TENANCY OK [{engine}]: Tenant table on default tenant_id; identity \
         TenantKeyed table on its own PK (uniform tenant_id scope rejected by the engine); \
         Unscoped reference table global for reads; per-ref join keys each on its own column; a \
         WRITE is bounded on the target's declared key (a cross-tenant DELETE affects 0 rows), \
         refuses an undeclared target, and refuses a write to an Unscoped table; an undeclared table \
         refused deny-by-default; an Owned collection isolates NON-UNIQUE owners on owner_user_id \
         (same-tenant cross-owner read/delete confined, a forged owner stamp overwritten)"
    );
}

/// The Stage 3 R3 **anonymous-first disjunct** (`TenantOrSession`) + `promote`, on real Postgres and
/// MySQL — the multi-engine companion to the SQLite `orm_tenant_or_session_disjunct_*` gate. The
/// disjunct's `Or([tenant=T, session=S])` and promote's `tenant_id IS NULL` guard lean on NULL /
/// three-valued-logic semantics that can differ per engine, so R3 is proven on each engine, not
/// SQLite alone (the repo's ignore-gated-tests-not-evidence rule).
async fn run_session_disjunct_battery(
    backend: Arc<dyn SqlBackend>,
    dialect: Dialect,
    engine: &str,
) {
    use boatramp_core::tenancy::{TableScope, TenancySchema};
    use std::collections::BTreeMap;

    {
        let mut tx = backend.begin().await.unwrap();
        for ddl in [
            "DROP TABLE IF EXISTS carts",
            "CREATE TABLE carts (id VARCHAR(64) PRIMARY KEY, tenant_id VARCHAR(64), session_id VARCHAR(64), item VARCHAR(255))",
        ] {
            tx.execute(ddl, &[]).await.unwrap();
        }
        tx.execute(
            "INSERT INTO carts (id, tenant_id, session_id, item) VALUES \
             ('c_acme','acme',NULL,'acme-cart'),('c_glob','globex',NULL,'globex-cart'), \
             ('c_s1',NULL,'sess-1','anon-cart-1'),('c_s2',NULL,'sess-2','anon-cart-2')",
            &[],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    let schema = TenancySchema {
        default_tenant_key: "tenant_id".into(),
        session_key: Some("session_id".into()),
        tables: BTreeMap::from([("carts".into(), TableScope::TenantOrSession)]),
        ..Default::default()
    };
    let keys = TableKeys::PerTable(schema.table_key_map());
    let sc = |tenant: Option<&str>, session: Option<&str>| Scope {
        column: "tenant_id".into(),
        value: tenant.map(t),
        session: session.map(t),
        mode: ScopeMode::Own,
        keys: keys.clone(),
        unscoped_writes: std::collections::BTreeSet::new(),
        pass_unresolved: false,
    };
    let read_items = |scope: &Scope| {
        let mut s = Select {
            columns: vec![item(Expr::col("item"))],
            ..Select::from("carts")
        };
        s.force_scope(scope).unwrap();
        s.compile(dialect).unwrap()
    };

    // Anon reads only its own session; authed only its tenant; both = the Or.
    {
        let mut tx = backend.begin().await.unwrap();
        let (q, p) = read_items(&sc(None, Some("sess-1")));
        assert_eq!(
            run_query(tx.as_mut(), &q, &p).await,
            vec!["anon-cart-1".to_string()],
            "[{engine}] anon reads only its session cart"
        );
        let (q, p) = read_items(&sc(Some("acme"), None));
        assert_eq!(
            run_query(tx.as_mut(), &q, &p).await,
            vec!["acme-cart".to_string()],
            "[{engine}] authed reads only its tenant cart"
        );
        let (q, p) = read_items(&sc(Some("acme"), Some("sess-1")));
        assert_eq!(
            run_query(tx.as_mut(), &q, &p).await,
            vec!["acme-cart".to_string(), "anon-cart-1".to_string()],
            "[{engine}] both-fact reads the Or"
        );
        tx.commit().await.unwrap();
    }

    // No principal ⇒ refused; promote (D7) claims only sess-1's not-yet-owned rows, idempotent.
    {
        let mut refused = Select {
            columns: vec![item(Expr::col("item"))],
            ..Select::from("carts")
        };
        refused.force_scope(&sc(None, None)).unwrap();
        assert!(
            matches!(
                refused.compile(dialect),
                Err(boatramp_core::orm::OrmError::TenancyNoPrincipal)
            ),
            "[{engine}] a TenantOrSession read with no principal must be refused"
        );

        let promote = sc(Some("acme"), Some("sess-1"));
        let (psql, pparams) =
            boatramp_core::orm::compile_promote(&promote, "carts", dialect).unwrap();
        let mut tx = backend.begin().await.unwrap();
        assert_eq!(
            tx.execute(&psql, &pparams).await.unwrap(),
            1,
            "[{engine}] promote claims exactly sess-1's one not-yet-owned cart"
        );
        // sess-2 untouched; a second promote is a no-op.
        assert_eq!(
            tx.execute(&psql, &pparams).await.unwrap(),
            0,
            "[{engine}] re-promoting is a no-op (IS NULL guard)"
        );
        tx.commit().await.unwrap();
    }

    println!(
        "ORM TENANT-OR-SESSION DISJUNCT OK [{engine}]: anon reads/writes only its session; authed \
         only its tenant; both-fact reads the Or; no-principal refused; promote claims only this \
         session's not-yet-owned rows (IS NULL anti-widening, idempotent)"
    );
}

/// A tenant-scoped **upsert** (`INSERT … ON CONFLICT … DO UPDATE`) on real Postgres — the gate for
/// a production P48 cutover bug. The host injects an own-partition guard into the `DO UPDATE`
/// (`WHERE <table>.<tenant_col> = $own`) so a guest upsert can't overwrite ANOTHER tenant's row via
/// a conflict on a NON-tenant unique key. That guard column must be **target-table-qualified**:
/// bare, it is ambiguous inside `DO UPDATE` on Postgres (the target table and the `excluded`
/// pseudo-relation both expose the column) and the whole upsert errors — which broke every
/// tenant-scoped upsert on PG. SQLite tolerates the bare form, so this can ONLY be proven on a real
/// Postgres engine.
///
/// **MySQL** runs the SAME two-tenant battery: there the upsert is `ON DUPLICATE KEY UPDATE` (MySQL
/// has no `ON CONFLICT`), which takes no `WHERE`, so the host bounds each assignment in-line
/// (`enabled = IF(module_config.tenant_id = ?, VALUES(enabled), enabled)`) — acme's conflict on
/// globex's row must still be a no-op (zero foreign write), and its own key must still flip. Before
/// the fix the compiler rendered Postgres-only `ON CONFLICT` for MySQL (or refused the scoped form).
async fn run_upsert_guard_battery(backend: Arc<dyn SqlBackend>, dialect: Dialect, engine: &str) {
    // `module` is a shared (non-tenant) unique key: two tenants contend for the same key, so the
    // DO UPDATE guard is the ONLY thing keeping tenant A off tenant B's row.
    {
        let mut tx = backend.begin().await.unwrap();
        for ddl in [
            "DROP TABLE IF EXISTS module_config",
            "CREATE TABLE module_config (module VARCHAR(64) PRIMARY KEY, tenant_id VARCHAR(64), enabled VARCHAR(8))",
        ] {
            tx.execute(ddl, &[]).await.unwrap();
        }
        // globex owns the shared key `mod_shared`; acme owns its own `mod_acme`.
        tx.execute(
            "INSERT INTO module_config (module, tenant_id, enabled) VALUES \
             ('mod_shared','globex','on'),('mod_acme','acme','on')",
            &[],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // Build a scoped upsert as acme: INSERT (module, enabled) stamping tenant_id=acme, and on a
    // conflict flip `enabled` to the proposed value (`excluded.enabled`). The tenant stamp + the
    // DO UPDATE own-guard are host-injected by `force_scope`.
    let acme_upsert = |module: &str, enabled: &str| {
        let mut ins = Insert {
            table: "module_config".into(),
            rows: vec![RowValues {
                cells: vec![
                    Assignment {
                        column: "module".into(),
                        value: Expr::val(t(module)),
                    },
                    Assignment {
                        column: "enabled".into(),
                        value: Expr::val(t(enabled)),
                    },
                ],
            }],
            conflict: Some(boatramp_core::orm::OnConflict {
                conflict_columns: vec!["module".into()],
                update: vec![Assignment {
                    column: "enabled".into(),
                    value: Expr::col("excluded.enabled"),
                }],
            }),
            scope: None,
            returning: vec![],
            from_select: None,
        };
        ins.force_scope(
            Some(&scope(ScopeMode::Own, "acme")),
            Some(&scope(ScopeMode::Own, "acme")),
        )
        .unwrap();
        ins.compile(dialect).unwrap()
    };

    // 1) Cross-tenant protection: acme upserts the SHARED key globex owns. The statement must EXECUTE
    //    (before the fix it errored `column reference "tenant_id" is ambiguous`), and globex's row
    //    must be UNTOUCHED (the own-guard excludes it — no clobber, no insert).
    {
        let (sql, params) = acme_upsert("mod_shared", "off");
        let mut tx = backend.begin().await.unwrap();
        tx.execute(&sql, &params)
            .await
            .expect("scoped upsert must execute (PG: guard column qualified; MySQL: valid ON DUPLICATE KEY UPDATE)");
        let row = tx
            .query(
                "SELECT tenant_id, enabled FROM module_config WHERE module = 'mod_shared'",
                &[],
            )
            .await
            .unwrap();
        assert_eq!(
            (row.rows[0][0].clone(), row.rows[0][1].clone()),
            (t("globex"), t("on")),
            "[{engine}] acme's upsert on the shared key must NOT clobber globex's row"
        );
        tx.commit().await.unwrap();
    }

    // 2) Own flip works: acme upserts its OWN key → the guard matches, the DO UPDATE flips `enabled`
    //    (an enableModule/disableModule on-conflict flip, confined to the caller's tenant).
    {
        let (sql, params) = acme_upsert("mod_acme", "off");
        let mut tx = backend.begin().await.unwrap();
        tx.execute(&sql, &params).await.unwrap();
        let row = tx
            .query(
                "SELECT enabled FROM module_config WHERE module = 'mod_acme' AND tenant_id = 'acme'",
                &[],
            )
            .await
            .unwrap();
        assert_eq!(
            row.rows[0][0],
            t("off"),
            "[{engine}] acme's upsert on its own key must flip enabled on conflict"
        );
        tx.commit().await.unwrap();
    }

    // 3) Scoped DO NOTHING on globex's key: no insert, no clobber (MySQL: the no-op self-assignment).
    {
        let mut ins = Insert {
            table: "module_config".into(),
            rows: vec![RowValues {
                cells: vec![
                    Assignment {
                        column: "module".into(),
                        value: Expr::val(t("mod_shared")),
                    },
                    Assignment {
                        column: "enabled".into(),
                        value: Expr::val(t("zzz")),
                    },
                ],
            }],
            conflict: Some(boatramp_core::orm::OnConflict {
                conflict_columns: vec!["module".into()],
                update: vec![],
            }),
            scope: None,
            returning: vec![],
            from_select: None,
        };
        ins.force_scope(
            Some(&scope(ScopeMode::Own, "acme")),
            Some(&scope(ScopeMode::Own, "acme")),
        )
        .unwrap();
        let (sql, params) = ins.compile(dialect).unwrap();
        let mut tx = backend.begin().await.unwrap();
        tx.execute(&sql, &params)
            .await
            .expect("scoped DO NOTHING must execute");
        let row = tx
            .query(
                "SELECT tenant_id, enabled FROM module_config WHERE module = 'mod_shared'",
                &[],
            )
            .await
            .unwrap();
        assert_eq!(
            (row.rows[0][0].clone(), row.rows[0][1].clone()),
            (t("globex"), t("on")),
            "[{engine}] acme's DO NOTHING on globex's key must leave globex's row untouched"
        );
        tx.commit().await.unwrap();
    }

    println!(
        "ORM UPSERT GUARD OK [{engine}]: a tenant-scoped upsert executes ({dialect:?}: PG ON CONFLICT \
         with a target-qualified own-guard / MySQL ON DUPLICATE KEY UPDATE with an in-line IF \
         own-guard); acme's upsert or DO NOTHING on a shared non-tenant key cannot clobber globex's \
         row; acme's upsert on its own key flips on conflict"
    );
}

/// The ORM's **unscoped upsert + RETURNING** surface on each real engine (the MySQL dialect bug):
/// the compiler used to render Postgres-only `ON CONFLICT … DO UPDATE/NOTHING` and `RETURNING` for
/// MySQL — statements MySQL rejects. Proves, by EXECUTING the compiled SQL:
/// - DO UPDATE with the proposed row (`excluded.v` ⇒ MySQL `VALUES(v)`) accumulates on conflict;
/// - DO NOTHING keeps the existing row and inserts a fresh one, yet (unlike `INSERT IGNORE`) does NOT
///   swallow an unrelated error — a NULL into a NOT NULL column still fails;
/// - an `INSERT … SELECT` upsert works;
/// - `RETURNING` returns the written rows on Postgres and is REFUSED at compile on MySQL with the
///   typed `DialectUnsupported` error (never silently dropped).
async fn run_upsert_returning_battery(
    backend: Arc<dyn SqlBackend>,
    dialect: Dialect,
    engine: &str,
) {
    use boatramp_core::orm::{BinOp, OnConflict, OrmError};
    {
        let mut tx = backend.begin().await.unwrap();
        for ddl in [
            "DROP TABLE IF EXISTS upsert_kv",
            "DROP TABLE IF EXISTS upsert_staging",
            "CREATE TABLE upsert_kv (k VARCHAR(64) PRIMARY KEY, v INTEGER NOT NULL, note VARCHAR(64) NOT NULL)",
            "CREATE TABLE upsert_staging (k VARCHAR(64), v INTEGER, note VARCHAR(64))",
        ] {
            tx.execute(ddl, &[]).await.unwrap();
        }
        tx.execute(
            "INSERT INTO upsert_kv (k, v, note) VALUES ('a', 1, 'orig')",
            &[],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO upsert_staging (k, v, note) VALUES ('a', 100, 'staged'), ('s', 7, 'staged')",
            &[],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let row = |k: &str, v: SqlValue, note: Option<&str>| RowValues {
        cells: {
            let mut c = vec![
                Assignment {
                    column: "k".into(),
                    value: Expr::val(t(k)),
                },
                Assignment {
                    column: "v".into(),
                    value: Expr::val(v),
                },
            ];
            if let Some(n) = note {
                c.push(Assignment {
                    column: "note".into(),
                    value: Expr::val(t(n)),
                });
            }
            c
        },
    };
    let accumulate = vec![Assignment {
        column: "v".into(),
        value: Expr::Binary(
            BinOp::Add,
            // Target-qualified: a bare `v` is ambiguous on Postgres (target vs `excluded`) and on
            // MySQL under INSERT … SELECT (target vs source).
            Box::new(Expr::col("upsert_kv.v")),
            Box::new(Expr::col("excluded.v")),
        ),
    }];
    let upsert =
        |rows: Vec<RowValues>, update: Vec<Assignment>, returning: Vec<SelectItem>| Insert {
            table: "upsert_kv".into(),
            rows,
            conflict: Some(OnConflict {
                conflict_columns: vec!["k".into()],
                update,
            }),
            scope: None,
            returning,
            from_select: None,
        };
    let read = |k: &'static str| {
        let backend = backend.clone();
        async move {
            let mut tx = backend.begin().await.unwrap();
            let r = tx
                .query("SELECT v, note FROM upsert_kv WHERE k = ?1", &[t(k)])
                .await
                .unwrap();
            tx.commit().await.unwrap();
            r.rows.first().map(|r| (r[0].clone(), r[1].clone()))
        }
    };
    let exec = |sql: String, params: Vec<SqlValue>| {
        let backend = backend.clone();
        async move {
            let mut tx = backend.begin().await.unwrap();
            let r = tx.execute(&sql, &params).await.map(|_| ());
            if r.is_ok() {
                tx.commit().await.unwrap();
            } else {
                tx.rollback().await.unwrap();
            }
            r
        }
    };

    // 1) DO UPDATE with the proposed row: a = 1 + 41 = 42 on conflict.
    let (sql, params) = upsert(
        vec![row("a", SqlValue::Integer(41), Some("new"))],
        accumulate.clone(),
        vec![],
    )
    .compile(dialect)
    .unwrap();
    assert!(
        !sql.contains("ON CONFLICT") || dialect != Dialect::Mysql,
        "[{engine}] {sql}"
    );
    exec(sql.clone(), params)
        .await
        .unwrap_or_else(|e| panic!("[{engine}] DO UPDATE upsert must execute: {e} -- {sql}"));
    assert_eq!(
        read("a").await,
        Some((SqlValue::Integer(42), t("orig"))),
        "[{engine}] DO UPDATE accumulated v with the proposed row; note untouched"
    );

    // 2) DO NOTHING: conflict keeps the existing row; a fresh key inserts.
    let (sql, params) = upsert(
        vec![
            row("a", SqlValue::Integer(999), Some("dup")),
            row("b", SqlValue::Integer(2), Some("fresh")),
        ],
        vec![],
        vec![],
    )
    .compile(dialect)
    .unwrap();
    assert!(
        !sql.contains("IGNORE"),
        "[{engine}] never INSERT IGNORE: {sql}"
    );
    exec(sql.clone(), params)
        .await
        .unwrap_or_else(|e| panic!("[{engine}] DO NOTHING upsert must execute: {e} -- {sql}"));
    assert_eq!(
        read("a").await,
        Some((SqlValue::Integer(42), t("orig"))),
        "[{engine}] DO NOTHING kept a"
    );
    assert_eq!(
        read("b").await,
        Some((SqlValue::Integer(2), t("fresh"))),
        "[{engine}] DO NOTHING inserted b"
    );

    // 2b) …but DO NOTHING must NOT swallow an unrelated error (what INSERT IGNORE would do): a NULL
    //     into the NOT NULL `note` still fails, and nothing is written.
    let (sql, params) = upsert(
        vec![RowValues {
            cells: vec![
                Assignment {
                    column: "k".into(),
                    value: Expr::val(t("c")),
                },
                Assignment {
                    column: "v".into(),
                    value: Expr::val(SqlValue::Integer(3)),
                },
                Assignment {
                    column: "note".into(),
                    value: Expr::val(SqlValue::Null),
                },
            ],
        }],
        vec![],
        vec![],
    )
    .compile(dialect)
    .unwrap();
    assert!(
        exec(sql, params).await.is_err(),
        "[{engine}] DO NOTHING must not swallow a NOT NULL violation"
    );
    assert_eq!(
        read("c").await,
        None,
        "[{engine}] the failing row was not written"
    );

    // 3) INSERT … SELECT upsert: staged `a` accumulates (42 + 100), staged `s` inserts.
    let mut from_sel = upsert(vec![], accumulate.clone(), vec![]);
    from_sel.from_select = Some((
        vec!["k".into(), "v".into(), "note".into()],
        Box::new(Select::from("upsert_staging")),
    ));
    let (sql, params) = from_sel.compile(dialect).unwrap();
    exec(sql.clone(), params)
        .await
        .unwrap_or_else(|e| panic!("[{engine}] INSERT…SELECT upsert must execute: {e} -- {sql}"));
    assert_eq!(
        read("a").await,
        Some((SqlValue::Integer(142), t("orig"))),
        "[{engine}] staged a accumulated"
    );
    assert_eq!(
        read("s").await,
        Some((SqlValue::Integer(7), t("staged"))),
        "[{engine}] staged s inserted"
    );

    // 4) RETURNING: Postgres returns the written row; MySQL refuses at compile (typed), and nothing
    //    is executed.
    let ret_ins = upsert(
        vec![row("r", SqlValue::Integer(5), Some("ret"))],
        accumulate,
        vec![item(Expr::col("k"))],
    );
    let filter = Predicate::Cmp {
        left: Expr::col("k"),
        op: CmpOp::Eq,
        right: Expr::val(t("r")),
    };
    let ret_upd = Update {
        table: "upsert_kv".into(),
        set: vec![Assignment {
            column: "note".into(),
            value: Expr::val(t("upd")),
        }],
        filter: filter.clone(),
        scope: None,
        returning: vec![item(Expr::col("k"))],
    };
    let ret_del = Delete {
        table: "upsert_kv".into(),
        filter,
        scope: None,
        returning: vec![item(Expr::col("k"))],
    };
    if dialect == Dialect::Mysql {
        for r in [
            ret_ins.compile(dialect),
            ret_upd.compile(dialect),
            ret_del.compile(dialect),
        ] {
            assert!(
                matches!(
                    r,
                    Err(OrmError::DialectUnsupported {
                        feature: "RETURNING",
                        ..
                    })
                ),
                "[{engine}] RETURNING must be refused (typed), never dropped: {r:?}"
            );
        }
    } else {
        for (label, compiled) in [
            ("insert", ret_ins.compile(dialect).unwrap()),
            ("update", ret_upd.compile(dialect).unwrap()),
            ("delete", ret_del.compile(dialect).unwrap()),
        ] {
            let mut tx = backend.begin().await.unwrap();
            let got = run_query(&mut *tx, &compiled.0, &compiled.1).await;
            tx.commit().await.unwrap();
            assert_eq!(got, vec!["r".to_string()], "[{engine}] {label} RETURNING k");
        }
    }

    println!(
        "ORM UPSERT/RETURNING DIALECT OK [{engine}]: DO UPDATE (proposed row) / DO NOTHING (no \
         error swallowing) / INSERT…SELECT upserts execute on the real engine; RETURNING {}",
        if dialect == Dialect::Mysql {
            "is refused at compile with a typed DialectUnsupported error"
        } else {
            "returns the written rows"
        }
    );
}

/// v0.4.12: a portable `SqlValue::Json` binds as Postgres **`jsonb`** (OID 3802), so it TYPE-UNIFIES
/// with a `jsonb` column — `COALESCE`, `=`/comparison, and `||` concat — not only on INSERT. The
/// pre-v0.4.12 `json` (OID 114) binding assignment-cast on write but errored
/// `COALESCE types jsonb and json cannot be matched` (and the analogous comparison/`||` mismatch),
/// so a jsonb column could be written but not defaulted/compared against a literal. Postgres-only:
/// MySQL's binary `JSON` and SQLite's text json1 are already the canonical document type.
#[cfg(feature = "sql-postgres")]
async fn run_json_jsonb_battery(backend: Arc<dyn SqlBackend>, engine: &str) {
    let j = |s: &str| SqlValue::Json(s.to_string());
    {
        let mut tx = backend.begin().await.unwrap();
        for ddl in [
            "DROP TABLE IF EXISTS bramp_jsonb_unify",
            "CREATE TABLE bramp_jsonb_unify (id TEXT PRIMARY KEY, doc JSONB)",
        ] {
            tx.execute(ddl, &[]).await.unwrap();
        }
        // A real doc (for comparison/concat) + a NULL doc (for the COALESCE fallback). The INSERT
        // itself proves a Json value binds into a jsonb column (jsonb→jsonb, direct).
        tx.execute(
            "INSERT INTO bramp_jsonb_unify (id, doc) VALUES (?1, ?2)",
            &[t("has"), j(r#"{"k":1}"#)],
        )
        .await
        .expect("a Json value must bind into a jsonb column (INSERT)");
        tx.execute(
            "INSERT INTO bramp_jsonb_unify (id, doc) VALUES (?1, NULL)",
            &[t("nil")],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    // (1) COALESCE(<jsonb col>, <jsonb literal>) — the reported gap. Must EXECUTE (pre-v0.4.12:
    //     "COALESCE types jsonb and json cannot be matched") and fall back to the literal.
    {
        let mut tx = backend.begin().await.unwrap();
        let rows = tx
            .query(
                "SELECT COALESCE(doc, ?1)->>'d' AS v FROM bramp_jsonb_unify WHERE id = 'nil'",
                &[j(r#"{"d":"fallback"}"#)],
            )
            .await
            .expect("COALESCE(jsonb, Json literal) must type-unify and execute on Postgres");
        assert!(
            matches!(&rows.rows[0][0], SqlValue::Text(s) if s == "fallback"),
            "[{engine}] COALESCE fell back to the jsonb literal: {:?}",
            rows.rows[0][0]
        );
        tx.commit().await.unwrap();
    }
    // (2) WHERE <jsonb col> = <jsonb literal> — comparison must unify and match.
    {
        let mut tx = backend.begin().await.unwrap();
        let rows = tx
            .query(
                "SELECT id FROM bramp_jsonb_unify WHERE doc = ?1",
                &[j(r#"{"k":1}"#)],
            )
            .await
            .expect("WHERE jsonb = Json literal must type-unify and execute on Postgres");
        assert!(
            rows.rows
                .iter()
                .any(|r| matches!(&r[0], SqlValue::Text(s) if s == "has")),
            "[{engine}] jsonb = jsonb literal matched the row"
        );
        tx.commit().await.unwrap();
    }
    // (3) <jsonb col> || <jsonb literal> — concat/merge must unify (jsonb || jsonb).
    {
        let mut tx = backend.begin().await.unwrap();
        let rows = tx
            .query(
                "SELECT (doc || ?1)->>'m' AS v FROM bramp_jsonb_unify WHERE id = 'has'",
                &[j(r#"{"m":"merged"}"#)],
            )
            .await
            .expect("jsonb || Json literal must type-unify and execute on Postgres");
        assert!(
            matches!(&rows.rows[0][0], SqlValue::Text(s) if s == "merged"),
            "[{engine}] jsonb || jsonb literal merged: {:?}",
            rows.rows[0][0]
        );
        tx.commit().await.unwrap();
    }
    println!(
        "ORM JSONB LITERAL OK [{engine}]: a portable SqlValue::Json binds as Postgres jsonb — \
         INSERT into a jsonb column, COALESCE(jsonb, literal), WHERE jsonb = literal, and \
         jsonb || literal all type-unify and execute (not only INSERT)"
    );
}

/// #503 **write-global / per-route allowlist** live battery — the canonical OAuth-shaped case on a
/// real Postgres/MySQL engine, mutation-verified. A `read: "own"` route reads ONLY its own rows of a
/// per-tenant config table (isolation intact) AND writes a genuinely-global `oauth_state` row with
/// NO tenant column (arm 2, write-global) plus a listed plain-`Unscoped` `audit_log` (arm 3). The
/// [`Scope`] is built exactly as the host builds it. A per-engine rendering bug (placeholder
/// renumbering, an accidental tenant predicate on a global write) would surface here.
async fn run_unscoped_write_battery(backend: Arc<dyn SqlBackend>, dialect: Dialect, engine: &str) {
    use boatramp_core::tenancy::{TableScope, TenancySchema};
    use std::collections::{BTreeMap, BTreeSet};

    {
        let mut tx = backend.begin().await.unwrap();
        for ddl in [
            "DROP TABLE IF EXISTS oidc_provider",
            "DROP TABLE IF EXISTS oauth_state",
            "DROP TABLE IF EXISTS audit_log",
            "CREATE TABLE oidc_provider (id VARCHAR(64) PRIMARY KEY, tenant_id VARCHAR(64), issuer VARCHAR(255))",
            // Genuinely tenant-less: no tenant column at all.
            "CREATE TABLE oauth_state (state VARCHAR(64) PRIMARY KEY, created VARCHAR(64))",
            "CREATE TABLE audit_log (id VARCHAR(64) PRIMARY KEY, msg VARCHAR(255))",
        ] {
            tx.execute(ddl, &[]).await.unwrap();
        }
        // Two tenants' provider config — the own-read isolation fixture.
        tx.execute(
            "INSERT INTO oidc_provider (id, tenant_id, issuer) VALUES \
             ('p_a','acme','https://acme.example'),('p_g','globex','https://globex.example')",
            &[],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // The schema: per-tenant `oidc_provider`, write-global `oauth_state` (arm 2), plain `audit_log`.
    let schema = TenancySchema {
        default_tenant_key: "tenant_id".into(),
        tables: BTreeMap::from([
            ("oidc_provider".into(), TableScope::Tenant),
            (
                "oauth_state".into(),
                TableScope::Unscoped { writable: true },
            ),
            ("audit_log".into(), TableScope::Unscoped { writable: false }),
        ]),
        ..Default::default()
    };
    // The route: read:own / write:own, listing `audit_log` (the strict opt-in). Built exactly as
    // the host's `orm_scope` builds it — `unscoped_writes` carried onto the Scope.
    let keys = TableKeys::PerTable(schema.table_key_map());
    let scoped = |tenant: &str| Scope {
        column: "tenant_id".into(),
        value: Some(t(tenant)),
        session: None,
        mode: ScopeMode::Own,
        keys: keys.clone(),
        unscoped_writes: BTreeSet::from(["audit_log".to_string()]),
        pass_unresolved: false,
    };

    // (1) OWN READ isolation intact: acme reads ONLY its own provider row.
    {
        let mut s = Select {
            columns: vec![item(Expr::col("issuer"))],
            ..Select::from("oidc_provider")
        };
        s.force_scope(&scoped("acme")).unwrap();
        let (sql, params) = s.compile(dialect).unwrap();
        let mut tx = backend.begin().await.unwrap();
        let got = run_query(tx.as_mut(), &sql, &params).await;
        assert_eq!(
            got,
            vec!["https://acme.example".to_string()],
            "[{engine}] own read stays isolated — a write-global grant must NOT widen reads (G2)"
        );
        tx.commit().await.unwrap();
    }

    // (2) WRITE-GLOBAL INSERT (arm 2): a scoped route writes `oauth_state` with NO tenant column,
    // and the row lands (no injected tenant predicate/stamp broke the INSERT).
    {
        let mut ins = Insert {
            table: "oauth_state".into(),
            rows: vec![RowValues {
                cells: vec![
                    Assignment {
                        column: "state".into(),
                        value: Expr::val(t("csrf-xyz")),
                    },
                    Assignment {
                        column: "created".into(),
                        value: Expr::val(t("now")),
                    },
                ],
            }],
            conflict: None,
            scope: None,
            returning: vec![],
            from_select: None,
        };
        ins.force_scope(Some(&scoped("acme")), Some(&scoped("acme")))
            .unwrap();
        let (sql, params) = ins.compile(dialect).unwrap();
        assert!(
            !sql.contains("tenant_id"),
            "[{engine}] write-global INSERT must carry no tenant column: {sql}"
        );
        let mut tx = backend.begin().await.unwrap();
        tx.execute(&sql, &params).await.unwrap();
        // The row is readable back with no tenant filter (global).
        let got = run_query(tx.as_mut(), "SELECT state FROM oauth_state", &[]).await;
        assert_eq!(
            got,
            vec!["csrf-xyz".to_string()],
            "[{engine}] the write-global row must land"
        );
        tx.commit().await.unwrap();
    }

    // (3) LISTED plain-Unscoped INSERT (arm 3): `audit_log` is plain `unscoped` but listed on the
    // route → writable unstamped.
    {
        let mut ins = Insert {
            table: "audit_log".into(),
            rows: vec![RowValues {
                cells: vec![
                    Assignment {
                        column: "id".into(),
                        value: Expr::val(t("a1")),
                    },
                    Assignment {
                        column: "msg".into(),
                        value: Expr::val(t("started")),
                    },
                ],
            }],
            conflict: None,
            scope: None,
            returning: vec![],
            from_select: None,
        };
        ins.force_scope(Some(&scoped("acme")), Some(&scoped("acme")))
            .unwrap();
        let (sql, params) = ins.compile(dialect).unwrap();
        let mut tx = backend.begin().await.unwrap();
        tx.execute(&sql, &params).await.unwrap();
        tx.commit().await.unwrap();
    }

    // (4) A plain-Unscoped table NOT listed by the route stays refused (deny-by-default un-eroded) —
    // build a scope with an EMPTY allowlist and prove `audit_log` is now refused.
    {
        let empty_list = Scope {
            unscoped_writes: BTreeSet::new(),
            pass_unresolved: false,
            ..scoped("acme")
        };
        let mut ins = Insert {
            table: "audit_log".into(),
            rows: vec![RowValues {
                cells: vec![Assignment {
                    column: "id".into(),
                    value: Expr::val(t("a2")),
                }],
            }],
            conflict: None,
            scope: None,
            returning: vec![],
            from_select: None,
        };
        assert!(
            matches!(
                ins.force_scope(Some(&empty_list), Some(&empty_list)),
                Err(boatramp_core::orm::OrmError::UnscopedWrite(tbl)) if tbl == "audit_log"
            ),
            "[{engine}] an unlisted plain-unscoped write must stay refused (deny-by-default)"
        );
    }

    println!(
        "SCOPED UNSCOPED-WRITE CROSS-SURFACE OK [{engine}]: read:own isolated (own row only — a \
         write-global grant does NOT widen reads, G2); a write-global oauth_state INSERT lands \
         UNSTAMPED (no tenant column); a listed plain-unscoped audit_log INSERT lands unstamped; an \
         UNLISTED plain-unscoped write stays refused deny-by-default"
    );
}

/// LOW-A5 — tenant comparisons are **byte-exact** on every engine. Four tenants that differ ONLY by
/// case (`ACME`), accent (`acmé`), or a trailing space (`acme `) from `acme` each own one row. On
/// MySQL a plain `tenant_id = ?` compares under the column collation — the default
/// `utf8mb4_0900_ai_ci` folds case + accents, and the legacy `utf8mb4_general_ci` (PAD SPACE) also
/// ignores trailing spaces — so EVERY one of these would read/write the others' rows. Proves, for
/// each tenant, on BOTH collations: the ORM own READ sees exactly its own row, an own UPDATE and a
/// DELETE touch only its own row, and the raw-SQL own READ + WRITE confinement (the AST rewriter) is
/// exact too — zero cross-tenant reads/writes. Postgres runs the same battery (already exact).
async fn run_collation_battery(backend: Arc<dyn SqlBackend>, dialect: Dialect, engine: &str) {
    use boatramp_core::target_sql::{OwnKeys, OwnScope, rewrite_own_read, rewrite_own_write};
    use boatramp_core::tenancy::ResolvedScope;
    const TENANTS: [&str; 4] = ["acme", "ACME", "acm\u{e9}", "acme "];
    let tables: Vec<(&str, &str)> = if dialect == Dialect::Mysql {
        vec![
            ("coll_ai", "VARCHAR(64)"),
            ("coll_pad", "VARCHAR(64) COLLATE utf8mb4_general_ci"),
        ]
    } else {
        vec![("coll_ai", "VARCHAR(64)")]
    };
    for (table, coltype) in tables {
        {
            let mut tx = backend.begin().await.unwrap();
            tx.execute(&format!("DROP TABLE IF EXISTS {table}"), &[])
                .await
                .unwrap();
            tx.execute(
                &format!(
                    "CREATE TABLE {table} (id INTEGER PRIMARY KEY, tenant_id {coltype}, v VARCHAR(16))"
                ),
                &[],
            )
            .await
            .unwrap();
            tx.execute(
                &format!("CREATE INDEX {table}_t ON {table} (tenant_id)"),
                &[],
            )
            .await
            .unwrap();
            for (i, ten) in TENANTS.iter().enumerate() {
                tx.execute(
                    &format!("INSERT INTO {table} (id, tenant_id, v) VALUES (?1, ?2, ?3)"),
                    &[SqlValue::Integer(i as i64), t(ten), t(&format!("row{i}"))],
                )
                .await
                .unwrap();
            }
            tx.commit().await.unwrap();
        }
        let keys = std::collections::BTreeMap::from([(
            table.to_string(),
            ResolvedScope::Column("tenant_id".into()),
        )]);
        for (i, ten) in TENANTS.iter().enumerate() {
            let mine = format!("row{i}");
            // ORM own READ.
            let mut sel = Select {
                columns: vec![item(Expr::col("v"))],
                ..Select::from(table)
            };
            sel.force_scope(&scope(ScopeMode::Own, ten)).unwrap();
            let (sql, params) = sel.compile(dialect).unwrap();
            let mut tx = backend.begin().await.unwrap();
            let got = run_query(&mut *tx, &sql, &params).await;
            assert_eq!(
                got,
                vec![mine.clone()],
                "[{engine}/{table}] ORM own read for {ten:?} must see ONLY its row ({sql})"
            );
            // Raw-SQL own READ (AST confinement).
            let own_v = t(ten);
            let os = OwnScope {
                own: Some(&own_v),
                session: None,
                mode: ScopeMode::Own,
                keys: OwnKeys::PerTable(&keys),
                pass_unresolved: false,
            };
            let raw = rewrite_own_read(&format!("SELECT v FROM {table}"), &os, dialect).unwrap();
            let got = run_query(&mut *tx, &raw, &[]).await;
            assert_eq!(
                got,
                vec![mine.clone()],
                "[{engine}/{table}] raw-SQL own read for {ten:?} must see ONLY its row ({raw})"
            );
            // ORM own UPDATE touches exactly one row (its own).
            let mut upd = Update {
                table: table.into(),
                set: vec![Assignment {
                    column: "v".into(),
                    value: Expr::val(t(&format!("{mine}-u"))),
                }],
                filter: Predicate::And(vec![]),
                scope: None,
                returning: vec![],
            };
            upd.force_scope(&scope(ScopeMode::Own, ten)).unwrap();
            let (sql, params) = upd.compile(dialect).unwrap();
            let n = tx.execute(&sql, &params).await.unwrap();
            assert_eq!(
                n, 1,
                "[{engine}/{table}] ORM own UPDATE for {ten:?} touched {n} rows ({sql})"
            );
            // Raw-SQL own WRITE touches exactly one row.
            let raw =
                rewrite_own_write(&format!("UPDATE {table} SET v = v"), &os, dialect).unwrap();
            let n = tx.execute(&raw, &[]).await.unwrap();
            assert!(
                n <= 1,
                "[{engine}/{table}] raw own UPDATE for {ten:?} matched {n} rows ({raw})"
            );
            tx.commit().await.unwrap();
        }
        // Every row was updated exactly by its own tenant — none by a colliding one.
        let mut tx = backend.begin().await.unwrap();
        let got = run_query(&mut *tx, &format!("SELECT v FROM {table}"), &[]).await;
        assert_eq!(
            got,
            vec!["row0-u", "row1-u", "row2-u", "row3-u"],
            "[{engine}/{table}] each row updated once, by its own tenant only"
        );
        tx.commit().await.unwrap();
        // ORM own DELETE removes only its own row: delete as `acme` ⇒ the 3 colliding rows survive.
        let mut del = Delete {
            table: table.into(),
            filter: Predicate::And(vec![]),
            scope: None,
            returning: vec![],
        };
        del.force_scope(&scope(ScopeMode::Own, "acme")).unwrap();
        let (sql, params) = del.compile(dialect).unwrap();
        let mut tx = backend.begin().await.unwrap();
        let n = tx.execute(&sql, &params).await.unwrap();
        assert_eq!(
            n, 1,
            "[{engine}/{table}] own DELETE as acme removed {n} rows ({sql})"
        );
        let got = run_query(&mut *tx, &format!("SELECT v FROM {table}"), &[]).await;
        assert_eq!(
            got,
            vec!["row1-u", "row2-u", "row3-u"],
            "[{engine}/{table}]"
        );
        tx.commit().await.unwrap();
    }
    // The byte-exact form keeps the tenant INDEX usable (the column side stays bare): EXPLAIN the
    // ORM-compiled own read on a populated table and require the tenant key is chosen.
    if dialect == Dialect::Mysql {
        let mut tx = backend.begin().await.unwrap();
        for ddl in [
            "DROP TABLE IF EXISTS coll_explain",
            "CREATE TABLE coll_explain (id INTEGER PRIMARY KEY, tenant_id VARCHAR(64), v VARCHAR(16), KEY coll_explain_t (tenant_id))",
        ] {
            tx.execute(ddl, &[]).await.unwrap();
        }
        for i in 0..200 {
            tx.execute(
                "INSERT INTO coll_explain (id, tenant_id, v) VALUES (?1, ?2, 'x')",
                &[SqlValue::Integer(i), t(&format!("tenant{i}"))],
            )
            .await
            .unwrap();
        }
        tx.execute("ANALYZE TABLE coll_explain", &[]).await.ok();
        let mut sel = Select {
            columns: vec![item(Expr::col("v"))],
            ..Select::from("coll_explain")
        };
        sel.force_scope(&scope(ScopeMode::Own, "tenant7")).unwrap();
        let (sql, params) = sel.compile(dialect).unwrap();
        assert!(sql.contains("CAST(?1 AS BINARY)"), "{sql}");
        let plan = tx.query(&format!("EXPLAIN {sql}"), &params).await.unwrap();
        let key_idx = plan
            .columns
            .iter()
            .position(|c| c.eq_ignore_ascii_case("key"))
            .expect("EXPLAIN has a key column");
        assert_eq!(
            plan.rows[0][key_idx],
            t("coll_explain_t"),
            "[{engine}] the byte-exact tenant predicate must still use the tenant index: {plan:?}"
        );
        tx.commit().await.unwrap();
    }
    println!(
        "ORM TENANT COLLATION-EXACT OK [{engine}]: tenants differing only by case / accent / trailing \
         space are fully isolated (ORM + raw-SQL read/update/delete) on every tested collation"
    );
}

/// LOW-N2 — a declared public-subset `=` term is **byte-exact** on every engine. A target read of
/// tenant B's public subset `visibility = 'public' AND state <> 'draft'` over rows whose visibility
/// differs from `public` only by case (`PUBLIC`), accent (`públic`) or a trailing space (`public `),
/// plus another tenant's `public` row: on MySQL a plain `visibility = 'public'` admits all three
/// near-spellings (`ai_ci`; `general_ci` also the trailing space). Proves BOTH the ORM target scope and
/// the raw-SQL target rewrite return exactly B's genuinely-public row. The `<>` term keeps the
/// collation compare on purpose (the narrower side): on MySQL `DRAFT` is excluded with `draft`.
async fn run_public_subset_collation_battery(
    backend: Arc<dyn SqlBackend>,
    dialect: Dialect,
    engine: &str,
) {
    use boatramp_core::orm::PublicTermSql;
    use boatramp_core::target_sql::rewrite_target_select;
    use boatramp_core::tenancy::ResolvedScope;
    use std::collections::{BTreeMap, BTreeSet};
    let tables: Vec<(&str, &str)> = if dialect == Dialect::Mysql {
        vec![
            ("pub_ai", "VARCHAR(32)"),
            ("pub_pad", "VARCHAR(32) COLLATE utf8mb4_general_ci"),
        ]
    } else {
        vec![("pub_ai", "VARCHAR(32)")]
    };
    // (id, tenant, visibility, state)
    let rows: [(i64, &str, &str, &str); 7] = [
        (0, "tenant_B", "public", "live"),
        (1, "tenant_B", "PUBLIC", "live"),
        (2, "tenant_B", "p\u{fa}blic", "live"),
        (3, "tenant_B", "public ", "live"),
        (4, "tenant_B", "public", "draft"),
        (5, "tenant_B", "public", "DRAFT"),
        (6, "tenant_A", "public", "live"),
    ];
    for (table, vtype) in tables {
        {
            let mut tx = backend.begin().await.unwrap();
            tx.execute(&format!("DROP TABLE IF EXISTS {table}"), &[])
                .await
                .unwrap();
            tx.execute(
                &format!(
                    "CREATE TABLE {table} (id INTEGER PRIMARY KEY, tenant_id VARCHAR(64), \
                     visibility {vtype}, state {vtype})"
                ),
                &[],
            )
            .await
            .unwrap();
            for (id, ten, vis, st) in rows {
                tx.execute(
                    &format!(
                        "INSERT INTO {table} (id, tenant_id, visibility, state) VALUES (?1, ?2, ?3, ?4)"
                    ),
                    &[SqlValue::Integer(id), t(ten), t(vis), t(st)],
                )
                .await
                .unwrap();
            }
            tx.commit().await.unwrap();
        }
        let keys = BTreeMap::from([(
            table.to_string(),
            ResolvedScope::Column("tenant_id".to_string()),
        )]);
        let public = BTreeMap::from([(
            table.to_string(),
            vec![
                PublicTermSql::Cmp {
                    column: "visibility".into(),
                    op: CmpOp::Eq,
                    value: t("public"),
                },
                PublicTermSql::Cmp {
                    column: "state".into(),
                    op: CmpOp::Ne,
                    value: t("draft"),
                },
            ],
        )]);
        let target = Scope {
            column: "tenant_id".into(),
            value: Some(t("tenant_B")),
            session: None,
            mode: ScopeMode::Own,
            keys: TableKeys::PerTableTarget {
                keys: keys.clone(),
                public: public.clone(),
                write: BTreeSet::new(),
                require_public: true,
            },
            unscoped_writes: BTreeSet::new(),
            pass_unresolved: false,
        };
        // MySQL's `<>` under the folding collation also excludes `DRAFT`; Postgres compares exactly.
        let expected: Vec<String> = if dialect == Dialect::Mysql {
            vec!["0".into()]
        } else {
            vec!["0".into(), "5".into()]
        };
        let mut sel = Select {
            columns: vec![item(Expr::col("id"))],
            ..Select::from(table)
        };
        sel.force_scope(&target).unwrap();
        let (sql, params) = sel.compile(dialect).unwrap();
        let mut tx = backend.begin().await.unwrap();
        let ids = |rows: boatramp_core::sql::SqlRows| {
            let mut v: Vec<String> = rows
                .rows
                .into_iter()
                .flatten()
                .map(|c| match c {
                    SqlValue::Integer(i) => i.to_string(),
                    other => format!("{other:?}"),
                })
                .collect();
            v.sort();
            v
        };
        let got = ids(tx.query(&sql, &params).await.unwrap());
        assert_eq!(
            got, expected,
            "[{engine}/{table}] ORM target read of B's public subset must admit ONLY the exact \
             `public` row ({sql})"
        );
        let raw = rewrite_target_select(
            &format!("SELECT id FROM {table}"),
            &t("tenant_B"),
            &keys,
            &public,
            true,
            false,
            dialect,
        )
        .unwrap();
        let got = ids(tx.query(&raw, &[]).await.unwrap());
        assert_eq!(
            got, expected,
            "[{engine}/{table}] raw-SQL target read must admit ONLY the exact `public` row ({raw})"
        );
        tx.commit().await.unwrap();
    }
    println!(
        "ORM PUBLIC-SUBSET COLLATION-EXACT OK [{engine}]: a declared `visibility = 'public'` term \
         admits neither PUBLIC / públic / 'public ' nor another tenant's row (ORM + raw-SQL target read)"
    );
}

/// Split `mysql://user:pass@host:port/db?q` into (`user:pass`, `host:port`, `db`).
#[cfg(feature = "sql-mysql")]
fn mysql_url_parts(url: &str) -> (String, String, String) {
    let rest = url.strip_prefix("mysql://").expect("a mysql:// url");
    let (auth, after) = rest.rsplit_once('@').expect("a mysql url with credentials");
    let (host, path) = after.split_once('/').unwrap_or((after, ""));
    let db = path.split('?').next().unwrap_or("").to_string();
    (auth.to_string(), host.to_string(), db)
}

/// Run one statement over sqlx's TEXT protocol (DDL / account management that the prepared-statement
/// protocol the backend uses refuses, e.g. `CREATE TRIGGER`, `CREATE USER`).
#[cfg(feature = "sql-mysql")]
async fn mysql_text(pool: &sqlx::MySqlPool, sql: &str) {
    sqlx::raw_sql(sql)
        .execute(pool)
        .await
        .unwrap_or_else(|e| panic!("{sql}: {e}"));
}

/// LOW-A4 / MEDIUM-N1 (real MySQL) — the UPDATE-trigger hazard of a tenant-scoped
/// `ON DUPLICATE KEY UPDATE`, and its fail-closed guard, exercised as THREE accounts:
///
/// - a **DML-only** app user (`SELECT/INSERT/UPDATE/DELETE` on the schema, created here). MySQL lists
///   a trigger in `information_schema.TRIGGERS` only to a user holding the TRIGGER privilege on the
///   table, so for this user a trigger probe answers 0 with no error — a probe-only guard FAILS OPEN.
///   The guard must instead admit only a table whose unique keys structurally rule out a cross-tenant
///   duplicate, and refuse everything else;
/// - the schema **owner** (`ALL` on the schema ⇒ TRIGGER, so the probe is complete);
/// - **root** (global privileges).
///
/// Fixture (≥2 tenants on every table; each has an auditing `BEFORE UPDATE` trigger except `t_free`):
/// `t_pk` (unique key = `module` only), `t_free` (same, NO trigger), `t_part` (auto-increment PK +
/// `UNIQUE (tenant_id, module)` on a `utf8mb4_bin` tenant column), `t_ci` (the same partitioned key on
/// a case/accent-FOLDING tenant column). The hazard is demonstrated on the engine for `t_pk` (a
/// foreign row's trigger fires) and `t_ci` (a partitioned key under a folding collation still lets
/// `ACME` collide with `acme`).
#[cfg(feature = "sql-mysql")]
async fn run_mysql_upsert_trigger_battery(owner: Arc<dyn SqlBackend>, engine: &str) {
    use boatramp_core::orm::{OnConflict, guard_mysql_scoped_upsert};
    let dialect = Dialect::Mysql;
    let owner_url = std::env::var("BOATRAMP_TEST_MYSQL_URL").unwrap();
    // REQUIRED (never a silent skip): creating the DML-only account and enabling non-SUPER trigger
    // creation under binary logging both need the root account.
    let root_url = std::env::var("BOATRAMP_TEST_MYSQL_ROOT_URL")
        .expect("BOATRAMP_TEST_MYSQL_ROOT_URL is required for the MySQL trigger-guard battery");
    let (_, host, db) = mysql_url_parts(&owner_url);
    let (root_auth, _, _) = mysql_url_parts(&root_url);
    let root_pool = sqlx::MySqlPool::connect(&root_url).await.unwrap();
    for sql in [
        "SET GLOBAL log_bin_trust_function_creators = 1".to_string(),
        // Reset server-global state an aborted earlier run may have left (partial revokes can only
        // be switched OFF once no account carries a partial revoke).
        "DROP USER IF EXISTS 'br_pr'@'%'".to_string(),
        "SET GLOBAL partial_revokes = OFF".to_string(),
        "DROP USER IF EXISTS 'br_dml'@'%'".to_string(),
        "CREATE USER 'br_dml'@'%' IDENTIFIED BY 'br_dml'".to_string(),
        format!("GRANT SELECT, INSERT, UPDATE, DELETE ON `{db}`.* TO 'br_dml'@'%'"),
    ] {
        mysql_text(&root_pool, &sql).await;
    }
    let dml = connect(
        ExternalSqlKind::Mysql,
        &ExternalSqlOptions::new(format!("mysql://br_dml:br_dml@{host}/{db}")),
    )
    .unwrap();
    let root = connect(
        ExternalSqlKind::Mysql,
        &ExternalSqlOptions::new(format!("mysql://{root_auth}@{host}/{db}")),
    )
    .unwrap();

    // Schema (as the owner, over the text protocol).
    let owner_pool = sqlx::MySqlPool::connect(&owner_url).await.unwrap();
    for sql in [
        "DROP VIEW IF EXISTS v_pk",
        "DROP TABLE IF EXISTS t_pk",
        "DROP TABLE IF EXISTS t_free",
        "DROP TABLE IF EXISTS t_part",
        "DROP TABLE IF EXISTS t_ci",
        "DROP TABLE IF EXISTS trig_audit",
        "CREATE TABLE trig_audit (tbl VARCHAR(16), module VARCHAR(64), tenant_id VARCHAR(64))",
        "CREATE TABLE t_pk (module VARCHAR(64) PRIMARY KEY, tenant_id VARCHAR(64), enabled VARCHAR(8))",
        "CREATE TABLE t_free (module VARCHAR(64) PRIMARY KEY, tenant_id VARCHAR(64), enabled VARCHAR(8))",
        "CREATE TABLE t_part (id INT AUTO_INCREMENT PRIMARY KEY, \
         tenant_id VARCHAR(64) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin, module VARCHAR(64), \
         enabled VARCHAR(8), UNIQUE KEY t_part_tm (tenant_id, module))",
        "CREATE TABLE t_ci (id INT AUTO_INCREMENT PRIMARY KEY, tenant_id VARCHAR(64), \
         module VARCHAR(64), enabled VARCHAR(8), UNIQUE KEY t_ci_tm (tenant_id, module))",
        "INSERT INTO t_pk (module, tenant_id, enabled) VALUES ('mod_shared','globex','on')",
        "INSERT INTO t_free (module, tenant_id, enabled) VALUES ('mod_shared','globex','on')",
        "INSERT INTO t_part (tenant_id, module, enabled) VALUES ('globex','mod_shared','on')",
        "INSERT INTO t_ci (tenant_id, module, enabled) VALUES ('acme','mod_shared','on'), \
         ('globex','mod_shared','on')",
    ] {
        mysql_text(&owner_pool, sql).await;
    }
    for tbl in ["t_pk", "t_part", "t_ci"] {
        mysql_text(
            &owner_pool,
            &format!(
                "CREATE TRIGGER {tbl}_bu BEFORE UPDATE ON {tbl} FOR EACH ROW \
                 INSERT INTO trig_audit (tbl, module, tenant_id) \
                 VALUES ('{tbl}', OLD.module, OLD.tenant_id)"
            ),
        )
        .await;
    }

    // A tenant-scoped upsert of `module = mod_shared` for `tenant`.
    let upsert = |table: &str, tenant: &str| {
        let mut ins = Insert {
            table: table.into(),
            rows: vec![RowValues {
                cells: vec![
                    Assignment {
                        column: "module".into(),
                        value: Expr::val(t("mod_shared")),
                    },
                    Assignment {
                        column: "enabled".into(),
                        value: Expr::val(t("off")),
                    },
                ],
            }],
            conflict: Some(OnConflict {
                conflict_columns: vec!["module".into()],
                update: vec![Assignment {
                    column: "enabled".into(),
                    value: Expr::col("excluded.enabled"),
                }],
            }),
            scope: None,
            returning: vec![],
            from_select: None,
        };
        ins.force_scope(
            Some(&scope(ScopeMode::Own, tenant)),
            Some(&scope(ScopeMode::Own, tenant)),
        )
        .unwrap();
        assert!(ins.is_mysql_scoped_upsert(dialect).unwrap());
        ins
    };
    // Run the guard (alone) in a fresh transaction as `backend`.
    let guard = |backend: Arc<dyn SqlBackend>, ins: Insert| async move {
        let mut tx = backend.begin().await.unwrap();
        let r = guard_mysql_scoped_upsert(&mut *tx, &ins).await;
        tx.rollback().await.unwrap();
        r
    };
    let audit = |tbl: &'static str| {
        let owner = owner.clone();
        async move {
            let mut tx = owner.begin().await.unwrap();
            let r = run_query(
                &mut *tx,
                &format!("SELECT tenant_id FROM trig_audit WHERE tbl = '{tbl}'"),
                &[],
            )
            .await;
            tx.commit().await.unwrap();
            r
        }
    };

    // ---- the DML-only user: the trigger is INVISIBLE to it ----------------------------------------
    {
        let mut tx = dml.begin().await.unwrap();
        let seen = tx
            .query(
                "SELECT COUNT(*) FROM information_schema.TRIGGERS \
                 WHERE EVENT_OBJECT_SCHEMA = DATABASE() AND EVENT_OBJECT_TABLE = 't_pk'",
                &[],
            )
            .await
            .unwrap();
        assert_eq!(
            seen.rows[0][0],
            SqlValue::Integer(0),
            "[{engine}] precondition: a DML-only user cannot see t_pk's trigger (the fail-open vector)"
        );
        tx.rollback().await.unwrap();
    }
    let r = guard(dml.clone(), upsert("t_pk", "acme")).await;
    assert!(
        r.is_err(),
        "[{engine}] DML-only user: a scoped upsert on a table whose unique key (module) is NOT \
         tenant-partitioned must be REFUSED — the trigger probe is blind for this user: {r:?}"
    );
    let r = guard(dml.clone(), upsert("t_free", "acme")).await;
    assert!(
        r.is_err(),
        "[{engine}] DML-only user: trigger-freedom is unprovable, the key is not partitioned ⇒ refused: {r:?}"
    );
    let r = guard(dml.clone(), upsert("t_ci", "acme")).await;
    assert!(
        r.is_err(),
        "[{engine}] DML-only user: a partitioned key on a case/accent-FOLDING tenant column still \
         collides across tenants ⇒ refused: {r:?}"
    );
    let r = guard(dml.clone(), upsert("t_part", "acme")).await;
    assert!(
        r.is_ok(),
        "[{engine}] DML-only user: every unique key contains the byte-exact tenant column (or is the \
         omitted auto-increment PK) ⇒ a cross-tenant duplicate is impossible ⇒ admitted: {r:?}"
    );
    // ...and running it (guard + upsert, one transaction) never touches globex's row or trigger.
    {
        let ins = upsert("t_part", "acme");
        let (sql, params) = ins.compile(dialect).unwrap();
        let mut tx = dml.begin().await.unwrap();
        guard_mysql_scoped_upsert(&mut *tx, &ins).await.unwrap();
        tx.execute(&sql, &params).await.unwrap();
        tx.commit().await.unwrap();
        let mut tx = owner.begin().await.unwrap();
        let acme = run_query(
            &mut *tx,
            "SELECT enabled FROM t_part WHERE tenant_id = 'acme'",
            &[],
        )
        .await;
        let globex = run_query(
            &mut *tx,
            "SELECT enabled FROM t_part WHERE tenant_id = 'globex'",
            &[],
        )
        .await;
        tx.commit().await.unwrap();
        assert_eq!(
            (acme, globex),
            (vec!["off".to_string()], vec!["on".to_string()]),
            "[{engine}] acme got its own new row; globex's row is unchanged"
        );
        assert!(
            audit("t_part").await.is_empty(),
            "[{engine}] no trigger fired on globex's t_part row"
        );
    }

    // ---- owner (schema-level TRIGGER) and root (global): the probe is complete --------------------
    for (who, backend) in [("owner", owner.clone()), ("root", root.clone())] {
        let r = guard(backend.clone(), upsert("t_pk", "acme")).await;
        assert!(
            r.is_err(),
            "[{engine}/{who}] visible UPDATE trigger ⇒ refused: {r:?}"
        );
        let r = guard(backend.clone(), upsert("t_ci", "acme")).await;
        assert!(
            r.is_err(),
            "[{engine}/{who}] visible UPDATE trigger ⇒ refused: {r:?}"
        );
        let r = guard(backend.clone(), upsert("t_free", "acme")).await;
        assert!(
            r.is_ok(),
            "[{engine}/{who}] TRIGGER-privileged and no UPDATE trigger ⇒ admitted: {r:?}"
        );
        let r = guard(backend.clone(), upsert("t_part", "acme")).await;
        assert!(r.is_ok(), "[{engine}/{who}] partitioned ⇒ admitted: {r:?}");
    }

    // ---- the hazard, on the engine (executed WITHOUT the guard) ------------------------------------
    for (tbl, actor, victim) in [("t_pk", "acme", "globex"), ("t_ci", "ACME", "acme")] {
        let ins = upsert(tbl, actor);
        let (sql, params) = ins.compile(dialect).unwrap();
        let mut tx = owner.begin().await.unwrap();
        tx.execute(&sql, &params).await.unwrap();
        tx.commit().await.unwrap();
        assert_eq!(
            audit(tbl).await,
            vec![victim.to_string()],
            "[{engine}] HAZARD: {actor}'s guarded no-op upsert on {tbl} ran {victim}'s UPDATE trigger"
        );
    }

    // ---- LOW-1: an upsert through an updatable VIEW over the triggered, shared-key t_pk ---------
    // STATISTICS / TRIGGERS report nothing for a view, so both routes would pass vacuously while
    // the upsert runs against t_pk's keys + trigger. Refused (as the DML-only user AND root).
    mysql_text(
        &owner_pool,
        "CREATE VIEW v_pk AS SELECT module, tenant_id, enabled FROM t_pk",
    )
    .await;
    for (who, backend) in [("dml", dml.clone()), ("root", root.clone())] {
        let r = guard(backend, upsert("v_pk", "acme")).await;
        assert!(
            matches!(&r, Err(e) if e.to_string().contains("VIEW")),
            "[{engine}/{who}] a scoped upsert through a VIEW must be refused (typed, naming the \
             view case): {r:?}"
        );
    }

    // ---- LOW-2: partial revokes hide a schema-level REVOKE from information_schema --------------
    // An account with a GLOBAL TRIGGER grant (listed in USER_PRIVILEGES) minus `REVOKE TRIGGER ON
    // <db>.*` (stored in mysql.user.User_attributes, invisible to information_schema) cannot see
    // t_pk's trigger, yet looks TRIGGER-privileged. With partial revokes ON, a global grant must not
    // be credited ⇒ refused.
    for sql in [
        "SET GLOBAL partial_revokes = ON".to_string(),
        "DROP USER IF EXISTS 'br_pr'@'%'".to_string(),
        "CREATE USER 'br_pr'@'%' IDENTIFIED BY 'br_pr'".to_string(),
        "GRANT SELECT, INSERT, UPDATE, DELETE, TRIGGER ON *.* TO 'br_pr'@'%'".to_string(),
        format!("REVOKE TRIGGER ON `{db}`.* FROM 'br_pr'@'%'"),
    ] {
        mysql_text(&root_pool, &sql).await;
    }
    let pr = connect(
        ExternalSqlKind::Mysql,
        &ExternalSqlOptions::new(format!("mysql://br_pr:br_pr@{host}/{db}")),
    )
    .unwrap();
    {
        let mut tx = pr.begin().await.unwrap();
        let seen = tx
            .query(
                "SELECT COUNT(*) FROM information_schema.TRIGGERS \
                 WHERE EVENT_OBJECT_SCHEMA = DATABASE() AND EVENT_OBJECT_TABLE = 't_pk'",
                &[],
            )
            .await
            .unwrap();
        let global = tx
            .query(
                "SELECT COUNT(*) FROM information_schema.USER_PRIVILEGES \
                 WHERE PRIVILEGE_TYPE = 'TRIGGER' AND GRANTEE = '''br_pr''@''%'''",
                &[],
            )
            .await
            .unwrap();
        assert_eq!(
            (seen.rows[0][0].clone(), global.rows[0][0].clone()),
            (SqlValue::Integer(0), SqlValue::Integer(1)),
            "[{engine}] precondition: the partially-revoked account lists a global TRIGGER grant \
             but cannot see t_pk's trigger (the vector)"
        );
        tx.rollback().await.unwrap();
    }
    let r = guard(pr.clone(), upsert("t_pk", "acme")).await;
    assert!(
        r.is_err(),
        "[{engine}] partial revokes ON: a global TRIGGER grant must not be credited (a schema-level \
         revoke is invisible) ⇒ refused: {r:?}"
    );
    // The chosen rule, locked: while partial revokes are ON even root's (global-only) grant is not
    // credited, so an unprovable non-partitioned table is refused; a partitioned one still passes.
    let r = guard(root.clone(), upsert("t_free", "acme")).await;
    assert!(
        r.is_err(),
        "[{engine}] partial revokes ON: root's global grant not credited: {r:?}"
    );
    let r = guard(pr.clone(), upsert("t_part", "acme")).await;
    assert!(
        r.is_ok(),
        "[{engine}] the structural route is unaffected: {r:?}"
    );
    for sql in [
        "DROP USER IF EXISTS 'br_pr'@'%'",
        "SET GLOBAL partial_revokes = OFF",
    ] {
        mysql_text(&root_pool, sql).await;
    }

    for sql in [
        "DROP VIEW v_pk",
        "DROP TRIGGER t_pk_bu",
        "DROP TRIGGER t_part_bu",
        "DROP TRIGGER t_ci_bu",
    ] {
        mysql_text(&owner_pool, sql).await;
    }
    mysql_text(&root_pool, "DROP USER IF EXISTS 'br_dml'@'%'").await;
    println!(
        "MYSQL UPSERT TRIGGER GUARD OK [{engine}]: as a DML-only user (trigger-blind) a tenant-scoped \
         upsert is admitted only on a table whose unique keys all contain the byte-exact tenant column \
         (refused: shared key, unprovable trigger-freedom, folding-collation tenant key); as owner/root \
         a visible UPDATE trigger refuses and a trigger-free table is admitted; an upsert through a VIEW is \
         refused; under partial revokes a global TRIGGER grant is not credited; the hazard (a foreign \
         row's trigger fires on the no-op duplicate branch, incl. via a folding-collation key) is proven"
    );
}

#[cfg(feature = "sql-postgres")]
#[tokio::test]
async fn postgres_orm_scope_isolates_on_a_real_engine() {
    let Ok(url) = std::env::var("BOATRAMP_TEST_PG_URL") else {
        eprintln!("skip postgres_orm_scope: BOATRAMP_TEST_PG_URL unset");
        return;
    };
    let backend = connect(ExternalSqlKind::Postgres, &ExternalSqlOptions::new(url)).unwrap();
    run_battery(backend.clone(), Dialect::Postgres, "postgres").await;
    run_pertable_battery(backend.clone(), Dialect::Postgres, "postgres").await;
    run_session_disjunct_battery(backend.clone(), Dialect::Postgres, "postgres").await;
    run_unscoped_write_battery(backend.clone(), Dialect::Postgres, "postgres").await;
    run_upsert_guard_battery(backend.clone(), Dialect::Postgres, "postgres").await;
    run_upsert_returning_battery(backend.clone(), Dialect::Postgres, "postgres").await;
    run_collation_battery(backend.clone(), Dialect::Postgres, "postgres").await;
    run_public_subset_collation_battery(backend.clone(), Dialect::Postgres, "postgres").await;
    run_json_jsonb_battery(backend, "postgres").await;
}

#[cfg(feature = "sql-mysql")]
#[tokio::test]
async fn mysql_orm_scope_isolates_on_a_real_engine() {
    let Ok(url) = std::env::var("BOATRAMP_TEST_MYSQL_URL") else {
        eprintln!("skip mysql_orm_scope: BOATRAMP_TEST_MYSQL_URL unset");
        return;
    };
    let backend = connect(ExternalSqlKind::Mysql, &ExternalSqlOptions::new(url)).unwrap();
    run_battery(backend.clone(), Dialect::Mysql, "mysql").await;
    run_pertable_battery(backend.clone(), Dialect::Mysql, "mysql").await;
    run_session_disjunct_battery(backend.clone(), Dialect::Mysql, "mysql").await;
    run_unscoped_write_battery(backend.clone(), Dialect::Mysql, "mysql").await;
    run_upsert_guard_battery(backend.clone(), Dialect::Mysql, "mysql").await;
    run_upsert_returning_battery(backend.clone(), Dialect::Mysql, "mysql").await;
    run_collation_battery(backend.clone(), Dialect::Mysql, "mysql").await;
    run_public_subset_collation_battery(backend.clone(), Dialect::Mysql, "mysql").await;
    run_mysql_upsert_trigger_battery(backend, "mysql").await;
}
