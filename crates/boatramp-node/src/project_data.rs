//! The node's [`ProjectDataPurger`]: a deleted project's data held OUTSIDE the control-plane KV —
//! its blob objects (`hblob/<project>/…` in the project's blob backend), its messaging payloads
//! (`mqp/<project>/…`, `mqgp/<project>/…` in the node's default blob backend, where the messaging
//! substrate stores them) and its per-site SQL databases — so a later project created under the
//! same name never inherits them.

use std::sync::Arc;

use boatramp_core::Storage;
use boatramp_core::blob_backends::BlobBackends;
use boatramp_core::deploy::ProjectDataPurger;
use boatramp_core::project::ProjectRef;
use boatramp_core::sql::SqlBackends;

/// See the module docs.
pub struct NodeProjectDataPurger {
    blobs: Option<Arc<dyn BlobBackends>>,
    payloads: Option<Arc<dyn Storage>>,
    sql: Option<Arc<dyn SqlBackends>>,
}

impl NodeProjectDataPurger {
    /// Over the node's handler blob backends, the blob store its messaging payloads live in (the
    /// raw default backend), and its SQL backends (any may be absent).
    pub fn new(
        blobs: Option<Arc<dyn BlobBackends>>,
        payloads: Option<Arc<dyn Storage>>,
        sql: Option<Arc<dyn SqlBackends>>,
    ) -> Self {
        Self {
            blobs,
            payloads,
            sql,
        }
    }

    /// Every `(store, prefix)` that holds objects of `project`.
    fn object_prefixes(&self, project: &str) -> Vec<(Arc<dyn Storage>, String)> {
        let mut out = Vec::new();
        if let Some(blobs) = &self.blobs {
            out.push((
                blobs.backend(ProjectRef::new(project)),
                format!("hblob/{project}/"),
            ));
        }
        if let Some(payloads) = &self.payloads {
            for family in PAYLOAD_FAMILIES {
                out.push((payloads.clone(), format!("{family}{project}/")));
            }
        }
        out
    }
}

/// The messaging-payload object families, keyed `{family}{topic}/{id}` with a project-qualified
/// topic (`<project>/…`): queue payloads and grouped-log payloads.
const PAYLOAD_FAMILIES: [&str; 2] = ["mqp/", "mqgp/"];

/// One page of a paged object listing.
const PAGE: u32 = 256;

/// Visit every object under `prefix` page by page (never the whole keyspace in memory), stopping as
/// soon as `visit` returns `Some`.
async fn scan_pages<T>(
    store: &dyn Storage,
    prefix: &str,
    mut visit: impl FnMut(&str) -> Option<T>,
) -> Result<Option<T>, String> {
    let mut cursor: Option<String> = None;
    loop {
        let page = store
            .list_page(prefix, cursor.as_deref(), PAGE)
            .await
            .map_err(|e| format!("list {prefix}: {e}"))?;
        for meta in &page.metas {
            if let Some(hit) = visit(&meta.key) {
                return Ok(Some(hit));
            }
        }
        match page.cursor {
            Some(next) => cursor = Some(next),
            None => return Ok(None),
        }
    }
}

/// Delete every object under `prefix`, page by page. Returns how many were removed.
async fn delete_pages(store: &dyn Storage, prefix: &str) -> Result<usize, String> {
    let mut removed = 0;
    loop {
        // Always the FIRST page: what was deleted is gone, so the next page starts there.
        let page = store
            .list_page(prefix, None, PAGE)
            .await
            .map_err(|e| format!("list {prefix}: {e}"))?;
        if page.metas.is_empty() {
            return Ok(removed);
        }
        for meta in &page.metas {
            store
                .delete(&meta.key)
                .await
                .map_err(|e| format!("delete {}: {e}", meta.key))?;
            removed += 1;
        }
    }
}

#[async_trait::async_trait]
impl ProjectDataPurger for NodeProjectDataPurger {
    async fn purge_project_data(
        &self,
        project: &str,
        scope: &boatramp_core::deploy::PurgeScope,
    ) -> Result<usize, String> {
        if project == boatramp_core::project::DEFAULT_PROJECT {
            return Err("the default project's data is never purged".to_string());
        }
        let mut removed = 0;
        for (store, base) in self.object_prefixes(project) {
            for prefix in scope.prefixes(&base) {
                removed += delete_pages(store.as_ref(), &prefix).await?;
            }
        }
        if let Some(sql) = &self.sql {
            let only = match scope {
                boatramp_core::deploy::PurgeScope::Whole => None,
                boatramp_core::deploy::PurgeScope::Segments(segs) => Some(segs),
            };
            removed += sql
                .purge_project(project, only)
                .await
                .map_err(|e| format!("purge the project's SQL databases: {e}"))?;
        }
        Ok(removed)
    }

    async fn first_unowned(
        &self,
        name: &str,
        own: &std::collections::BTreeSet<String>,
    ) -> Result<Option<String>, String> {
        // The RAW default store: an un-re-homed default project's bare objects live there.
        if let Some(store) = &self.payloads {
            for family in ["hblob/", "mqp/", "mqgp/"] {
                let bare = format!("{family}{name}");
                // The bare object sorts FIRST among the keys it prefixes (a directory-backed store's
                // `head` would also answer for the `{bare}/` directory, so it is not asked).
                if store
                    .list_page(&bare, None, 1)
                    .await
                    .map_err(|e| format!("list {bare}: {e}"))?
                    .metas
                    .first()
                    .is_some_and(|m| m.key == bare)
                {
                    return Ok(Some(bare));
                }
                let prefix = format!("{bare}/");
                let hit = scan_pages(store.as_ref(), &prefix, |key| {
                    let seg = key
                        .strip_prefix(&prefix)
                        .and_then(|r| r.split('/').next())
                        .unwrap_or("");
                    (!own.contains(seg)).then(|| key.to_string())
                })
                .await?;
                if hit.is_some() {
                    return Ok(hit);
                }
            }
        }
        if let Some(sql) = &self.sql {
            return sql
                .first_unowned_scope_item(name, own)
                .await
                .map_err(|e| format!("per-site SQL under {name:?}: {e}"));
        }
        Ok(None)
    }

    async fn project_data_remains(&self, project: &str) -> Result<Vec<String>, String> {
        let mut out = Vec::new();
        for (store, prefix) in self.object_prefixes(project) {
            if let Some(key) = scan_pages(store.as_ref(), &prefix, |k| Some(k.to_string())).await? {
                out.push(key);
            }
        }
        if let Some(sql) = &self.sql {
            out.extend(
                sql.project_databases(project)
                    .await
                    .map_err(|e| e.to_string())?,
            );
        }
        Ok(out)
    }
}

#[cfg(all(test, feature = "sql"))]
mod tests {
    use super::*;
    use boatramp_core::kv::{KvStore, MemoryKv};

    async fn put(store: &dyn Storage, key: &str) {
        let body: boatramp_core::ByteStream = Box::pin(futures::stream::once(async {
            Ok(bytes::Bytes::from_static(b"old owner"))
        }));
        store
            .put(key, body, boatramp_core::PutMeta { content_type: None })
            .await
            .unwrap();
    }

    /// Round 6 MEDIUM-1 / round 7 (b): the purger finds the first item the RAW object store and the
    /// per-site SQL files hold under a scope that the project does not own — a bare default-scope
    /// item (`{dir}/<name>.db`, `mqp/<name>`), or a second segment outside `own`
    /// (`hblob/<name>/<seg>/…`, `mqgp/<name>/<seg>/…`, `{dir}/<name>/<seg>[.db]`) — paged, and never
    /// anything of a sibling name. Round 7 (a): a scoped purge deletes only the owned segments.
    #[tokio::test]
    async fn the_purger_attributes_and_purges_by_segment() {
        use boatramp_core::deploy::PurgeScope;
        use std::collections::BTreeSet;
        let own = |segs: &[&str]| -> BTreeSet<String> {
            segs.iter().map(std::string::ToString::to_string).collect()
        };
        let tmp = tempfile::tempdir().unwrap();
        let store: Arc<dyn Storage> = Arc::new(boatramp_storage::fs::FsStorage::new(
            tmp.path().join("blobs"),
        ));
        let sql_dir = tmp.path().join("handlers-sql");
        std::fs::create_dir_all(sql_dir.join("blog").join("named")).unwrap();
        std::fs::write(sql_dir.join("blog").join("analytics.db"), b"").unwrap();
        std::fs::write(sql_dir.join("blog").join("analytics.db-wal"), b"").unwrap();
        let sql: Arc<dyn SqlBackends> = Arc::new(
            boatramp_storage::sql_libsql::LibsqlSqlBackends::local(&sql_dir),
        );
        // More objects than one page, all owned, then one stranger.
        for i in 0..300 {
            put(store.as_ref(), &format!("hblob/blog/c/{i:04}.bin")).await;
        }
        put(store.as_ref(), "mqgp/blog/bus/t/1").await;
        put(store.as_ref(), "hblob/blog2/zzz/x.bin").await;
        let blobs: Arc<dyn BlobBackends> = Arc::new(
            boatramp_core::blob_backends::GlobalBlobBackend::new(store.clone()),
        );
        let purger =
            NodeProjectDataPurger::new(Some(blobs), Some(store.clone()), Some(sql.clone()));
        let all = own(&["c", "bus", "analytics", "named"]);
        assert_eq!(purger.first_unowned("blog", &all).await.unwrap(), None);
        for missing in ["c", "bus", "analytics", "named"] {
            let mut fewer = all.clone();
            fewer.remove(missing);
            assert!(
                purger
                    .first_unowned("blog", &fewer)
                    .await
                    .unwrap()
                    .is_some(),
                "{missing}"
            );
        }
        put(store.as_ref(), "hblob/blog/d/late.bin").await;
        assert!(
            purger
                .first_unowned("blog", &all)
                .await
                .unwrap()
                .is_some_and(|k| k.contains("hblob/blog/d/")),
            "found past the first page"
        );
        // Bare single-segment items are a default resource's own.
        std::fs::write(sql_dir.join("solo.db"), b"").unwrap();
        assert!(purger.first_unowned("solo", &all).await.unwrap().is_some());
        put(store.as_ref(), "mqp/alone").await;
        assert!(purger.first_unowned("alone", &all).await.unwrap().is_some());

        // A purge scoped to the owned segments leaves every other segment (and the sibling) alone.
        purger
            .purge_project_data(
                "blog",
                &PurgeScope::Segments(own(&["c", "bus", "analytics"])),
            )
            .await
            .unwrap();
        assert!(store.list("hblob/blog/c/").await.unwrap().is_empty());
        assert!(store.list("mqgp/blog/bus/").await.unwrap().is_empty());
        assert_eq!(
            store.list("hblob/blog/d/").await.unwrap().len(),
            1,
            "not owned: kept"
        );
        assert_eq!(store.list("hblob/blog2/").await.unwrap().len(), 1);
        assert!(!sql_dir.join("blog").join("analytics.db").exists());
        assert!(!sql_dir.join("blog").join("analytics.db-wal").exists());
        assert!(
            sql_dir.join("blog").join("named").exists(),
            "not owned: kept"
        );
        // Whole: everything under the name.
        purger
            .purge_project_data("blog", &PurgeScope::Whole)
            .await
            .unwrap();
        assert!(store.list("hblob/blog/").await.unwrap().is_empty());
        assert!(!sql_dir.join("blog").exists());
    }

    /// (h): an OLD owner's project data — control-plane KV data plane (handler KV, messages,
    /// consumer offsets, sessions, run state, caches, GraphQL registry), blob objects, per-site SQL
    /// files — is gone after the project is deleted, and a NEW owner re-creating the name inherits
    /// ZERO of it; a sibling project (`acme2`) is untouched. Creation is refused while anything
    /// remains.
    #[tokio::test]
    async fn a_recreated_project_inherits_nothing_of_the_deleted_one() {
        let tmp = tempfile::tempdir().unwrap();
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let blobs_store: Arc<dyn Storage> = Arc::new(boatramp_storage::fs::FsStorage::new(
            tmp.path().join("blobs"),
        ));
        let deploy = boatramp_core::deploy::DeployStore::new(blobs_store.clone(), kv.clone());
        let sql_dir = tmp.path().join("handlers-sql");
        let sql: Arc<dyn SqlBackends> = Arc::new(
            boatramp_storage::sql_libsql::LibsqlSqlBackends::local(&sql_dir),
        );
        let blobs: Arc<dyn BlobBackends> = Arc::new(
            boatramp_core::blob_backends::GlobalBlobBackend::new(blobs_store.clone()),
        );
        deploy.set_project_data_purger(Arc::new(NodeProjectDataPurger::new(
            Some(blobs),
            Some(blobs_store.clone()),
            Some(sql.clone()),
        )));
        let project = |name: &str, at: u64| boatramp_core::project::Project {
            version: 1,
            name: name.into(),
            created_at: at,
            meta: Default::default(),
            config: Default::default(),
            secrets_ref: None,
        };
        deploy.put_project(&project("acme", 1)).await.unwrap();
        deploy.put_project(&project("acme2", 1)).await.unwrap();

        // The OLD owner's data, everywhere a name-keyed store holds it.
        let old_keys = [
            "hkv/acme/web/k",
            "hkv/acme/fn/f/k",
            "hcache/acme/web/0123",
            "session/acme/s1",
            "runstate/acme/.boatramp-run/x/r1",
            "mq/acme/bus/orders/1",
            "mqp/acme/bus/orders/1",
            "mqdead/acme/bus/orders/2",
            "mqgstate/acme/bus/orders/g",
            "mqpause/acme/bus/orders",
            "mqready/acme/bus/orders",
            "mqglog/acme/bus/orders/1",
            "mqgp/acme/bus/orders/1",
            "mqgd/acme/bus/orders/g/1",
            "mqlogmax/acme/bus/orders",
            "mqpolicy/acme/bus/orders",
            "graphql/acme/subgraph/users",
            "hapq/acme/abc",
            "functions/acme/f/deploys/v1",
        ];
        for k in old_keys {
            kv.put(k, b"old owner".to_vec()).await.unwrap();
        }
        kv.put("hkv/acme2/web/k", b"sibling".to_vec())
            .await
            .unwrap();
        put(blobs_store.as_ref(), "hblob/acme/web/c/x.bin").await;
        put(blobs_store.as_ref(), "hblob/acme2/web/c/x.bin").await;
        // The messaging substrate's payload OBJECTS (queue + grouped log), in the blob store.
        put(blobs_store.as_ref(), "mqp/acme/bus/orders/1").await;
        put(blobs_store.as_ref(), "mqgp/acme/bus/orders/1").await;
        put(blobs_store.as_ref(), "mqp/acme2/bus/orders/1").await;
        {
            let db = sql.database("acme", "web", "").await.unwrap();
            let mut tx = db.begin().await.unwrap();
            tx.execute("CREATE TABLE t(v TEXT)", &[]).await.unwrap();
            tx.execute("INSERT INTO t VALUES ('old owner')", &[])
                .await
                .unwrap();
            tx.commit().await.unwrap();
        }
        assert!(sql_dir.join("acme").exists());

        // Delete (the cascade's final purge).
        deploy.purge_project("acme").await.unwrap();

        // Re-created by a NEW owner: nothing inherited.
        deploy.put_project(&project("acme", 2)).await.unwrap();
        for k in old_keys {
            assert!(kv.get(k).await.unwrap().is_none(), "{k} inherited");
        }
        for prefix in ["hblob/acme/", "mqp/acme/", "mqgp/acme/"] {
            assert!(
                blobs_store.list(prefix).await.unwrap().is_empty(),
                "{prefix} objects inherited"
            );
        }
        assert!(!sql_dir.join("acme").exists(), "the SQL files are gone");
        let db = sql.database("acme", "web", "").await.unwrap();
        let mut tx = db.begin().await.unwrap();
        let rows = tx
            .query("SELECT count(*) FROM sqlite_master WHERE name = 't'", &[])
            .await
            .unwrap();
        assert_eq!(
            rows.rows[0][0],
            boatramp_core::sql::SqlValue::Integer(0),
            "the new owner's database is fresh"
        );
        drop(tx);
        // The sibling is untouched.
        assert!(kv.get("hkv/acme2/web/k").await.unwrap().is_some());
        assert_eq!(blobs_store.list("hblob/acme2/").await.unwrap().len(), 1);
        assert_eq!(blobs_store.list("mqp/acme2/").await.unwrap().len(), 1);

        // Creation is refused while anything of an earlier project remains.
        deploy.purge_project("acme").await.unwrap();
        kv.put("hkv/acme/web/late", b"in-flight write".to_vec())
            .await
            .unwrap();
        let err = deploy.put_project(&project("acme", 3)).await.unwrap_err();
        assert!(err.to_string().contains("hkv/acme/web/late"), "{err}");
        put(blobs_store.as_ref(), "hblob/acme/web/c/late.bin").await;
        kv.delete("hkv/acme/web/late").await.unwrap();
        let err = deploy.put_project(&project("acme", 3)).await.unwrap_err();
        assert!(err.to_string().contains("hblob/acme/"), "{err}");
        blobs_store
            .delete("hblob/acme/web/c/late.bin")
            .await
            .unwrap();
        // A late messaging payload object counts too.
        put(blobs_store.as_ref(), "mqgp/acme/bus/orders/9").await;
        let err = deploy.put_project(&project("acme", 3)).await.unwrap_err();
        assert!(err.to_string().contains("mqgp/acme/"), "{err}");
    }
}
