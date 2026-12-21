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

#[async_trait::async_trait]
impl ProjectDataPurger for NodeProjectDataPurger {
    async fn purge_project_data(&self, project: &str) -> Result<usize, String> {
        if project == boatramp_core::project::DEFAULT_PROJECT {
            return Err("the default project's data is never purged".to_string());
        }
        let mut removed = 0;
        for (store, prefix) in self.object_prefixes(project) {
            for meta in store
                .list(&prefix)
                .await
                .map_err(|e| format!("list {prefix}: {e}"))?
            {
                store
                    .delete(&meta.key)
                    .await
                    .map_err(|e| format!("delete {}: {e}", meta.key))?;
                removed += 1;
            }
        }
        if let Some(sql) = &self.sql {
            removed += sql
                .purge_project(project)
                .await
                .map_err(|e| format!("purge the project's SQL databases: {e}"))?;
        }
        Ok(removed)
    }

    async fn scope_segments(
        &self,
        name: &str,
    ) -> Result<boatramp_core::deploy::ScopeSegments, String> {
        let mut out = boatramp_core::deploy::ScopeSegments::default();
        // The RAW default store: an un-re-homed default project's bare objects live there.
        if let Some(store) = &self.payloads {
            for family in ["hblob/", "mqp/", "mqgp/"] {
                let bare = format!("{family}{name}");
                let prefix = format!("{bare}/");
                for meta in store
                    .list(&bare)
                    .await
                    .map_err(|e| format!("list {bare}: {e}"))?
                {
                    if meta.key == bare {
                        out.bare_marker = true;
                    } else if let Some(rest) = meta.key.strip_prefix(&prefix) {
                        out.segments
                            .insert(rest.split('/').next().unwrap_or("").to_string());
                    }
                }
            }
        }
        if let Some(sql) = &self.sql {
            out.merge(
                sql.scope_segments(name)
                    .await
                    .map_err(|e| format!("per-site SQL under {name:?}: {e}"))?,
            );
        }
        Ok(out)
    }

    async fn project_data_remains(&self, project: &str) -> Result<Vec<String>, String> {
        let mut out = Vec::new();
        for (store, prefix) in self.object_prefixes(project) {
            if let Some(meta) = store
                .list(&prefix)
                .await
                .map_err(|e| format!("list {prefix}: {e}"))?
                .into_iter()
                .next()
            {
                out.push(meta.key);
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

    /// Round 6 MEDIUM-1: the purger reports what the RAW object store and the per-site SQL files
    /// hold under a scope — the bare default-scope items (`{dir}/<name>.db`) and every second
    /// segment (`hblob/<name>/<seg>/…`, `mqgp/<name>/<seg>/…`, `{dir}/<name>/<seg>[.db]`) — and
    /// nothing of a sibling name.
    #[tokio::test]
    async fn scope_segments_read_the_raw_stores() {
        let tmp = tempfile::tempdir().unwrap();
        let store: Arc<dyn Storage> = Arc::new(boatramp_storage::fs::FsStorage::new(
            tmp.path().join("blobs"),
        ));
        let sql_dir = tmp.path().join("handlers-sql");
        std::fs::create_dir_all(sql_dir.join("blog").join("named")).unwrap();
        std::fs::write(sql_dir.join("blog.db"), b"").unwrap();
        std::fs::write(sql_dir.join("blog").join("analytics.db"), b"").unwrap();
        std::fs::write(sql_dir.join("blog").join("analytics.db-wal"), b"").unwrap();
        let sql: Arc<dyn SqlBackends> = Arc::new(
            boatramp_storage::sql_libsql::LibsqlSqlBackends::local(&sql_dir),
        );
        put(store.as_ref(), "hblob/blog/c/x.bin").await;
        put(store.as_ref(), "mqgp/blog/bus/t/1").await;
        put(store.as_ref(), "hblob/blog2/c/x.bin").await;
        let purger = NodeProjectDataPurger::new(None, Some(store), Some(sql));
        let found = purger.scope_segments("blog").await.unwrap();
        assert!(found.bare_marker, "the default site's bare database");
        assert_eq!(
            found.segments,
            ["analytics", "bus", "c", "named"]
                .into_iter()
                .map(String::from)
                .collect()
        );
        assert_eq!(
            purger.scope_segments("acme").await.unwrap(),
            Default::default()
        );
        // A bare single-segment object (`mqp/<name>`) is a default resource's own marker.
        let objects: Arc<dyn Storage> = Arc::new(boatramp_storage::fs::FsStorage::new(
            tmp.path().join("objects"),
        ));
        put(objects.as_ref(), "mqp/solo").await;
        let purger = NodeProjectDataPurger::new(None, Some(objects), None);
        assert!(purger.scope_segments("solo").await.unwrap().bare_marker);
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
