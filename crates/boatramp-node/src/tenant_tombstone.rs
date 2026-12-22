//! **Leftover records** for the per-tenant managed-database feature: soft-deleted
//! databases (tombstones) and teardowns that failed, each bound to the project
//! INCARNATION that left it.
//!
//! # Why a tombstone exists
//!
//! A project/site delete used to hard-`DROP DATABASE` a tenant's managed database
//! immediately, which is **irreversible data loss** the instant a delete is issued.
//! For the one cell where the engine supports it — a **Shared Postgres** tenant —
//! the deprovision path instead *soft*-deletes: it renames the tenant's database
//! aside (`<db>__deleted_<unixts>`), disables the tenant's login role, and records a
//! [`Tombstone`] here. The renamed data then survives a configurable **grace window**
//! during which:
//!
//! - a [reaper](crate::tenant_sql::spawn_tenant_tombstone_reaper) hard-drops it once
//!   `delete_after` has passed (freeing the aside name + roles + sealed credentials), and
//! - an operator can [`recover`](crate::tenant_sql::recover_tenant) the tenant before
//!   then (renaming the database back, re-enabling the role) — but only into the SAME
//!   incarnation of the project that deleted it.
//!
//! A teardown that FAILED is recorded the same way ([`LeftoverKind::FailedTeardown`]): the
//! database, its roles (or a Single tenant's container volume) are still there, so the record
//! keeps them visible and the reaper retries the teardown.
//!
//! # Binding to the incarnation
//!
//! The derived database and role names come from the project NAME, which can be deleted and
//! created again. The tenant's sealed credentials are MOVED out of the live keyspace into the
//! record (still sealed), and the record is keyed by the incarnation that left it:
//! `managed-sql-orphan/<project>/<incarnation>/<id>`. A later project of the same name has a
//! different incarnation, so it can neither recover the record nor find the credentials — and
//! it cannot even be created while the record exists (see
//! [`DeployStore::managed_sql_leftovers`](boatramp_core::deploy::DeployStore::managed_sql_leftovers)).
//!
//! Records written by 0.77 and earlier (`tenant-tombstone/<project>/<db>`, credentials still
//! in the live keyspace) are migrated by [`migrate_legacy`].

#![cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]

use std::collections::BTreeMap;
use std::sync::Arc;

use boatramp_core::envelope::KeyEnvelope;
use boatramp_core::kv::{KvStore, WriteOp};
use boatramp_core::managed_sql_state::{LEGACY_TOMBSTONE_PREFIX, ORPHAN_PREFIX};
use serde::{Deserialize, Serialize};

/// What a leftover record stands for.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LeftoverKind {
    /// A Shared-Postgres database renamed aside by a soft delete — recoverable until
    /// `delete_after`, then hard-dropped by the reaper.
    #[default]
    SoftDeleted,
    /// A teardown that failed: the database / roles / volume may all still exist. The reaper
    /// retries the teardown (`binding` + `site` + `grace_secs` re-run it).
    FailedTeardown,
    /// The live credentials (and their ownership markers) of a name whose incarnation went STALE
    /// (deleted, and maybe re-created, by a node that does not track incarnations), moved aside
    /// when the operator resolved it: none of it can be attributed to the project that holds the
    /// name now. Bound to the stale incarnation's id. NEVER acted on automatically — `recover`
    /// restores the credentials into the current project (the operator vouches it is the same
    /// owner, e.g. the project was only updated), `reap`/`forget` drop the record; the databases
    /// they open are untouched either way (`boatramp db drop database --orphan` removes one).
    Detached,
}

/// A leftover record — see the module docs. Serialized as JSON into the control-plane KV under
/// [`Tombstone::key`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tombstone {
    /// Schema version, pinned at 1 (project convention — no migration until release).
    #[serde(default = "one")]
    pub version: u32,
    /// The deleted tenant's project.
    pub project: String,
    /// The database's **renamed-aside** name (`<original_db>__deleted_<unixts>`) — the live
    /// physical database the reaper will `DROP` / recovery will rename back. For a failed
    /// teardown, a unique record id (`failed-<unixts>-<database>`).
    pub renamed_db: String,
    /// The database's **original** name — restored by [recovery](crate::tenant_sql::recover_tenant).
    pub original_db: String,
    /// The tenant's login role (disabled `NOLOGIN` by the soft delete).
    pub role: String,
    /// The engine string (`postgres` / `mysql`).
    pub engine: String,
    /// The compute workload (the shared server) the tenant's database lives on.
    pub compute: String,
    /// The Shared server's superuser (the binding's `user`) — recorded so the reaper
    /// can reach the maintenance database to hard-drop without needing the binding
    /// config, and so recovery uses the same superuser.
    pub superuser: String,
    /// The tenant's credential UNIT (the `workload` segment of its login credential); every
    /// credential at or under it was moved into [`sealed_creds`](Self::sealed_creds).
    pub cred_workload: String,
    /// Unix seconds when the soft delete happened.
    pub deleted_at: u64,
    /// Unix seconds at/after which the reaper may hard-drop this tenant (=
    /// `deleted_at + grace`). For a failed teardown: when to retry next.
    pub delete_after: u64,
    /// The incarnation of the project that left this record. Empty only on a record written by
    /// 0.77 or earlier (before [`migrate_legacy`] binds it).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub incarnation: String,
    /// What this record stands for.
    #[serde(default)]
    pub kind: LeftoverKind,
    /// The tenant's owner (DDL) role, dropped together with [`role`](Self::role).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub owner_role: String,
    /// The tenant's credentials, moved out of the live keyspace: `workload` segment → sealed
    /// blob (base64 of the envelope ciphertext — still sealed; never unsealed here).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub sealed_creds: BTreeMap<String, String>,
    /// A failed teardown's binding (the node's `ExternalDatabaseConfig`, as JSON), so the reaper
    /// can re-run it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding: Option<serde_json::Value>,
    /// A failed teardown's site (empty for a project-scoped tenant).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub site: String,
    /// A failed teardown's soft-delete grace (seconds; `0` = hard drop).
    #[serde(default)]
    pub grace_secs: u64,
    /// The last teardown error (operator-facing; never a secret).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
    /// A [`Detached`](LeftoverKind::Detached) record's ownership markers, moved out with the
    /// credentials (`workload` segment → the marker record, verbatim). Kept for the operator's
    /// inspection; a recovery writes fresh markers.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub markers: BTreeMap<String, String>,
    /// The record's MAC (hex HMAC-SHA256 under the leftover-record key derived from the
    /// ownership-marker master — see [`put`]). A record without one, or whose MAC does not verify,
    /// is UNVERIFIABLE: it is never reclaimed, recovered or reaped automatically (an operator may
    /// still reap or forget it). Defence in depth: the records hold sealed credentials and name
    /// databases the superuser drops, so a record planted in the KV must not steer either.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mac: String,
}

/// serde default for [`Tombstone::version`].
fn one() -> u32 {
    1
}

impl Tombstone {
    /// The KV key for this record: `managed-sql-orphan/<project>/<incarnation>/<renamed_db>`, or —
    /// for an unbound 0.77-era record — `tenant-tombstone/<project>/<renamed_db>`.
    pub fn key(&self) -> String {
        if self.incarnation.is_empty() {
            format!(
                "{LEGACY_TOMBSTONE_PREFIX}{}/{}",
                self.project, self.renamed_db
            )
        } else {
            key_for(&self.project, &self.incarnation, &self.renamed_db)
        }
    }

    /// Whether this tombstone is due for a hard-drop at wall-clock `now` (unix
    /// seconds) — i.e. its grace window has elapsed.
    pub fn is_due(&self, now: u64) -> bool {
        self.delete_after <= now
    }

    /// The moved credentials as raw sealed blobs (an undecodable entry is skipped).
    pub(crate) fn sealed_blobs(&self) -> BTreeMap<String, Vec<u8>> {
        use base64::Engine;
        self.sealed_creds
            .iter()
            .filter_map(|(w, b)| {
                base64::engine::general_purpose::STANDARD
                    .decode(b)
                    .ok()
                    .map(|blob| (w.clone(), blob))
            })
            .collect()
    }

    /// Store moved credentials (sealed blobs) in the record.
    pub(crate) fn set_sealed_blobs(&mut self, blobs: BTreeMap<String, Vec<u8>>) {
        use base64::Engine;
        for (w, blob) in blobs {
            self.sealed_creds
                .insert(w, base64::engine::general_purpose::STANDARD.encode(blob));
        }
    }
}

/// The KV key of a bound leftover record.
fn key_for(project: &str, incarnation: &str, id: &str) -> String {
    format!("{ORPHAN_PREFIX}{project}/{incarnation}/{id}")
}

/// The MAC of `ts` (its `mac` field excluded) under `key`: a version tag, the record's KV key,
/// then its JSON, NUL-separated.
fn record_mac(key: &[u8; 32], ts: &Tombstone) -> Result<String, String> {
    use hmac::Mac;
    let mut unsealed = ts.clone();
    unsealed.mac.clear();
    let body = serde_json::to_vec(&unsealed).map_err(|e| format!("serialize tombstone: {e}"))?;
    let mut mac = <hmac::Hmac<sha2::Sha256> as Mac>::new_from_slice(key)
        .expect("HMAC accepts any key length");
    for part in [
        b"leftover-v1".as_slice(),
        ts.key().as_bytes(),
        body.as_slice(),
    ] {
        mac.update(part);
        mac.update(&[0]);
    }
    Ok(hex::encode(mac.finalize().into_bytes()))
}

/// The serialized record, MAC'd.
async fn sealed_bytes(
    kv: &Arc<dyn KvStore>,
    envelope: &Arc<dyn KeyEnvelope>,
    ts: &Tombstone,
) -> Result<Vec<u8>, String> {
    let key = crate::managed_sql::leftover_mac_key(kv, envelope).await?;
    let mut sealed = ts.clone();
    sealed.mac = record_mac(&key, ts)?;
    serde_json::to_vec(&sealed).map_err(|e| format!("serialize tombstone: {e}"))
}

/// Whether `ts` carries a MAC that verifies (constant-time). `false` for a record without one —
/// written before records were MAC'd, or planted.
pub async fn verify(
    kv: &Arc<dyn KvStore>,
    envelope: &Arc<dyn KeyEnvelope>,
    ts: &Tombstone,
) -> Result<bool, String> {
    if ts.mac.is_empty() {
        return Ok(false);
    }
    let key = crate::managed_sql::leftover_mac_key(kv, envelope).await?;
    let expected = record_mac(&key, ts)?;
    Ok(subtle::ConstantTimeEq::ct_eq(expected.as_bytes(), ts.mac.as_bytes()).into())
}

/// The refusal for acting automatically on a record whose MAC does not verify.
pub fn unverifiable(ts: &Tombstone) -> String {
    format!(
        "leftover record {} is unverifiable (no valid MAC: written before records were \
         authenticated, or not written by boatramp); it is never reclaimed, recovered or reaped \
         automatically — inspect it, then reap or forget it as an operator",
        ts.key()
    )
}

/// Write (or overwrite) a record into the KV, MAC'd under the leftover-record key.
pub async fn put(
    kv: &Arc<dyn KvStore>,
    envelope: &Arc<dyn KeyEnvelope>,
    ts: &Tombstone,
) -> Result<(), String> {
    let bytes = sealed_bytes(kv, envelope, ts).await?;
    kv.put(&ts.key(), bytes)
        .await
        .map_err(|e| format!("store tombstone {}: {e}", ts.key()))
}

/// Fetch the record `id` (a renamed database name) left by `incarnation` of `project`, if present.
pub async fn get(
    kv: &Arc<dyn KvStore>,
    project: &str,
    incarnation: &str,
    id: &str,
) -> Result<Option<Tombstone>, String> {
    let key = key_for(project, incarnation, id);
    match kv.get(&key).await.map_err(|e| e.to_string())? {
        Some(bytes) => {
            let ts = serde_json::from_slice(&bytes)
                .map_err(|e| format!("deserialize tombstone {key}: {e}"))?;
            Ok(Some(ts))
        }
        None => Ok(None),
    }
}

/// One listed leftover: the decoded record, or the key of one that does not decode (surfaced to
/// the operator, never silently skipped — it may stand for a database that still exists).
#[derive(Debug, Clone)]
pub enum Listed {
    /// A decoded record.
    Record(Box<Tombstone>),
    /// A record this build cannot decode.
    Undecodable(String),
}

/// List every bound leftover record (and every legacy tombstone not yet migrated).
pub async fn list_all(kv: &Arc<dyn KvStore>) -> Result<Vec<Listed>, String> {
    let mut out = Vec::new();
    for prefix in [ORPHAN_PREFIX, LEGACY_TOMBSTONE_PREFIX] {
        let keys = kv
            .list_prefix(prefix)
            .await
            .map_err(|e| format!("list leftovers: {e}"))?;
        for key in keys {
            // A key that vanished between list and get is fine — just skip it.
            if let Some(bytes) = kv.get(&key).await.map_err(|e| e.to_string())? {
                match serde_json::from_slice::<Tombstone>(&bytes) {
                    Ok(ts) if ts.key() == key => out.push(Listed::Record(Box::new(ts))),
                    // A record whose content disagrees with its key is not trusted either.
                    Ok(_) | Err(_) => out.push(Listed::Undecodable(key)),
                }
            }
        }
    }
    Ok(out)
}

/// Every decoded record (the reaper's input). An undecodable one is logged — at `error`, since it
/// may stand for a database that still exists — and counted, never acted on.
pub async fn list(kv: &Arc<dyn KvStore>) -> Result<Vec<Tombstone>, String> {
    let mut out = Vec::new();
    let mut held = Vec::new();
    for item in list_all(kv).await? {
        match item {
            Listed::Record(ts) => out.push(*ts),
            Listed::Undecodable(key) => {
                tracing::error!(
                    %key,
                    "managed-database leftover record does not decode; it is not reaped or \
                     recovered automatically (inspect it, then `boatramp db leftovers forget`)"
                );
                held.push(key);
            }
        }
    }
    boatramp_core::health_alert::held_records::report("managed-sql-leftover", held);
    Ok(out)
}

/// Delete a record (after a successful hard-drop or a recovery). Idempotent.
pub async fn delete(kv: &Arc<dyn KvStore>, ts: &Tombstone) -> Result<(), String> {
    kv.delete(&ts.key())
        .await
        .map_err(|e| format!("delete tombstone {}: {e}", ts.key()))
}

/// MOVE the live managed-database credentials and ownership markers under `project` into one
/// [`Detached`](LeftoverKind::Detached) leftover record bound to `stale_incarnation` (the id the
/// stale incarnation record holds) — the first half of resolving a stale incarnation: nothing is
/// deleted, only moved out of the live keyspace, atomically. Returns the record, or `None` when
/// there was nothing to move.
pub async fn detach_stale_state(
    kv: &Arc<dyn KvStore>,
    envelope: &Arc<dyn KeyEnvelope>,
    project: &str,
    stale_incarnation: &str,
    now: u64,
) -> Result<Option<Tombstone>, String> {
    use boatramp_core::managed_sql_state::{CRED_PREFIX, OWNED_PREFIX};
    let mut creds = BTreeMap::new();
    let mut markers = BTreeMap::new();
    let mut ops = Vec::new();
    for (prefix, into_creds) in [(CRED_PREFIX, true), (OWNED_PREFIX, false)] {
        let base = format!("{prefix}{project}/");
        for key in kv.list_prefix(&base).await.map_err(|e| e.to_string())? {
            let Some(value) = kv.get(&key).await.map_err(|e| e.to_string())? else {
                continue;
            };
            let Some(w) = key.strip_prefix(&base) else {
                continue;
            };
            if into_creds {
                creds.insert(w.to_string(), value);
            } else {
                markers.insert(w.to_string(), String::from_utf8_lossy(&value).into_owned());
            }
            ops.push(WriteOp::Delete(key));
        }
    }
    if ops.is_empty() {
        return Ok(None);
    }
    let mut ts = Tombstone {
        version: 1,
        project: project.to_string(),
        renamed_db: format!("detached-{now}"),
        deleted_at: now,
        // Never due: a detached record is the operator's to recover or drop.
        delete_after: u64::MAX,
        incarnation: stale_incarnation.to_string(),
        kind: LeftoverKind::Detached,
        markers,
        ..Default::default()
    };
    ts.set_sealed_blobs(creds);
    let body = sealed_bytes(kv, envelope, &ts).await?;
    ops.push(WriteOp::Put(ts.key(), body));
    kv.write_batch(ops).await.map_err(|e| e.to_string())?;
    tracing::warn!(
        target: "boatramp::audit",
        project,
        key = %ts.key(),
        credentials = ts.sealed_creds.len(),
        "moved the live managed-database credentials of a stale incarnation into a leftover record"
    );
    Ok(Some(ts))
}

/// Migrate the tombstones 0.77 and earlier wrote (`tenant-tombstone/<project>/<db>`, credential
/// left in the live keyspace) into bound records — for one project, or all (`None`).
///
/// Each is bound to the project's CURRENT incarnation when the project's record existed before
/// the soft delete (a site or `db drop database` soft-delete inside the project that is still
/// here); otherwise — the project was deleted, or re-created after the delete — to a sentinel
/// incarnation no project ever has, so nobody can recover it and only the reaper (or an operator)
/// drops it. The credentials it kept are moved into the record. Idempotent; returns how many
/// were migrated.
pub async fn migrate_legacy(
    kv: &Arc<dyn KvStore>,
    envelope: &Arc<dyn boatramp_core::envelope::KeyEnvelope>,
    project: Option<&str>,
) -> Result<usize, String> {
    let prefix = match project {
        Some(p) => format!("{LEGACY_TOMBSTONE_PREFIX}{p}/"),
        None => LEGACY_TOMBSTONE_PREFIX.to_string(),
    };
    let keys = kv.list_prefix(&prefix).await.map_err(|e| e.to_string())?;
    let mut migrated = 0;
    for key in keys {
        let Some(bytes) = kv.get(&key).await.map_err(|e| e.to_string())? else {
            continue;
        };
        let Ok(mut ts) = serde_json::from_slice::<Tombstone>(&bytes) else {
            // Left in place (and surfaced by `list_all`); never guessed at.
            continue;
        };
        ts.incarnation = legacy_binding(kv, envelope, &ts).await?;
        // Move the credentials the old soft delete kept (the tenant unit: the login credential
        // and everything under it, e.g. the owner credential).
        let mut ops = Vec::new();
        if !ts.cred_workload.is_empty() {
            let cred_prefix = boatramp_core::managed_sql_state::CRED_PREFIX;
            let base = format!("{cred_prefix}{}/{}", ts.project, ts.cred_workload);
            let mut unit_keys = vec![base.clone()];
            unit_keys.extend(
                kv.list_prefix(&format!("{base}/"))
                    .await
                    .map_err(|e| e.to_string())?,
            );
            let strip = format!("{cred_prefix}{}/", ts.project);
            let mut blobs = BTreeMap::new();
            for k in unit_keys {
                if let Some(blob) = kv.get(&k).await.map_err(|e| e.to_string())?
                    && let Some(w) = k.strip_prefix(&strip)
                {
                    blobs.insert(w.to_string(), blob);
                }
                ops.push(WriteOp::Delete(k.replacen(
                    cred_prefix,
                    boatramp_core::managed_sql_state::OWNED_PREFIX,
                    1,
                )));
                ops.push(WriteOp::Delete(k));
            }
            ts.set_sealed_blobs(blobs);
        }
        let body = sealed_bytes(kv, envelope, &ts).await?;
        ops.push(WriteOp::Put(ts.key(), body));
        ops.push(WriteOp::Delete(key.clone()));
        kv.write_batch(ops).await.map_err(|e| e.to_string())?;
        tracing::info!(
            legacy_key = %key,
            key = %ts.key(),
            "migrated a managed-database tombstone into a leftover record bound to its incarnation"
        );
        migrated += 1;
    }
    Ok(migrated)
}

/// The incarnation a legacy (unbound) tombstone belongs to — see [`migrate_legacy`].
async fn legacy_binding(
    kv: &Arc<dyn KvStore>,
    envelope: &Arc<dyn boatramp_core::envelope::KeyEnvelope>,
    ts: &Tombstone,
) -> Result<String, String> {
    let current = boatramp_core::deploy::load_project_incarnation(kv.as_ref(), &ts.project)
        .await
        .map_err(|e| e.to_string())?;
    if current == boatramp_core::project::DEFAULT_INCARNATION {
        return Ok(current);
    }
    if !boatramp_core::project::incarnation_admits_managed_db(&current) {
        // No record, or a stale one: nobody may recover it.
        return Ok(orphaned_incarnation(ts.deleted_at));
    }
    // PROOF, not clocks: the soft delete KEPT the tenant's credential. If that credential carries
    // an ownership marker that verifies for the CURRENT incarnation, the current project minted
    // it — the tombstone is its own (a soft delete a 0.77 node ran during a rolling upgrade).
    if !ts.cred_workload.is_empty() {
        let creds = crate::managed_sql::ManagedSqlCredentials::new(kv.clone(), envelope.clone());
        if matches!(
            creds.state(&ts.project, &ts.cred_workload).await?,
            crate::managed_sql::CredState::Owned { .. }
        ) {
            return Ok(current);
        }
    }
    // Without a proof (a project that predates incarnations has no markers), fall back to the
    // creation time — but only with a wide margin, so clock skew between the node that created
    // the project and the node that soft-deleted can only make an ambiguous tombstone
    // UNRECOVERABLE (kept until reaped), never hand it to a later project of the same name.
    if boatramp_core::project::is_legacy_class_incarnation(&current) {
        let created_at = project_created_at(kv, &ts.project).await?;
        if let Some(c) = created_at
            && c.saturating_add(LEGACY_SKEW_MARGIN_SECS) <= ts.deleted_at
        {
            return Ok(current);
        }
    }
    Ok(orphaned_incarnation(ts.deleted_at))
}

/// The clock-skew margin of the creation-time fallback in [`legacy_binding`].
const LEGACY_SKEW_MARGIN_SECS: u64 = 3600;

/// A sentinel incarnation for a legacy leftover whose project is gone (or was re-created after
/// it): never equal to any project's incarnation.
fn orphaned_incarnation(deleted_at: u64) -> String {
    format!("orphaned-{deleted_at}")
}

async fn project_created_at(kv: &Arc<dyn KvStore>, project: &str) -> Result<Option<u64>, String> {
    let Some(hash) = kv
        .get(&boatramp_core::project::pointer_key(project))
        .await
        .map_err(|e| e.to_string())?
    else {
        return Ok(None);
    };
    let hash = String::from_utf8_lossy(&hash).into_owned();
    let Some(body) = kv
        .get(&boatramp_core::project::spec_key(&hash))
        .await
        .map_err(|e| e.to_string())?
    else {
        return Ok(None);
    };
    Ok(
        serde_json::from_slice::<boatramp_core::project::Project>(&body)
            .ok()
            .map(|p| p.created_at),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use boatramp_core::kv::MemoryKv;

    fn sample() -> Tombstone {
        Tombstone {
            version: 1,
            project: "acme".into(),
            renamed_db: "appdb_acme__deleted_1700000000".into(),
            original_db: "appdb_acme".into(),
            role: "appdb_acme_role".into(),
            engine: "postgres".into(),
            compute: "pg".into(),
            superuser: "super".into(),
            cred_workload: "pg/acme_hash".into(),
            deleted_at: 1_700_000_000,
            delete_after: 1_700_604_800, // +7 days
            incarnation: "inc1".into(),
            kind: LeftoverKind::SoftDeleted,
            owner_role: String::new(),
            sealed_creds: BTreeMap::new(),
            binding: None,
            site: String::new(),
            grace_secs: 0,
            error: String::new(),
            markers: BTreeMap::new(),
            mac: String::new(),
        }
    }

    /// The record without its MAC (what was put).
    fn unsealed(mut ts: Tombstone) -> Tombstone {
        ts.mac.clear();
        ts
    }

    #[test]
    fn key_scheme_binds_project_incarnation_and_renamed_db() {
        let ts = sample();
        assert_eq!(
            ts.key(),
            "managed-sql-orphan/acme/inc1/appdb_acme__deleted_1700000000"
        );
        let legacy = Tombstone {
            incarnation: String::new(),
            ..sample()
        };
        assert_eq!(
            legacy.key(),
            "tenant-tombstone/acme/appdb_acme__deleted_1700000000"
        );
    }

    #[test]
    fn is_due_only_at_or_after_delete_after() {
        let ts = sample();
        assert!(!ts.is_due(ts.delete_after - 1), "before grace: not due");
        assert!(ts.is_due(ts.delete_after), "at delete_after: due");
        assert!(ts.is_due(ts.delete_after + 1), "after grace: due");
    }

    /// The tombstone round-trips through the KV: put → get → list all return the
    /// exact same record, then delete removes it. A DIFFERENT incarnation of the same project
    /// cannot get it.
    #[tokio::test]
    async fn tombstone_kv_round_trip_is_bound_to_the_incarnation() {
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let ts = sample();

        put(&kv, &env(), &ts).await.unwrap();

        let got = get(&kv, &ts.project, "inc1", &ts.renamed_db)
            .await
            .unwrap()
            .expect("tombstone present after put");
        assert!(!got.mac.is_empty(), "put MACs the record");
        assert!(verify(&kv, &env(), &got).await.unwrap(), "its MAC verifies");
        assert_eq!(unsealed(got), ts, "get round-trips the exact record");
        assert!(
            get(&kv, &ts.project, "inc2", &ts.renamed_db)
                .await
                .unwrap()
                .is_none(),
            "another incarnation of the same project name never sees it"
        );

        let listed: Vec<_> = list(&kv).await.unwrap().into_iter().map(unsealed).collect();
        assert_eq!(listed, vec![ts.clone()], "list returns the one tombstone");

        delete(&kv, &ts).await.unwrap();
        assert!(
            list(&kv).await.unwrap().is_empty(),
            "list empty after delete"
        );
    }

    /// Two soft-deletes of the same logical tenant (distinct timestamps ⇒ distinct
    /// renamed names) get distinct keys and both survive in the store.
    #[tokio::test]
    async fn distinct_renamed_names_do_not_collide() {
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let mut a = sample();
        a.renamed_db = "appdb_acme__deleted_1700000000".into();
        let mut b = sample();
        b.renamed_db = "appdb_acme__deleted_1700000500".into();
        b.deleted_at = 1_700_000_500;

        put(&kv, &env(), &a).await.unwrap();
        put(&kv, &env(), &b).await.unwrap();

        assert_ne!(a.key(), b.key());
        let mut listed: Vec<_> = list(&kv).await.unwrap().into_iter().map(unsealed).collect();
        listed.sort_by(|x, y| x.renamed_db.cmp(&y.renamed_db));
        assert_eq!(listed, vec![a, b], "both tombstones coexist");
    }

    /// A reversible test envelope (NOT encryption).
    struct Rev;
    #[async_trait::async_trait]
    impl boatramp_core::envelope::KeyEnvelope for Rev {
        async fn wrap(&self, p: &[u8]) -> Result<Vec<u8>, boatramp_core::envelope::EnvelopeError> {
            Ok(p.iter().rev().copied().collect())
        }
        async fn unwrap(
            &self,
            w: &[u8],
        ) -> Result<Vec<u8>, boatramp_core::envelope::EnvelopeError> {
            Ok(w.iter().rev().copied().collect())
        }
    }

    fn env() -> Arc<dyn boatramp_core::envelope::KeyEnvelope> {
        Arc::new(Rev)
    }

    /// A legacy tombstone whose project was deleted (no record) migrates to an incarnation no
    /// project has, with the credential it kept MOVED out of the live keyspace; one whose project
    /// still exists and predates the delete by more than the skew margin binds to that project's
    /// current incarnation.
    #[tokio::test]
    async fn legacy_tombstones_migrate_bound_and_take_their_credentials() {
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        // Project `gone` has no record; `live` was created (legacy record) before its tombstone.
        let live = boatramp_core::project::Project {
            version: 1,
            name: "live".into(),
            created_at: 100,
            meta: Default::default(),
            config: Default::default(),
            secrets_ref: None,
        };
        let hash = live.id();
        kv.put(
            &boatramp_core::project::spec_key(&hash),
            serde_json::to_vec(&live).unwrap(),
        )
        .await
        .unwrap();
        kv.put(
            &boatramp_core::project::pointer_key("live"),
            hash.into_bytes(),
        )
        .await
        .unwrap();
        let live_inc = boatramp_core::project::legacy_incarnation(100);
        for (project, deleted_at) in [("gone", 10_000u64), ("live", 10_000)] {
            let ts = Tombstone {
                project: project.into(),
                incarnation: String::new(),
                deleted_at,
                ..sample()
            };
            put(&kv, &env(), &ts).await.unwrap();
            kv.put(
                &format!("managed-sql-cred/{project}/pg/acme_hash"),
                b"login".to_vec(),
            )
            .await
            .unwrap();
            kv.put(
                &format!("managed-sql-cred/{project}/pg/acme_hash/owner"),
                b"owner".to_vec(),
            )
            .await
            .unwrap();
            // A sibling unit's credential is not the tombstone's and stays.
            kv.put(
                &format!("managed-sql-cred/{project}/pg/acme_hash2"),
                b"x".to_vec(),
            )
            .await
            .unwrap();
        }

        assert_eq!(migrate_legacy(&kv, &env(), None).await.unwrap(), 2);
        assert!(
            kv.list_prefix("tenant-tombstone/")
                .await
                .unwrap()
                .is_empty(),
            "every legacy tombstone migrated"
        );
        let all = list(&kv).await.unwrap();
        let gone = all.iter().find(|t| t.project == "gone").unwrap();
        assert_eq!(gone.incarnation, "orphaned-10000");
        let live_ts = all.iter().find(|t| t.project == "live").unwrap();
        assert_eq!(live_ts.incarnation, live_inc);
        for ts in [gone, live_ts] {
            let blobs = ts.sealed_blobs();
            assert_eq!(
                blobs.get("pg/acme_hash").map(Vec::as_slice),
                Some(&b"login"[..])
            );
            assert_eq!(
                blobs.get("pg/acme_hash/owner").map(Vec::as_slice),
                Some(&b"owner"[..])
            );
            let p = &ts.project;
            assert!(
                kv.get(&format!("managed-sql-cred/{p}/pg/acme_hash"))
                    .await
                    .unwrap()
                    .is_none()
            );
            assert!(
                kv.get(&format!("managed-sql-cred/{p}/pg/acme_hash2"))
                    .await
                    .unwrap()
                    .is_some(),
                "a sibling unit is untouched"
            );
        }
        // Idempotent.
        assert_eq!(migrate_legacy(&kv, &env(), None).await.unwrap(), 0);
    }

    /// MEDIUM-1 (round 4): the creation-time fallback never binds a tombstone written within the
    /// clock-skew margin of the project's creation (a skewed clock can only make it unrecoverable),
    /// and a tombstone whose kept credential carries a marker verifying for the CURRENT
    /// incarnation binds by PROOF whatever the clocks say.
    #[tokio::test]
    async fn legacy_binding_uses_proof_and_never_trusts_a_close_clock() {
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let deploy = boatramp_core::deploy::DeployStore::new(
            Arc::new(boatramp_storage::fs::FsStorage::new(std::env::temp_dir())),
            kv.clone(),
        );
        // A legacy (0.77-written) record created at t=1000.
        let rec = boatramp_core::project::Project {
            version: 1,
            name: "old".into(),
            created_at: 1000,
            meta: Default::default(),
            config: Default::default(),
            secrets_ref: None,
        };
        kv.put(
            &boatramp_core::project::spec_key(&rec.id()),
            serde_json::to_vec(&rec).unwrap(),
        )
        .await
        .unwrap();
        kv.put(
            &boatramp_core::project::pointer_key("old"),
            rec.id().into_bytes(),
        )
        .await
        .unwrap();
        // Deleted 10 minutes "before" creation by a skewed clock, or just after: ambiguous.
        for deleted_at in [400u64, 1200] {
            let ts = Tombstone {
                project: "old".into(),
                incarnation: String::new(),
                cred_workload: String::new(),
                renamed_db: format!("db__deleted_{deleted_at}"),
                deleted_at,
                ..sample()
            };
            put(&kv, &env(), &ts).await.unwrap();
        }
        migrate_legacy(&kv, &env(), Some("old")).await.unwrap();
        for t in list(&kv).await.unwrap() {
            assert!(t.incarnation.starts_with("orphaned-"), "{t:?}");
        }

        // A project created on 0.78 whose site tenant a 0.77 node soft-deleted: the kept
        // credential's marker proves it — bound even though the clocks say "before creation".
        deploy
            .put_project(&boatramp_core::project::Project {
                version: 1,
                name: "new".into(),
                created_at: 5_000_000,
                meta: Default::default(),
                config: Default::default(),
                secrets_ref: None,
            })
            .await
            .unwrap();
        let inc = deploy.project_incarnation("new").await.unwrap();
        let creds = crate::managed_sql::ManagedSqlCredentials::new(kv.clone(), env());
        creds.mint("new", "pg/t", true).await.unwrap();
        put(
            &kv,
            &env(),
            &Tombstone {
                project: "new".into(),
                incarnation: String::new(),
                cred_workload: "pg/t".into(),
                deleted_at: 1,
                ..sample()
            },
        )
        .await
        .unwrap();
        migrate_legacy(&kv, &env(), Some("new")).await.unwrap();
        let bound: Vec<_> = list(&kv)
            .await
            .unwrap()
            .into_iter()
            .filter(|t| t.project == "new")
            .collect();
        assert_eq!(bound.len(), 1);
        assert_eq!(bound[0].incarnation, inc, "bound by the marker proof");
    }

    /// A leftover record is MAC'd on write and verified on read: a record written without the
    /// MAC (or planted), one whose content was altered, and one MAC'd under a different key (the
    /// ownership-marker label) are all unverifiable.
    #[tokio::test]
    async fn leftover_records_are_maced_and_tampering_is_detected() {
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let ts = sample();
        put(&kv, &env(), &ts).await.unwrap();
        let stored = get(&kv, &ts.project, "inc1", &ts.renamed_db)
            .await
            .unwrap()
            .unwrap();
        assert!(verify(&kv, &env(), &stored).await.unwrap());

        // No MAC (a record from before records were authenticated, or planted raw).
        kv.put(&ts.key(), serde_json::to_vec(&ts).unwrap())
            .await
            .unwrap();
        let raw = get(&kv, &ts.project, "inc1", &ts.renamed_db)
            .await
            .unwrap()
            .unwrap();
        assert!(
            !verify(&kv, &env(), &raw).await.unwrap(),
            "no MAC: unverifiable"
        );

        // Altered content under a valid-looking MAC (a different database to drop).
        let mut tampered = stored.clone();
        tampered.original_db = "victim_db".into();
        assert!(
            !verify(&kv, &env(), &tampered).await.unwrap(),
            "altered content: unverifiable"
        );

        // A MAC computed under the OWNERSHIP-MARKER key never verifies as a leftover MAC.
        let marker_key = crate::managed_sql::marker_mac_key(&kv, &env(), true)
            .await
            .unwrap();
        let mut cross = ts.clone();
        cross.mac = record_mac(&marker_key, &ts).unwrap();
        assert!(
            !verify(&kv, &env(), &cross).await.unwrap(),
            "a MAC under another label: unverifiable"
        );
    }
}
