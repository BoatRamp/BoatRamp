//! Managed credentials for a boatramp-run SQL database (PLAN-managed-compute-sql,
//! Phase 2). boatramp generates a strong password on first use, seals it with the
//! secrets [`KeyEnvelope`], and persists it in the control-plane KV — **stable
//! across restarts** (the DB server was initialized with it) and **never stored in
//! cleartext**. The same password configures the DB workload's server env at launch
//! and connects the handler `sql` binding, so an operator sets no DB secret at all.

use std::sync::Arc;

use async_trait::async_trait;

// The Postgres/MySQL managed-credential + operator-SQL machinery (sqlx) uses these; a migrate-only
// build (embedded libsql substrate, no sqlx engine) does not, so they are gated on the sqlx features.
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
use crate::config::ManagedDbPrivilege;
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
use boatramp_core::compute::{ManagedDbEnvResolver, PrivilegeDirective, ReplicaPhase};
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
use boatramp_core::deploy::DeployStore;
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
use boatramp_core::envelope::KeyEnvelope;
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
use boatramp_core::kv::KvStore;
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
use boatramp_core::project::ProjectRef;
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
use boatramp_core::sql::SqlBackend;
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
use boatramp_core::sql::SqlError;
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql", feature = "migrate"))]
use boatramp_core::sql::{
    AppliedMigration, LedgerOrigin, MigrateDdl, MigrateDdlError, MigrationError, MigrationStep,
    MigrationSubstrate, SubstrateStepOutcome,
};
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
use boatramp_storage::ExternalSqlKind;
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
use boatramp_storage::sql_compute::{ComputeEndpointResolver, ReplicaDiag};
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
use std::collections::HashMap;

/// The env vars a managed DB server image reads to **initialize on first boot** with
/// boatramp's managed credential — so the handler can then connect as `user`/`password`
/// to `database`. (Postgres: `POSTGRES_*`; MySQL: `MYSQL_*`, incl. a root password —
/// unused by handlers but required by the image to init.) Injected into the DB
/// workload's env at launch (P2-b); the values come from [`ManagedSqlCredentials`].
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
#[cfg_attr(not(feature = "handlers"), allow(dead_code))]
pub fn managed_db_server_env(
    kind: ExternalSqlKind,
    database: &str,
    user: &str,
    password: &str,
) -> Vec<(String, String)> {
    match kind {
        ExternalSqlKind::Postgres => vec![
            ("POSTGRES_USER".into(), user.into()),
            ("POSTGRES_PASSWORD".into(), password.into()),
            ("POSTGRES_DB".into(), database.into()),
        ],
        ExternalSqlKind::Mysql => vec![
            ("MYSQL_USER".into(), user.into()),
            ("MYSQL_PASSWORD".into(), password.into()),
            ("MYSQL_DATABASE".into(), database.into()),
            // The image requires a root password to initialize; reuse the managed
            // secret (root is not exposed to handlers, which connect as `user`).
            ("MYSQL_ROOT_PASSWORD".into(), password.into()),
        ],
    }
}

/// Generates + seals + persists a stable password per managed-DB workload, and proves which
/// project INCARNATION minted it.
///
/// # Ownership
///
/// A credential is the key to a physical database, and the database's name is derived from the
/// project NAME — which can be deleted and created again. So every credential is paired with an
/// **ownership marker** (`managed-sql-owned/<project>/<key>`): an HMAC, under a key used for
/// nothing else, over the credential's key, the [incarnation](boatramp_core::project::INCARNATION_PREFIX)
/// that minted it, the SHA-256 of the sealed credential blob, and the provisioning-complete bit. A
/// credential is usable only when its marker verifies for exactly this key, the project's CURRENT
/// incarnation, and the stored blob — so a credential left behind by an earlier project of the same
/// name, moved from another key, or planted by a restore is refused, never adopted. The marker is
/// not something the general secrets envelope can produce (it is a MAC under a dedicated,
/// domain-separated key — see [`marker_mac_key`]), and the credential blob itself stays in the
/// format older versions read, which keeps a mixed-version cluster serving during a rolling upgrade.
///
/// Only provisioning mints ([`mint`](Self::mint)); serving and DSN paths read
/// ([`read`](Self::read)) and refuse an absent or foreign credential. Every ownership decision
/// reads the credential, its marker and the project's incarnation FRESH
/// ([`KvStore::get_fresh`](boatramp_core::kv::KvStore::get_fresh)). No managed-database state is
/// minted or served for a record-less project name or one whose incarnation is stale.
///
/// A credential an older version wrote has no marker. Under a project that predates
/// incarnations ([`is_legacy_class_incarnation`](boatramp_core::project::is_legacy_class_incarnation))
/// it is adopted on first use — its marker is written then — unless a soft-delete tombstone shows
/// it belonged to an earlier project of the same name. Under a project created by this version an
/// unmarked credential is refused.
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
#[cfg_attr(not(feature = "handlers"), allow(dead_code))]
pub struct ManagedSqlCredentials {
    kv: Arc<dyn KvStore>,
    envelope: Arc<dyn KeyEnvelope>,
}

/// The ownership marker stored beside a credential (see [`ManagedSqlCredentials`]): stored in the
/// clear; its authority is the MAC.
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnershipMarker {
    /// Format version (2 — an HMAC marker).
    v: u32,
    /// Whether the provisioning that minted the credential has completed (a tenant's first
    /// provision writes the marker before its DDL runs, so a retry after a failed DDL resumes
    /// rather than meeting its own half-created objects as foreign). Covered by the MAC.
    provisioned: bool,
    /// Hex HMAC-SHA256 (see [`marker_mac`]).
    mac: String,
    /// The incarnation that minted the credential, in the clear (the MAC covers it too). Lets the
    /// operator re-mark after a lost master tell a marker of the CURRENT incarnation from one of
    /// an earlier project of the name — without the master — and never bless the latter.
    incarnation: String,
}

/// The KV key of the sealed master secret the ownership-marker MAC key is derived from.
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
pub(crate) const MARKER_MASTER_KEY: &str = "managed-sql-mac/master";

/// The held-records alert source raised while the marker master is missing but markers exist.
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
const MARKER_MASTER_ALERT: &str = "managed-sql-mac-master";

/// The domain-separation label the marker MAC key is derived under.
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
const MARKER_KEY_LABEL: &[u8] = b"boatramp/managed-sql/ownership-marker/hmac-sha256/v2";

/// The message a marker MACs: a version tag, then each field NUL-separated (none can contain a
/// NUL: keys and incarnations are slug/hex, the digest is hex).
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
fn marker_mac(
    mac_key: &[u8; 32],
    cred_key: &str,
    incarnation: &str,
    blob: &[u8],
    provisioned: bool,
) -> String {
    use hmac::Mac;
    let mut mac = <hmac::Hmac<sha2::Sha256> as Mac>::new_from_slice(mac_key)
        .expect("HMAC accepts any key length");
    for part in [
        b"marker-v2".as_slice(),
        cred_key.as_bytes(),
        incarnation.as_bytes(),
        blob_sha256(blob).as_bytes(),
        if provisioned { b"1" } else { b"0" },
    ] {
        mac.update(part);
        mac.update(&[0]);
    }
    hex::encode(mac.finalize().into_bytes())
}

/// Where a credential stands relative to the project's current incarnation.
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CredState {
    /// No credential under the key.
    Absent,
    /// Minted by the current incarnation (its marker is valid).
    Owned {
        /// Whether the provisioning that minted it completed.
        provisioned: bool,
    },
    /// Written by an older version, unmarked, under a project that predates incarnations, and not
    /// claimed by a soft-delete tombstone — adoptable.
    LegacyUnbound,
    /// Present but not this incarnation's: refuse. The reason is safe to show an operator (it
    /// names keys and incarnations, never a secret).
    Foreign(String),
}

#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
fn blob_sha256(blob: &[u8]) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(blob))
}

/// How long a provisioning that lost the first-mint race waits for the winner to finish writing
/// the credential it claimed, before refusing (the caller retries).
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
const MINT_RACE_WAIT: std::time::Duration = if cfg!(test) {
    // Generous even for a contended test host; only the crashed-claim case waits it out.
    std::time::Duration::from_secs(8)
} else {
    std::time::Duration::from_secs(15)
};

/// Per-tenant first-provision serialization: the adoption decision (state → probe → mint) for one
/// credential key runs under its own lock, so two concurrent first provisions of the same tenant in
/// this process cannot each meet the other's freshly created objects as foreign. Other tenants are
/// not blocked (the probe is a network round trip). Across nodes, the first mint itself is a
/// put-if-absent ([`ManagedSqlCredentials::mint`]).
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
pub(crate) async fn provision_lock(key: &str) -> tokio::sync::OwnedMutexGuard<()> {
    static LOCKS: std::sync::LazyLock<
        std::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    > = std::sync::LazyLock::new(Default::default);
    let lock = {
        let mut map = LOCKS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Bounded: drop entries no one holds before inserting.
        if map.len() > 1024 {
            map.retain(|_, l| Arc::strong_count(l) > 1);
        }
        map.entry(key.to_string()).or_default().clone()
    };
    lock.lock_owned().await
}

#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
impl ManagedSqlCredentials {
    /// Build over the control-plane KV and the secrets envelope. A managed DB
    /// requires an envelope (`[secrets]`) so the password is never stored in clear.
    #[cfg_attr(not(feature = "handlers"), allow(dead_code))]
    pub fn new(kv: Arc<dyn KvStore>, envelope: Arc<dyn KeyEnvelope>) -> Self {
        Self { kv, envelope }
    }

    /// The shared key prefix every sealed managed-SQL credential lives under. Also the
    /// scan prefix the orphan sweep enumerates (see [`list_cred_keys`](Self::list_cred_keys)).
    pub(crate) const CRED_PREFIX: &'static str = boatramp_core::managed_sql_state::CRED_PREFIX;

    /// KV key holding a workload's sealed password.
    pub(crate) fn key(project: &str, workload: &str) -> String {
        format!("{}{project}/{workload}", Self::CRED_PREFIX)
    }

    /// KV key holding the ownership marker of a workload's credential.
    pub(crate) fn marker_key(project: &str, workload: &str) -> String {
        format!(
            "{}{project}/{workload}",
            boatramp_core::managed_sql_state::OWNED_PREFIX
        )
    }

    /// Borrow the underlying KV + envelope — so a caller holding only a
    /// [`ManagedSqlCredentials`] (the managed-DB resolver) can drive the free dynamic-cred
    /// functions ([`revoke_dynamic_role`](crate::dynamic_creds::revoke_dynamic_role)), which
    /// take the handles directly, without a second copy being threaded in.
    #[cfg_attr(not(feature = "handlers"), allow(dead_code))]
    pub(crate) fn kv(&self) -> &Arc<dyn KvStore> {
        &self.kv
    }

    /// See [`kv`](Self::kv).
    #[cfg_attr(not(feature = "handlers"), allow(dead_code))]
    pub(crate) fn envelope(&self) -> &Arc<dyn KeyEnvelope> {
        &self.envelope
    }

    /// Every sealed-credential KEY under the managed-SQL prefix (names only, values never
    /// unsealed). The orphan-cred sweep reads this and filters to the per-replica DYNAMIC
    /// keys with [`parse_dynamic_cred_key`](crate::dynamic_creds::parse_dynamic_cred_key).
    #[cfg_attr(not(feature = "handlers"), allow(dead_code))]
    pub(crate) async fn list_cred_keys(&self) -> Result<Vec<String>, String> {
        self.kv
            .list_prefix(Self::CRED_PREFIX)
            .await
            .map_err(|e| e.to_string())
    }

    /// The project's current incarnation — REFUSED (an error) for a name with no project record
    /// ([`IMPLICIT_INCARNATION`](boatramp_core::project::IMPLICIT_INCARNATION)) or a stale one
    /// ([`STALE_INCARNATION`](boatramp_core::project::STALE_INCARNATION)): no managed-database
    /// state is minted or served for either.
    pub(crate) async fn incarnation(&self, project: &str) -> Result<String, String> {
        let id = boatramp_core::deploy::load_project_incarnation(self.kv.as_ref(), project)
            .await
            .map_err(|e| format!("project {project:?} incarnation: {e}"))?;
        if id == boatramp_core::project::IMPLICIT_INCARNATION {
            return Err(format!(
                "project {project:?} has no project record; managed databases are only provisioned \
                 for a created project"
            ));
        }
        if id == boatramp_core::project::STALE_INCARNATION {
            return Err(format!(
                "project {project:?} has a STALE incarnation (it was deleted and created again by \
                 a node that does not track incarnations); its managed databases are refused until \
                 an operator resolves it with `boatramp db leftovers`"
            ));
        }
        Ok(id)
    }

    /// The ownership-marker MAC key: HMAC-SHA256 of a dedicated domain label under the node's
    /// marker MASTER secret ([`MARKER_MASTER_KEY`], 32 random bytes sealed with the secrets
    /// envelope, created once with a put-if-absent so every node of a cluster derives the same key).
    /// The master is used for nothing else, and the label separates this use from any future one.
    async fn marker_mac_key(&self) -> Result<[u8; 32], String> {
        marker_mac_key(&self.kv, &self.envelope, true).await
    }

    /// Whether a soft-delete tombstone written by an older version claims `workload`'s
    /// credential in `project` (the tombstone kept it for recovery): such a credential belongs to
    /// the soft-deleted tenant, not to whoever holds the name now, so it is never adopted.
    async fn claimed_by_legacy_tombstone(
        &self,
        project: &str,
        workload: &str,
    ) -> Result<bool, String> {
        let prefix = format!(
            "{}{project}/",
            boatramp_core::managed_sql_state::LEGACY_TOMBSTONE_PREFIX
        );
        for key in self
            .kv
            .list_prefix(&prefix)
            .await
            .map_err(|e| e.to_string())?
        {
            let Some(bytes) = self.kv.get_fresh(&key).await.map_err(|e| e.to_string())? else {
                continue;
            };
            // An undecodable tombstone could claim anything: treat it as claiming (fail closed).
            let Ok(ts) = serde_json::from_slice::<crate::tenant_tombstone::Tombstone>(&bytes)
            else {
                return Ok(true);
            };
            let cw = ts.cred_workload.as_str();
            if !cw.is_empty() && (workload == cw || workload.starts_with(&format!("{cw}/"))) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Classify `workload`'s credential in `project` against the project's current incarnation —
    /// read-only (never writes, never unseals the credential).
    pub(crate) async fn state(&self, project: &str, workload: &str) -> Result<CredState, String> {
        self.state_with_blob(project, workload)
            .await
            .map(|(state, _)| state)
    }

    /// [`state`](Self::state) over the store's ORDINARY (cached, invalidated) reads, not the fresh
    /// linearizable ones: for the database relay's per-tick policy, which must not turn every tick
    /// into a burst of consensus reads. Provisioning, minting and adoption keep using [`state`].
    pub(crate) async fn state_cached(
        &self,
        project: &str,
        workload: &str,
    ) -> Result<CredState, String> {
        self.state_with_blob_read(project, workload, false)
            .await
            .map(|(state, _)| state)
    }

    /// [`state`](Self::state), plus the exact credential blob the decision was made on (so the
    /// caller unseals THAT blob, never a later re-read).
    async fn state_with_blob(
        &self,
        project: &str,
        workload: &str,
    ) -> Result<(CredState, Option<Vec<u8>>), String> {
        self.state_with_blob_read(project, workload, true).await
    }

    /// [`state_with_blob`](Self::state_with_blob) over FRESH reads (`fresh`, every decision) or the
    /// store's ordinary invalidated reads (a poll — see [`await_winner`](Self::await_winner)).
    async fn state_with_blob_read(
        &self,
        project: &str,
        workload: &str,
        fresh: bool,
    ) -> Result<(CredState, Option<Vec<u8>>), String> {
        let read = |key: String| async move {
            if fresh {
                self.kv.get_fresh(&key).await
            } else {
                self.kv.get(&key).await
            }
            .map_err(|e| e.to_string())
        };
        let key = Self::key(project, workload);
        let Some(blob) = read(key.clone()).await? else {
            return Ok((CredState::Absent, None));
        };
        let incarnation = if fresh {
            self.incarnation(project).await?
        } else {
            boatramp_core::deploy::cached_project_incarnation(self.kv.as_ref(), project)
                .await
                .map_err(|e| format!("project {project:?} incarnation: {e}"))?
        };
        let marker_key = Self::marker_key(project, workload);
        let Some(raw_marker) = read(marker_key.clone()).await? else {
            if boatramp_core::project::is_legacy_class_incarnation(&incarnation)
                && !self.claimed_by_legacy_tombstone(project, workload).await?
            {
                return Ok((CredState::LegacyUnbound, Some(blob)));
            }
            return Ok((
                CredState::Foreign(format!(
                    "credential {key} has no ownership marker, so project {project:?} (incarnation \
                     {incarnation}) did not mint it"
                )),
                Some(blob),
            ));
        };
        let Ok(marker) = serde_json::from_slice::<OwnershipMarker>(&raw_marker) else {
            return Ok((
                CredState::Foreign(format!("the ownership marker of {key} does not decode")),
                Some(blob),
            ));
        };
        if marker.v != 2 {
            return Ok((
                CredState::Foreign(format!(
                    "the ownership marker of {key} has an unknown format"
                )),
                Some(blob),
            ));
        }
        if marker.incarnation != incarnation {
            return Ok((
                CredState::Foreign(format!(
                    "credential {key} was minted by incarnation {} of project {project:?}, not \
                     the current one ({incarnation})",
                    marker.incarnation
                )),
                Some(blob),
            ));
        }
        let mac_key = marker_mac_key(&self.kv, &self.envelope, fresh).await?;
        let expected = marker_mac(&mac_key, &key, &incarnation, &blob, marker.provisioned);
        use subtle::ConstantTimeEq;
        if !bool::from(expected.as_bytes().ct_eq(marker.mac.as_bytes())) {
            return Ok((
                CredState::Foreign(format!(
                    "credential {key} was not minted by the current incarnation ({incarnation}) of \
                     project {project:?}: its ownership marker does not verify for this key, \
                     incarnation and credential (an earlier project of the same name, a moved or \
                     replaced credential, or a planted marker)"
                )),
                Some(blob),
            ));
        }
        Ok((
            CredState::Owned {
                provisioned: marker.provisioned,
            },
            Some(blob),
        ))
    }

    /// The marker record for `blob` under `key` / `incarnation`.
    async fn marker_bytes(
        &self,
        key: &str,
        incarnation: &str,
        blob: &[u8],
        provisioned: bool,
    ) -> Result<Vec<u8>, String> {
        let mac_key = self.marker_mac_key().await?;
        let marker = OwnershipMarker {
            v: 2,
            provisioned,
            mac: marker_mac(&mac_key, key, incarnation, blob, provisioned),
            incarnation: incarnation.to_string(),
        };
        serde_json::to_vec(&marker).map_err(|e| e.to_string())
    }

    /// Write the ownership marker for `blob` (the credential the caller just classified — adopting
    /// a legacy credential, or flipping `provisioned`).
    async fn write_marker(
        &self,
        project: &str,
        workload: &str,
        blob: &[u8],
        provisioned: bool,
    ) -> Result<(), String> {
        let key = Self::key(project, workload);
        let incarnation = self.incarnation(project).await?;
        let marker = self
            .marker_bytes(&key, &incarnation, blob, provisioned)
            .await?;
        self.kv
            .put(&Self::marker_key(project, workload), marker)
            .await
            .map_err(|e| e.to_string())
    }

    /// Record that the provisioning which minted `workload`'s credential completed.
    #[cfg_attr(not(feature = "handlers"), allow(dead_code))]
    pub(crate) async fn mark_provisioned(
        &self,
        project: &str,
        workload: &str,
    ) -> Result<(), String> {
        match self.state_with_blob(project, workload).await? {
            (CredState::Owned { provisioned: true }, _) => Ok(()),
            (CredState::Owned { provisioned: false } | CredState::LegacyUnbound, Some(blob)) => {
                self.write_marker(project, workload, &blob, true).await
            }
            (CredState::Foreign(why), _) => Err(why),
            _ => Err(format!(
                "credential {} is absent",
                Self::key(project, workload)
            )),
        }
    }

    /// **Provisioning only.** The stable password for managed DB `workload` in `project`: the
    /// credential this incarnation already minted, else a fresh one (32 random bytes → hex) sealed
    /// and stored together with its ownership marker. A legacy credential is adopted; a foreign
    /// one is refused. `provisioned` is the marker's completion bit for a fresh mint.
    ///
    /// Idempotent + stable across restarts (the DB is initialized with the first-minted value).
    /// A first mint is race-free across nodes: the MARKER is claimed with a put-if-absent
    /// (compare-and-swap against what was observed), then the credential with a put-if-absent; a
    /// node that loses waits for the winner's credential and uses it — never a second password —
    /// so two first provisions can never run their DDL with different passwords.
    #[cfg_attr(not(feature = "handlers"), allow(dead_code))]
    pub async fn mint(
        &self,
        project: &str,
        workload: &str,
        provisioned: bool,
    ) -> Result<String, String> {
        match self.state_with_blob(project, workload).await? {
            (CredState::Owned { .. }, Some(blob)) => return self.unseal(&blob, workload).await,
            (CredState::LegacyUnbound, Some(blob)) => {
                self.write_marker(project, workload, &blob, true).await?;
                return self.unseal(&blob, workload).await;
            }
            (CredState::Foreign(why), _) => return Err(why),
            _ => {}
        }
        let key = Self::key(project, workload);
        let marker_key = Self::marker_key(project, workload);
        let incarnation = self.incarnation(project).await?;
        let mut bytes = [0u8; 32];
        getrandom::getrandom(&mut bytes).map_err(|e| format!("rng: {e}"))?;
        let password: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        let sealed = self
            .envelope
            .wrap(password.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        let marker = self
            .marker_bytes(&key, &incarnation, &sealed, provisioned)
            .await?;
        // 1. Claim the MARKER with a put-if-absent. A marker already there with no credential
        //    beside it is either a concurrent mint that is about to write its credential, or the
        //    claim of a mint that crashed: wait for the credential, and replace the claim only if
        //    none appears in time.
        let observed = self
            .kv
            .get_fresh(&marker_key)
            .await
            .map_err(|e| e.to_string())?;
        if observed.is_some() {
            // Poll the ordinary read; the decision to replace the claim is made on a fresh one.
            let deadline = std::time::Instant::now() + MINT_RACE_WAIT;
            while std::time::Instant::now() < deadline {
                if self
                    .kv
                    .get(&key)
                    .await
                    .map_err(|e| e.to_string())?
                    .is_some()
                {
                    return self.await_winner(project, workload).await;
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            if self
                .kv
                .get_fresh(&key)
                .await
                .map_err(|e| e.to_string())?
                .is_some()
            {
                return self.await_winner(project, workload).await;
            }
        }
        let claimed = self
            .kv
            .compare_and_swap(&marker_key, observed.as_deref(), marker)
            .await
            .map_err(|e| e.to_string())?;
        if !claimed {
            return self.await_winner(project, workload).await;
        }
        // 2. Then the credential, put-if-absent.
        let stored = self
            .kv
            .compare_and_swap(&key, None, sealed)
            .await
            .map_err(|e| e.to_string())?;
        if !stored {
            // Someone wrote a credential between our check and our claim (a node of an older
            // version, which writes no marker): never ours — classify it, don't overwrite it.
            return self.await_winner(project, workload).await;
        }
        Ok(password)
    }

    /// A first mint lost its race: wait for the winning mint's credential (it claimed the marker,
    /// and writes the credential next) and use it; refuse if it never verifies as this
    /// incarnation's (the caller retries).
    async fn await_winner(&self, project: &str, workload: &str) -> Result<String, String> {
        let deadline = std::time::Instant::now() + MINT_RACE_WAIT;
        loop {
            // POLL on the store's ordinary reads (no replicated barrier per tick); DECIDE only on a
            // fresh read — once the poll sees the winner's credential, or at the deadline.
            let seen = matches!(
                self.state_with_blob_read(project, workload, false).await?,
                (CredState::Owned { .. }, Some(_))
            );
            let expired = std::time::Instant::now() >= deadline;
            if seen || expired {
                match self.state_with_blob(project, workload).await? {
                    (CredState::Owned { .. }, Some(blob)) => {
                        return self.unseal(&blob, workload).await;
                    }
                    (CredState::Foreign(why), _) if expired => return Err(why),
                    _ if expired => {
                        return Err(format!(
                            "a concurrent first provision of {} did not finish in time; retry",
                            Self::key(project, workload)
                        ));
                    }
                    _ => {}
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    }

    /// The bootstrap superuser password of the install's own managed server `compute` (keyed under
    /// the reserved `default` project, which can never be deleted or re-created). Minted on first
    /// use — the server is initialized with it at its first launch.
    #[cfg_attr(not(feature = "handlers"), allow(dead_code))]
    pub async fn superuser_password(&self, compute: &str) -> Result<String, String> {
        self.mint(boatramp_core::project::DEFAULT_PROJECT, compute, true)
            .await
    }

    /// **Serving.** The password for `workload` in `project`, only if this incarnation minted it
    /// (a legacy credential is adopted on this first read). Never mints: an absent credential is
    /// "not provisioned", a foreign one is refused.
    #[cfg_attr(not(feature = "handlers"), allow(dead_code))]
    pub async fn read(&self, project: &str, workload: &str) -> Result<String, String> {
        match self.state_with_blob(project, workload).await? {
            (CredState::Owned { .. }, Some(blob)) => self.unseal(&blob, workload).await,
            (CredState::LegacyUnbound, Some(blob)) => {
                self.write_marker(project, workload, &blob, true).await?;
                self.unseal(&blob, workload).await
            }
            (CredState::Foreign(why), _) => Err(format!("refusing a foreign credential: {why}")),
            _ => Err(format!(
                "managed database credential {workload:?} of project {project:?} is not \
                 provisioned yet"
            )),
        }
    }

    /// Unseal a stored credential blob to its UTF-8 password.
    async fn unseal(&self, sealed: &[u8], workload: &str) -> Result<String, String> {
        let plain = self
            .envelope
            .unwrap(sealed)
            .await
            .map_err(|e| e.to_string())?;
        String::from_utf8(plain)
            .map_err(|_| format!("managed sql credential for {workload:?} is not valid UTF-8"))
    }

    /// Whether a workload's sealed credential is already present in the store — a
    /// **read-only** probe (`kv.get` only, NEVER `put`/`wrap`), so it is safe to call
    /// from a provisioning drift-repair **dry-run** (which must be provably
    /// side-effect-free). It just reports presence; ownership is [`state`](Self::state)'s job.
    #[cfg_attr(not(feature = "handlers"), allow(dead_code))]
    pub async fn is_sealed(&self, project: &str, workload: &str) -> Result<bool, String> {
        let key = Self::key(project, workload);
        Ok(self
            .kv
            .get(&key)
            .await
            .map_err(|e| e.to_string())?
            .is_some())
    }

    /// The **read-only** form of [`read`](Self::read): the plaintext credential if this
    /// incarnation owns it (or it is an adoptable legacy one — NOT adopted here), `Ok(None)` when
    /// absent, an error when foreign. It NEVER writes, so it is safe from a provisioning
    /// drift-repair **dry-run** that must be provably side-effect-free.
    #[cfg_attr(not(feature = "handlers"), allow(dead_code))]
    pub async fn get_sealed_password(
        &self,
        project: &str,
        workload: &str,
    ) -> Result<Option<String>, String> {
        match self.state_with_blob(project, workload).await? {
            (CredState::Owned { .. } | CredState::LegacyUnbound, Some(blob)) => {
                self.unseal(&blob, workload).await.map(Some)
            }
            (CredState::Foreign(why), _) => Err(format!("refusing a foreign credential: {why}")),
            _ => Ok(None),
        }
    }

    /// REISSUE a credential this project incarnation OWNS (or an adoptable pre-incarnation one): a
    /// fresh password, sealed and marked for the CURRENT incarnation with the provisioning bit
    /// CLEARED, replacing the old one in one write — so the next provision resumes as this tenant's
    /// own (re-creating its roles with the new password) instead of meeting its own database as a
    /// stranger's. Refused for a foreign or absent credential: a reissue never adopts. Used by the
    /// sync self-heal, which drops and re-creates the tenant's roles. Returns the new password.
    #[cfg_attr(not(feature = "handlers"), allow(dead_code))]
    pub(crate) async fn reissue(&self, project: &str, workload: &str) -> Result<String, String> {
        match self.state_with_blob(project, workload).await? {
            (CredState::Owned { .. } | CredState::LegacyUnbound, Some(_)) => {}
            (CredState::Foreign(why), _) => {
                return Err(format!("refusing to reissue a foreign credential: {why}"));
            }
            _ => {
                return Err(format!(
                    "credential {} is absent; nothing to reissue",
                    Self::key(project, workload)
                ));
            }
        }
        let key = Self::key(project, workload);
        let incarnation = self.incarnation(project).await?;
        let mut bytes = [0u8; 32];
        getrandom::getrandom(&mut bytes).map_err(|e| format!("rng: {e}"))?;
        let password: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        let sealed = self
            .envelope
            .wrap(password.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        let marker = self
            .marker_bytes(&key, &incarnation, &sealed, false)
            .await?;
        self.kv
            .write_batch(vec![
                boatramp_core::kv::WriteOp::Put(key, sealed),
                boatramp_core::kv::WriteOp::Put(Self::marker_key(project, workload), marker),
            ])
            .await
            .map_err(|e| e.to_string())?;
        Ok(password)
    }

    /// Delete a workload's sealed credential and its ownership marker (a tenant deprovision hook).
    /// Idempotent: deleting an absent credential is a no-op.
    #[cfg_attr(not(feature = "handlers"), allow(dead_code))]
    pub async fn delete(&self, project: &str, workload: &str) -> Result<(), String> {
        self.kv
            .write_batch(vec![
                boatramp_core::kv::WriteOp::Delete(Self::key(project, workload)),
                boatramp_core::kv::WriteOp::Delete(Self::marker_key(project, workload)),
            ])
            .await
            .map_err(|e| e.to_string())
    }

    /// Every credential key (the `workload` segment) of a tenant UNIT — the exact `unit` key plus
    /// everything under `unit/` (an owner, app-role or per-replica credential derived from it).
    #[cfg_attr(not(feature = "handlers"), allow(dead_code))]
    pub(crate) async fn unit_keys(&self, project: &str, unit: &str) -> Result<Vec<String>, String> {
        let base = Self::key(project, unit);
        let mut out = Vec::new();
        if self
            .kv
            .get(&base)
            .await
            .map_err(|e| e.to_string())?
            .is_some()
        {
            out.push(unit.to_string());
        }
        let prefix = format!("{base}/");
        let strip = format!("{}{project}/", Self::CRED_PREFIX);
        for k in self
            .kv
            .list_prefix(&prefix)
            .await
            .map_err(|e| e.to_string())?
        {
            if let Some(w) = k.strip_prefix(&strip) {
                out.push(w.to_string());
            }
        }
        Ok(out)
    }

    /// A tenant unit's sealed credential blobs (still sealed — recovery material), keyed by their
    /// `workload` segment. Read-only; [`delete_unit`](Self::delete_unit) removes them once the
    /// caller has stored them in a leftover record bound to the incarnation.
    #[cfg_attr(not(feature = "handlers"), allow(dead_code))]
    pub(crate) async fn unit_blobs(
        &self,
        project: &str,
        unit: &str,
    ) -> Result<std::collections::BTreeMap<String, Vec<u8>>, String> {
        let mut blobs = std::collections::BTreeMap::new();
        for w in self.unit_keys(project, unit).await? {
            if let Some(blob) = self
                .kv
                .get(&Self::key(project, &w))
                .await
                .map_err(|e| e.to_string())?
            {
                blobs.insert(w, blob);
            }
        }
        Ok(blobs)
    }

    /// Delete every credential of a tenant unit, each with its ownership marker.
    #[cfg_attr(not(feature = "handlers"), allow(dead_code))]
    pub(crate) async fn delete_unit(&self, project: &str, unit: &str) -> Result<(), String> {
        let mut ops = Vec::new();
        for w in self.unit_keys(project, unit).await? {
            ops.push(boatramp_core::kv::WriteOp::Delete(Self::key(project, &w)));
            ops.push(boatramp_core::kv::WriteOp::Delete(Self::marker_key(
                project, &w,
            )));
        }
        // The unit's own marker even if its credential is already gone.
        ops.push(boatramp_core::kv::WriteOp::Delete(Self::marker_key(
            project, unit,
        )));
        self.kv.write_batch(ops).await.map_err(|e| e.to_string())
    }

    /// OPERATOR RECOVERY after the ownership-marker master secret was lost while markers exist
    /// (`boatramp db leftovers reap managed-sql-mac/master`, System·Admin, audited): mint a new
    /// master and re-mark every credential that has a marker under its project's CURRENT
    /// incarnation, keeping its `provisioned` state — the operator vouches that every live
    /// credential belongs to the project that holds its name now. A name whose incarnation is not
    /// live (no project, or stale) is skipped: its markers stay unverifiable and its credentials
    /// refused until resolved. Refused while the master exists. Returns `(re-marked, skipped keys)`.
    pub(crate) async fn remark_after_master_loss(&self) -> Result<(usize, Vec<String>), String> {
        if self
            .kv
            .get_fresh(MARKER_MASTER_KEY)
            .await
            .map_err(|e| e.to_string())?
            .is_some()
        {
            return Err(format!(
                "the ownership-marker master ({MARKER_MASTER_KEY}) is present; nothing to re-mark"
            ));
        }
        let mut master = [0u8; 32];
        getrandom::getrandom(&mut master).map_err(|e| format!("rng: {e}"))?;
        let sealed = self
            .envelope
            .wrap(&master)
            .await
            .map_err(|e| e.to_string())?;
        if !self
            .kv
            .compare_and_swap(MARKER_MASTER_KEY, None, sealed)
            .await
            .map_err(|e| e.to_string())?
        {
            return Err("another node minted the ownership-marker master meanwhile".to_string());
        }
        let owned = boatramp_core::managed_sql_state::OWNED_PREFIX;
        let mut remarked = 0;
        let mut skipped = Vec::new();
        let mut ops = Vec::new();
        for marker_key in self
            .kv
            .list_prefix(owned)
            .await
            .map_err(|e| e.to_string())?
        {
            let Some((project, workload)) = marker_key
                .strip_prefix(owned)
                .and_then(|rest| rest.split_once('/'))
            else {
                skipped.push(marker_key);
                continue;
            };
            let incarnation =
                boatramp_core::deploy::load_project_incarnation(self.kv.as_ref(), project)
                    .await
                    .map_err(|e| e.to_string())?;
            let marker = self
                .kv
                .get(&marker_key)
                .await
                .map_err(|e| e.to_string())?
                .and_then(|b| serde_json::from_slice::<OwnershipMarker>(&b).ok());
            let blob = self
                .kv
                .get(&Self::key(project, workload))
                .await
                .map_err(|e| e.to_string())?;
            let (Some(marker), Some(blob)) = (marker, blob) else {
                skipped.push(marker_key);
                continue;
            };
            // Never bless a marker another incarnation recorded (an earlier project of the name):
            // only a marker of the CURRENT incarnation is re-made.
            if !boatramp_core::project::incarnation_admits_managed_db(&incarnation)
                || marker.incarnation != incarnation
            {
                skipped.push(marker_key);
                continue;
            }
            let bytes = self
                .marker_bytes(
                    &Self::key(project, workload),
                    &incarnation,
                    &blob,
                    marker.provisioned,
                )
                .await?;
            ops.push(boatramp_core::kv::WriteOp::Put(marker_key, bytes));
            remarked += 1;
        }
        if !ops.is_empty() {
            self.kv.write_batch(ops).await.map_err(|e| e.to_string())?;
        }
        boatramp_core::health_alert::held_records::report(MARKER_MASTER_ALERT, std::iter::empty());
        tracing::warn!(
            target: "boatramp::audit",
            remarked,
            skipped = skipped.len(),
            "operator re-marked every managed-database credential under a NEW ownership-marker \
             master (the previous master was lost)"
        );
        Ok((remarked, skipped))
    }

    /// Whether the marker master is missing while ownership markers exist (the state
    /// [`remark_after_master_loss`](Self::remark_after_master_loss) recovers).
    pub(crate) async fn marker_master_lost(&self) -> Result<bool, String> {
        Ok(self
            .kv
            .get_fresh(MARKER_MASTER_KEY)
            .await
            .map_err(|e| e.to_string())?
            .is_none()
            && !self
                .kv
                .list_from(boatramp_core::managed_sql_state::OWNED_PREFIX, "", 1)
                .await
                .map_err(|e| e.to_string())?
                .is_empty())
    }

    /// Put recovered credentials back into the live keyspace under `project`, each with a fresh
    /// ownership marker bound to the project's CURRENT incarnation (recovery is only ever offered
    /// to the incarnation that soft-deleted them).
    #[cfg_attr(not(feature = "handlers"), allow(dead_code))]
    pub(crate) async fn restore_unit(
        &self,
        project: &str,
        creds: &std::collections::BTreeMap<String, Vec<u8>>,
    ) -> Result<(), String> {
        let incarnation = self.incarnation(project).await?;
        let mut ops = Vec::new();
        for (w, blob) in creds {
            let key = Self::key(project, w);
            let marker = self.marker_bytes(&key, &incarnation, blob, true).await?;
            ops.push(boatramp_core::kv::WriteOp::Put(key, blob.clone()));
            ops.push(boatramp_core::kv::WriteOp::Put(
                Self::marker_key(project, w),
                marker,
            ));
        }
        if !ops.is_empty() {
            self.kv.write_batch(ops).await.map_err(|e| e.to_string())?;
        }
        Ok(())
    }
}

/// The refusal (and alert) for a marker master that is gone while markers exist.
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
fn marker_master_lost() -> String {
    boatramp_core::health_alert::held_records::report(
        MARKER_MASTER_ALERT,
        std::iter::once(MARKER_MASTER_KEY.to_string()),
    );
    tracing::error!(
        key = MARKER_MASTER_KEY,
        "the managed-database ownership-marker master secret is MISSING while ownership markers \
         exist; managed databases are refused until an operator re-marks them \
         (`boatramp db leftovers reap {MARKER_MASTER_KEY}`)"
    );
    format!(
        "the ownership-marker master secret ({MARKER_MASTER_KEY}) is missing while ownership \
         markers exist — no marker can be verified; an operator re-marks them with `boatramp db \
         leftovers reap {MARKER_MASTER_KEY}`"
    )
}

/// See [`ManagedSqlCredentials::marker_mac_key`]. The unsealed master is cached in-process by its
/// sealed bytes (an envelope unwrap may be a KMS round trip), so a rotated or different store's
/// master is never confused with another.
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
pub(crate) async fn marker_mac_key(
    kv: &Arc<dyn KvStore>,
    envelope: &Arc<dyn KeyEnvelope>,
    fresh: bool,
) -> Result<[u8; 32], String> {
    master_derived_key(kv, envelope, fresh, MARKER_KEY_LABEL).await
}

/// The domain-separation label the leftover-record MAC key is derived under (distinct from the
/// ownership-marker label, so a value MAC'd for one use never verifies as the other).
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
const LEFTOVER_KEY_LABEL: &[u8] = b"boatramp/managed-sql/leftover-record/hmac-sha256/v1";

/// The MAC key that authenticates managed-database leftover records (`managed-sql-orphan/…`) —
/// derived from the same marker master under its own label. See [`crate::tenant_tombstone`].
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
pub(crate) async fn leftover_mac_key(
    kv: &Arc<dyn KvStore>,
    envelope: &Arc<dyn KeyEnvelope>,
) -> Result<[u8; 32], String> {
    master_derived_key(kv, envelope, true, LEFTOVER_KEY_LABEL).await
}

/// A key derived from the marker MASTER under a domain-separation `label` (see
/// [`marker_mac_key`]).
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
async fn master_derived_key(
    kv: &Arc<dyn KvStore>,
    envelope: &Arc<dyn KeyEnvelope>,
    fresh: bool,
    label: &'static [u8],
) -> Result<[u8; 32], String> {
    type DerivedKeys = HashMap<(Vec<u8>, &'static [u8]), [u8; 32]>;
    static CACHE: std::sync::LazyLock<std::sync::Mutex<DerivedKeys>> =
        std::sync::LazyLock::new(Default::default);
    // A plain read serves a poll; an absent master is only ever decided on a fresh one.
    let plain = if fresh {
        None
    } else {
        kv.get(MARKER_MASTER_KEY).await.map_err(|e| e.to_string())?
    };
    let current = match plain {
        Some(s) => Some(s),
        None => kv
            .get_fresh(MARKER_MASTER_KEY)
            .await
            .map_err(|e| e.to_string())?,
    };
    // Markers exist, so a master DID: minting a new one now would silently make every marker
    // unverifiable — and every credential behind one "foreign". A marker is only ever written
    // after the master exists, so once one is seen a FRESH re-read of the master settles whether
    // it is really gone (and not just created by a concurrent first mint since the read above).
    let current = match current {
        None if !kv
            .list_from(boatramp_core::managed_sql_state::OWNED_PREFIX, "", 1)
            .await
            .map_err(|e| e.to_string())?
            .is_empty() =>
        {
            match kv
                .get_fresh(MARKER_MASTER_KEY)
                .await
                .map_err(|e| e.to_string())?
            {
                Some(s) => Some(s),
                None => return Err(marker_master_lost()),
            }
        }
        other => other,
    };
    let sealed = match current {
        Some(s) => s,
        None => {
            let mut master = [0u8; 32];
            getrandom::getrandom(&mut master).map_err(|e| format!("rng: {e}"))?;
            let sealed = envelope.wrap(&master).await.map_err(|e| e.to_string())?;
            // Put-if-absent: every node of a cluster ends up with the ONE master that won.
            if !kv
                .compare_and_swap(MARKER_MASTER_KEY, None, sealed.clone())
                .await
                .map_err(|e| e.to_string())?
            {
                kv.get_fresh(MARKER_MASTER_KEY)
                    .await
                    .map_err(|e| e.to_string())?
                    .ok_or("the ownership-marker master vanished")?
            } else {
                sealed
            }
        }
    };
    if let Some(k) = CACHE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&(sealed.clone(), label))
    {
        return Ok(*k);
    }
    let master = envelope.unwrap(&sealed).await.map_err(|e| e.to_string())?;
    use hmac::Mac;
    let mut mac = <hmac::Hmac<sha2::Sha256> as Mac>::new_from_slice(&master)
        .expect("HMAC accepts any key length");
    mac.update(label);
    let derived: [u8; 32] = mac.finalize().into_bytes().into();
    let mut cache = CACHE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if cache.len() > 64 {
        cache.clear();
    }
    cache.insert((sealed, label), derived);
    Ok(derived)
}

/// Test support: create project records (each with a fresh incarnation) directly in `kv`, the way
/// `DeployStore::put_project` does — managed databases are only provisioned for a created project.
#[cfg(test)]
pub(crate) async fn create_test_projects(kv: &Arc<dyn KvStore>, names: &[&str]) {
    for name in names {
        if *name == boatramp_core::project::DEFAULT_PROJECT
            || kv
                .get(&boatramp_core::project::pointer_key(name))
                .await
                .unwrap()
                .is_some()
        {
            continue;
        }
        let rec = boatramp_core::project::Project {
            version: 1,
            name: (*name).to_string(),
            created_at: 1,
            meta: Default::default(),
            config: Default::default(),
            secrets_ref: None,
        };
        let hash = rec.id();
        kv.put(
            &boatramp_core::project::spec_key(&hash),
            serde_json::to_vec(&rec).unwrap(),
        )
        .await
        .unwrap();
        kv.put(
            &boatramp_core::project::pointer_key(name),
            hash.clone().into_bytes(),
        )
        .await
        .unwrap();
        let inc = boatramp_core::deploy::IncarnationRecord {
            v: 2,
            id: boatramp_core::project::mint_incarnation(),
            name: (*name).to_string(),
            created_at: rec.created_at,
        };
        kv.put(
            &boatramp_core::project::incarnation_key(name),
            serde_json::to_vec(&inc).unwrap(),
        )
        .await
        .unwrap();
    }
}

/// [`create_test_projects`] from a synchronous test helper (the in-memory store never parks).
#[cfg(test)]
pub(crate) fn create_test_projects_blocking(kv: &Arc<dyn KvStore>, names: &[&str]) {
    futures::executor::block_on(create_test_projects(kv, names));
}

/// Test support: give project `name` a DIFFERENT incarnation id, still bound to its live record
/// (as if it had been deleted and created again by this version).
#[cfg(test)]
pub(crate) async fn rebind_test_incarnation(kv: &Arc<dyn KvStore>, name: &str, id: &str) {
    let key = boatramp_core::project::incarnation_key(name);
    let mut rec: boatramp_core::deploy::IncarnationRecord =
        serde_json::from_slice(&kv.get(&key).await.unwrap().unwrap()).unwrap();
    rec.id = id.to_string();
    kv.put(&key, serde_json::to_vec(&rec).unwrap())
        .await
        .unwrap();
}

/// Test support: write a project record the way 0.77 did — no incarnation record beside it.
#[cfg(test)]
pub(crate) async fn write_legacy_record(kv: &Arc<dyn KvStore>, name: &str, created_at: u64) {
    let rec = boatramp_core::project::Project {
        version: 1,
        name: name.to_string(),
        created_at,
        meta: Default::default(),
        config: Default::default(),
        secrets_ref: None,
    };
    let hash = rec.id();
    kv.put(
        &boatramp_core::project::spec_key(&hash),
        serde_json::to_vec(&rec).unwrap(),
    )
    .await
    .unwrap();
    kv.put(
        &boatramp_core::project::pointer_key(name),
        hash.into_bytes(),
    )
    .await
    .unwrap();
}

/// The project names the unit tests provision managed databases for.
#[cfg(test)]
pub(crate) const TEST_PROJECTS: &[&str] = &[
    "acme", "globex", "beta", "fresh", "reborn", "ghost", "shop", "simertec", "t", "proj",
];

/// One managed database's non-secret connection parts, keyed in [`ManagedDbEnv`]
/// by the compute **workload** that backs it. `Clone` so the deploy-store resolve path
/// (an APPLIED managed db, synthesized on the fly) can return an owned spec alongside the
/// borrowed node-static one.
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
#[cfg_attr(not(feature = "handlers"), allow(dead_code))]
#[derive(Clone)]
struct ManagedDbSpec {
    kind: ExternalSqlKind,
    database: String,
    user: String,
    /// The binding's isolation mechanism. A `Single` binding may also back a
    /// **per-tenant** workload named `<base>-<tenant_ident>`, so its server-init env
    /// must be resolvable under that derived name too (with a per-tenant credential
    /// keyed by the derived workload). A `Shared` binding never spawns a separate
    /// per-tenant workload (its per-tenant databases live inside the base server), so
    /// only its exact base name resolves.
    tenant: crate::config::TenantIsolation,
    /// The database's DECLARED extensions (Postgres), from an applied `databases:` entry
    /// (`ApplyDatabase.extensions`); empty for a node-static binding (which has no such
    /// field). The reconcile's post-ready provisioning creates each one that is ALSO on
    /// the operator trusted-extension allowlist, so a declared `extensions: ["vector"]`
    /// is actually present once the replica is first healthy (cap-req #28 B3). A declared
    /// extension NOT on the allowlist is skipped (owner-gated — the operator must permit
    /// it), never silently created.
    extensions: Vec<String>,
    /// The binding's `rls_session` opt-in. For a `Single`/dedicated managed **Postgres** DB this
    /// drives the post-ready provisioning of a STABLE non-superuser app login role
    /// ([`rls_app_role_name`](boatramp_storage::tenant_provision::rls_app_role_name)) the
    /// runtime is served as instead of the bootstrap superuser, so the app's own
    /// `FORCE ROW LEVEL SECURITY` actually binds (capability parity with the `Shared` non-owner
    /// posture). `false` (the default) ⇒ no role, serve-as-superuser — byte-identical to today.
    rls_session: bool,
}

/// The node's [`ManagedDbEnvResolver`]: the set of managed databases (from the
/// handler `sql` config) keyed by backing workload, plus the sealed-credential
/// store. At launch the reconcile asks this for a workload's server-init env; a
/// non-managed workload gets nothing. Both sides (this injector and the handler's
/// [`ComputeResolvedSqlBackend`]) read the **same** sealed credential, so the DB is
/// initialized with exactly the password the handler later connects with.
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
#[cfg_attr(not(feature = "handlers"), allow(dead_code))]
pub struct ManagedDbEnv {
    dbs: HashMap<String, ManagedDbSpec>,
    /// The RAW handler `sql` `databases` map (keyed by BINDING name), so the phase-2 dynamic-cred
    /// mint/revoke can re-resolve a consuming workload's `sql` binding to the managed DB config it
    /// names — the SAME `resolve_binding` merge point the DSN resolver uses. (`dbs` above is keyed
    /// by backing WORKLOAD and holds only the reduced spec, insufficient to derive the owner/role
    /// family the dynamic-cred DDL needs.)
    databases: std::collections::BTreeMap<String, crate::config::ExternalDatabaseConfig>,
    creds: ManagedSqlCredentials,
    /// How a managed DB's stock image runs on a shared-kernel backend so it can init
    /// (`[compute].managed_db_privilege`).
    privilege: ManagedDbPrivilege,
    /// The deploy store, so the readiness pass can resolve a managed workload's live
    /// endpoint and connect directly to it to probe + provision (the `Provisioned`-gate
    /// carve-out: this connection must reach a not-yet-`Provisioned` replica).
    deploy: DeployStore,
    /// The operator trusted-extension allowlist (`handlers.bindings.sql.
    /// migrate_trusted_extensions`) — the ONLY extensions the post-ready provisioning pass
    /// may `CREATE EXTENSION` for a declared managed DB (cap-req #28 B3). A declared
    /// extension absent from this set is skipped (never auto-created); the SAME allowlist
    /// the owner-gated migration `Extension` step enforces, so the two paths agree.
    trusted_extensions: std::collections::BTreeSet<String>,
}

/// The uid:gid a stock DB image runs its server process as — both the official
/// `postgres` and `mysql` images use `999:999`. Used for the rootless strategy so the
/// entrypoint owns its pre-chowned volume without needing any capability.
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
#[cfg_attr(not(feature = "handlers"), allow(dead_code))]
fn managed_db_default_ids(_kind: ExternalSqlKind) -> (u32, u32) {
    (999, 999)
}

/// The minimal capabilities a stock DB entrypoint needs when it runs as root: `chown`
/// its data dir + socket dir, then `gosu`/`su-exec` drop to the DB user.
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
#[cfg_attr(not(feature = "handlers"), allow(dead_code))]
fn managed_db_caps() -> Vec<String> {
    ["CHOWN", "DAC_OVERRIDE", "FOWNER", "SETUID", "SETGID"]
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}

#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
impl ManagedDbEnv {
    /// The password a managed DB server is initialized with at launch. The install's OWN servers
    /// (the shared server, the single-tenant install — both under the reserved `default` project,
    /// which can never be deleted or re-created) are bootstrapped here, so their credential is
    /// minted on first launch. A per-tenant server under any other project was registered by
    /// provisioning, which minted its credential first; here it is only read, so a launch can
    /// never mint a credential for a tenant that provisioning did not create.
    async fn server_init_password(&self, project: &str, workload: &str) -> Result<String, String> {
        if project == boatramp_core::project::DEFAULT_PROJECT {
            self.creds.mint(project, workload, true).await
        } else {
            self.creds.read(project, workload).await
        }
    }

    /// Build from the handler `sql` `databases` config + the credential store,
    /// selecting only the **managed** ones (compute-backed, no `password_env`).
    /// A database with an unparsable engine or missing parts is skipped (config
    /// validation already rejects those before serve).
    #[cfg_attr(not(feature = "handlers"), allow(dead_code))]
    pub fn from_config(
        databases: &std::collections::BTreeMap<String, crate::config::ExternalDatabaseConfig>,
        creds: ManagedSqlCredentials,
        privilege: ManagedDbPrivilege,
        deploy: DeployStore,
        trusted_extensions: std::collections::BTreeSet<String>,
    ) -> Self {
        let mut dbs = HashMap::new();
        for db in databases.values() {
            if !db.is_managed_credential() {
                continue;
            }
            let (Some(workload), Some(kind), Some(database), Some(user)) = (
                db.compute.clone(),
                ExternalSqlKind::parse(&db.kind),
                db.database.clone(),
                db.user.clone(),
            ) else {
                continue;
            };
            dbs.insert(
                workload,
                ManagedDbSpec {
                    kind,
                    database,
                    user,
                    tenant: db.tenant,
                    // A node-static `[databases]` binding has no `extensions` field; only an
                    // applied declaration declares extensions (populated in `resolve_applied`).
                    extensions: Vec::new(),
                    rls_session: db.rls_session,
                },
            );
        }
        Self {
            dbs,
            databases: databases.clone(),
            creds,
            privilege,
            deploy,
            trusted_extensions,
        }
    }

    /// No managed databases configured — the caller can skip wiring this resolver.
    #[cfg_attr(not(feature = "handlers"), allow(dead_code))]
    pub fn is_empty(&self) -> bool {
        self.dbs.is_empty()
    }

    /// Build an admin connection to a managed workload's live endpoint, used by the
    /// reconcile's readiness pass to probe + provision. It resolves through the
    /// per-project [`DeployEndpointResolver`], which selects a Running + healthy replica
    /// — deliberately NOT a `Provisioned`-gated one: this connection is what *produces*
    /// `Provisioned`, so it must be able to reach a not-yet-provisioned replica.
    #[cfg_attr(not(feature = "handlers"), allow(dead_code))]
    fn admin_backend(
        &self,
        project: &str,
        workload: &str,
        kind: ExternalSqlKind,
        database: &str,
        user: &str,
        password: String,
    ) -> boatramp_storage::sql_compute::ComputeResolvedSqlBackend {
        // UNGATED (the carve-out): the readiness pass probes + provisions a replica that
        // is not yet `Provisioned` — it is what produces `Provisioned`, so a gated
        // resolver would return no endpoint and deadlock the lifecycle.
        let resolver = Arc::new(DeployEndpointResolver::new_ungated(
            self.deploy.clone(),
            project,
        ));
        boatramp_storage::sql_compute::ComputeResolvedSqlBackend::new(
            resolver,
            workload,
            kind,
            database,
            user,
            password,
            Some(1),
            false,
            Some(std::time::Duration::from_secs(10)),
        )
    }

    /// Create the declared, allowlisted Postgres extensions for a just-ready managed DB
    /// (cap-req #28 B3). Called from the reconcile's post-ready provisioning pass, so it
    /// only fires once the replica actually answers — a crash-looping DB (e.g. the ext4
    /// `lost+found` `initdb` refusal, defect A) never reaches `provision_managed` at all,
    /// which is exactly why the declared `vector` extension was never created live. It
    /// connects as the init SUPERUSER to the database's OWN database and runs an idempotent
    /// `CREATE EXTENSION IF NOT EXISTS` for each declared extension that is ALSO on the
    /// operator trusted-extension allowlist (`migrate_trusted_extensions`) — the SAME gate
    /// the owner-gated migration `Extension` step enforces. A declared extension NOT on the
    /// allowlist is logged + SKIPPED (owner-gated — the operator must permit it), never
    /// silently created; MySQL has no `CREATE EXTENSION`, so a declared extension there is
    /// ignored. A creation failure for an ALLOWLISTED extension fails the provision
    /// (surfaced as `ProvisionFailed`), so a mis-declared/unavailable extension is a visible
    /// error rather than a silent gap.
    #[cfg_attr(not(feature = "handlers"), allow(dead_code))]
    async fn create_declared_extensions(
        &self,
        project: &str,
        workload: &str,
        db: &ManagedDbSpec,
        password: String,
    ) -> Result<(), String> {
        use boatramp_storage::tenant_provision::quote_ident;
        if db.extensions.is_empty() {
            return Ok(());
        }
        // Extensions are a Postgres concept; MySQL has no CREATE EXTENSION.
        if !matches!(db.kind, ExternalSqlKind::Postgres) {
            for ext in &db.extensions {
                tracing::warn!(
                    database = %db.database,
                    extension = %ext,
                    "managed db: declared extension ignored — the engine has no CREATE EXTENSION"
                );
            }
            return Ok(());
        }
        // Partition declared extensions into allowlisted (create) vs not (skip + warn).
        let to_create: Vec<&str> = db
            .extensions
            .iter()
            .filter_map(|ext| {
                if self.trusted_extensions.contains(ext) {
                    Some(ext.as_str())
                } else {
                    tracing::warn!(
                        database = %db.database,
                        extension = %ext,
                        "managed db: declared extension is NOT on the operator trusted-extension \
                         allowlist (handlers.bindings.sql.migrate_trusted_extensions) — skipped, \
                         not auto-created"
                    );
                    None
                }
            })
            .collect();
        if to_create.is_empty() {
            return Ok(());
        }
        // Connect as the init superuser to the DB's OWN database (NOT the maintenance db):
        // `CREATE EXTENSION` installs into the connected database.
        let admin =
            self.admin_backend(project, workload, db.kind, &db.database, &db.user, password);
        for ext in to_create {
            let create = format!(
                "CREATE EXTENSION IF NOT EXISTS {};",
                quote_ident(db.kind, ext)
            );
            admin
                .run_script(&create)
                .await
                .map_err(|e| format!("create extension {ext:?} on {}: {e}", db.database))?;
        }
        Ok(())
    }

    /// OPT-IN **RLS app-role** provisioning (Postgres only) for a **superuser-owned cell**: create the
    /// STABLE non-superuser app login role for a managed DB that set `rls_session`, so the runtime
    /// serves as a role SUBJECT to the app's row-level security instead of the bootstrap superuser
    /// (`POSTGRES_USER`, which bypasses RLS). Called from BOTH the `Single`/dedicated arm (the
    /// container's own DB) AND the `Shared` arm (the shared server's OWN init database — the reserved
    /// default-tenant cell); per-tenant NON-default Shared databases are NOT provisioned here (they get
    /// a per-tenant non-owner runtime role via `provision_shared`). A no-op (returns `Ok(())`) unless
    /// the binding opts in AND the engine is Postgres — so an un-opted cell, and every MySQL cell,
    /// provisions exactly as before.
    ///
    /// # The role OWNS NOTHING (the stable-role design)
    ///
    /// The bootstrap **superuser owns the schema** (initdb / migrations run as it); this role gets
    /// only `grant_app_role_ddl` (`GRANT` + `ALTER DEFAULT PRIVILEGES`) — no `CREATE` on schema
    /// `public`, so it can never own an object. Owning nothing is what lets it be a single STABLE
    /// role (not a per-replica dynamic one): it sidesteps the PG object-ownership-orphaning
    /// constraint entirely, and because it is a NON-OWNER a plain `ENABLE ROW LEVEL SECURITY` table
    /// already binds it (FORCE is defense-in-depth, installed to match the `Shared` machinery). On a
    /// shared server the role is a cluster role confined to its own (default-tenant) database by the
    /// `CONNECT` grant + the non-superuser attribute — other tenants' databases `REVOKE CONNECT FROM
    /// PUBLIC`, so it cannot reach them.
    ///
    /// Its sealed credential is keyed under a **distinct** key
    /// (`rls_app_credential_workload_key`), never the superuser's; `password()` get-or-mints it,
    /// and the serving path reads the SAME key, so the role is created with exactly the password the
    /// runtime later connects with regardless of which side touches the key first. All DDL runs on the
    /// DB's superuser connection (role create is cluster-level; the schema grants + the per-database
    /// FORCE event trigger are database-local and belong there). Idempotent: this pass re-runs every
    /// reconcile, refreshing the grants so a table a later migration creates is covered.
    #[cfg_attr(not(feature = "handlers"), allow(dead_code))]
    async fn provision_rls_app_role(
        &self,
        project: &str,
        workload: &str,
        db: &ManagedDbSpec,
        superuser_password: String,
    ) -> Result<(), String> {
        use boatramp_storage::tenant_provision::rls_app_role_name;
        // Opt-in + Postgres-only. MySQL single-mode has no RLS (and no owner/runtime split); an
        // un-opted single-mode DB keeps serving as the superuser exactly as today.
        if !db.rls_session || !matches!(db.kind, ExternalSqlKind::Postgres) {
            return Ok(());
        }
        let app_role = rls_app_role_name(&db.database);
        // The app-role password under its OWN sealed key (distinct from the superuser's). The
        // reconcile's `(project, workload)` IS the credential project + workload the serving path
        // derives: a `Single` workload keys under `single_credential_project` + `names.workload`
        // (the per-tenant `pg-<ident>` or the bare `pg` for the default install); the `Shared` server
        // keys under the reserved default project + the bare `<compute>`. Either way this `/rlsapp`
        // key matches `build_backend` / `connection_parts`.
        let app_cred_workload = crate::tenant_sql::rls_app_credential_workload_key(workload);
        let app_password = self
            .creds
            .mint(project, &app_cred_workload, true)
            .await
            .map_err(|e| format!("rls app-role credential ({app_role}): {e}"))?;

        // Connect to the TENANT database as the bootstrap SUPERUSER: the role create is cluster-wide,
        // and the schema grants + the per-database FORCE-on-ENABLE event trigger are database-local,
        // so running them all on the tenant-DB superuser connection is correct and one round-trip.
        let admin = self.admin_backend(
            project,
            workload,
            db.kind,
            &db.database,
            &db.user,
            superuser_password,
        );
        // ONE source of truth for the app-role DDL — the SAME helper the serve-path
        // provision-then-serve ensure runs, so the role created here (reconcile) and there (first
        // serve) is byte-identical.
        crate::tenant_sql::run_rls_app_role_provision_ddl(
            &admin,
            db.kind,
            &app_role,
            &app_password,
            &db.database,
            &db.user,
        )
        .await?;
        tracing::info!(
            database = %db.database,
            app_role = %app_role,
            "rls_session: provisioned a STABLE non-superuser app role (serve-as-non-superuser)"
        );
        Ok(())
    }

    /// INFO-1 lockdown (Postgres only): strip the shared server's OWN default database of its
    /// `initdb`-left everyone-in-`PUBLIC`-can-connect grant and re-admit only the principals that
    /// legitimately reach it — the bootstrap superuser, and (when the cell opts into `rls_session`)
    /// the STABLE non-superuser app role. Called ONLY from the `Shared` arm of
    /// [`provision_managed`](ManagedDbEnvResolver::provision_managed), AFTER
    /// [`provision_rls_app_role`](Self::provision_rls_app_role) so the app role exists before it is
    /// granted. Every per-tenant NON-default Shared database is already locked down by
    /// [`provision_shared`](crate::tenant_sql); this closes the one database that path never touches
    /// (the server's own init DB). A no-op on MySQL (no cluster-wide `PUBLIC` CONNECT default to
    /// strip). Idempotent — the DDL re-asserts the same grants + revoke every reconcile.
    ///
    /// The grants/revoke run on the init SUPERUSER's connection to the server's OWN (default)
    /// database. `GRANT`/`REVOKE … ON DATABASE` are database-level objects (cluster-visible), and the
    /// superuser both owns the cell and — being a `rolsuper` — is unaffected by the revoke, so this
    /// never locks out the connection it runs on.
    #[cfg_attr(not(feature = "handlers"), allow(dead_code))]
    async fn lock_down_shared_default_connect(
        &self,
        project: &str,
        workload: &str,
        db: &ManagedDbSpec,
        superuser_password: String,
    ) -> Result<(), String> {
        use boatramp_storage::tenant_provision::shared_default_db_connect_lockdown_ddl;
        let stmts =
            shared_default_db_connect_lockdown_ddl(db.kind, &db.database, &db.user, db.rls_session);
        // MySQL (and any future engine without a PUBLIC-connect default) emits nothing.
        if stmts.is_empty() {
            return Ok(());
        }
        let admin = self.admin_backend(
            project,
            workload,
            db.kind,
            &db.database,
            &db.user,
            superuser_password,
        );
        for stmt in stmts {
            admin.run_script(&stmt).await.map_err(|e| {
                format!("shared default-db connect lockdown on {}: {e}", db.database)
            })?;
        }
        tracing::info!(
            database = %db.database,
            rls_session = db.rls_session,
            "shared+default: locked CONNECT down to the superuser + rls app role (REVOKE … FROM PUBLIC)"
        );
        Ok(())
    }

    /// Resolve the launched `(project, workload)` to the [`ManagedDbSpec`] whose
    /// server-init env it needs, consulting BOTH the node-static config and — for an
    /// APPLIED (deploy-store) managed db — the per-project declaration store.
    ///
    /// The node-static path ([`resolve_static`](Self::resolve_static)) wins first (no IO);
    /// only a workload absent from the static config falls through to the deploy store
    /// ([`resolve_applied`](Self::resolve_applied)). This is what lets a turnkey,
    /// ENV-configured node (EMPTY node-static `[databases]`) still inject the sealed
    /// credential into a managed db declared via `boatramp apply`'s `databases:` block
    /// (stored at `project/<proj>/database/<name>`, launched as the derived
    /// `bramp-db-<digest>` workload) — the node-default `pg` and any other node-static
    /// binding are still served by the static path. Returns an OWNED spec (the applied arm
    /// synthesizes one; the static arm clones its borrow).
    async fn resolve_spec(&self, project: &str, workload: &str) -> Option<ManagedDbSpec> {
        if let Some(spec) = self.resolve_static(workload) {
            return Some(spec.clone());
        }
        self.resolve_applied(project, workload).await
    }

    /// The node-static resolution: resolve `workload` against the config-derived
    /// [`self.dbs`](Self::dbs) only. An exact match wins (the base workload — the shared
    /// server, or a single-tenant install). Otherwise a **`Single` per-tenant** workload
    /// `<base>-<tenant_ident>` maps back to its `Single` base spec, so a dedicated
    /// per-tenant container is initialized from the same binding — with its OWN
    /// per-tenant credential, keyed by its OWN `(project, workload)` (the reconcile
    /// passes the derived workload name, so `password(project, workload)` already
    /// keys per tenant). A `Shared` base never matches a `-suffixed` name (it spawns
    /// no per-tenant workload), so a stray derived name can never smuggle a Shared
    /// server's credential.
    fn resolve_static(&self, workload: &str) -> Option<&ManagedDbSpec> {
        if let Some(spec) = self.dbs.get(workload) {
            return Some(spec);
        }
        // A `Single` per-tenant workload `<base>-<ident>`: match the `Single` base whose
        // name is a `-`-separated prefix of `workload`. `find_map` over a HashMap is
        // non-deterministic, and if one base is itself a `-`-prefix of another (e.g.
        // `pg` and `pg-metrics`, so `pg-metrics-<ident>` matches both) iteration order
        // would decide which spec's database/user fills the server-init env. Resolve to
        // the **longest** matching base instead — `pg-metrics` wins over `pg` — so the
        // choice is deterministic and unambiguous. (The credential key is exact, so this
        // is a robustness/correctness fix, not a cross-tenant reach.)
        self.dbs
            .iter()
            .filter(|(base, spec)| {
                matches!(spec.tenant, crate::config::TenantIsolation::Single)
                    && workload
                        .strip_prefix(base.as_str())
                        .is_some_and(|rest| rest.starts_with('-') && rest.len() > 1)
            })
            .max_by_key(|(base, _)| base.len())
            .map(|(_, spec)| spec)
    }

    /// The APPLIED (deploy-store) resolution: synthesize the [`ManagedDbSpec`] for a
    /// managed db DECLARED via `boatramp apply` (a `project/<proj>/database/<name>`
    /// record), when `workload` is the server workload that declaration lowers to.
    ///
    /// Every applied managed-db server workload is a DERIVED name
    /// (`bramp-db-<digest>`, [`derived_workload`](crate::managed_db_declare::derived_workload)) —
    /// a `Single` per-tenant container carries a `-<ident>` suffix on top. So only a
    /// `bramp-db-`-prefixed workload can be an applied db; anything else skips the store
    /// read entirely (the node-static hot path pays no IO). The lookup lists the
    /// `project`'s declarations and matches the one whose derived server workload equals
    /// `workload` (exact for `Shared`/default-`Single`, or the `<derived>-<ident>` prefix
    /// for a non-default `Single` — mirroring [`resolve_static`](Self::resolve_static)),
    /// then lowers it through the SAME [`lower`](crate::managed_db_declare::lower) the
    /// provisioner uses, so the synthesized spec's kind/database/user never drift from
    /// what was provisioned. The sealed credential is keyed by the EXACT launched
    /// `(project, workload)` the caller then mints/unseals — unchanged — so the init
    /// password and the handler's connection password still agree by construction.
    ///
    /// `project` is the project the workload is REGISTERED under (what the reconcile
    /// passes): for `Single` that is the declaration's own project (bare `default`, or the
    /// tenant project for a non-default install). A `Shared` db declared in a non-default
    /// project registers its server under the reserved `default` project while its record
    /// lives under the declaring project, so a `default`-registered derived server that no
    /// `default` declaration owns is resolved from the declaring project's records: the
    /// derived name is an injective digest of `(project, name)`, so exactly one `Shared`
    /// declaration anywhere can own it. None ⇒ FAIL CLOSED (the empty env makes the image
    /// refuse to init rather than launch with a blank/default password).
    async fn resolve_applied(&self, project: &str, workload: &str) -> Option<ManagedDbSpec> {
        use boatramp_storage::tenant_provision::DERIVED_MANAGED_DB_PREFIX;
        // Only a derived server workload can be an applied managed db — skip the store
        // read for every node-static / non-managed workload launch.
        if !workload.starts_with(DERIVED_MANAGED_DB_PREFIX) {
            return None;
        }
        let declarations = self
            .deploy
            .list_project_databases(ProjectRef::new(project))
            .await
            .ok()?;
        if let Some(found) = Self::match_declaration(project, &declarations, workload, false) {
            return found;
        }
        // A `Shared` server registered under `default` for a declaration in another project.
        if project != boatramp_core::project::DEFAULT_PROJECT {
            return None;
        }
        for owner in self.deploy.list_projects().await.ok()? {
            if owner.name == boatramp_core::project::DEFAULT_PROJECT {
                continue;
            }
            let Ok(declarations) = self
                .deploy
                .list_project_databases(ProjectRef::new(&owner.name))
                .await
            else {
                continue;
            };
            if let Some(found) = Self::match_declaration(&owner.name, &declarations, workload, true)
            {
                return found;
            }
        }
        None
    }

    /// The declaration among `declarations` (all in `declaring`) that owns `workload`:
    /// `Some(Some(spec))` matched, `Some(None)` matched but cannot be lowered to a complete spec
    /// (fail closed), `None` no match. `shared_only` restricts the match to an exact `Shared`
    /// derived server (the only kind registered under `default` for another project).
    fn match_declaration(
        declaring: &str,
        declarations: &[boatramp_core::compute::ApplyDatabase],
        workload: &str,
        shared_only: bool,
    ) -> Option<Option<ManagedDbSpec>> {
        for apply_db in declarations {
            let derived = crate::managed_db_declare::derived_workload(declaring, &apply_db.name);
            let lowered = crate::managed_db_declare::lower(declaring, apply_db);
            let shared = matches!(lowered.tenant, crate::config::TenantIsolation::Shared);
            // Exact (Shared / default Single) or a non-default `Single` per-tenant
            // `<derived>-<ident>` (gate the prefix match on `Single`, like `resolve_static`
            // — a `Shared` server never spawns a `-suffixed` per-tenant workload).
            let is_match = if shared_only {
                shared && workload == derived
            } else {
                workload == derived
                    || (matches!(lowered.tenant, crate::config::TenantIsolation::Single)
                        && workload
                            .strip_prefix(derived.as_str())
                            .is_some_and(|rest| rest.starts_with('-') && rest.len() > 1))
            };
            if !is_match {
                continue;
            }
            let (Some(kind), Some(database), Some(user)) = (
                ExternalSqlKind::parse(&lowered.kind),
                lowered.database.clone(),
                lowered.user.clone(),
            ) else {
                // A declaration we can't lower to a complete spec — fail closed (empty env),
                // never a partial/blank credential launch.
                return Some(None);
            };
            return Some(Some(ManagedDbSpec {
                kind,
                database,
                user,
                tenant: lowered.tenant,
                // Carry the DECLARED extensions through so the post-ready provisioning pass
                // can create the allowlisted ones (cap-req #28 B3).
                extensions: apply_db.extensions.clone(),
                rls_session: lowered.rls_session,
            }));
        }
        None
    }

    /// The OPERATOR-FACING serving binding name(s) this `(project, workload)` backs — the keys the
    /// serve-process's epoch-stamped SQL caches (the composite per-tenant cache + the declared-DB
    /// resolver cache) stamp under, so [`invalidate_serving_backend`](ManagedDbEnvResolver::invalidate_serving_backend)
    /// knows which `sql_binding_epochs` entries to bump.
    ///
    /// A managed workload is addressed on the serve path by the operator-chosen BINDING name (the
    /// `[databases]` config key / the `apply` database name), NOT by the backing compute workload,
    /// and the caches key their credential epoch by `(project, binding-name)` — exactly what the
    /// drop/deprovision paths bump. This maps a `(project, workload)` back to those names:
    /// - **node-static** `[databases]`: every binding whose `compute` equals `workload` (the base
    ///   server / default-Single install) or is a `-`-separated prefix of it (a `Single` per-tenant
    ///   `<base>-<ident>` workload), mirroring [`resolve_static`](Self::resolve_static);
    /// - **applied** (`bramp-db-…` derived workload): the declared database whose derived workload
    ///   matches, mirroring [`resolve_applied`](Self::resolve_applied) — the declared NAME is the
    ///   cache key.
    ///
    /// Returns every match (over-bumping a sibling binding is harmless — a bump only ever forces a
    /// re-resolve). Empty only for a workload no serving binding maps to (then there is nothing
    /// cached to invalidate).
    #[cfg_attr(not(feature = "handlers"), allow(dead_code))]
    async fn serving_cache_names(&self, project: &str, workload: &str) -> Vec<String> {
        use boatramp_storage::tenant_provision::DERIVED_MANAGED_DB_PREFIX;
        let mut names: Vec<String> = Vec::new();
        // Node-static bindings (the composite per-tenant cache's keys).
        for (name, cfg) in &self.databases {
            let Some(compute) = cfg.compute.as_deref().filter(|c| !c.is_empty()) else {
                continue;
            };
            let exact = compute == workload;
            let per_tenant_single = matches!(cfg.tenant, crate::config::TenantIsolation::Single)
                && workload
                    .strip_prefix(compute)
                    .is_some_and(|rest| rest.starts_with('-') && rest.len() > 1);
            if exact || per_tenant_single {
                names.push(name.clone());
            }
        }
        // Applied (declared) databases (the declared-DB resolver cache's keys). Only a derived
        // `bramp-db-…` workload can be one, so a node-static workload pays no store read.
        if workload.starts_with(DERIVED_MANAGED_DB_PREFIX)
            && let Ok(declarations) = self
                .deploy
                .list_project_databases(ProjectRef::new(project))
                .await
        {
            for apply_db in &declarations {
                let derived = crate::managed_db_declare::derived_workload(project, &apply_db.name);
                let lowered = crate::managed_db_declare::lower(project, apply_db);
                let is_match = workload == derived
                    || (matches!(lowered.tenant, crate::config::TenantIsolation::Single)
                        && workload
                            .strip_prefix(derived.as_str())
                            .is_some_and(|rest| rest.starts_with('-') && rest.len() > 1));
                if is_match && !names.contains(&apply_db.name) {
                    names.push(apply_db.name.clone());
                }
            }
        }
        names
    }
}

#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
#[async_trait]
impl ManagedDbEnvResolver for ManagedDbEnv {
    async fn managed_db_env(&self, project: &str, workload: &str) -> Vec<(String, String)> {
        let Some(db) = self.resolve_spec(project, workload).await else {
            return Vec::new();
        };
        // The credential key is the launched `(project, workload)` itself — the bare
        // base for the shared server / single-tenant install, or the derived
        // `<base>-<ident>` for a Single per-tenant container. So the init password and
        // the handler's connection password agree by construction (the resolver keys
        // it identically).
        match self.server_init_password(project, workload).await {
            Ok(password) => managed_db_server_env(db.kind, &db.database, &db.user, &password),
            Err(e) => {
                // Fail closed on the env: without the sealed credential we must not
                // launch the DB with a blank/default password. An empty env means
                // the image refuses to initialize, which surfaces the misconfig.
                tracing::error!(
                    %workload,
                    error = %e,
                    "managed sql: could not resolve the sealed credential; DB launched without managed env"
                );
                Vec::new()
            }
        }
    }

    async fn managed_db_privilege(
        &self,
        project: &str,
        workload: &str,
    ) -> Option<PrivilegeDirective> {
        let db = self.resolve_spec(project, workload).await?;
        Some(match self.privilege {
            ManagedDbPrivilege::Rootless => {
                let (uid, gid) = managed_db_default_ids(db.kind);
                PrivilegeDirective::Rootless { uid, gid }
            }
            ManagedDbPrivilege::Caps => PrivilegeDirective::Caps(managed_db_caps()),
        })
    }

    async fn probe_managed_ready(
        &self,
        project: &str,
        workload: &str,
        _endpoint: &boatramp_core::compute::Endpoint,
    ) -> Option<bool> {
        // Not a managed database → let the reconcile use the generic `healthy` signal.
        let db = self.resolve_spec(project, workload).await?;
        // Resolve the init superuser's sealed password (same key the server-init env used,
        // so this connects as exactly the user the image initialized). A credential we
        // can't yet resolve means "not ready" (don't claim service-ready blindly).
        let Ok(password) = self.creds.read(project, workload).await else {
            return Some(false);
        };
        // Connect to the DB's OWN database as the superuser and run a real `SELECT 1`:
        // this confirms both that the server answers AND that its database exists — a
        // TCP-open `healthy` alone does not (a DB that can't read its data directory
        // still listens but errors every query, the data-dir-ownership failure mode).
        let admin =
            self.admin_backend(project, workload, db.kind, &db.database, &db.user, password);
        Some(admin.run_script("SELECT 1").await.is_ok())
    }

    async fn provision_managed(
        &self,
        project: &str,
        workload: &str,
        _endpoint: &boatramp_core::compute::Endpoint,
    ) -> Result<(), String> {
        // Not a managed database → nothing to provision.
        let Some(db) = self.resolve_spec(project, workload).await else {
            return Ok(());
        };
        // The init superuser's sealed password (same key the server-init env + the
        // readiness probe use), needed both to confirm the database and to create the
        // declared extensions as the superuser.
        //
        // F5 (cap-req #28 review): the B3 refactor made this read UNCONDITIONAL — the
        // `Shared` arm below now needs it too, where it was previously a no-op `Ok(())`. The
        // read fails GRACEFULLY: `password()` threads every error through `map_err` (a corrupt
        // / undecryptable / non-UTF-8 blob, a KV error) and NEVER panics, so a bad credential
        // surfaces here as a clear `Err(String)` the reconcile loop reports (it skips the
        // post-ready pass and retries), not a crash. And it is not a new reachability risk:
        // this post-ready pass runs only AFTER the replica is first confirmed healthy, which
        // it could only become because its server-init env resolved the SAME sealed credential
        // at launch — so the credential is already present and `password()` always takes its
        // read branch here (it never mints a fresh, mismatched one on this path).
        let password = self
            .creds
            .read(project, workload)
            .await
            .map_err(|e| format!("credential ({workload}): {e}"))?;
        match db.tenant {
            // The shared server hosts every tenant's per-tenant database inside itself;
            // those provision lazily on first connect (`provision_shared`) / via `ensure`,
            // NOT from the server workload's reconcile pass. The server's own default
            // database comes from its image init — so there is no `CREATE DATABASE` to run
            // here, but a declared extension on the server's OWN (default) database is still
            // created (cap-req #28 B3).
            crate::config::TenantIsolation::Shared => {
                self.create_declared_extensions(project, workload, &db, password.clone())
                    .await?;
                // OPT-IN RLS for the Shared server's OWN (default-tenant) database — the reserved
                // `default` cell. That DB is the server's init DB, owned by the bootstrap superuser
                // with NO per-tenant owner/runtime split, so it is the SAME superuser-owned cell as a
                // `Single` install: when `rls_session` is set, provision the STABLE non-superuser app
                // role the default tenant's runtime is served as instead of the superuser (which
                // bypasses RLS). Per-tenant NON-default Shared databases are NOT provisioned here —
                // they get their own non-owner runtime role via `provision_shared` (lazy, on first
                // resolve), and `rls_session` there is already load-bearing via that non-owner role.
                // Default off ⇒ no role, serve-as-superuser (byte-identical to today).
                self.provision_rls_app_role(project, workload, &db, password.clone())
                    .await?;
                // INFO-1 (Shared+default RLS review): the shared server's OWN default database is
                // created by the image's `initdb`, which leaves Postgres's default
                // everyone-in-PUBLIC-can-connect grant in place — so a stray per-tenant cluster role
                // (a member of PUBLIC) can CONNECT to it even though every NON-default Shared database
                // is already `REVOKE CONNECT … FROM PUBLIC`-locked by `provision_shared`. It reads
                // nothing today (no table grants, RLS binds the non-superuser app role, PG ≥ 15 has no
                // PUBLIC CREATE), so this is belt-and-suspenders, not a live leak. Close it by running
                // the SAME lockdown on the default DB: re-admit the superuser (+ the rls app role when
                // opted in), then REVOKE CONNECT FROM PUBLIC. Postgres-only; idempotent per reconcile.
                self.lock_down_shared_default_connect(project, workload, &db, password)
                    .await
            }
            // A dedicated per-tenant (or single-install) container: ensure its declared
            // database exists on it, authoritatively, every launch. The stock image's
            // `initdb` (POSTGRES_DB) usually already created it, so this is a confirming,
            // idempotent `CREATE DATABASE` — "already exists" is success. Making it a
            // post-launch action (not relying solely on the image init) is what lets an
            // operator migrate before any component runs, and makes existence observable.
            crate::config::TenantIsolation::Single => {
                // `CREATE DATABASE` cannot run inside the database being created → connect
                // to the always-present maintenance database as the init superuser.
                let admin = self.admin_backend(
                    project,
                    workload,
                    db.kind,
                    crate::tenant_sql::maintenance_database(db.kind),
                    &db.user,
                    password.clone(),
                );
                let db_id = boatramp_storage::tenant_provision::quote_ident(db.kind, &db.database);
                let stmt = match db.kind {
                    // Postgres has no `IF NOT EXISTS` for `CREATE DATABASE`; tolerate the
                    // already-exists error (the documented idempotency contract).
                    ExternalSqlKind::Postgres => format!("CREATE DATABASE {db_id};"),
                    ExternalSqlKind::Mysql => format!("CREATE DATABASE IF NOT EXISTS {db_id};"),
                };
                if let Err(e) = admin.run_script(&stmt).await
                    && !crate::tenant_sql::is_database_exists_error(&e)
                {
                    return Err(format!("provision {}: {e}", db.database));
                }
                // The database now exists → create its declared, allowlisted extensions.
                self.create_declared_extensions(project, workload, &db, password.clone())
                    .await?;
                // OPT-IN single-mode RLS (capability parity): when the binding sets
                // `rls_session` on a dedicated-container managed Postgres, provision the STABLE
                // non-superuser app login role the runtime is served as instead of the bootstrap
                // superuser, so the app's own `FORCE ROW LEVEL SECURITY` actually binds. Default
                // off ⇒ no role, serve-as-superuser (byte-identical to today). Runs HERE (the
                // post-ready pass that produces `Provisioned`, which the serving resolver gates on),
                // so the role exists before the serving path ever routes to the replica.
                self.provision_rls_app_role(project, workload, &db, password)
                    .await
            }
        }
    }

    /// Detect, on an already-[`Provisioned`](boatramp_core::compute::Readiness::Provisioned)
    /// managed-DB replica, whether [`provision_managed`](Self::provision_managed) must be
    /// RE-RUN — the v0.71.1 `rls_session` existing-DB adoption fix.
    ///
    /// Flipping `rls_session` on with a re-`apply` does NOT change the container launch spec,
    /// so the DB replica is never relaunched and never re-enters `Starting`; the one-shot
    /// post-ready provisioning pass that would create the STABLE non-superuser app role
    /// therefore never re-runs, and the serving path (which now resolves the runtime to that
    /// app role) routes to an ABSENT role and fails closed. This read-only probe recognizes
    /// exactly that gap: `rls_session` on + Postgres (the only cell that provisions an app
    /// role post-launch — both the `Single` arm and the `Shared` + default arm of
    /// `provision_managed` call [`provision_rls_app_role`](Self::provision_rls_app_role)) +
    /// the STABLE app role not yet present on the live server. When it fires,
    /// [`advance_readiness`](boatramp_core::compute) re-runs the idempotent
    /// `provision_managed`, which creates the role IN PLACE (connecting as the bootstrap
    /// superuser, SAME volume) — never a volume destroy/recreate, never a base-cred rotation.
    ///
    /// **Fail-safe to `false`** at every uncertain step (not a managed DB, rls off / MySQL,
    /// the superuser credential unresolvable yet, or the existence probe errors): the worst
    /// case is we retry next tick, never a spurious reprovision. Returns `true` ONLY when the
    /// probe ran and the app role is provably absent, so the common already-adopted DB runs
    /// one lightweight `pg_roles` lookup per tick and the DDL is never re-run.
    async fn needs_reprovision(
        &self,
        project: &str,
        workload: &str,
        _endpoint: &boatramp_core::compute::Endpoint,
    ) -> bool {
        // Not a managed database → nothing this resolver provisions.
        let Some(db) = self.resolve_spec(project, workload).await else {
            return false;
        };
        // Only the `rls_session` + Postgres opt-in provisions a role post-launch. An un-opted
        // cell (serve-as-superuser) and every MySQL cell have no app role to be missing, so
        // there is never anything to reconcile here — identical to the pre-fix short-circuit.
        if !db.rls_session || !matches!(db.kind, ExternalSqlKind::Postgres) {
            return false;
        }
        // The bootstrap superuser's sealed password (same key the server-init env + the
        // readiness probe use). Unresolvable yet ⇒ not ready to reconcile; retry next tick.
        let Ok(password) = self.creds.read(project, workload).await else {
            return false;
        };
        // Read-only existence probe for the STABLE non-superuser app role, as the bootstrap
        // superuser against the DB's OWN database (the role is cluster-scoped; any extant DB
        // on the server would do, and `db.database` is guaranteed present post-provision).
        // NO mutation, NO credential mint — a reprovision decision must never itself write.
        let app_role = boatramp_storage::tenant_provision::rls_app_role_name(&db.database);
        let admin =
            self.admin_backend(project, workload, db.kind, &db.database, &db.user, password);
        // The role name is a sanitized, length-capped identifier (`rls_app_role_name` →
        // `sanitize_ident_capped`), so it carries no quote/backslash and is safe to embed in
        // this single-quoted literal; `count(*)::int` comes back as `SqlValue::Integer`.
        let sql = format!(
            "SELECT count(*)::int FROM pg_roles WHERE rolname = '{}'",
            app_role
        );
        match admin.run_query(&sql).await {
            // `0` ⇒ the app role is absent: the rls_session opt-in was adopted AFTER this cell
            // was first provisioned (rls-off), so the role was never created → reprovision.
            Ok(rows) => matches!(
                rows.rows.into_iter().flatten().next(),
                Some(boatramp_core::sql::SqlValue::Integer(0))
            ),
            // Probe error ⇒ fail safe: do not force a reprovision; retry next tick.
            Err(_) => false,
        }
    }

    /// Invalidate the serve-process's cached serving backend for this managed DB (b1 — engage
    /// `rls_session` live). [`advance_readiness`](boatramp_core::compute) calls this ONLY after a
    /// successful adoption reprovision (the app role is now present), so the next request rebuilds
    /// the serving backend onto the restricted non-superuser app role instead of continuing to
    /// serve on the warm bootstrap-superuser backend built when the cell was rls-off.
    ///
    /// Bumps the monotonic `sql_binding_epochs` generation for every operator-facing binding this
    /// `(project, workload)` backs (see [`serving_cache_names`](Self::serving_cache_names)) — the
    /// SAME keys the composite per-tenant cache + the declared-DB resolver stamp, and the SAME keys
    /// the managed-DB drop / tenant deprovision paths bump. A bump can only force a re-resolve (it
    /// never serves a staler credential), so it is safe + fail-closed: the rebuild resolves the app
    /// role (an rls-on cell never falls back to the superuser), and this never fails the reconcile.
    async fn invalidate_serving_backend(&self, project: &str, workload: &str) {
        let names = self.serving_cache_names(project, workload).await;
        if names.is_empty() {
            tracing::debug!(
                %project,
                %workload,
                "rls_session adoption: no serving binding maps to this workload — nothing cached \
                 to invalidate"
            );
            return;
        }
        for name in names {
            boatramp_core::sql::sql_binding_epochs().bump(project, &name);
            tracing::info!(
                %project,
                binding = %name,
                %workload,
                "rls_session adopted live: invalidated the cached serving backend — the next \
                 request rebuilds it as the non-superuser app role (rls engaged, no restart)"
            );
        }
    }

    async fn mint_dynamic_db_cred(
        &self,
        project: &str,
        workload: &str,
        bindings: &[boatramp_core::compute::ComputeBinding],
        replica: u32,
    ) -> Result<(), String> {
        // Resolve each `sql` binding this workload declares to the managed DB it names, and mint a
        // per-replica dynamic role for that tenant. `mint_dynamic_role` is a no-op `Ok(None)` for
        // every cell where phase 2 does not apply (the reserved default tenant, `Single` isolation,
        // a `Site` scope, a bring-your-own `url_env` binding), so a non-consumer / Phase-1-only
        // binding is harmless. Fail CLOSED: a resolve/mint error aborts the launch (the reconcile
        // skips it) rather than serving a consumer without its credential.
        let instance_id = boatramp_core::compute::compute_instance_id(project, workload, replica);
        for binding in bindings {
            if binding.kind != boatramp_core::compute::BindingKind::Sql {
                continue;
            }
            let cfg = match crate::managed_db_declare::resolve_binding(
                &self.databases,
                &self.deploy,
                project,
                &binding.name,
            )
            .await
            {
                Ok(Some(cfg)) => cfg,
                // Not a declared managed DB (per-site libsql / undeclared) — nothing to mint.
                Ok(None) => continue,
                Err(e) => return Err(format!("resolve sql binding {:?}: {e}", binding.name)),
            };
            crate::dynamic_creds::mint_dynamic_role(
                &self.deploy,
                self.creds.kv(),
                self.creds.envelope(),
                &cfg,
                project,
                &instance_id,
            )
            .await?;
        }
        Ok(())
    }

    async fn revoke_dynamic_db_cred(
        &self,
        project: &str,
        workload: &str,
        bindings: &[boatramp_core::compute::ComputeBinding],
        replica: u32,
    ) -> Result<(), String> {
        // The mirror of `mint_dynamic_db_cred`: drop every `sql` binding's per-replica dynamic role.
        // Idempotent (a non-consumer / already-gone role / already-deleted password are no-ops), so
        // a re-run (the reconcile retries a failed revoke) is harmless. A revoke error is surfaced
        // and keeps the replica record for a retry (the reconcile's Stop path), so a credential can
        // never linger past a forgotten replica; a MISSED stop is caught by the orphan sweep below.
        let instance_id = boatramp_core::compute::compute_instance_id(project, workload, replica);
        for binding in bindings {
            if binding.kind != boatramp_core::compute::BindingKind::Sql {
                continue;
            }
            let cfg = match crate::managed_db_declare::resolve_binding(
                &self.databases,
                &self.deploy,
                project,
                &binding.name,
            )
            .await
            {
                Ok(Some(cfg)) => cfg,
                Ok(None) => continue,
                Err(e) => return Err(format!("resolve sql binding {:?}: {e}", binding.name)),
            };
            crate::dynamic_creds::revoke_dynamic_role(
                &self.deploy,
                self.creds.kv(),
                self.creds.envelope(),
                &cfg,
                project,
                &instance_id,
            )
            .await?;
        }
        Ok(())
    }

    async fn sweep_orphan_dynamic_db_creds(
        &self,
        live: &std::collections::HashSet<(String, String)>,
        dry_run: bool,
    ) -> Result<Vec<boatramp_core::compute::SweptDynamicCred>, String> {
        use crate::dynamic_creds::{parse_dynamic_cred_key, revoke_dynamic_role};
        use boatramp_core::compute::SweptDynamicCred;

        let mut out = Vec::new();
        for key in self.creds.list_cred_keys().await? {
            // Filter to the per-replica DYNAMIC keys; a runtime/owner/superuser credential
            // (a persistent identity) never parses here, so the sweep can never touch one.
            let Some(parsed) = parse_dynamic_cred_key(&key) else {
                continue;
            };
            // Tenant-correctness: KEEP the cred while its owning replica still has a persisted
            // record (Running or parked — any phase). Only a cred whose replica is entirely
            // gone is an orphan. The reaper's live set spans the whole cluster, so a replica
            // live on another node protects its cred too.
            //
            // The key is the `(consumer_project, instance_id)` PAIR, NOT the bare instance_id:
            // `compute_instance_id` is a hyphen-join `"{project}-{workload}-{replica}"` that
            // aliases across project/workload splits (`("acme-web","api",0)` and
            // `("acme","web-api",0)` both yield `"acme-web-api-0"`), so a bare-id live set
            // could let tenant X's live replica mask tenant Y's orphaned cred and KEEP it
            // indefinitely — the exact leak this HIGH-severity sweep exists to prevent. Pairing
            // with the raw (un-joined) consumer project the key carries disambiguates them.
            if live.contains(&(parsed.consumer_project.clone(), parsed.instance_id.clone())) {
                continue;
            }
            // Rebuild the binding shape (kind / user / database / isolation) for this
            // (consumer_project, compute). A dynamic cred is only ever minted for a Shared,
            // project-scoped, compute-backed binding; resolve the spec + synthesize that
            // binding so `revoke_dynamic_role` re-derives the SAME role/owner/db names the mint
            // used. A binding that no longer resolves (config removed) is left fail-closed — a
            // removed binding's own teardown owns its credential cleanup, and we must not drop a
            // key whose shape/tenant we can't prove.
            let Some(spec) = self
                .resolve_spec(&parsed.consumer_project, &parsed.compute)
                .await
            else {
                tracing::debug!(
                    key = %key,
                    "dynamic-cred sweep: no binding resolves for this key — left untouched"
                );
                continue;
            };
            // Only Shared bindings carry the owner-role model phase 2 builds on; a non-Shared
            // spec means this isn't a key we own (defensive — such a key can't be minted).
            if spec.tenant != crate::config::TenantIsolation::Shared {
                continue;
            }
            let role = boatramp_storage::tenant_provision::dynamic_role_name(
                &parsed.compute,
                &parsed.tenant_ident,
                &parsed.instance_id,
            );
            if dry_run {
                out.push(SweptDynamicCred {
                    project: parsed.consumer_project,
                    compute: parsed.compute,
                    instance_id: parsed.instance_id,
                    role,
                    dropped: false,
                });
                continue;
            }
            let binding = synth_shared_binding(&spec, &parsed.compute);
            revoke_dynamic_role(
                &self.deploy,
                self.creds.kv(),
                self.creds.envelope(),
                &binding,
                &parsed.consumer_project,
                &parsed.instance_id,
            )
            .await?;
            tracing::warn!(
                project = %parsed.consumer_project,
                compute = %parsed.compute,
                instance = %parsed.instance_id,
                role = %role,
                "dynamic-cred sweep: REVOKED an orphaned dynamic DB credential (no live replica)"
            );
            out.push(SweptDynamicCred {
                project: parsed.consumer_project,
                compute: parsed.compute,
                instance_id: parsed.instance_id,
                role,
                dropped: true,
            });
        }
        Ok(out)
    }
}

/// Synthesize the minimal [`ExternalDatabaseConfig`](crate::config::ExternalDatabaseConfig)
/// the dynamic-cred lifecycle derives its target from, for a resolved Shared managed-DB
/// `spec` on `compute`. The sweep holds only the reduced [`ManagedDbSpec`] (kind/db/user/
/// isolation) + the `compute` segment from the key, but `revoke_dynamic_role` takes the full
/// binding so it re-derives the owner/role/database names through the SAME path the mint used.
/// Only the fields `resolve_target` reads are set; a dynamic cred is only ever minted for a
/// Shared, project-scoped binding, so those two are fixed.
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
fn synth_shared_binding(
    spec: &ManagedDbSpec,
    compute: &str,
) -> crate::config::ExternalDatabaseConfig {
    crate::config::ExternalDatabaseConfig {
        kind: match spec.kind {
            ExternalSqlKind::Postgres => "postgres",
            ExternalSqlKind::Mysql => "mysql",
        }
        .to_string(),
        compute: Some(compute.to_string()),
        database: Some(spec.database.clone()),
        user: Some(spec.user.clone()),
        tenant: crate::config::TenantIsolation::Shared,
        tenant_scope: crate::config::TenantScope::Project,
        ..crate::config::ExternalDatabaseConfig::default()
    }
}

/// Auto-register the compute workload(s) backing each **managed co-located** database
/// (compute-backed, no `password_env`), so declaring the `databases` binding is enough
/// to boot the DB at serve time — no separate `compute set` / apply step (turnkey from
/// a stock image on a bare host). Idempotent and non-clobbering: a workload the
/// operator declared explicitly (apply / admin API) always wins; this only fills an
/// absent one, and re-running is a no-op. Best-effort — a failure is logged, never
/// fatal (serving proceeds; the reconcile simply has nothing to launch for that DB
/// until its workload exists).
///
/// **Every compute-backed managed binding is per-tenant**, so this is tenant-aware —
/// it must never register a tenant-blind bare `<compute>`/`default` workload that would
/// collide with the tenant-aware `<compute>-<ident>` the resolver/provisioner produce
/// (two servers, two `initdb` passwords, auth chaos). Per isolation:
///
/// - **`Shared`** — one shared server hosts every tenant's per-tenant database + role,
///   so there IS exactly one server workload: the bare `<compute>` under the reserved
///   default project, initialized from the binding's own env. Register it (non-clobbering);
///   per-tenant DDL stays lazy (no boot-time connection).
/// - **`Single`** — each tenant gets a *dedicated* container `<compute>-<ident>`, created
///   durably by [`provision_single`](crate::tenant_sql::provision_single) /
///   [`provision_tenant`](crate::tenant_sql::provision_tenant) on the tenant's first `sql`
///   resolve (the lazy path), and relaunched by the reconcile on every boot. So there is
///   **nothing to warm at boot**: a tenant that has ever used the DB is already registered
///   (and thus relaunched), and a project that has never used `sql` — e.g. a static-only
///   `default` — must NOT get a spurious `pg`/`pg-<ident>`. The old boot-warm enumerated
///   any project with a *site or function* (not one that uses `sql`), which over-warmed
///   static-only projects into a running DB; dropped entirely here. (Result: a Single
///   binding registers no workload at boot; the first `sql` resolve provisions it.)
///
/// The synthesized spec comes from [`managed_db_spec`](boatramp_core::compute::managed_db_spec)
/// — the same builder the container capability gate exercises — so the shipped
/// managed-DB workload never diverges from the tested one.
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
pub async fn auto_register_managed_db_workloads(
    deploy: &DeployStore,
    databases: &std::collections::BTreeMap<String, crate::config::ExternalDatabaseConfig>,
) {
    use crate::config::TenantIsolation;

    for db in databases.values() {
        if !db.is_managed_credential() {
            continue;
        }
        let Some(workload) = db.compute.as_deref().filter(|c| !c.is_empty()) else {
            continue;
        };
        // Config validation rejects an unparsable engine before serve; skip defensively.
        if ExternalSqlKind::parse(&db.kind).is_none() {
            continue;
        }
        match db.tenant {
            // One shared server for all tenants: register the bare `<compute>` under the
            // reserved default project (per-tenant databases live inside it, provisioned
            // lazily — no boot-time connection).
            TenantIsolation::Shared => {
                register_shared_server(deploy, db, workload).await;
            }
            // A dedicated container per tenant, created durably by the lazy resolve
            // (`provision_single`) on first `sql` use and relaunched by the reconcile on
            // each boot. Nothing to warm at boot — warming any project with a site/function
            // (not one that uses `sql`) over-warmed static-only projects into a running DB.
            TenantIsolation::Single => {}
        }
    }
}

/// Decide the ONE `(project, workload)` authorized to **adopt the legacy shared `data`
/// volume** — the pre-v0.46 bare `<data_dir>/compute/volumes/data` directory that every
/// default-project / shared managed database shared before the backing dir was keyed per
/// `(project, workload)`. The container backend uses this to safely migrate a reused
/// deployment's data into the per-workload scoped layout on first launch
/// (`ContainerBackend::with_legacy_data_claimant`).
///
/// Every managed co-located DB's default-tenant / shared install ran under the reserved
/// `default` project with its workload = the binding's `<compute>`, so the returned project
/// is always `default` and the workload is a `<compute>` name. The rule is deliberately
/// **fail-closed on ambiguity** (pitfall: a wrong guess would itself be the cross-tenant
/// transfer we are preventing):
/// * operator-designated (`adopt_legacy_data_volume`) — if EXACTLY ONE binding sets it, that
///   one; ≥2 is a contradictory designation ⇒ `None`;
/// * else if EXACTLY ONE managed co-located DB is configured, it is the unambiguous owner;
/// * else (≥2 co-located managed DBs, none designated) ⇒ `None` — no workload may adopt the
///   shared dir, so each fails closed at launch until an operator designates the owner.
///
/// Priority (fail-closed on ambiguity at every step):
/// 1. **Explicit operator designation** — a node-static `databases` binding with
///    `adopt_legacy_data_volume = true` (the override for the rare case a DECLARED db owns the
///    cluster). Exactly one ⇒ it; ≥2 ⇒ `None`.
/// 2. **Node-default (turnkey) managed pg** — recognized from node-TRUSTED control-plane state
///    (the deploy store + the sealed-credential store), NOT from config or a spec: the UNIQUE
///    `default`-project compute workload that is node-minted managed (a sealed
///    `managed-sql-cred/default/<workload>`) and is NOT a derived/applied db (the `bramp-db-`
///    prefix). This is the historical owner of the bare `data` cluster and is recognized even
///    when the node-static `databases` config is EMPTY (the common ENV-configured turnkey
///    deployment, whose node-default pg + any applied dbs live in the deploy store, not config).
///    Exactly one such workload ⇒ it; ≥2 ⇒ `None`.
/// 3. **Sole node-static managed binding** — fallback for a config-present node whose workload
///    is not yet registered in the deploy store.
/// 4. Else `None` — no workload adopts the shared dir (each fails closed at launch until an
///    operator designates the owner).
///
/// Returns `Some((default, <workload>))` or `None`. NEVER derived from a workload spec — the
/// authorization is the node's own config + control-plane records, so a tenant PUT spec (even a
/// crafted DB-shaped one) can never make itself the claimant (a tenant cannot register a workload
/// under the reserved `default` project, nor mint a `default`-scoped managed credential).
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
pub async fn legacy_data_volume_claimant(
    databases: &std::collections::BTreeMap<String, crate::config::ExternalDatabaseConfig>,
    deploy: &DeployStore,
    creds: &ManagedSqlCredentials,
) -> Option<(String, String)> {
    use boatramp_core::project::DEFAULT_PROJECT;
    use boatramp_storage::tenant_provision::DERIVED_MANAGED_DB_PREFIX;

    // (1) Explicit operator designation — the override wins.
    let designated: Vec<&str> = databases
        .values()
        .filter(|db| db.adopt_legacy_data_volume && db.is_managed_credential())
        .filter_map(|db| db.compute.as_deref().filter(|c| !c.is_empty()))
        .collect();
    if designated.len() == 1 {
        return Some((DEFAULT_PROJECT.to_string(), designated[0].to_string()));
    }
    if designated.len() >= 2 {
        tracing::error!(
            designated = ?designated,
            "managed sql: `adopt_legacy_data_volume` is set on MORE THAN ONE databases binding; \
             the legacy shared `data` volume owner is ambiguous — refusing (fail closed). Set the \
             flag on exactly ONE binding."
        );
        return None;
    }

    // (2) Node-default (turnkey) managed pg, from node-trusted control-plane state.
    match deploy.list_compute_workloads(ProjectRef::DEFAULT).await {
        Ok(workloads) => {
            let mut node_default: Vec<String> = Vec::new();
            for wl in &workloads {
                // A derived/applied db (`bramp-db-<digest>`, e.g. a declared `control` DB) is NEVER
                // the turnkey default — skip it so it cannot adopt the node-default pg's cluster.
                if wl.name.starts_with(DERIVED_MANAGED_DB_PREFIX) {
                    continue;
                }
                // Node-minted managed credential = this `default`-project workload is a managed DB
                // boatramp provisioned (a tenant cannot mint one, nor deploy under `default`).
                if creds
                    .is_sealed(DEFAULT_PROJECT, &wl.name)
                    .await
                    .unwrap_or(false)
                {
                    node_default.push(wl.name.clone());
                }
            }
            if node_default.len() == 1 {
                return Some((DEFAULT_PROJECT.to_string(), node_default.remove(0)));
            }
            if node_default.len() >= 2 {
                tracing::error!(
                    workloads = ?node_default,
                    "managed sql: more than one node-default managed workload under the reserved \
                     `default` project; the legacy `data` owner is ambiguous — refusing (fail \
                     closed). Designate the owner with `adopt_legacy_data_volume`."
                );
                return None;
            }
        }
        Err(e) => tracing::warn!(
            error = %e,
            "managed sql: could not enumerate `default`-project compute workloads for the legacy \
             `data` claimant; falling back to the node-static config"
        ),
    }

    // (3) Fallback: exactly one node-static managed binding.
    let managed: Vec<&str> = databases
        .values()
        .filter(|db| db.is_managed_credential())
        .filter_map(|db| db.compute.as_deref().filter(|c| !c.is_empty()))
        .collect();
    if managed.len() == 1 {
        return Some((DEFAULT_PROJECT.to_string(), managed[0].to_string()));
    }
    if managed.len() >= 2 {
        tracing::warn!(
            workloads = ?managed,
            "managed sql: {} co-located managed databases shared the legacy `data` volume and none \
             is designated via `adopt_legacy_data_volume`; they fail closed at launch (data left \
             untouched) until the owner is designated.",
            managed.len()
        );
    }
    None
}

/// **F4 — node-side bulk migration of managed-tenant legacy volume directories.** Computes the
/// node-TRUSTED authorized `(project, workload, volume_name)` set (from the node's own config +
/// control-plane records, NEVER a workload spec) and asks each compute backend to migrate those
/// legacy flat dirs into the per-`(project, workload)` scoped layout BEFORE the reconcile launches
/// anything — so a node-provisioned managed tenant never hits the launch-time fail-closed on
/// upgrade. The authorized set is:
///  * the legacy `data` cluster for the node-trusted `data_claimant` (the node-default pg, or an
///    operator designation), and
///  * every non-`default`-project managed `Single` tenant the node minted a sealed credential for
///    (its legacy flat dir is named after its own globally-unique `<compute>-<ident>` workload).
///
/// The migration itself is the backend's atomic, refuse-on-exist rename (bytes + ownership
/// preserved); this function only decides WHICH dirs are authorized. Best-effort + idempotent.
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
pub async fn migrate_managed_tenant_legacy_volumes(
    deploy: &DeployStore,
    creds: &ManagedSqlCredentials,
    data_claimant: &Option<(String, String)>,
    backends: &boatramp_core::compute::BackendRegistry,
) {
    let authorized = authorized_legacy_migrations(deploy, creds, data_claimant).await;
    if authorized.is_empty() {
        return;
    }
    for backend in backends.values() {
        backend.migrate_legacy_volumes(&authorized).await;
    }
}

/// The node-TRUSTED set of `(project, workload, volume_name)` legacy dirs authorized for F4
/// migration. Split out from [`migrate_managed_tenant_legacy_volumes`] so the enumerate→authorize
/// decision is host-unit-testable without a compute backend. NEVER reads a workload spec: the
/// legacy `data` cluster is authorized only for the node-trusted `data_claimant`, and a non-default
/// managed `Single` tenant only when the node minted its sealed credential (`is_sealed`) — so a
/// tenant PUT workload (no node-minted credential) is never authorized to move a node-global dir.
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
pub async fn authorized_legacy_migrations(
    deploy: &DeployStore,
    creds: &ManagedSqlCredentials,
    data_claimant: &Option<(String, String)>,
) -> Vec<(String, String, String)> {
    use boatramp_core::project::DEFAULT_PROJECT;
    let mut authorized: Vec<(String, String, String)> = Vec::new();
    // The legacy bare `data` cluster → the node-trusted claimant (node-default pg / designation).
    if let Some((project, workload)) = data_claimant {
        authorized.push((project.clone(), workload.clone(), "data".to_string()));
    }
    // Non-`default` managed `Single` tenants: each node-minted (sealed) workload owns the legacy
    // flat dir named after itself (`managed_volume_name` returns the workload name for a non-default
    // Single). `default`-project rows are the `data` case (handled above).
    match deploy.list_compute_workloads_all().await {
        Ok(listing) => {
            // A held (undecodable) workload is not migrated here; the launch-time adoption
            // remains its backstop once the record is readable again.
            for (project, wl) in listing.rows {
                if project == DEFAULT_PROJECT {
                    continue;
                }
                if creds.is_sealed(&project, &wl.name).await.unwrap_or(false) {
                    authorized.push((project, wl.name.clone(), wl.name));
                }
            }
        }
        Err(e) => tracing::warn!(
            error = %e,
            "managed sql: F4 could not enumerate compute workloads for the node-side legacy \
             migration; the launch-time adoption remains the backstop"
        ),
    }
    authorized
}

/// Register the ONE shared server workload for a `Shared` binding: the bare `<compute>`
/// under the reserved default project, non-clobbering (an operator-declared workload
/// wins; a re-run is a no-op). The synthesized spec is the tested `managed_db_spec` with
/// the historical `"data"` volume (a shared server is never per-tenant-volume-isolated).
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
async fn register_shared_server(
    deploy: &DeployStore,
    db: &crate::config::ExternalDatabaseConfig,
    workload: &str,
) {
    use boatramp_core::compute::{
        ComputeWorkload, ManagedDbEngine, PlacementConstraints, managed_db_spec,
    };

    /// 10 GiB — the default managed data-volume size when the config sets none.
    const DEFAULT_VOLUME_MIB: u32 = 10 * 1024;

    let engine = match ExternalSqlKind::parse(&db.kind) {
        Some(ExternalSqlKind::Postgres) => ManagedDbEngine::Postgres,
        Some(ExternalSqlKind::Mysql) => ManagedDbEngine::Mysql,
        None => return,
    };
    // Non-clobbering: only fill an absent workload — an operator-declared one
    // (apply / admin API) always wins, which also makes re-runs idempotent.
    match deploy
        .get_compute_workload(ProjectRef::DEFAULT, workload)
        .await
    {
        Ok(Some(_)) => return,
        Ok(None) => {}
        Err(e) => {
            tracing::warn!(%workload, error = %e, "managed sql: could not check for an existing compute workload; skipping auto-register");
            return;
        }
    }
    let image = db.image.as_deref();
    let mut spec = managed_db_spec(
        engine,
        image,
        db.volume_size_mib.unwrap_or(DEFAULT_VOLUME_MIB),
        db.delta_capture,
    );
    // An operator-set startup grace overrides the engine default the synthesizer picked.
    // Applied identically here and in `provision_single` so the two managed-registration
    // paths build the byte-identical (content-addressed) spec.
    if let Some(grace) = db.startup_grace_secs {
        spec.startup_grace_secs = grace;
    }
    let spec_id = match deploy.put_compute_spec(&spec).await {
        Ok(id) => id,
        Err(e) => {
            tracing::warn!(%workload, error = %e, "managed sql: could not store the auto-registered compute spec");
            return;
        }
    };
    let wl = ComputeWorkload {
        version: 1,
        name: workload.to_string(),
        active: spec_id,
        replicas: 1,
        placement: PlacementConstraints::default(),
        priority: Default::default(),
    };
    match deploy.set_compute_workload(ProjectRef::DEFAULT, &wl).await {
        Ok(()) => tracing::info!(
            %workload,
            image = %image.unwrap_or_else(|| engine.default_image()),
            "managed sql: auto-registered the shared co-located database compute workload"
        ),
        Err(e) => {
            tracing::warn!(%workload, error = %e, "managed sql: could not register the auto-registered compute workload");
        }
    }
}

/// A [`ComputeEndpointResolver`] backed by the control-plane replica state: it
/// lists a workload's **healthy, running** replicas (primary-first by replica
/// index) as `(host, port)`, scoped to a fixed project. Backs the handler's
/// [`ComputeResolvedSqlBackend`](boatramp_storage::sql_compute::ComputeResolvedSqlBackend)
/// so a managed `sql` binding follows its DB workload across restarts.
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
#[cfg_attr(not(feature = "handlers"), allow(dead_code))]
pub struct DeployEndpointResolver {
    deploy: DeployStore,
    project: String,
    gate: EndpointGate,
}

/// The readiness requirement a [`DeployEndpointResolver`] applies on top of
/// `phase == Running && healthy` (v0.45.0 A2). Routing/answerability resolvers gate at a
/// configured [`ReadinessLevel`]; the provisioning + repair connections are **`Ungated`**
/// — the carve-out that must reach a not-yet-`Provisioned` replica, since they are what
/// *produce* `Provisioned` (gating them would deadlock).
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
#[derive(Clone, Copy)]
pub(crate) enum EndpointGate {
    /// Running + healthy only — no readiness requirement (provisioning/repair/probe).
    Ungated,
    /// Running + healthy + readiness at least the given level.
    Readiness(crate::config::ReadinessLevel),
}

#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
impl EndpointGate {
    /// Whether a replica's readiness satisfies this gate (the `phase`/`healthy` check is
    /// applied separately by the resolver).
    fn admits(self, r: &boatramp_core::compute::Readiness) -> bool {
        use crate::config::ReadinessLevel;
        match self {
            Self::Ungated => true,
            Self::Readiness(ReadinessLevel::Provisioned) => r.is_provisioned(),
            Self::Readiness(ReadinessLevel::ServiceReady) => r.is_service_ready(),
        }
    }
}

#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
impl DeployEndpointResolver {
    /// A routing/answerability resolver gating at the strict default (`Provisioned`). Use
    /// [`new_gated`](Self::new_gated) to apply a configured relaxed level, or
    /// [`new_ungated`](Self::new_ungated) for a provisioning/repair connection.
    #[cfg_attr(not(feature = "handlers"), allow(dead_code))]
    pub fn new(deploy: DeployStore, project: impl Into<String>) -> Self {
        Self::new_gated(deploy, project, crate::config::ReadinessLevel::Provisioned)
    }

    /// A routing/answerability resolver gating at `level` (the DB's configured
    /// `readiness_gate` for that surface).
    #[cfg_attr(not(feature = "handlers"), allow(dead_code))]
    pub fn new_gated(
        deploy: DeployStore,
        project: impl Into<String>,
        level: crate::config::ReadinessLevel,
    ) -> Self {
        Self {
            deploy,
            project: project.into(),
            gate: EndpointGate::Readiness(level),
        }
    }

    /// An **ungated** resolver (Running + healthy, no readiness requirement) — the
    /// carve-out for the provisioning + repair connections, which must reach a
    /// not-yet-`Provisioned` replica because they are what make it `Provisioned`.
    #[cfg_attr(not(feature = "handlers"), allow(dead_code))]
    pub fn new_ungated(deploy: DeployStore, project: impl Into<String>) -> Self {
        Self {
            deploy,
            project: project.into(),
            gate: EndpointGate::Ungated,
        }
    }
}

#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
#[async_trait]
impl ComputeEndpointResolver for DeployEndpointResolver {
    async fn endpoints(&self, workload: &str) -> Result<Vec<(String, u16)>, SqlError> {
        let states = self
            .deploy
            .list_replica_states(ProjectRef::new(&self.project), workload)
            .await
            .map_err(SqlError::other)?;
        Ok(states
            .into_iter()
            .filter(|s| {
                s.phase == ReplicaPhase::Running && s.healthy && self.gate.admits(&s.readiness)
            })
            .map(|s| (s.endpoint.host, s.endpoint.port))
            .collect())
    }

    /// Every replica state the control plane holds for `workload` (healthy or not), so
    /// a "no healthy replica" error can honestly say whether replicas exist but none
    /// passed the readiness probe — the reachability/health vs missing-workload split.
    /// Off the hot path (only when `endpoints` came back empty); a store error yields no
    /// diagnostics (the caller then falls back to the plainer message).
    async fn replica_diagnostics(&self, workload: &str) -> Vec<ReplicaDiag> {
        let states = match self
            .deploy
            .list_replica_states(ProjectRef::new(&self.project), workload)
            .await
        {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        states
            .into_iter()
            .map(|s| ReplicaDiag {
                endpoint: format!("{}:{}", s.endpoint.host, s.endpoint.port),
                healthy: s.healthy,
                phase: format!("{:?}", s.phase),
            })
            .collect()
    }
}

/// The node's [`OperatorSql`](boatramp_core::sql::OperatorSql): the operator-facing
/// migration/query capability over the handler `sql` `databases`. For a requested
/// database name it (re)builds the same connection the handler runtime uses — a
/// managed credential resolved + unsealed, or a bring-your-own URL from the
/// environment — and runs the script/query server-side (the credential never leaves
/// the node). Backs `POST /api/sql/{db}/{exec,query}`; admin-gated at the API.
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
pub struct NodeOperatorSql {
    databases: std::collections::BTreeMap<String, crate::config::ExternalDatabaseConfig>,
    kv: Arc<dyn KvStore>,
    envelope: Option<Arc<dyn KeyEnvelope>>,
    deploy: DeployStore,
    /// Injectable source for the config-named `url_env`/`read_url_env`/`migration_url_env`/
    /// `password_env` host-env lookups. Production leaves it [`SystemEnv`](boatramp_core::env::SystemEnv);
    /// a test wires a `MapEnv` via [`with_env_source`](Self::with_env_source) so the DDL-identity /
    /// distinctness checks are exercised without mutating (or racing on) the global process
    /// environment (which is also `unsafe` to mutate in edition 2024).
    env_source: Arc<dyn boatramp_core::env::EnvSource>,
}

#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
impl NodeOperatorSql {
    /// Build over the handler `sql` `databases` config + the credential store. Host-env
    /// (`url_env` etc.) lookups read the real process environment ([`SystemEnv`](boatramp_core::env::SystemEnv)).
    pub fn new(
        databases: std::collections::BTreeMap<String, crate::config::ExternalDatabaseConfig>,
        kv: Arc<dyn KvStore>,
        envelope: Option<Arc<dyn KeyEnvelope>>,
        deploy: DeployStore,
    ) -> Self {
        Self {
            databases,
            kv,
            envelope,
            deploy,
            env_source: Arc::new(boatramp_core::env::SystemEnv),
        }
    }

    /// Replace the host-env source with an injected one (a `MapEnv`) so the
    /// `url_env`/`migration_url_env` reads resolve deterministically without touching the process
    /// environment. Used by tests (unit + the live-gate integration tests); production leaves the
    /// default [`SystemEnv`](boatramp_core::env::SystemEnv).
    #[must_use]
    pub fn with_env_source(mut self, env_source: Arc<dyn boatramp_core::env::EnvSource>) -> Self {
        self.env_source = env_source;
        self
    }

    /// Resolve + connect the SQL backend for database `db` in `project` (managed or
    /// bring-your-own), mirroring the handler runtime's per-database construction. The
    /// operator path (`sql exec/query/ping`) — connects as the configured identity (the
    /// superuser on a Shared server).
    pub(crate) async fn backend_for(
        &self,
        project: &str,
        db: &str,
    ) -> Result<Arc<dyn boatramp_core::sql::SqlBackend>, SqlError> {
        self.connect_for(project, db, false).await
    }

    /// Resolve + connect as the project **owner** role (the schema-migration path). Identical
    /// to [`backend_for`](Self::backend_for) except on a Shared server it connects as the
    /// per-project non-superuser owner role with the sealed owner credential — never the
    /// cluster superuser (see [`owner_target`]).
    pub(crate) async fn owner_backend_for(
        &self,
        project: &str,
        db: &str,
    ) -> Result<Arc<dyn boatramp_core::sql::SqlBackend>, SqlError> {
        self.connect_for(project, db, true).await
    }

    /// The SQL engine of managed database `db` in `project`, if resolvable (for the migration
    /// runner's engine gate). Resolves through the SAME merge point `connect_for`/`ping` use
    /// (node-static config + the per-project deploy-store declaration, daemon-config-wins), so an
    /// APPLIED managed db declared via `boatramp apply` on a turnkey node — EMPTY node-static
    /// `[databases]` — resolves its engine identically to `sql exec/query` (parity with the migrate
    /// path's connection, which already goes through `resolve_binding` via `owner_backend_for`).
    /// A node-static binding resolves exactly as before. Fails closed: a daemon/manifest same-name
    /// conflict is surfaced as an error (never a wrong-db migrate), an unknown name is `None`, and a
    /// non-pg/mysql kind (e.g. libsql) is `None` (the sqlx migration runner does not own it).
    pub(crate) async fn engine_kind(
        &self,
        project: &str,
        db: &str,
    ) -> Result<Option<ExternalSqlKind>, SqlError> {
        let resolved =
            crate::managed_db_declare::resolve_binding(&self.databases, &self.deploy, project, db)
                .await
                .map_err(|e| SqlError::other(e.to_string()))?;
        Ok(resolved.and_then(|cfg| ExternalSqlKind::parse(&cfg.kind)))
    }

    /// Connect as the **MySQL DDL identity** — the owner-role analog for a backend with no
    /// owner/runtime role split. MySQL never mints a separate DDL user at provision (the runtime
    /// user gets `GRANT ALL ON <db>.*`, so it is itself DDL-capable within its schema); running
    /// migration DDL as that runtime tenant identity would violate the surface's core safety
    /// (`DDL runs as a non-runtime identity`). So the DDL identity must be supplied **explicitly**
    /// via `migration_url_env`, and it must be a **distinct login** from the runtime binding. Absent
    /// it — or if it resolves to the same URL, or authenticates as the same **username**, as the
    /// runtime `url_env` — we **refuse** fail-closed rather than run owner-DDL as the runtime user
    /// (there is no owner-role fallback on MySQL). The distinctness invariant is "DDL login ≠ runtime
    /// tenant login," not "different string" ([Security review HIGH-1]) — two equivalent DSNs that
    /// authenticate as the same user are treated as the same identity.
    ///
    /// A **compute-backed managed** MySQL binding (`compute` set, empty `url_env`) is **refused
    /// outright** this release ([Security review HIGH-2]): there is no runtime URL to check the DDL
    /// identity against, and boatramp cannot yet auto-mint a distinct least-privilege DDL grant for a
    /// managed MySQL database — so running migration DDL for it would skip the distinctness barrier.
    ///
    /// The DDL URL is read from the environment (the operator supplies an admin/DDL login DSN,
    /// e.g. a purpose-made `_migrate` grant or an admin account), never from anything a guest
    /// influences. The credential stays on the node (as with every other `sql` connection).
    async fn mysql_ddl_backend_for(
        &self,
        project: &str,
        db: &str,
    ) -> Result<Arc<dyn boatramp_core::sql::SqlBackend>, SqlError> {
        use boatramp_storage::sql_sqlx::{ExternalSqlOptions, connect};
        // Resolve through the SAME merge point `connect_for` uses (node-static config +
        // per-project deploy-store declaration, daemon-config-wins) — so a node-static BYO MySQL
        // binding resolves byte-identically (the distinctness checks below operate on the exact
        // same config), and an APPLIED managed MySQL db on a turnkey node resolves to its
        // compute-backed config here too, where the HIGH-2 guard below refuses it fail-closed with
        // the clear "managed MySQL migration not supported" message rather than an opaque "no
        // database named". Fail-closed: a daemon/manifest conflict is an error, an unknown name is
        // "no database named".
        let resolved =
            crate::managed_db_declare::resolve_binding(&self.databases, &self.deploy, project, db)
                .await
                .map_err(|e| SqlError::other(e.to_string()))?
                .ok_or_else(|| SqlError::other(format!("no database named {db:?}")))?;
        let cfg = &resolved;

        // [Security review HIGH-2] A **compute-backed managed** MySQL binding (`compute` set, no
        // runtime `url_env`) gets NO distinctness enforcement in the block below (there is no
        // runtime URL to compare against), and boatramp cannot yet auto-mint a distinct
        // least-privilege DDL identity for a managed MySQL database. Rather than run migration DDL
        // as an under-checked identity, refuse it fail-closed this release. (Auto-minting a
        // `<db>_migrate` grant is a documented follow-up.)
        let compute_backed = cfg.compute.as_deref().is_some_and(|c| !c.is_empty());
        if compute_backed && cfg.url_env.is_empty() {
            return Err(SqlError::other(format!(
                "database {db:?}: compute-backed managed MySQL migration is not supported this \
                 release: boatramp cannot yet auto-derive a distinct least-privilege DDL identity \
                 for a managed MySQL database; use an external MySQL binding with a distinct \
                 `migration_url_env`, or await the auto-minted DDL-grant follow-up"
            )));
        }

        let migration_var = cfg
            .migration_url_env
            .as_deref()
            .filter(|v| !v.is_empty())
            .ok_or_else(|| {
                SqlError::other(format!(
                    "database {db:?}: MySQL schema migrations require a distinct DDL identity — set \
                     `migration_url_env` to an admin/DDL connection URL that is NOT the runtime \
                     `user`/`url_env` (MySQL has no owner/runtime role split; running DDL as the \
                     runtime tenant user is refused fail-closed)"
                ))
            })?;
        let ddl_url = self.env_source.get(migration_var).ok_or_else(|| {
            SqlError::other(format!(
                "env var {migration_var} (migration/DDL url for {db:?}) is unset"
            ))
        })?;

        // Fail closed if the DDL URL is the SAME identity as the runtime binding. For a
        // bring-your-own-URL binding the runtime identity IS `url_env` (a compute-backed managed
        // binding was already refused above). The invariant is "DDL login ≠ runtime tenant login,"
        // NOT "different string" ([Security review HIGH-1]) — so parse both DSNs and refuse when the
        // **username** matches (two equivalent DSNs like `…/db` vs `…/db?charset=utf8` authenticate
        // as the same user). The byte-equality check is kept as an additional cheap catch; a DSN
        // that won't parse falls back to it (fail-closed on the strictest available signal).
        if !cfg.url_env.is_empty()
            && let Some(runtime_url) = self.env_source.get(&cfg.url_env)
        {
            if runtime_url == ddl_url {
                return Err(SqlError::other(format!(
                    "database {db:?}: `migration_url_env` resolves to the SAME connection as the \
                         runtime `url_env` — the MySQL DDL identity must be distinct from the runtime \
                         user (refused fail-closed)"
                )));
            }
            // The username-distinctness parse needs sqlx's MySQL DSN parser (the `sql-mysql`
            // feature). A MySQL binding can only actually connect under that feature anyway (the
            // `connect(Mysql, …)` below refuses without it), so a `sql-postgres`-only build keeps
            // just the byte-equality catch above — it can never run MySQL DDL regardless.
            #[cfg(feature = "sql-mysql")]
            {
                let ddl_user = boatramp_storage::sql_sqlx::mysql_dsn_username(&ddl_url);
                let runtime_user = boatramp_storage::sql_sqlx::mysql_dsn_username(&runtime_url);
                if let (Some(ddl_user), Some(runtime_user)) = (&ddl_user, &runtime_user)
                    && ddl_user == runtime_user
                {
                    return Err(SqlError::other(format!(
                        "database {db:?}: `migration_url_env` authenticates as the SAME \
                                 MySQL user ({ddl_user:?}) as the runtime `url_env` — the DDL login \
                                 must be a DISTINCT identity from the runtime tenant login (refused \
                                 fail-closed)"
                    )));
                }
            }
        }

        let timeout = cfg.connect_timeout_secs.map(std::time::Duration::from_secs);
        let opts = ExternalSqlOptions::new(ddl_url)
            .with_max_connections(cfg.pool_max)
            // The DDL connection must be writable — never inherit the binding's `read_only`.
            .read_only(false)
            .with_connect_timeout(timeout);
        connect(ExternalSqlKind::Mysql, &opts)
    }

    /// Shared body of [`backend_for`](Self::backend_for) / [`owner_backend_for`](Self::owner_backend_for):
    /// `owner` selects [`owner_target`] (the non-superuser owner role) over [`operator_target`]
    /// (the configured/superuser identity) for the compute-backed case.
    async fn connect_for(
        &self,
        project: &str,
        db: &str,
        owner: bool,
    ) -> Result<Arc<dyn boatramp_core::sql::SqlBackend>, SqlError> {
        use boatramp_storage::sql_compute::ComputeResolvedSqlBackend;
        use boatramp_storage::sql_sqlx::{ExternalSqlOptions, connect};
        // Defense-in-depth: the API path param + CLI `--db` are validated before they
        // reach here, but this is the single lookup choke point for every operator
        // SQL / migration caller, so re-run the one canonical validator (`database`)
        // to fail closed on any db name that is not a safe URL path segment.
        boatramp_core::project::validate_resource_name("database", db)
            .map_err(|err| SqlError::other(err.to_string()))?;
        // Resolve the live binding through the SAME merge point the declare capability uses
        // (node-static config + the per-project deploy-store declaration, daemon-config-wins).
        // A node-static binding resolves exactly as before; an APPLIED (deploy-store) managed db
        // declared via `boatramp apply` on a turnkey node — with EMPTY node-static `[databases]` —
        // now also resolves here, so `sql exec/query` reaches it (parity with the server-init
        // credential path). Fails closed: a daemon/manifest same-name conflict is an error, and an
        // unknown name is "no database named".
        let resolved =
            crate::managed_db_declare::resolve_binding(&self.databases, &self.deploy, project, db)
                .await
                .map_err(|e| SqlError::other(e.to_string()))?
                .ok_or_else(|| SqlError::other(format!("no database named {db:?}")))?;
        let cfg = &resolved;
        let kind = ExternalSqlKind::parse(&cfg.kind).ok_or_else(|| {
            SqlError::other(format!("database {db:?}: unknown engine {:?}", cfg.kind))
        })?;
        let timeout = cfg.connect_timeout_secs.map(std::time::Duration::from_secs);
        if cfg.compute.as_deref().is_some_and(|c| !c.is_empty()) {
            // Managed or brought-credential compute-backed database. Every compute-backed
            // binding is **per-tenant**, so derive the tenant the SAME way the resolver
            // does — otherwise operator `sql exec/query` would target the tenant-blind
            // bare `<compute>`/`default` (Bug 2's operator arm) and reach the wrong DB.
            let target = if owner {
                owner_target(cfg, project, db)?
            } else {
                operator_target(cfg, project, db)?
            };

            // The password source: an operator-supplied `password_env` (brought
            // credential) reads the env var as before; a managed credential is unsealed
            // under EXACTLY the key the provisioner/resolver used for this tenant.
            let password = match cfg.password_env.as_deref().filter(|v| !v.is_empty()) {
                Some(var) => self
                    .env_source
                    .get(var)
                    .ok_or_else(|| SqlError::other(format!("env var {var} (password) is unset")))?,
                None => {
                    let envelope = self.envelope.clone().ok_or_else(|| {
                        SqlError::other(format!(
                            "managed database {db:?} needs a [secrets] envelope to unseal its credential"
                        ))
                    })?;
                    ManagedSqlCredentials::new(self.kv.clone(), envelope)
                        .read(&target.cred_project, &target.cred_workload)
                        .await
                        .map_err(SqlError::other)?
                }
            };

            // Operator connection (sql exec / query / migrate) — gate at the DB's
            // configured `migration` readiness level (default `Provisioned`).
            let resolver = Arc::new(DeployEndpointResolver::new_gated(
                self.deploy.clone(),
                target.endpoint_project,
                cfg.readiness_gate.migration,
            ));
            Ok(Arc::new(ComputeResolvedSqlBackend::new(
                resolver,
                target.workload,
                kind,
                target.database,
                target.user,
                password,
                cfg.pool_max,
                cfg.read_only,
                timeout,
            )))
        } else {
            // Bring-your-own URL (a secret named indirectly by an env var).
            let url = self.env_source.get(&cfg.url_env).ok_or_else(|| {
                SqlError::other(format!("env var {} (url) is unset", cfg.url_env))
            })?;
            let read_url = match &cfg.read_url_env {
                Some(var) => Some(self.env_source.get(var).ok_or_else(|| {
                    SqlError::other(format!("env var {var} (read url) is unset"))
                })?),
                None => None,
            };
            let opts = ExternalSqlOptions::new(url)
                .with_read_url(read_url)
                .with_max_connections(cfg.pool_max)
                .read_only(cfg.read_only)
                .with_connect_timeout(timeout);
            connect(kind, &opts)
        }
    }
}

/// The tenant-resolved connection target for operator SQL against a compute-backed
/// managed binding — the SAME derivation the per-tenant resolver
/// (`NodeTenantSqlResolver::build_backend`) uses, so `sql exec/query` reaches the
/// tenant's OWN database + credential rather than the tenant-blind bare
/// `<compute>`/`default`. Pure (no IO), so the derivation is unit-testable.
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
#[derive(Debug)]
pub(crate) struct OperatorTarget {
    /// The compute workload backing the connection (per-tenant for Single).
    pub workload: String,
    /// The physical database to connect to (the tenant's DB).
    pub database: String,
    /// The role/user to connect as.
    pub user: String,
    /// The project scope the workload's replica endpoints live under.
    pub endpoint_project: String,
    /// The `<project>` segment of the sealed credential's KV key.
    pub cred_project: String,
    /// The `<workload>` segment of the sealed credential's KV key.
    pub cred_workload: String,
}

/// Derive the operator-SQL connection target for a compute-backed managed binding.
///
/// Operator SQL is **project-level** (there is no site in a `POST /api/sql/{db}/...`
/// request), so the tenant is the project: `tenant_key(scope, project, "")`. A
/// **site-scoped** managed DB has no single database at the project level, so this
/// fails with a clear error rather than silently targeting the wrong (e.g. default) DB.
///
/// - **Single** — target the per-tenant workload `<compute>-<ident>` (bare `<compute>`
///   for the default tenant), connect as the configured `user` to `names.database`,
///   credential keyed by the workload's own `(single_credential_project, workload)`.
/// - **Shared** — target the shared `<compute>` server, connect as the configured
///   `user` (the server superuser, so an operator migration can touch any tenant's DB)
///   to `names.database`, credential = the superuser's under `(DEFAULT_PROJECT,
///   <compute>)`, never a per-tenant key.
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
pub(crate) fn operator_target(
    cfg: &crate::config::ExternalDatabaseConfig,
    project: &str,
    db: &str,
) -> Result<OperatorTarget, SqlError> {
    use crate::config::{TenantIsolation, TenantScope};
    use crate::tenant_sql::{single_credential_project, tenant_key, tenant_names};
    use boatramp_core::project::DEFAULT_PROJECT;

    let compute = cfg
        .compute
        .as_deref()
        .filter(|c| !c.is_empty())
        .ok_or_else(|| SqlError::other(format!("database {db:?}: not compute-backed")))?;
    let database = cfg.database.as_deref().unwrap_or_default();
    let user = cfg.user.as_deref().unwrap_or_default();

    if matches!(cfg.tenant_scope, TenantScope::Site) {
        return Err(SqlError::other(format!(
            "database {db:?} is a site-scoped managed database; operator sql exec/query is \
             project-level and cannot target a specific site's database"
        )));
    }

    let (tenant_ident_raw, is_default) = tenant_key(cfg.tenant_scope, project, "");
    let names = tenant_names(cfg.tenant, compute, database, &tenant_ident_raw, is_default);

    let (cred_project, cred_workload) = match cfg.tenant {
        TenantIsolation::Single => (
            single_credential_project(project, is_default),
            names.workload.clone(),
        ),
        // Shared: the superuser credential, under the reserved default project + the
        // bare `<compute>` (exactly the server-init key), never a per-tenant key.
        TenantIsolation::Shared => (DEFAULT_PROJECT.to_string(), compute.to_string()),
    };
    let endpoint_project = match cfg.tenant {
        TenantIsolation::Single if !is_default => project.to_string(),
        _ => DEFAULT_PROJECT.to_string(),
    };

    Ok(OperatorTarget {
        workload: names.workload,
        database: names.database,
        user: user.to_string(),
        endpoint_project,
        cred_project,
        cred_workload,
    })
}

/// Derive the connection target for a **schema migration** against a compute-backed managed
/// binding — identical to [`operator_target`] EXCEPT, on a multi-tenant **Shared** server, it
/// connects as the per-project non-superuser **owner role** with the sealed owner credential,
/// NOT the cluster superuser. This is the whole point of the owner-gated migration surface: DDL
/// runs bounded to project-owner authority (Postgres denies the owner role cross-database /
/// role-escalation / `COPY … TO PROGRAM` by privilege), never as a cluster superuser.
///
/// - **Shared, real tenant** — user = `names.owner_role`, credential keyed by
///   `(project, owner_credential_workload_key(<compute>, <ident>))` (the sealed owner password
///   minted at provision). This is the security-critical deviation from `operator_target`.
/// - **Shared, default tenant** / **Single** / **bring-your-own** — identical to `operator_target`
///   (the configured user is already the DB owner and is `<= project-owner`: a single-tenant
///   install's own user, a per-workload Single user, or the operator's own external credential).
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
pub(crate) fn owner_target(
    cfg: &crate::config::ExternalDatabaseConfig,
    project: &str,
    db: &str,
) -> Result<OperatorTarget, SqlError> {
    use crate::config::{TenantIsolation, TenantScope};
    use crate::tenant_sql::{owner_credential_workload_key, tenant_key, tenant_names};

    // Start from the operator derivation, then override the identity/credential for the one case
    // that must NOT be the superuser: a real tenant on a Shared server.
    let mut target = operator_target(cfg, project, db)?;

    if matches!(cfg.tenant, TenantIsolation::Shared)
        && !matches!(cfg.tenant_scope, TenantScope::Site)
    {
        let compute = cfg.compute.as_deref().unwrap_or_default();
        let database = cfg.database.as_deref().unwrap_or_default();
        let (tenant_ident_raw, is_default) = tenant_key(cfg.tenant_scope, project, "");
        if !is_default {
            let names = tenant_names(cfg.tenant, compute, database, &tenant_ident_raw, is_default);
            let ident = boatramp_storage::tenant_provision::sanitize_ident(&tenant_ident_raw);
            target.user = names.owner_role;
            target.cred_project = project.to_string();
            target.cred_workload = owner_credential_workload_key(compute, &ident);
        }
    }
    Ok(target)
}

#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
#[async_trait]
impl boatramp_core::sql::OperatorSql for NodeOperatorSql {
    async fn exec_script(&self, project: &str, db: &str, script: &str) -> Result<(), SqlError> {
        self.backend_for(project, db)
            .await?
            .run_script(script)
            .await
    }

    async fn query(
        &self,
        project: &str,
        db: &str,
        sql: &str,
    ) -> Result<boatramp_core::sql::SqlRows, SqlError> {
        self.backend_for(project, db).await?.run_query(sql).await
    }

    async fn ping(
        &self,
        project: &str,
        db: &str,
    ) -> Result<Vec<boatramp_core::sql::SqlPingReplica>, SqlError> {
        use boatramp_core::sql::SqlPingReplica;
        use std::time::Duration;
        // Defense-in-depth, matching `connect_for`: re-run the canonical `database`
        // validator so a name that is not a safe URL path segment fails closed here too
        // (not only at the HTTP ingress) and can never reshape the deploy-store key.
        boatramp_core::project::validate_resource_name("database", db)
            .map_err(|err| SqlError::other(err.to_string()))?;
        // Same merge point as `connect_for` — a node-static binding or an APPLIED
        // (deploy-store) managed db, daemon-config-wins / fail-closed.
        let resolved =
            crate::managed_db_declare::resolve_binding(&self.databases, &self.deploy, project, db)
                .await
                .map_err(|e| SqlError::other(e.to_string()))?
                .ok_or_else(|| SqlError::other(format!("no database named {db:?}")))?;
        let cfg = &resolved;
        // A bring-your-own-URL binding isn't compute-backed, so there is no replica
        // fleet to probe — ping is for managed co-located databases.
        if cfg.compute.as_deref().is_none_or(str::is_empty) {
            return Err(SqlError::other(format!(
                "database {db:?} is not compute-backed; `sql ping` probes managed co-located \
                 replicas only"
            )));
        }
        // Derive the tenant's workload + endpoint project EXACTLY as `backend_for` does,
        // then read ALL replicas (healthy or not) from the resolver — bypassing the
        // healthy filter that `query` would hit — and actively TCP-probe each.
        let target = operator_target(cfg, project, db)?;
        // UNGATED: ping is a diagnostic that reports ALL replicas (it uses
        // `replica_diagnostics`, not the gated `endpoints`); the gate is irrelevant here.
        let resolver =
            DeployEndpointResolver::new_ungated(self.deploy.clone(), target.endpoint_project);
        let diags = resolver.replica_diagnostics(&target.workload).await;
        let mut out = Vec::with_capacity(diags.len());
        for d in diags {
            let reachable = match d.endpoint.parse::<std::net::SocketAddr>() {
                Ok(addr) => matches!(
                    tokio::time::timeout(
                        Duration::from_secs(2),
                        tokio::net::TcpStream::connect(addr),
                    )
                    .await,
                    Ok(Ok(_))
                ),
                // An unparsable endpoint can't be probed — report it as unreachable.
                Err(_) => false,
            };
            out.push(SqlPingReplica {
                endpoint: d.endpoint,
                healthy: d.healthy,
                phase: d.phase,
                tcp_reachable: reachable,
            });
        }
        Ok(out)
    }

    async fn readiness(
        &self,
        project: &str,
        db: &str,
    ) -> Result<boatramp_core::sql::SqlReadiness, SqlError> {
        use boatramp_core::sql::SqlReadiness;
        // Defense-in-depth, matching `ping`/`connect_for`.
        boatramp_core::project::validate_resource_name("database", db)
            .map_err(|err| SqlError::other(err.to_string()))?;
        // Same merge point as `ping` — a node-static binding or an APPLIED (deploy-store)
        // managed db, daemon-config-wins / fail-closed (PLAN-managed-dependency-readiness
        // WS4: ONE readiness surface regardless of which config path declared the binding).
        let resolved =
            crate::managed_db_declare::resolve_binding(&self.databases, &self.deploy, project, db)
                .await
                .map_err(|e| SqlError::other(e.to_string()))?
                .ok_or_else(|| SqlError::other(format!("no database named {db:?}")))?;
        let cfg = &resolved;
        // A bring-your-own-URL binding isn't compute-backed: WS2 never hard-gates it
        // (per-DB resilience), so there is no replica fleet to reduce a readiness verdict
        // from.
        if cfg.compute.as_deref().is_none_or(str::is_empty) {
            return Ok(SqlReadiness::NotManaged);
        }
        // Derive the tenant's workload + endpoint project EXACTLY as `ping`/`backend_for`
        // do, then read the SAME stored replica states the reconcile loop's readiness pass
        // (and `db status`) maintain — no live connection, no query.
        let target = operator_target(cfg, project, db)?;
        let pref = boatramp_core::project::ProjectRef::new(&target.endpoint_project);
        let states = self
            .deploy
            .list_replica_states(pref, &target.workload)
            .await
            .map_err(|e| SqlError::other(e.to_string()))?;
        Ok(SqlReadiness::Managed(
            boatramp_core::compute::reduce_readiness(&states),
        ))
    }

    async fn dependents_of_workload(
        &self,
        project: &str,
        workload: &str,
    ) -> Result<Vec<String>, SqlError> {
        use std::collections::BTreeSet;
        // Every binding NAME this project could resolve: the node-static config keys, plus
        // whatever it declared through the manifest front door. `resolve_binding` below is
        // still the single merge choke point for resolving each one — this is just the
        // candidate set to walk.
        let mut names: BTreeSet<String> = self.databases.keys().cloned().collect();
        let declared = self
            .deploy
            .list_project_databases(boatramp_core::project::ProjectRef::new(project))
            .await
            .map_err(|e| SqlError::other(e.to_string()))?;
        names.extend(declared.into_iter().map(|d| d.name));

        let mut out = Vec::new();
        for name in names {
            // Best-effort: a per-entry resolution conflict/error (e.g. a stale declared name
            // the daemon config now shadows) never blocks the drain decision for the OTHER
            // bindings — it only excludes this one name from the dependents list.
            let Ok(Some(cfg)) = crate::managed_db_declare::resolve_binding(
                &self.databases,
                &self.deploy,
                project,
                &name,
            )
            .await
            else {
                continue;
            };
            // A bring-your-own URL is never backed by a compute workload — never a dependent
            // of one.
            if cfg.compute.as_deref().is_none_or(str::is_empty) {
                continue;
            }
            // Derive the ACTUAL resolved workload for this (project, name) exactly as a live
            // request would (`build_backend`/`operator_target`) — for `Single` tenancy this is
            // the per-tenant-derived name, not the bare config value, so a bare string compare
            // against `cfg.compute` would miss it.
            if let Ok(target) = operator_target(&cfg, project, &name)
                && target.workload == workload
            {
                out.push(name);
            }
        }
        Ok(out)
    }
}

/// The schema-migration runner (Postgres + MySQL). Owns the ordered `schema_migrations` ledger and
/// applies the pending suffix of a step set, once each, connecting as a **DDL identity distinct from
/// the runtime user** for the ledger + `sql` steps:
///
/// - **Postgres** — the per-project non-superuser **owner** role (via
///   [`NodeOperatorSql::owner_backend_for`]); transactional DDL, so a `sql` step + its ledger row
///   commit atomically. `extension` steps run the allowlist-gated, host-templated `CREATE EXTENSION`
///   via the superuser ([`NodeOperatorSql::backend_for`]).
/// - **MySQL** — an operator-supplied DDL login (`migration_url_env`, via
///   [`NodeOperatorSql::mysql_ddl_backend_for`]), refused fail-closed if absent or identical to the
///   runtime identity (no owner/runtime role split to fall back on). MySQL **implicitly commits per
///   DDL statement**, so a `sql` step is NOT atomic: the DDL runs first, then the ledger row is
///   recorded, and a mid-step failure is reported as a **partially-applied** step (never claimed
///   atomic). The `extension` step kind is **refused** on MySQL (no `CREATE EXTENSION`).
///
/// boatramp owns ordering/idempotency; the caller supplies the ordered steps. `Project·Admin`-gated
/// at the API.
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
pub struct NodeMigrationRunner {
    op: Arc<NodeOperatorSql>,
    /// The operator's trusted-extension allowlist — the ONLY extensions an `Extension` step may
    /// enable (a name not here is refused fail-closed).
    trusted_extensions: std::collections::BTreeSet<String>,
}

/// The host-owned schema (Postgres) / database (MySQL) holding the migration ledger.
///
/// - **Postgres** — a SCHEMA `boatramp_migrations` inside the tenant database, owner-role-owned and
///   NOT in `public`, so the runtime tenant role (which only gets DML on `public` via
///   `grant_app_role_ddl`) has no access: the ledger is append-only from the app's perspective by
///   schema isolation.
/// - **MySQL** — a separate DATABASE `boatramp_migrations` (MySQL has no schema-within-database
///   namespace), created + owned by the DDL identity. The append-only-by-isolation property holds
///   for the **runtime tenant user** only: it was granted `GRANT … ON <its-db>.*`, so it has NO
///   privilege on the `boatramp_migrations` database at all. It does **NOT** hold for the DDL/root
///   login the migrate path (and the guest `migrate-ddl` seam) uses — that identity reaches
///   `boatramp_migrations` fully (it created + owns it), so on MySQL the S3 ledger-schema guard
///   ([`mentions_ledger_schema`], which refuses any step touching `boatramp_migrations`) is the
///   **sole** barrier protecting the ledger from the DDL identity, not belt-and-braces with the
///   grant isolation (which only fences the runtime user).
/// - **SQLite/libsql** — SQLite has no schema namespace at all; the ledger is a single table named
///   `boatramp_migrations_schema_migrations` in the tenant's own database file (see
///   [`libsql_ledger`]). Isolation is by the file boundary + the same S3/S4 word-scan guards.
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql", feature = "migrate"))]
const LEDGER_SCHEMA: &str = "boatramp_migrations";
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql", feature = "migrate"))]
const LEDGER_TABLE: &str = "schema_migrations";

/// Quote a SQL string literal (single-quoted, doubling embedded `'`). The ledger id/hash reaching
/// this are already validated ([`valid_migration_id`]) / hex, but we quote defensively so no value
/// can break out of its literal in the host-built ledger INSERT.
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql", feature = "migrate"))]
fn sql_quote_literal(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// A migration id is restricted to `[A-Za-z0-9._-]+` (non-empty) — defensive belt beside the
/// literal-quoting, and it keeps ledger ids clean/greppable. Anything else is refused fail-closed.
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql", feature = "migrate"))]
fn valid_migration_id(id: &str) -> bool {
    !id.is_empty()
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// Whether `script` contains a `CREATE EXTENSION` statement. Raw `sql` steps are refused if so —
/// extensions must go through an allowlist-gated `Extension` step. (A UX/allowlist-consistency guard;
/// the security boundary is that the owner role is non-superuser and so cannot create an UNtrusted
/// extension regardless.) Delegates to the comment-/casing-immune tokenizer ([Security review
/// HIGH-1]: a byte scan is evadable via `CREATE/**/EXTENSION`; the tokenizer strips comments and
/// fails closed on an unlexable script).
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
fn mentions_create_extension(script: &str, kind: ExternalSqlKind) -> bool {
    boatramp_core::sql::script_has_create_extension_in(script, guard_dialect(kind))
}

/// The [`boatramp_core::sql::GuardDialect`] for a managed engine — so a raw `sql` step is tokenized
/// under the ENGINE's own comment/quote rules (MySQL `#` line comments + backtick identifiers),
/// closing an engine-specific evasion the generic lexer wouldn't catch.
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
fn guard_dialect(kind: ExternalSqlKind) -> boatramp_core::sql::GuardDialect {
    match kind {
        ExternalSqlKind::Mysql => boatramp_core::sql::GuardDialect::Mysql,
        ExternalSqlKind::Postgres => boatramp_core::sql::GuardDialect::Postgres,
    }
}

/// Whether `script` issues its own transaction control (`BEGIN`/`START`/`COMMIT`/`END`/`ROLLBACK`/
/// `ABORT`/`SAVEPOINT`/`RELEASE`). A transactional (`!no_transaction`) step is wrapped by the runner
/// in `BEGIN;…;<ledger-insert>;COMMIT;`, so an author's own `COMMIT`/`ROLLBACK` would desync that
/// wrapper (a `ROLLBACK` reverts the DDL but the ledger INSERT then auto-commits, recording a step
/// that didn't apply). Reject it fail-closed so the ledger can never diverge from applied state; an
/// author that genuinely needs its own transaction control uses a `no_transaction` step.
///
/// Delegates to the SQL **tokenizer** ([Security review HIGH-1/HIGH-2]): the earlier byte scan was
/// comment-evadable (`COMMIT-- x`, `/*c*/BEGIN`), missed `ABORT`/`SAVEPOINT`/`RELEASE`, and
/// false-positived on `CASE … END` and PL/pgSQL `$$ BEGIN … END $$` bodies. The tokenizer is
/// comment-/casing-/string-immune, CASE-aware, and fails closed on an unlexable script.
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
fn mentions_txn_control(script: &str, kind: ExternalSqlKind) -> bool {
    boatramp_core::sql::script_has_txn_control_in(script, guard_dialect(kind))
}

/// Whether `script` references the host-owned migration-ledger schema (`boatramp_migrations`). The
/// owner role OWNS that schema, so an unguarded `migrate::exec` from a function step could rewrite
/// prefix-consistency/immutability history. Refused fail-closed (Security S3). Uses the tokenizer so
/// a reference can't be hidden in a comment ([Security review HIGH-1]) and a string literal
/// mentioning the name is not a false positive; matches the schema as a whole word token (quoted or
/// not). Belt-and-braces beside the schema isolation (the runtime tenant role has no grant on it at
/// all); this stops the OWNER-role path a function step runs on.
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
fn mentions_ledger_schema(script: &str, kind: ExternalSqlKind) -> bool {
    boatramp_core::sql::script_references_word_in(script, LEDGER_SCHEMA, guard_dialect(kind))
}

/// The host-mediated owner-role DDL seam backing the guest `migrate-ddl` capability of a `function`
/// step (Security S5). Holds the orchestrator-owned OWNER-role backend for one `(project, db)`; the
/// guest never holds the credential. Each call enforces the ledger-schema (S3) + transaction-control
/// (S4) guards host-side before touching the wire, then auto-commits via `run_script`/`run_query`.
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
pub(crate) struct OwnerDdl {
    owner: Arc<dyn boatramp_core::sql::SqlBackend>,
    /// The target engine — selects the dialect-aware guard tokenizer (MySQL `#` comments +
    /// backticks) so an engine-specific evasion can't slip a guarded construct past.
    kind: ExternalSqlKind,
}

#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
impl OwnerDdl {
    /// Guard a guest-supplied script/query: refuse a ledger-schema reference (S3) or its own
    /// transaction control (S4) before it reaches the owner connection. Tokenized under the target
    /// engine's dialect. On MySQL, transaction control is doubly meaningful: DDL implicitly commits,
    /// so a guest `BEGIN` would not even bound the following statements — refusing it keeps the
    /// per-statement auto-commit contract explicit and identical across engines.
    fn guard(&self, script: &str) -> Result<(), MigrateDdlError> {
        if mentions_ledger_schema(script, self.kind) {
            return Err(MigrateDdlError::LedgerProtected);
        }
        if mentions_txn_control(script, self.kind) {
            return Err(MigrateDdlError::TxnControl);
        }
        Ok(())
    }
}

#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
#[async_trait]
impl MigrateDdl for OwnerDdl {
    async fn exec(&self, script: &str) -> Result<(), MigrateDdlError> {
        self.guard(script)?;
        self.owner
            .run_script(script)
            .await
            .map_err(|e| MigrateDdlError::Sql(sanitize_migration_error(&e.to_string())))
    }

    async fn exec_batch(&self, scripts: Vec<String>) -> Result<(), MigrateDdlError> {
        for script in &scripts {
            self.exec(script).await?;
        }
        Ok(())
    }

    async fn query(&self, sql: &str) -> Result<boatramp_core::sql::SqlRows, MigrateDdlError> {
        self.guard(sql)?;
        let rows = self
            .owner
            .run_query(sql)
            .await
            .map_err(|e| MigrateDdlError::Sql(sanitize_migration_error(&e.to_string())))?;
        // Bound the result handed to the guest ([Security review MEDIUM-2]): a verification query
        // is expected to return a small, checkable set; refuse an unbounded read rather than encode
        // a huge JSON blob into host memory + across the boundary. The author adds a `LIMIT`.
        if rows.rows.len() > MIGRATE_QUERY_MAX_ROWS {
            return Err(MigrateDdlError::Sql(format!(
                "query returned {} rows (cap {MIGRATE_QUERY_MAX_ROWS}); add a LIMIT — a migration \
                 verification query should read a bounded set",
                rows.rows.len()
            )));
        }
        Ok(rows)
    }
}

/// The row cap on a `migrate-ddl` `query` result (Security MEDIUM-2). A verification query reads a
/// bounded, checkable set; beyond this it is refused so a migration function can't drive an unbounded
/// owner-visibility read into a huge host-side JSON string.
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql", feature = "migrate"))]
const MIGRATE_QUERY_MAX_ROWS: usize = 100_000;

#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
impl NodeMigrationRunner {
    /// Build over a [`NodeOperatorSql`] (for the owner + superuser backends) and the operator's
    /// trusted-extension allowlist.
    pub fn new(
        op: Arc<NodeOperatorSql>,
        trusted_extensions: std::collections::BTreeSet<String>,
    ) -> Self {
        Self {
            op,
            trusted_extensions,
        }
    }

    /// The fully-qualified, quoted ledger table name for `kind` — `"boatramp_migrations"."schema_migrations"`
    /// on Postgres (schema.table), `` `boatramp_migrations`.`schema_migrations` `` on MySQL (database.table).
    fn ledger(kind: ExternalSqlKind) -> String {
        use boatramp_storage::tenant_provision::quote_ident;
        format!(
            "{}.{}",
            quote_ident(kind, LEDGER_SCHEMA),
            quote_ident(kind, LEDGER_TABLE)
        )
    }

    /// The host-built ledger INSERT for one recorded step (all values host-controlled + quoted). The
    /// orchestrator supplies the **effective** hash (== the intrinsic content hash for sql/extension;
    /// blob-bound for a function step) and the `origin` (`apply` vs `baseline`, recorded in
    /// `applied_by` for the U6 marker). Column list + literal quoting are identical across engines.
    fn ledger_insert(
        kind: ExternalSqlKind,
        step: &MigrationStep,
        ordinal: usize,
        effective_hash: &str,
        origin: LedgerOrigin,
    ) -> String {
        format!(
            "INSERT INTO {ledger} (id, ordinal, content_hash, kind, applied_by) \
             VALUES ({id}, {ord}, {hash}, {step_kind}, {origin});",
            ledger = Self::ledger(kind),
            id = sql_quote_literal(&step.id),
            ord = ordinal,
            hash = sql_quote_literal(effective_hash),
            step_kind = sql_quote_literal(step.kind()),
            origin = sql_quote_literal(origin.as_str()),
        )
    }

    /// Ensure the ledger schema/database + table exist (idempotent), as the DDL identity.
    ///
    /// - **Postgres** — a SCHEMA inside the tenant database + a table with `timestamptz DEFAULT now()`.
    /// - **MySQL** — a separate DATABASE (no schema-within-db) + an InnoDB table with bounded
    ///   `VARCHAR` keys (MySQL can't use an unbounded `TEXT`/`BLOB` as a PRIMARY KEY without a prefix
    ///   length) and a `TIMESTAMP DEFAULT CURRENT_TIMESTAMP`.
    async fn ensure_ledger(
        &self,
        kind: ExternalSqlKind,
        owner: &Arc<dyn boatramp_core::sql::SqlBackend>,
    ) -> Result<(), SqlError> {
        use boatramp_storage::tenant_provision::quote_ident;
        match kind {
            ExternalSqlKind::Postgres => {
                let schema = quote_ident(kind, LEDGER_SCHEMA);
                owner
                    .run_script(&format!("CREATE SCHEMA IF NOT EXISTS {schema};"))
                    .await?;
                owner
                    .run_script(&format!(
                        "CREATE TABLE IF NOT EXISTS {ledger} (\
                         id text PRIMARY KEY, \
                         ordinal integer NOT NULL, \
                         content_hash text NOT NULL, \
                         kind text NOT NULL, \
                         applied_at timestamptz NOT NULL DEFAULT now(), \
                         applied_by text);",
                        ledger = Self::ledger(kind)
                    ))
                    .await?;
            }
            ExternalSqlKind::Mysql => {
                let db = quote_ident(kind, LEDGER_SCHEMA);
                owner
                    .run_script(&format!("CREATE DATABASE IF NOT EXISTS {db};"))
                    .await?;
                owner
                    .run_script(&format!(
                        "CREATE TABLE IF NOT EXISTS {ledger} (\
                         id VARCHAR(255) PRIMARY KEY, \
                         ordinal INT NOT NULL, \
                         content_hash VARCHAR(255) NOT NULL, \
                         kind VARCHAR(32) NOT NULL, \
                         applied_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, \
                         applied_by VARCHAR(32)) ENGINE=InnoDB;",
                        ledger = Self::ledger(kind)
                    ))
                    .await?;
            }
        }
        Ok(())
    }

    /// Read the applied ledger rows, ordered by `ordinal`. `applied_by` maps to the row `origin`
    /// (`baseline` when it was baselined, else `apply` — covering NULL/legacy rows via the default).
    /// The `applied_at` cast differs by dialect (`::text` on Postgres, `CAST(… AS CHAR)` on MySQL).
    async fn read_applied(
        &self,
        kind: ExternalSqlKind,
        owner: &Arc<dyn boatramp_core::sql::SqlBackend>,
    ) -> Result<Vec<AppliedMigration>, SqlError> {
        use boatramp_core::sql::SqlValue;
        let applied_at = match kind {
            ExternalSqlKind::Postgres => "applied_at::text",
            ExternalSqlKind::Mysql => "CAST(applied_at AS CHAR)",
        };
        let rows = owner
            .run_query(&format!(
                "SELECT id, ordinal, content_hash, kind, {applied_at}, applied_by \
                 FROM {ledger} ORDER BY ordinal;",
                ledger = Self::ledger(kind)
            ))
            .await?;
        let text = |v: &SqlValue| match v {
            SqlValue::Text(s) => s.clone(),
            other => format!("{other:?}"),
        };
        let int = |v: &SqlValue| match v {
            SqlValue::Integer(n) => *n,
            _ => 0,
        };
        Ok(rows
            .rows
            .iter()
            .map(|r| {
                let origin = match r.get(5) {
                    Some(SqlValue::Text(s)) if s == LedgerOrigin::Baseline.as_str() => {
                        LedgerOrigin::Baseline.as_str().to_string()
                    }
                    _ => LedgerOrigin::Apply.as_str().to_string(),
                };
                AppliedMigration {
                    id: r.first().map(text).unwrap_or_default(),
                    ordinal: r.get(1).map(int).unwrap_or_default(),
                    content_hash: r.get(2).map(text).unwrap_or_default(),
                    kind: r.get(3).map(text).unwrap_or_default(),
                    applied_at: r.get(4).map(text).unwrap_or_default(),
                    origin,
                }
            })
            .collect())
    }
}

#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
impl NodeMigrationRunner {
    /// Engine gate: **Postgres and MySQL** are supported. The embedded libsql/SQLite backend has no
    /// migration substrate yet (a later parity phase) — but it is not an [`ExternalSqlKind`], so it
    /// never reaches here; a database of an unknown/unconfigured engine returns `NotConfigured`. Fail
    /// closed + clear. Returns the resolved engine so callers thread it into the dialect-aware ledger.
    async fn engine_gate(
        &self,
        project: &str,
        db: &str,
    ) -> Result<ExternalSqlKind, MigrationError> {
        // `?` maps a resolve error (e.g. a daemon/manifest same-name conflict) to
        // `MigrationError::Sql` — a hard, fail-closed refusal, never `NotConfigured` / a wrong-db
        // migrate. An unresolved name (or a non-pg/mysql kind) is `None` → `NotConfigured`.
        match self.op.engine_kind(project, db).await? {
            Some(kind @ (ExternalSqlKind::Postgres | ExternalSqlKind::Mysql)) => Ok(kind),
            None => Err(MigrationError::NotConfigured),
        }
    }

    /// Connect as the migration **DDL identity** — never the runtime tenant user.
    ///
    /// - **Postgres** — the per-project non-superuser owner role (via `owner_backend_for`); the
    ///   default-tenant / single-tenant case connects as the configured user, which is already the
    ///   DB owner (`<= project-owner`).
    /// - **MySQL** — the operator-supplied `migration_url_env` DDL login (via
    ///   `mysql_ddl_backend_for`), refused fail-closed if absent or identical to the runtime
    ///   identity. There is NO owner-role fallback: MySQL never mints a distinct DDL role, so
    ///   without an explicit distinct identity we cannot run DDL off the runtime user.
    ///
    /// A managed DB still starting surfaces as `Unavailable` → a retryable 503 at the API, not a
    /// permanent failure.
    async fn connect_ddl(
        &self,
        project: &str,
        db: &str,
    ) -> Result<Arc<dyn boatramp_core::sql::SqlBackend>, MigrationError> {
        let kind = self.engine_gate(project, db).await?;
        let result = match kind {
            ExternalSqlKind::Postgres => self.op.owner_backend_for(project, db).await,
            ExternalSqlKind::Mysql => self.op.mysql_ddl_backend_for(project, db).await,
        };
        result.map_err(|e| match e {
            SqlError::Unavailable(m) => MigrationError::Unavailable(m),
            other => MigrationError::Sql(other),
        })
    }
}

#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
#[async_trait]
impl MigrationSubstrate for NodeMigrationRunner {
    async fn preflight(
        &self,
        project: &str,
        db: &str,
    ) -> Result<Vec<AppliedMigration>, MigrationError> {
        let kind = self.engine_gate(project, db).await?;
        let owner = self.connect_ddl(project, db).await?;
        self.ensure_ledger(kind, &owner).await?;
        Ok(self.read_applied(kind, &owner).await?)
    }

    async fn apply_substrate_step(
        &self,
        project: &str,
        db: &str,
        step: &MigrationStep,
        ordinal: usize,
        effective_hash: &str,
    ) -> Result<SubstrateStepOutcome, MigrationError> {
        use boatramp_core::sql::MigrationAction;

        // Defensive: the orchestrator already validated ids, but this layer builds the ledger SQL, so
        // re-check (a bad id is a per-step failure, not an infra error).
        if !valid_migration_id(&step.id) {
            return Ok(SubstrateStepOutcome::Failed(
                "invalid migration id (allowed: A-Za-z0-9._-)".to_string(),
            ));
        }
        let kind = self.engine_gate(project, db).await?;
        let owner = self.connect_ddl(project, db).await?;
        let ledger_insert =
            Self::ledger_insert(kind, step, ordinal, effective_hash, LedgerOrigin::Apply);
        let outcome: Result<(), String> = match &step.action {
            MigrationAction::Sql {
                script,
                no_transaction,
            } => {
                if mentions_create_extension(script, kind) {
                    let hint = match kind {
                        ExternalSqlKind::Postgres => "use an extension step",
                        ExternalSqlKind::Mysql => "MySQL has no CREATE EXTENSION",
                    };
                    Err(format!("a sql step may not CREATE EXTENSION — {hint}"))
                } else if mentions_ledger_schema(script, kind) {
                    Err(
                        "a sql step may not reference the host-owned migration-ledger schema"
                            .to_string(),
                    )
                } else if mentions_txn_control(script, kind)
                    && (kind == ExternalSqlKind::Mysql || !*no_transaction)
                {
                    // Postgres: a transactional step may not carry its own txn control (it would
                    // desync the atomic wrapper) — a `no_transaction` step may. MySQL: DDL implicitly
                    // commits, so there is NO atomic wrapper and a guest BEGIN/COMMIT is always
                    // meaningless/misleading — refuse it regardless of `no_transaction`.
                    let why = match kind {
                        ExternalSqlKind::Postgres => {
                            "a transactional sql step may not contain its own BEGIN/COMMIT/ROLLBACK \
                             (it would desync the atomic wrapper) — use a no_transaction step to \
                             manage the transaction yourself"
                        }
                        ExternalSqlKind::Mysql => {
                            "a MySQL sql step may not contain its own BEGIN/COMMIT/ROLLBACK — DDL \
                             implicitly commits on MySQL, so there is no transaction to control (a \
                             multi-DDL step is applied per-statement, not atomically)"
                        }
                    };
                    Err(why.to_string())
                } else {
                    match kind {
                        ExternalSqlKind::Postgres if !*no_transaction => {
                            // Atomic (Postgres transactional DDL): DDL + ledger insert commit together
                            // (or roll back together). A trailing `;` after the script guards a script
                            // that omits its own final semicolon (else it would merge with the ledger
                            // INSERT into one invalid statement); a doubled `;;` is an empty statement.
                            let batch = format!("BEGIN;\n{script};\n{ledger_insert}\nCOMMIT;");
                            owner.run_script(&batch).await.map_err(|e| e.to_string())
                        }
                        // Postgres `no_transaction`, OR **every** MySQL sql step (MySQL DDL is never
                        // transactional): run the script, then record the ledger row as a following
                        // statement. NOT atomic — see [`mysql_partial_apply_note`].
                        _ => match owner.run_script(script).await {
                            Ok(()) => owner
                                .run_script(&ledger_insert)
                                .await
                                // The DDL applied but its ledger row did not — mark the honest partial
                                // (a re-apply re-runs the WHOLE step; author-idempotent, S7).
                                .map_err(|e| {
                                    mysql_partial_apply_note(kind, &step.id, &e.to_string())
                                }),
                            Err(e) => Err(mysql_multi_ddl_note(kind, &step.id, &e.to_string())),
                        },
                    }
                }
            }
            MigrationAction::Extension { name } => match kind {
                // No `CREATE EXTENSION` on MySQL → the extension step kind is refused outright.
                ExternalSqlKind::Mysql => Err(format!(
                    "extension step {name:?} is not supported on MySQL (MySQL has no CREATE \
                     EXTENSION) — install any plugin operator-side and use a plain sql step"
                )),
                ExternalSqlKind::Postgres => {
                    if !self.trusted_extensions.contains(name) {
                        Err(format!(
                            "extension {name:?} is not on the operator trusted-extension allowlist"
                        ))
                    } else {
                        use boatramp_storage::tenant_provision::quote_ident;
                        // Host-templated + allowlist-bounded; run via the superuser so an allowlisted
                        // superuser-only extension also works. IF NOT EXISTS keeps it idempotent, so a
                        // crash before the ledger insert re-runs harmlessly.
                        let create = format!(
                            "CREATE EXTENSION IF NOT EXISTS {};",
                            quote_ident(kind, name)
                        );
                        match self.op.backend_for(project, db).await {
                            Ok(su) => match su.run_script(&create).await {
                                Ok(()) => owner
                                    .run_script(&ledger_insert)
                                    .await
                                    .map_err(|e| e.to_string()),
                                Err(e) => Err(e.to_string()),
                            },
                            Err(e) => Err(e.to_string()),
                        }
                    }
                }
            },
            // A `function` step is invoked by the server-side orchestrator (it needs the invoke
            // kernel) and recorded via `record` — it must never reach the substrate executor.
            MigrationAction::Function { .. } => {
                return Err(MigrationError::Other(
                    "internal: a function step must be invoked by the orchestrator, not the \
                     substrate"
                        .to_string(),
                ));
            }
        };
        Ok(match outcome {
            Ok(()) => SubstrateStepOutcome::Applied,
            Err(error) => SubstrateStepOutcome::Failed(sanitize_migration_error(&error)),
        })
    }

    async fn record(
        &self,
        project: &str,
        db: &str,
        step: &MigrationStep,
        ordinal: usize,
        effective_hash: &str,
        origin: LedgerOrigin,
    ) -> Result<(), MigrationError> {
        if !valid_migration_id(&step.id) {
            return Err(MigrationError::Other(format!(
                "invalid migration id {:?} (allowed: A-Za-z0-9._-)",
                step.id
            )));
        }
        let kind = self.engine_gate(project, db).await?;
        let owner = self.connect_ddl(project, db).await?;
        self.ensure_ledger(kind, &owner).await?;
        owner
            .run_script(&Self::ledger_insert(
                kind,
                step,
                ordinal,
                effective_hash,
                origin,
            ))
            .await?;
        Ok(())
    }

    async fn owner_ddl(
        &self,
        project: &str,
        db: &str,
    ) -> Result<Arc<dyn MigrateDdl>, MigrationError> {
        let kind = self.engine_gate(project, db).await?;
        let owner = self.connect_ddl(project, db).await?;
        Ok(Arc::new(OwnerDdl { owner, kind }))
    }
}

/// Annotate a MySQL `sql`-step failure whose (multi-statement) DDL errored **mid-way**: on MySQL
/// each DDL implicitly commits, so any statements before the failing one have ALREADY applied and
/// are NOT rolled back. The step is recorded as failed (no ledger row), and a re-apply re-runs the
/// WHOLE step — so the migration author must make each DDL step idempotent (or one DDL per step). On
/// Postgres this can't happen for a transactional step (the whole thing rolls back), so the note is
/// MySQL-only.
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
fn mysql_multi_ddl_note(kind: ExternalSqlKind, id: &str, err: &str) -> String {
    match kind {
        ExternalSqlKind::Mysql => format!(
            "step {id:?} failed mid-way and may be PARTIALLY APPLIED (MySQL commits each DDL \
             statement implicitly; earlier statements were not rolled back). Re-apply re-runs the \
             whole step — make it idempotent. Underlying error: {err}"
        ),
        ExternalSqlKind::Postgres => err.to_string(),
    }
}

/// Annotate the honest partial-apply case where a MySQL step's DDL SUCCEEDED but recording its
/// ledger row then failed: the schema change is live but unrecorded. A re-apply re-runs the whole
/// step (author-idempotent, S7), so this is recoverable — but it must be reported as partial, never
/// as applied.
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
fn mysql_partial_apply_note(kind: ExternalSqlKind, id: &str, err: &str) -> String {
    match kind {
        ExternalSqlKind::Mysql => format!(
            "step {id:?} DDL applied but its ledger row could not be recorded — the step is \
             PARTIALLY APPLIED (schema changed, unrecorded). Re-apply re-runs the whole step \
             (make it idempotent). Underlying error: {err}"
        ),
        ExternalSqlKind::Postgres => err.to_string(),
    }
}

/// Trim a driver error string to a first line and a bounded length so a migration failure returned
/// to the client can't carry a wall of internal DSN/schema detail (defense against info leakage).
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql", feature = "migrate"))]
fn sanitize_migration_error(e: &str) -> String {
    let first = e.lines().next().unwrap_or(e);
    // Truncate on a CHAR boundary, not a byte index ([Security review MEDIUM-3]): a driver error can
    // carry multi-byte UTF-8 (non-ASCII table/collation names, a localized Postgres message) that a
    // migration author influences, so `&first[..300]` could panic mid-codepoint.
    if first.chars().count() > 300 {
        let truncated: String = first.chars().take(300).collect();
        format!("{truncated}…")
    } else {
        first.to_string()
    }
}

// ═════════════════════════════════════════════════════════════════════════════════════════════════
// Embedded libsql / SQLite migration substrate (PLAN-migrate-backend-parity, libsql stage).
//
// The third staged backend, mirroring the Postgres + MySQL substrate above but SQLite-shaped. The
// orchestrator (`boatramp-server::migrate`) is unchanged — same step model, same ledger contract
// (append-only / prefix-consistent / content-hash-immutable / baseline), same `migrate-ddl` guest
// ABI — only the substrate differs.
//
// Backend-honest semantics (the plan's rule: never a guarantee the engine can't keep):
//   * **No owner/runtime split, N/A owner-role safety.** SQLite is a single-connection file — no
//     roles, no RLS. There is NOTHING to enforce a non-runtime DDL identity against: the FILE is the
//     trust boundary (whoever can open it can do anything). We state this plainly rather than pretend
//     an owner role exists — there is no `migration_url_env` analog and no superuser to avoid. The
//     guest still NEVER holds a DB credential/handle: every statement is host-mediated, exactly as on
//     Postgres/MySQL (the host owns the `LibsqlSql`; the guest calls `migrate-ddl` functions).
//   * **Transactional per-step DDL (libsql's strength).** SQLite has transactional DDL, so a `sql`
//     step runs its DDL + its ledger row inside ONE transaction and rolls back cleanly on any
//     failure — the INVERSE of MySQL's non-atomic partial-apply. A step whose 2nd statement fails
//     leaves the 1st statement's effect ROLLED BACK and no ledger row (asserted in the live gate).
//   * **`extension` step refused.** SQLite loadable extensions are native host-controlled `.so`/`.dll`
//     files, never guest-loadable; the `extension` step kind is refused outright with a clear error.
//   * **`function` steps work.** The host runs the guest's `migrate::exec`/`exec-batch`/`query` on the
//     libsql connection via the `migrate-ddl` capability (unchanged ABI), each call auto-committing.
//   * **Guards ported under the SQLite dialect.** The comment-immune sqlparser guards tokenize a raw
//     `sql` step / a `migrate-ddl` script under `GuardDialect::Sqlite` (sqlparser `SQLiteDialect`), so
//     transaction control (`COMMIT`/`BEGIN`) or the ledger-table name can't be smuggled past under a
//     SQLite comment/quoted-identifier form the generic lexer wouldn't strip.
// ═════════════════════════════════════════════════════════════════════════════════════════════════

/// Resolve the on-disk libsql file for a named single-node `libsql` managed database from the handler
/// `sql` `databases` config. Independent of the Postgres/MySQL `NodeOperatorSql` (libsql has no
/// compute/credential/resolver machinery — it's a local file), so the libsql substrate compiles under
/// `feature = "migrate"` with no dependency on the sqlx engines.
#[cfg(feature = "migrate")]
#[cfg_attr(not(feature = "handlers"), allow(dead_code))]
pub struct LibsqlMigrationRunner {
    databases: std::collections::BTreeMap<String, crate::config::ExternalDatabaseConfig>,
}

/// Whether a config `kind` string names the embedded libsql/SQLite engine (case-insensitive). The
/// engine gate keys on this — libsql is NOT an [`ExternalSqlKind`] (the sqlx enum is Postgres/MySQL
/// only), so a libsql binding is identified here by its `kind` alone.
#[cfg(feature = "migrate")]
pub(crate) fn kind_is_libsql(kind: &str) -> bool {
    matches!(
        kind.trim().to_ascii_lowercase().as_str(),
        "libsql" | "sqlite" | "sqlite3"
    )
}

/// The bare (unquoted) libsql ledger **table** name — the reserved-prefixed single table SQLite uses
/// for the ledger. Also the **word token** the ledger-reference guard ([`LibsqlDdl::guard`],
/// [`LibsqlMigrationRunner::apply_substrate_step`]) matches: on SQLite the ledger is ONE table named
/// `boatramp_migrations_schema_migrations`, so a reference to it lexes as this single identifier token
/// (unlike Postgres, whose `boatramp_migrations.schema_migrations` has a distinct `boatramp_migrations`
/// schema-name token). Matching the full table name is exactly the protection needed — a migration
/// step may not touch the host-owned ledger.
#[cfg(feature = "migrate")]
const LIBSQL_LEDGER_WORD: &str = concat!("boatramp_migrations", "_", "schema_migrations");

/// The fully-qualified, quoted libsql ledger table name — `"boatramp_migrations_schema_migrations"`.
/// SQLite has **no schema-within-database namespace** (no `CREATE SCHEMA`, and `ATTACH` is a separate
/// file), so — unlike Postgres (a schema) / MySQL (a separate database) — the ledger is a single
/// table in the site's own database, its name PREFIXED with the reserved `boatramp_migrations_`
/// namespace so it can't collide with an app table. Double-quoted (SQLite's standard identifier quote)
/// so the reserved name is inert even if it somehow contained a keyword.
#[cfg(feature = "migrate")]
fn libsql_ledger() -> String {
    format!("\"{LEDGER_SCHEMA}_{LEDGER_TABLE}\"")
}

#[cfg(feature = "migrate")]
#[cfg_attr(not(feature = "handlers"), allow(dead_code))]
impl LibsqlMigrationRunner {
    /// Build over the handler `sql` `databases` config (the same map the Postgres/MySQL runner reads).
    /// Only `libsql`-kind entries are ever addressed; a non-libsql name returns `NotConfigured`.
    pub fn new(
        databases: std::collections::BTreeMap<String, crate::config::ExternalDatabaseConfig>,
    ) -> Self {
        Self { databases }
    }

    /// Whether database `db` is a configured single-node `libsql` binding (for the engine gate).
    pub(crate) fn is_libsql(&self, db: &str) -> bool {
        self.databases
            .get(db)
            .is_some_and(|cfg| kind_is_libsql(&cfg.kind))
    }

    /// Engine gate: the database must be a configured **`libsql`** binding, else `NotConfigured`.
    /// (A Postgres/MySQL binding is handled by the sqlx runner, not this one.)
    fn engine_gate(&self, db: &str) -> Result<(), MigrationError> {
        if self.is_libsql(db) {
            Ok(())
        } else {
            Err(MigrationError::NotConfigured)
        }
    }

    /// Open the `LibsqlSql` for a single-node `libsql` binding.
    ///
    /// The FILE is the whole trust boundary (no owner/runtime role split exists on SQLite — the
    /// owner-role safety Postgres provides is N/A here), and the host owns this handle: the guest
    /// never receives a connection/credential. Only the single-node (`path`) case is supported for
    /// migrations today; a remote-sqld `libsql` binding (`url_env`) returns a clear error rather than
    /// silently running DDL against a shared cluster primary.
    async fn open(&self, db: &str) -> Result<boatramp_storage::LibsqlSql, MigrationError> {
        let cfg = self
            .databases
            .get(db)
            .ok_or(MigrationError::NotConfigured)?;
        let Some(path) = cfg.path.as_deref().filter(|p| !p.as_os_str().is_empty()) else {
            return Err(MigrationError::Other(format!(
                "libsql database {db:?}: schema migrations need a single-node `path` (the embedded \
                 file); a remote-sqld `libsql` binding is not a migration target"
            )));
        };
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|e| MigrationError::Other(format!("libsql database {db:?}: {e}")))?;
        }
        boatramp_storage::LibsqlSql::open_local(path)
            .await
            .map_err(MigrationError::Sql)
    }

    /// The host-built ledger INSERT for one recorded step — identical column shape + literal quoting
    /// to the Postgres/MySQL runner ([`NodeMigrationRunner::ledger_insert`]), against the libsql
    /// ledger table. All values are host-controlled + quoted.
    fn ledger_insert(
        step: &MigrationStep,
        ordinal: usize,
        effective_hash: &str,
        origin: LedgerOrigin,
    ) -> String {
        format!(
            "INSERT INTO {ledger} (id, ordinal, content_hash, kind, applied_by) \
             VALUES ({id}, {ord}, {hash}, {step_kind}, {origin});",
            ledger = libsql_ledger(),
            id = sql_quote_literal(&step.id),
            ord = ordinal,
            hash = sql_quote_literal(effective_hash),
            step_kind = sql_quote_literal(step.kind()),
            origin = sql_quote_literal(origin.as_str()),
        )
    }

    /// Ensure the ledger table exists (idempotent). A single SQLite table (no schema/db namespace) with
    /// a `TEXT` primary key and a `CURRENT_TIMESTAMP` default — the same columns/semantics the other
    /// engines use.
    async fn ensure_ledger(&self, sql: &boatramp_storage::LibsqlSql) -> Result<(), MigrationError> {
        use boatramp_core::sql::SqlBackend;
        sql.run_script(&format!(
            "CREATE TABLE IF NOT EXISTS {ledger} (\
             id TEXT PRIMARY KEY, \
             ordinal INTEGER NOT NULL, \
             content_hash TEXT NOT NULL, \
             kind TEXT NOT NULL, \
             applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, \
             applied_by TEXT);",
            ledger = libsql_ledger()
        ))
        .await
        .map_err(MigrationError::Sql)
    }

    /// Read the applied ledger rows, ordered by `ordinal` (same shape as the sqlx runner's
    /// `read_applied`). `applied_by` maps to the row origin (`baseline` when baselined, else `apply`).
    async fn read_applied(
        &self,
        sql: &boatramp_storage::LibsqlSql,
    ) -> Result<Vec<AppliedMigration>, MigrationError> {
        use boatramp_core::sql::{SqlBackend, SqlValue};
        let rows = sql
            .run_query(&format!(
                "SELECT id, ordinal, content_hash, kind, applied_at, applied_by \
                 FROM {ledger} ORDER BY ordinal;",
                ledger = libsql_ledger()
            ))
            .await
            .map_err(MigrationError::Sql)?;
        let text = |v: &SqlValue| match v {
            SqlValue::Text(s) => s.clone(),
            other => format!("{other:?}"),
        };
        let int = |v: &SqlValue| match v {
            SqlValue::Integer(n) => *n,
            _ => 0,
        };
        Ok(rows
            .rows
            .iter()
            .map(|r| {
                let origin = match r.get(5) {
                    Some(SqlValue::Text(s)) if s == LedgerOrigin::Baseline.as_str() => {
                        LedgerOrigin::Baseline.as_str().to_string()
                    }
                    _ => LedgerOrigin::Apply.as_str().to_string(),
                };
                AppliedMigration {
                    id: r.first().map(text).unwrap_or_default(),
                    ordinal: r.get(1).map(int).unwrap_or_default(),
                    content_hash: r.get(2).map(text).unwrap_or_default(),
                    kind: r.get(3).map(text).unwrap_or_default(),
                    applied_at: r.get(4).map(text).unwrap_or_default(),
                    origin,
                }
            })
            .collect())
    }
}

#[cfg(feature = "migrate")]
#[async_trait]
impl MigrationSubstrate for LibsqlMigrationRunner {
    async fn preflight(
        &self,
        _project: &str,
        db: &str,
    ) -> Result<Vec<AppliedMigration>, MigrationError> {
        self.engine_gate(db)?;
        let sql = self.open(db).await?;
        self.ensure_ledger(&sql).await?;
        self.read_applied(&sql).await
    }

    async fn apply_substrate_step(
        &self,
        _project: &str,
        db: &str,
        step: &MigrationStep,
        ordinal: usize,
        effective_hash: &str,
    ) -> Result<SubstrateStepOutcome, MigrationError> {
        use boatramp_core::sql::{MigrationAction, SqlBackend};

        if !valid_migration_id(&step.id) {
            return Ok(SubstrateStepOutcome::Failed(
                "invalid migration id (allowed: A-Za-z0-9._-)".to_string(),
            ));
        }
        self.engine_gate(db)?;
        let sql = self.open(db).await?;
        let ledger_insert = Self::ledger_insert(step, ordinal, effective_hash, LedgerOrigin::Apply);
        let dialect = boatramp_core::sql::GuardDialect::Sqlite;

        let outcome: Result<(), String> = match &step.action {
            MigrationAction::Sql {
                script,
                no_transaction,
            } => {
                if boatramp_core::sql::script_has_create_extension_in(script, dialect) {
                    Err(
                        "a sql step may not CREATE EXTENSION — SQLite loadable extensions are \
                         host-controlled, never enabled by a migration step"
                            .to_string(),
                    )
                } else if boatramp_core::sql::script_references_word_in(
                    script,
                    LIBSQL_LEDGER_WORD,
                    dialect,
                ) {
                    Err(
                        "a sql step may not reference the host-owned migration-ledger table"
                            .to_string(),
                    )
                } else if boatramp_core::sql::script_has_txn_control_in(script, dialect)
                    && !*no_transaction
                {
                    // A transactional step may not carry its own BEGIN/COMMIT/ROLLBACK — it would
                    // desync the atomic wrapper (SQLite has transactional DDL, so the wrapper is real).
                    // A `no_transaction` step manages its own transaction (parity with Postgres).
                    Err("a transactional sql step may not contain its own BEGIN/COMMIT/ROLLBACK (it \
                         would desync the atomic wrapper) — use a no_transaction step to manage the \
                         transaction yourself"
                        .to_string())
                } else if *no_transaction {
                    // Author-managed transaction (for the rare DDL that can't run inside one): run the
                    // script, then record the ledger row as a following statement (NOT atomic — the
                    // author owns idempotency, same contract as Postgres `no_transaction`).
                    match sql.run_script(script).await {
                        Ok(()) => sql
                            .run_script(&ledger_insert)
                            .await
                            .map_err(|e| e.to_string()),
                        Err(e) => Err(e.to_string()),
                    }
                } else {
                    // The atomic path (SQLite transactional DDL): BEGIN → DDL → ledger row → COMMIT,
                    // rolling the WHOLE thing back on ANY failure. This is libsql's strength — the
                    // inverse of MySQL's per-DDL implicit commit.
                    sql.run_migration_txn(script, &ledger_insert)
                        .await
                        .map_err(|e| e.to_string())
                }
            }
            MigrationAction::Extension { name } => Err(format!(
                "extension step {name:?} is not supported on libsql/SQLite — SQLite loadable \
                 extensions are native host-controlled files, never enabled by a migration step; \
                 install any extension operator-side and use a plain sql step"
            )),
            MigrationAction::Function { .. } => {
                return Err(MigrationError::Other(
                    "internal: a function step must be invoked by the orchestrator, not the \
                     substrate"
                        .to_string(),
                ));
            }
        };
        Ok(match outcome {
            Ok(()) => SubstrateStepOutcome::Applied,
            Err(error) => SubstrateStepOutcome::Failed(sanitize_migration_error(&error)),
        })
    }

    async fn record(
        &self,
        _project: &str,
        db: &str,
        step: &MigrationStep,
        ordinal: usize,
        effective_hash: &str,
        origin: LedgerOrigin,
    ) -> Result<(), MigrationError> {
        use boatramp_core::sql::SqlBackend;
        if !valid_migration_id(&step.id) {
            return Err(MigrationError::Other(format!(
                "invalid migration id {:?} (allowed: A-Za-z0-9._-)",
                step.id
            )));
        }
        self.engine_gate(db)?;
        let sql = self.open(db).await?;
        self.ensure_ledger(&sql).await?;
        sql.run_script(&Self::ledger_insert(step, ordinal, effective_hash, origin))
            .await
            .map_err(MigrationError::Sql)
    }

    async fn owner_ddl(
        &self,
        _project: &str,
        db: &str,
    ) -> Result<Arc<dyn MigrateDdl>, MigrationError> {
        self.engine_gate(db)?;
        let sql = self.open(db).await?;
        Ok(Arc::new(LibsqlDdl { sql }))
    }
}

/// The host-mediated DDL seam backing the guest `migrate-ddl` capability of a `function` step on
/// libsql (Security S5, SQLite shape). Holds the orchestrator-owned `LibsqlSql` for one database; the
/// guest NEVER holds the handle or any credential — it calls the `migrate-ddl` functions and the host
/// runs each statement on the connection it owns. Each call enforces the ledger-table (S3) +
/// transaction-control (S4) guards host-side under the SQLite dialect, then auto-commits via
/// `run_script`/`run_query`.
#[cfg(feature = "migrate")]
#[cfg_attr(not(feature = "handlers"), allow(dead_code))]
pub(crate) struct LibsqlDdl {
    sql: boatramp_storage::LibsqlSql,
}

#[cfg(feature = "migrate")]
impl LibsqlDdl {
    /// Guard a guest-supplied script/query: refuse a ledger-table reference (S3) or its own
    /// transaction control (S4) before it reaches the connection. Tokenized under the SQLite dialect
    /// so a SQLite comment/quoted-identifier form can't hide the construct.
    fn guard(&self, script: &str) -> Result<(), MigrateDdlError> {
        let dialect = boatramp_core::sql::GuardDialect::Sqlite;
        if boatramp_core::sql::script_references_word_in(script, LIBSQL_LEDGER_WORD, dialect) {
            return Err(MigrateDdlError::LedgerProtected);
        }
        if boatramp_core::sql::script_has_txn_control_in(script, dialect) {
            return Err(MigrateDdlError::TxnControl);
        }
        Ok(())
    }
}

#[cfg(feature = "migrate")]
#[async_trait]
impl MigrateDdl for LibsqlDdl {
    async fn exec(&self, script: &str) -> Result<(), MigrateDdlError> {
        use boatramp_core::sql::SqlBackend;
        self.guard(script)?;
        self.sql
            .run_script(script)
            .await
            .map_err(|e| MigrateDdlError::Sql(sanitize_migration_error(&e.to_string())))
    }

    async fn exec_batch(&self, scripts: Vec<String>) -> Result<(), MigrateDdlError> {
        for script in &scripts {
            self.exec(script).await?;
        }
        Ok(())
    }

    async fn query(&self, sql: &str) -> Result<boatramp_core::sql::SqlRows, MigrateDdlError> {
        use boatramp_core::sql::SqlBackend;
        self.guard(sql)?;
        let rows = self
            .sql
            .run_query(sql)
            .await
            .map_err(|e| MigrateDdlError::Sql(sanitize_migration_error(&e.to_string())))?;
        if rows.rows.len() > MIGRATE_QUERY_MAX_ROWS {
            return Err(MigrateDdlError::Sql(format!(
                "query returned {} rows (cap {MIGRATE_QUERY_MAX_ROWS}); add a LIMIT — a migration \
                 verification query should read a bounded set",
                rows.rows.len()
            )));
        }
        Ok(rows)
    }
}

/// The node's single [`MigrationSubstrate`], dispatching each `(project, db)` to the substrate for
/// that database's engine: the sqlx [`NodeMigrationRunner`] for a Postgres/MySQL binding, the
/// [`LibsqlMigrationRunner`] for a `libsql` binding. The orchestrator sees ONE substrate; the
/// dispatch is by the named binding's `kind`, so a node can carry an external Postgres/MySQL AND the
/// embedded libsql default at once, each migrating on its own engine-honest semantics.
///
/// A database that matches neither configured engine returns `NotConfigured` (fail-closed) — the same
/// error the individual runners give for an unknown name.
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql", feature = "migrate"))]
#[cfg_attr(not(feature = "handlers"), allow(dead_code))]
pub struct DispatchMigrationRunner {
    /// The Postgres/MySQL substrate (owner-role/DDL-identity + sqlx). Present only when a sqlx engine
    /// is compiled in.
    #[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
    sqlx: NodeMigrationRunner,
    /// The embedded libsql/SQLite substrate. Present only when `migrate` (⇒ libsql) is compiled in.
    #[cfg(feature = "migrate")]
    libsql: LibsqlMigrationRunner,
}

#[cfg(any(feature = "sql-postgres", feature = "sql-mysql", feature = "migrate"))]
#[cfg_attr(not(feature = "handlers"), allow(dead_code))]
impl DispatchMigrationRunner {
    /// Build the dispatcher from the shared operator-SQL handle (Postgres/MySQL), the extension
    /// allowlist, and the handler `sql` `databases` config (for the libsql arm). Each arm is only
    /// wired for the engine features actually compiled in.
    pub fn new(
        #[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))] op: Arc<NodeOperatorSql>,
        #[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
        trusted_extensions: std::collections::BTreeSet<String>,
        #[cfg(feature = "migrate")] databases: std::collections::BTreeMap<
            String,
            crate::config::ExternalDatabaseConfig,
        >,
    ) -> Self {
        Self {
            #[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
            sqlx: NodeMigrationRunner::new(op, trusted_extensions),
            #[cfg(feature = "migrate")]
            libsql: LibsqlMigrationRunner::new(databases),
        }
    }

    /// Whether `db` is a `libsql` binding (routes to the libsql substrate). Only defined — and only
    /// called — when the `migrate` feature (⇒ the embedded libsql runner) is compiled in; the dispatch
    /// methods gate their libsql arm on the same feature, so without `migrate` there is nothing to
    /// route and this helper is absent.
    #[cfg(feature = "migrate")]
    fn routes_to_libsql(&self, db: &str) -> bool {
        self.libsql.is_libsql(db)
    }
}

#[cfg(any(feature = "sql-postgres", feature = "sql-mysql", feature = "migrate"))]
#[async_trait]
impl MigrationSubstrate for DispatchMigrationRunner {
    async fn preflight(
        &self,
        project: &str,
        db: &str,
    ) -> Result<Vec<AppliedMigration>, MigrationError> {
        #[cfg(feature = "migrate")]
        if self.routes_to_libsql(db) {
            return self.libsql.preflight(project, db).await;
        }
        #[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
        {
            return self.sqlx.preflight(project, db).await;
        }
        #[cfg(not(any(feature = "sql-postgres", feature = "sql-mysql")))]
        {
            let _ = (project, db);
            Err(MigrationError::NotConfigured)
        }
    }

    async fn apply_substrate_step(
        &self,
        project: &str,
        db: &str,
        step: &MigrationStep,
        ordinal: usize,
        effective_hash: &str,
    ) -> Result<SubstrateStepOutcome, MigrationError> {
        #[cfg(feature = "migrate")]
        if self.routes_to_libsql(db) {
            return self
                .libsql
                .apply_substrate_step(project, db, step, ordinal, effective_hash)
                .await;
        }
        #[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
        {
            return self
                .sqlx
                .apply_substrate_step(project, db, step, ordinal, effective_hash)
                .await;
        }
        #[cfg(not(any(feature = "sql-postgres", feature = "sql-mysql")))]
        {
            let _ = (project, db, step, ordinal, effective_hash);
            Err(MigrationError::NotConfigured)
        }
    }

    async fn record(
        &self,
        project: &str,
        db: &str,
        step: &MigrationStep,
        ordinal: usize,
        effective_hash: &str,
        origin: LedgerOrigin,
    ) -> Result<(), MigrationError> {
        #[cfg(feature = "migrate")]
        if self.routes_to_libsql(db) {
            return self
                .libsql
                .record(project, db, step, ordinal, effective_hash, origin)
                .await;
        }
        #[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
        {
            return self
                .sqlx
                .record(project, db, step, ordinal, effective_hash, origin)
                .await;
        }
        #[cfg(not(any(feature = "sql-postgres", feature = "sql-mysql")))]
        {
            let _ = (project, db, step, ordinal, effective_hash, origin);
            Err(MigrationError::NotConfigured)
        }
    }

    async fn owner_ddl(
        &self,
        project: &str,
        db: &str,
    ) -> Result<Arc<dyn MigrateDdl>, MigrationError> {
        #[cfg(feature = "migrate")]
        if self.routes_to_libsql(db) {
            return self.libsql.owner_ddl(project, db).await;
        }
        #[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
        {
            return self.sqlx.owner_ddl(project, db).await;
        }
        #[cfg(not(any(feature = "sql-postgres", feature = "sql-mysql")))]
        {
            let _ = (project, db);
            Err(MigrationError::NotConfigured)
        }
    }
}

// The Postgres/MySQL managed-SQL tests exercise the sqlx credential/env/operator-target/runner
// machinery, so they compile only with a sqlx engine. The embedded-libsql substrate tests are a
// separate `libsql_migrate_tests` module (gated on `migrate`).
#[cfg(all(test, any(feature = "sql-postgres", feature = "sql-mysql")))]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use boatramp_core::envelope::EnvelopeError;
    use boatramp_core::kv::MemoryKv;

    /// A trivial reversible "envelope" for tests — NOT encryption; it just proves the
    /// stored blob is transformed (sealed) and round-trips (cf. cert.rs's test double).
    struct ReverseEnvelope;
    #[async_trait]
    impl KeyEnvelope for ReverseEnvelope {
        async fn wrap(&self, plaintext: &[u8]) -> Result<Vec<u8>, EnvelopeError> {
            Ok(plaintext.iter().rev().copied().collect())
        }
        async fn unwrap(&self, wrapped: &[u8]) -> Result<Vec<u8>, EnvelopeError> {
            Ok(wrapped.iter().rev().copied().collect())
        }
    }

    #[tokio::test]
    async fn password_is_generated_once_sealed_and_stable() {
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        crate::managed_sql::create_test_projects(&kv, crate::managed_sql::TEST_PROJECTS).await;
        let creds = ManagedSqlCredentials::new(kv.clone(), Arc::new(ReverseEnvelope));

        let pw = creds.mint("default", "pg", true).await.unwrap();
        assert_eq!(pw.len(), 64, "32 random bytes, hex-encoded");

        // Stable: a second call unseals the stored value, it is not regenerated.
        assert_eq!(creds.mint("default", "pg", true).await.unwrap(), pw);

        // Stored SEALED, never in cleartext.
        let raw = kv
            .get("managed-sql-cred/default/pg")
            .await
            .unwrap()
            .unwrap();
        assert_ne!(
            raw,
            pw.as_bytes(),
            "the stored blob is sealed, not the password"
        );
        assert_eq!(
            raw.iter().rev().copied().collect::<Vec<u8>>(),
            pw.as_bytes()
        );

        // A fresh store instance (a restart) unseals the SAME password.
        let after_restart = ManagedSqlCredentials::new(kv, Arc::new(ReverseEnvelope));
        assert_eq!(after_restart.mint("default", "pg", true).await.unwrap(), pw);

        // A different workload gets a different password.
        assert_ne!(creds.mint("default", "other", true).await.unwrap(), pw);
    }

    /// `is_sealed` is a read-only presence probe: it NEVER creates/seals a credential (so it is
    /// safe on a provisioning drift-repair dry-run), and it reports presence accurately.
    #[tokio::test]
    async fn is_sealed_is_read_only_and_accurate() {
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        crate::managed_sql::create_test_projects(&kv, crate::managed_sql::TEST_PROJECTS).await;
        let creds = ManagedSqlCredentials::new(kv.clone(), Arc::new(ReverseEnvelope));

        // Absent ⇒ false, and — crucially — probing did NOT create the key (no side effect).
        assert!(!creds.is_sealed("acme", "pg/tenant/owner").await.unwrap());
        assert!(
            kv.get("managed-sql-cred/acme/pg/tenant/owner")
                .await
                .unwrap()
                .is_none(),
            "is_sealed must not create the credential (dry-run purity)"
        );

        // Seal it via the (mutating) password path, then is_sealed reports true.
        let _ = creds.mint("acme", "pg/tenant/owner", true).await.unwrap();
        assert!(creds.is_sealed("acme", "pg/tenant/owner").await.unwrap());
        // A different workload is still absent.
        assert!(!creds.is_sealed("acme", "pg/tenant").await.unwrap());
    }

    /// Create project `name` through the store (a fresh, random incarnation), returning it.
    async fn create_project(kv: &Arc<dyn KvStore>, name: &str) -> String {
        let deploy = DeployStore::new(Arc::new(NullStorage), kv.clone());
        deploy
            .put_project(&boatramp_core::project::Project {
                version: 1,
                name: name.into(),
                created_at: 1,
                meta: Default::default(),
                config: Default::default(),
                secrets_ref: None,
            })
            .await
            .unwrap();
        deploy.project_incarnation(name).await.unwrap()
    }

    /// HIGH-1 (round 3): a credential is usable only when its sealed ownership marker names its
    /// exact key, the project's CURRENT incarnation and the stored blob. A credential replaced
    /// after minting, moved to another key, or left by an earlier incarnation of the same project
    /// name is FOREIGN — `read` refuses it and `mint` never adopts it.
    #[tokio::test]
    async fn ownership_marker_binds_the_credential_to_key_incarnation_and_blob() {
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        crate::managed_sql::create_test_projects(&kv, crate::managed_sql::TEST_PROJECTS).await;
        let inc = create_project(&kv, "acme").await;
        assert!(!boatramp_core::project::is_legacy_class_incarnation(&inc));
        let creds = ManagedSqlCredentials::new(kv.clone(), Arc::new(ReverseEnvelope));

        // Serving never mints.
        let err = creds.read("acme", "pg/t").await.unwrap_err();
        assert!(err.contains("not provisioned"), "{err}");
        assert!(
            kv.get("managed-sql-cred/acme/pg/t")
                .await
                .unwrap()
                .is_none()
        );

        // Provisioning mints credential + marker; serving reads it back.
        let pw = creds.mint("acme", "pg/t", false).await.unwrap();
        assert_eq!(
            creds.state("acme", "pg/t").await.unwrap(),
            CredState::Owned { provisioned: false }
        );
        creds.mark_provisioned("acme", "pg/t").await.unwrap();
        assert_eq!(creds.read("acme", "pg/t").await.unwrap(), pw);

        // REPLACED blob (a restore planting another sealed value under the key) → foreign.
        let original = kv.get("managed-sql-cred/acme/pg/t").await.unwrap().unwrap();
        kv.put("managed-sql-cred/acme/pg/t", b"tnalp".to_vec())
            .await
            .unwrap();
        assert!(matches!(
            creds.state("acme", "pg/t").await.unwrap(),
            CredState::Foreign(_)
        ));
        assert!(creds.read("acme", "pg/t").await.is_err());
        assert!(
            creds.mint("acme", "pg/t", true).await.is_err(),
            "never adopted"
        );
        kv.put("managed-sql-cred/acme/pg/t", original.clone())
            .await
            .unwrap();
        assert_eq!(creds.read("acme", "pg/t").await.unwrap(), pw);

        // MOVED to another key (credential + its marker copied under `pg/u`) → foreign.
        let marker = kv
            .get("managed-sql-owned/acme/pg/t")
            .await
            .unwrap()
            .unwrap();
        kv.put("managed-sql-cred/acme/pg/u", original.clone())
            .await
            .unwrap();
        kv.put("managed-sql-owned/acme/pg/u", marker).await.unwrap();
        assert!(matches!(
            creds.state("acme", "pg/u").await.unwrap(),
            CredState::Foreign(_)
        ));

        // ANOTHER INCARNATION of the same name (the project deleted and created again while the
        // credential survived) → foreign.
        rebind_test_incarnation(&kv, "acme", "ffffffffffffffffffffffffffffffff").await;
        let state = creds.state("acme", "pg/t").await.unwrap();
        let CredState::Foreign(why) = state else {
            panic!("an earlier incarnation's credential must be foreign: {state:?}")
        };
        assert!(why.contains("ffffffffffffffffffffffffffffffff"), "{why}");
        let _ = &inc;
        assert!(creds.read("acme", "pg/t").await.is_err());
        assert!(creds.mint("acme", "pg/t", true).await.is_err());
    }

    /// LOW (round 5): once ownership markers exist, a lost marker master is NEVER silently
    /// re-minted (every marker would become unverifiable and every credential "foreign"): mints and
    /// reads are refused and the held-records alert is raised. The operator recovery re-marks every
    /// credential under its project's CURRENT incarnation with a new master (skipping a name with no
    /// live incarnation), clears the alert, and is refused while a master exists.
    #[tokio::test]
    async fn a_lost_marker_master_is_never_silently_reminted() {
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        create_test_projects(&kv, TEST_PROJECTS).await;
        let env: Arc<dyn KeyEnvelope> = Arc::new(ReverseEnvelope);
        let creds = ManagedSqlCredentials::new(kv.clone(), env.clone());
        let password = creds.mint("acme", "pg/t", true).await.unwrap();
        creds.mint("globex", "pg/t", false).await.unwrap();
        // A credential an EARLIER incarnation of `shop` minted (the name since re-created).
        creds.mint("shop", "pg/old", true).await.unwrap();
        rebind_test_incarnation(&kv, "shop", "0123456789abcdef0123456789abcdef").await;
        assert!(!creds.marker_master_lost().await.unwrap());
        assert!(
            creds.remark_after_master_loss().await.is_err(),
            "refused while the master exists"
        );

        kv.delete(MARKER_MASTER_KEY).await.unwrap();
        assert!(creds.marker_master_lost().await.unwrap());
        for attempt in [
            creds.read("acme", "pg/t").await,
            creds.mint("acme", "pg/new", true).await,
        ] {
            let err = attempt.unwrap_err();
            assert!(err.contains("master secret"), "{err}");
        }
        assert!(
            kv.get(MARKER_MASTER_KEY).await.unwrap().is_none(),
            "not silently re-minted"
        );
        assert!(
            boatramp_core::health_alert::held_records::snapshot()
                .get(MARKER_MASTER_ALERT)
                .is_some_and(|k| k.contains(MARKER_MASTER_KEY)),
            "alert raised"
        );

        // A name whose incarnation is gone is skipped (still refused afterwards).
        kv.delete(&boatramp_core::project::pointer_key("globex"))
            .await
            .unwrap();
        let (remarked, skipped) = creds.remark_after_master_loss().await.unwrap();
        assert_eq!(remarked, 1);
        assert_eq!(
            skipped,
            vec![
                "managed-sql-owned/globex/pg/t".to_string(),
                "managed-sql-owned/shop/pg/old".to_string()
            ],
            "a name with no live incarnation, and a marker another incarnation recorded, are \
             skipped — never blessed"
        );
        assert!(
            matches!(
                creds.state("shop", "pg/old").await.unwrap(),
                CredState::Foreign(_)
            ),
            "still refused"
        );
        assert!(kv.get(MARKER_MASTER_KEY).await.unwrap().is_some());
        assert!(
            !boatramp_core::health_alert::held_records::snapshot()
                .contains_key(MARKER_MASTER_ALERT)
        );
        assert_eq!(
            creds.state("acme", "pg/t").await.unwrap(),
            CredState::Owned { provisioned: true },
            "re-marked, provisioned state kept"
        );
        assert_eq!(creds.read("acme", "pg/t").await.unwrap(), password);
    }

    /// A node whose first read of the master races a concurrent FIRST mint (no master yet when it
    /// looked, the winner's marker already there when it checked for markers) is not "a lost
    /// master": a marker is only written after the master exists, so the fresh re-read finds it.
    #[tokio::test]
    async fn a_master_created_concurrently_is_not_mistaken_for_a_lost_one() {
        /// Delegates to `inner`, but its FIRST read of the master misses (as if it ran just before
        /// a concurrent first mint created it).
        struct FirstMasterReadMisses {
            inner: Arc<dyn KvStore>,
            missed: std::sync::atomic::AtomicBool,
        }
        impl FirstMasterReadMisses {
            fn miss(&self, key: &str) -> bool {
                key == MARKER_MASTER_KEY
                    && !self.missed.swap(true, std::sync::atomic::Ordering::SeqCst)
            }
        }
        #[async_trait::async_trait]
        impl KvStore for FirstMasterReadMisses {
            async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, boatramp_core::kv::KvError> {
                if self.miss(key) {
                    return Ok(None);
                }
                self.inner.get(key).await
            }
            async fn get_fresh(
                &self,
                key: &str,
            ) -> Result<Option<Vec<u8>>, boatramp_core::kv::KvError> {
                if self.miss(key) {
                    return Ok(None);
                }
                self.inner.get_fresh(key).await
            }
            async fn put(
                &self,
                key: &str,
                value: Vec<u8>,
            ) -> Result<(), boatramp_core::kv::KvError> {
                self.inner.put(key, value).await
            }
            async fn delete(&self, key: &str) -> Result<(), boatramp_core::kv::KvError> {
                self.inner.delete(key).await
            }
            async fn list_prefix(
                &self,
                prefix: &str,
            ) -> Result<Vec<String>, boatramp_core::kv::KvError> {
                self.inner.list_prefix(prefix).await
            }
        }
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        create_test_projects(&kv, TEST_PROJECTS).await;
        let env: Arc<dyn KeyEnvelope> = Arc::new(ReverseEnvelope);
        ManagedSqlCredentials::new(kv.clone(), env.clone())
            .mint("acme", "pg/t", true)
            .await
            .unwrap();
        let expected = marker_mac_key(&kv, &env, true).await.unwrap();
        let racing: Arc<dyn KvStore> = Arc::new(FirstMasterReadMisses {
            inner: kv.clone(),
            missed: std::sync::atomic::AtomicBool::new(false),
        });
        assert_eq!(marker_mac_key(&racing, &env, true).await.unwrap(), expected);
    }

    /// The sync self-heal's REISSUE: a credential this incarnation owns gets a fresh password, still
    /// marked as its own with the provisioning bit cleared (so the reprovision resumes as the tenant's
    /// own instead of meeting its database as a stranger's); a foreign or absent one is refused.
    #[tokio::test]
    async fn reissue_keeps_ownership_and_never_adopts() {
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        create_test_projects(&kv, TEST_PROJECTS).await;
        let creds = ManagedSqlCredentials::new(kv.clone(), Arc::new(ReverseEnvelope));
        let old = creds.mint("acme", "pg/t", true).await.unwrap();
        let new = creds.reissue("acme", "pg/t").await.unwrap();
        assert_ne!(old, new);
        assert_eq!(
            creds.state("acme", "pg/t").await.unwrap(),
            CredState::Owned { provisioned: false }
        );
        assert_eq!(creds.read("acme", "pg/t").await.unwrap(), new);
        assert!(creds.reissue("acme", "pg/absent").await.is_err());
        rebind_test_incarnation(&kv, "acme", "0123456789abcdef0123456789abcdef").await;
        let err = creds.reissue("acme", "pg/t").await.unwrap_err();
        assert!(err.contains("foreign"), "{err}");
        assert!(
            creds
                .read("acme", "pg/t")
                .await
                .unwrap_err()
                .contains("foreign")
        );
    }

    /// LOW-1 (round 4): the marker is an HMAC record under a DEDICATED key, never a sealed blob.
    /// Its format is pinned; anything the general envelope can produce (a sealed JSON marker in
    /// the round-3 shape, a sealed copy of a real marker) is refused; and the MAC key is derived
    /// from a master that is itself sealed and created once.
    #[tokio::test]
    async fn the_ownership_marker_is_a_dedicated_mac_not_an_envelope_blob() {
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        create_test_projects(&kv, TEST_PROJECTS).await;
        let env: Arc<dyn KeyEnvelope> = Arc::new(ReverseEnvelope);
        let creds = ManagedSqlCredentials::new(kv.clone(), env.clone());
        creds.mint("acme", "pg/t", true).await.unwrap();

        // Format: clear JSON {v: 2, provisioned, mac: <64 hex>, incarnation}.
        let raw = kv
            .get("managed-sql-owned/acme/pg/t")
            .await
            .unwrap()
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(v["v"], 2);
        assert_eq!(v["provisioned"], true);
        let mac = v["mac"].as_str().unwrap();
        assert!(
            mac.len() == 64 && mac.bytes().all(|b| b.is_ascii_hexdigit()),
            "{mac}"
        );
        assert_eq!(v.as_object().unwrap().len(), 4);
        assert_eq!(v["incarnation"], creds.incarnation("acme").await.unwrap());
        // The master is sealed (never stored in clear) and stable.
        let master = kv.get(MARKER_MASTER_KEY).await.unwrap().unwrap();
        assert_eq!(
            master.len(),
            32,
            "the reversible test envelope keeps the length"
        );
        creds.mint("acme", "pg/u", true).await.unwrap();
        assert_eq!(kv.get(MARKER_MASTER_KEY).await.unwrap().unwrap(), master);

        let inc = creds.incarnation("acme").await.unwrap();
        let blob = kv.get("managed-sql-cred/acme/pg/t").await.unwrap().unwrap();
        // A forged marker made with the GENERAL envelope (the round-3 sealed-JSON shape, binding
        // the right key, incarnation and hash) is refused…
        let forged = env
            .wrap(
                serde_json::json!({
                    "v": 1, "cred_key": "managed-sql-cred/acme/pg/t", "incarnation": inc,
                    "sha256": blob_sha256(&blob), "provisioned": true
                })
                .to_string()
                .as_bytes(),
            )
            .await
            .unwrap();
        kv.put("managed-sql-owned/acme/pg/t", forged).await.unwrap();
        assert!(matches!(
            creds.state("acme", "pg/t").await.unwrap(),
            CredState::Foreign(_)
        ));
        // …as is the real marker wrapped by the envelope, and a v2 record with a wrong MAC.
        kv.put("managed-sql-owned/acme/pg/t", env.wrap(&raw).await.unwrap())
            .await
            .unwrap();
        assert!(matches!(
            creds.state("acme", "pg/t").await.unwrap(),
            CredState::Foreign(_)
        ));
        let mut bad = v.clone();
        bad["mac"] = serde_json::json!("0".repeat(64));
        kv.put(
            "managed-sql-owned/acme/pg/t",
            serde_json::to_vec(&bad).unwrap(),
        )
        .await
        .unwrap();
        assert!(matches!(
            creds.state("acme", "pg/t").await.unwrap(),
            CredState::Foreign(_)
        ));
        // Flipping the (MAC-covered) provisioned bit breaks it too.
        let mut flipped = v.clone();
        flipped["provisioned"] = serde_json::json!(false);
        kv.put(
            "managed-sql-owned/acme/pg/t",
            serde_json::to_vec(&flipped).unwrap(),
        )
        .await
        .unwrap();
        assert!(matches!(
            creds.state("acme", "pg/t").await.unwrap(),
            CredState::Foreign(_)
        ));
        kv.put("managed-sql-owned/acme/pg/t", raw).await.unwrap();
        assert_eq!(
            creds.state("acme", "pg/t").await.unwrap(),
            CredState::Owned { provisioned: true }
        );
    }

    /// LOW-4 (round 4): concurrent FIRST mints of one credential (as on two nodes) converge on ONE
    /// password — the losers wait for the winner and use its credential, never a second one.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_first_mints_converge_on_one_credential() {
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        create_test_projects(&kv, TEST_PROJECTS).await;
        let mut tasks = Vec::new();
        for _ in 0..8 {
            // Separate credential stores (no shared in-process state but the KV) — like nodes.
            let creds = ManagedSqlCredentials::new(kv.clone(), Arc::new(ReverseEnvelope));
            tasks.push(tokio::spawn(async move {
                creds.mint("acme", "pg/race", false).await
            }));
        }
        let mut pws = std::collections::BTreeSet::new();
        for t in tasks {
            pws.insert(t.await.unwrap().expect("every racer gets the credential"));
        }
        assert_eq!(pws.len(), 1, "one password, whoever won: {pws:?}");
        let creds = ManagedSqlCredentials::new(kv.clone(), Arc::new(ReverseEnvelope));
        assert_eq!(
            creds.read("acme", "pg/race").await.unwrap(),
            pws.into_iter().next().unwrap()
        );

        // A crashed mint that claimed the marker but never wrote the credential does not wedge
        // the key: the next mint replaces the stale claim.
        kv.put("managed-sql-owned/acme/pg/crashed", b"{}".to_vec())
            .await
            .unwrap();
        creds.mint("acme", "pg/crashed", true).await.unwrap();
        assert_eq!(
            creds.state("acme", "pg/crashed").await.unwrap(),
            CredState::Owned { provisioned: true }
        );
    }

    /// MEDIUM-1 (round 4): a project whose incarnation is STALE (its name was deleted and
    /// re-created by a node that does not track incarnations) gets NOTHING: no mint (which would
    /// otherwise write a credential + marker under the sentinel), no read.
    #[tokio::test]
    async fn a_stale_incarnation_refuses_every_mint_and_read() {
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        create_test_projects(&kv, TEST_PROJECTS).await;
        let creds = ManagedSqlCredentials::new(kv.clone(), Arc::new(ReverseEnvelope));
        creds.mint("acme", "pg/t", true).await.unwrap();
        // A 0.77 delete + re-create: the record changes, `projectinc/` stays.
        write_legacy_record(&kv, "acme", 999).await;
        let err = creds.mint("acme", "pg/new", true).await.unwrap_err();
        assert!(err.contains("STALE"), "{err}");
        assert!(
            kv.get("managed-sql-cred/acme/pg/new")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            kv.get("managed-sql-owned/acme/pg/new")
                .await
                .unwrap()
                .is_none()
        );
        let err = creds.read("acme", "pg/t").await.unwrap_err();
        assert!(err.contains("STALE"), "{err}");
    }

    /// LOW-4 (round 4): a mint that finds the marker already CLAIMED (another node is between its
    /// marker write and its credential write) waits for that credential and returns IT — never
    /// overwriting the claim with a second password.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_mint_meeting_a_claim_waits_for_the_winners_credential() {
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        create_test_projects(&kv, TEST_PROJECTS).await;
        let env: Arc<dyn KeyEnvelope> = Arc::new(ReverseEnvelope);
        let creds = ManagedSqlCredentials::new(kv.clone(), env.clone());
        let key = ManagedSqlCredentials::key("acme", "pg/claimed");
        let inc = creds.incarnation("acme").await.unwrap();
        let winner_blob = env.wrap(b"winner-password").await.unwrap();
        let marker = creds
            .marker_bytes(&key, &inc, &winner_blob, true)
            .await
            .unwrap();
        kv.put("managed-sql-owned/acme/pg/claimed", marker)
            .await
            .unwrap();
        let writer = {
            let kv = kv.clone();
            let key = key.clone();
            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                kv.put(&key, winner_blob).await.unwrap();
            })
        };
        let pw = creds.mint("acme", "pg/claimed", true).await.unwrap();
        writer.await.unwrap();
        assert_eq!(
            pw, "winner-password",
            "the loser uses the winner's credential"
        );
        assert_eq!(
            creds.read("acme", "pg/claimed").await.unwrap(),
            "winner-password"
        );
    }

    /// A credential an older version wrote has no marker: under a project created by THIS
    /// version it is foreign; under a pre-incarnation project it is adopted on first use (the
    /// marker written then) — unless a legacy soft-delete tombstone claims it.
    #[tokio::test]
    async fn unmarked_credentials_are_adopted_only_under_pre_incarnation_projects() {
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        crate::managed_sql::create_test_projects(&kv, crate::managed_sql::TEST_PROJECTS).await;
        let creds = ManagedSqlCredentials::new(kv.clone(), Arc::new(ReverseEnvelope));
        let sealed = |pw: &str| pw.bytes().rev().collect::<Vec<u8>>();

        // Fresh incarnation: an unmarked credential is refused.
        create_project(&kv, "fresh").await;
        kv.put("managed-sql-cred/fresh/pg/t", sealed("old"))
            .await
            .unwrap();
        assert!(matches!(
            creds.state("fresh", "pg/t").await.unwrap(),
            CredState::Foreign(_)
        ));
        assert!(creds.read("fresh", "pg/t").await.is_err());

        // LOW-2 (round 4): a name with NO project record is refused outright — never adopted,
        // never minted.
        kv.put("managed-sql-cred/nobody/pg/t", sealed("x"))
            .await
            .unwrap();
        let err = creds.state("nobody", "pg/t").await.unwrap_err();
        assert!(err.contains("no project record"), "{err}");
        assert!(creds.mint("nobody", "pg/u", true).await.is_err());
        assert!(
            kv.get("managed-sql-cred/nobody/pg/u")
                .await
                .unwrap()
                .is_none()
        );

        // Pre-incarnation (a record written by 0.77: no incarnation): adopted, marker written.
        write_legacy_record(&kv, "legacy", 100).await;
        kv.put("managed-sql-cred/legacy/pg/t", sealed("kept"))
            .await
            .unwrap();
        assert_eq!(
            creds.state("legacy", "pg/t").await.unwrap(),
            CredState::LegacyUnbound
        );
        assert_eq!(creds.read("legacy", "pg/t").await.unwrap(), "kept");
        assert!(
            kv.get("managed-sql-owned/legacy/pg/t")
                .await
                .unwrap()
                .is_some(),
            "the adoption writes the marker"
        );
        assert_eq!(
            creds.state("legacy", "pg/t").await.unwrap(),
            CredState::Owned { provisioned: true }
        );

        // A legacy tombstone kept this credential for its soft-deleted tenant → never adopted.
        kv.put("managed-sql-cred/legacy/pg/gone", sealed("theirs"))
            .await
            .unwrap();
        kv.put(
            "managed-sql-cred/legacy/pg/gone/owner",
            sealed("theirs-owner"),
        )
        .await
        .unwrap();
        let ts = crate::tenant_tombstone::Tombstone {
            version: 1,
            project: "legacy".into(),
            renamed_db: "db__deleted_5".into(),
            cred_workload: "pg/gone".into(),
            ..Default::default()
        };
        crate::tenant_tombstone::put(&kv, creds.envelope(), &ts)
            .await
            .unwrap();
        for w in ["pg/gone", "pg/gone/owner"] {
            assert!(
                matches!(
                    creds.state("legacy", w).await.unwrap(),
                    CredState::Foreign(_)
                ),
                "{w}"
            );
        }
    }

    #[test]
    fn server_env_recipe_per_engine() {
        let pg = managed_db_server_env(ExternalSqlKind::Postgres, "analytics", "app", "pw");
        assert_eq!(
            pg,
            vec![
                ("POSTGRES_USER".into(), "app".into()),
                ("POSTGRES_PASSWORD".into(), "pw".into()),
                ("POSTGRES_DB".into(), "analytics".into()),
            ]
        );
        let my = managed_db_server_env(ExternalSqlKind::Mysql, "shop", "app", "pw");
        // MySQL needs a root password to initialize, plus the app user/db.
        assert!(my.contains(&("MYSQL_USER".into(), "app".into())));
        assert!(my.contains(&("MYSQL_DATABASE".into(), "shop".into())));
        assert!(my.contains(&("MYSQL_ROOT_PASSWORD".into(), "pw".into())));
    }

    use crate::config::ExternalDatabaseConfig;
    use std::collections::BTreeMap;

    fn db(
        kind: &str,
        compute: Option<&str>,
        url_env: &str,
        pw_env: Option<&str>,
    ) -> ExternalDatabaseConfig {
        ExternalDatabaseConfig {
            kind: kind.into(),
            url_env: url_env.into(),
            compute: compute.map(Into::into),
            database: compute.map(|_| "analytics".into()),
            user: compute.map(|_| "app".into()),
            password_env: pw_env.map(Into::into),
            ..Default::default()
        }
    }

    /// A fresh `(DeployStore, ManagedSqlCredentials)` sharing one in-memory KV, for the
    /// claimant/F4 tests. With no workloads registered, the deploy-store (node-default pg) step
    /// finds nothing, so the config-driven assertions exercise steps (1) and (3).
    fn deploy_and_creds() -> (DeployStore, ManagedSqlCredentials) {
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        create_test_projects_blocking(&kv, TEST_PROJECTS);
        let deploy = DeployStore::new(Arc::new(NullStorage), kv.clone());
        let creds = ManagedSqlCredentials::new(kv, Arc::new(ReverseEnvelope));
        (deploy, creds)
    }

    /// Register a minimal compute workload under `project` (the claimant reads only `.name`).
    async fn reg_workload(deploy: &DeployStore, project: &str, name: &str) {
        let wl = boatramp_core::compute::ComputeWorkload {
            version: boatramp_core::SCHEMA_VERSION,
            name: name.to_string(),
            active: "0".repeat(64),
            replicas: 1,
            placement: Default::default(),
            priority: Default::default(),
        };
        deploy
            .set_compute_workload(boatramp_core::project::ProjectRef::new(project), &wl)
            .await
            .expect("register workload");
    }

    /// Security HIGH-1: the orphan dynamic-cred sweep DROPS a sealed dynamic credential whose
    /// owning replica is gone (not in the live set) and LEAVES one whose replica is still live
    /// — tenant-correct selection, exercised in dry-run (which identifies the orphans without
    /// touching the live DB). The actual revoke DDL + KV delete are proved by the lighthouse
    /// live gate + `drop_dynamic_role_ddl` unit tests.
    #[tokio::test]
    async fn dynamic_cred_sweep_selects_orphans_and_spares_live_replicas() {
        use crate::dynamic_creds::dynamic_cred_workload_key;

        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        crate::managed_sql::create_test_projects(&kv, crate::managed_sql::TEST_PROJECTS).await;
        let deploy = DeployStore::new(Arc::new(NullStorage), kv.clone());

        // Seal two per-replica dynamic-cred keys for tenant `acme` on the shared `pg` server:
        // replica -0 (its owning replica is GONE) and -1 (still live).
        let seed = ManagedSqlCredentials::new(kv.clone(), Arc::new(ReverseEnvelope));
        for inst in ["acme-web-0", "acme-web-1"] {
            seed.mint("acme", &dynamic_cred_workload_key("pg", "acme", inst), true)
                .await
                .unwrap();
        }
        // A non-dynamic persistent credential (the shared superuser) must be ignored entirely.
        seed.mint("default", "pg", true).await.unwrap();

        // A Shared, project-scoped managed binding on compute `pg`, so `resolve_spec` resolves
        // the owner-role model the sweep rebuilds the revoke target from.
        let mut binding = db("postgres", Some("pg"), "", None);
        binding.tenant = crate::config::TenantIsolation::Shared;
        binding.tenant_scope = crate::config::TenantScope::Project;
        let mut dbs = BTreeMap::new();
        dbs.insert("app".to_string(), binding);

        let env = ManagedDbEnv::from_config(
            &dbs,
            ManagedSqlCredentials::new(kv.clone(), Arc::new(ReverseEnvelope)),
            ManagedDbPrivilege::default(),
            deploy,
            std::collections::BTreeSet::new(),
        );

        // Live set holds only replica -1 → only -0 is an orphan.
        let live: std::collections::HashSet<(String, String)> =
            [("acme".to_string(), "acme-web-1".to_string())]
                .into_iter()
                .collect();
        let swept = env
            .sweep_orphan_dynamic_db_creds(&live, true)
            .await
            .unwrap();
        assert_eq!(
            swept.len(),
            1,
            "exactly the one orphan is selected: {swept:?}"
        );
        assert_eq!(swept[0].instance_id, "acme-web-0");
        assert_eq!(swept[0].project, "acme");
        assert_eq!(swept[0].compute, "pg");
        assert!(!swept[0].dropped, "dry-run identifies but does not drop");
        assert!(
            !swept[0].role.is_empty() && swept[0].role.len() <= 32,
            "the dropped role name is derived + bounded: {}",
            swept[0].role
        );

        // With BOTH replicas live, nothing is swept (a cred with a live replica is left).
        let both: std::collections::HashSet<(String, String)> = [
            ("acme".to_string(), "acme-web-0".to_string()),
            ("acme".to_string(), "acme-web-1".to_string()),
        ]
        .into_iter()
        .collect();
        assert!(
            env.sweep_orphan_dynamic_db_creds(&both, true)
                .await
                .unwrap()
                .is_empty(),
            "no cred is swept while its owning replica is live"
        );

        // With NEITHER live, both dynamic creds are orphans — and the superuser key is never
        // mistaken for one.
        let none: std::collections::HashSet<(String, String)> = std::collections::HashSet::new();
        let all = env
            .sweep_orphan_dynamic_db_creds(&none, true)
            .await
            .unwrap();
        assert_eq!(all.len(), 2, "both dynamic creds are orphans: {all:?}");
    }

    /// MEDIUM-1 (security review): the sweep keys keep/drop on the `(consumer_project,
    /// instance_id)` PAIR, so a live replica in a DIFFERENT project whose `compute_instance_id`
    /// hyphen-join ALIASES an orphan's id cannot mask (and indefinitely preserve) that orphan.
    /// `compute_instance_id` joins `"{project}-{workload}-{replica}"`, so project `acme` +
    /// workload `web-api` and project `acme-web` + workload `api` both yield `"acme-web-api-0"`;
    /// a bare-id live set would KEEP the `acme` orphan forever. The pair set drops it.
    #[tokio::test]
    async fn dynamic_cred_sweep_pair_key_defeats_instance_id_aliasing() {
        use crate::dynamic_creds::dynamic_cred_workload_key;

        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        crate::managed_sql::create_test_projects(&kv, crate::managed_sql::TEST_PROJECTS).await;
        let deploy = DeployStore::new(Arc::new(NullStorage), kv.clone());

        // An orphaned dynamic cred for project `acme`, replica id `acme-web-api-0`
        // (project `acme` + workload `web-api` + replica 0 — its owning replica is GONE).
        let seed = ManagedSqlCredentials::new(kv.clone(), Arc::new(ReverseEnvelope));
        seed.mint(
            "acme",
            &dynamic_cred_workload_key("pg", "acme", "acme-web-api-0"),
            true,
        )
        .await
        .unwrap();

        let mut binding = db("postgres", Some("pg"), "", None);
        binding.tenant = crate::config::TenantIsolation::Shared;
        binding.tenant_scope = crate::config::TenantScope::Project;
        let mut dbs = BTreeMap::new();
        dbs.insert("app".to_string(), binding);
        let env = ManagedDbEnv::from_config(
            &dbs,
            ManagedSqlCredentials::new(kv.clone(), Arc::new(ReverseEnvelope)),
            ManagedDbPrivilege::default(),
            deploy,
            std::collections::BTreeSet::new(),
        );

        // Precondition: the two (project, workload) splits DO alias on one instance_id.
        assert_eq!(
            boatramp_core::compute::compute_instance_id("acme-web", "api", 0),
            boatramp_core::compute::compute_instance_id("acme", "web-api", 0),
            "the two (project,workload) splits must alias for this test to be meaningful"
        );

        // A DIFFERENT project's LIVE replica whose id ALIASES the orphan's: project `acme-web`
        // + workload `api` + replica 0 → `"acme-web-api-0"`. Under the OLD bare-id check this
        // masked the `acme` orphan and KEPT it; under the pair check it does not.
        let live: std::collections::HashSet<(String, String)> =
            [("acme-web".to_string(), "acme-web-api-0".to_string())]
                .into_iter()
                .collect();
        let swept = env
            .sweep_orphan_dynamic_db_creds(&live, true)
            .await
            .unwrap();
        assert_eq!(
            swept.len(),
            1,
            "the aliasing live replica in a different project must NOT mask the orphan: {swept:?}"
        );
        assert_eq!(swept[0].project, "acme");
        assert_eq!(swept[0].instance_id, "acme-web-api-0");
    }

    #[tokio::test]
    async fn legacy_data_claimant_is_the_sole_or_designated_managed_db_else_none() {
        let (deploy, creds) = deploy_and_creds();
        // No managed DB ⇒ no claimant.
        assert_eq!(
            legacy_data_volume_claimant(&BTreeMap::new(), &deploy, &creds).await,
            None
        );

        // Exactly ONE managed co-located DB ⇒ it is the unambiguous owner (no flag needed).
        let mut one = BTreeMap::new();
        one.insert("app".to_string(), db("postgres", Some("pg"), "", None));
        assert_eq!(
            legacy_data_volume_claimant(&one, &deploy, &creds).await,
            Some(("default".to_string(), "pg".to_string()))
        );

        // TWO co-located managed DBs, none designated ⇒ AMBIGUOUS ⇒ None (fail closed).
        let mut two = BTreeMap::new();
        two.insert("app".to_string(), db("postgres", Some("pg"), "", None));
        two.insert(
            "control".to_string(),
            db("postgres", Some("control"), "", None),
        );
        assert_eq!(
            legacy_data_volume_claimant(&two, &deploy, &creds).await,
            None
        );

        // ...resolved by designating the owner on exactly ONE binding.
        let mut designated = two.clone();
        designated.get_mut("app").unwrap().adopt_legacy_data_volume = true;
        assert_eq!(
            legacy_data_volume_claimant(&designated, &deploy, &creds).await,
            Some(("default".to_string(), "pg".to_string()))
        );

        // Two designations contradict each other ⇒ still ambiguous ⇒ None.
        let mut both = two.clone();
        both.get_mut("app").unwrap().adopt_legacy_data_volume = true;
        both.get_mut("control").unwrap().adopt_legacy_data_volume = true;
        assert_eq!(
            legacy_data_volume_claimant(&both, &deploy, &creds).await,
            None
        );

        // BYO (password_env / url_env) bindings aren't managed ⇒ don't count.
        let mut mixed = BTreeMap::new();
        mixed.insert("app".to_string(), db("postgres", Some("pg"), "", None));
        mixed.insert(
            "byo".to_string(),
            db("postgres", Some("pg2"), "", Some("PW")),
        );
        mixed.insert("ext".to_string(), db("mysql", None, "URL", None));
        assert_eq!(
            legacy_data_volume_claimant(&mixed, &deploy, &creds).await,
            Some(("default".to_string(), "pg".to_string()))
        );
    }

    #[tokio::test]
    async fn legacy_data_claimant_recognizes_the_node_default_pg_with_empty_config() {
        // The mainline turnkey recovery: EMPTY node-static `databases` config, but the deploy
        // store holds the node-default pg (workload "pg") that owns `<volumes>/data`, alongside an
        // APPLIED `control` db (workload `bramp-db-…`, no data) that also collided. The claimant
        // must recognize "pg" as the owner WITHOUT any config/flag — from the deploy store + the
        // node-minted sealed credential, excluding the `bramp-db-` applied db.
        let (deploy, creds) = deploy_and_creds();
        reg_workload(&deploy, "default", "pg").await;
        reg_workload(&deploy, "default", "bramp-db-ctrl").await;
        // Seal node-minted managed credentials for BOTH (the applied `control` has one too).
        creds.mint("default", "pg", true).await.unwrap();
        creds.mint("default", "bramp-db-ctrl", true).await.unwrap();
        // A co-located GENERIC (unsealed) workload under default must NOT be considered.
        reg_workload(&deploy, "default", "sidecar").await;

        assert_eq!(
            legacy_data_volume_claimant(&BTreeMap::new(), &deploy, &creds).await,
            Some(("default".to_string(), "pg".to_string())),
            "node-default pg recognized as the legacy `data` owner with no config/flag; the \
             bramp-db applied db and the unsealed sidecar are excluded"
        );

        // Mutation sense: a SECOND node-minted non-`bramp-db` default workload makes it ambiguous
        // (the node can no longer prove which owns the shared cluster) ⇒ fail closed.
        reg_workload(&deploy, "default", "pg2").await;
        creds.mint("default", "pg2", true).await.unwrap();
        assert_eq!(
            legacy_data_volume_claimant(&BTreeMap::new(), &deploy, &creds).await,
            None,
            "two node-default-shaped workloads ⇒ ambiguous ⇒ fail closed"
        );
    }

    #[tokio::test]
    async fn authorized_legacy_migrations_covers_claimant_and_sealed_non_default_single() {
        // F4's node-trusted authorized set: the `data` claimant + every non-default managed Single
        // tenant (node-minted sealed credential). A non-default UNSEALED (generic/PUT) workload and
        // the `default` project rows are excluded.
        let (deploy, creds) = deploy_and_creds();
        reg_workload(&deploy, "acme", "pg-acme_a").await;
        creds.mint("acme", "pg-acme_a", true).await.unwrap(); // node-minted Single ⇒ authorized
        reg_workload(&deploy, "beta", "pg-beta_b").await;
        creds.mint("beta", "pg-beta_b", true).await.unwrap(); // node-minted Single ⇒ authorized
        reg_workload(&deploy, "evil", "stolen").await; // UNSEALED (PUT) ⇒ NOT authorized
        reg_workload(&deploy, "default", "pg").await; // default row ⇒ excluded (the `data` case)

        let claimant = Some(("default".to_string(), "pg".to_string()));
        let mut auth = authorized_legacy_migrations(&deploy, &creds, &claimant).await;
        auth.sort();
        assert_eq!(
            auth,
            vec![
                (
                    "acme".to_string(),
                    "pg-acme_a".to_string(),
                    "pg-acme_a".to_string()
                ),
                (
                    "beta".to_string(),
                    "pg-beta_b".to_string(),
                    "pg-beta_b".to_string()
                ),
                ("default".to_string(), "pg".to_string(), "data".to_string()),
            ],
            "authorized = claimant's `data` + each sealed non-default Single; the unsealed PUT \
             workload is excluded"
        );
    }

    #[tokio::test]
    async fn managed_db_env_only_covers_managed_workloads() {
        let mut dbs = BTreeMap::new();
        // Managed: compute-backed, no password_env.
        dbs.insert(
            "analytics".to_string(),
            db("postgres", Some("pg"), "", None),
        );
        // Bring-your-own credential: compute-backed WITH password_env → not managed.
        dbs.insert(
            "byo".to_string(),
            db("postgres", Some("pg2"), "", Some("PG2_PW")),
        );
        // Bring-your-own URL: not compute-backed → not managed.
        dbs.insert("ext".to_string(), db("mysql", None, "MYSQL_URL", None));

        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        crate::managed_sql::create_test_projects(&kv, crate::managed_sql::TEST_PROJECTS).await;
        let creds = ManagedSqlCredentials::new(kv, Arc::new(ReverseEnvelope));
        let env = ManagedDbEnv::from_config(
            &dbs,
            creds,
            ManagedDbPrivilege::default(),
            DeployStore::new(Arc::new(NullStorage), Arc::new(MemoryKv::new())),
            std::collections::BTreeSet::new(),
        );
        assert!(!env.is_empty());

        // The managed workload gets a rootless privilege directive by default; the
        // non-managed ones get none.
        assert_eq!(
            env.managed_db_privilege("default", "pg").await,
            Some(PrivilegeDirective::Rootless { uid: 999, gid: 999 })
        );
        assert_eq!(env.managed_db_privilege("default", "nope").await, None);

        // The managed workload gets its server-init env, sealed-password-derived.
        let pg = env.managed_db_env("default", "pg").await;
        assert!(pg.contains(&("POSTGRES_USER".into(), "app".into())));
        assert!(pg.contains(&("POSTGRES_DB".into(), "analytics".into())));
        let password = pg
            .iter()
            .find(|(k, _)| k == "POSTGRES_PASSWORD")
            .map(|(_, v)| v.clone())
            .expect("password present");
        assert_eq!(password.len(), 64, "managed 32-byte hex password");
        // Idempotent: the same sealed credential each call.
        let pg2 = env.managed_db_env("default", "pg").await;
        assert_eq!(pg, pg2);

        // The BYO-credential + BYO-URL workloads are NOT managed here.
        assert!(env.managed_db_env("default", "pg2").await.is_empty());
        assert!(env.managed_db_env("default", "nope").await.is_empty());
    }

    /// Build a minimal `Single`/`Project` managed-pg [`ApplyDatabase`] (what `boatramp
    /// apply`'s `databases:` block lowers to) for the applied-db resolve tests.
    fn applied_pg(name: &str) -> boatramp_core::compute::ApplyDatabase {
        use boatramp_core::compute::{ApplyDatabase, ApplyDatabaseKind};
        // A minimal `Single`/`Project` managed-pg DB — every optional knob at its default,
        // so this is exactly `new(name, kind)`.
        ApplyDatabase::new(name.to_string(), ApplyDatabaseKind::Postgres)
    }

    /// THE TURNKEY RECOVERY GATE — `APPLIED-DB SERVER-INIT ENV RESOLVED`.
    ///
    /// A turnkey, ENV-configured node with EMPTY node-static `[databases]` must still
    /// inject the sealed server-init credential into a managed db DECLARED via `boatramp
    /// apply` (stored at `project/<proj>/database/<name>`, launched as the derived
    /// `bramp-db-<digest>` workload). Each assertion observes a CONCRETE outcome (the
    /// env vars, the password length, the exact sealed key), so a mutation that neuters
    /// the deploy-store fallback flips a real assertion.
    #[tokio::test]
    async fn managed_db_env_resolves_an_applied_db_from_the_deploy_store() {
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        crate::managed_sql::create_test_projects(&kv, crate::managed_sql::TEST_PROJECTS).await;
        let deploy = DeployStore::new(Arc::new(NullStorage), kv.clone());
        let creds = ManagedSqlCredentials::new(kv.clone(), Arc::new(ReverseEnvelope));

        // (1) A `Single`/`Project` managed pg declared under the reserved `default`
        // project (the dominant turnkey case). Its server workload is the BARE derived
        // name (default tenant, no `-<ident>` suffix).
        let name = "orders";
        deploy
            .set_project_database(ProjectRef::new("default"), &applied_pg(name))
            .await
            .unwrap();

        // EMPTY node-static config — the whole point: the resolver must still be built
        // (the node.rs gate fix) and resolve from the deploy store.
        let env = ManagedDbEnv::from_config(
            &BTreeMap::new(),
            creds,
            ManagedDbPrivilege::default(),
            deploy.clone(),
            std::collections::BTreeSet::new(),
        );
        assert!(
            env.is_empty(),
            "GATE: no node-static managed dbs configured"
        );

        // The launched workload is the derived `bramp-db-<digest>` of (default, orders).
        let workload = crate::managed_db_declare::derived_workload("default", name);
        assert!(
            workload.starts_with("bramp-db-"),
            "derived server workload keeps the reserved prefix"
        );

        // GATE: the applied db resolves — it gets its POSTGRES_* server-init env, with the
        // declaration's `name` as BOTH database and user (the managed lowering).
        let e = env.managed_db_env("default", &workload).await;
        assert!(
            e.contains(&("POSTGRES_USER".into(), name.into())),
            "GATE: applied db server-init env must carry POSTGRES_USER: {e:?}"
        );
        assert!(
            e.contains(&("POSTGRES_DB".into(), name.into())),
            "GATE: applied db server-init env must carry POSTGRES_DB: {e:?}"
        );
        let pw = e
            .iter()
            .find(|(k, _)| k == "POSTGRES_PASSWORD")
            .map(|(_, v)| v.clone())
            .expect("GATE: applied db server-init env must carry POSTGRES_PASSWORD");
        assert_eq!(
            pw.len(),
            64,
            "GATE: managed 32-byte hex password minted + sealed"
        );

        // Idempotent — the same sealed credential each call.
        assert_eq!(env.managed_db_env("default", &workload).await, e);

        // The privilege directive is returned too, so the stock image can init rootless.
        assert_eq!(
            env.managed_db_privilege("default", &workload).await,
            Some(PrivilegeDirective::Rootless { uid: 999, gid: 999 }),
            "GATE: an applied db still gets the rootless privilege directive"
        );

        // GATE: init password / connection password AGREE — the handler's connection path
        // (operator SQL) unseals EXACTLY the same `(project, workload)` key the init env
        // used. (`creds` moved into `env`; re-key over the shared kv with the same scheme.)
        let conn = ManagedSqlCredentials::new(kv.clone(), Arc::new(ReverseEnvelope));
        assert_eq!(
            conn.mint("default", &workload, true).await.unwrap(),
            pw,
            "GATE: the init and handler-connection passwords are the SAME sealed credential"
        );

        // (2) A `Single`/`Project` applied db under a NON-default project launches a
        // per-tenant `<derived>-<ident>` workload — the prefix arm must resolve it too.
        deploy
            .set_project_database(ProjectRef::new("acme"), &applied_pg(name))
            .await
            .unwrap();
        let derived_acme = crate::managed_db_declare::derived_workload("acme", name);
        let ident = boatramp_storage::tenant_provision::sanitize_ident("acme");
        let per_tenant = format!("{derived_acme}-{ident}");
        // A per-tenant server's credential is minted by provisioning (`provision_single`), never
        // by the launch env: before it is, the env is EMPTY (fail closed) …
        assert!(
            env.managed_db_env("acme", &per_tenant).await.is_empty(),
            "GATE: a launch never mints a per-tenant credential provisioning did not create"
        );
        conn.mint("acme", &per_tenant, true).await.unwrap();
        // … and once it is, the env resolves.
        let e2 = env.managed_db_env("acme", &per_tenant).await;
        assert!(
            e2.contains(&("POSTGRES_DB".into(), name.into())),
            "GATE: a non-default Single applied db's per-tenant workload resolves: {e2:?}"
        );

        // MUTATION SENSE — fail closed: a `bramp-db-`-shaped workload with NO matching
        // declaration resolves to NOTHING (empty env ⇒ image refuses to init), and a
        // non-prefixed unknown workload never even reads the store.
        assert!(
            env.managed_db_env("default", "bramp-db-0000000000000000000000000")
                .await
                .is_empty(),
            "GATE: an unmatched derived workload fails closed (no blank credential)"
        );
        assert!(env.managed_db_env("default", "random").await.is_empty());
        assert!(
            env.managed_db_privilege("default", "bramp-db-0000000000000000000000000")
                .await
                .is_none()
        );

        println!("APPLIED-DB SERVER-INIT ENV RESOLVED");
    }

    /// A `Shared` db declared in a NON-default project registers its server under the reserved
    /// `default` project; its server-init env must still resolve (from the declaring project's
    /// record) — before, the lookup searched only `default`'s declarations, so the server got an
    /// EMPTY env and never initialized. A `Single` declaration's bare derived name under `default`
    /// must NOT match (only a `Shared` server is registered there for another project).
    #[tokio::test]
    async fn managed_db_env_resolves_a_shared_db_declared_in_another_project() {
        use boatramp_core::compute::ApplyDatabaseTenant;
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        crate::managed_sql::create_test_projects(&kv, crate::managed_sql::TEST_PROJECTS).await;
        let deploy = DeployStore::new(Arc::new(NullStorage), kv.clone());
        let creds = ManagedSqlCredentials::new(kv.clone(), Arc::new(ReverseEnvelope));
        deploy
            .set_project_database(
                ProjectRef::new("acme"),
                &applied_pg("shareddb").with_tenant(ApplyDatabaseTenant::Shared),
            )
            .await
            .unwrap();
        deploy
            .set_project_database(ProjectRef::new("acme"), &applied_pg("singledb"))
            .await
            .unwrap();
        let env = ManagedDbEnv::from_config(
            &BTreeMap::new(),
            creds,
            ManagedDbPrivilege::default(),
            deploy.clone(),
            std::collections::BTreeSet::new(),
        );
        let server = crate::managed_db_declare::derived_workload("acme", "shareddb");
        let e = env.managed_db_env("default", &server).await;
        assert!(
            e.contains(&("POSTGRES_USER".into(), "shareddb".into()))
                && e.iter()
                    .any(|(k, v)| k == "POSTGRES_PASSWORD" && v.len() == 64),
            "a Shared server declared in another project gets its init env: {e:?}"
        );
        // A Single declaration's bare derived name is never a `default`-registered server.
        let single = crate::managed_db_declare::derived_workload("acme", "singledb");
        assert!(env.managed_db_env("default", &single).await.is_empty());
    }

    /// L3: when one `Single` compute base (`pg`) is a `-`-prefix of another
    /// (`pg-metrics`), a per-tenant workload `pg-metrics-<ident>` is a valid derived
    /// name for BOTH. `resolve_spec` must pick the **longest** matching base
    /// deterministically (`pg-metrics`), not whichever the HashMap iterates first, so
    /// the server-init env is filled from the right binding's database/user.
    #[tokio::test]
    async fn resolve_spec_prefers_the_longest_matching_single_base() {
        use crate::config::TenantIsolation;

        // Two Single bindings whose compute names are prefix-related. Give them
        // distinct databases so the resolved spec is observable.
        let mut pg = db("postgres", Some("pg"), "", None);
        pg.tenant = TenantIsolation::Single;
        pg.database = Some("appdb".into());
        pg.user = Some("app".into());

        let mut pg_metrics = db("postgres", Some("pg-metrics"), "", None);
        pg_metrics.tenant = TenantIsolation::Single;
        pg_metrics.database = Some("metricsdb".into());
        pg_metrics.user = Some("metrics".into());

        let mut dbs = BTreeMap::new();
        dbs.insert("analytics".to_string(), pg);
        dbs.insert("metrics".to_string(), pg_metrics);

        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        crate::managed_sql::create_test_projects(&kv, crate::managed_sql::TEST_PROJECTS).await;
        let creds = ManagedSqlCredentials::new(kv.clone(), Arc::new(ReverseEnvelope));
        // The per-tenant servers' credentials, as provisioning mints them.
        let seed = ManagedSqlCredentials::new(kv.clone(), Arc::new(ReverseEnvelope));
        for w in ["pg-metrics-acme", "pg-acme"] {
            seed.mint("acme", w, true).await.unwrap();
        }
        let env = ManagedDbEnv::from_config(
            &dbs,
            creds,
            ManagedDbPrivilege::default(),
            DeployStore::new(Arc::new(NullStorage), Arc::new(MemoryKv::new())),
            std::collections::BTreeSet::new(),
        );

        // A per-tenant workload of `pg-metrics` matches both `pg` and `pg-metrics`;
        // the longest base (`pg-metrics`) must win → the metrics database/user.
        let e = env.managed_db_env("acme", "pg-metrics-acme").await;
        assert!(
            e.contains(&("POSTGRES_DB".into(), "metricsdb".into())),
            "longest base (`pg-metrics`) must win over `pg`: {e:?}"
        );
        assert!(e.contains(&("POSTGRES_USER".into(), "metrics".into())));

        // A per-tenant workload of the shorter base still resolves to `pg`.
        let e = env.managed_db_env("acme", "pg-acme").await;
        assert!(e.contains(&("POSTGRES_DB".into(), "appdb".into())));
        assert!(e.contains(&("POSTGRES_USER".into(), "app".into())));

        // The privilege lookup uses the same resolver, so it is unambiguous too.
        assert_eq!(
            env.managed_db_privilege("acme", "pg-metrics-acme").await,
            Some(PrivilegeDirective::Rootless { uid: 999, gid: 999 })
        );
    }

    /// b1 (engage rls live): `serving_cache_names` maps a `(project, workload)` back to the
    /// OPERATOR-FACING binding name(s) the serve-process's SQL caches stamp their epoch under — the
    /// keys `invalidate_serving_backend` bumps. A node-static binding's compute matched EXACTLY (the
    /// base server / default-Single install) OR as a `-`-prefix base (a `Single` per-tenant
    /// `<base>-<ident>` workload); a workload no binding maps to yields nothing (nothing cached).
    #[tokio::test]
    async fn serving_cache_names_maps_workload_to_static_binding_names() {
        use crate::config::TenantIsolation;

        let mut analytics = db("postgres", Some("pg"), "", None);
        analytics.tenant = TenantIsolation::Single;
        let mut metrics = db("postgres", Some("pgx"), "", None);
        metrics.tenant = TenantIsolation::Single;

        let mut dbs = BTreeMap::new();
        dbs.insert("analytics".to_string(), analytics);
        dbs.insert("metrics".to_string(), metrics);

        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        crate::managed_sql::create_test_projects(&kv, crate::managed_sql::TEST_PROJECTS).await;
        let creds = ManagedSqlCredentials::new(kv, Arc::new(ReverseEnvelope));
        let env = ManagedDbEnv::from_config(
            &dbs,
            creds,
            ManagedDbPrivilege::default(),
            DeployStore::new(Arc::new(NullStorage), Arc::new(MemoryKv::new())),
            std::collections::BTreeSet::new(),
        );

        // Exact compute match (the base server / default-Single install) → the binding name.
        assert_eq!(
            env.serving_cache_names("acme", "pg").await,
            vec!["analytics".to_string()],
            "the base workload maps to exactly its binding name"
        );
        // A `Single` per-tenant `<base>-<ident>` workload maps back to the base binding — and NOT to
        // the unrelated `pgx`/`metrics` binding.
        let per_tenant = env.serving_cache_names("acme", "pg-acme").await;
        assert!(
            per_tenant.contains(&"analytics".to_string()),
            "a Single per-tenant `<base>-<ident>` workload maps to its base binding: {per_tenant:?}"
        );
        assert!(
            !per_tenant.contains(&"metrics".to_string()),
            "an unrelated binding must NOT be bumped: {per_tenant:?}"
        );
        // A workload no static binding maps to (and not a `bramp-db-…` applied one) → nothing.
        assert!(
            env.serving_cache_names("acme", "unrelated")
                .await
                .is_empty(),
            "a workload no serving binding maps to has nothing cached to invalidate"
        );
    }

    // --- cap-req #28 B3: declared-extension auto-creation (owner-gated) ---

    fn env_with_allowlist(trusted: &[&str]) -> ManagedDbEnv {
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        crate::managed_sql::create_test_projects_blocking(&kv, crate::managed_sql::TEST_PROJECTS);
        let creds = ManagedSqlCredentials::new(kv, Arc::new(ReverseEnvelope));
        ManagedDbEnv::from_config(
            &BTreeMap::new(),
            creds,
            ManagedDbPrivilege::default(),
            DeployStore::new(Arc::new(NullStorage), Arc::new(MemoryKv::new())),
            trusted.iter().map(|s| (*s).to_string()).collect(),
        )
    }

    fn pg_spec_with_extensions(extensions: &[&str]) -> ManagedDbSpec {
        ManagedDbSpec {
            kind: ExternalSqlKind::Postgres,
            database: "appdb".into(),
            user: "app".into(),
            tenant: crate::config::TenantIsolation::Single,
            extensions: extensions.iter().map(|s| (*s).to_string()).collect(),
            rls_session: false,
        }
    }

    #[tokio::test]
    async fn declared_extensions_not_on_the_allowlist_are_skipped_not_created() {
        // The owner-gated contract: a declared extension absent from the operator
        // trusted-extension allowlist is NOT auto-created. With an empty allowlist nothing
        // is allowlisted, so `create_declared_extensions` returns Ok WITHOUT attempting any
        // superuser connection (a connect would fail — there is no live endpoint — proving
        // the skip happened before it).
        let env = env_with_allowlist(&[]);
        let spec = pg_spec_with_extensions(&["vector"]);
        let out = env
            .create_declared_extensions("default", "bramp-db-x", &spec, "pw".into())
            .await;
        assert!(
            out.is_ok(),
            "a non-allowlisted extension is skipped, not an error: {out:?}"
        );
    }

    #[tokio::test]
    async fn no_declared_extensions_is_a_noop() {
        let env = env_with_allowlist(&["vector"]);
        let spec = pg_spec_with_extensions(&[]);
        assert!(
            env.create_declared_extensions("default", "bramp-db-x", &spec, "pw".into())
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn declared_extensions_on_mysql_are_ignored() {
        // MySQL has no CREATE EXTENSION — a declared extension there is ignored (no error,
        // no connection), even if it is on the allowlist.
        let env = env_with_allowlist(&["vector"]);
        let spec = ManagedDbSpec {
            kind: ExternalSqlKind::Mysql,
            database: "appdb".into(),
            user: "app".into(),
            tenant: crate::config::TenantIsolation::Single,
            extensions: vec!["vector".to_string()],
            rls_session: false,
        };
        assert!(
            env.create_declared_extensions("default", "bramp-db-x", &spec, "pw".into())
                .await
                .is_ok()
        );
    }

    // A no-op object store so a `DeployStore` can be built for the KV-only replica
    // state the endpoint resolver reads.
    use boatramp_core::{ByteStream, GetObject, ObjectMeta, PutMeta, Storage, StorageError};
    struct NullStorage;
    #[async_trait]
    impl Storage for NullStorage {
        async fn get(&self, _: &str) -> Result<GetObject, StorageError> {
            Err(StorageError::NotFound(String::new()))
        }
        async fn get_range(
            &self,
            _: &str,
            _: u64,
            _: Option<u64>,
        ) -> Result<GetObject, StorageError> {
            Err(StorageError::NotFound(String::new()))
        }
        async fn put(
            &self,
            _: &str,
            _: ByteStream,
            _: PutMeta,
        ) -> Result<ObjectMeta, StorageError> {
            Err(StorageError::unsupported("null"))
        }
        async fn head(&self, _: &str) -> Result<ObjectMeta, StorageError> {
            Err(StorageError::NotFound(String::new()))
        }
        async fn delete(&self, _: &str) -> Result<(), StorageError> {
            Ok(())
        }
        async fn list(&self, _: &str) -> Result<Vec<ObjectMeta>, StorageError> {
            Ok(Vec::new())
        }
    }

    fn replica(
        workload: &str,
        replica: u32,
        host: &str,
        port: u16,
        healthy: bool,
        phase: ReplicaPhase,
    ) -> boatramp_core::compute::ObservedInstance {
        use boatramp_core::compute::{Endpoint, InstanceHandle, Scheme};
        boatramp_core::compute::ObservedInstance {
            handle: InstanceHandle::new("default".into(), workload.into(), replica, String::new()),
            node: 0,
            backend: "fake".into(),
            endpoint: Endpoint::new(Scheme::Http, host.into(), port),
            region: None,
            healthy,
            started_at: None,
            phase,
            readiness: if healthy {
                boatramp_core::compute::Readiness::Provisioned
            } else {
                boatramp_core::compute::Readiness::Starting
            },
            data_dir: None,
            snapshot: None,
            active_spec: None,
            binding_key_fp: None,
        }
    }

    #[tokio::test]
    async fn endpoint_resolver_returns_only_healthy_running_replicas() {
        let deploy = DeployStore::new(Arc::new(NullStorage), Arc::new(MemoryKv::new()));
        let p = ProjectRef::DEFAULT;
        // Two healthy running replicas, one unhealthy, one parked (Zero).
        deploy
            .set_replica_state(
                p,
                &replica("pg", 0, "10.0.0.1", 5432, true, ReplicaPhase::Running),
            )
            .await
            .unwrap();
        deploy
            .set_replica_state(
                p,
                &replica("pg", 1, "10.0.0.2", 5432, true, ReplicaPhase::Running),
            )
            .await
            .unwrap();
        deploy
            .set_replica_state(
                p,
                &replica("pg", 2, "10.0.0.3", 5432, false, ReplicaPhase::Running),
            )
            .await
            .unwrap();
        deploy
            .set_replica_state(
                p,
                &replica("pg", 3, "10.0.0.4", 5432, false, ReplicaPhase::Zero),
            )
            .await
            .unwrap();

        let resolver = DeployEndpointResolver::new(deploy, "default");
        let mut eps = resolver.endpoints("pg").await.unwrap();
        eps.sort();
        assert_eq!(
            eps,
            vec![
                ("10.0.0.1".to_string(), 5432),
                ("10.0.0.2".to_string(), 5432)
            ],
            "only the healthy running replicas, unhealthy + Zero filtered out"
        );
        // A workload with no replicas resolves to nothing (a clear no-endpoint state).
        assert!(resolver.endpoints("absent").await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn endpoint_resolver_gate_filters_by_readiness_level() {
        use crate::config::ReadinessLevel;
        use boatramp_core::compute::Readiness;
        let deploy = DeployStore::new(Arc::new(NullStorage), Arc::new(MemoryKv::new()));
        let p = ProjectRef::DEFAULT;
        // Four running + healthy replicas at distinct readiness states.
        let mk = |rep: u32, host: &str, r: Readiness| {
            let mut s = replica("pg", rep, host, 5432, true, ReplicaPhase::Running);
            s.readiness = r;
            s
        };
        for s in [
            mk(0, "10.0.0.1", Readiness::Provisioned),
            mk(1, "10.0.0.2", Readiness::ServiceReady),
            mk(
                2,
                "10.0.0.3",
                Readiness::ProvisionFailed {
                    reason: "boom".into(),
                },
            ),
            mk(3, "10.0.0.4", Readiness::Starting),
        ] {
            deploy.set_replica_state(p, &s).await.unwrap();
        }
        let sorted = |mut v: Vec<(String, u16)>| {
            v.sort();
            v
        };

        // The strict default (`Provisioned`) → only the fully-provisioned replica routes.
        let provisioned = DeployEndpointResolver::new(deploy.clone(), "default");
        assert_eq!(
            sorted(provisioned.endpoints("pg").await.unwrap()),
            vec![("10.0.0.1".to_string(), 5432)],
            "Provisioned gate admits only Provisioned"
        );

        // Relaxed to `service_ready` → every replica that ANSWERED its probe
        // (Provisioned + ServiceReady + ProvisionFailed), but NOT the Starting one.
        let service = DeployEndpointResolver::new_gated(
            deploy.clone(),
            "default",
            ReadinessLevel::ServiceReady,
        );
        assert_eq!(
            sorted(service.endpoints("pg").await.unwrap()),
            vec![
                ("10.0.0.1".to_string(), 5432),
                ("10.0.0.2".to_string(), 5432),
                ("10.0.0.3".to_string(), 5432),
            ],
            "service_ready gate admits any replica that answered its probe, not Starting"
        );

        // Ungated (the provisioning/repair carve-out) → every healthy running replica,
        // readiness ignored, so it can reach a not-yet-Provisioned replica to make it so.
        let ungated = DeployEndpointResolver::new_ungated(deploy, "default");
        assert_eq!(
            sorted(ungated.endpoints("pg").await.unwrap()),
            vec![
                ("10.0.0.1".to_string(), 5432),
                ("10.0.0.2".to_string(), 5432),
                ("10.0.0.3".to_string(), 5432),
                ("10.0.0.4".to_string(), 5432),
            ],
            "ungated admits every healthy running replica regardless of readiness"
        );
    }

    /// A `Shared` binding registers exactly ONE shared server (bare `<compute>` under
    /// the reserved default project), idempotently + non-clobbering. Per-tenant DDL is
    /// lazy, so no envelope is needed for Shared boot-warm.
    #[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
    #[tokio::test]
    async fn auto_register_shared_registers_one_server_idempotently_and_never_clobbers() {
        use crate::config::TenantIsolation;
        use boatramp_core::compute::{ComputeWorkload, PlacementConstraints};

        let deploy = DeployStore::new(Arc::new(NullStorage), Arc::new(MemoryKv::new()));
        let p = ProjectRef::DEFAULT;

        let mut shared = db("postgres", Some("pg"), "", None);
        shared.tenant = TenantIsolation::Shared;

        let mut dbs = BTreeMap::new();
        dbs.insert("analytics".to_string(), shared);
        // BYO credential (compute-backed WITH password_env) → NOT managed, NOT registered.
        dbs.insert(
            "byo".to_string(),
            db("postgres", Some("byopg"), "", Some("PW")),
        );
        // BYO URL (not compute-backed) → NOT registered.
        dbs.insert("ext".to_string(), db("mysql", None, "MYSQL_URL", None));

        auto_register_managed_db_workloads(&deploy, &dbs).await;

        // The shared server workload was registered, desired 1 replica, spec stored.
        let wl = deploy
            .get_compute_workload(p, "pg")
            .await
            .unwrap()
            .expect("shared server workload `pg` auto-registered");
        assert_eq!(wl.replicas, 1);
        assert!(!wl.active.is_empty(), "an active spec hash was stored");
        assert!(
            deploy
                .get_compute_workload(p, "byopg")
                .await
                .unwrap()
                .is_none(),
            "a BYO-credential DB is not auto-registered"
        );

        // Idempotent: a second pass leaves the same active spec (no churn).
        auto_register_managed_db_workloads(&deploy, &dbs).await;
        let wl2 = deploy.get_compute_workload(p, "pg").await.unwrap().unwrap();
        assert_eq!(wl2.active, wl.active, "re-run is a no-op");

        // Non-clobbering: an operator-declared workload (apply / admin API) wins.
        let operator = ComputeWorkload {
            version: 1,
            name: "pg".to_string(),
            active: "operatorspec".to_string(),
            replicas: 3,
            placement: PlacementConstraints::default(),
            priority: Default::default(),
        };
        deploy.set_compute_workload(p, &operator).await.unwrap();
        auto_register_managed_db_workloads(&deploy, &dbs).await;
        let after = deploy.get_compute_workload(p, "pg").await.unwrap().unwrap();
        assert_eq!(
            after.replicas, 3,
            "auto-register must not overwrite the operator's workload"
        );
        assert_eq!(after.active, "operatorspec");
    }

    /// Seed a `project` that exists (so `list_projects` returns it) and has a deployed
    /// `site` (so `list_sites` returns it — the "has resources" signal). The project
    /// pointer goes through `put_project`; the site's current-deployment pointer is
    /// written directly (`project/<proj>/current/<site>`, per `deploy::keys::current`) —
    /// exactly what `activate` leaves behind, without needing a real blob backend.
    #[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
    async fn seed_project_with_site(
        deploy: &DeployStore,
        kv: &Arc<dyn KvStore>,
        project: &str,
        site: &str,
    ) {
        deploy
            .put_project(&boatramp_core::project::Project {
                version: 1,
                name: project.to_string(),
                created_at: 0,
                meta: Default::default(),
                config: Default::default(),
                secrets_ref: None,
            })
            .await
            .expect("seed the project pointer");
        let key = format!("project/{project}/current/{site}");
        kv.put(&key, b"deadbeef".to_vec())
            .await
            .expect("seed a current site deployment pointer");
    }

    /// Fix 1: a `Single` binding registers **nothing at boot** — even for a project with
    /// deployed resources. The per-tenant `pg-<ident>` is created durably by the lazy
    /// resolve (`provision_single`/`provision_tenant`) on the first `sql` use and
    /// relaunched by the reconcile; the old boot-warm enumerated projects by
    /// site/function (not `sql` use) and so over-warmed static-only projects into a
    /// spurious DB. There must be no bare `pg`/`default` and no `pg-<ident>` at boot.
    #[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
    #[tokio::test]
    async fn auto_register_single_registers_nothing_at_boot() {
        use crate::config::{TenantIsolation, TenantScope};
        use crate::tenant_sql::tenant_key;
        use boatramp_storage::tenant_provision::sanitize_ident;

        let store_kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        crate::managed_sql::create_test_projects(&store_kv, crate::managed_sql::TEST_PROJECTS)
            .await;
        let deploy = DeployStore::new(Arc::new(NullStorage), store_kv.clone());

        // A `exampleorg` project that HAS a site — under the old boot-warm this would have
        // been enumerated + provisioned into a `pg-<ident>`. It must NOT be now.
        seed_project_with_site(&deploy, &store_kv, "exampleorg", "app").await;

        let mut single = db("postgres", Some("pg"), "", None);
        single.tenant = TenantIsolation::Single; // (the default, made explicit)
        single.tenant_scope = TenantScope::Project;

        let mut dbs = BTreeMap::new();
        dbs.insert("main".to_string(), single);

        auto_register_managed_db_workloads(&deploy, &dbs).await;

        // No per-tenant `pg-<ident>` under the resourced project.
        let (raw, _is_default) = tenant_key(TenantScope::Project, "exampleorg", "");
        let derived = format!("pg-{}", sanitize_ident(&raw));
        assert!(
            deploy
                .get_compute_workload(ProjectRef::new("exampleorg"), &derived)
                .await
                .unwrap()
                .is_none(),
            "a Single binding must NOT boot-warm a per-tenant `pg-<ident>` (that is the lazy \
             resolve's job on first `sql` use)"
        );
        // No tenant-blind bare `pg`/`default` either.
        assert!(
            deploy
                .get_compute_workload(ProjectRef::DEFAULT, "pg")
                .await
                .unwrap()
                .is_none(),
            "a Single binding must NOT register a tenant-blind bare `pg`/`default`"
        );
        // Nothing anywhere — a Single binding is a complete no-op at boot.
        assert!(
            deploy
                .list_compute_workloads_all()
                .await
                .unwrap()
                .is_empty(),
            "a Single binding registers no managed workload at boot"
        );
    }

    /// Fix 1 (the over-warming bug proper): a `Single` binding + a project that owns ONLY
    /// a static site (never used `sql`) must register **no** managed workload at boot —
    /// no spurious `pg`/`pg-<ident>`. This is the exact repro (a static-only
    /// `default` was getting a bogus `pg`).
    #[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
    #[tokio::test]
    async fn auto_register_single_static_only_project_gets_no_db_at_boot() {
        use crate::config::{TenantIsolation, TenantScope};

        let store_kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        crate::managed_sql::create_test_projects(&store_kv, crate::managed_sql::TEST_PROJECTS)
            .await;
        let deploy = DeployStore::new(Arc::new(NullStorage), store_kv.clone());

        // The reserved `default` project owns only a static site — it has never resolved
        // `sql`, so no managed DB should ever be provisioned for it.
        seed_project_with_site(&deploy, &store_kv, "default", "www").await;

        let mut single = db("postgres", Some("pg"), "", None);
        single.tenant = TenantIsolation::Single;
        single.tenant_scope = TenantScope::Project;

        let mut dbs = BTreeMap::new();
        dbs.insert("main".to_string(), single);

        auto_register_managed_db_workloads(&deploy, &dbs).await;

        assert!(
            deploy
                .list_compute_workloads_all()
                .await
                .unwrap()
                .is_empty(),
            "a static-only project must not get a spurious managed `pg` at boot"
        );
    }

    /// Fix 2 (Bug 2, operator arm): for a `Single` project-scoped binding, operator
    /// `sql exec/query` must target the per-tenant workload `pg-<ident>` under the
    /// tenant's project and the per-tenant credential key — NOT the tenant-blind bare
    /// `pg`/`default`. Asserted on the pure `operator_target` derivation.
    #[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
    #[test]
    fn operator_target_single_targets_per_tenant_workload_and_cred() {
        use crate::config::{TenantIsolation, TenantScope};
        use crate::tenant_sql::tenant_key;
        use boatramp_storage::tenant_provision::sanitize_ident;

        let mut single = db("postgres", Some("pg"), "", None);
        single.tenant = TenantIsolation::Single;
        single.tenant_scope = TenantScope::Project;
        single.database = Some("appdb".into());
        single.user = Some("app".into());

        // Non-default project tenant → derived per-tenant workload under its project.
        let (raw, is_default) = tenant_key(TenantScope::Project, "exampleorg", "");
        assert!(!is_default);
        let ident = sanitize_ident(&raw);
        let derived = format!("pg-{ident}");

        let t = operator_target(&single, "exampleorg", "main").unwrap();
        assert_eq!(
            t.workload, derived,
            "targets the per-tenant workload, not bare `pg`"
        );
        assert_eq!(t.database, "appdb");
        assert_eq!(t.user, "app");
        assert_eq!(
            t.endpoint_project, "exampleorg",
            "a Single per-tenant workload's replicas live under its project"
        );
        // The credential key is the workload's OWN `(project, workload)` — matching
        // provision_single + the server-init env injector, so operator SQL unseals the
        // SAME password the container was initialized with.
        assert_eq!(t.cred_project, "exampleorg");
        assert_eq!(t.cred_workload, derived);
        assert_ne!(
            t.cred_workload, "pg",
            "never the bare tenant-blind workload"
        );

        // The reserved default project keeps the plain names (single-tenant install).
        let d = operator_target(&single, "default", "main").unwrap();
        assert_eq!(d.workload, "pg");
        assert_eq!(d.cred_project, "default");
        assert_eq!(d.cred_workload, "pg");
        assert_eq!(d.endpoint_project, "default");
    }

    /// Fix 2: a `Shared` binding's operator SQL targets the shared server as the
    /// superuser (credential under the reserved default project + bare `<compute>`)
    /// against the tenant's per-tenant database.
    #[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
    #[test]
    fn operator_target_shared_uses_superuser_cred_against_tenant_db() {
        use crate::config::{TenantIsolation, TenantScope};
        use crate::tenant_sql::tenant_key;
        use boatramp_core::project::DEFAULT_PROJECT;
        use boatramp_storage::tenant_provision::{sanitize_ident, tenant_db_name};

        let mut shared = db("postgres", Some("pg"), "", None);
        shared.tenant = TenantIsolation::Shared;
        shared.tenant_scope = TenantScope::Project;
        shared.database = Some("appdb".into());
        shared.user = Some("postgres".into());

        let (raw, _) = tenant_key(TenantScope::Project, "exampleorg", "");
        let ident = sanitize_ident(&raw);

        let t = operator_target(&shared, "exampleorg", "main").unwrap();
        // The shared server workload, the tenant's per-tenant database, superuser user.
        assert_eq!(t.workload, "pg");
        assert_eq!(t.database, tenant_db_name("appdb", &ident));
        assert_eq!(t.user, "postgres");
        // The superuser credential key — reserved default project + bare `<compute>`.
        assert_eq!(t.cred_project, DEFAULT_PROJECT);
        assert_eq!(t.cred_workload, "pg");
        assert_eq!(t.endpoint_project, DEFAULT_PROJECT);
    }

    /// Fix 2: a **site-scoped** managed DB has no single project-level database, so
    /// operator SQL fails with a clear error rather than hitting the wrong DB.
    #[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
    #[test]
    fn operator_target_site_scoped_errors_clearly() {
        use crate::config::{TenantIsolation, TenantScope};

        let mut site = db("postgres", Some("pg"), "", None);
        site.tenant = TenantIsolation::Single;
        site.tenant_scope = TenantScope::Site;

        let err = operator_target(&site, "exampleorg", "main").unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("site-scoped"),
            "the error explains a site-scoped DB needs a site: {msg}"
        );
    }

    // ---------------------------------------------------------------------------------------------
    // MySQL migration-substrate parity (host-side, no live DB needed).
    // ---------------------------------------------------------------------------------------------

    /// A [`NodeOperatorSql`] over a single bring-your-own-URL binding named `main` of engine `kind`,
    /// with optional `migration_url_env`. Runtime `url_env = RUNTIME_URL_ENV`. Host-env values are
    /// injected via `env` (a `MapEnv`) rather than the process environment.
    #[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
    fn op_for(
        kind: &str,
        migration_url_env: Option<&str>,
        env: boatramp_core::env::MapEnv,
    ) -> Arc<NodeOperatorSql> {
        use crate::config::{TenantIsolation, TenantScope};
        let mut databases = BTreeMap::new();
        databases.insert(
            "main".to_string(),
            ExternalDatabaseConfig {
                kind: kind.to_string(),
                url_env: "RUNTIME_URL_ENV".to_string(),
                migration_url_env: migration_url_env.map(Into::into),
                pool_max: Some(2),
                read_only: false,
                connect_timeout_secs: Some(5),
                tenant: TenantIsolation::Shared,
                tenant_scope: TenantScope::Project,
                ..Default::default()
            },
        );
        Arc::new(
            NodeOperatorSql::new(
                databases,
                Arc::new(MemoryKv::new()),
                None,
                DeployStore::new(Arc::new(NullStorage), Arc::new(MemoryKv::new())),
            )
            .with_env_source(Arc::new(env)),
        )
    }

    #[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
    fn runner_over(op: Arc<NodeOperatorSql>) -> NodeMigrationRunner {
        NodeMigrationRunner::new(op, std::collections::BTreeSet::new())
    }

    /// The engine gate admits BOTH Postgres and MySQL now (parity) over a NODE-STATIC binding
    /// (the no-regress case: static resolution is byte-identical), and returns the resolved engine;
    /// an unconfigured database is `NotConfigured`. The gate now resolves through `resolve_binding`
    /// (so it also reaches an APPLIED deploy-store db — covered live), hence `async`.
    #[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
    #[tokio::test]
    async fn engine_gate_admits_postgres_and_mysql() {
        let pg = runner_over(op_for("postgres", None, boatramp_core::env::MapEnv::new()));
        assert!(matches!(
            pg.engine_gate("default", "main").await,
            Ok(ExternalSqlKind::Postgres)
        ));
        let my = runner_over(op_for(
            "mysql",
            Some("X"),
            boatramp_core::env::MapEnv::new(),
        ));
        assert!(matches!(
            my.engine_gate("default", "main").await,
            Ok(ExternalSqlKind::Mysql)
        ));
        // An unknown database name is NotConfigured, not a panic.
        assert!(matches!(
            pg.engine_gate("default", "absent").await,
            Err(MigrationError::NotConfigured)
        ));
    }

    /// MySQL migrations REFUSE fail-closed when no distinct DDL identity is supplied (no
    /// `migration_url_env`) — the owner-role analog is mandatory; we never run DDL as the runtime
    /// tenant user. `preflight` surfaces the refusal (via `connect_ddl`).
    #[cfg(feature = "sql-mysql")]
    #[tokio::test]
    async fn mysql_refuses_without_a_distinct_ddl_user() {
        let sub = runner_over(op_for("mysql", None, boatramp_core::env::MapEnv::new()));
        let err = sub.preflight("default", "main").await.unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("migration_url_env") && msg.contains("distinct"),
            "MySQL migrate must refuse without a distinct DDL identity: {msg}"
        );
    }

    /// MySQL migrations REFUSE when `migration_url_env` resolves to the SAME connection as the
    /// runtime `url_env` — the DDL identity must be distinct from the runtime user.
    #[cfg(feature = "sql-mysql")]
    #[tokio::test]
    async fn mysql_refuses_when_ddl_url_equals_runtime_url() {
        // Same value for both env vars (injected via MapEnv) → refused.
        let env = boatramp_core::env::MapEnv::new()
            .with("RUNTIME_URL_ENV", "mysql://app:pw@localhost:3306/appdb")
            .with(
                "MIGRATE_URL_ENV_SAME",
                "mysql://app:pw@localhost:3306/appdb",
            );
        let sub = runner_over(op_for("mysql", Some("MIGRATE_URL_ENV_SAME"), env));
        let err = sub.preflight("default", "main").await.unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("SAME connection") || msg.contains("distinct"),
            "a DDL url identical to the runtime url must be refused: {msg}"
        );
    }

    /// The MySQL DDL identity's env var being unset (declared but absent) is a clear error, not a
    /// silent fallback to the runtime user.
    #[cfg(feature = "sql-mysql")]
    #[tokio::test]
    async fn mysql_ddl_url_env_unset_is_a_clear_error() {
        // The var is simply absent from the injected env (never set).
        let sub = runner_over(op_for(
            "mysql",
            Some("MIGRATE_URL_ENV_MISSING"),
            boatramp_core::env::MapEnv::new(),
        ));
        let err = sub.preflight("default", "main").await.unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("MIGRATE_URL_ENV_MISSING") && msg.contains("unset"),
            "an unset migration url env must be reported clearly: {msg}"
        );
    }

    /// A [`NodeMigrationRunner`] over a single MySQL binding whose runtime `url_env` and
    /// `migration_url_env` are the NAMED env vars, so a test can vary each independently (the shared
    /// `op_for` hardcodes `RUNTIME_URL_ENV`, which would race across parallel env-mutating tests).
    #[cfg(feature = "sql-mysql")]
    fn mysql_runner_with_env(
        runtime_env: &str,
        migrate_env: &str,
        env: boatramp_core::env::MapEnv,
    ) -> NodeMigrationRunner {
        use crate::config::{TenantIsolation, TenantScope};
        let mut databases = BTreeMap::new();
        databases.insert(
            "main".to_string(),
            ExternalDatabaseConfig {
                kind: "mysql".to_string(),
                url_env: runtime_env.to_string(),
                migration_url_env: Some(migrate_env.to_string()),
                pool_max: Some(2),
                read_only: false,
                connect_timeout_secs: Some(5),
                tenant: TenantIsolation::Shared,
                tenant_scope: TenantScope::Project,
                ..Default::default()
            },
        );
        runner_over(Arc::new(
            NodeOperatorSql::new(
                databases,
                Arc::new(MemoryKv::new()),
                None,
                DeployStore::new(Arc::new(NullStorage), Arc::new(MemoryKv::new())),
            )
            .with_env_source(Arc::new(env)),
        ))
    }

    /// [Security review HIGH-1] Distinctness is by **login username**, not byte-equality: a DDL DSN
    /// that authenticates as the SAME MySQL user as the runtime DSN is refused even when the two
    /// strings differ (equivalent DSNs — added query param, omitted default port, trailing `/`). A
    /// genuinely different username is allowed through the distinctness check (it then fails later
    /// only because there is no live DB, which is not this refusal).
    #[cfg(feature = "sql-mysql")]
    #[tokio::test]
    async fn mysql_refuses_same_username_even_when_dsn_strings_differ() {
        // Each pair: (runtime DSN, DDL DSN) that are byte-different but the SAME user → REFUSED.
        let same_user_pairs = [
            // Added `?charset=…` query param.
            (
                "mysql://app:pw@host:3306/db",
                "mysql://app:pw@host:3306/db?charset=utf8",
            ),
            // Default port present vs omitted.
            ("mysql://app:pw@host:3306/db", "mysql://app:pw@host/db"),
            // Trailing slash / no database segment.
            ("mysql://app:pw@host:3306/db", "mysql://app:pw@host:3306/"),
            // Same user, different password (still the same LOGIN identity for our purposes).
            (
                "mysql://app:pw@host/db",
                "mysql://app:other@host:3306/otherdb",
            ),
        ];
        for (i, (runtime, ddl)) in same_user_pairs.iter().enumerate() {
            let rvar = format!("HIGH1_RT_{i}");
            let mvar = format!("HIGH1_DDL_{i}");
            let env = boatramp_core::env::MapEnv::new()
                .with(rvar.clone(), *runtime)
                .with(mvar.clone(), *ddl);
            let sub = mysql_runner_with_env(&rvar, &mvar, env);
            let err = sub.preflight("default", "main").await.unwrap_err();
            let msg = err.to_string();
            assert!(
                msg.contains("SAME MySQL user") || msg.contains("SAME connection"),
                "same-username DSNs {runtime:?} vs {ddl:?} must be refused: {msg}"
            );
        }
    }

    /// [Security review HIGH-1] A genuinely DISTINCT username passes the distinctness check (it does
    /// NOT trip the same-user / same-connection refusal). It then fails only because no live MySQL
    /// is reachable — proving the refusal we assert against is the username barrier, not a connect
    /// failure.
    #[cfg(feature = "sql-mysql")]
    #[tokio::test]
    async fn mysql_allows_a_distinct_ddl_username() {
        // A connection-refused loopback port keeps the (expected) connect failure fast + offline.
        let env = boatramp_core::env::MapEnv::new()
            .with("HIGH1_RT_OK", "mysql://app:pw@127.0.0.1:1/db")
            .with("HIGH1_DDL_OK", "mysql://root_migrate:pw@127.0.0.1:1/db");
        let sub = mysql_runner_with_env("HIGH1_RT_OK", "HIGH1_DDL_OK", env);
        // preflight will try to connect lazily; with no live DB it errors, but NOT with the
        // distinctness refusal — that is the point of this test.
        let err = sub.preflight("default", "main").await.unwrap_err();
        let msg = err.to_string();
        assert!(
            !msg.contains("SAME MySQL user") && !msg.contains("SAME connection"),
            "a distinct DDL username must pass the distinctness barrier: {msg}"
        );
    }

    /// [Security review HIGH-2] A **compute-backed managed** MySQL binding (`compute` set, empty
    /// `url_env`) is refused outright for migration — boatramp cannot yet auto-derive a distinct
    /// least-privilege DDL identity, so the distinctness barrier can't be enforced and we fail
    /// closed rather than run DDL under-checked. The error names the unsupported case and the
    /// remedy.
    #[cfg(feature = "sql-mysql")]
    #[tokio::test]
    async fn mysql_refuses_compute_backed_managed_migration() {
        use crate::config::{TenantIsolation, TenantScope};
        let mut databases = BTreeMap::new();
        // Compute-backed managed: `compute` set, empty `url_env`, no `password_env` (managed cred).
        let mut cfg = db("mysql", Some("my-compute"), "", None);
        cfg.tenant = TenantIsolation::Shared;
        cfg.tenant_scope = TenantScope::Project;
        // Even if an operator ALSO set a migration_url_env, a compute-backed managed binding is
        // still refused this release (the runtime identity is the managed per-tenant user, which we
        // have no runtime URL to compare against).
        cfg.migration_url_env = Some("SOME_DDL_URL".to_string());
        databases.insert("main".to_string(), cfg);
        let sub = runner_over(Arc::new(NodeOperatorSql::new(
            databases,
            Arc::new(MemoryKv::new()),
            None,
            DeployStore::new(Arc::new(NullStorage), Arc::new(MemoryKv::new())),
        )));
        let err = sub.preflight("default", "main").await.unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("compute-backed managed MySQL migration is not supported"),
            "compute-backed managed MySQL migrate must be refused fail-closed: {msg}"
        );
    }

    /// The ledger identifier is dialect-quoted: `"…"."…"` on Postgres, `` `…`.`…` `` on MySQL —
    /// and the same InnoDB `boatramp_migrations` database name on MySQL.
    #[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
    #[test]
    fn ledger_name_is_dialect_quoted() {
        assert_eq!(
            NodeMigrationRunner::ledger(ExternalSqlKind::Postgres),
            "\"boatramp_migrations\".\"schema_migrations\""
        );
        assert_eq!(
            NodeMigrationRunner::ledger(ExternalSqlKind::Mysql),
            "`boatramp_migrations`.`schema_migrations`"
        );
    }

    /// The ledger INSERT is host-built, value-quoted, and identical in column shape across engines.
    #[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
    #[test]
    fn ledger_insert_quotes_all_values() {
        use boatramp_core::sql::{MigrationAction, MigrationStep};
        let step = MigrationStep {
            id: "0001_init".to_string(),
            action: MigrationAction::Sql {
                script: "CREATE TABLE t (id int)".to_string(),
                no_transaction: false,
            },
        };
        let sql = NodeMigrationRunner::ledger_insert(
            ExternalSqlKind::Mysql,
            &step,
            0,
            "abc123",
            LedgerOrigin::Apply,
        );
        assert!(sql.contains("`boatramp_migrations`.`schema_migrations`"));
        assert!(sql.contains("'0001_init'"));
        assert!(sql.contains("'abc123'"));
        assert!(sql.contains("'sql'"));
        assert!(sql.contains("'apply'"));
    }

    /// The guard tokenizer dialect follows the engine (MySQL vs Postgres).
    #[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
    #[test]
    fn guard_dialect_follows_engine() {
        use boatramp_core::sql::GuardDialect;
        assert_eq!(guard_dialect(ExternalSqlKind::Mysql), GuardDialect::Mysql);
        assert_eq!(
            guard_dialect(ExternalSqlKind::Postgres),
            GuardDialect::Postgres
        );
        // A MySQL `#` line comment hiding a COMMIT is NOT flagged (the engine strips it), while a
        // real COMMIT is — proving the substrate uses the MySQL lexer.
        assert!(!mentions_txn_control(
            "CREATE TABLE t (id int) # COMMIT",
            ExternalSqlKind::Mysql
        ));
        assert!(mentions_txn_control(
            "DROP TABLE t; COMMIT",
            ExternalSqlKind::Mysql
        ));
    }

    /// The partial-apply / mid-DDL notes carry the greppable `PARTIALLY APPLIED` marker on MySQL
    /// (an honest non-atomic report) and pass the raw error through untouched on Postgres.
    #[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
    #[test]
    fn mysql_partial_apply_notes_are_marked_and_postgres_passthrough() {
        let my_mid = mysql_multi_ddl_note(ExternalSqlKind::Mysql, "0002_x", "boom");
        assert!(my_mid.contains("PARTIALLY APPLIED") && my_mid.contains("0002_x"));
        assert!(my_mid.contains("boom"));
        let my_ledger = mysql_partial_apply_note(ExternalSqlKind::Mysql, "0002_x", "ledger down");
        assert!(my_ledger.contains("PARTIALLY APPLIED") && my_ledger.contains("unrecorded"));
        // Postgres passes the raw error through (its transactional path can't partially apply).
        assert_eq!(
            mysql_multi_ddl_note(ExternalSqlKind::Postgres, "0002_x", "boom"),
            "boom"
        );
        assert_eq!(
            mysql_partial_apply_note(ExternalSqlKind::Postgres, "0002_x", "boom"),
            "boom"
        );
    }

    /// The dispatcher routes each `(project, db)` to the correct engine's substrate: a `libsql` binding
    /// to the libsql runner, a Postgres/MySQL binding to the sqlx runner, and an unknown name to
    /// `NotConfigured` fail-closed. Asserted on the pure `routes_to_libsql` decision (no live DB), so a
    /// wrong route can't silently send a libsql DB to the sqlx path (or vice versa).
    #[cfg(feature = "migrate")]
    #[test]
    fn dispatch_routes_by_engine_kind() {
        let mut databases = BTreeMap::new();
        databases.insert("lite".to_string(), db("libsql", None, "", None));
        databases.get_mut("lite").unwrap().path = Some("/tmp/lite.db".into());
        databases.insert("pg".to_string(), db("postgres", None, "PG_URL", None));

        let op = Arc::new(NodeOperatorSql::new(
            databases.clone(),
            Arc::new(MemoryKv::new()),
            None,
            DeployStore::new(Arc::new(NullStorage), Arc::new(MemoryKv::new())),
        ));
        let dispatch =
            DispatchMigrationRunner::new(op, std::collections::BTreeSet::new(), databases);

        assert!(
            dispatch.routes_to_libsql("lite"),
            "a libsql binding routes to the libsql substrate"
        );
        assert!(
            !dispatch.routes_to_libsql("pg"),
            "a postgres binding does NOT route to the libsql substrate"
        );
        assert!(
            !dispatch.routes_to_libsql("absent"),
            "an unknown name does not route to libsql (the sqlx path then returns NotConfigured)"
        );
    }

    /// **Live gate (PLAN-managed-dependency-readiness WS4):** `NodeOperatorSql::readiness`
    /// end-to-end through the REAL `resolve_binding` merge + `operator_target` derivation +
    /// a REAL `DeployStore`'s stored replica states — not a double-mocked fake. Exercises the
    /// exact `starting → ready` transition an operator/migration probe polls for, PLUS the
    /// per-DB-resilience invariant (a bring-your-own URL is never gated).
    #[tokio::test]
    async fn readiness_reports_the_real_starting_to_ready_transition() {
        use boatramp_core::sql::OperatorSql as _;
        let mut databases = BTreeMap::new();
        // A node-static, compute-backed managed binding (default tenant/scope: Single/Project).
        databases.insert("app".to_string(), db("postgres", Some("pg"), "", None));
        // A bring-your-own URL binding — not compute-backed.
        databases.insert("ext".to_string(), db("postgres", None, "EXT_URL", None));

        let deploy = DeployStore::new(Arc::new(NullStorage), Arc::new(MemoryKv::new()));
        let op = NodeOperatorSql::new(databases, Arc::new(MemoryKv::new()), None, deploy.clone());

        // Declared but not launched yet (no replica recorded) → `Managed(None)` ("pending").
        assert_eq!(
            op.readiness("default", "app").await.unwrap(),
            boatramp_core::sql::SqlReadiness::Managed(None),
            "no replica recorded yet is pending, not starting"
        );

        // Launched, still starting: a `Running`-phase replica whose readiness is `Starting`.
        deploy
            .set_replica_state(
                ProjectRef::DEFAULT,
                &replica("pg", 0, "10.0.0.1", 5432, false, ReplicaPhase::Running),
            )
            .await
            .unwrap();
        assert_eq!(
            op.readiness("default", "app").await.unwrap(),
            boatramp_core::sql::SqlReadiness::Managed(Some(
                boatramp_core::compute::Readiness::Starting
            ))
        );

        // The SAME replica transitions to ready (the reconcile loop's readiness pass having
        // advanced it) — `readiness()` picks up the update with no code change on this side.
        deploy
            .set_replica_state(
                ProjectRef::DEFAULT,
                &replica("pg", 0, "10.0.0.1", 5432, true, ReplicaPhase::Running),
            )
            .await
            .unwrap();
        assert_eq!(
            op.readiness("default", "app").await.unwrap(),
            boatramp_core::sql::SqlReadiness::Managed(Some(
                boatramp_core::compute::Readiness::Provisioned
            ))
        );

        // A bring-your-own URL binding is never gated (per-DB resilience, WS2 invariant 2):
        // `NotManaged`, regardless of any replica state.
        assert_eq!(
            op.readiness("default", "ext").await.unwrap(),
            boatramp_core::sql::SqlReadiness::NotManaged
        );

        // An undeclared name fails closed with a clear error, not a false "pending".
        assert!(op.readiness("default", "nope").await.is_err());

        println!(
            "MANAGED-DEP READINESS ENDPOINT OK: `OperatorSql::readiness` reports pending → \
             starting → provisioned through the REAL resolve_binding merge + operator_target \
             derivation + stored replica state, and leaves a bring-your-own URL ungated."
        );
    }
}

// ─────────────────────────────────────────────────────────────────────────────────────────────────
// Embedded libsql / SQLite migration-substrate tests. Self-contained (no sqlx helpers), so they
// compile under `feature = "migrate"` alone (the libsql substrate's gate). The pure host-side tests
// (ledger name, extension-refused, guard-under-SQLite-dialect, guest-holds-no-credential) always run;
// the tests that open a real embedded libsql file are `#[ignore]`d (a static-musl test binary
// segfaults in libsql's bundled SQLite — the same runtime quirk the orm-tenancy gate documents) and
// run unignored on the host toolchain in the migrate-libsql live gate.
#[cfg(all(test, feature = "migrate"))]
mod libsql_migrate_tests {
    use super::*;
    use boatramp_core::sql::{
        GuardDialect, LedgerOrigin, MigrateDdl, MigrateDdlError, MigrationAction, MigrationStep,
        MigrationSubstrate, SubstrateStepOutcome,
    };
    use std::collections::BTreeMap;

    fn sql_step(id: &str, script: &str) -> MigrationStep {
        MigrationStep {
            id: id.to_string(),
            action: MigrationAction::Sql {
                script: script.to_string(),
                no_transaction: false,
            },
        }
    }

    /// A libsql-kind binding named `app`, backed by a throwaway file under a per-process temp dir.
    fn runner_and_db(tag: &str) -> (LibsqlMigrationRunner, String) {
        let dir = std::env::temp_dir().join(format!(
            "boatramp-migrate-libsql-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("app.db");
        let mut databases = BTreeMap::new();
        databases.insert(
            "app".to_string(),
            crate::config::ExternalDatabaseConfig {
                kind: "libsql".to_string(),
                path: Some(path),
                ..Default::default()
            },
        );
        (LibsqlMigrationRunner::new(databases), "app".to_string())
    }

    /// The libsql ledger is a single reserved-prefixed table (no schema/db namespace on SQLite),
    /// double-quoted so the name is inert.
    #[test]
    fn libsql_ledger_name_is_a_single_prefixed_table() {
        assert_eq!(libsql_ledger(), "\"boatramp_migrations_schema_migrations\"");
    }

    /// The engine gate admits ONLY a `libsql`/`sqlite` binding; any other kind (or an unknown name)
    /// is `NotConfigured` (the Postgres/MySQL runner owns those).
    #[test]
    fn engine_gate_admits_only_libsql_kinds() {
        assert!(kind_is_libsql("libsql"));
        assert!(kind_is_libsql("LibSQL"));
        assert!(kind_is_libsql("sqlite"));
        assert!(kind_is_libsql("sqlite3"));
        assert!(!kind_is_libsql("postgres"));
        assert!(!kind_is_libsql("mysql"));

        let mut databases = BTreeMap::new();
        databases.insert(
            "app".to_string(),
            crate::config::ExternalDatabaseConfig {
                kind: "libsql".to_string(),
                path: Some("/tmp/x.db".into()),
                ..Default::default()
            },
        );
        databases.insert(
            "pg".to_string(),
            crate::config::ExternalDatabaseConfig {
                kind: "postgres".to_string(),
                url_env: "X".into(),
                ..Default::default()
            },
        );
        let sub = LibsqlMigrationRunner::new(databases);
        assert!(sub.is_libsql("app"));
        assert!(!sub.is_libsql("pg"));
        assert!(!sub.is_libsql("absent"));
        assert!(matches!(
            sub.engine_gate("pg"),
            Err(MigrationError::NotConfigured)
        ));
        assert!(matches!(
            sub.engine_gate("absent"),
            Err(MigrationError::NotConfigured)
        ));
        assert!(sub.engine_gate("app").is_ok());
    }

    /// The ledger INSERT is host-built, value-quoted, and identical in column shape to the other
    /// engines — against the libsql ledger table.
    #[test]
    fn libsql_ledger_insert_quotes_all_values() {
        let step = sql_step("0001_init", "CREATE TABLE t (id integer)");
        let sql = LibsqlMigrationRunner::ledger_insert(&step, 0, "abc123", LedgerOrigin::Apply);
        assert!(sql.contains("\"boatramp_migrations_schema_migrations\""));
        assert!(sql.contains("'0001_init'"));
        assert!(sql.contains("'abc123'"));
        assert!(sql.contains("'sql'"));
        assert!(sql.contains("'apply'"));
    }

    /// The guards are tokenized under the SQLite dialect (sqlparser `SQLiteDialect`): a `COMMIT`
    /// hidden behind a SQLite `--` comment is stripped (not flagged), a real one is; the ledger-table
    /// name is caught under SQLite `[bracketed]` / `` `backtick` `` identifier forms the generic lexer
    /// wouldn't. This is the LibsqlDdl guard the `migrate-ddl` seam runs.
    #[test]
    fn libsql_guards_use_the_sqlite_dialect() {
        // Sanity on the dialect selection itself.
        assert!(boatramp_core::sql::script_has_txn_control_in(
            "DROP TABLE t; COMMIT",
            GuardDialect::Sqlite
        ));
        assert!(!boatramp_core::sql::script_has_txn_control_in(
            "CREATE TABLE t (id int) -- COMMIT",
            GuardDialect::Sqlite
        ));
        // On SQLite the ledger is ONE table `boatramp_migrations_schema_migrations`; a reference to
        // it lexes as that single identifier token (bracketed, backtick, or bare), which the guard
        // needle `LIBSQL_LEDGER_WORD` matches.
        assert!(boatramp_core::sql::script_references_word_in(
            "SELECT * FROM [boatramp_migrations_schema_migrations]",
            LIBSQL_LEDGER_WORD,
            GuardDialect::Sqlite
        ));
        assert!(boatramp_core::sql::script_references_word_in(
            "DROP TABLE `boatramp_migrations_schema_migrations`",
            LIBSQL_LEDGER_WORD,
            GuardDialect::Sqlite
        ));

        // The LibsqlDdl guard maps those to the fail-closed MigrateDdlError variants. Build one over a
        // throwaway file so `guard` (pure, no IO) can be exercised.
        let dir =
            std::env::temp_dir().join(format!("boatramp-libsql-guard-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sql = futures_lite_block_on(boatramp_storage::LibsqlSql::open_local(dir.join("g.db")))
            .unwrap();
        let ddl = LibsqlDdl { sql };
        assert!(matches!(
            ddl.guard("SELECT * FROM `boatramp_migrations_schema_migrations`"),
            Err(MigrateDdlError::LedgerProtected)
        ));
        assert!(matches!(
            ddl.guard("BEGIN; CREATE TABLE x(i int); COMMIT"),
            Err(MigrateDdlError::TxnControl)
        ));
        // Plain owner DDL passes the guard.
        assert!(ddl.guard("CREATE TABLE x (i integer)").is_ok());
    }

    /// A tiny synchronous block-on so the one guard test above can open a file without a tokio
    /// runtime (the async tests below use `#[tokio::test]`).
    fn futures_lite_block_on<F: std::future::Future>(f: F) -> F::Output {
        // A minimal executor: the libsql `open_local` future is driven to completion on a fresh
        // current-thread tokio runtime.
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(f)
    }

    /// The guest NEVER holds a DB credential or handle: `owner_ddl` returns a host-owned
    /// `Arc<dyn MigrateDdl>` (a `LibsqlDdl` wrapping the host's `LibsqlSql`) — the guest only ever
    /// calls the `migrate-ddl` functions, and every statement runs on the host-owned connection. There
    /// is no path to a raw connection/path/credential in the returned trait object. (The file is the
    /// trust boundary; there is no owner/runtime role split to model on SQLite — stated plainly.)
    #[tokio::test]
    #[ignore = "opens a real embedded libsql file; run unignored on the host toolchain (static-musl segfaults in libsql)"]
    async fn owner_ddl_is_host_mediated_guest_holds_no_credential() {
        let (sub, db) = runner_and_db("nocred");
        let ddl: Arc<dyn MigrateDdl> = sub.owner_ddl("default", &db).await.unwrap();
        // The returned object is a MigrateDdl trait object — the ONLY surface is exec/exec_batch/query.
        // It runs host-side (auto-commit) and enforces the guards; there is no accessor for the file
        // path / connection. A real exec proves the host runs it.
        ddl.exec("CREATE TABLE proof (n integer)").await.unwrap();
        ddl.exec("INSERT INTO proof (n) VALUES (1)").await.unwrap();
        let rows = ddl.query("SELECT n FROM proof").await.unwrap();
        assert_eq!(rows.rows.len(), 1);
        // And the guards fire on the host-mediated seam.
        assert!(matches!(
            ddl.exec("SELECT * FROM boatramp_migrations_schema_migrations")
                .await
                .unwrap_err(),
            MigrateDdlError::LedgerProtected
        ));
    }

    /// TRANSACTIONAL ROLLBACK (the SQLite strength, inverse of MySQL): a `sql` step whose 2nd
    /// statement fails leaves the 1st statement's effect ROLLED BACK and no ledger row — the whole
    /// step is atomic. This is the core libsql-parity guarantee.
    #[tokio::test]
    #[ignore = "opens a real embedded libsql file; run unignored on the host toolchain (static-musl segfaults in libsql)"]
    async fn sql_step_rolls_back_cleanly_on_failure() {
        let (sub, db) = runner_and_db("rollback");

        // preflight on an empty ledger returns nothing + creates the ledger table.
        assert!(sub.preflight("default", &db).await.unwrap().is_empty());

        // A step whose 2nd statement errors (duplicate table) must roll the 1st back entirely.
        let bad = sql_step(
            "0001_atomic",
            "CREATE TABLE widget (id integer primary key); \
             CREATE TABLE widget (id integer primary key)", // 2nd fails: already exists
        );
        let eff = bad.content_hash();
        match sub
            .apply_substrate_step("default", &db, &bad, 0, &eff)
            .await
            .unwrap()
        {
            SubstrateStepOutcome::Failed(_) => {}
            other => panic!("expected a failed step, got {other:?}"),
        }
        // No ledger row for the failed step…
        let applied = sub.preflight("default", &db).await.unwrap();
        assert!(!applied.iter().any(|a| a.id == "0001_atomic"));

        // …and the 1st statement's table was ROLLED BACK — a clean recreate succeeds (it would fail
        // with "table widget already exists" if the 1st CREATE had leaked, as it does on MySQL).
        let good = sql_step(
            "0001_atomic",
            "CREATE TABLE widget (id integer primary key)",
        );
        assert!(matches!(
            sub.apply_substrate_step("default", &db, &good, 0, &good.content_hash())
                .await
                .unwrap(),
            SubstrateStepOutcome::Applied
        ));
        let applied = sub.preflight("default", &db).await.unwrap();
        assert_eq!(applied.len(), 1);
        assert_eq!(applied[0].id, "0001_atomic");
        assert_eq!(applied[0].origin, "apply");
        assert_eq!(
            applied[0].content_hash,
            good.content_hash(),
            "the ledger records the effective hash"
        );
    }

    /// An `extension` step is refused outright on libsql/SQLite (no guest-loadable native extensions).
    #[tokio::test]
    #[ignore = "opens a real embedded libsql file; run unignored on the host toolchain (static-musl segfaults in libsql)"]
    async fn extension_step_is_refused_on_libsql() {
        let (sub, db) = runner_and_db("ext");
        let step = MigrationStep {
            id: "0001_ext".to_string(),
            action: MigrationAction::Extension {
                name: "spellfix".to_string(),
            },
        };
        match sub
            .apply_substrate_step("default", &db, &step, 0, &step.content_hash())
            .await
            .unwrap()
        {
            SubstrateStepOutcome::Failed(msg) => {
                assert!(
                    msg.contains("libsql") || msg.contains("SQLite"),
                    "extension refused on libsql: {msg}"
                );
            }
            other => panic!("expected extension refused, got {other:?}"),
        }
        // A raw `CREATE EXTENSION` inside a sql step is likewise refused.
        let raw = sql_step("0001_rawext", "CREATE EXTENSION IF NOT EXISTS whatever");
        assert!(matches!(
            sub.apply_substrate_step("default", &db, &raw, 0, &raw.content_hash())
                .await
                .unwrap(),
            SubstrateStepOutcome::Failed(_)
        ));
    }

    /// A transactional `sql` step carrying its own BEGIN/COMMIT is refused under the SQLite dialect
    /// (it would desync the atomic wrapper) — and a ledger-table reference is refused too.
    #[tokio::test]
    #[ignore = "opens a real embedded libsql file; run unignored on the host toolchain (static-musl segfaults in libsql)"]
    async fn txn_control_and_ledger_reference_are_refused_under_sqlite_dialect() {
        let (sub, db) = runner_and_db("guards");
        let txn = sql_step("0001_txn", "BEGIN; CREATE TABLE x (i int); COMMIT");
        assert!(matches!(
            sub.apply_substrate_step("default", &db, &txn, 0, &txn.content_hash())
                .await
                .unwrap(),
            SubstrateStepOutcome::Failed(_)
        ));
        let ledger = sql_step(
            "0001_led",
            "INSERT INTO boatramp_migrations_schema_migrations (id) VALUES ('x')",
        );
        assert!(matches!(
            sub.apply_substrate_step("default", &db, &ledger, 0, &ledger.content_hash())
                .await
                .unwrap(),
            SubstrateStepOutcome::Failed(_)
        ));
    }

    /// baseline: `record(…, Baseline)` writes a ledger row WITHOUT running the step, read back with
    /// origin=baseline; and prefix ordering is preserved.
    #[tokio::test]
    #[ignore = "opens a real embedded libsql file; run unignored on the host toolchain (static-musl segfaults in libsql)"]
    async fn baseline_records_without_running() {
        let (sub, db) = runner_and_db("baseline");
        let baselined = sql_step("0001_baselined", "CREATE TABLE never_run (id integer)");
        sub.record(
            "default",
            &db,
            &baselined,
            0,
            &baselined.content_hash(),
            LedgerOrigin::Baseline,
        )
        .await
        .unwrap();
        let applied = sub.preflight("default", &db).await.unwrap();
        let row = applied
            .iter()
            .find(|a| a.id == "0001_baselined")
            .expect("baselined row present");
        assert_eq!(row.origin, "baseline");
        // The step was NOT run: the table doesn't exist, so a fresh CREATE of the same name succeeds.
        let good = sql_step("0002_after", "CREATE TABLE never_run (id integer)");
        assert!(matches!(
            sub.apply_substrate_step("default", &db, &good, 1, &good.content_hash())
                .await
                .unwrap(),
            SubstrateStepOutcome::Applied
        ));
    }
}
