//! The bearer tokens the compute binding shims (kv / sql / blob / messaging) hand a workload — ONE
//! derivation shared by all four.
//!
//! A token is `HMAC-SHA256(per-node secret, incarnation ∥ project ∥ workload ∥ binding name ∥
//! replica ∥ kind)`: deterministic, so re-registering a running replica after a node restart
//! (`ComputeBindingResolver::reregister`, with the node's PERSISTED secret — see
//! [`secret_or_random`]) registers exactly the token already in its environment, and unguessable. The
//! project's INCARNATION is part of it: a project deleted and created again under the same name
//! derives DIFFERENT tokens for its same-named workloads, so a token the earlier project's workload
//! held can never authenticate against the new project's data. The token minted for a replica is
//! remembered, so releasing it deregisters exactly what was registered even after the project (and
//! its incarnation) is gone.
//!
//! Admission is bound to the incarnation too: every registered token carries the [`ShimBinding`] it
//! was minted under, and a shim admits a presented token only while that is still the project's
//! current incarnation ([`ShimBinding::still_current`]) — so a replica of a deleted project that is
//! still running (its token still registered until the reconcile tears it down) reaches nothing of a
//! project created under the same name in the meantime.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use base64::Engine;
use boatramp_core::compute::ComputeBinding;
use boatramp_core::kv::KvStore;
use hmac::{Hmac, Mac};
use sha2::Sha256;

/// The project incarnation a shim token was minted under (see the module docs).
#[derive(Clone)]
pub(crate) struct ShimBinding {
    project: String,
    incarnation: String,
    /// Where the current incarnation is read; `None` in a store-less unit-test resolver (every
    /// token then admits).
    incarnations: Option<Arc<dyn KvStore>>,
}

impl ShimBinding {
    /// A binding that always admits — for unit tests that register a scope directly.
    #[cfg(test)]
    pub(crate) fn unchecked() -> Self {
        Self {
            project: String::new(),
            incarnation: String::new(),
            incarnations: None,
        }
    }

    /// Whether the token's project still has the incarnation the token was minted under (a cached,
    /// invalidated read — see [`boatramp_core::deploy::cached_project_incarnation`]). An unreadable
    /// incarnation does not admit.
    pub(crate) async fn still_current(&self) -> bool {
        let Some(kv) = &self.incarnations else {
            return true;
        };
        match boatramp_core::deploy::cached_project_incarnation(kv.as_ref(), &self.project).await {
            Ok(current) => boatramp_core::project::credential_incarnation_holds(
                &self.project,
                &current,
                boatramp_core::project::CredentialIncarnation::Bound(&self.incarnation),
            ),
            Err(_) => false,
        }
    }
}

/// The token key: `persisted` (the node's sealed key, so a running replica's token still
/// authenticates after a node restart), else a fresh per-process random one. `None` only when the
/// system RNG fails.
pub(crate) fn secret_or_random(persisted: Option<[u8; 32]>) -> Option<[u8; 32]> {
    if persisted.is_some() {
        return persisted;
    }
    let mut secret = [0u8; 32];
    getrandom::getrandom(&mut secret).ok()?;
    Some(secret)
}

/// What [`ShimTokens::reregister`] found for one binding of a running replica.
pub(crate) enum Reregister {
    /// Already registered in this process.
    Current,
    /// Re-minted under the persisted key — register it (it is the token the replica holds).
    Mint(String, ShimBinding),
    /// The key is per-process (not persisted), so the replica's token cannot be re-derived.
    Lost,
}

/// Mints and remembers the shim bearer tokens (see the module docs).
pub(crate) struct ShimTokens {
    secret: [u8; 32],
    /// Whether `secret` is the node's persisted key (it survives a restart), so a running
    /// replica's token can be re-derived after one.
    persistent: bool,
    /// Where a project's incarnation is read (`None` in a store-less unit-test resolver: no
    /// incarnation is mixed in).
    incarnations: Option<Arc<dyn KvStore>>,
    /// The token minted for each `(project, workload, replica, binding)` still registered.
    issued: Mutex<HashMap<String, String>>,
}

impl ShimTokens {
    /// Over a per-node random `secret`.
    pub(crate) fn new(secret: [u8; 32]) -> Self {
        Self {
            secret,
            persistent: false,
            incarnations: None,
            issued: Mutex::new(HashMap::new()),
        }
    }

    /// `secret` is the node's persisted key (see [`secret_or_random`]).
    pub(crate) fn set_persistent(&mut self) {
        self.persistent = true;
    }

    /// A fingerprint of the persisted key (`None` for a per-process key): the first 8 bytes of
    /// `HMAC-SHA256(key, "boatramp shim key fingerprint")`, hex — identifies the key without
    /// revealing anything usable about it.
    pub(crate) fn fingerprint(&self) -> Option<String> {
        if !self.persistent {
            return None;
        }
        let mut mac =
            Hmac::<Sha256>::new_from_slice(&self.secret).expect("hmac accepts any key len");
        mac.update(b"boatramp shim key fingerprint");
        Some(hex::encode(&mac.finalize().into_bytes()[..8]))
    }

    /// For a running replica's binding: whether its token is already registered in this process,
    /// or can be re-minted (the key is persisted), or is lost.
    pub(crate) async fn reregister(
        &self,
        project: &str,
        workload: &str,
        replica: u32,
        binding: &ComputeBinding,
    ) -> Reregister {
        let issued = self
            .issued
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains_key(&Self::slot(project, workload, replica, binding));
        if issued {
            return Reregister::Current;
        }
        if !self.persistent {
            return Reregister::Lost;
        }
        let (token, binding) = self.mint(project, workload, replica, binding).await;
        Reregister::Mint(token, binding)
    }

    /// Mix each project's incarnation (read from `kv`) into its tokens.
    pub(crate) fn set_incarnations(&mut self, kv: Arc<dyn KvStore>) {
        self.incarnations = Some(kv);
    }

    fn slot(project: &str, workload: &str, replica: u32, binding: &ComputeBinding) -> String {
        format!(
            "{project}\0{workload}\0{replica}\0{}\0{}",
            binding.name,
            binding.kind.stable_tag()
        )
    }

    /// The token for `(project, workload, replica, binding)` under the project's current
    /// incarnation, and the [`ShimBinding`] its registration is admitted under; remembered for
    /// [`release`](Self::release).
    pub(crate) async fn mint(
        &self,
        project: &str,
        workload: &str,
        replica: u32,
        binding: &ComputeBinding,
    ) -> (String, ShimBinding) {
        let incarnation = match &self.incarnations {
            Some(kv) => boatramp_core::deploy::load_project_incarnation(kv.as_ref(), project)
                .await
                // Unreadable: a value no incarnation has, so the token can never collide with
                // another project's, and never admits (the replica gets a fresh token on its next
                // resolve).
                .unwrap_or_else(|_| "\u{1}unavailable".to_string()),
            None => String::new(),
        };
        let token = derive(
            &self.secret,
            &incarnation,
            project,
            workload,
            replica,
            binding,
        );
        self.issued
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                Self::slot(project, workload, replica, binding),
                token.clone(),
            );
        let shim_binding = ShimBinding {
            project: project.to_string(),
            incarnation,
            incarnations: self.incarnations.clone(),
        };
        (token, shim_binding)
    }

    /// The token to deregister for `(project, workload, replica, binding)`: the one minted for it
    /// (forgotten here), else — after a restart, when nothing is registered anyway — the current
    /// derivation.
    pub(crate) async fn release(
        &self,
        project: &str,
        workload: &str,
        replica: u32,
        binding: &ComputeBinding,
    ) -> String {
        let remembered = self
            .issued
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&Self::slot(project, workload, replica, binding));
        match remembered {
            Some(t) => t,
            None => {
                let (t, _) = self.mint(project, workload, replica, binding).await;
                self.issued
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(&Self::slot(project, workload, replica, binding));
                t
            }
        }
    }
}

/// The derivation: HMAC-SHA256 over the NUL-separated incarnation, project, workload and binding
/// name, then the replica (LE) and the binding kind's STABLE tag (never a `Debug` string, which
/// would rotate every live token on an enum rename).
fn derive(
    secret: &[u8; 32],
    incarnation: &str,
    project: &str,
    workload: &str,
    replica: u32,
    binding: &ComputeBinding,
) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("hmac accepts any key len");
    for part in [
        incarnation.as_bytes(),
        project.as_bytes(),
        workload.as_bytes(),
        binding.name.as_bytes(),
    ] {
        mac.update(part);
        mac.update(&[0]);
    }
    mac.update(&replica.to_le_bytes());
    mac.update(&[binding.kind.stable_tag()]);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use boatramp_core::compute::BindingKind;
    use boatramp_core::kv::MemoryKv;

    /// (h): a project deleted and created again derives DIFFERENT tokens for its same-named
    /// workload — the earlier project's token never authenticates the new one — while a re-resolve
    /// within one incarnation is stable, and release returns exactly what was minted even after
    /// the incarnation changed. MEDIUM-1 (round 5): a token still REGISTERED for the deleted
    /// project's replica is no longer admitted (its binding is not current).
    #[tokio::test]
    async fn tokens_change_with_the_incarnation_and_release_what_was_minted() {
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let store = boatramp_core::deploy::DeployStore::new(
            Arc::new(crate::test_support::MemStorage::default()),
            kv.clone(),
        );
        let p = |n: u64| boatramp_core::project::Project {
            version: 1,
            name: "x".into(),
            created_at: n,
            meta: Default::default(),
            config: Default::default(),
            secrets_ref: None,
        };
        let mut tokens = ShimTokens::new([7; 32]);
        tokens.set_incarnations(kv.clone());
        let b = ComputeBinding::new(BindingKind::Kv).with_name("cache");
        store.put_project(&p(1)).await.unwrap();
        let (first, first_binding) = tokens.mint("x", "web", 0, &b).await;
        assert_eq!(
            tokens.mint("x", "web", 0, &b).await.0,
            first,
            "stable re-resolve"
        );
        assert!(
            first_binding.still_current().await,
            "admitted while current"
        );

        // The project is deleted (its replica not yet released — its token still registered).
        store.purge_project("x").await.unwrap();
        assert!(
            !first_binding.still_current().await,
            "a deleted project's token is not admitted"
        );
        // …and created again: the earlier token stays refused.
        store.put_project(&p(2)).await.unwrap();
        assert!(
            !first_binding.still_current().await,
            "the earlier project's token never reaches the re-created one"
        );
        assert_eq!(
            tokens.release("x", "web", 0, &b).await,
            first,
            "release deregisters what was minted"
        );
        let (second, second_binding) = tokens.mint("x", "web", 0, &b).await;
        assert_ne!(
            first, second,
            "a re-created project never re-issues the old token"
        );
        assert!(second_binding.still_current().await);
    }
}
