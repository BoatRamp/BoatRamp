//! The bearer tokens the compute binding shims (kv / sql / blob / messaging) hand a workload — ONE
//! derivation shared by all four.
//!
//! A token is `HMAC-SHA256(per-node secret, incarnation ∥ project ∥ workload ∥ binding name ∥
//! replica ∥ kind)`: deterministic, so re-resolving a running replica (the reconcile's token
//! repopulation) re-registers exactly the token already in its environment, and unguessable. The
//! project's INCARNATION is part of it: a project deleted and created again under the same name
//! derives DIFFERENT tokens for its same-named workloads, so a token the earlier project's workload
//! held can never authenticate against the new project's data. The token minted for a replica is
//! remembered, so releasing it deregisters exactly what was registered even after the project (and
//! its incarnation) is gone.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use base64::Engine;
use boatramp_core::compute::ComputeBinding;
use boatramp_core::kv::KvStore;
use hmac::{Hmac, Mac};
use sha2::Sha256;

/// Mints and remembers the shim bearer tokens (see the module docs).
pub(crate) struct ShimTokens {
    secret: [u8; 32],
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
            incarnations: None,
            issued: Mutex::new(HashMap::new()),
        }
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
    /// incarnation; remembered for [`release`](Self::release).
    pub(crate) async fn mint(
        &self,
        project: &str,
        workload: &str,
        replica: u32,
        binding: &ComputeBinding,
    ) -> String {
        let incarnation = match &self.incarnations {
            Some(kv) => boatramp_core::deploy::load_project_incarnation(kv.as_ref(), project)
                .await
                // Unreadable: a value no incarnation has, so the token can never collide with
                // another project's (the replica gets a fresh token on its next resolve).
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
        token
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
                let t = self.mint(project, workload, replica, binding).await;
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
    /// the incarnation changed.
    #[tokio::test]
    async fn tokens_change_with_the_incarnation_and_release_what_was_minted() {
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let store = boatramp_core::deploy::DeployStore::new(
            Arc::new(crate::tests::MemStorage::default()),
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
        let first = tokens.mint("x", "web", 0, &b).await;
        assert_eq!(
            tokens.mint("x", "web", 0, &b).await,
            first,
            "stable re-resolve"
        );

        // The project is deleted (its replica not yet released) and created again.
        store.purge_project("x").await.unwrap();
        store.put_project(&p(2)).await.unwrap();
        assert_eq!(
            tokens.release("x", "web", 0, &b).await,
            first,
            "release deregisters what was minted"
        );
        let second = tokens.mint("x", "web", 0, &b).await;
        assert_ne!(
            first, second,
            "a re-created project never re-issues the old token"
        );
    }
}
