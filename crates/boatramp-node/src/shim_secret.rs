//! The node's compute-shim token key, persisted sealed so that the bearer tokens the binding shims
//! hand running replicas (see `boatramp-server`'s `shim_token`) still authenticate after a node
//! restart — and so that a restart does not change every bound replica's rendered env (which the
//! reconcile would act on by relaunching it).
//!
//! Stored per node at [`key`] — a global `node-secrets/` family no migration or project
//! export/import touches — wrapped with the `[secrets]` envelope. Without an envelope (or when the
//! stored key does not unseal) the shims keep a per-process key: tokens change at each restart, and
//! the reconcile relaunches the replicas holding them once.

use std::sync::Arc;

use boatramp_core::envelope::KeyEnvelope;
use boatramp_core::kv::KvStore;

/// Where node `node_id`'s sealed shim key lives.
#[must_use]
pub fn key(node_id: u64) -> String {
    format!("node-secrets/{node_id}/shim-token-key")
}

/// Node `node_id`'s shim key: unsealed from the store, or created, sealed and stored
/// (create-if-absent, so two racing starts agree). `None` without an envelope or on a store or
/// envelope error (the shims then fall back to a per-process key).
pub async fn load_or_create(
    kv: &Arc<dyn KvStore>,
    envelope: Option<&Arc<dyn KeyEnvelope>>,
    node_id: u64,
) -> Option<[u8; 32]> {
    let envelope = envelope?;
    let key = key(node_id);
    // The sealed plaintext is `<key path> NUL <key>`: the envelope has no associated data, so
    // the path rides inside the seal and is checked on unseal — a sealed key copied to another
    // node's path (or any other record) does not unseal as this node's key.
    let bound = |path: &str, k: &[u8]| {
        let mut out = Vec::with_capacity(path.len() + 1 + k.len());
        out.extend_from_slice(path.as_bytes());
        out.push(0);
        out.extend_from_slice(k);
        out
    };
    let path = key.clone();
    let unseal = |sealed: Vec<u8>| {
        let path = path.clone();
        async move {
            let plain = envelope.unwrap(&sealed).await.ok()?;
            let rest = plain.strip_prefix(path.as_bytes())?.strip_prefix(&[0])?;
            <[u8; 32]>::try_from(rest).ok()
        }
    };
    match kv.get(&key).await {
        Ok(Some(sealed)) => {
            let got = unseal(sealed).await;
            if got.is_none() {
                tracing::warn!(
                    "compute shims: the stored token key does not unseal; using a per-process key"
                );
            }
            return got;
        }
        Ok(None) => {}
        Err(e) => {
            tracing::warn!(error = %e, "compute shims: cannot read the token key; using a per-process key");
            return None;
        }
    }
    let mut fresh = [0u8; 32];
    getrandom::getrandom(&mut fresh).ok()?;
    let sealed = match envelope.wrap(&bound(&key, &fresh)).await {
        Ok(sealed) => sealed,
        Err(e) => {
            tracing::warn!(error = %e, "compute shims: cannot seal a token key; using a per-process key");
            return None;
        }
    };
    // Create-if-absent: of two racing starts (or two nodes sharing the id by mistake) only one
    // writes; the other reads back the winner's key.
    let got = match kv.compare_and_swap(&key, None, sealed).await {
        Ok(true) => Some(fresh),
        _ => match kv.get(&key).await {
            Ok(Some(sealed)) => unseal(sealed).await,
            _ => None,
        },
    };
    if got.is_none() {
        tracing::warn!("compute shims: the token key could not be stored; using a per-process key");
    }
    got
}

#[cfg(test)]
mod tests {
    use super::*;
    use boatramp_core::envelope::EnvelopeError;
    use boatramp_core::kv::MemoryKv;

    struct Xor;
    #[async_trait::async_trait]
    impl KeyEnvelope for Xor {
        async fn wrap(&self, p: &[u8]) -> Result<Vec<u8>, EnvelopeError> {
            Ok(p.iter().map(|b| b ^ 0x5a).collect())
        }
        async fn unwrap(&self, w: &[u8]) -> Result<Vec<u8>, EnvelopeError> {
            Ok(w.iter().map(|b| b ^ 0x5a).collect())
        }
    }

    #[tokio::test]
    async fn the_shim_key_survives_a_restart_and_is_stored_sealed() {
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let env: Arc<dyn KeyEnvelope> = Arc::new(Xor);
        let a = load_or_create(&kv, Some(&env), 1).await.expect("created");
        // A restart (a new process) reads the same key back.
        assert_eq!(load_or_create(&kv, Some(&env), 1).await, Some(a));
        // Another node has its own.
        assert_ne!(load_or_create(&kv, Some(&env), 2).await, Some(a));
        // Stored sealed, never in the clear.
        let stored = kv.get(&key(1)).await.unwrap().unwrap();
        assert_ne!(stored.as_slice(), a.as_slice());
        // No envelope: no persisted key.
        assert_eq!(load_or_create(&kv, None, 1).await, None);
    }

    /// The seal is bound to the key's path: node 1's record copied under node 2's path does not
    /// unseal there (node 2 falls back to a per-process key; the copy is left alone).
    #[tokio::test]
    async fn a_sealed_key_is_bound_to_its_path() {
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let env: Arc<dyn KeyEnvelope> = Arc::new(Xor);
        load_or_create(&kv, Some(&env), 1).await.expect("created");
        let sealed = kv.get(&key(1)).await.unwrap().unwrap();
        kv.put(&key(2), sealed.clone()).await.unwrap();
        assert_eq!(load_or_create(&kv, Some(&env), 2).await, None);
        assert_eq!(kv.get(&key(2)).await.unwrap(), Some(sealed));
    }

    /// A stored key that does not unseal (another envelope, a corrupt record) is never replaced:
    /// the shims fall back to a per-process key and the record stays for an operator to repair.
    #[tokio::test]
    async fn an_unsealable_stored_key_is_kept_not_overwritten() {
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let env: Arc<dyn KeyEnvelope> = Arc::new(Xor);
        kv.put(&key(1), b"too short".to_vec()).await.unwrap();
        assert_eq!(load_or_create(&kv, Some(&env), 1).await, None);
        assert_eq!(
            kv.get(&key(1)).await.unwrap().as_deref(),
            Some(&b"too short"[..]),
            "the unreadable record is left as it was"
        );
        assert!(
            key(1).starts_with("node-secrets/"),
            "a global family, no project prefix"
        );
    }
}
