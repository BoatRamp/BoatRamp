//! The node's `[secrets]` envelope reaches the env-digest key: once set process-wide (as the node
//! does at startup), `compute::env_digest_key` stores the key sealed. Its own test binary: the
//! envelope is a process-wide setting.

use std::sync::Arc;

use async_trait::async_trait;
use boatramp_core::compute::{ENV_DIGEST_KEY, env_digest_key, set_env_digest_envelope};
use boatramp_core::envelope::{EnvelopeError, KeyEnvelope};
use boatramp_core::kv::{KvStore, MemoryKv};

struct Xor;

#[async_trait]
impl KeyEnvelope for Xor {
    async fn wrap(&self, p: &[u8]) -> Result<Vec<u8>, EnvelopeError> {
        Ok(p.iter().map(|b| b ^ 0x5a).collect())
    }
    async fn unwrap(&self, w: &[u8]) -> Result<Vec<u8>, EnvelopeError> {
        Ok(w.iter().map(|b| b ^ 0x5a).collect())
    }
}

#[tokio::test]
async fn the_configured_envelope_seals_the_env_digest_key() {
    set_env_digest_envelope(Arc::new(Xor));
    let kv = MemoryKv::new();
    let key = env_digest_key(&kv).await.expect("a key");
    let stored = kv.get(ENV_DIGEST_KEY).await.unwrap().unwrap();
    assert!(
        !stored.windows(32).any(|w| w == key),
        "the stored key is sealed, never in the clear"
    );
    assert_eq!(env_digest_key(&kv).await, Some(key), "and reads back");
}
